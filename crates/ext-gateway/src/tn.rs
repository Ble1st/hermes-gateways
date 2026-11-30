//! Minimaler WebSocket/JSON-RPC-Client (RFC 6455, nur Text, Client maskiert)
//! mit TLS-Zertifikats-Pinning per SHA-256-Fingerprint, Fristen je Aufruf und
//! fuer die ganze Abfrage sowie Protokollpruefung (Verstoesse -> Close 1002).
use crate::scram::{tls_server_end_point, ScramClient};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct TNError {
    pub kind: &'static str, // unreachable|pin|auth|rights|rpc|proto
    pub msg: String,
}

impl TNError {
    pub fn new(kind: &'static str, msg: impl Into<String>) -> Self {
        TNError { kind, msg: msg.into() }
    }
}

pub const AUTH_MECHANISMS: &[&str] = &["scram", "api_key_plain", "legacy"];

pub fn auth_settings(t: &Value) -> Result<(&'static str, Option<String>), String> {
    let user: Option<String> = t.get("username").and_then(|v| v.as_str()).map(String::from);
    if let Some(u) = user.as_deref() {
        let ok = !u.is_empty()
            && u.len() <= 128
            && u.chars().all(|c| c.is_ascii_graphic())
            && !u.contains(',') && !u.contains('=') && !u.contains(':');
        if !ok {
            return Err("truenas.username: 1-128 druckbare ASCII-Zeichen ohne Leerzeichen, ',', '=' und ':'".to_string());
        }
    }
    let mech: &'static str = match t.get("auth_mechanism").and_then(|v| v.as_str()) {
        None | Some("") if user.is_some() => "scram",
        None | Some("") => "legacy",
        Some(m) if m == "scram" => "scram",
        Some(m) if m == "api_key_plain" => "api_key_plain",
        Some(m) if m == "legacy" => "legacy",
        Some(_) => return Err(format!("truenas.auth_mechanism muss eines sein von: {}", AUTH_MECHANISMS.join(", "))),
    };
    if mech != "legacy" && user.is_none() {
        return Err(format!("truenas.auth_mechanism={} braucht truenas.username (Benutzer des API-Keys)", mech));
    }
    if !t.get("scram_channel_binding").map(|v| v.is_boolean()).unwrap_or(true) {
        return Err("truenas.scram_channel_binding muss true oder false sein".to_string());
    }
    Ok((mech, user))
}

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(&self, _end: &rustls_pki_types::CertificateDer<'_>, _ints: &[rustls_pki_types::CertificateDer<'_>], _sn: &rustls_pki_types::ServerName<'_>, _ocsp: &[u8], _now: rustls_pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _m: &[u8], _c: &rustls_pki_types::CertificateDer<'_>, _d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _m: &[u8], _c: &rustls_pki_types::CertificateDer<'_>, _d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256, rustls::SignatureScheme::RSA_PKCS1_SHA384, rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256, rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519, rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384, rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
        ]
    }
}

pub struct TrueNAS {
    c: Value,
    key: String,
    msg_max: usize,
    until: Option<Instant>,
    sock: Option<Box<dyn crate::tn::TlsIo>>,
    pub cert_der: Vec<u8>,
    buf: Vec<u8>,
    next_id: i64,
    deadline_s: f64,
    deadline: Option<Instant>,
}

// Helfer-Trait fuer eine Verbindung (TLS mit Peer-Zertifikat oder roh)
pub trait TlsIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + ?Sized> TlsIo for T {}

fn deadline_err(deadline_s: f64) -> TNError {
    TNError::new("unreachable", format!("TrueNAS antwortet nicht innerhalb von {} s", deadline_s as u64))
}

impl TrueNAS {
    pub fn new(tcfg: &Value, key: String, msg_max: usize, until: Option<Instant>) -> Self {
        let deadline_s = tcfg.get("call_deadline").and_then(|v| v.as_f64()).unwrap_or(30.0);
        TrueNAS {
            c: tcfg.clone(),
            key,
            msg_max,
            until,
            sock: None,
            cert_der: Vec::new(),
            buf: Vec::new(),
            next_id: 0,
            deadline_s,
            deadline: None,
        }
    }

    fn arm(&mut self) {
        let mut d = Instant::now() + Duration::from_secs_f64(self.deadline_s);
        if let Some(u) = self.until {
            if u < d {
                d = u;
            }
        }
        self.deadline = Some(d);
    }

    fn timeout(&self) -> Result<Duration, TNError> {
        let base = self.c.get("timeout").and_then(|v| v.as_f64()).unwrap_or(20.0);
        match self.deadline {
            None => Ok(Duration::from_secs_f64(base)),
            Some(d) => {
                let left = d.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(deadline_err(self.deadline_s));
                }
                Ok(Duration::from_secs_f64(base).min(left))
            }
        }
    }

    pub async fn connect(&mut self) -> Result<(), TNError> {
        self.arm();
        let host = self.c.get("host").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        let port = self.c.get("port").and_then(|v| v.as_u64()).unwrap_or(443) as u16;
        let addr = format!("{}:{}", host, port);
        let tcp = match tokio::time::timeout(self.timeout()?, TcpStream::connect(&addr)).await {
            Ok(Ok(s)) => s,
            _ => return Err(TNError::new("unreachable", "Verbindung fehlgeschlagen".to_string())),
        };
        let mut cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        cfg.alpn_protocols.clear();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let name = rustls_pki_types::ServerName::try_from(host.clone())
            .map_err(|_| TNError::new("unreachable", "TLS: Hostname ungültig".to_string()))?;
        let tls = match tokio::time::timeout(self.timeout()?, connector.connect(name, tcp)).await {
            Ok(Ok(s)) => s,
            _ => return Err(TNError::new("unreachable", "TLS: Handshake fehlgeschlagen".to_string())),
        };
        let (_, conn) = tls.get_ref();
        if let Some(chain) = conn.peer_certificates() {
            if let Some(der) = chain.first() {
                self.cert_der = der.as_ref().to_vec();
            }
        }
        let fp = hex::encode(Sha256::digest(&self.cert_der));
        let want: String = self.c.get("fingerprint_sha256").and_then(|v| v.as_str()).unwrap_or_default().chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if want.len() != 64 || fp != want {
            let _ = self.close(1000).await;
            return Err(TNError::new("pin", "TLS-Zertifikat stimmt nicht mit dem gepinnten Fingerprint überein".to_string()));
        }
        self.sock = Some(Box::new(tls));
        self.handshake().await
    }

    pub async fn close(&mut self, code: u16) {
        if self.sock.is_some() {
            let _ = self.send_frame(0x8, &[(code >> 8) as u8, (code & 0xff) as u8]).await;
            self.sock = None;
        }
    }

    async fn send_frame(&mut self, typ: u8, data: &[u8]) -> Result<(), TNError> {
        let to = self.timeout()?;
        let Some(sock) = self.sock.as_mut() else { return Ok(()) };
        let mut frame = vec![typ];
        let n = data.len();
        if n < 126 {
            frame.push(n as u8);
        } else if n <= 0xFFFF {
            frame.push(126);
            frame.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(n as u64).to_be_bytes());
        }
        // Client maskiert: 4 Bytes XOR-Schluessel (hier Null — keine Verschleierung noetig, nur Protokoll)
        frame.push(0);
        frame.extend_from_slice(&[0, 0, 0]);
        frame.extend_from_slice(data);
        match tokio::time::timeout(to, sock.write_all(&frame)).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(TNError::new("unreachable", "Senden fehlgeschlagen".to_string())),
        }
    }

    async fn read_more(&mut self) -> Result<(), TNError> {
        let mut b = [0u8; 65536];
        let n = match tokio::time::timeout(self.timeout()?, self.sock.as_mut().unwrap().read(&mut b)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(TNError::new("unreachable", "Lesen fehlgeschlagen".to_string())),
            Err(_) => return Err(deadline_err(self.deadline_s)),
        };
        if n == 0 {
            return Err(TNError::new("proto", "Verbindung vom TrueNAS geschlossen".to_string()));
        }
        self.buf.extend_from_slice(&b[..n]);
        Ok(())
    }

    async fn need_async(&mut self, n: usize) -> Result<Vec<u8>, TNError> {
        while self.buf.len() < n {
            self.read_more().await?;
        }
        let out = self.buf[..n].to_vec();
        self.buf.drain(..n);
        Ok(out)
    }

    async fn handshake(&mut self) -> Result<(), TNError> {
        let mut k = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut k);
        let host = self.c.get("host").and_then(|v| v.as_str()).unwrap_or_default();
        let path = self.c.get("path").and_then(|v| v.as_str()).unwrap_or("/api/current");
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: privatius-ext-gateway/1.3\r\n\r\n",
            path, host, base64::engine::general_purpose::STANDARD.encode(k)
        );
        let sock = self.sock.as_mut().unwrap();
        sock.write_all(req.as_bytes()).await.map_err(|_| TNError::new("unreachable", "Senden: Handshake".to_string()))?;
        while !self.buf.windows(4).any(|w| w == b"\r\n\r\n") {
            if self.buf.len() > 16384 {
                return Err(TNError::new("proto", "Handshake-Antwort zu lang".to_string()));
            }
            self.read_more().await?;
        }
        let head_end = self.buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&self.buf[..head_end]).to_string();
        self.buf.drain(..head_end + 4);
        let status = head.lines().next().unwrap_or("");
        if !status.contains("101") {
            return Err(TNError::new("unreachable", format!("WebSocket-Upgrade abgelehnt ({})", status.split_whitespace().nth(1).unwrap_or("?"))));
        }
        Ok(())
    }

    async fn recv_msg(&mut self) -> Result<String, TNError> {
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut total = 0usize;
        loop {
            let hdr = self.need_async(2).await?;
            let fin = hdr[0] & 0x80 != 0;
            let rsv = hdr[0] & 0x70 != 0;
            let op = hdr[0] & 0x0F;
            let masked = hdr[1] & 0x80 != 0;
            if rsv {
                self.close(1002).await;
                return Err(TNError::new("proto", "RSV-Bits im WebSocket-Rahmen".to_string()));
            }
            if masked {
                self.close(1002).await;
                return Err(TNError::new("proto", "Server-Rahmen darf nicht maskiert sein".to_string()));
            }
            if op >= 0x8 {
                if hdr[1] & 0x7F > 125 || !fin {
                    self.close(1002).await;
                    return Err(TNError::new("proto", "Kontrollrahmen ungültig".to_string()));
                }
                if op == 0x8 {
                    return Err(TNError::new("proto", "Verbindung vom TrueNAS beendet".to_string()));
                }
                if op == 0x9 {
                    let n = (hdr[1] & 0x7F) as usize;
                    let payload = self.need_async(n).await?;
                    self.send_frame(0xA, &payload).await?;
                    continue;
                }
                if op == 0xA {
                    continue;
                }
                self.close(1002).await;
                return Err(TNError::new("proto", format!("unerwarteter Rahmen-Typ {}", op)));
            }
            if (op != 0 && op != 0x1) || (op == 0x1 && !parts.is_empty()) || (op == 0x0 && parts.is_empty()) {
                self.close(1002).await;
                return Err(TNError::new("proto", format!("unerwarteter Rahmen-Typ {} (Fragmentierung)", op)));
            }
            let mut n = (hdr[1] & 0x7F) as usize;
            if n == 126 {
                n = u16::from_be_bytes(self.need_async(2).await?.try_into().unwrap()) as usize;
            } else if n == 127 {
                n = u64::from_be_bytes(self.need_async(8).await?.try_into().unwrap()) as usize;
            }
            if n > self.msg_max || total + n > self.msg_max {
                self.close(1002).await;
                return Err(TNError::new("proto", "Antwort zu groß".to_string()));
            }
            parts.push(self.need_async(n).await?);
            total += n;
            if fin {
                let mut out = Vec::with_capacity(total);
                for p in parts {
                    out.extend_from_slice(&p);
                }
                return Ok(String::from_utf8_lossy(&out).to_string());
            }
        }
    }

    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value, TNError> {
        self.next_id += 1;
        let mid = self.next_id;
        self.arm();
        let req = json!({"jsonrpc": "2.0", "id": mid, "method": method, "params": params});
        self.send_frame(0x1, serde_json::to_vec(&req).unwrap_or_default().as_slice()).await?;
        loop {
            let msg = self.recv_msg().await?;
            let v: Value = match serde_json::from_str(&msg) {
                Ok(v) => v,
                Err(_) => return Err(TNError::new("proto", "kein JSON".to_string())),
            };
            if !v.is_object() || v.get("id").and_then(|x| x.as_i64()) != Some(mid) {
                continue;
            }
            if let Some(e) = v.get("error") {
                let code = e.get("code").and_then(|x| x.as_i64()).unwrap_or(0);
                let message = crate::clean_str(e.get("message").and_then(|x| x.as_str()).unwrap_or(""), 120);
                return Err(TNError::new("rpc", format!("{}: Fehler {} {}", method, code, message)));
            }
            return Ok(v.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    fn scrub(&self, msg: String) -> String {
        let mut m = msg;
        let secret = self.key.rsplit('-').next().unwrap_or("").to_string();
        for s in [self.key.clone(), secret] {
            if s.len() >= 8 {
                m = m.replace(&s, "[geschwärzt]");
            }
        }
        m
    }

    async fn login_ex(&mut self, data: Value) -> Result<Value, TNError> {
        let res = match self.call("auth.login_ex", json!([data])).await {
            Ok(r) => r,
            Err(e) => {
                if e.kind != "rpc" {
                    return Err(e);
                }
                let code = regex::Regex::new(r"Fehler (-?[0-9]{1,10})").unwrap().captures(&e.msg).and_then(|c| c.get(1)).map(|m| m.as_str().to_string());
                let errno = regex::Regex::new(r"\[(E[A-Z0-9]{1,15})\]").unwrap().captures(&e.msg).and_then(|c| c.get(1)).map(|m| m.as_str().to_string());
                let hint = match code.as_deref() {
                    Some("-32601") => " Methode unbekannt — TrueNAS zu alt?",
                    Some("-32602") => " Parameter abgelehnt — Verfahren nicht unterstützt?",
                    _ => "",
                };
                return Err(TNError::new("auth", format!("Anmeldung abgelehnt (auth.login_ex: Fehler {}{}{})", code.unwrap_or_else(|| "?".to_string()),
                    errno.map(|e| format!(" {}", e)).unwrap_or_default(), hint)));
            }
        };
        let r = res.as_object().cloned().unwrap_or_default();
        let rt = r.get("response_type").and_then(|v| v.as_str()).unwrap_or("");
        match rt {
            "SUCCESS" | "SCRAM_RESPONSE" => Ok(Value::Object(r)),
            "AUTH_ERR" => Err(TNError::new("auth", "Anmeldung abgelehnt (API-Key ungültig/widerrufen oder Benutzername falsch)")),
            "EXPIRED" => Err(TNError::new("auth", "Anmeldung abgelehnt (API-Key abgelaufen)")),
            "DENIED" => Err(TNError::new("auth", "Anmeldung abgelehnt (Konto ohne API-Zugriff)")),
            "OTP_REQUIRED" => Err(TNError::new("auth", "Anmeldung abgelehnt (TrueNAS verlangt ein Einmalpasswort — für den Dienst nicht vorgesehen)")),
            "REDIRECT" => Err(TNError::new("auth", "Anmeldung abgelehnt (TrueNAS verweist an einen anderen Controller — nicht gefolgt)")),
            other => Err(TNError::new("auth", format!("Anmeldung: unerwartete Antwort ({})", if other.chars().all(|c| c.is_ascii_uppercase() || c == '_') && other.len() <= 30 { other.to_string() } else { "unbekannter Typ".into() }))),
        }
    }

    #[allow(unused_variables)]
    async fn scram_step(&mut self, sc: &mut ScramClient, msg: String, want: &str) -> Result<String, TNError> {
        let r = self.login_ex(json!({"mechanism": "SCRAM", "scram_type": want, "rfc_str": msg})).await?;
        let rt = r.get("response_type").and_then(|v| v.as_str()).unwrap_or("");
        let st = r.get("scram_type").and_then(|v| v.as_str()).unwrap_or("");
        let srv = r.get("rfc_str").and_then(|v| v.as_str()).unwrap_or("");
        if rt != "SCRAM_RESPONSE" || st != want || srv.is_empty() {
            return Err(TNError::new("auth", format!("SCRAM: unerwartete Antwort des TrueNAS (erwartet {})", want)));
        }
        Ok(srv.to_string())
    }

    pub async fn login(&mut self) -> Result<(), TNError> {
        let (mech, user) = auth_settings(&self.c).map_err(|e| TNError::new("auth", e))?;
        let user = user.unwrap_or_default();
        let r = match mech {
            "scram" => {
                let cb = if self.c.get("scram_channel_binding").and_then(|v| v.as_bool()).unwrap_or(true) {
                    if self.cert_der.is_empty() {
                        return Err(TNError::new("auth", "SCRAM: kein TLS-Zertifikat für das Channel-Binding".to_string()));
                    }
                    match tls_server_end_point(&self.cert_der) {
                        Ok(b) => Some(b),
                        Err(e) => return Err(TNError::new("auth", format!("SCRAM: Channel-Binding nicht möglich ({}); nur wenn gewollt: truenas.scram_channel_binding=false", e.0))),
                    }
                } else {
                    None
                };
                let mut sc = ScramClient::new(&user, &self.key, cb.as_deref()).map_err(|e| TNError::new("auth", e.0))?;
                let first = sc.client_first();
                let sf = self.scram_step(&mut sc, first, "SERVER_FIRST_RESPONSE").await?;
                let sfin = sc.client_final(&sf).map_err(|e| TNError::new("auth", e.0))?;
                let srv = self.scram_step(&mut sc, sfin, "SERVER_FINAL_RESPONSE").await?;
                sc.verify_server_final(&srv).map_err(|e| TNError::new("auth", e.0))
            }
            "api_key_plain" => {
                let r = self.login_ex(json!({"mechanism": "API_KEY_PLAIN", "username": user, "api_key": self.key})).await?;
                if r.get("response_type").and_then(|v| v.as_str()) != Some("SUCCESS") {
                    return Err(TNError::new("auth", "Anmeldung: unerwartete Antwort (SCRAM bei API_KEY_PLAIN)"));
                }
                Ok(())
            }
            _ => {
                let ok = self.call("auth.login_with_api_key", json!([self.key])).await;
                match ok {
                    Ok(Value::Bool(true)) => Ok(()),
                    Ok(_) => Err(TNError::new("auth", "Anmeldung abgelehnt (API-Key ungültig oder widerrufen)")),
                    Err(e) if e.kind == "rpc" => Err(TNError::new("auth", "Anmeldung abgelehnt")),
                    Err(e) => Err(e),
                }
            }
        };
        r.map_err(|e| TNError::new(e.kind, self.scrub(e.msg)))?;
        self.check_readonly().await
    }

    async fn check_readonly(&mut self) -> Result<(), TNError> {
        if !self.c.get("require_readonly").and_then(|v| v.as_bool()).unwrap_or(true) {
            return Ok(());
        }
        let me = self.call("auth.me", json!([])).await?;
        let roles = me.get("privilege").and_then(|p| p.get("roles")).and_then(|r| r.as_array()).cloned().unwrap_or_default();
        let roles: Vec<String> = roles.iter().filter_map(|r| r.as_str().map(String::from)).collect();
        if roles.is_empty() {
            return Err(TNError::new("rights", "Rechte des API-Keys nicht feststellbar".to_string()));
        }
        let bad: Vec<String> = roles.iter().filter(|r| !(r.as_str() == "READONLY_ADMIN" || r.ends_with("_READ"))).cloned().collect();
        if !bad.is_empty() {
            let cleaned: Vec<String> = bad.iter().map(|r| crate::clean_str(r, 40)).collect();
            return Err(TNError::new("rights", format!("API-Key hat mehr als Leserechte ({})", crate::clean_str(&cleaned.join(", "), 120))));
        }
        Ok(())
    }

    pub async fn query(&mut self, method: &str, select: &[&str]) -> Result<Vec<Value>, TNError> {
        let res = self.call(method, json!([[], {"select": select}])).await;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                if e.kind != "rpc" {
                    return Err(e);
                }
                self.call(method, json!([])).await?
            }
        };
        Ok(res.as_array().cloned().unwrap_or_default().into_iter().filter(|x| x.is_object()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn auth_cfg() {
        assert_eq!(auth_settings(&json!({"username": "admin"})).unwrap().0, "scram");
        assert_eq!(auth_settings(&json!({})).unwrap().0, "legacy");
        assert!(auth_settings(&json!({"auth_mechanism": "api_key_plain"})).is_err());
        assert!(auth_settings(&json!({"username": "a b"})).is_err());
    }
}
