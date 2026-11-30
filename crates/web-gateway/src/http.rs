//! HTTP mit SSRF-Pinning: DNS durch das Gateway, Verbindung auf die gepruefte
//! IP, SNI/Host-Header mit dem normalisierten Host; Redirects werden erneut
//! geprueft; EINE Gesamtfrist pro Abruf; gzip/deflate mit Obergrenze.
use crate::policy::{ip_is_public, ClientError, Policy};
use crate::url::urljoin;
use serde_json::Value;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct FetchError(pub String);

trait ConnDyn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> ConnDyn for T {}

pub struct FetchResult {
    pub status: u16,
    pub final_url: String,
    pub content_type: String,
    pub charset: String,
    pub raw: Vec<u8>,
    #[allow(dead_code)]
    pub hops: Vec<String>,
    pub ip: String,
}

fn cfg_u64(cfg: &Value, k: &str, d: u64) -> u64 {
    cfg.get(k).and_then(|v| v.as_u64()).unwrap_or(d)
}

async fn deadline_read<S: AsyncReadExt + Unpin>(s: &mut S, buf: &mut [u8], to: Duration, deadline: Instant) -> Result<usize, FetchError> {
    let left = deadline.checked_duration_since(Instant::now()).ok_or_else(|| FetchError("Gesamt-Zeitlimit überschritten".into()))?;
    match tokio::time::timeout(std::cmp::min(to, left), s.read(buf)).await {
        Ok(Ok(n)) => Ok(n),
        Ok(Err(e)) => Err(FetchError(format!("Os: {}", e.kind()))),
        Err(_) => Err(FetchError("Gesamt-Zeitlimit überschritten".into())),
    }
}

pub async fn resolve(policy: &Policy, host: &str, port: u16) -> Result<String, ClientError> {
    let mut ips: Vec<String> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| ClientError(format!("DNS: {} nicht auflösbar", host)))?
        .map(|a| a.ip().to_string())
        .collect();
    ips.sort();
    ips.dedup();
    if ips.is_empty() {
        return Err(ClientError("DNS: keine Adresse".into()));
    }
    if !policy.allow_private_for_tests {
        if let Some(bad) = ips.iter().find(|ip| !ip_is_public(ip)) {
            return Err(ClientError(format!("Ziel zeigt auf nicht-öffentliche Adresse ({}) — gesperrt", bad)));
        }
    }
    Ok(ips.iter().find(|ip| !ip.contains(':')).cloned().or_else(|| ips.first().cloned()).unwrap())
}

fn tls_connector() -> Arc<rustls::ClientConfig> {
    static CFG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    })
    .clone()
}

pub async fn fetch(policy: &Policy, cfg: &Value, url: &str, internal: bool) -> Result<FetchResult, FetchError> {
    let max_redirects = cfg_u64(cfg, "max_redirects", 5);
    let timeout_s = Duration::from_secs_f64(cfg.get("timeout_s").and_then(|v| v.as_f64()).unwrap_or(20.0));
    let deadline = Instant::now() + Duration::from_secs_f64(cfg.get("fetch_deadline_s").and_then(|v| v.as_f64()).unwrap_or(30.0));
    let max_bytes = cfg_u64(cfg, "max_bytes", 3_000_000) as usize;
    let max_decoded = cfg_u64(cfg, "max_decoded_bytes", 6_000_000) as usize;
    let user_agent = cfg.get("user_agent").and_then(|v| v.as_str()).unwrap_or("privatius-hermes/1.0");
    let mut hops: Vec<String> = Vec::new();
    let mut url = url.to_string();
    let first = if internal { policy.check_url(&url, true).map(|u| u.hostname()).ok() } else { None };

    for _ in 0..=max_redirects {
        let mut u = if internal {
            policy.check_url(&url, true).map_err(|e| FetchError(e.0))?
        } else {
            policy.check_url(&url, false).map_err(|e| FetchError(e.0))?
        };
        if internal && Some(u.hostname()) != first {
            u = policy.check_url(&url, false).map_err(|e| FetchError(e.0))?;
        }
        if !(internal && Some(u.hostname()) == first) {
            policy.note(&u.hostname());
        }
        let host = u.hostname();
        let port = u.port().ok().unwrap_or(None).unwrap_or(if u.scheme == "https" { 443 } else { 80 });
        if deadline.checked_duration_since(Instant::now()).is_none() {
            return Err(FetchError("Gesamt-Zeitlimit überschritten".into()));
        }
        let ip = resolve(policy, &host, port).await.map_err(|e| FetchError(e.0))?;
        let to = std::cmp::min(timeout_s, deadline.saturating_duration_since(Instant::now()));
        let tcp = match tokio::time::timeout(to, TcpStream::connect((ip.as_str(), port))).await {
            Ok(Ok(s)) => s,
            _ => return Err(FetchError(format!("Verbindung zu {} fehlgeschlagen", host))),
        };
        let mut conn: Box<dyn ConnDyn> = if u.scheme == "https" {
            let name = rustls_pki_types::ServerName::try_from(host.clone())
                .map_err(|_| FetchError(format!("SNI: {} ungültig", host)))?;
            let connector = tokio_rustls::TlsConnector::from(tls_connector());
            let tls = match tokio::time::timeout(to, connector.connect(name, tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(_)) => return Err(FetchError("TLS-Handshake fehlgeschlagen".into())),
                Err(_) => return Err(FetchError("TLS-Handshake Zeitlimit".into())),
            };
            Box::new(tls)
        } else {
            Box::new(tcp)
        };
        let path = format!("{}{}", if u.path.is_empty() { "/" } else { &u.path }, if u.query.is_empty() { String::new() } else { format!("?{}", u.query) });
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept-Encoding: gzip, deflate\r\nAccept: text/html,text/plain,application/json;q=0.9,*/*;q=0.5\r\nAccept-Language: de,en;q=0.8\r\nConnection: close\r\n\r\n",
            path, host, user_agent
        );
        conn.write_all(req.as_bytes()).await.map_err(|e| FetchError(e.to_string()))?;

        // Statuszeile + Header (max. 64 KiB)
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = deadline_read(&mut conn, &mut byte, timeout_s, deadline).await?;
            if n == 0 {
                return Err(FetchError("Verbindung vor Antwort geschlossen".into()));
            }
            head.push(byte[0]);
            if head.len() > 65_536 {
                return Err(FetchError("Antwortkopf zu groß".into()));
            }
            if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
                break;
            }
        }
        let head_s = String::from_utf8_lossy(&head).to_string();
        let mut lines = head_s.lines();
        let status_line = lines.next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| FetchError("keine HTTP-Antwort".into()))?;
        let mut location = None;
        let mut ctype_hdr = String::new();
        let mut chunked = false;
        let mut content_len: Option<usize> = None;
        for l in lines {
            let (k, v) = match l.split_once(':') {
                Some((k, v)) => (k.trim().to_lowercase(), v.trim().to_string()),
                None => continue,
            };
            match k.as_str() {
                "location" => location = Some(v),
                "content-type" => ctype_hdr = v,
                "transfer-encoding" if v.to_lowercase().contains("chunked") => chunked = true,
                "content-length" => content_len = v.parse().ok(),
                _ => {}
            }
        }
        hops.push(format!("{} {}", status, host));
        if [301, 302, 303, 307, 308].contains(&status) {
            let loc = match location {
                Some(l) if !l.is_empty() => l,
                _ => return Err(FetchError("Redirect ohne Ziel".into())),
            };
            url = urljoin(&url, &loc);
            continue;
        }
        let ctype = ctype_hdr.split(';').next().unwrap_or("").trim().to_lowercase();
        let charset = regex::Regex::new(r"(?i)charset=([\w-]+)").unwrap()
            .captures(&ctype_hdr)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| "utf-8".into());

        // Rumpf lesen: chunked, content-length oder bis EOF; max_bytes gilt fuer die rohen Bytes.
        let mut raw: Vec<u8> = Vec::new();
        if chunked {
            loop {
                let mut line = Vec::new();
                loop {
                    let n = deadline_read(&mut conn, &mut byte, timeout_s, deadline).await?;
                    if n == 0 {
                        return Err(FetchError("chunked Antwort abgebrochen".into()));
                    }
                    if byte[0] == b'\n' {
                        break;
                    }
                    if byte[0] != b'\r' {
                        line.push(byte[0]);
                    }
                }
                let line_s = String::from_utf8_lossy(&line).to_string();
                let size = usize::from_str_radix(line_s.split(';').next().unwrap_or("0").trim(), 16).unwrap_or(0);
                if size == 0 {
                    break;
                }
                if raw.len() + size > max_bytes {
                    return Err(FetchError(format!("Antwort größer als {} Bytes", max_bytes)));
                }
                let mut chunk = vec![0u8; size];
                let mut got = 0;
                while got < size {
                    let n = deadline_read(&mut conn, &mut chunk[got..], timeout_s, deadline).await?;
                    if n == 0 {
                        return Err(FetchError("chunked Antwort abgebrochen".into()));
                    }
                    got += n;
                }
                raw.extend_from_slice(&chunk);
                let _ = deadline_read(&mut conn, &mut byte, timeout_s, deadline).await; // CRLF
            }
        } else {
            let want = content_len.map(|l| l.min(max_bytes + 1)).unwrap_or(max_bytes + 1);
            let mut buf = vec![0u8; 65_536];
            while raw.len() < want {
                let need = std::cmp::min(buf.len(), want - raw.len());
                let n = deadline_read(&mut conn, &mut buf[..need], timeout_s, deadline).await?;
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > max_bytes {
                    return Err(FetchError(format!("Antwort größer als {} Bytes", max_bytes)));
                }
            }
            if let Some(l) = content_len {
                if l > max_bytes {
                    return Err(FetchError(format!("Antwort größer als {} Bytes", max_bytes)));
                }
            }
        }
        // Entpacken mit Obergrenze (gzip mit mehreren Membern, deflate roh/zlib)
        let enc_head = head_s.lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-encoding")).map(|(_, v)| v.trim().to_lowercase()));
        if let Some(enc) = enc_head {
            if ["gzip", "x-gzip"].contains(&enc.as_str()) {
                raw = capped_decompress(flate2::read::MultiGzDecoder::new(&raw[..]), max_decoded);
            } else if enc == "deflate" {
                raw = match capped_decompress(flate2::read::ZlibDecoder::new(&raw[..]), max_decoded) {
                    d if d.len() >= max_decoded => d,
                    d => {
                        let z = capped_decompress(flate2::read::DeflateDecoder::new(&raw[..]), max_decoded);
                        if z.len() > d.len() { z } else { d }
                    }
                };
            }
        }
        return Ok(FetchResult { status, final_url: url, content_type: ctype, charset, raw, hops, ip });
    }
    Err(FetchError("zu viele Redirects".into()))
}

fn capped_decompress<R: Read>(mut r: R, cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(65_536.min(cap + 1));
    let mut buf = [0u8; 65_536];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = std::cmp::min(n, cap.saturating_sub(out.len()));
                out.extend_from_slice(&buf[..take]);
                if out.len() >= cap {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    out
}

/// HTTP ueber einen Unix-Socket (lokale SearXNG-Instanz, kein TCP/Loopback).
pub async fn unix_http_get(path: &str, req_path: &str, ua: &str, max_bytes: usize, timeout_s: f64) -> Result<(u16, String, Vec<u8>), FetchError> {
    let mut s = tokio::net::UnixStream::connect(path).await.map_err(|_| FetchError("SearXNG nicht erreichbar (Socket fehlt — Dienst searxng läuft nicht)".into()))?;
    let req = format!("GET {} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nUser-Agent: {}\r\nConnection: close\r\n\r\n", req_path, ua);
    s.write_all(req.as_bytes()).await.map_err(|e| FetchError(e.to_string()))?;
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s);
    let mut all: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = deadline_read(&mut s, &mut buf, Duration::from_secs_f64(timeout_s), deadline).await?;
        if n == 0 {
            break;
        }
        all.extend_from_slice(&buf[..n]);
        if all.len() > max_bytes + 65_536 {
            return Err(FetchError(format!("SearXNG-Antwort größer als {} Bytes", max_bytes)));
        }
    }
    let split = all.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| FetchError("SearXNG: keine HTTP-Antwort".into()))?;
    let head_s = String::from_utf8_lossy(&all[..split]).to_string();
    let status: u16 = head_s.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).ok_or_else(|| FetchError("SearXNG: keine HTTP-Antwort".into()))?;
    let ctype = head_s.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-type")).map(|(_, v)| v.split(';').next().unwrap_or("").trim().to_lowercase()))
        .unwrap_or_default();
    Ok((status, ctype, all[split + 4..].to_vec()))
}
