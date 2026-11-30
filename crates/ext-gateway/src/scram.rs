//! SCRAM-SHA-512 in der TrueNAS-Form (RFC 5802, Referenz truenas_scram) plus
//! Channel-Binding tls-server-end-point (RFC 5929) per eigenem DER-Lauf.
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};

#[allow(dead_code)]
pub const SCRAM_HASH: &str = "sha512";
pub const SCRAM_NONCE: usize = 32;
pub const SCRAM_MIN_ITERS: u64 = 50_000;
pub const SCRAM_MAX_ITERS: u64 = 5_000_000;
pub const SCRAM_MAX_SALT: usize = 1024;
pub const CB_NAME: &str = "tls-server-end-point";

#[derive(Debug, Clone)]
pub struct AuthError(pub String);

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn b64c(s: &str) -> Result<Vec<u8>, AuthError> {
    let b = base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|_| AuthError("Base64 ungültig".into()))?;
    if b64(&b) != s {
        return Err(AuthError("Base64 nicht kanonisch".into()));
    }
    Ok(b)
}

// ---- DER-Lauf (wie der Python-Baustein) ----

fn der(buf: &[u8], off: usize, tag: u8) -> Result<(usize, usize), AuthError> {
    if off + 2 > buf.len() || buf[off] != tag {
        return Err(AuthError("Zertifikat: unerwartetes DER-Element".into()));
    }
    let mut n = buf[off + 1] as usize;
    let mut p = off + 2;
    if n & 0x80 != 0 {
        let k = n & 0x7F;
        if !(1..=4).contains(&k) || p + k > buf.len() {
            return Err(AuthError("Zertifikat: DER-Länge ungültig".into()));
        }
        n = 0;
        for i in 0..k {
            n = (n << 8) | buf[p + i] as usize;
        }
        p += k;
    }
    if p + n > buf.len() {
        return Err(AuthError("Zertifikat: DER gekürzt".into()));
    }
    Ok((p, p + n))
}

fn oid(b: &[u8]) -> Result<String, AuthError> {
    let mut arcs: Vec<u64> = Vec::new();
    let mut v: u64 = 0;
    for &x in b {
        v = (v << 7) | (x & 0x7F) as u64;
        if x & 0x80 == 0 {
            arcs.push(v);
            v = 0;
        }
    }
    if arcs.is_empty() || v != 0 {
        return Err(AuthError("Zertifikat: OID ungültig".into()));
    }
    let first = std::cmp::min(arcs[0] / 40, 2);
    let mut out = vec![first, arcs[0] - 40 * first];
    out.extend(arcs[1..].iter().copied());
    Ok(out.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("."))
}

fn sig_hash(oid_s: &str) -> Option<&'static str> {
    Some(match oid_s {
        "1.2.840.113549.1.1.4" | "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" | "1.2.840.10040.4.3" => "sha256",
        "1.2.840.113549.1.1.14" => "sha224",
        "1.2.840.113549.1.1.11" => "sha256",
        "1.2.840.113549.1.1.12" => "sha384",
        "1.2.840.113549.1.1.13" => "sha512",
        "1.2.840.10045.4.3.1" => "sha224",
        "1.2.840.10045.4.3.2" => "sha256",
        "1.2.840.10045.4.3.3" => "sha384",
        "1.2.840.10045.4.3.4" => "sha512",
        "2.16.840.1.101.3.4.3.1" => "sha224",
        "2.16.840.1.101.3.4.3.2" => "sha256",
        _ => return None,
    })
}

fn pss_hash(oid_s: &str) -> Option<&'static str> {
    Some(match oid_s {
        "1.2.840.113549.2.5" | "1.3.14.3.2.26" => "sha256",
        "2.16.840.1.101.3.4.2.4" => "sha224",
        "2.16.840.1.101.3.4.2.1" => "sha256",
        "2.16.840.1.101.3.4.2.2" => "sha384",
        "2.16.840.1.101.3.4.2.3" => "sha512",
        _ => return None,
    })
}

/// Channel-Binding-Wert nach RFC 5929 4.1 fuer das (gepinnte) Server-Zertifikat.
pub fn tls_server_end_point(cert_der: &[u8]) -> Result<Vec<u8>, AuthError> {
    let (p, _) = der(cert_der, 0, 0x30)?;
    let (_, tbs_end) = der(cert_der, p, 0x30)?;
    let (a, a_end) = der(cert_der, tbs_end, 0x30)?;
    let (o, o_end) = der(cert_der, a, 0x06)?;
    let oid_s = oid(&cert_der[o..o_end])?;
    let h = if oid_s == "1.2.840.113549.1.1.10" {
        // RSASSA-PSS-params: hashAlgorithm [0] (Default SHA-1 -> SHA-256)
        let prm = &cert_der[o_end..a_end];
        let mut h = "sha256";
        if !prm.is_empty() {
            let (s, s_end) = der(prm, 0, 0x30)?;
            if s < s_end && prm[s] == 0xA0 {
                let (x, _) = der(prm, s, 0xA0)?;
                let (x, _) = der(prm, x, 0x30)?;
                let (x, x_end) = der(prm, x, 0x06)?;
                h = pss_hash(&oid(&prm[x..x_end])?).unwrap_or("");
            }
        }
        h.to_string()
    } else {
        sig_hash(&oid_s).unwrap_or("").to_string()
    };
    if h.is_empty() {
        return Err(AuthError(format!("tls-server-end-point für Signaturalgorithmus {} nicht definiert", &oid_s[..oid_s.len().min(60)])));
    }
    Ok(match h.as_str() {
        "sha256" => Sha256::digest(cert_der).to_vec(),
        "sha384" => {
            use sha2::Sha384;
            Sha384::digest(cert_der).to_vec()
        }
        _ => Sha512::digest(cert_der).to_vec(),
    })
}

// ---- SCRAM ----

fn scram_keys(secret: &[u8], salt: &[u8], iters: u32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut salted = vec![0u8; 64];
    pbkdf2::pbkdf2_hmac::<Sha512>(secret, salt, iters, &mut salted);
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&salted).unwrap();
    mac.update(b"Client Key");
    let ck = mac.finalize().into_bytes().to_vec();
    let stored = Sha512::digest(&ck).to_vec();
    let mut mac2 = <Hmac<Sha512> as Mac>::new_from_slice(&salted).unwrap();
    mac2.update(b"Server Key");
    (ck, stored, mac2.finalize().into_bytes().to_vec())
}

pub struct ScramClient {
    #[allow(dead_code)]
    pub key_id: u64,
    secret: Vec<u8>,
    cbind: Option<Vec<u8>>,
    gs2: String,
    cnonce: Vec<u8>,
    first_bare: String,
    server_key: Option<Vec<u8>>,
    auth_msg: Option<Vec<u8>>,
}

impl ScramClient {
    pub fn new(username: &str, key: &str, cbind: Option<&[u8]>) -> Result<Self, AuthError> {
        let m = regex::Regex::new(r"^([0-9]{1,12})-([A-Za-z0-9]{1,512})$").unwrap();
        let Some(c) = m.captures(key) else {
            return Err(AuthError("API-Key hat nicht die Form <id>-<schlüssel> (für SCRAM nötig)".into()));
        };
        let key_id: u64 = c.get(1).unwrap().as_str().parse().map_err(|_| AuthError("API-Key-ID ungültig".into()))?;
        let secret = c.get(2).unwrap().as_str().as_bytes().to_vec();
        let mut cnonce = vec![0u8; SCRAM_NONCE];
        rand::rng().fill_bytes(&mut cnonce);
        let gs2 = if cbind.is_some() { format!("p={}", CB_NAME) } else { "n".to_string() };
        Ok(ScramClient {
            key_id,
            secret,
            gs2,
            cbind: cbind.map(|b| b.to_vec()),
            cnonce: cnonce.clone(),
            first_bare: format!("n={}:{}", username, key_id) + ",r=" + &b64(&cnonce),
            server_key: None,
            auth_msg: None,
        })
    }

    pub fn client_first(&self) -> String {
        format!("{},,{}", self.gs2, self.first_bare)
    }

    pub fn client_final(&mut self, server_first: &str) -> Result<String, AuthError> {
        let bad = AuthError("SCRAM: Antwort des TrueNAS (server-first) ungültig".into());
        let parts: Vec<&str> = server_first.split(',').collect();
        if parts.len() != 3 || parts.iter().map(|x| &x[..2]).collect::<Vec<_>>() != ["r=", "s=", "i="] {
            return Err(bad);
        }
        let nonce = b64c(&parts[0][2..]).map_err(|_| bad.clone())?;
        let salt = b64c(&parts[1][2..]).map_err(|_| bad.clone())?;
        if !regex::Regex::new(r"^[1-9][0-9]{0,9}$").unwrap().is_match(parts[2][2..].trim_start_matches('=')) {
            return Err(bad);
        }
        let iters: u32 = parts[2][2..].parse().map_err(|_| bad.clone())?;
        if nonce.len() != 2 * SCRAM_NONCE || !constant_eq(&nonce[..SCRAM_NONCE], &self.cnonce) {
            return Err(AuthError("SCRAM: Nonce des TrueNAS passt nicht zur eigenen".into()));
        }
        if salt.is_empty() || salt.len() > SCRAM_MAX_SALT || !(SCRAM_MIN_ITERS..=SCRAM_MAX_ITERS).contains(&(iters as u64)) {
            return Err(AuthError(format!("SCRAM: Salt oder Iterationen außerhalb der Grenzen ({}-{})", SCRAM_MIN_ITERS, SCRAM_MAX_ITERS)));
        }
        let cbind_input = format!("{},,", self.gs2).into_bytes();
        let cbind_all = [cbind_input, self.cbind.clone().unwrap_or_default()].concat();
        let without_proof = format!("c={},r={}", b64(&cbind_all), &parts[0][2..]);
        let auth_msg = format!("{},{},{},", self.first_bare, server_first, without_proof).into_bytes();
        let (ck, stored, sk) = scram_keys(&self.secret, &salt, iters);
        self.server_key = Some(sk);
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&stored).unwrap();
        mac.update(&auth_msg);
        let sig = mac.finalize().into_bytes();
        let proof: Vec<u8> = ck.iter().zip(sig.iter()).map(|(a, b)| a ^ b).collect();
        self.auth_msg = Some(auth_msg);
        self.secret.clear();
        self.cbind = None;
        Ok(format!("{},p={}", without_proof, b64(&proof)))
    }

    /// Gegenseitige Pruefung: ServerSignature = HMAC(ServerKey, AuthMessage), konstanter Vergleich.
    pub fn verify_server_final(&mut self, server_final: &str) -> Result<(), AuthError> {
        let auth_msg = match &self.auth_msg {
            Some(a) => a.clone(),
            None => return Err(AuthError("SCRAM: server-final vor client-final".into())),
        };
        if let Some(e) = server_final.strip_prefix("e=") {
            let err = if !e.is_empty() && e.chars().all(|c| c.is_ascii_lowercase() || c == '-') && e.len() <= 40 {
                e.to_string()
            } else {
                "unbekannt".into()
            };
            return Err(AuthError(format!("SCRAM: TrueNAS meldet {}", err)));
        }
        let bad = AuthError("SCRAM: Antwort des TrueNAS (server-final) ungültig".into());
        let Some(v) = server_final.strip_prefix("v=") else {
            return Err(bad);
        };
        if server_final.contains(',') {
            return Err(bad);
        }
        let sig = b64c(v).map_err(|_| bad.clone())?;
        let server_key = match &self.server_key {
            Some(k) => k.clone(),
            None => return Err(AuthError("SCRAM: server-final vor client-final".into())),
        };
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&server_key).unwrap();
        mac.update(&auth_msg);
        let want = mac.finalize().into_bytes();
        if !constant_eq(&sig, &want) {
            return Err(AuthError("SICHERHEIT: SCRAM-Server-Signatur falsch — Gegenstelle kennt den Schlüssel nicht".into()));
        }
        Ok(())
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ablauf() {
        let mut c = ScramClient::new("admin", "4711-abcdefABCDEF1234567890", Some(b"cb")).unwrap();
        let first = c.client_first();
        assert!(first.starts_with("p=tls-server-end-point,,n=admin:4711,r="));
        // simulierter Server (kein echter TrueNAS): Salt+Iteration, Nonce = cnonce||servernonce
        let mut snonce = vec![0u8; SCRAM_NONCE];
        rand::rng().fill_bytes(&mut snonce);
        let full = [c.cnonce.clone(), snonce].concat();
        let salt = vec![7u8; 16];
        let iters = 600_000u32;
        let server_first = format!("r={},s={},i={}", b64(&full), b64(&salt), iters);
        // Server-seitig ServerKey berechnen, um die Signatur zu pruefen
        let mut salted = vec![0u8; 64];
        pbkdf2::pbkdf2_hmac::<Sha512>(b"abcdefABCDEF1234567890", &salt, iters, &mut salted);
        let mut mac2 = <Hmac<Sha512> as Mac>::new_from_slice(&salted).unwrap();
        mac2.update(b"Server Key");
        let server_key = mac2.finalize().into_bytes().to_vec();
        let final_msg = c.client_final(&server_first).unwrap();
        assert!(final_msg.contains(",p="));
        // AuthMessage nachbauen
        let bare = format!("n=admin:4711,r={}", b64(&c.cnonce));
        let without = final_msg.split(",p=").next().unwrap().to_string();
        let auth_msg = format!("{},{},{},", bare, server_first, without).into_bytes();
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&server_key).unwrap();
        mac.update(&auth_msg);
        let sig = mac.finalize().into_bytes();
        c.verify_server_final(&format!("v={}", b64(&sig))).unwrap();
        assert!(c.verify_server_final("v=AAAA").is_err());
    }
}
