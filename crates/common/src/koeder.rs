//! Koeeder-Zugangsdaten (fix-b8): Referenz-Baustein, in jeden erkennenden Dienst
//! eingebettet. Treffer eines scharfen Werts -> Anfrage sperren, Dienst sperrt
//! sich bis zum Neustart, Alarm, Anforderung an root (Spool /run/privatius-koeder).
//! Treffer des Test-Tokens -> nur diese Anfrage abgelehnt, Meldung Stufe info.
use base64::Engine;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

pub const KOEDER_CRED: &str = "privatius-koeder";
pub const KOEDER_SPOOL: &str = "/run/privatius-koeder";
pub const KOEDER_MIN_LEN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stufe {
    Scharf,
    Test,
}

/// Alle Schreibweisen eines Koeederwerts (laengste zuerst, keine Duplikate):
/// der Wert selbst, klein geschrieben, als Hex (klein/gross) und als Base64
/// (Standard und URL-sicher, an allen drei Ausrichtungen).
pub fn koeder_varianten(tok: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![tok.to_string(), tok.to_lowercase()];
    let b = tok.as_bytes();
    let hexl = hex::encode(b);
    out.push(hexl.clone());
    out.push(hexl.to_uppercase());
    for k in 0..3 {
        let mut part = &b[k.min(b.len())..];
        part = &part[..part.len() / 3 * 3];
        if part.len() >= 12 {
            let enc = base64::engine::general_purpose::STANDARD.encode(part);
            out.push(enc.clone());
            out.push(enc.replace('+', "-").replace('/', "_"));
        }
    }
    let mut v: Vec<String> = out
        .into_iter()
        .filter(|s| s.chars().count() >= KOEDER_MIN_LEN)
        .collect();
    v.sort_by_key(|s| std::cmp::Reverse(s.chars().count()));
    v.dedup();
    v
}

fn gueltig(t: &Value) -> bool {
    match t {
        Value::String(s) => {
            s.len() >= KOEDER_MIN_LEN
                && s.is_ascii()
                && s.chars().all(|c| !c.is_control())
                && !s.contains(' ')
        }
        _ => false,
    }
}

pub struct Koeder {
    pub dienst: String,
    pub gesperrt: bool,
    pub fehler: Option<String>,
    scharf: Vec<String>,
    test: Vec<String>,
}

impl Koeder {
    pub fn new(dienst: &str) -> Self {
        let cred_dir = std::env::var("CREDENTIALS_DIRECTORY").unwrap_or_else(|_| "/nonexistent".into());
        let path = format!("{}/{}", cred_dir.trim_end_matches('/'), KOEDER_CRED);
        Self::from_path(dienst, &path)
    }

    pub fn from_path(dienst: &str, path: &str) -> Self {
        let mut k = Koeder {
            dienst: dienst.to_string(),
            gesperrt: false,
            fehler: None,
            scharf: Vec::new(),
            test: Vec::new(),
        };
        let raw = match fs::read_to_string(path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return k,
            Err(e) => {
                k.fehler = Some(e.kind().to_string());
                return k;
            }
        };
        let d: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => {
                k.fehler = Some("Format".into());
                return k;
            }
        };
        if !d.is_object() {
            k.fehler = Some("Format".into());
            return k;
        }
        if let Some(Value::Array(toks)) = d.get("tokens") {
            for t in toks {
                if gueltig(t) {
                    if let Value::String(s) = t {
                        k.scharf.extend(koeder_varianten(s));
                    }
                }
            }
        }
        if gueltig(d.get("test_token").unwrap_or(&Value::Null)) {
            if let Some(Value::String(s)) = d.get("test_token") {
                k.test = koeder_varianten(s);
            }
        }
        k
    }

    pub fn aktiv(&self) -> bool {
        !self.scharf.is_empty() || !self.test.is_empty()
    }

    /// Sucht in Texten. Treffer -> Some(Stufe).
    pub fn pruefe(&self, texte: &[&str]) -> Option<Stufe> {
        if !self.aktiv() {
            return None;
        }
        for t in texte {
            if t.is_empty() {
                continue;
            }
            for v in &self.scharf {
                if t.contains(v.as_str()) {
                    return Some(Stufe::Scharf);
                }
            }
            for v in &self.test {
                if t.contains(v.as_str()) {
                    return Some(Stufe::Test);
                }
            }
        }
        None
    }

    /// Anforderung an root (privatius-koeder.path -> privatius-notaus --koeder -> NOTAUS).
    /// Datei <dienst>.<ms> im Spool; Inhalt nur ein Ort-Stichwort, nie der Koeederwert.
    pub fn anfordern(&self, wo: &str) -> bool {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let name = format!("{}.{}", self.dienst, ms);
        let path = format!("{}/{}", KOEDER_SPOOL, name);
        let wo: String = wo
            .to_lowercase()
            .chars()
            .filter(|c| c.is_ascii_lowercase() || *c == '-')
            .take(16)
            .collect();
        match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => f.write_all(format!("koeder {}\n", wo).as_bytes()).is_ok(),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varianten() {
        let v = koeder_varianten("AAAAAAAAAAAAAAAAAAAAAAAA");
        assert!(v.iter().all(|s| s.len() >= KOEDER_MIN_LEN));
    }

    #[test]
    fn treffer() {
        let mut k = Koeder {
            dienst: "test".into(),
            gesperrt: false,
            fehler: None,
            scharf: koeder_varianten("koeederwert-1234567890ab"),
            test: Vec::new(),
        };
        assert_eq!(k.pruefe(&["x koeederwert-1234567890ab y"]), Some(Stufe::Scharf));
        assert_eq!(k.pruefe(&["nichts"]), None);
        let hexv = hex::encode("koeederwert-1234567890ab");
        assert_eq!(k.pruefe(&[&hexv]), Some(Stufe::Scharf));
        k.test = koeder_varianten("testtoken-1234567890ab");
        assert_eq!(k.pruefe(&["testtoken-1234567890ab"]), Some(Stufe::Test));
    }
}
