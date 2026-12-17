//! privatius sprachbruecke 1.1.0 (2026-12-07; 1.1.0 2026-12-14: Hermes ruft an) — Hermes am Telefon.
//!
//! 1.1.0: Anrufe VON Hermes (privatius-anruf, Context hermes-anruf): die AudioSocket-UUID verweist auf
//!   /run/anruf/<uuid>.json (von root angelegt). Dann: Grund vorlesen -> PIN -> normales Gespräch (Hermes weiß,
//!   dass er angerufen hat). Ohne PIN nur die Ansage.
//!
//! Asterisk (Benutzer telefon) lässt eingehend nur die freigegebene Nummer durch und verbindet per
//! AudioSocket hierher (127.0.0.1:9092). Ablauf:
//!   PIN per Tasten (PBKDF2-Hash, Sperre nach Fehlversuchen) -> Begrüßung -> Gespräch:
//!   Sprache (Energie-VAD) -> Spracherkennung (llmproxy /v1/audio/transcriptions, eigener Client-Token)
//!   -> Hermes (/v1/chat/completions, Stream) -> Satz für Satz Piper -> Telefon.
//!   Dazwischenreden bricht die Antwort ab. Tasten: 9 auflegen, # Antwort abbrechen, 0 letzte Antwort.
//! Getrennt von der Alarmierung (eigener Benutzer, eigener Container). Logs und Gesprächsnotiz ohne
//! Inhalte: nur Zeiten, Zähler, Ergebnis.

use pbkdf2::pbkdf2_hmac;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = "1.1.0";
const RATE: u32 = 8000;
const FRAME: usize = 160; // 20 ms

#[derive(Clone)]
struct Cfg {
    listen: String,
    hermes: String,
    hermes_key_file: String,
    hermes_timeout_s: u64,
    stt: String,
    stt_token_file: String, // nosemgrep: hard-coded-tokens - Feldname: Pfad zur Token-DATEI (Credential), kein Token-Wert
    stt_model: String,
    tts_socket: String,
    pin_file: String,
    anruf_dir: String,
    state_dir: String,
    notify_spool: String,
    max_anrufe_tag: u64,
    max_minuten_tag: u64,
    max_anruf_s: u64,
    max_gleichzeitig: usize,
    verlauf: usize,
    vad_min_rms: f64,
    vad_faktor: f64,
    vad_start_ms: u64,
    vad_ende_ms: u64,
    vad_min_ms: u64,
    vad_max_s: u64,
    barge_ms: u64,
    barge_faktor: f64,
    still_frage_s: u64,
    still_ende_s: u64,
    pin_versuche: u32,
    system: String,
}

fn jetzt() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn m<T>(x: &Mutex<T>) -> MutexGuard<'_, T> {
    x.lock().unwrap_or_else(|e| e.into_inner())
}

fn log(ev: &str, mut v: Value) {
    if let Some(o) = v.as_object_mut() {
        o.insert("event".into(), json!(ev));
        o.insert("ts".into(), json!(jetzt()));
    }
    println!("{}", v);
}

fn cfg_laden() -> Cfg {
    let p = std::env::var("SPRACHBRUECKE_CONFIG").unwrap_or_else(|_| "/app/sprachbruecke.json".into());
    let v: Value = fs::read_to_string(&p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!({}));
    let s = |k: &str, d: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or(d).to_string();
    let n = |k: &str, d: u64| v.get(k).and_then(|x| x.as_u64()).unwrap_or(d);
    let f = |k: &str, d: f64| v.get(k).and_then(|x| x.as_f64()).unwrap_or(d);
    Cfg {
        listen: s("listen", "127.0.0.1:9092"),
        hermes: s("hermes", "127.0.0.1:8642"),
        hermes_key_file: s("hermes_key_file", "/run/cred/hermes-api-key"),
        hermes_timeout_s: n("hermes_timeout_s", 90),
        stt: s("stt", "127.0.0.1:8090"),
        stt_token_file: s("stt_token_file", "/run/cred/llm-token"),
        stt_model: s("stt_model", "voxtral-mini-transcribe-3"),
        tts_socket: s("tts_socket", "/run/tts/tts.sock"),
        pin_file: s("pin_file", "/run/pin/pin"),
        anruf_dir: s("anruf_dir", "/run/anruf"),
        state_dir: s("state_dir", "/var/lib/sprachbruecke"),
        notify_spool: s("notify_spool", "/run/meldung"),
        max_anrufe_tag: n("max_anrufe_tag", 20),
        max_minuten_tag: n("max_minuten_tag", 120),
        max_anruf_s: n("max_anruf_s", 1800),
        max_gleichzeitig: n("max_gleichzeitig", 2) as usize,
        verlauf: n("verlauf", 8) as usize,
        vad_min_rms: f("vad_min_rms", 250.0),
        vad_faktor: f("vad_faktor", 3.0),
        vad_start_ms: n("vad_start_ms", 120),
        vad_ende_ms: n("vad_ende_ms", 700),
        vad_min_ms: n("vad_min_ms", 300),
        vad_max_s: n("vad_max_s", 30),
        barge_ms: n("barge_ms", 240),
        barge_faktor: f("barge_faktor", 1.6),
        still_frage_s: n("still_frage_s", 45),
        still_ende_s: n("still_ende_s", 75),
        pin_versuche: n("pin_versuche", 3) as u32,
        system: s(
            "system",
            "Du sprichst gerade am Telefon mit deinem Besitzer. Antworte kurz und natürlich in ein bis drei \
             Sätzen, ohne Markdown, Listen, Emojis, Links oder Tabellen. Zahlen und Uhrzeiten so, dass man sie \
             gut vorlesen kann.",
        ),
    }
}

fn lies_geheim(p: &str) -> Option<String> {
    let t = fs::read_to_string(p).ok()?.trim().to_string();
    if t.is_empty() || t.len() > 512 { None } else { Some(t) }
}

fn notify(cfg: &Cfg, text: &str, level: &str) {
    let mut r = [0u8; 4];
    let _ = fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut r));
    let name = format!("{}/m.{}.{}", cfg.notify_spool, jetzt() * 1000, u32::from_le_bytes(r));
    let body = json!({"text": format!("Telefon: {text}"), "level": level});
    let r = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(0o400000)
        .open(&name)
        .and_then(|mut f| f.write_all(body.to_string().as_bytes()));
    if let Err(e) = r {
        log("notify_fehler", json!({"fehler": e.to_string()}));
    }
}

// --- Audio ----------------------------------------------------------------------------------------
fn b64_dec(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' => continue,
            _ => return Err("base64 ungültig".into()),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

fn b64_enc(d: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(d.len().div_ceil(3) * 4);
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        o.push(T[(n >> 18) as usize & 63] as char);
        o.push(T[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    o
}

fn wav_lesen(b: &[u8]) -> Result<(Vec<f32>, u32), String> {
    if b.len() < 12 || &b[0..4] != b"RIFF" || &b[8..12] != b"WAVE" {
        return Err("kein WAV".into());
    }
    let (mut i, mut kanaele, mut rate, mut bits) = (12usize, 1u16, 0u32, 16u16);
    while i + 8 <= b.len() {
        let id = &b[i..i + 4];
        let len = u32::from_le_bytes([b[i + 4], b[i + 5], b[i + 6], b[i + 7]]) as usize;
        let d = i + 8;
        let e = (d + len).min(b.len());
        if id == b"fmt " && e - d >= 16 {
            kanaele = u16::from_le_bytes([b[d + 2], b[d + 3]]).max(1);
            rate = u32::from_le_bytes([b[d + 4], b[d + 5], b[d + 6], b[d + 7]]);
            bits = u16::from_le_bytes([b[d + 14], b[d + 15]]);
        } else if id == b"data" {
            if bits != 16 || rate == 0 {
                return Err("WAV nicht 16 bit".into());
            }
            let k = kanaele as usize;
            return Ok((b[d..e].chunks_exact(2 * k).map(|f| i16::from_le_bytes([f[0], f[1]]) as f32).collect(), rate));
        }
        i = d + len + (len & 1);
    }
    Err("WAV ohne Daten".into())
}

fn wav_schreiben(x: &[i16], rate: u32) -> Vec<u8> {
    let n = (x.len() * 2) as u32;
    let mut o = Vec::with_capacity(44 + n as usize);
    o.extend_from_slice(b"RIFF");
    o.extend_from_slice(&(36 + n).to_le_bytes());
    o.extend_from_slice(b"WAVEfmt ");
    o.extend_from_slice(&16u32.to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes());
    o.extend_from_slice(&rate.to_le_bytes());
    o.extend_from_slice(&(rate * 2).to_le_bytes());
    o.extend_from_slice(&2u16.to_le_bytes());
    o.extend_from_slice(&16u16.to_le_bytes());
    o.extend_from_slice(b"data");
    o.extend_from_slice(&n.to_le_bytes());
    for v in x {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o
}

/// auf 8 kHz (gefensterter Sinc), Pegel auf ~70 %
fn auf_8k(x: &[f32], von: u32) -> Vec<i16> {
    let y: Vec<f64> = if von == RATE {
        x.iter().map(|v| *v as f64).collect()
    } else {
        let ratio = von as f64 / RATE as f64;
        let fc = 0.45 * RATE.min(von) as f64 / von as f64;
        let half = 24i64;
        let n_out = (x.len() as f64 / ratio) as usize;
        let pi = std::f64::consts::PI;
        (0..n_out)
            .map(|i| {
                let t = i as f64 * ratio;
                let c = t.floor() as i64;
                let mut sum = 0.0;
                for k in (c - half + 1)..=(c + half) {
                    if k < 0 || k as usize >= x.len() {
                        continue;
                    }
                    let d = t - k as f64;
                    let w = 0.5 + 0.5 * (pi * d / half as f64).cos();
                    let z = 2.0 * fc * d;
                    let s = if z.abs() < 1e-9 { 1.0 } else { (pi * z).sin() / (pi * z) };
                    sum += x[k as usize] as f64 * 2.0 * fc * s * w;
                }
                sum
            })
            .collect()
    };
    let spitze = y.iter().fold(0.0f64, |a, v| a.max(v.abs())).max(1.0);
    let f = 23000.0 / spitze;
    y.iter().map(|v| (v * f).clamp(-32768.0, 32767.0) as i16).collect()
}

/// 8 kHz -> 16 kHz (linear) für die Spracherkennung
fn auf_16k(x: &[i16]) -> Vec<i16> {
    let mut o = Vec::with_capacity(x.len() * 2);
    for i in 0..x.len() {
        let a = x[i] as i32;
        let b = *x.get(i + 1).unwrap_or(&x[i]) as i32;
        o.push(a as i16);
        o.push(((a + b) / 2) as i16);
    }
    o
}

fn rms(x: &[i16]) -> f64 {
    if x.is_empty() {
        return 0.0;
    }
    (x.iter().map(|v| (*v as f64) * (*v as f64)).sum::<f64>() / x.len() as f64).sqrt()
}

fn tts(cfg: &Cfg, text: &str) -> Result<Vec<i16>, String> {
    let mut s = UnixStream::connect(&cfg.tts_socket).map_err(|e| format!("tts: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(60))).ok();
    s.write_all(format!("{}\n", json!({"text": text, "speed": 1.0})).as_bytes()).map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(s).take(32 << 20).read_line(&mut line).map_err(|e| format!("tts: {e}"))?;
    let v: Value = serde_json::from_str(&line).map_err(|_| "tts: Antwort unlesbar".to_string())?;
    if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        return Err(format!("tts: {}", v.get("error").and_then(|x| x.as_str()).unwrap_or("?")));
    }
    let (x, rate) = wav_lesen(&b64_dec(v.get("wav_b64").and_then(|x| x.as_str()).unwrap_or(""))?)?;
    let mut o = auf_8k(&x, rate);
    o.extend(std::iter::repeat(0).take(RATE as usize / 8));
    Ok(o)
}

/// Markdown, Links, Emojis raus — was am Telefon nicht vorlesbar ist
fn sprechbar(s: &str) -> String {
    let mut o = String::new();
    for w in s.split_whitespace() {
        if w.starts_with("http://") || w.starts_with("https://") || w.starts_with("www.") {
            o.push_str(" Link ");
            continue;
        }
        let w: String = w
            .chars()
            .filter(|c| !matches!(c, '*' | '#' | '_' | '`' | '|' | '>' | '[' | ']' | '~'))
            .filter(|c| (*c as u32) < 0x2190 || ('\u{00C0}'..='\u{024F}').contains(c))
            .collect();
        if !w.is_empty() {
            o.push(' ');
            o.push_str(&w);
        }
    }
    o.trim().to_string()
}

/// fertige Sätze abtrennen; Rest bleibt im Puffer
fn saetze(buf: &mut String, ende: bool) -> Vec<String> {
    let mut out = Vec::new();
    loop {
        let mut cut = None;
        let ch: Vec<(usize, char)> = buf.char_indices().collect();
        for (k, (i, c)) in ch.iter().enumerate() {
            let next = ch.get(k + 1).map(|x| x.1);
            let satzende = matches!(c, '.' | '!' | '?' | ':' | ';') && next.map(|n| n.is_whitespace()).unwrap_or(false);
            if (*c == '\n' || satzende) && *i >= 12 {
                cut = Some(i + c.len_utf8());
                break;
            }
        }
        match cut {
            Some(p) => {
                let s: String = buf.drain(..p).collect();
                if !s.trim().is_empty() {
                    out.push(s.trim().to_string());
                }
            }
            None => break,
        }
    }
    if ende && !buf.trim().is_empty() {
        out.push(buf.trim().to_string());
        buf.clear();
    }
    out
}

// --- HTTP (minimal, nur Loopback) -----------------------------------------------------------------
struct Antwort {
    status: u16,
    chunked: bool,
    r: BufReader<TcpStream>,
    rest: usize,
    fertig: bool,
}

impl Read for Antwort {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.chunked {
            return self.r.read(buf);
        }
        if self.fertig {
            return Ok(0);
        }
        if self.rest == 0 {
            let mut line = String::new();
            self.r.read_line(&mut line)?;
            if line.trim().is_empty() {
                line.clear();
                self.r.read_line(&mut line)?;
            }
            let n = usize::from_str_radix(line.trim().split(';').next().unwrap_or("0"), 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk"))?;
            if n == 0 {
                self.fertig = true;
                return Ok(0);
            }
            self.rest = n;
        }
        let k = buf.len().min(self.rest);
        let n = self.r.read(&mut buf[..k])?;
        self.rest -= n;
        Ok(n)
    }
}

fn http_post(addr: &str, pfad: &str, token: &str, body: &[u8], accept: &str, timeout: u64) -> Result<Antwort, String> {
    let mut s = TcpStream::connect(addr).map_err(|e| format!("{addr}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(timeout))).ok();
    s.set_write_timeout(Some(Duration::from_secs(20))).ok();
    let kopf = format!(
        "POST {pfad} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\n\
         Accept: {accept}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(kopf.as_bytes()).and_then(|_| s.write_all(body)).map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).map_err(|e| e.to_string())?;
    let status = line.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
    let mut chunked = false;
    loop {
        line.clear();
        if r.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let l = line.to_ascii_lowercase();
        if l.trim().is_empty() {
            break;
        }
        if l.starts_with("transfer-encoding:") && l.contains("chunked") {
            chunked = true;
        }
    }
    Ok(Antwort { status, chunked, r, rest: 0, fertig: false })
}

fn stt(cfg: &Cfg, pcm: &[i16]) -> Result<String, String> {
    let token = lies_geheim(&cfg.stt_token_file).ok_or("kein STT-Token")?;
    let body = json!({"model": cfg.stt_model, "language": "de",
                      "audio_b64": b64_enc(&wav_schreiben(&auf_16k(pcm), 16000))});
    let mut letzte = String::new();
    for _ in 0..2 {
        let mut a = http_post(&cfg.stt, "/v1/audio/transcriptions", &token, body.to_string().as_bytes(), "application/json", 60)?;
        let mut d = Vec::new();
        let _ = a.by_ref().take(2_000_000).read_to_end(&mut d);
        if a.status == 200 {
            let v: Value = serde_json::from_slice(&d).map_err(|_| "stt: Antwort unlesbar".to_string())?;
            return Ok(v.get("text").and_then(|x| x.as_str()).unwrap_or("").trim().to_string());
        }
        letzte = format!("stt: HTTP {}", a.status);
        if !(a.status == 429 || a.status >= 500) {
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }
    Err(letzte)
}

enum HEv {
    Text(String),
    Werkzeug,
    Fehler(String),
    Fertig,
}

fn hermes_stream(cfg: Cfg, msgs: Value, tx: Sender<HEv>) {
    let key = match lies_geheim(&cfg.hermes_key_file) {
        Some(k) => k,
        None => {
            let _ = tx.send(HEv::Fehler("kein Hermes-Schlüssel".into()));
            return;
        }
    };
    let body = json!({"model": "telefon", "stream": true, "messages": msgs});
    let a = match http_post(&cfg.hermes, "/v1/chat/completions", &key, body.to_string().as_bytes(), "text/event-stream", cfg.hermes_timeout_s) {
        Ok(a) => a,
        Err(e) => {
            let _ = tx.send(HEv::Fehler(e));
            return;
        }
    };
    if a.status != 200 {
        let _ = tx.send(HEv::Fehler(format!("Hermes HTTP {}", a.status)));
        return;
    }
    let mut ev = String::new();
    for line in BufReader::new(a).lines() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                let _ = tx.send(HEv::Fehler(format!("Hermes: {e}")));
                return;
            }
        };
        let line = line.trim();
        if let Some(e) = line.strip_prefix("event:") {
            ev = e.trim().to_string();
            continue;
        }
        let Some(p) = line.strip_prefix("data:") else {
            if line.is_empty() {
                ev.clear();
            }
            continue;
        };
        let p = p.trim();
        if p == "[DONE]" {
            break;
        }
        let Ok(o) = serde_json::from_str::<Value>(p) else { continue };
        if ev.contains("tool") {
            let _ = tx.send(HEv::Werkzeug);
            continue;
        }
        if !ev.is_empty() {
            continue;
        }
        if let Some(e) = o.get("error") {
            let _ = tx.send(HEv::Fehler(format!("Hermes: {}", e.to_string().chars().take(120).collect::<String>())));
            return;
        }
        if let Some(t) = o.pointer("/choices/0/delta/content").and_then(|x| x.as_str()) {
            if !t.is_empty() && tx.send(HEv::Text(t.to_string())).is_err() {
                return;
            }
        }
    }
    let _ = tx.send(HEv::Fertig);
}

// --- PIN ------------------------------------------------------------------------------------------
fn hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn pin_pruefen(cfg: &Cfg, pin: &str) -> Result<bool, String> {
    let z = fs::read_to_string(&cfg.pin_file).map_err(|_| "keine PIN eingerichtet".to_string())?;
    let t: Vec<&str> = z.trim().split('$').collect();
    if t.len() != 4 || t[0] != "pbkdf2_sha256" {
        return Err("PIN-Datei ungültig".into());
    }
    let iter: u32 = t[1].parse().map_err(|_| "PIN-Datei ungültig".to_string())?;
    let salz = hex(t[2]).ok_or("PIN-Datei ungültig")?;
    let soll = hex(t[3]).ok_or("PIN-Datei ungültig")?;
    let mut ist = vec![0u8; soll.len()];
    pbkdf2_hmac::<Sha256>(pin.as_bytes(), &salz, iter, &mut ist);
    Ok(ist.iter().zip(&soll).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0 && ist.len() == soll.len())
}

/// Fehlversuche: 5 in 24 h oder 10 in 30 Tagen -> gesperrt (bis root die Datei löscht oder die Zeit abläuft)
fn pin_status(cfg: &Cfg) -> (Vec<u64>, bool) {
    let p = format!("{}/pin-fehler.json", cfg.state_dir);
    let n = jetzt();
    let v: Vec<u64> = fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<u64>>(&s).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|t| n.saturating_sub(*t) < 30 * 86400)
        .collect();
    let kurz = v.iter().filter(|t| n - **t < 86400).count();
    let gesperrt = kurz >= 5 || v.len() >= 10;
    (v, gesperrt)
}

fn pin_fehler_merken(cfg: &Cfg) -> bool {
    let (mut v, _) = pin_status(cfg);
    v.push(jetzt());
    let _ = fs::write(format!("{}/pin-fehler.json", cfg.state_dir), serde_json::to_string(&v).unwrap_or_default());
    pin_status(cfg).1
}

// --- Gespräch -------------------------------------------------------------------------------------
enum Ein {
    Audio(Vec<i16>),
    Taste(char),
    Ende,
}

fn rahmen(s: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 3];
    s.read_exact(&mut h)?;
    let mut d = vec![0u8; u16::from_be_bytes([h[1], h[2]]) as usize];
    s.read_exact(&mut d)?;
    Ok((h[0], d))
}

struct Spieler {
    q: Mutex<VecDeque<i16>>,
    zu: AtomicBool,
}

impl Spieler {
    fn spielen(&self, x: &[i16]) {
        m(&self.q).extend(x.iter().copied());
    }
    fn stopp(&self) {
        m(&self.q).clear();
    }
    fn spricht(&self) -> bool {
        !m(&self.q).is_empty()
    }
    /// warten, bis alles abgespielt ist (oder Verbindung weg)
    fn leeren(&self) {
        while self.spricht() && !self.zu.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn schreiber(mut s: TcpStream, sp: Arc<Spieler>) {
    let t0 = Instant::now();
    let mut buf = Vec::with_capacity(3 + FRAME * 2);
    let mut i: u64 = 0;
    while !sp.zu.load(Ordering::Relaxed) {
        buf.clear();
        buf.extend_from_slice(&[0x10, 0x01, 0x40]); // 320 Bytes
        {
            let mut q = m(&sp.q);
            for _ in 0..FRAME {
                buf.extend_from_slice(&q.pop_front().unwrap_or(0).to_le_bytes());
            }
        }
        if s.write_all(&buf).is_err() {
            sp.zu.store(true, Ordering::Relaxed);
            return;
        }
        i += 1;
        let soll = t0 + Duration::from_millis(20 * i);
        let n = Instant::now();
        if soll > n {
            thread::sleep(soll - n);
        }
    }
    let _ = s.write_all(&[0x00, 0x00, 0x00]);
}

struct Glob {
    cfg: Cfg,
    aktiv: AtomicUsize,
    pin_lock: Mutex<()>,
    tag: Mutex<(u64, u64, u64)>, // Tag, Anrufe, Sekunden
    phrasen: Mutex<HashMap<&'static str, Arc<Vec<i16>>>>,
}

const PHRASEN: &[(&str, &str)] = &[
    ("pin", "Hallo. Bitte die PIN eingeben und mit Raute bestätigen."),
    ("pin_falsch", "Die PIN ist falsch."),
    ("gesperrt", "Der Zugang ist gesperrt. Auf Wiederhören."),
    ("hallo", "Hallo, hier ist Hermes. Was kann ich für dich tun?"),
    ("moment", "Moment."),
    ("werkzeug", "Ich schaue kurz nach."),
    ("still", "Bist du noch da?"),
    ("tschuess", "Auf Wiederhören."),
    ("fehler", "Hermes antwortet gerade nicht. Versuch es bitte später noch einmal."),
    ("limit", "Das Telefon-Limit für heute ist erreicht. Auf Wiederhören."),
    ("besetzt", "Es läuft schon ein Gespräch. Auf Wiederhören."),
    ("nicht_verstanden", "Das habe ich nicht verstanden."),
    ("weiter", "Schön, dass du dran bist. Was möchtest du wissen?"),
];

fn phrase(g: &Glob, name: &'static str) -> Arc<Vec<i16>> {
    if let Some(p) = m(&g.phrasen).get(name) {
        return p.clone();
    }
    let text = PHRASEN.iter().find(|(n, _)| *n == name).map(|(_, t)| *t).unwrap_or("");
    match tts(&g.cfg, text) {
        Ok(a) => {
            let a = Arc::new(a);
            m(&g.phrasen).insert(name, a.clone());
            a
        }
        Err(e) => {
            log("tts_fehler", json!({"phrase": name, "fehler": e}));
            Arc::new(vec![0; 800])
        }
    }
}

fn tag_ok(g: &Glob) -> bool {
    let heute = jetzt() / 86400;
    let mut t = m(&g.tag);
    if t.0 != heute {
        *t = (heute, 0, 0);
    }
    t.1 < g.cfg.max_anrufe_tag && t.2 < g.cfg.max_minuten_tag * 60
}

fn tag_buchen(g: &Glob, anrufe: u64, sek: u64) {
    let heute = jetzt() / 86400;
    let mut t = m(&g.tag);
    if t.0 != heute {
        *t = (heute, 0, 0);
    }
    t.1 += anrufe;
    t.2 += sek;
    let _ = fs::write(format!("{}/tag.json", g.cfg.state_dir), json!({"tag": t.0, "anrufe": t.1, "sekunden": t.2}).to_string());
}

fn tag_rest_s(g: &Glob) -> u64 {
    let t = m(&g.tag);
    (g.cfg.max_minuten_tag * 60).saturating_sub(t.2)
}

/// Ziffern bis # (oder Zeitüberschreitung); None = aufgelegt
fn ziffern(rx: &Receiver<Ein>, erste_s: u64, weitere_s: u64) -> Option<String> {
    let mut z = String::new();
    let mut frist = Instant::now() + Duration::from_secs(erste_s);
    loop {
        let rest = frist.saturating_duration_since(Instant::now());
        if rest.is_zero() {
            return Some(z);
        }
        match rx.recv_timeout(rest) {
            Ok(Ein::Taste('#')) => return Some(z),
            Ok(Ein::Taste('*')) => z.clear(),
            Ok(Ein::Taste(c)) if c.is_ascii_digit() && z.len() < 16 => {
                z.push(c);
                frist = Instant::now() + Duration::from_secs(weitere_s);
            }
            Ok(Ein::Taste(_)) | Ok(Ein::Audio(_)) => {}
            Ok(Ein::Ende) | Err(RecvTimeoutError::Disconnected) => return None,
            Err(RecvTimeoutError::Timeout) => return Some(z),
        }
    }
}

struct Lauf {
    abbruch: Arc<AtomicBool>,
    fertig: Arc<AtomicBool>,
}

#[allow(clippy::too_many_arguments)]
fn antworten(
    cfg: Cfg,
    g: Arc<Glob>,
    sp: Arc<Spieler>,
    pcm: Vec<i16>,
    verlauf: Arc<Mutex<Vec<(String, String)>>>,
    letzte: Arc<Mutex<Vec<i16>>>,
    abbruch: Arc<AtomicBool>,
    zaehler: Arc<AtomicUsize>,
) {
    let t0 = Instant::now();
    let frage = match stt(&cfg, &pcm) {
        Ok(t) => t,
        Err(e) => {
            log("stt_fehler", json!({"fehler": e}));
            if !abbruch.load(Ordering::Relaxed) {
                sp.spielen(&phrase(&g, "nicht_verstanden"));
            }
            return;
        }
    };
    let t_stt = t0.elapsed().as_secs_f32();
    if frage.chars().filter(|c| c.is_alphanumeric()).count() < 2 || abbruch.load(Ordering::Relaxed) {
        return;
    }
    zaehler.fetch_add(1, Ordering::Relaxed);
    let mut msgs = vec![json!({"role": "system", "content": cfg.system})];
    for (f, a) in m(&verlauf).iter() {
        msgs.push(json!({"role": "user", "content": f}));
        msgs.push(json!({"role": "assistant", "content": a}));
    }
    msgs.push(json!({"role": "user", "content": frage}));
    let (tx, rx) = channel();
    {
        let cfg = cfg.clone();
        thread::spawn(move || hermes_stream(cfg, Value::Array(msgs), tx));
    }
    let (mut ganz, mut puf) = (String::new(), String::new());
    let mut gesprochen = false;
    let mut fueller = false;
    let mut audio_alles: Vec<i16> = Vec::new();
    let mut t_erst: Option<f32> = None;
    loop {
        if abbruch.load(Ordering::Relaxed) || sp.zu.load(Ordering::Relaxed) {
            log("antwort_abgebrochen", json!({}));
            return;
        }
        let ev = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(e) => e,
            Err(RecvTimeoutError::Timeout) => {
                if !gesprochen && !fueller && t0.elapsed() > Duration::from_millis(2500) + Duration::from_secs_f32(t_stt) {
                    fueller = true;
                    sp.spielen(&phrase(&g, "moment"));
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => HEv::Fertig,
        };
        let (neu, ende) = match ev {
            HEv::Text(t) => {
                ganz.push_str(&t);
                puf.push_str(&t);
                (saetze(&mut puf, false), false)
            }
            HEv::Werkzeug => {
                if !gesprochen && !fueller {
                    fueller = true;
                    sp.spielen(&phrase(&g, "werkzeug"));
                }
                continue;
            }
            HEv::Fehler(e) => {
                log("hermes_fehler", json!({"fehler": e}));
                if !gesprochen {
                    sp.spielen(&phrase(&g, "fehler"));
                }
                break;
            }
            HEv::Fertig => (saetze(&mut puf, true), true),
        };
        for s in neu {
            let s = sprechbar(&s);
            if s.is_empty() || abbruch.load(Ordering::Relaxed) {
                continue;
            }
            match tts(&cfg, &s) {
                Ok(a) => {
                    if abbruch.load(Ordering::Relaxed) {
                        return;
                    }
                    t_erst.get_or_insert(t0.elapsed().as_secs_f32());
                    sp.spielen(&a);
                    audio_alles.extend_from_slice(&a);
                    gesprochen = true;
                }
                Err(e) => log("tts_fehler", json!({"fehler": e})),
            }
        }
        if ende {
            break;
        }
    }
    if !ganz.trim().is_empty() {
        let mut v = m(&verlauf);
        v.push((frage, ganz.trim().to_string()));
        let n = v.len();
        if n > cfg.verlauf {
            v.drain(..n - cfg.verlauf);
        }
        *m(&letzte) = audio_alles;
    }
    log("turn", json!({"stt_s": t_stt, "erster_satz_s": t_erst, "gesamt_s": t0.elapsed().as_secs_f32()}));
}

/// 1.1.0: Anruf von Hermes? Die UUID verweist auf eine von root abgelegte Datei mit dem Grund (einmal gültig).
fn rueckruf(cfg: &Cfg, id: &[u8]) -> Option<String> {
    let h: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let u = format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]);
    let p = format!("{}/{u}.json", cfg.anruf_dir);
    let t = fs::read_to_string(&p).ok()?;
    let _ = fs::remove_file(&p);
    let v: Value = serde_json::from_str(&t).ok()?;
    if jetzt().saturating_sub(v["ts"].as_u64().unwrap_or(0)) > 1800 {
        return None;
    }
    let g = sprechbar(v["grund"].as_str().unwrap_or(""));
    let g: String = g.chars().take(300).collect();
    if g.trim().is_empty() { None } else { Some(g) }
}

fn gespraech(g: Arc<Glob>, s: TcpStream, id: &[u8]) {
    let mut cfg = g.cfg.clone();
    let rueck = rueckruf(&cfg, id);
    let t0 = Instant::now();
    s.set_nodelay(true).ok();
    s.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let sp = Arc::new(Spieler { q: Mutex::new(VecDeque::new()), zu: AtomicBool::new(false) });
    let (tx, rx) = channel();
    {
        let mut r = match s.try_clone() {
            Ok(r) => r,
            Err(_) => return,
        };
        let sp = sp.clone();
        thread::spawn(move || {
            loop {
                match rahmen(&mut r) {
                    Ok((0x10, d)) => {
                        let x: Vec<i16> = d.chunks_exact(2).map(|b| i16::from_le_bytes([b[0], b[1]])).collect();
                        if tx.send(Ein::Audio(x)).is_err() {
                            return;
                        }
                    }
                    Ok((0x03, d)) if !d.is_empty() => {
                        let _ = tx.send(Ein::Taste(d[0] as char));
                    }
                    Ok((0x01, _)) | Ok((0x03, _)) => {}
                    _ => {
                        sp.zu.store(true, Ordering::Relaxed);
                        let _ = tx.send(Ein::Ende);
                        return;
                    }
                }
            }
        });
    }
    {
        let w = match s.try_clone() {
            Ok(w) => w,
            Err(_) => return,
        };
        let sp = sp.clone();
        thread::spawn(move || schreiber(w, sp));
    }
    let ende = |sp: &Arc<Spieler>, p: Option<&'static str>| {
        if let Some(p) = p {
            sp.spielen(&phrase(&g, p));
        }
        sp.leeren();
        thread::sleep(Duration::from_millis(200));
        sp.zu.store(true, Ordering::Relaxed);
    };

    // Besetzt / Tageslimit
    if g.aktiv.fetch_add(1, Ordering::SeqCst) >= cfg.max_gleichzeitig {
        g.aktiv.fetch_sub(1, Ordering::SeqCst);
        log("anruf_ende", json!({"ergebnis": "besetzt"}));
        ende(&sp, Some("besetzt"));
        return;
    }
    struct Frei<'a>(&'a AtomicUsize);
    impl Drop for Frei<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let _frei = Frei(&g.aktiv);
    if !tag_ok(&g) {
        log("anruf_ende", json!({"ergebnis": "limit"}));
        ende(&sp, Some("limit"));
        return;
    }
    tag_buchen(&g, 1, 0);
    log("anruf_start", json!({"rueckruf": rueck.is_some()}));
    let mut ansage_s = 0u64;
    if let Some(grund) = &rueck {
        let t = format!(
            "Hallo, hier ist Hermes. {grund} Wenn du weitersprechen möchtest, gib bitte die PIN ein und bestätige mit Raute. Sonst kannst du einfach auflegen."
        );
        let a = tts(&cfg, &t).unwrap_or_else(|e| {
            log("tts_fehler", json!({"phrase": "rueckruf", "fehler": e}));
            phrase(&g, "pin").to_vec()
        });
        ansage_s = a.len() as u64 / RATE as u64;
        sp.spielen(&a);
    }

    // PIN
    let mut pin_fehler = 0u32;
    let mut angemeldet = false;
    let mut ergebnis = "abbruch";
    for versuch in 0..cfg.pin_versuche {
        if versuch > 0 || rueck.is_none() {
            sp.spielen(&phrase(&g, if versuch == 0 { "pin" } else { "pin_falsch" }));
        }
        let erste = if versuch == 0 { 15 + ansage_s } else { 15 };
        let Some(z) = ziffern(&rx, erste, 6) else { break };
        let _l = m(&g.pin_lock);
        if pin_status(&cfg).1 {
            ergebnis = "gesperrt";
            break;
        }
        if z.is_empty() {
            ergebnis = "keine_eingabe";
            if rueck.is_some() {
                break; // Anruf von Hermes: ohne PIN war es nur die Ansage
            }
            continue;
        }
        match pin_pruefen(&cfg, &z) {
            Ok(true) => {
                angemeldet = true;
                break;
            }
            Ok(false) => {
                pin_fehler += 1;
                ergebnis = "pin_falsch";
                if pin_fehler_merken(&cfg) {
                    ergebnis = "gesperrt";
                    notify(&cfg, "🔒 Hermes-Telefon gesperrt (zu viele falsche PINs). Entsperren: sudo privatius-telefon entsperren", "alarm");
                    break;
                }
            }
            Err(e) => {
                log("pin_fehler", json!({"fehler": e}));
                ergebnis = "pin_fehlt";
                break;
            }
        }
    }
    if pin_fehler > 0 && !angemeldet {
        notify(&cfg, &format!("⚠️ Anruf bei Hermes mit {pin_fehler} falschen PIN-Eingaben ({ergebnis})."), "warn");
    }
    if !angemeldet {
        if rueck.is_some() && pin_fehler == 0 {
            notify(&cfg, &format!("📞 Anruf von Hermes: Ansage gehört, ohne PIN beendet ({ergebnis})."), "info");
        }
        log("anruf_ende", json!({"ergebnis": ergebnis, "pin_fehler": pin_fehler, "sekunden": t0.elapsed().as_secs()}));
        ende(&sp, Some(if ergebnis == "gesperrt" { "gesperrt" } else { "tschuess" }));
        tag_buchen(&g, 0, t0.elapsed().as_secs());
        return;
    }

    // Gespräch
    if let Some(grund) = &rueck {
        cfg.system.push_str(&format!(
            " Du hast deinen Besitzer gerade selbst angerufen; den Grund hast du schon vorgelesen: \"{grund}\". \
             Er hat die PIN eingegeben und spricht jetzt mit dir. Geh auf seine Fragen dazu ein."
        ));
        sp.spielen(&phrase(&g, "weiter"));
    } else {
        sp.spielen(&phrase(&g, "hallo"));
    }
    let verlauf: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let letzte: Arc<Mutex<Vec<i16>>> = Arc::new(Mutex::new(Vec::new()));
    let fragen = Arc::new(AtomicUsize::new(0));
    let mut lauf: Option<Lauf> = None;
    let mut rausch = 150.0f64;
    let (mut sprache, mut stimm_ms, mut still_ms) = (false, 0u64, 0u64);
    let mut vor: VecDeque<i16> = VecDeque::new();
    let mut aeusserung: Vec<i16> = Vec::new();
    let mut zuletzt = Instant::now();
    let mut nachgefragt = false;
    let rest_tag = tag_rest_s(&g);
    let max_s = cfg.max_anruf_s.min(rest_tag.max(60));
    ergebnis = "aufgelegt";
    loop {
        let beschaeftigt = sp.spricht() || lauf.as_ref().map(|l| !l.fertig.load(Ordering::Relaxed)).unwrap_or(false);
        if beschaeftigt {
            zuletzt = Instant::now();
        }
        if t0.elapsed().as_secs() > max_s {
            ergebnis = "zeitlimit";
            if let Some(l) = &lauf {
                l.abbruch.store(true, Ordering::Relaxed);
            }
            sp.stopp();
            ende(&sp, Some("limit"));
            break;
        }
        if !sprache && !beschaeftigt {
            let still = zuletzt.elapsed().as_secs();
            if still >= cfg.still_ende_s {
                ergebnis = "stille";
                ende(&sp, Some("tschuess"));
                break;
            }
            if still >= cfg.still_frage_s && !nachgefragt {
                nachgefragt = true;
                sp.spielen(&phrase(&g, "still"));
            }
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Ein::Audio(f)) => {
                let r = rms(&f);
                let spricht = sp.spricht();
                let schwelle = cfg.vad_min_rms.max(rausch * cfg.vad_faktor) * if spricht { cfg.barge_faktor } else { 1.0 };
                if !sprache {
                    vor.extend(f.iter().copied());
                    while vor.len() > (RATE as usize * 3) / 10 {
                        vor.pop_front();
                    }
                    if r > schwelle {
                        stimm_ms += 20;
                        let noetig = if beschaeftigt { cfg.barge_ms } else { cfg.vad_start_ms };
                        if stimm_ms >= noetig {
                            sprache = true;
                            still_ms = 0;
                            if beschaeftigt {
                                if let Some(l) = &lauf {
                                    l.abbruch.store(true, Ordering::Relaxed);
                                }
                                sp.stopp();
                                log("dazwischen", json!({}));
                            }
                            aeusserung = vor.drain(..).collect();
                        }
                    } else {
                        stimm_ms = 0;
                        if !spricht {
                            rausch = (rausch * 0.97 + r * 0.03).clamp(30.0, 3000.0);
                        }
                    }
                } else {
                    aeusserung.extend_from_slice(&f);
                    if r > schwelle * 0.6 {
                        still_ms = 0;
                    } else {
                        still_ms += 20;
                    }
                    let zu_lang = aeusserung.len() as u64 > cfg.vad_max_s * RATE as u64;
                    if still_ms >= cfg.vad_ende_ms || zu_lang {
                        sprache = false;
                        stimm_ms = 0;
                        zuletzt = Instant::now();
                        nachgefragt = false;
                        let dauer_ms = aeusserung.len() as u64 * 1000 / RATE as u64;
                        if dauer_ms.saturating_sub(still_ms) >= cfg.vad_min_ms {
                            if let Some(l) = &lauf {
                                l.abbruch.store(true, Ordering::Relaxed);
                            }
                            let ab = Arc::new(AtomicBool::new(false));
                            let fe = Arc::new(AtomicBool::new(false));
                            let (c, g2, sp2, v2, l2, ab2, fe2, z2) =
                                (cfg.clone(), g.clone(), sp.clone(), verlauf.clone(), letzte.clone(), ab.clone(), fe.clone(), fragen.clone());
                            let pcm = std::mem::take(&mut aeusserung);
                            thread::spawn(move || {
                                antworten(c, g2, sp2, pcm, v2, l2, ab2, z2);
                                fe2.store(true, Ordering::Relaxed);
                            });
                            lauf = Some(Lauf { abbruch: ab, fertig: fe });
                        } else {
                            aeusserung.clear();
                        }
                    }
                }
            }
            Ok(Ein::Taste('9')) => {
                if let Some(l) = &lauf {
                    l.abbruch.store(true, Ordering::Relaxed);
                }
                sp.stopp();
                ergebnis = "taste9";
                ende(&sp, Some("tschuess"));
                break;
            }
            Ok(Ein::Taste('#')) => {
                if let Some(l) = &lauf {
                    l.abbruch.store(true, Ordering::Relaxed);
                }
                sp.stopp();
            }
            Ok(Ein::Taste('0')) => {
                sp.stopp();
                let a = m(&letzte).clone();
                sp.spielen(&a);
            }
            Ok(Ein::Taste(_)) => {}
            Ok(Ein::Ende) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if sp.zu.load(Ordering::Relaxed) {
            break;
        }
    }
    if let Some(l) = &lauf {
        l.abbruch.store(true, Ordering::Relaxed);
    }
    sp.zu.store(true, Ordering::Relaxed);
    let sek = t0.elapsed().as_secs();
    tag_buchen(&g, 0, sek);
    let n = fragen.load(Ordering::Relaxed);
    log("anruf_ende", json!({"ergebnis": ergebnis, "sekunden": sek, "fragen": n}));
    notify(&cfg, &format!("📞 {}Gespräch mit Hermes beendet: {} min {} s, {} Fragen ({}).", if rueck.is_some() { "Rückruf-" } else { "" }, sek / 60, sek % 60, n, ergebnis), "info");
}

fn main() {
    // --version ist ein Operator-Flag der CLI (keine Fernangriffsfläche, keine Sicherheitsentscheidung)
    if std::env::args().nth(1).as_deref() == Some("--version") { // nosemgrep: args
        println!("sprachbruecke {VERSION}");
        return;
    }
    let cfg = cfg_laden();
    let tag = fs::read_to_string(format!("{}/tag.json", cfg.state_dir))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .map(|v| (v["tag"].as_u64().unwrap_or(0), v["anrufe"].as_u64().unwrap_or(0), v["sekunden"].as_u64().unwrap_or(0)))
        .unwrap_or((0, 0, 0));
    let g = Arc::new(Glob {
        cfg: cfg.clone(),
        aktiv: AtomicUsize::new(0),
        pin_lock: Mutex::new(()),
        tag: Mutex::new(tag),
        phrasen: Mutex::new(HashMap::new()),
    });
    {
        let g = g.clone();
        thread::spawn(move || {
            for (n, _) in PHRASEN {
                phrase(&g, *n);
            }
            log("phrasen_bereit", json!({}));
        });
    }
    let l = match TcpListener::bind(&cfg.listen) {
        Ok(l) => l,
        Err(e) => {
            log("listen_fehler", json!({"fehler": e.to_string()}));
            std::process::exit(1);
        }
    };
    log("start", json!({"version": VERSION, "pin": fs::metadata(&cfg.pin_file).is_ok()}));
    for c in l.incoming().flatten() {
        if !c.peer_addr().map(|a| a.ip().is_loopback()).unwrap_or(false) {
            continue;
        }
        let g = g.clone();
        thread::spawn(move || {
            let mut c = c;
            c.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let id = match rahmen(&mut c) {
                Ok((0x01, d)) if d.len() == 16 => d,
                _ => return,
            };
            c.set_read_timeout(None).ok();
            gespraech(g, c, &id);
        });
    }
}
