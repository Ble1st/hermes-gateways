#![recursion_limit = "512"]
//! voice-bridge — Telefon <-> Hermes. Asterisk (AudioSocket) <-> STT -> Hermes -> TTS.
//! Rust-Portierung von voice_bridge.py (v1.5.0). Kein Netz außer Loopback.
//! VAD-Motor: Energie-VAD mit adaptivem Rauschpegel (wie der Python-Fallback ohne
//! venv). Silero/Smart-Turn-ONNX sind nicht portiert — beide Konfigurationen
//! fallen auf das hier dokumentierte Verhalten zurück (Log: silero_aus/smart_turn_aus).
use base64::Engine;
use pcm::{pcm_rms, wav_to_pcm8k};
use pin::{flag_aktiv, dauer_text, pin_fail_record, pin_hashes, pin_ok, pin_state, tag_add, tag_start, Cfg};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

mod pcm;
mod pin;
mod text;

const RATE: f64 = 8000.0;
const FRAME: usize = 320;
const FRAME_S: f64 = 0.02;
const T_HANGUP: u8 = 0x00;
const T_UUID: u8 = 0x01;
const T_DTMF: u8 = 0x03;
const T_AUDIO: u8 = 0x10;
const T_ERROR: u8 = 0xFF;

pub fn now_ts() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn mono() -> f64 {
    now_ts()
}

pub fn log(msg: &str, kw: &[(&str, String)]) {
    let extra: String = kw.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(" ");
    eprintln!("{}", format!("{} {}", msg, extra).trim_end());
}

fn defaults() -> Value {
    json!({
        "listen_host": "127.0.0.1", "listen_port": 9092,
        "hermes_host": "127.0.0.1", "hermes_port": 8642, "hermes_model": "telefon", "hermes_timeout": 90,
        "tts_sock": "/run/piper-tts/tts.sock", "tts_backend": "piper", "tts_voice": "", "tts_speed": 1.0,
        "wait_music": "", "wait_music_s": 3.0, "phrase_cache_dir": "/var/lib/voice-bridge/phrases",
        "stt_sock": "/run/voxtral-stt/stt.sock", "stt_language": "de",
        "max_calls": 2, "max_call_seconds": 1800, "idle_prompt_s": 45, "idle_hangup_s": 75, "history_turns": 8,
        "think_filler_s": 2.5, "notify": "/usr/local/bin/notify", "call_note": true,
        "vad_start_ms": 120, "vad_end_ms": 650, "vad_spec_ms": 300, "vad_min_speech_ms": 250,
        "vad_max_utt_s": 30, "vad_min_rms": 250, "vad_factor": 3.0, "vad_engine": "silero",
        "silero_model": "/opt/privatius/voice-bridge/silero_vad.onnx",
        "silero_start": 0.5, "silero_cont": 0.35, "barge_ms": 160, "barge_factor": 1.6, "barge_think_ms": 700,
        "smart_turn_model": "", "smart_turn_threshold": 0.5, "smart_turn_min_silence_ms": 250,
        "smart_turn_max_silence_ms": 1500,
        "pin_required": true, "pin_file": "/etc/privatius/voice-bridge-pin",
        "pin_test_file": "/run/voice-bridge-test/pin", "pin_test_max_age": 900,
        "pin_state": "/var/lib/voice-bridge/pin-state.json", "pin_tries": 3, "pin_lock_fails": 5,
        "pin_lock_window": 86400, "pin_lock_fails_long": 10, "pin_lock_window_long": 2592000,
        "pin_min_len": 4, "pin_first_timeout": 15, "pin_digit_timeout": 6,
        "pin_signal_code": false, "pin_signal_code_len": 6, "pin_signal_code_ttl": 120,
        "notaus_file": "/etc/privatius/llmproxy.disabled", "ruhe_file": "/etc/privatius/hermes-ruhemodus",
        "max_calls_per_day": 20, "max_minutes_per_day": 120, "tag_file": "",
        "dtmf": {
            "1": "Gib mir eine kurze Lage: das Wichtigste von heute in höchstens drei Sätzen.",
            "2": "Welche Termine habe ich heute und morgen?",
            "3": "Wie wird das Wetter heute hier?",
        },
        "phrases": {
            "hello": "Hallo, hier ist Hermes. Was kann ich für dich tun?",
            "think": "Hm, einen Moment.", "tool": "Ich schau kurz nach.",
            "sorry": "Entschuldige, da ist etwas schiefgegangen. Versuch es bitte noch einmal.",
            "unclear": "Das habe ich akustisch nicht verstanden. Sag es bitte noch einmal.",
            "idle": "Bist du noch da?", "bye": "Tschüss, bis bald.",
            "busy": "Hermes telefoniert gerade schon. Bitte versuch es gleich noch einmal.",
            "sent": "Ich habe dir die Antwort per Signal geschickt.",
            "nothing": "Es gibt noch keine Antwort zum Wiederholen.", "cancel": "Okay, abgebrochen.",
            "pin": "Bitte gib deine PIN ein und drück dann die Raute.",
            "pin_wrong": "Die PIN stimmt nicht. Bitte noch einmal.", "pin_fail": "Leider falsch. Auf Wiederhören.",
            "locked": "Der Telefonzugang ist gesperrt. Auf Wiederhören.",
            "nopin": "Der Telefonzugang ist noch nicht eingerichtet. Auf Wiederhören.",
            "code": "Ich habe dir einen Code per Signal geschickt. Bitte gib ihn ein und drück dann die Raute.",
            "code_wrong": "Der Code stimmt nicht. Bitte noch einmal.",
            "code_expired": "Der Code ist abgelaufen. Auf Wiederhören.",
            "code_error": "Ich kann dir gerade keinen Code schicken, deshalb ist keine Anmeldung möglich. Auf Wiederhören.",
            "notaus": "Hermes ist gerade per Notaus gesperrt. Aufheben kannst du ihn per Signal mit Schrägstrich an. Auf Wiederhören.",
            "ruhe": "Ruhemodus ist an, ich kann nur Auskünfte geben.",
            "limit": "Das Tageslimit fürs Telefon ist erreicht. Morgen geht es wieder. Auf Wiederhören.",
            "limit_end": "Das Tageslimit fürs Telefon ist jetzt erreicht, ich beende das Gespräch. Tschüss.",
            "stoerung": "Der Telefonzugang ist gerade gestört. Auf Wiederhören."
        },
        "system_prompt": "Du führst gerade ein Telefongespräch mit deinem Besitzer. Alles, was du schreibst, wird vorgelesen. Antworte auf Deutsch, kurz und natürlich gesprochen: meist ein bis drei kurze Sätze. Keine Listen, keine Aufzählungszeichen, kein Markdown, keine Emojis, keine Links. Schreibe Zahlen, Uhrzeiten und Einheiten so, dass man sie gut vorlesen kann. Nutze Werkzeuge ohne lange Ankündigung. Wenn eine Frage akustisch unklar wirkt, frag kurz nach. Wichtig zu Werkzeugen: Rufe nur Werkzeuge auf, die dir direkt angeboten werden. Kalender, Wetter, Web und Ähnliches erreichst du über tool_search (Werkzeug finden) und danach tool_call (Werkzeug ausführen); rufe solche Werkzeugnamen nie direkt auf.",
    })
}

fn load_config() -> Value {
    let mut cfg = defaults();
    let path = std::env::var("VOICE_BRIDGE_CONFIG").unwrap_or_else(|_| "/etc/privatius/voice-bridge.json".into());
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(user) = serde_json::from_str::<Value>(&raw) {
            if let (Value::Object(base), Value::Object(over)) = (&mut cfg, &user) {
                for (k, v) in over {
                    if k == "config_path" {
                        continue;
                    }
                    if let Some(Value::Object(b)) = base.get_mut(k) {
                        if let Value::Object(vo) = v {
                            for (k2, v2) in vo {
                                b.insert(k2.clone(), v2.clone());
                            }
                            continue;
                        }
                    }
                    base.insert(k.clone(), v.clone());
                }
            }
        }
    }
    check_config(&mut cfg);
    cfg
}

fn num_ok(v: Option<&Value>, lo: f64, hi: f64, integer: bool) -> bool {
    match v {
        Some(Value::Number(n)) => {
            if integer && !n.is_u64() && !n.is_i64() {
                return false;
            }
            n.as_f64().map(|x| x.is_finite() && lo <= x && x <= hi).unwrap_or(false)
        }
        _ => false,
    }
}

fn check_config(cfg: &mut Value) {
    let d = defaults();
    let mut bad: Vec<(&str, Value)> = Vec::new();
    match cfg.get("pin_signal_code") {
        Some(Value::Bool(_)) => {}
        Some(Value::Number(n)) if n.as_i64() == Some(0) || n.as_i64() == Some(1) => {
            log("config_ungueltig", &[("key", "pin_signal_code".into()), ("nutze", "true/false".into())]);
            bad.push(("pin_signal_code", json!(n.as_i64().unwrap_or(1) == 1)));
        }
        _ => {
            log("config_ungueltig", &[("key", "pin_signal_code".into()), ("nutze", "an".into())]);
            bad.push(("pin_signal_code", json!(true)));
        }
    }
    if !num_ok(cfg.get("pin_signal_code_len"), 4.0, 10.0, true) {
        bad.push(("pin_signal_code_len", d.get("pin_signal_code_len").cloned().unwrap()));
    }
    if !num_ok(cfg.get("pin_signal_code_ttl"), 30.0, 600.0, false) {
        bad.push(("pin_signal_code_ttl", d.get("pin_signal_code_ttl").cloned().unwrap()));
    }
    for k in ["notaus_file", "ruhe_file"] {
        let ok = cfg.get(k).and_then(|v| v.as_str()).map(|s| s.starts_with('/') && !s.contains('\0')).unwrap_or(false);
        if !ok {
            bad.push((k, d.get(k).cloned().unwrap()));
        }
    }
    let tag_ok = cfg.get("tag_file").and_then(|v| v.as_str())
        .map(|s| s.is_empty() || (s.starts_with('/') && !s.contains('\0'))).unwrap_or(false);
    if !tag_ok {
        bad.push(("tag_file", d.get("tag_file").cloned().unwrap()));
    }
    if !num_ok(cfg.get("max_calls_per_day"), 1.0, 10000.0, true) {
        bad.push(("max_calls_per_day", d.get("max_calls_per_day").cloned().unwrap()));
    }
    if !num_ok(cfg.get("max_minutes_per_day"), 1.0, 1440.0, false) {
        bad.push(("max_minutes_per_day", d.get("max_minutes_per_day").cloned().unwrap()));
    }
    for (k, v) in bad {
        log("config_ungueltig", &[("key", k.into()), ("nutze", "standard".into())]);
        if let Some(o) = cfg.as_object_mut() {
            o.insert(k.to_string(), v);
        }
    }
    if let Some(ph) = cfg.get("phrases").and_then(|v| v.as_object()).cloned() {
        let mut cleaned = ph.clone();
        for (k, t) in &ph {
            let ok = t.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false);
            if !ok {
                log("config_ungueltig", &[("key", format!("phrases.{}", k)), ("nutze", "standard".into())]);
                match d.get("phrases").and_then(|p| p.get(k)).cloned() {
                    Some(v) => { cleaned.insert(k.clone(), v); }
                    None => { cleaned.remove(k); }
                }
            }
        }
        cfg["phrases"] = Value::Object(cleaned);
    }
}

// ---------------------------------------------------------------- Dienste

async fn unix_json(path: &str, req: Value, timeout: f64) -> Result<Value, String> {
    let mut s = tokio::net::UnixStream::connect(path).await.map_err(|e| e.to_string())?;
    s.write_all(serde_json::to_vec(&req).as_deref().unwrap_or(b"{}")).await.map_err(|e| e.to_string())?;
    s.write_all(b"\n").await.map_err(|e| e.to_string())?;
    let line = tokio::time::timeout(Duration::from_secs_f64(timeout), async {
        let mut line = Vec::new();
        let mut b = [0u8; 8192];
        loop {
            match s.read(&mut b).await {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(p) = b[..n].iter().position(|c| *c == b'\n') {
                        line.extend_from_slice(&b[..p]);
                        break;
                    }
                    line.extend_from_slice(&b[..n]);
                }
                Err(_) => break,
            }
            if line.len() > 32 * 1024 * 1024 {
                break;
            }
        }
        line
    }).await.map_err(|_| "timeout".to_string())?;
    Ok(serde_json::from_slice(&line).unwrap_or(json!({})))
}

async fn tts(cfg: &Value, text: &str) -> Result<Vec<u8>, String> {
    let speed = cfg.get("tts_speed").and_then(|v| v.as_f64()).unwrap_or(1.0);
    let sock = cfg.get("tts_sock").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let backend = cfg.get("tts_backend").and_then(|v| v.as_str()).unwrap_or("piper").to_string();
    let b64 = base64::engine::general_purpose::STANDARD;
    let pcm = if backend == "mistral" {
        let j = unix_json(&sock, json!({"op": "speech", "text": text, "format": "wav",
            "voice": cfg.get("tts_voice").and_then(|v| v.as_str()).unwrap_or("")}), 90.0).await?;
        if !j.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Err(format!("tts(mistral): {}", j.get("error").and_then(|v| v.as_str()).unwrap_or("?")));
        }
        let data = b64.decode(j.get("audio_b64").and_then(|v| v.as_str()).unwrap_or("")).map_err(|e| e.to_string())?;
        if data.starts_with(b"RIFF") { wav_to_pcm8k(&data)? } else { pcm::mp3_to_pcm8k(&data)? }
    } else {
        let j = unix_json(&sock, json!({"text": text, "format": "wav", "speed": speed}), 60.0).await?;
        if !j.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Err(format!("tts: {}", j.get("error").and_then(|v| v.as_str()).unwrap_or("?")));
        }
        wav_to_pcm8k(&b64.decode(j.get("audio_b64").and_then(|v| v.as_str()).unwrap_or("")).map_err(|e| e.to_string())?)?
    };
    if backend == "mistral" && (speed - 1.0).abs() > 0.01 {
        let (p, _) = pcm::pcm_ratecv(&pcm, 2, 1, (RATE * speed) as i64, RATE as i64, None);
        return Ok(p);
    }
    Ok(pcm)
}

async fn stt(cfg: &Value, pcm8k: &[u8]) -> Result<String, String> {
    let req = json!({"audio_b64": base64::engine::general_purpose::STANDARD.encode(pcm::pcm8k_to_wav16k(pcm8k)),
                     "filename": "anruf.wav", "language": cfg.get("stt_language").and_then(|v| v.as_str()).unwrap_or("de")});
    let sock = cfg.get("stt_sock").and_then(|v| v.as_str()).unwrap_or("").to_string();
    for attempt in 1..=2u32 {
        let j = unix_json(&sock, req.clone(), 60.0).await?;
        if j.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Ok(j.get("text").and_then(|v| v.as_str()).unwrap_or("").trim().to_string());
        }
        let err: String = j.get("error").map(|v| v.to_string()).unwrap_or_default();
        let err: String = err.chars().take(100).collect();
        if attempt == 1 && regex::Regex::new(r"\b(5\d\d|429)\b").unwrap().is_match(&err) {
            log("stt_wiederholung", &[("err", err)]);
            tokio::time::sleep(Duration::from_millis(300)).await;
            continue;
        }
        return Err(format!("stt: {}", err));
    }
    Err("stt: wiederholung".into())
}

/// SSE von Hermes -> ("text", str) | ("tool", name) | ("status", event). Minimaler HTTP/1.1-Client.
async fn hermes_stream(cfg: &Value, api_key: &str, messages: &Value, tx: mpsc::Sender<(String, String)>) -> Result<(), String> {
    let host = cfg.get("hermes_host").and_then(|v| v.as_str()).unwrap_or("127.0.0.1").to_string();
    let port = cfg.get("hermes_port").and_then(|v| v.as_u64()).unwrap_or(8642) as u16;
    let timeout = cfg.get("hermes_timeout").and_then(|v| v.as_f64()).unwrap_or(90.0);
    let mut s = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host.as_str(), port)))
        .await.map_err(|_| "Hermes nicht erreichbar".to_string())?.map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(&json!({
        "model": cfg.get("hermes_model").and_then(|v| v.as_str()).unwrap_or("telefon"),
        "stream": true, "messages": messages,
    })).unwrap_or_default();
    let req = format!("POST /v1/chat/completions HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", host, api_key, body.len());
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    s.write_all(&body).await.map_err(|e| e.to_string())?;
    let (mut r, _) = s.split();
    let mut head: Vec<u8> = Vec::new();
    loop {
        let b = read_byte_timeout(&mut r, timeout).await?;
        head.push(b);
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            let hs = String::from_utf8_lossy(&head).to_string();
            if !hs.contains(" 200") {
                return Err(format!("hermes status {}", hs.lines().next().unwrap_or("?")));
            }
            break;
        }
        if head.len() > 65_536 {
            return Err("Antwortkopf zu groß".into());
        }
    }
    let mut event: Option<String> = None;
    loop {
        let mut line: Vec<u8> = Vec::new();
        loop {
            let b = match read_byte_timeout(&mut r, timeout).await {
                Ok(b) => b,
                Err(_) => return Ok(()),
            };
            if b == b'\n' {
                break;
            }
            if b != b'\r' {
                line.push(b);
            }
        }
        let l = String::from_utf8_lossy(&line).trim().to_string();
        if l.starts_with("event:") {
            event = Some(l[6..].trim().to_string());
            continue;
        }
        if !l.starts_with("data:") {
            if l.is_empty() {
                event = None;
            }
            continue;
        }
        let p = l[5..].trim().to_string();
        if p == "[DONE]" {
            return Ok(());
        }
        let Ok(o) = serde_json::from_str::<Value>(&p) else { continue };
        match event.as_deref() {
            Some("hermes.tool.progress") => {
                let name = o.get("tool").or_else(|| o.get("name")).and_then(|v| v.as_str()).unwrap_or("");
                let _ = tx.send(("tool".into(), name.chars().take(40).collect())).await;
                continue;
            }
            Some(ev) if !ev.is_empty() => {
                let _ = tx.send(("status".into(), ev.to_string())).await;
                continue;
            }
            _ => {}
        }
        if o.get("error").is_some() {
            return Err("hermes error".into());
        }
        if let Some(chs) = o.get("choices").and_then(|c| c.as_array()) {
            for ch in chs {
                if let Some(t) = ch.get("delta").and_then(|d| d.get("content")).and_then(|v| v.as_str()) {
                    let _ = tx.send(("text".into(), t.to_string())).await;
                }
            }
        }
    }
}

async fn read_byte_timeout<S: AsyncReadExt + Unpin>(s: &mut S, timeout: f64) -> Result<u8, String> {
    let mut b = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs_f64(timeout), s.read(&mut b)).await {
        Ok(Ok(1)) => Ok(b[0]),
        _ => Err("eof".into()),
    }
}

// ---------------------------------------------------------------- Phrasen-Cache

async fn load_phrases(cfg: &Value) -> HashMap<String, Vec<u8>> {
    let dir = cfg.get("phrase_cache_dir").and_then(|v| v.as_str()).unwrap_or("/var/lib/voice-bridge/phrases");
    let _ = std::fs::create_dir_all(dir);
    let mut out: HashMap<String, Vec<u8>> = HashMap::new();
    let mut neu = 0;
    let phrases = cfg.get("phrases").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let backend = cfg.get("tts_backend").and_then(|v| v.as_str()).unwrap_or("piper");
    for (k, t) in phrases {
        let t = t.as_str().unwrap_or("");
        let h = {
            use sha1::Digest;
            format!("{:x}", sha1::Sha1::digest(format!("{}|{}|{}", backend, cfg.get("tts_voice").and_then(|v| v.as_str()).unwrap_or(""), t).as_bytes()))
        };
        let path = format!("{}/{}-{}.pcm", dir, k, &h[..16]);
        if let Ok(data) = std::fs::read(&path) {
            if !data.is_empty() {
                out.insert(k, data);
                continue;
            }
        }
        match tts(cfg, t).await {
            Ok(pcm) => {
                out.insert(k.clone(), pcm.clone());
                neu += 1;
                if backend == "mistral" {
                    tokio::time::sleep(Duration::from_millis(2100)).await;
                }
                let _ = std::fs::write(&path, pcm);
            }
            Err(e) => log("phrase_fehlt", &[("key", k), ("grund", e.chars().take(70).collect())]),
        }
    }
    if neu > 0 {
        log("phrasen_neu_erzeugt", &[("anzahl", neu.to_string())]);
    }
    out
}

fn load_wait_music(cfg: &Value) -> Vec<u8> {
    let Some(path) = cfg.get("wait_music").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else { return Vec::new() };
    match std::fs::read(path) {
        Ok(data) if data.starts_with(b"RIFF") => wav_to_pcm8k(&data).unwrap_or_default(),
        Ok(data) => pcm::mp3_to_pcm8k(&data).unwrap_or_default(),
        Err(e) => {
            log("wait_music_fehler", &[("err", e.to_string().chars().take(80).collect())]);
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------- Anruf

struct PlayItem {
    gen: u32,
    pcm: Vec<u8>,
    musik: bool,
}

struct Shared {
    closed: AtomicBool,
    speaking: AtomicBool,
    playing: AtomicBool,
    playing_musik: AtomicBool,
    thinking: AtomicBool,
    authed: AtomicBool,
    player_gen: AtomicU32,
    cancel: Notify,
    idle: Notify,
    play_tx: Mutex<mpsc::Sender<PlayItem>>,
}

impl Shared {
    fn player_stop(&self) {
        self.player_gen.fetch_add(1, Ordering::SeqCst);
        self.playing.store(false, Ordering::SeqCst);
        self.playing_musik.store(false, Ordering::SeqCst);
        self.idle.notify_waiters();
    }
    async fn idle_wait(&self) {
        if !self.playing.load(Ordering::SeqCst) {
            return;
        }
        let notified = self.idle.notified();
        tokio::select! {
            _ = notified => {}
            _ = tokio::time::sleep(Duration::from_secs(90)) => {}
        }
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.cancel.notify_waiters();
    }
}

fn leak_name(name: &str, suffix: &str) -> &'static str {
    Box::leak(format!("{}{}", name, suffix).into_boxed_str())
}

struct Lat {
    d: HashMap<&'static str, Vec<f64>>,
}

impl Lat {
    fn note(&mut self, stage: &'static str, t: f64) {
        self.d.entry(stage).or_default().push(t);
    }
    fn summary(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        for name in ["ende", "stt", "hermes", "tts", "warte", "antwort"] {
            if let Some(v) = self.d.get(name) {
                if !v.is_empty() {
                    out.push((leak_name(name, "_p50"), format!("{:.2}", text::pctl(v.clone(), 50.0))));
                    out.push((leak_name(name, "_p95"), format!("{:.2}", text::pctl(v.clone(), 95.0))));
                }
            }
        }
        out
    }
}

struct CallState {
    id: String,
    cfg: Value,
    api_key: String,
    phrases: HashMap<String, Vec<u8>>,
    history: Vec<(String, String)>,
    note: Vec<(String, String)>,
    last_answer: String,
    utt: Vec<u8>,
    pre: Vec<Vec<u8>>,
    run_speech: i32,
    silence: i32,
    noise: f64,
    utt_end_at: f64,
    lat: Lat,
    pin_fails: u32,
    code_fails: u32,
    pin_notified: bool,
    ergebnis: Option<String>,
    ruhemodus: bool,
    ruhe_gesagt: bool,
    ending: bool,
    tag_aktiv: bool,
    tag_mark: f64,
    tag_total: f64,
    limit_hit: bool,
    limit_warn: bool,
    tag_err: Option<String>,
}

pub struct Bridge {
    cfg: Value,
    api_key: String,
    phrases: HashMap<String, Vec<u8>>,
    #[allow(dead_code)]
    wait_music: Vec<u8>,
    calls: Mutex<usize>,
}

async fn player_task(shared: Arc<Shared>, mut w: tokio::net::tcp::OwnedWriteHalf, mut rx: mpsc::Receiver<PlayItem>) {
    while let Some(item) = rx.recv().await {
        if item.gen != shared.player_gen.load(Ordering::SeqCst) || item.pcm.is_empty() {
            continue;
        }
        shared.playing.store(true, Ordering::SeqCst);
        shared.playing_musik.store(item.musik, Ordering::SeqCst);
        let mut t = Instant::now();
        for chunk in item.pcm.chunks(FRAME) {
            if shared.closed.load(Ordering::SeqCst) || item.gen != shared.player_gen.load(Ordering::SeqCst) {
                break;
            }
            let mut fr = chunk.to_vec();
            while fr.len() < FRAME {
                fr.push(0);
            }
            let _ = w.write_all(&[T_AUDIO, (fr.len() / 256) as u8, (fr.len() % 256) as u8]).await;
            let _ = w.write_all(&fr).await;
            t += Duration::from_secs_f64(FRAME_S);
            let d = t.saturating_duration_since(Instant::now()).saturating_sub(Duration::from_millis(40));
            if !d.is_zero() {
                tokio::time::sleep(d).await;
            }
        }
        shared.playing.store(false, Ordering::SeqCst);
        if item.gen == shared.player_gen.load(Ordering::SeqCst) {
            shared.playing_musik.store(false, Ordering::SeqCst);
        }
        shared.idle.notify_waiters();
    }
}

async fn say(cfg: &Value, shared: &Arc<Shared>, st: &Arc<tokio::sync::Mutex<CallState>>, key: &str) {
    let (mut pcm, exists) = {
        let s = st.lock().await;
        (s.phrases.get(key).cloned().unwrap_or_default(), s.phrases.contains_key(key))
    };
    if !exists {
        let text = cfg.get("phrases").and_then(|p| p.get(key)).and_then(|v| v.as_str()).unwrap_or(key);
        pcm = tts(cfg, &text::speakable(text)).await.unwrap_or_default();
    }
    if !pcm.is_empty() {
        shared.idle_wait().await;
        let gen = shared.player_gen.load(Ordering::SeqCst);
        let item = PlayItem { gen, pcm, musik: false };
        let _ = shared.play_tx.lock().unwrap().try_send(item);
        shared.idle_wait().await;
    }
}

async fn notify(cfg: &Value, level: &str, text: &str) -> bool {
    let bin = cfg.get("notify").and_then(|v| v.as_str()).unwrap_or("/usr/local/bin/notify");
    // Text per stdin statt als argv (/proc/<pid>/cmdline waere fuer andere lesbar)
    let mut p = match tokio::process::Command::new(bin)
        .arg("-l").arg(level)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(p) => p,
        Err(e) => {
            log("notify_fehler", &[("err", e.to_string())]);
            return false;
        }
    };
    if let Some(mut si) = p.stdin.take() {
        let _ = si.write_all(text.chars().take(3500).collect::<String>().as_bytes()).await;
    }
    match p.wait().await {
        Ok(st) if st.success() => true,
        Ok(st) => {
            log("notify_fehler", &[("exit", st.code().unwrap_or(-1).to_string())]);
            false
        }
        Err(e) => {
            log("notify_fehler", &[("err", e.to_string())]);
            false
        }
    }
}

impl Bridge {
    async fn handle(self: &Arc<Self>, stream: TcpStream) {
        let cfg = self.cfg.clone();
        {
            let mut c = self.calls.lock().unwrap();
            if *c >= cfg.get("max_calls").and_then(|v| v.as_u64()).unwrap_or(2) as usize {
                log("besetzt", &[]);
                drop(c);
                return;
            }
            *c += 1;
        }
        let (r, w) = stream.into_split();
        let (tx, rx) = mpsc::channel::<PlayItem>(64);
        let shared = Arc::new(Shared {
            closed: AtomicBool::new(false),
            speaking: AtomicBool::new(false),
            playing: AtomicBool::new(false),
            playing_musik: AtomicBool::new(false),
            thinking: AtomicBool::new(false),
            authed: AtomicBool::new(false),
            player_gen: AtomicU32::new(0),
            cancel: Notify::new(),
            idle: Notify::new(),
            play_tx: Mutex::new(tx),
        });
        {
            let shared = shared.clone();
            tokio::spawn(player_task(shared, w, rx));
        }
        let st = Arc::new(tokio::sync::Mutex::new(CallState {
            id: "?".into(),
            cfg: cfg.clone(),
            api_key: self.api_key.clone(),
            phrases: self.phrases.clone(),
            history: Vec::new(),
            note: Vec::new(),
            last_answer: String::new(),
            utt: Vec::new(),
            pre: Vec::new(),
            run_speech: 0,
            silence: 0,
            noise: 300.0,
            utt_end_at: 0.0,
            lat: Lat { d: HashMap::new() },
            pin_fails: 0,
            code_fails: 0,
            pin_notified: false,
            ergebnis: None,
            ruhemodus: false,
            ruhe_gesagt: false,
            ending: false,
            tag_aktiv: false,
            tag_mark: 0.0,
            tag_total: 0.0,
            limit_hit: false,
            limit_warn: false,
            tag_err: None,
        }));
        let t0 = Instant::now();
        let (dm_tx, dm_rx) = mpsc::channel::<String>(16);
        let reader = tokio::spawn(read_loop(cfg.clone(), shared.clone(), st.clone(), r, dm_tx));
        let watchdog = tokio::spawn(watchdog(cfg.clone(), shared.clone(), st.clone(), t0));
        let _ = run_call(cfg.clone(), shared.clone(), st.clone(), dm_rx).await;
        shared.close();
        shared.player_stop();
        reader.abort();
        watchdog.abort();
        // anruf_ende: nur Zeiten-Zaehler, keine Inhalte, keine Nummern
        let dur = t0.elapsed().as_secs() as i64;
        let summary = st.lock().await.lat.summary();
        let erg = {
            let s = st.lock().await;
            s.ergebnis.clone().unwrap_or_else(|| {
                if s.code_fails > 0 { "code_falsch".into() } else if s.pin_fails > 0 { "pin_falsch".into() } else { "abbruch".into() }
            })
        };
        let mut kw: Vec<(&str, String)> = vec![
            ("call", st.lock().await.id.clone()),
            ("sekunden", dur.to_string()),
            ("turns", st.lock().await.note.len().to_string()),
            ("ergebnis", erg),
            ("pin_fehler", st.lock().await.pin_fails.to_string()),
            ("code_fehler", st.lock().await.code_fails.to_string()),
            ("ruhemodus", st.lock().await.ruhemodus.to_string()),
        ];
        kw.extend(summary);
        log("anruf_ende", &kw);
        tag_finish(&cfg, &st).await;
        finish_note(&cfg, &st, dur).await;
        finish_pin_note(&cfg, &st).await;
        let mut c = self.calls.lock().unwrap();
        *c -= 1;
    }
}

async fn read_loop(cfg: Value, shared: Arc<Shared>, st: Arc<tokio::sync::Mutex<CallState>>, mut r: tokio::net::tcp::OwnedReadHalf,
                  dm_tx: mpsc::Sender<String>) {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        while buf.len() < 3 {
            let mut b = [0u8; 4096];
            match tokio::time::timeout(Duration::from_secs(30), r.read(&mut b)).await {
                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => {
                    shared.close();
                    return;
                }
                Ok(Ok(n)) => buf.extend_from_slice(&b[..n]),
            }
        }
        let typ = buf[0];
        let n = ((buf[1] as usize) << 8) | buf[2] as usize;
        buf.drain(..3);
        while buf.len() < n {
            let mut b = [0u8; 4096];
            match tokio::time::timeout(Duration::from_secs(30), r.read(&mut b)).await {
                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => {
                    shared.close();
                    return;
                }
                Ok(Ok(m)) => buf.extend_from_slice(&b[..m]),
            }
        }
        let data: Vec<u8> = buf.drain(..n).collect();
        match typ {
            T_AUDIO => on_audio(&cfg, &shared, &st, &data).await,
            T_UUID => {
                let id = if data.len() >= 16 {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&data[..16]);
                    format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
                } else {
                    hex::encode(&data)
                };
                st.lock().await.id = id.clone();
                log("anruf_start", &[("call", id)]);
            }
            T_DTMF => {
                let d = String::from_utf8_lossy(&data[..data.len().min(1)]).to_string();
                if !shared.authed.load(Ordering::SeqCst) {
                    // PIN-/Code-Ziffern: nie loggen, direkt an die Eingabe
                    let _ = dm_tx.send(d).await;
                } else {
                    on_dtmf(&cfg, &shared, &st, &d).await;
                }
            }
            T_HANGUP | T_ERROR => {
                shared.close();
                return;
            }
            _ => {}
        }
    }
}

async fn on_audio(cfg: &Value, shared: &Arc<Shared>, st: &Arc<tokio::sync::Mutex<CallState>>, fr: &[u8]) {
    if !shared.authed.load(Ordering::SeqCst) {
        return;
    }
    let cfgc = Cfg::new(cfg.clone());
    let rms = if fr.is_empty() { 0 } else { pcm_rms(fr) } as f64;
    let playing = shared.playing.load(Ordering::SeqCst) && !shared.playing_musik.load(Ordering::SeqCst);
    let think = shared.thinking.load(Ordering::SeqCst);
    {
        let mut s = st.lock().await;
        if s.ending {
            return;
        }
        // Tagesminuten buchen (alle 10 s; fail closed)
        if s.tag_aktiv {
            let limit = cfgc.f("max_minutes_per_day", 120.0) * 60.0;
            let now = mono();
            let delta = now - s.tag_mark;
            if delta >= 10.0 {
                s.tag_mark = now;
                match tag_add(&cfgc, delta, now_ts()) {
                    Ok((total, warn)) => {
                        s.tag_total = total;
                        s.limit_warn = s.limit_warn || warn;
                        if total >= limit && !s.limit_hit {
                            s.limit_hit = true;
                            log("tag_limit", &[("call", s.id.clone()), ("grund", "minuten".into()), ("wann", "im_anruf".into())]);
                        }
                    }
                    Err(e) => {
                        log("tag_fehler", &[("call", s.id.clone()), ("err", e.chars().take(40).collect()), ("folge", "ende_nach_antwort".into())]);
                        s.tag_total = f64::INFINITY;
                        s.limit_hit = true;
                        s.tag_err = Some(e);
                    }
                }
            }
        }
        let speaking = shared.speaking.load(Ordering::SeqCst);
        let mut thr = (cfgc.u("vad_min_rms", 250) as f64).max(s.noise * cfgc.f("vad_factor", 3.0));
        if playing && !speaking {
            thr *= cfgc.f("barge_factor", 1.6);
        }
        let is_speech = rms > thr;
        if !speaking && !is_speech {
            s.noise = 0.97 * s.noise + 0.03 * rms.max(30.0);
        }
        if !speaking {
            s.pre.push(fr.to_vec());
            if s.pre.len() > 15 {
                s.pre.remove(0);
            }
            s.run_speech = if is_speech { s.run_speech + 20 } else { std::cmp::max(0, s.run_speech - 10) };
            let need = if playing { cfgc.u("barge_ms", 160) as i32 }
                else if think { cfgc.u("barge_think_ms", 700) as i32 }
                else { cfgc.u("vad_start_ms", 120) as i32 };
            if s.run_speech >= need {
                shared.speaking.store(true, Ordering::SeqCst);
                s.silence = 0;
                s.utt = s.pre.concat();
                s.pre.clear();
                if playing || think {
                    log("barge_in", &[("call", s.id.clone()),
                        ("beim", if playing { "sprechen".into() } else { "denken".into() })]);
                    shared.player_stop();
                    shared.cancel.notify_waiters();
                }
            }
            return;
        }
        s.utt.extend_from_slice(fr);
        if is_speech {
            s.silence = 0;
        } else {
            s.silence += 20;
        }
        let speech_ms = s.utt.len() as f64 / 16.0 - s.silence as f64;
        let end_ms = cfgc.u("vad_end_ms", 650) as i32;
        let max_utt = cfgc.f("vad_max_utt_s", 30.0) as f64;
        if s.silence >= end_ms || s.utt.len() as f64 >= max_utt * RATE * 2.0 {
            let utt = std::mem::take(&mut s.utt);
            let silence = s.silence;
            shared.speaking.store(false, Ordering::SeqCst);
            s.run_speech = 0;
            if speech_ms >= cfgc.u("vad_min_speech_ms", 250) as f64 {
                s.utt_end_at = mono() - silence as f64 / 1000.0;
                let eot = silence as f64 / 1000.0;
                start_turn(shared.clone(), st.clone(), Some(utt), None, None, Some(eot)).await;
            }
        }
    }
}

async fn start_turn(shared: Arc<Shared>, st: Arc<tokio::sync::Mutex<CallState>>, stt_audio: Option<Vec<u8>>,
                    text: Option<String>, replay: Option<String>, eot: Option<f64>) {
    shared.player_stop();
    shared.cancel.notify_waiters();
    tokio::spawn(async move {
        shared.thinking.store(true, Ordering::SeqCst);
        let r = turn(shared.clone(), st.clone(), stt_audio, text, replay, eot).await;
        shared.thinking.store(false, Ordering::SeqCst);
        if let Err(e) = r {
            log("turn_fehler", &[("err", e.chars().take(80).collect())]);
            if !shared.closed.load(Ordering::SeqCst) {
                let (notaus_file, ending, cfg) = {
                    let s = st.lock().await;
                    (s.cfg.get("notaus_file").and_then(|v| v.as_str()).unwrap_or("").to_string(), s.ending, s.cfg.clone())
                };
                if flag_aktiv(&notaus_file) {
                    let mut s = st.lock().await;
                    s.ending = true;
                    s.ergebnis = Some("notaus".into());
                    log("notaus_ansage", &[("call", s.id.clone()), ("wann", "turn_fehler".into())]);
                    shared.player_stop();
                    let c = s.cfg.clone();
                    drop(s);
                    say(&c, &shared, &st, "notaus").await;
                    shared.close();
                } else if !ending {
                    say(&cfg, &shared, &st, "sorry").await;
                }
            }
        }
    });
}

async fn turn(shared: Arc<Shared>, st: Arc<tokio::sync::Mutex<CallState>>, stt_audio: Option<Vec<u8>>,
              text: Option<String>, replay: Option<String>, eot: Option<f64>) -> Result<(), String> {
    let (t_end, cfg, api_key, history, notaus_file) = {
        let s = st.lock().await;
        (if s.utt_end_at > 0.0 { s.utt_end_at } else { mono() }, s.cfg.clone(), s.api_key.clone(), s.history.clone(),
         s.cfg.get("notaus_file").and_then(|v| v.as_str()).unwrap_or("").to_string())
    };
    let t_end = t_end + eot.unwrap_or(0.0);
    // NOTAUS vor JEDER Anfrage an Hermes
    if flag_aktiv(&notaus_file) {
        let mut s = st.lock().await;
        s.ending = true;
        s.ergebnis = Some("notaus".into());
        log("notaus_ansage", &[("call", s.id.clone()), ("wann", "anfrage".into())]);
        shared.player_stop();
        let c = s.cfg.clone();
        drop(s);
        say(&c, &shared, &st, "notaus").await;
        shared.close();
        return Ok(());
    }
    let user_text = match (text, replay, stt_audio) {
        (Some(t), _, _) => t,
        (None, Some(r), _) => {
            say_text(&cfg, &shared, &r).await;
            return Ok(());
        }
        (None, None, Some(audio)) => {
            let t0 = mono();
            let t = stt(&cfg, &audio).await?;
            st.lock().await.lat.note("stt", mono() - t0);
            if t.trim().is_empty() {
                say(&cfg, &shared, &st, "unclear").await;
                return Ok(());
            }
            t
        }
        (None, None, None) => return Ok(()),
    };
    log("turn", &[("call", st.lock().await.id.clone()), ("ende", format!("{:.2}", eot.unwrap_or(0.0)))]);
    let mut messages = vec![json!({"role": "system", "content": cfg.get("system_prompt").and_then(|v| v.as_str()).unwrap_or("")})];
    messages.extend(history.iter().map(|(r, c)| json!({"role": r, "content": c})));
    messages.push(json!({"role": "user", "content": user_text}));
    let (tx, mut rx) = mpsc::channel::<(String, String)>(256);
    let hermes_cfg = cfg.clone();
    let api2 = api_key.clone();
    let stream_task = tokio::spawn(async move { hermes_stream(&hermes_cfg, &api2, &Value::Array(messages), tx).await });
    // Saetze sofort sprechen: TTS des naechsten Satzes waehrend des Abspielens
    let (s_tx, mut s_rx) = mpsc::channel::<String>(64);
    let shared2 = shared.clone();
    let st2 = st.clone();
    let cfg2 = cfg.clone();
    let tts_worker = tokio::spawn(async move {
        while let Some(s) = s_rx.recv().await {
            let sp = text::speakable(&s);
            if sp.is_empty() {
                continue;
            }
            let t0 = mono();
            let pcm = tts(&cfg2, &sp).await.unwrap_or_default();
            st2.lock().await.lat.note("tts", mono() - t0);
            if !pcm.is_empty() {
                let item = PlayItem { gen: shared2.player_gen.load(Ordering::SeqCst), pcm, musik: false };
                let _ = shared2.play_tx.lock().unwrap().try_send(item);
            }
        }
    });
    let mut full = String::new();
    let mut buf = String::new();
    let mut filler_used = false;
    let mut hermes_at: Option<f64> = None;
    while let Some((kind, val)) = rx.recv().await {
        match kind.as_str() {
            "tool" => {
                if !filler_used {
                    filler_used = true;
                    let s = st.lock().await;
                    if let Some(p) = s.phrases.get("tool") {
                        let item = PlayItem { gen: shared.player_gen.load(Ordering::SeqCst), pcm: p.clone(), musik: false };
                    let _ = shared.play_tx.lock().unwrap().try_send(item);
                    }
                }
            }
            "text" => {
                if hermes_at.is_none() {
                    hermes_at = Some(mono());
                    st.lock().await.lat.note("hermes", hermes_at.unwrap() - t_end);
                }
                full.push_str(&val);
                buf.push_str(&val);
                let (done, rest) = text::cut_sentences(&buf, false);
                buf = rest;
                for s in done {
                    let _ = s_tx.send(s).await;
                }
            }
            _ => {}
        }
    }
    let (done, _) = text::cut_sentences(&buf, true);
    for s in done {
        let _ = s_tx.send(s).await;
    }
    drop(s_tx);
    let _ = tts_worker.await;
    stream_task.abort();
    let answer = full.trim().to_string();
    {
        let mut s = st.lock().await;
        s.history.push(("user".into(), user_text.clone()));
        s.history.push(("assistant".into(), if answer.is_empty() { "(keine Antwort)".into() } else { answer.clone() }));
        let turns = cfg.get("history_turns").and_then(|v| v.as_u64()).unwrap_or(8) as usize;
        if s.history.len() > 2 * turns + 1 {
            let drop_n = s.history.len() - (2 * turns + 1);
            s.history.drain(..drop_n);
        }
        s.note.push((user_text, answer.clone()));
        if !answer.is_empty() {
            s.last_answer = answer.clone();
        }
        log("turn_ende", &[("call", s.id.clone()), ("antwort_len", answer.len().to_string())]);
    }
    shared.idle_wait().await;
    Ok(())
}

async fn say_text(cfg: &Value, shared: &Arc<Shared>, text: &str) {
    for s in text::cut_sentences(text, true).0 {
        let pcm = tts(cfg, &text::speakable(&s)).await.unwrap_or_default();
        if !pcm.is_empty() {
            let item = PlayItem { gen: shared.player_gen.load(Ordering::SeqCst), pcm, musik: false };
                let _ = shared.play_tx.lock().unwrap().try_send(item);
            shared.idle_wait().await;
        }
    }
}

async fn watchdog(cfg: Value, shared: Arc<Shared>, st: Arc<tokio::sync::Mutex<CallState>>, t0: Instant) {
    let max_call = cfg.get("max_call_seconds").and_then(|v| v.as_u64()).unwrap_or(1800);
    let idle_prompt = cfg.get("idle_prompt_s").and_then(|v| v.as_f64()).unwrap_or(45.0);
    let idle_hangup = cfg.get("idle_hangup_s").and_then(|v| v.as_f64()).unwrap_or(75.0);
    let mut last_activity = mono();
    let mut idle_prompted = false;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if shared.closed.load(Ordering::SeqCst) {
            return;
        }
        if t0.elapsed().as_secs() > max_call {
            log("anruf_max_dauer", &[("call", st.lock().await.id.clone())]);
            shared.close();
            return;
        }
        if !shared.authed.load(Ordering::SeqCst) {
            last_activity = mono();
            continue;
        }
        let (ending, limit_hit) = {
            let s = st.lock().await;
            (s.ending, s.limit_hit)
        };
        if ending {
            continue;
        }
        let busy = shared.playing.load(Ordering::SeqCst) || shared.thinking.load(Ordering::SeqCst) || shared.speaking.load(Ordering::SeqCst);
        if limit_hit && !busy {
            let mut s = st.lock().await;
            s.ending = true;
            s.ergebnis = Some("limit".into());
            log("tag_limit_ende", &[("call", s.id.clone())]);
            let c = s.cfg.clone();
            let limit_warn = s.limit_warn;
            s.limit_warn = false;
            drop(s);
            say(&c, &shared, &st, "limit_end").await;
            if limit_warn {
                let max_min = cfg.get("max_minutes_per_day").and_then(|v| v.as_f64()).unwrap_or(120.0) as u64;
                notify(&cfg, "warn", &format!("📞 Tageslimit Telefon erreicht ({} Minuten heute), laufender Anruf beendet. Weitere Anrufe werden bis Mitternacht abgewiesen.", max_min)).await;
            }
            shared.close();
            return;
        }
        if busy {
            last_activity = mono();
            continue;
        }
        let quiet = mono() - last_activity;
        if quiet > idle_hangup {
            shared.close();
            return;
        }
        if quiet > idle_prompt && !idle_prompted {
            idle_prompted = true;
            say(&cfg, &shared, &st, "idle").await;
        }
    }
}

async fn refuse(cfg: &Value, shared: &Arc<Shared>, st: &Arc<tokio::sync::Mutex<CallState>>, phrase: &str,
                level: Option<&str>, text: Option<String>, ergebnis: Option<&str>) -> bool {
    if let Some(e) = ergebnis {
        st.lock().await.ergebnis = Some(e.to_string());
    }
    say(cfg, shared, st, phrase).await;
    shared.close();
    if let (Some(l), Some(t)) = (level, text) {
        st.lock().await.pin_notified = true;
        notify(cfg, l, &t).await;
    }
    false
}

async fn run_call(cfg: Value, shared: Arc<Shared>, st: Arc<tokio::sync::Mutex<CallState>>, mut dm_rx: mpsc::Receiver<String>) -> Result<(), String> {
    let pin_required = cfg.get("pin_required").and_then(|v| v.as_bool()).unwrap_or(true);
    if pin_required && !pin_gate(&cfg, &shared, &st, &mut dm_rx).await {
        return Ok(());
    }
    if !call_gate(&cfg, &shared, &st).await {
        return Ok(());
    }
    shared.authed.store(true, Ordering::SeqCst);
    st.lock().await.ergebnis = Some("ok".into());
    say(&cfg, &shared, &st, "hello").await;
    // Ruhemodus-Hinweis (einmal je Anruf)
    {
        let ruhe = { let s = st.lock().await; s.cfg.get("ruhe_file").and_then(|v| v.as_str()).unwrap_or("").to_string() };
        if flag_aktiv(&ruhe) {
            let mut s = st.lock().await;
            s.ruhemodus = true;
            if !s.ruhe_gesagt {
                s.ruhe_gesagt = true;
                log("ruhemodus_hinweis", &[("call", s.id.clone())]);
                drop(s);
                say(&cfg, &shared, &st, "ruhe").await;
            }
        }
    }
    loop {
        if shared.closed.load(Ordering::SeqCst) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn pin_gate(cfg: &Value, shared: &Arc<Shared>, st: &Arc<tokio::sync::Mutex<CallState>>,
                  dm_rx: &mut mpsc::Receiver<String>) -> bool {
    let cfgc = Cfg::new(cfg.clone());
    let hashes = pin_hashes(&cfgc);
    if hashes.is_empty() {
        log("pin_fehlt", &[("call", st.lock().await.id.clone())]);
        return refuse(cfg, shared, st, "nopin", None, None, Some("abbruch")).await;
    }
    if pin_state(&cfgc, None).get("locked").and_then(|v| v.as_bool()).unwrap_or(false) {
        log("pin_gesperrt", &[("call", st.lock().await.id.clone())]);
        return refuse(cfg, shared, st, "locked", Some("warn"),
            Some("📞 Anruf abgewiesen: Telefonzugang ist gesperrt.".into()), Some("gesperrt")).await;
    }
    let tries = cfgc.u("pin_tries", 3);
    for attempt in 0..tries {
        say(cfg, shared, st, if attempt == 0 { "pin" } else { "pin_wrong" }).await;
        let pin = match read_pin(&cfgc, shared, dm_rx, None).await {
            Some(p) => p,
            None => {
                log("pin_keine_eingabe", &[("call", st.lock().await.id.clone())]);
                shared.close();
                return false;
            }
        };
        // EIN Vergleich; Sperrzustand direkt davor frisch gelesen (unter dem Lock)
        let res = {
            let mut s = st.lock().await;
            if pin_state(&cfgc, None).get("locked").and_then(|v| v.as_bool()).unwrap_or(false) {
                ("locked".to_string(), None, 0)
            } else if pin_ok(&pin, &hashes, &cfgc) {
                ("ok".to_string(), None, 0)
            } else {
                s.pin_fails += 1;
                let (why, n) = pin_fail_record(&cfgc);
                ("falsch".to_string(), why, n)
            }
        };
        match res.0.as_str() {
            "locked" => {
                log("pin_gesperrt", &[("call", st.lock().await.id.clone()), ("waehrend", "eingabe".into())]);
                return refuse(cfg, shared, st, "locked", Some("warn"),
                    Some("📞 PIN-Eingabe abgewiesen: Telefonzugang wurde während des Anrufs gesperrt.".into()), Some("gesperrt")).await;
            }
            "ok" => {
                log("pin_ok", &[("call", st.lock().await.id.clone()), ("versuch", (attempt + 1).to_string())]);
                if cfgc.b("pin_signal_code", false) && !code_gate(cfg, shared, st, dm_rx).await {
                    return false;
                }
                let (pf, cf) = { let s = st.lock().await; (s.pin_fails, s.code_fails) };
                if pf > 0 || cf > 0 {
                    // Anmeldung nach Fehlversuchen sofort melden (koennte geratene PIN sein)
                    st.lock().await.pin_notified = true;
                    let txt = format!("📞 Telefon-Anmeldung nach {}.", fail_text(pf, cf));
                    let cfg2 = cfg.clone();
                    tokio::spawn(async move { notify(&cfg2, "warn", &txt).await; });
                }
                return true;
            }
            _ => {
                log("pin_falsch", &[("call", st.lock().await.id.clone()),
                    ("versuch", (attempt + 1).to_string()), ("fehl_gespeichert", res.2.to_string())]);
                if let Some(why) = res.1 {
                    log("pin_sperre", &[("call", st.lock().await.id.clone())]);
                    return refuse(cfg, shared, st, "locked", Some("alarm"),
                        Some(format!("📞🚨 Telefonzugang GESPERRT: {}. Entsperren: sudo privatius-voice-bridge --unlock", why)),
                        Some("pin_falsch")).await;
                }
            }
        }
    }
    refuse(cfg, shared, st, "pin_fail", Some("warn"),
        Some(format!("📞 Anruf mit {}× falscher PIN beendet.", cfgc.u("pin_tries", 3))), Some("pin_falsch")).await
}

fn fail_text(pin_fails: u32, code_fails: u32) -> String {
    let mut parts: Vec<String> = Vec::new();
    if pin_fails > 0 {
        parts.push(format!("{} falscher PIN-Eingabe(n)", pin_fails));
    }
    if code_fails > 0 {
        parts.push(format!("{} falschem/abgelaufenem Telefon-Code (PIN war richtig)", code_fails));
    }
    if parts.is_empty() { "0 Fehlversuchen".into() } else { parts.join(" und ") }
}

async fn code_gate(cfg: &Value, shared: &Arc<Shared>, st: &Arc<tokio::sync::Mutex<CallState>>,
                   dm_rx: &mut mpsc::Receiver<String>) -> bool {
    let cfgc = Cfg::new(cfg.clone());
    let n = cfgc.u("pin_signal_code_len", 6) as usize;
    let ttl = cfgc.f("pin_signal_code_ttl", 120.0);
    use rand::Rng;
    let code: String = (0..n).map(|_| char::from(b'0' + rand::rng().random_range(0..10))).collect();
    let deadline = mono() + ttl;
    let sent = notify(cfg, "info", &format!("📞 Telefon-Code: {}, gültig {}. Nicht von dir? Dann kennt jemand deine PIN — PIN ändern.", code, dauer_text(ttl))).await;
    if !sent {
        log("code_versand_fehler", &[("call", st.lock().await.id.clone())]);
        return refuse(cfg, shared, st, "code_error", None, None, Some("abbruch")).await;
    }
    log("code_gesendet", &[("call", st.lock().await.id.clone()), ("gueltig_s", (ttl as u64).to_string()), ("stellen", n.to_string())]);
    for attempt in 0..cfgc.u("pin_tries", 3) {
        say(cfg, shared, st, if attempt == 0 { "code" } else { "code_wrong" }).await;
        let entry = read_pin(&cfgc, shared, dm_rx, Some(deadline)).await;
        let res = {
            let mut s = st.lock().await;
            if pin_state(&cfgc, None).get("locked").and_then(|v| v.as_bool()).unwrap_or(false) {
                ("locked".to_string(), None, 0)
            } else if let Some(e) = &entry {
                if mono() <= deadline && constant_eq_code(e, &code) {
                    ("ok".to_string(), None, 0)
                } else {
                    s.code_fails += 1;
                    let (why, cnt) = pin_fail_record(&cfgc);
                    ("falsch".to_string(), why, cnt)
                }
            } else {
                s.code_fails += 1;
                let (why, cnt) = pin_fail_record(&cfgc);
                ("abgelaufen".to_string(), why, cnt)
            }
        };
        match res.0.as_str() {
            "ok" => {
                log("code_ok", &[("call", st.lock().await.id.clone()), ("versuch", (attempt + 1).to_string())]);
                return true;
            }
            "locked" => {
                log("pin_gesperrt", &[("call", st.lock().await.id.clone()), ("waehrend", "code".into())]);
                return refuse(cfg, shared, st, "locked", Some("warn"),
                    Some("📞 Code-Eingabe abgewiesen: Telefonzugang wurde während des Anrufs gesperrt.".into()), Some("gesperrt")).await;
            }
            _ => {
                log("code_falsch", &[("call", st.lock().await.id.clone()),
                    ("versuch", (attempt + 1).to_string()), ("grund", res.0.clone()), ("fehl_gespeichert", res.2.to_string())]);
                st.lock().await.ergebnis = Some("code_falsch".into());
                if let Some(why) = res.1 {
                    return refuse(cfg, shared, st, "locked", Some("alarm"),
                        Some(format!("📞🚨 Telefonzugang GESPERRT: {} (zuletzt Telefon-Code nach richtiger PIN — jemand kennt vermutlich deine PIN). Entsperren: sudo privatius-voice-bridge --unlock, danach PIN ändern.", why)),
                        Some("code_falsch")).await;
                }
                if res.0 == "abgelaufen" {
                    return refuse(cfg, shared, st, "code_expired", Some("warn"),
                        Some("📞 Telefon-Code abgelaufen oder nicht eingegeben, Anruf beendet (PIN war richtig). Warst du das nicht, kennt jemand deine PIN: PIN ändern.".into()),
                        Some("code_falsch")).await;
                }
            }
        }
    }
    refuse(cfg, shared, st, "pin_fail", Some("warn"),
        Some("📞 Anruf mit falschem Telefon-Code beendet (PIN war richtig). Warst du das nicht, kennt jemand deine PIN: PIN ändern.".into()),
        Some("code_falsch")).await
}

fn constant_eq_code(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn read_pin(cfgc: &Cfg, shared: &Arc<Shared>, dm_rx: &mut mpsc::Receiver<String>, deadline: Option<f64>) -> Option<String> {
    let mut digits = String::new();
    let mut timeout = if deadline.is_none() { cfgc.f("pin_first_timeout", 15.0) } else { (deadline.unwrap() - mono()).max(0.0) };
    loop {
        let d = tokio::select! {
            d = tokio::time::timeout(Duration::from_secs_f64(timeout.max(0.001)), dm_rx.recv()) => d.ok().flatten(),
            _ = shared.cancel.notified() => None,
        };
        match d {
            None => return if digits.is_empty() { None } else { Some(digits) },
            Some(d) => {
                if d == "#" {
                    return Some(digits);
                }
                if d.chars().all(|c| c.is_ascii_digit()) && digits.len() < 16 {
                    digits.push_str(&d);
                }
                timeout = cfgc.f("pin_digit_timeout", 6.0);
            }
        }
        if let Some(dl) = deadline {
            let left = dl - mono();
            if left <= 0.0 {
                return if digits.is_empty() { None } else { Some(digits) };
            }
            timeout = timeout.min(left);
        }
    }
}

async fn call_gate(cfg: &Value, shared: &Arc<Shared>, st: &Arc<tokio::sync::Mutex<CallState>>) -> bool {
    // NOTAUS vor der Begruessung
    let notaus = { st.lock().await.cfg.get("notaus_file").and_then(|v| v.as_str()).unwrap_or("").to_string() };
    if flag_aktiv(&notaus) {
        let mut s = st.lock().await;
        s.ending = true;
        s.ergebnis = Some("notaus".into());
        log("notaus_ansage", &[("call", s.id.clone()), ("wann", "anrufbeginn".into())]);
        shared.player_stop();
        let c = s.cfg.clone();
        drop(s);
        say(&c, &shared, &st, "notaus").await;
        shared.close();
        return false;
    }
    let cfgc = Cfg::new(cfg.clone());
    match tag_start(&cfgc, now_ts()) {
        Ok((true, _, _, total)) => {
            let mut s = st.lock().await;
            s.tag_aktiv = true;
            s.tag_mark = mono();
            s.tag_total = total;
            if total >= cfgc.f("max_minutes_per_day", 120.0) * 60.0 {
                s.limit_hit = true;
            }
            true
        }
        Ok((false, why, warn, _)) => {
            log("tag_limit", &[("call", st.lock().await.id.clone()), ("grund", why.clone().unwrap_or_default()), ("wann", "anrufbeginn".into())]);
            let level = if warn { Some("warn") } else { None };
            let txt = format!("📞 Tageslimit Telefon erreicht ({} heute). Weitere Anrufe werden bis Mitternacht abgewiesen (max_calls_per_day / max_minutes_per_day).", why.unwrap_or_default());
            refuse(cfg, shared, st, "limit", level, Some(txt), Some("limit")).await
        }
        Err(e) => {
            // Zaehler nicht les-/schreibbar -> Anruf abweisen (fail closed)
            log("tag_fehler", &[("call", st.lock().await.id.clone()), ("err", e.chars().take(40).collect()), ("folge", "abgewiesen".into())]);
            refuse(cfg, shared, st, "stoerung", Some("warn"),
                Some(format!("📞 Telefon: Tageszähler nicht les-/schreibbar ({}) — Anrufe werden abgewiesen, bis das behoben ist.", e)),
                Some("limit")).await
        }
    }
}

async fn tag_finish(cfg: &Value, st: &Arc<tokio::sync::Mutex<CallState>>) {
    let (aktiv, err, warn) = {
        let s = st.lock().await;
        (s.tag_aktiv, s.tag_err.clone(), s.limit_warn)
    };
    if !aktiv {
        return;
    }
    st.lock().await.tag_aktiv = false;
    if let Some(e) = err {
        log("tag_fehler_melden", &[("tag", pin::heute(now_ts()))]);
        notify(cfg, "warn", &format!("📞 Telefon: Tageszähler nicht les-/schreibbar ({}) — Anrufe werden abgewiesen, bis das behoben ist.", e)).await;
    }
    if warn {
        let max_min = cfg.get("max_minutes_per_day").and_then(|v| v.as_f64()).unwrap_or(120.0) as u64;
        notify(cfg, "warn", &format!("📞 Tageslimit Telefon erreicht ({} Minuten heute). Weitere Anrufe werden bis Mitternacht abgewiesen.", max_min)).await;
    }
}

async fn finish_note(cfg: &Value, st: &Arc<tokio::sync::Mutex<CallState>>, dur: i64) {
    let (call_note, note): (bool, Vec<(String, String)>) = {
        let s = st.lock().await;
        (cfg.get("call_note").and_then(|v| v.as_bool()).unwrap_or(true),
         s.note.iter().rev().take(8).cloned().collect())
    };
    if !call_note || note.is_empty() {
        return;
    }
    let mut lines = vec![format!("📞 Anruf mit Hermes, {} min {} s, {} Fragen", dur / 60, dur % 60, note.len())];
    for (q, a) in note {
        lines.push(format!("• {}\n  → {}", q.chars().take(160).collect::<String>(),
            a.chars().take(300).collect::<String>()));
    }
    notify(cfg, "info", &lines.join("\n")).await;
}

async fn finish_pin_note(cfg: &Value, st: &Arc<tokio::sync::Mutex<CallState>>) {
    let (pf, cf, notified) = { let s = st.lock().await; (s.pin_fails, s.code_fails, s.pin_notified) };
    if (pf == 0 && cf == 0) || notified {
        return;
    }
    let hinweis = if cf > 0 { " Warst du das nicht, kennt jemand deine PIN: PIN ändern." } else { "" };
    notify(cfg, "warn", &format!("📞 Anruf mit {} beendet (aufgelegt oder keine weitere Eingabe).{}", fail_text(pf, cf), hinweis)).await;
}

async fn on_dtmf(cfg: &Value, shared: &Arc<Shared>, st: &Arc<tokio::sync::Mutex<CallState>>, d: &str) {
    let (id, ending) = { let s = st.lock().await; (s.id.clone(), s.ending) };
    if ending {
        return;
    }
    log("dtmf", &[("call", id), ("key", d.to_string())]);
    let menu = cfg.get("dtmf").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    if let Some(t) = menu.get(d).and_then(|v| v.as_str()) {
        start_turn(shared.clone(), st.clone(), None, Some(t.to_string()), None, None).await;
    } else if d == "0" {
        let last = { let s = st.lock().await; s.last_answer.clone() };
        shared.player_stop();
        if !last.is_empty() {
            start_turn(shared.clone(), st.clone(), None, None, Some(last), None).await;
        } else {
            say(cfg, shared, st, "nothing").await;
        }
    } else if d == "#" {
        shared.player_stop();
        shared.cancel.notify_waiters();
        say(cfg, shared, st, "cancel").await;
    } else if d == "*" {
        let last = { let s = st.lock().await; s.last_answer.clone() };
        if !last.is_empty() {
            if notify(cfg, "info", &format!("📞 Hermes (Telefon): {}", last.chars().take(3000).collect::<String>())).await {
                say(cfg, shared, st, "sent").await;
            }
        } else {
            say(cfg, shared, st, "nothing").await;
        }
    } else if d == "9" {
        say(cfg, shared, st, "bye").await;
        shared.close();
    }
}

fn pin_startup_check(cfg: &Value) {
    let cfgc = Cfg::new(cfg.clone());
    if !cfgc.b("pin_required", true) {
        log("pin_warnung", &[("grund", "pin_required_aus".into())]);
        return;
    }
    let hashes = pin_hashes(&cfgc);
    if hashes.is_empty() {
        log("pin_warnung", &[("grund", "kein_pin_hash".into())]);
    }
    for h in &hashes {
        let it: u64 = h.split('$').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        if it < 100_000 {
            log("pin_warnung", &[("grund", "pbkdf2_iterationen_niedrig".into()), ("iterationen", it.to_string())]);
        }
    }
    let n = std::cmp::max(4, cfgc.u("pin_min_len", 4));
    if n < 6 {
        log("pin_warnung", &[("grund", "pin_kurz_erlaubt".into()), ("pin_min_len", n.to_string()),
            ("hinweis", "PIN-Länge ist aus dem Hash nicht ableitbar; PIN mit mind. 6 Ziffern und pin_min_len 6 empfohlen".into())]);
    }
    if !cfgc.b("pin_signal_code", false) {
        log("pin_warnung", &[("grund", "kein_zweiter_faktor".into()),
            ("hinweis", "PIN geht unverschlüsselt über SIP (DTMF im Klartext zum Provider); pin_signal_code true empfohlen".into())]);
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let cfg = load_config();
    pin_startup_check(&cfg);
    // ONNX-VAD (Silero) und Smart Turn sind nicht portiert -> dokumentierter Fallback
    if cfg.get("vad_engine").and_then(|v| v.as_str()) == Some("silero") {
        log("silero_aus", &[("grund", "onnx-nicht-portiert".into()), ("nutze", "energie-vad".into())]);
    }
    if cfg.get("smart_turn_model").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false) {
        log("smart_turn_aus", &[("grund", "onnx-nicht-portiert".into()), ("nutze", "vad_end_ms".into())]);
    }
    let key_path = format!("{}/hermes-api-key", std::env::var("CREDENTIALS_DIRECTORY").unwrap_or_else(|_| "/nonexistent".into()));
    let api_key = std::env::var("VOICE_BRIDGE_HERMES_KEY").ok()
        .or_else(|| std::fs::read_to_string(&key_path).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let t = Instant::now();
    let phrases = load_phrases(&cfg).await;
    log("phrasen_geladen", &[("anzahl", phrases.len().to_string()), ("sekunden", format!("{:.1}", t.elapsed().as_secs_f64()))]);
    let wait_music = load_wait_music(&cfg);
    if !wait_music.is_empty() {
        log("wait_musik_geladen", &[("sekunden", format!("{:.1}", wait_music.len() as f64 / 2.0 / RATE))]);
    }
    let host = cfg.get("listen_host").and_then(|v| v.as_str()).unwrap_or("127.0.0.1").to_string();
    let port = cfg.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(9092) as u16;
    let bridge = Arc::new(Bridge {
        cfg: cfg.clone(),
        api_key,
        phrases,
        wait_music,
        calls: Mutex::new(0),
    });
    let listener = tokio::net::TcpListener::bind((host.as_str(), port)).await.expect("AudioSocket bind");
    log("voice-bridge lauscht", &[("adresse", format!("{}:{}", host, port)), ("vad", "energie".into()),
        ("smart_turn", "aus".into()),
        ("zweiter_faktor", if cfg.get("pin_signal_code").and_then(|v| v.as_bool()).unwrap_or(false) { "an".into() } else { "aus".into() }),
        ("tageslimit", format!("{}_anrufe/{}_min", cfg.get("max_calls_per_day").and_then(|v| v.as_u64()).unwrap_or(20),
            cfg.get("max_minutes_per_day").and_then(|v| v.as_f64()).unwrap_or(120.0) as u64))]);
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let b = bridge.clone();
                tokio::spawn(async move { b.handle(stream).await });
            }
            Err(_) => break,
        }
    }
}
