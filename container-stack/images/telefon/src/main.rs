//! privatius telefon 1.0.0 (2026-12-07) — Alarm-Anrufe über Asterisk (AudioSocket).
//!
//! Ablauf je Anruf (Anfrage vom groupalarm-gateway über den Unix-Socket):
//!   1. Ansage mit Piper erzeugen (tts.sock, WAV 22,05 kHz -> 8 kHz slin)
//!   2. Call-File in den Asterisk-Spool (Kanal PJSIP/<ziel>@<trunk>, Context alarm-anruf)
//!   3. Asterisk ruft an; nach dem Abheben verbindet der Dialplan per AudioSocket(<uuid>) hierher
//!   4. Ansage + Menü, Taste 1 = Zusage, 2 = Absage, 0 = wiederholen; Ergebnis an den Aufrufer
//! Angerufen wird nur die fest eingestellte Nummer (telefon.json, nur auf dem Server). Die Anfrage
//! enthält keine Nummer. Tageslimit für Anrufe. Logs ohne Inhalte und ohne Nummern.
//!
//! Socket (JSON-Zeilen):
//!   {"op":"anruf","ref":"..","text":".."} -> {"ok":true,"ergebnis":"ja|nein|keine_eingabe|aufgelegt|nicht_erreicht|abgebrochen|limit"}
//!   {"op":"abbrechen","ref":".."}         -> laufenden Anruf zu ref beenden (z. B. per Signal beantwortet)
//!   {"op":"status"}

use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = "1.0.1";
const RATE: u32 = 8000;
const FRAME: usize = 160; // 20 ms bei 8 kHz

#[derive(Clone)]
struct Cfg {
    listen_socket: String,
    socket_mode: u32,
    audiosocket: String,
    tts_socket: String,
    spool: String,
    trunk: String,
    ziel: String,
    wartezeit_s: u64,
    versuche: u64,
    max_anrufe_tag: u64,
    state_dir: String,
}

struct Glob {
    cfg: Cfg,
    pending: Mutex<HashMap<[u8; 16], Sender<TcpStream>>>,
    erledigt: Mutex<HashSet<[u8; 16]>>,
    abbruch: Mutex<HashSet<String>>,
    aktiv: Mutex<Option<String>>,
    anruf_lock: Mutex<()>,
    phrasen: Mutex<HashMap<String, Arc<Vec<i16>>>>,
    tag: Mutex<(u64, u64)>,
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

fn cfg_laden() -> Result<Cfg, String> {
    let p = std::env::var("TELEFON_CONFIG").unwrap_or_else(|_| "/app/telefon.json".into());
    let v: Value = serde_json::from_str(&fs::read_to_string(&p).map_err(|e| format!("{p}: {e}"))?)
        .map_err(|e| format!("{p}: {e}"))?;
    let s = |k: &str, d: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or(d).to_string();
    let n = |k: &str, d: u64| v.get(k).and_then(|x| x.as_u64()).unwrap_or(d);
    let c = Cfg {
        listen_socket: s("listen_socket", "/run/telefon/telefon.sock"),
        socket_mode: n("socket_mode", 0o666) as u32,
        audiosocket: s("audiosocket", "127.0.0.1:9093"),
        tts_socket: s("tts_socket", "/run/tts/tts.sock"),
        spool: s("spool", "/var/spool/asterisk"),
        trunk: s("trunk", "sipload"),
        ziel: s("ziel", ""),
        wartezeit_s: n("wartezeit_s", 45).clamp(15, 90),
        versuche: n("versuche", 2).clamp(1, 3),
        max_anrufe_tag: n("max_anrufe_tag", 20).clamp(1, 100),
        state_dir: s("state_dir", "/var/lib/telefon"),
    };
    let z = c.ziel.strip_prefix('+').unwrap_or(&c.ziel);
    if !c.ziel.is_empty() && (z.len() < 6 || z.len() > 20 || !z.chars().all(|x| x.is_ascii_digit())) {
        return Err("ziel ungültig (nur Ziffern, optional mit +)".into());
    }
    if c.trunk.is_empty() || !c.trunk.chars().all(|x| x.is_ascii_alphanumeric() || x == '-' || x == '_') {
        return Err("trunk ungültig".into());
    }
    Ok(c)
}

fn zufall16() -> [u8; 16] {
    let mut b = [0u8; 16];
    if fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        b = n.to_le_bytes();
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}

fn uuid_text(b: &[u8; 16]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

// --- Audio ----------------------------------------------------------------------------------------
fn b64(s: &str) -> Result<Vec<u8>, String> {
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

/// WAV (PCM 16 bit) -> Samples (mono, f32) + Rate
fn wav(b: &[u8]) -> Result<(Vec<f32>, u32), String> {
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
                return Err("WAV-Format nicht 16 bit".into());
            }
            let k = kanaele as usize;
            let x: Vec<f32> = b[d..e]
                .chunks_exact(2 * k)
                .map(|f| i16::from_le_bytes([f[0], f[1]]) as f32)
                .collect();
            return Ok((x, rate));
        }
        i = d + len + (len & 1);
    }
    Err("WAV ohne Daten".into())
}

/// Bandbegrenzte Umrechnung (gefensterter Sinc, Hann) auf 8 kHz
fn umrechnen(x: &[f32], von: u32) -> Vec<i16> {
    let y: Vec<f64> = if von == RATE { x.iter().map(|v| *v as f64).collect() } else { sinc(x, von) };
    // auf ~70 % Vollaussteuerung bringen: Piper steuert bis zum Anschlag aus, am Telefon verzerrt das
    let spitze = y.iter().fold(0.0f64, |a, v| a.max(v.abs())).max(1.0);
    let f = 23000.0 / spitze;
    y.iter().map(|v| (v * f).clamp(-32768.0, 32767.0) as i16).collect()
}

fn sinc(x: &[f32], von: u32) -> Vec<f64> {
    let ratio = von as f64 / RATE as f64;
    let fc = 0.45 * (RATE.min(von) as f64) / von as f64; // Grenzfrequenz relativ zur Eingangsrate
    let half = 24i64;
    let n_out = (x.len() as f64 / ratio) as usize;
    let mut out = Vec::with_capacity(n_out);
    for i in 0..n_out {
        let t = i as f64 * ratio;
        let c = t.floor() as i64;
        let mut sum = 0.0f64;
        for k in (c - half + 1)..=(c + half) {
            if k < 0 || k as usize >= x.len() {
                continue;
            }
            let d = t - k as f64;
            let w = 0.5 + 0.5 * (std::f64::consts::PI * d / half as f64).cos();
            let z = 2.0 * fc * d;
            let s = if z.abs() < 1e-9 { 1.0 } else { (std::f64::consts::PI * z).sin() / (std::f64::consts::PI * z) };
            sum += x[k as usize] as f64 * 2.0 * fc * s * w;
        }
        out.push(sum);
    }
    out
}

fn tts(cfg: &Cfg, text: &str) -> Result<Vec<i16>, String> {
    let mut s = UnixStream::connect(&cfg.tts_socket).map_err(|e| format!("tts nicht erreichbar: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(120))).ok();
    s.write_all(format!("{}\n", json!({"text": text, "speed": 0.95})).as_bytes()).map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(s).take(32 << 20).read_line(&mut line).map_err(|e| format!("tts: {e}"))?;
    let v: Value = serde_json::from_str(&line).map_err(|_| "tts: Antwort unlesbar".to_string())?;
    if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        return Err(format!("tts: {}", v.get("error").and_then(|x| x.as_str()).unwrap_or("?")));
    }
    let (x, rate) = wav(&b64(v.get("wav_b64").and_then(|x| x.as_str()).unwrap_or(""))?)?;
    let mut out = umrechnen(&x, rate);
    out.extend(std::iter::repeat(0).take(RATE as usize / 4)); // 250 ms Pause danach
    Ok(out)
}

const PHRASEN: &[(&str, &str)] = &[
    ("menu", "Für Zusage drücke die 1. Für Absage die 2. Zum Wiederholen die 0."),
    ("ja", "Zusage wird an GroupAlarm gemeldet. Auf Wiederhören."),
    ("nein", "Absage wird an GroupAlarm gemeldet. Auf Wiederhören."),
    ("keine", "Keine Eingabe erkannt. Du kannst per Signal antworten. Auf Wiederhören."),
    ("erledigt", "Dieser Alarm ist bereits beantwortet. Auf Wiederhören."),
];

fn phrase(g: &Glob, name: &str) -> Arc<Vec<i16>> {
    if let Some(p) = m(&g.phrasen).get(name) {
        return p.clone();
    }
    let text = PHRASEN.iter().find(|(n, _)| *n == name).map(|(_, t)| *t).unwrap_or("");
    let a = Arc::new(tts(&g.cfg, text).unwrap_or_else(|e| {
        log("tts_fehler", json!({"phrase": name, "fehler": e}));
        vec![0; RATE as usize / 2]
    }));
    m(&g.phrasen).insert(name.to_string(), a.clone());
    a
}

// --- AudioSocket ----------------------------------------------------------------------------------
enum Ein {
    Taste(char),
    Ende,
}

fn rahmen_lesen(s: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 3];
    s.read_exact(&mut h)?;
    let len = u16::from_be_bytes([h[1], h[2]]) as usize;
    let mut d = vec![0u8; len];
    s.read_exact(&mut d)?;
    Ok((h[0], d))
}

fn leser(mut s: TcpStream, tx: Sender<Ein>) {
    loop {
        match rahmen_lesen(&mut s) {
            Ok((0x03, d)) if !d.is_empty() => {
                let _ = tx.send(Ein::Taste(d[0] as char));
            }
            Ok((0x10, _)) | Ok((0x01, _)) | Ok((0x03, _)) => {}
            _ => {
                let _ = tx.send(Ein::Ende);
                return;
            }
        }
    }
}

struct Gespraech<'a> {
    s: TcpStream,
    rx: Receiver<Ein>,
    g: &'a Glob,
    refid: String,
}

enum Halt {
    Taste(char),
    Ende,
    Abbruch,
}

impl Gespraech<'_> {
    fn abgebrochen(&self) -> bool {
        m(&self.g.abbruch).contains(&self.refid)
    }

    /// spielt Samples (oder Stille, wenn leer, für `stille_ms`) im 20-ms-Takt; Taste/Ende unterbricht
    fn spielen(&mut self, x: &[i16], stille_ms: u64, unterbrechbar: bool) -> Option<Halt> {
        let frames = if x.is_empty() { (stille_ms / 20) as usize } else { x.len().div_ceil(FRAME) };
        let t0 = Instant::now();
        let mut buf = Vec::with_capacity(3 + FRAME * 2);
        for i in 0..frames {
            loop {
                match self.rx.try_recv() {
                    Ok(Ein::Taste(c)) if unterbrechbar => return Some(Halt::Taste(c)),
                    Ok(Ein::Taste(_)) => continue,
                    Ok(Ein::Ende) | Err(TryRecvError::Disconnected) => return Some(Halt::Ende),
                    Err(TryRecvError::Empty) => break,
                }
            }
            if i % 25 == 0 && unterbrechbar && self.abgebrochen() {
                return Some(Halt::Abbruch);
            }
            buf.clear();
            buf.push(0x10);
            buf.extend_from_slice(&((FRAME * 2) as u16).to_be_bytes());
            for k in 0..FRAME {
                let v = x.get(i * FRAME + k).copied().unwrap_or(0);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            if self.s.write_all(&buf).is_err() {
                return Some(Halt::Ende);
            }
            let soll = t0 + Duration::from_millis(20 * (i as u64 + 1));
            let n = Instant::now();
            if soll > n {
                thread::sleep(soll - n);
            }
        }
        None
    }

    fn auflegen(&mut self) {
        let _ = self.s.write_all(&[0x00, 0x00, 0x00]);
    }
}

fn gespraech(g: &Glob, s: TcpStream, refid: &str, ansage: &[i16]) -> &'static str {
    s.set_nodelay(true).ok();
    s.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let (tx, rx) = channel();
    match s.try_clone() {
        Ok(r) => {
            thread::spawn(move || leser(r, tx));
        }
        Err(_) => return "fehler",
    }
    let mut gs = Gespraech { s, rx, g, refid: refid.to_string() };
    let menu = phrase(g, "menu");
    gs.spielen(&[], 300, false);
    for _runde in 0..3 {
        let halt = gs
            .spielen(ansage, 0, true)
            .or_else(|| gs.spielen(&menu, 0, true))
            .or_else(|| gs.spielen(&[], 8000, true));
        match halt {
            Some(Halt::Taste('1')) | Some(Halt::Taste('2')) => {
                let ja = matches!(halt, Some(Halt::Taste('1')));
                let p = phrase(g, if ja { "ja" } else { "nein" });
                gs.spielen(&p, 0, false);
                gs.spielen(&[], 300, false);
                gs.auflegen();
                return if ja { "ja" } else { "nein" };
            }
            Some(Halt::Ende) => return "aufgelegt",
            Some(Halt::Abbruch) => {
                let p = phrase(g, "erledigt");
                gs.spielen(&p, 0, false);
                gs.auflegen();
                return "abgebrochen";
            }
            _ => continue, // 0, andere Taste oder keine Eingabe: wiederholen
        }
    }
    let p = phrase(g, "keine");
    gs.spielen(&p, 0, false);
    gs.auflegen();
    "keine_eingabe"
}

fn audiosocket_server(g: Arc<Glob>) {
    let l = match TcpListener::bind(&g.cfg.audiosocket) {
        Ok(l) => l,
        Err(e) => {
            log("audiosocket_fehler", json!({"fehler": e.to_string()}));
            std::process::exit(1);
        }
    };
    for c in l.incoming().flatten() {
        let g = g.clone();
        thread::spawn(move || {
            let mut c = c;
            if !c.peer_addr().map(|a| a.ip().is_loopback()).unwrap_or(false) {
                return;
            }
            c.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let id: [u8; 16] = match rahmen_lesen(&mut c) {
                Ok((0x01, d)) if d.len() == 16 => d.try_into().unwrap_or([0; 16]),
                _ => return,
            };
            c.set_read_timeout(None).ok();
            let tx = m(&g.pending).remove(&id);
            match tx {
                Some(tx) => {
                    let _ = tx.send(c);
                }
                None => {
                    // abgebrochener/alter Anruf wurde doch noch angenommen: kurz ansagen, auflegen
                    if m(&g.erledigt).remove(&id) {
                        let p = phrase(&g, "erledigt");
                        let (_tx, rx) = channel();
                        let mut gs = Gespraech { s: c, rx, g: &g, refid: String::new() };
                        gs.spielen(&p, 0, false);
                        gs.auflegen();
                    } else {
                        log("audiosocket_unbekannt", json!({}));
                        let _ = c.write_all(&[0x00, 0x00, 0x00]);
                    }
                }
            }
        });
    }
}

// --- Anruf ----------------------------------------------------------------------------------------
fn callfile(cfg: &Cfg, id: &[u8; 16]) -> Result<String, String> {
    let u = uuid_text(id);
    let tmpd = format!("{}/tmp", cfg.spool);
    let outd = format!("{}/outgoing", cfg.spool);
    fs::create_dir_all(&tmpd).map_err(|e| e.to_string())?;
    fs::create_dir_all(&outd).map_err(|e| e.to_string())?;
    let inhalt = format!(
        "Channel: PJSIP/{}@{}\nMaxRetries: {}\nRetryTime: 15\nWaitTime: {}\nContext: alarm-anruf\nExtension: s\nPriority: 1\nSetvar: AS_UUID={}\nArchive: no\n",
        cfg.ziel,
        cfg.trunk,
        cfg.versuche - 1,
        cfg.wartezeit_s,
        u
    );
    let tmp = format!("{tmpd}/{u}.call");
    fs::write(&tmp, inhalt).map_err(|e| e.to_string())?;
    let ziel = format!("{outd}/{u}.call");
    fs::rename(&tmp, &ziel).map_err(|e| e.to_string())?;
    Ok(ziel)
}

fn tag_zaehlen(g: &Glob) -> Result<u64, ()> {
    let heute = jetzt() / 86400;
    let mut t = m(&g.tag);
    if t.0 != heute {
        *t = (heute, 0);
    }
    if t.1 >= g.cfg.max_anrufe_tag {
        return Err(());
    }
    t.1 += 1;
    let _ = fs::write(format!("{}/tag.json", g.cfg.state_dir), json!({"tag": t.0, "anrufe": t.1}).to_string());
    Ok(t.1)
}

fn anruf(g: &Glob, refid: &str, text: &str) -> Value {
    if g.cfg.ziel.is_empty() {
        return json!({"ok": false, "error": "keine Zielnummer eingestellt (sudo privatius-alarm nummer)"});
    }
    let _l = m(&g.anruf_lock);
    if m(&g.abbruch).remove(refid) {
        return json!({"ok": true, "ergebnis": "abgebrochen"});
    }
    if tag_zaehlen(g).is_err() {
        log("limit", json!({}));
        return json!({"ok": true, "ergebnis": "limit"});
    }
    let t0 = Instant::now();
    let id = zufall16();
    let (tx, rx) = channel();
    m(&g.pending).insert(id, tx);
    *m(&g.aktiv) = Some(refid.to_string());
    let pfad = match callfile(&g.cfg, &id) {
        Ok(p) => p,
        Err(e) => {
            m(&g.pending).remove(&id);
            *m(&g.aktiv) = None;
            log("callfile_fehler", json!({"fehler": e}));
            return json!({"ok": false, "error": format!("Call-File: {e}")});
        }
    };
    log("anruf_start", json!({}));
    // Ansage erzeugen, während es klingelt (nimmt jemand vorher ab, wartet die Verbindung im Kanal)
    let ansage = match tts(&g.cfg, &format!("Alarm von GroupAlarm. {text}")) {
        Ok(a) => a,
        Err(e) => {
            log("tts_fehler", json!({"fehler": e}));
            // ohne Ansage trotzdem: Menü erklärt die Tasten, Details stehen in Signal
            vec![0; RATE as usize / 2]
        }
    };
    phrase(g, "menu");
    log("ansage_bereit", json!({"tts_s": t0.elapsed().as_secs_f32()}));
    let frist = Instant::now() + Duration::from_secs((g.cfg.wartezeit_s + 20) * g.cfg.versuche + 30);
    let stream = loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(s) => break Some(s),
            Err(RecvTimeoutError::Timeout) => {
                if m(&g.abbruch).contains(refid) || Instant::now() > frist {
                    break None;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break None,
        }
    };
    let ergebnis = match stream {
        Some(s) => {
            log("angenommen", json!({"nach_s": t0.elapsed().as_secs()}));
            gespraech(g, s, refid, &ansage)
        }
        None => {
            m(&g.pending).remove(&id);
            let _ = fs::remove_file(&pfad); // klingelt es noch, sagt "erledigt" an, falls doch abgenommen wird
            m(&g.erledigt).insert(id);
            if m(&g.abbruch).contains(refid) { "abgebrochen" } else { "nicht_erreicht" }
        }
    };
    m(&g.abbruch).remove(refid);
    *m(&g.aktiv) = None;
    log("anruf_ende", json!({"ergebnis": ergebnis, "sekunden": t0.elapsed().as_secs()}));
    let _ = fs::write(
        format!("{}/letzter.json", g.cfg.state_dir),
        json!({"ts": jetzt(), "ergebnis": ergebnis, "sekunden": t0.elapsed().as_secs()}).to_string(),
    );
    json!({"ok": true, "ergebnis": ergebnis})
}

fn verbindung(g: Arc<Glob>, s: UnixStream) {
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut line = String::new();
    let mut r = match s.try_clone() {
        Ok(c) => BufReader::new(c),
        Err(_) => return,
    };
    if r.by_ref().take(16384).read_line(&mut line).is_err() {
        return;
    }
    let req: Value = serde_json::from_str(&line).unwrap_or(json!({}));
    let refid: String = req
        .get("ref")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(40)
        .collect();
    let out = match req.get("op").and_then(|x| x.as_str()).unwrap_or("") {
        "anruf" => {
            let text: String = req.get("text").and_then(|x| x.as_str()).unwrap_or("").chars().take(800).collect();
            anruf(&g, &refid, &text)
        }
        "abbrechen" => {
            if !refid.is_empty() {
                m(&g.abbruch).insert(refid);
            }
            json!({"ok": true})
        }
        "status" => {
            let t = *m(&g.tag);
            json!({"ok": true, "version": VERSION, "laeuft": m(&g.aktiv).is_some(),
                   "anrufe_heute": if t.0 == jetzt() / 86400 { t.1 } else { 0 },
                   "ziel_gesetzt": !g.cfg.ziel.is_empty()})
        }
        _ => json!({"ok": false, "error": "unbekannte op"}),
    };
    let mut s = s;
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let _ = s.write_all(format!("{}\n", out).as_bytes());
}

fn main() {
    // --version ist ein Operator-Flag der CLI (keine Fernangriffsfläche, keine Sicherheitsentscheidung)
    if std::env::args().nth(1).as_deref() == Some("--version") { // nosemgrep: args
        println!("telefon {VERSION}");
        return;
    }
    let cfg = match cfg_laden() {
        Ok(c) => c,
        Err(e) => {
            log("config_fehler", json!({"fehler": e}));
            std::process::exit(1);
        }
    };
    let tag = fs::read_to_string(format!("{}/tag.json", cfg.state_dir))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .map(|v| (v["tag"].as_u64().unwrap_or(0), v["anrufe"].as_u64().unwrap_or(0)))
        .unwrap_or((0, 0));
    let g = Arc::new(Glob {
        cfg: cfg.clone(),
        pending: Mutex::new(HashMap::new()),
        erledigt: Mutex::new(HashSet::new()),
        abbruch: Mutex::new(HashSet::new()),
        aktiv: Mutex::new(None),
        anruf_lock: Mutex::new(()),
        phrasen: Mutex::new(HashMap::new()),
        tag: Mutex::new(tag),
    });
    {
        let g = g.clone();
        thread::spawn(move || audiosocket_server(g));
    }
    {
        // Phrasen vorab erzeugen (Piper kann beim ersten Mal ein paar Sekunden brauchen)
        let g = g.clone();
        thread::spawn(move || {
            for (n, _) in PHRASEN {
                phrase(&g, n);
            }
        });
    }
    let _ = fs::remove_file(&cfg.listen_socket);
    let l = match UnixListener::bind(&cfg.listen_socket) {
        Ok(l) => l,
        Err(e) => {
            log("socket_fehler", json!({"fehler": e.to_string()}));
            std::process::exit(1);
        }
    };
    let _ = fs::set_permissions(&cfg.listen_socket, fs::Permissions::from_mode(cfg.socket_mode));
    log("start", json!({"version": VERSION, "ziel_gesetzt": !cfg.ziel.is_empty(), "trunk": cfg.trunk}));
    for c in l.incoming().flatten() {
        let g = g.clone();
        thread::spawn(move || verbindung(g, c));
    }
}
