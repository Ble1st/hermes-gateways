//! privatius groupalarm-gateway 1.0.0 (2026-12-07)
//!
//! Fragt GroupAlarm (Personal Access Token des Besitzers) nach neuen Alarmen, meldet sie per
//! Signal (Spool -> privatius-health -> signal-broker, Stufe "alarm") und lässt parallel über den
//! telefon-Dienst anrufen. Zu-/Absage:
//!   - Signal: /ja <code> bzw. /nein <code> (Hermes-Befehl, geht nicht durchs Sprachmodell). Der
//!     Code steht nur in der Signal-Meldung an den Besitzer; Hermes sieht ihn nie.
//!   - Telefon: Taste 1 / 2 (der Anruf geht nur an die fest eingestellte Nummer).
//!   - In der GroupAlarm-App beantwortet: wird erkannt, Anruf wird beendet.
//!
//! Socket (JSON-Zeilen, eine Anfrage je Verbindung):
//!   {"op":"status"}                       offene/letzte Alarme, ohne Codes
//!   {"op":"antwort","code":"1234","ja":true}
//! 5 falsche Codes in 10 min -> 15 min Sperre + Alarm an den Besitzer.
//!
//! Test ohne GroupAlarm: root schreibt /var/lib/galarm-ctl/test ({"nonce":"..","anruf":true}).
//! Logs (stdout) enthalten keine Alarm-Inhalte und keine Codes.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const VERSION: &str = "1.1.0"; // 1.1.0 (2026-12-14): 6-stellige Codes, Sperre 3 statt 15 min
const FEHL_FENSTER: i64 = 600;
const FEHL_MAX: usize = 5;
const SPERRE_S: i64 = 180;

#[derive(Clone)]
struct Cfg {
    api_base: String,
    token_file: String,
    poll_s: u64,
    listen_socket: String,
    socket_mode: u32,
    notify_spool: String,
    telefon_socket: String,
    anruf: bool,
    state_path: String,
    status_path: String,
    ctl_dir: String,
    melde_neu_max_min: i64,
    code_ttl_h: i64,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct Alarm {
    id: i64,
    org: i64,
    code: String,
    event: String,
    text: String,
    ort: String,
    start: String,
    start_ts: i64,
    offen: bool,
    antwort: Option<String>,
    via: Option<String>,
    gemeldet: bool,
    gesehen_ts: i64,
    anruf: Option<String>,
    test: bool,
    ja: i64,
    nein: i64,
    unklar: i64,
}

#[derive(Serialize, Deserialize, Default)]
struct State {
    alarme: BTreeMap<String, Alarm>,
    fehl: Vec<i64>,
    sperre_bis: i64,
    test_nonce: String,
}

struct Inner {
    cfg: Cfg,
    st: State,
    user_id: Option<i64>,
    letzte_ok: i64,
    fehler: String,
    agent: ureq::Agent,
    states_gesehen: Vec<String>,
}

type Shared = Arc<Mutex<Inner>>;

fn jetzt() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn sperren(sh: &Shared) -> MutexGuard<'_, Inner> {
    sh.lock().unwrap_or_else(|e| e.into_inner())
}

fn log(ev: &str, mut v: Value) {
    if let Some(o) = v.as_object_mut() {
        o.insert("event".into(), json!(ev));
        o.insert("ts".into(), json!(jetzt()));
    }
    println!("{}", v);
}

fn kurz(s: &str, n: usize) -> String {
    let t: String = s.chars().map(|c| if c.is_control() && c != '\n' { ' ' } else { c }).collect();
    let t = t
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if t.chars().count() > n {
        t.chars().take(n.saturating_sub(1)).collect::<String>() + "…"
    } else {
        t
    }
}

fn cfg_laden() -> Cfg {
    let p = std::env::var("GALARM_CONFIG").unwrap_or_else(|_| "/app/galarm.json".into());
    let v: Value = fs::read_to_string(&p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!({}));
    let s = |k: &str, d: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or(d).to_string();
    let n = |k: &str, d: i64| v.get(k).and_then(|x| x.as_i64()).unwrap_or(d);
    Cfg {
        api_base: s("api_base", "https://app.groupalarm.com/api/v1").trim_end_matches('/').to_string(),
        token_file: s("token_file", "/run/cred/groupalarm-token"),
        poll_s: n("poll_s", 15).clamp(5, 300) as u64,
        listen_socket: s("listen_socket", "/run/alarm/alarm.sock"),
        socket_mode: n("socket_mode", 0o666) as u32,
        notify_spool: s("notify_spool", "/run/alarm-meldung"),
        telefon_socket: s("telefon_socket", "/run/telefon/telefon.sock"),
        anruf: v.get("anruf").and_then(|x| x.as_bool()).unwrap_or(true),
        state_path: s("state_path", "/var/lib/galarm/state.json"),
        status_path: s("status_path", "/var/lib/galarm/status.json"),
        ctl_dir: s("ctl_dir", "/run/ctl"),
        melde_neu_max_min: n("melde_neu_max_min", 30),
        code_ttl_h: n("code_ttl_h", 6),
    }
}

fn zufall_u32() -> u32 {
    let mut b = [0u8; 4];
    let ok = fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_ok();
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let x = u32::from_le_bytes(b);
    if ok { x } else { x ^ n.rotate_left(13) ^ (std::process::id() << 7) }
}

fn neuer_code(st: &State) -> String {
    loop {
        let c = format!("{:06}", zufall_u32() % 1_000_000);
        if !st.alarme.values().any(|a| a.offen && a.code == c) {
            return c;
        }
    }
}

fn atomar(path: &str, data: &str, mode: u32) -> std::io::Result<()> {
    let tmp = format!("{path}.tmp");
    {
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&tmp)?;
        f.write_all(data.as_bytes())?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)
}

fn speichern(cfg: &Cfg, st: &State) {
    if let Ok(s) = serde_json::to_string(st) {
        if let Err(e) = atomar(&cfg.state_path, &s, 0o600) {
            log("state_fehler", json!({"fehler": e.to_string()}));
        }
    }
}

fn notify(cfg: &Cfg, text: &str, level: &str) -> bool {
    let name = format!("{}/m.{}.{:08x}", cfg.notify_spool, jetzt() * 1000, zufall_u32());
    let body = json!({"text": format!("GroupAlarm: {}", text).chars().take(3000).collect::<String>(), "level": level});
    let r = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(0o400000 /* O_NOFOLLOW */)
        .open(&name)
        .and_then(|mut f| f.write_all(body.to_string().as_bytes()));
    if let Err(e) = &r {
        log("notify_fehler", json!({"fehler": e.to_string()}));
    }
    r.is_ok()
}

// --- GroupAlarm-API -------------------------------------------------------------------------------
fn token(cfg: &Cfg) -> Option<String> {
    let t = fs::read_to_string(&cfg.token_file).ok()?;
    let t = t.trim().to_string();
    if t.is_empty() || t.len() > 512 || !t.chars().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    Some(t)
}

fn fehlertext(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(c, _) => format!("HTTP {c}"),
        ureq::Error::Transport(t) => format!("Netz: {}", kurz(&t.to_string(), 120)),
    }
}

fn api_get(agent: &ureq::Agent, cfg: &Cfg, tok: &str, pfad: &str) -> Result<Value, String> {
    agent
        .get(&format!("{}{}", cfg.api_base, pfad))
        .set("Personal-Access-Token", tok)
        .set("Accept", "application/json")
        .call()
        .map_err(fehlertext)?
        .into_json::<Value>()
        .map_err(|e| format!("Antwort unlesbar: {}", kurz(&e.to_string(), 80)))
}

fn api_post(agent: &ureq::Agent, cfg: &Cfg, tok: &str, pfad: &str, body: &Value) -> Result<Value, String> {
    let r = agent
        .post(&format!("{}{}", cfg.api_base, pfad))
        .set("Personal-Access-Token", tok)
        .set("Accept", "application/json")
        .send_json(body.clone())
        .map_err(fehlertext)?;
    Ok(r.into_json::<Value>().unwrap_or(json!({})))
}

fn zeit(iso: &str) -> (i64, String) {
    match chrono::DateTime::parse_from_rfc3339(iso) {
        Ok(t) if t.timestamp() > 0 => {
            let l = t.with_timezone(&chrono_tz::Europe::Berlin);
            (t.timestamp(), l.format("%d.%m. %H:%M").to_string())
        }
        _ => (0, String::new()),
    }
}

fn gesetzt(v: Option<&Value>) -> bool {
    match v.and_then(|x| x.as_str()) {
        Some(s) => !s.is_empty() && !s.starts_with("0001-"),
        None => false,
    }
}

/// Ort aus optionalContent (Struktur ist frei): Adress-Texte und Koordinaten.
fn ort(v: &Value) -> String {
    let mut texte: Vec<String> = Vec::new();
    let (mut lat, mut lon): (Option<f64>, Option<f64>) = (None, None);
    fn lauf(v: &Value, tiefe: u8, texte: &mut Vec<String>, lat: &mut Option<f64>, lon: &mut Option<f64>) {
        if tiefe > 4 {
            return;
        }
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let k = k.to_lowercase();
                    let zahl = x.as_f64().or_else(|| x.as_str().and_then(|s| s.trim().parse::<f64>().ok()));
                    if (k == "lat" || k.contains("latitude")) && zahl.is_some() {
                        *lat = zahl;
                    } else if (k == "lng" || k == "lon" || k.contains("longitude")) && zahl.is_some() {
                        *lon = zahl;
                    } else if ["address", "adresse", "street", "strasse", "city", "ort", "location", "place"]
                        .iter()
                        .any(|w| k.contains(w))
                    {
                        if let Some(s) = x.as_str() {
                            if !s.trim().is_empty() && texte.len() < 3 {
                                texte.push(kurz(s, 120));
                            }
                        } else {
                            lauf(x, tiefe + 1, texte, lat, lon);
                        }
                    } else if x.is_object() || x.is_array() {
                        lauf(x, tiefe + 1, texte, lat, lon);
                    }
                }
            }
            Value::Array(a) => {
                for x in a.iter().take(10) {
                    lauf(x, tiefe + 1, texte, lat, lon);
                }
            }
            _ => {}
        }
    }
    lauf(v, 0, &mut texte, &mut lat, &mut lon);
    let mut out = texte.join(", ");
    if let (Some(a), Some(o)) = (lat, lon) {
        if a.abs() <= 90.0 && o.abs() <= 180.0 && !(a == 0.0 && o == 0.0) {
            if !out.is_empty() {
                out.push_str(" · ");
            }
            out.push_str(&format!("https://www.openstreetmap.org/?mlat={a:.5}&mlon={o:.5}#map=16/{a:.5}/{o:.5}"));
        }
    }
    out
}

fn eigene_antwort(a: &Value, uid: i64, gesehen: &mut Vec<String>) -> Option<String> {
    let fb = a.get("feedback")?.as_array()?;
    let f = fb.iter().find(|f| f.get("userID").and_then(|x| x.as_i64()) == Some(uid))?;
    let state = f.get("state").and_then(|x| x.as_str()).unwrap_or("").to_lowercase();
    if !gesehen.contains(&state) && gesehen.len() < 20 {
        gesehen.push(state.clone());
        log("feedback_state", json!({"state": state, "feedback": f.get("feedback"), "antwortzeit": gesetzt(f.get("responseTime"))}));
    }
    if state.contains("pos") || state.contains("accept") || state == "yes" || state == "ja" {
        return Some("ja".into());
    }
    if state.contains("neg") || state.contains("declin") || state.contains("reject") || state == "no" || state == "nein" {
        return Some("nein".into());
    }
    if gesetzt(f.get("responseTime")) {
        return Some(if f.get("feedback").and_then(|x| x.as_bool()) == Some(true) { "ja" } else { "nein" }.into());
    }
    None
}

fn alarm_text(a: &Alarm, cfg: &Cfg) -> String {
    let mut t = format!("🚨 ALARM {}", if a.event.is_empty() { "(ohne Einsatzname)" } else { &a.event });
    if a.test {
        t.push_str(" — TEST, keine echte Rückmeldung");
    }
    if !a.text.is_empty() {
        t.push_str(&format!("\n{}", a.text));
    }
    if !a.ort.is_empty() {
        t.push_str(&format!("\n📍 {}", a.ort));
    }
    t.push_str(&format!(
        "\n🕒 {} · Rückmeldungen: {} ja / {} nein / {} offen",
        if a.start.is_empty() { "?" } else { &a.start },
        a.ja,
        a.nein,
        a.unklar
    ));
    t.push_str(&format!("\nAntworten: /ja {}  oder  /nein {}", a.code, a.code));
    if cfg.anruf {
        t.push_str("\n📞 Anruf läuft parallel (Taste 1 = Zusage, 2 = Absage)");
    }
    t
}

fn sprechtext(a: &Alarm) -> String {
    let mut t = String::new();
    if a.test {
        t.push_str("Dies ist ein Test. ");
    }
    if !a.event.is_empty() {
        t.push_str(&format!("{}. ", a.event));
    }
    t.push_str(&a.text.replace('\n', ". "));
    kurz(&t, 600)
}

// --- Abfrage --------------------------------------------------------------------------------------
fn abfrage(sh: &Shared) -> Duration {
    let (cfg, agent, uid) = {
        let g = sperren(sh);
        (g.cfg.clone(), g.agent.clone(), g.user_id)
    };
    let normal = Duration::from_secs(cfg.poll_s);
    let tok = match token(&cfg) {
        Some(t) => t,
        None => {
            sperren(sh).fehler = "kein GroupAlarm-Token hinterlegt (sudo privatius-alarm token)".into();
            return Duration::from_secs(30);
        }
    };
    let uid = match uid {
        Some(u) => u,
        None => match api_get(&agent, &cfg, &tok, "/user/") {
            Ok(v) => match v.get("id").and_then(|x| x.as_i64()) {
                Some(u) => {
                    sperren(sh).user_id = Some(u);
                    log("benutzer", json!({"ok": true}));
                    u
                }
                None => {
                    sperren(sh).fehler = "Benutzer-ID fehlt in der Antwort".into();
                    return Duration::from_secs(60);
                }
            },
            Err(e) => {
                let warte = if e.contains("401") || e.contains("403") { 300 } else { 60 };
                sperren(sh).fehler = format!("Anmeldung: {e}");
                log("api_fehler", json!({"wo": "user", "fehler": e}));
                return Duration::from_secs(warte);
            }
        },
    };
    let liste = match api_get(&agent, &cfg, &tok, "/alarms/alarmed?limit=20&offset=0") {
        Ok(v) => v,
        Err(e) => {
            let warte = if e.contains("429") { 120 } else if e.contains("401") || e.contains("403") { 300 } else { 30 };
            if e.contains("401") {
                sperren(sh).user_id = None;
            }
            sperren(sh).fehler = format!("Abfrage: {e}");
            log("api_fehler", json!({"wo": "alarms", "fehler": e}));
            return Duration::from_secs(warte);
        }
    };
    let alarme: Vec<Value> = liste.get("alarms").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let n = jetzt();
    let mut neu: Vec<String> = Vec::new();
    let mut infos: Vec<(String, String)> = Vec::new();
    let mut auflegen: Vec<String> = Vec::new();
    {
        let mut g = sperren(sh);
        g.letzte_ok = n;
        g.fehler.clear();
        let mut gesehen = std::mem::take(&mut g.states_gesehen);
        for a in &alarme {
            let id = match a.get("id").and_then(|x| x.as_i64()) {
                Some(i) => i,
                None => continue,
            };
            let key = id.to_string();
            let beendet = gesetzt(a.get("endDate"));
            let antwort = eigene_antwort(a, uid, &mut gesehen);
            let q = a.get("feedbackQuantity").cloned().unwrap_or(json!({}));
            let zahl = |k: &str| q.get(k).and_then(|x| x.as_i64()).unwrap_or(0);
            let (ja, nein, unklar) = (zahl("positive"), zahl("negative"), zahl("unknown"));
            if let Some(s) = g.st.alarme.get_mut(&key) {
                s.gesehen_ts = n;
                s.ja = ja;
                s.nein = nein;
                s.unklar = unklar;
                if s.antwort.is_none() {
                    if let Some(x) = antwort {
                        s.antwort = Some(x.clone());
                        s.via = Some("App".into());
                        if s.gemeldet && s.offen {
                            infos.push((format!("{} in der GroupAlarm-App beantwortet: {}", s.event, if x == "ja" { "Zusage" } else { "Absage" }), "info".into()));
                            auflegen.push(key.clone());
                        }
                    }
                }
                if beendet && s.offen {
                    s.offen = false;
                    if s.gemeldet && s.antwort.is_none() {
                        infos.push((format!("Alarm {} wurde beendet (ohne deine Rückmeldung).", s.event), "info".into()));
                        auflegen.push(key.clone());
                    }
                }
                continue;
            }
            if beendet {
                continue;
            }
            let ev = a.get("event").cloned().unwrap_or(json!({}));
            let start_iso = a.get("startDate").and_then(|x| x.as_str()).unwrap_or("");
            let (start_ts, start) = zeit(start_iso);
            let melden = antwort.is_none() && (start_ts == 0 || n - start_ts <= cfg.melde_neu_max_min * 60);
            let code = neuer_code(&g.st);
            let al = Alarm {
                id,
                org: a.get("organizationID").and_then(|x| x.as_i64()).unwrap_or(0),
                code,
                event: kurz(ev.get("name").and_then(|x| x.as_str()).unwrap_or(""), 120),
                text: kurz(a.get("message").and_then(|x| x.as_str()).unwrap_or(""), 900),
                ort: ort(a.get("optionalContent").unwrap_or(&Value::Null)),
                start,
                start_ts,
                offen: true,
                antwort: antwort.clone(),
                via: antwort.as_ref().map(|_| "App".to_string()),
                gemeldet: melden,
                gesehen_ts: n,
                anruf: None,
                test: false,
                ja,
                nein,
                unklar,
            };
            log("alarm_neu", json!({"id": id, "melden": melden, "beantwortet": antwort.is_some()}));
            g.st.alarme.insert(key.clone(), al);
            if melden {
                neu.push(key);
            }
        }
        g.states_gesehen = gesehen;
        // offene Alarme, die nicht mehr in der Liste stehen: nach code_ttl_h schließen
        let ttl = cfg.code_ttl_h * 3600;
        for a in g.st.alarme.values_mut() {
            if a.offen && n - a.gesehen_ts.max(a.start_ts) > ttl {
                a.offen = false;
            }
        }
        g.st.alarme.retain(|_, a| a.offen || n - a.gesehen_ts < 7 * 86400);
        let cfg2 = g.cfg.clone();
        speichern(&cfg2, &g.st);
    }
    for (t, l) in infos {
        notify(&cfg, &t, &l);
    }
    for k in auflegen {
        telefon_abbrechen(&cfg, &k);
    }
    for k in neu {
        melden(sh, &k);
    }
    normal
}

fn melden(sh: &Shared, key: &str) {
    let (cfg, a) = {
        let g = sperren(sh);
        match g.st.alarme.get(key) {
            Some(a) => (g.cfg.clone(), a.clone()),
            None => return,
        }
    };
    if !notify(&cfg, &alarm_text(&a, &cfg), "alarm") {
        log("melden_fehler", json!({"id": a.id}));
    }
    if cfg.anruf {
        let sh2 = sh.clone();
        let k = key.to_string();
        let text = sprechtext(&a);
        thread::spawn(move || anruf(sh2, k, text));
    }
}

// --- Telefon --------------------------------------------------------------------------------------
fn telefon_anfrage(cfg: &Cfg, req: &Value, timeout_s: u64) -> Result<Value, String> {
    let mut s = UnixStream::connect(&cfg.telefon_socket).map_err(|e| format!("telefon nicht erreichbar: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(timeout_s))).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    s.write_all(format!("{}\n", req).as_bytes()).map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(s).take(65536).read_line(&mut line).map_err(|e| format!("telefon: {e}"))?;
    serde_json::from_str(&line).map_err(|_| "telefon: keine Antwort".to_string())
}

fn telefon_abbrechen(cfg: &Cfg, key: &str) {
    if cfg.anruf {
        let _ = telefon_anfrage(cfg, &json!({"op": "abbrechen", "ref": key}), 10);
    }
}

fn anruf(sh: Shared, key: String, text: String) {
    let cfg = sperren(&sh).cfg.clone();
    let r = telefon_anfrage(&cfg, &json!({"op": "anruf", "ref": key, "text": text}), 900);
    let ergebnis = match &r {
        Ok(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
            v.get("ergebnis").and_then(|x| x.as_str()).unwrap_or("?").to_string()
        }
        Ok(v) => format!("fehler: {}", kurz(v.get("error").and_then(|x| x.as_str()).unwrap_or("?"), 120)),
        Err(e) => format!("fehler: {}", kurz(e, 120)),
    };
    log("anruf_ende", json!({"id": key, "ergebnis": ergebnis.split(':').next().unwrap_or("")}));
    let event = {
        let mut g = sperren(&sh);
        let cfg2 = g.cfg.clone();
        let ev = g.st.alarme.get(&key).map(|a| a.event.clone()).unwrap_or_default();
        if let Some(a) = g.st.alarme.get_mut(&key) {
            a.anruf = Some(ergebnis.clone());
        }
        speichern(&cfg2, &g.st);
        ev
    };
    match ergebnis.as_str() {
        "ja" | "nein" => match antworten(&sh, &key, ergebnis == "ja", "Telefon") {
            Ok(t) => {
                notify(&cfg, &format!("📞 {t}"), "info");
            }
            Err(e) => {
                notify(&cfg, &format!("📞 Tastendruck für {event} nicht übernommen: {e}"), "warn");
            }
        },
        "abgebrochen" => {}
        "nicht_erreicht" | "keine_eingabe" | "aufgelegt" => {
            let offen = sperren(&sh).st.alarme.get(&key).map(|a| a.offen && a.antwort.is_none()).unwrap_or(false);
            if offen {
                let wie = match ergebnis.as_str() {
                    "nicht_erreicht" => "nicht angenommen",
                    "aufgelegt" => "ohne Taste aufgelegt",
                    _ => "keine Taste gedrückt",
                };
                notify(&cfg, &format!("📞 Anruf zu {event}: {wie}. Antwort weiter mit /ja bzw. /nein und Code."), "info");
            }
        }
        e => {
            notify(&cfg, &format!("📞 Anruf zu {event} ging nicht ({e}). Bitte per Signal antworten."), "warn");
        }
    }
}

// --- Antworten ------------------------------------------------------------------------------------
fn antworten(sh: &Shared, key: &str, ja: bool, via: &str) -> Result<String, String> {
    let (cfg, agent, uid, a) = {
        let g = sperren(sh);
        let a = g.st.alarme.get(key).cloned().ok_or("Alarm unbekannt")?;
        (g.cfg.clone(), g.agent.clone(), g.user_id, a)
    };
    let was = if ja { "Zusage" } else { "Absage" };
    if let Some(x) = &a.antwort {
        return Err(format!(
            "schon beantwortet: {} ({})",
            if x == "ja" { "Zusage" } else { "Absage" },
            a.via.clone().unwrap_or_default()
        ));
    }
    if !a.offen {
        return Err("Alarm ist schon beendet".into());
    }
    if !a.test {
        let tok = token(&cfg).ok_or("kein Token")?;
        let uid = uid.ok_or("Benutzer-ID noch unbekannt")?;
        let body = json!({"alarmID": a.id, "userID": uid, "response": ja});
        api_post(&agent, &cfg, &tok, "/messaging/feedback", &body).map_err(|e| format!("GroupAlarm: {e}"))?;
    }
    {
        let mut g = sperren(sh);
        if let Some(x) = g.st.alarme.get_mut(key) {
            x.antwort = Some(if ja { "ja" } else { "nein" }.into());
            x.via = Some(via.into());
        }
        let cfg2 = g.cfg.clone();
        speichern(&cfg2, &g.st);
    }
    log("antwort", json!({"id": a.id, "ja": ja, "via": via, "test": a.test}));
    if via != "Telefon" {
        telefon_abbrechen(&cfg, key);
    }
    Ok(format!(
        "{} {} an GroupAlarm gemeldet: {}{}",
        was,
        if via == "Telefon" { "per Taste" } else { "" },
        if a.event.is_empty() { "Alarm" } else { &a.event },
        if a.test { " (Test, nichts gesendet)" } else { "" }
    )
    .replace("  ", " "))
}

fn op_antwort(sh: &Shared, req: &Value) -> Value {
    let code: String = req.get("code").and_then(|x| x.as_str()).unwrap_or("").chars().filter(|c| c.is_ascii_digit()).collect();
    let ja = req.get("ja").and_then(|x| x.as_bool());
    let ja = match ja {
        Some(j) => j,
        None => return json!({"ok": false, "error": "ja fehlt"}),
    };
    let n = jetzt();
    let key = {
        let mut g = sperren(sh);
        if g.st.sperre_bis > n {
            return json!({"ok": false, "error": format!("gesperrt (zu viele falsche Codes), noch {} min", (g.st.sperre_bis - n) / 60 + 1)});
        }
        // gültig, solange der Alarm offen ist (abfrage() schließt ihn spätestens nach code_ttl_h)
        let treffer = g
            .st
            .alarme
            .iter()
            .find(|(_, a)| a.offen && a.antwort.is_none() && (a.code.len() == 4 || a.code.len() == 6) && a.code == code)
            .map(|(k, _)| k.clone());
        match treffer {
            Some(k) => k,
            None => {
                g.st.fehl.retain(|t| n - t < FEHL_FENSTER);
                g.st.fehl.push(n);
                let anz = g.st.fehl.len();
                let cfg = g.cfg.clone();
                let mut msg = "Code unbekannt oder Alarm schon beendet".to_string();
                if anz >= FEHL_MAX {
                    g.st.sperre_bis = n + SPERRE_S;
                    g.st.fehl.clear();
                    msg = "zu viele falsche Codes: 3 min gesperrt".into();
                    speichern(&cfg, &g.st);
                    drop(g);
                    notify(&cfg, "⚠️ 5 falsche Antwort-Codes in 10 min — /ja und /nein für 3 min gesperrt. Warst du das nicht, prüfe Hermes.", "alarm");
                } else {
                    speichern(&cfg, &g.st);
                }
                log("code_falsch", json!({"anzahl": anz}));
                return json!({"ok": false, "error": msg});
            }
        }
    };
    match antworten(sh, &key, ja, "Signal") {
        Ok(t) => json!({"ok": true, "text": t}),
        Err(e) => json!({"ok": false, "error": e}),
    }
}

fn op_status(sh: &Shared) -> Value {
    let g = sperren(sh);
    let n = jetzt();
    let mut liste: Vec<&Alarm> = g.st.alarme.values().collect();
    liste.sort_by_key(|a| -a.start_ts);
    let alarme: Vec<Value> = liste
        .iter()
        .take(8)
        .map(|a| {
            json!({"event": a.event, "text": kurz(&a.text, 300), "ort": a.ort, "start": a.start, "offen": a.offen,
                   "antwort": a.antwort, "via": a.via, "anruf": a.anruf, "test": a.test,
                   "rueckmeldungen": {"ja": a.ja, "nein": a.nein, "offen": a.unklar}})
        })
        .collect();
    let letzte = if g.letzte_ok > 0 { json!(n - g.letzte_ok) } else { Value::Null };
    json!({"ok": true, "version": VERSION, "token": token(&g.cfg).is_some(), "angemeldet": g.user_id.is_some(),
           "letzte_abfrage_s": letzte,
           "fehler": g.fehler, "anruf": g.cfg.anruf, "alarme": alarme})
}

// --- Socket ---------------------------------------------------------------------------------------
fn verbindung(sh: Shared, s: UnixStream) {
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let mut line = String::new();
    let mut r = match s.try_clone() {
        Ok(c) => BufReader::new(c),
        Err(_) => return,
    };
    if r.by_ref().take(8192).read_line(&mut line).is_err() {
        return;
    }
    let req: Value = serde_json::from_str(&line).unwrap_or(json!({}));
    let out = match req.get("op").and_then(|x| x.as_str()).unwrap_or("") {
        "status" => op_status(&sh),
        "antwort" => op_antwort(&sh, &req),
        _ => json!({"ok": false, "error": "unbekannte op"}),
    };
    let mut s = s;
    let _ = s.write_all(format!("{}\n", out).as_bytes());
}

fn server(sh: Shared) {
    let cfg = sperren(&sh).cfg.clone();
    let _ = fs::remove_file(&cfg.listen_socket);
    let l = match UnixListener::bind(&cfg.listen_socket) {
        Ok(l) => l,
        Err(e) => {
            log("socket_fehler", json!({"fehler": e.to_string()}));
            std::process::exit(1);
        }
    };
    let _ = fs::set_permissions(&cfg.listen_socket, fs::Permissions::from_mode(cfg.socket_mode));
    for c in l.incoming().flatten() {
        let sh = sh.clone();
        thread::spawn(move || verbindung(sh, c));
    }
}

// --- Test & Status --------------------------------------------------------------------------------
fn test_pruefen(sh: &Shared) {
    let cfg = sperren(sh).cfg.clone();
    let v: Value = match fs::read_to_string(format!("{}/test", cfg.ctl_dir)).ok().and_then(|s| serde_json::from_str(&s).ok()) {
        Some(v) => v,
        None => return,
    };
    let nonce = kurz(v.get("nonce").and_then(|x| x.as_str()).unwrap_or(""), 40);
    let key = {
        let mut g = sperren(sh);
        if nonce.is_empty() || nonce == g.st.test_nonce {
            return;
        }
        g.st.test_nonce = nonce.clone();
        let n = jetzt();
        let code = neuer_code(&g.st);
        let key = format!("test-{nonce}");
        let start = chrono::Utc::now().with_timezone(&chrono_tz::Europe::Berlin).format("%d.%m. %H:%M").to_string();
        g.st.alarme.insert(
            key.clone(),
            Alarm {
                id: -n,
                code,
                event: "Probealarm".into(),
                text: "Probealarm der privatius-Alarmkette. Bitte mit Ja oder Nein antworten.".into(),
                start,
                start_ts: n,
                offen: true,
                gemeldet: true,
                gesehen_ts: n,
                test: true,
                ..Default::default()
            },
        );
        let cfg2 = g.cfg.clone();
        speichern(&cfg2, &g.st);
        key
    };
    log("test", json!({"anruf": cfg.anruf}));
    melden(sh, &key);
}

fn status_schreiben(sh: &Shared) {
    let g = sperren(sh);
    let n = jetzt();
    let offen = g.st.alarme.values().filter(|a| a.offen && !a.test).count();
    let v = json!({"version": VERSION, "ts": n, "letzte_ok": g.letzte_ok, "fehler": g.fehler,
                   "token": token(&g.cfg).is_some(), "angemeldet": g.user_id.is_some(), "offen": offen,
                   "gesperrt": g.st.sperre_bis > n});
    let _ = atomar(&g.cfg.status_path, &v.to_string(), 0o644);
}

fn main() {
    // --version ist ein Operator-Flag der CLI (keine Fernangriffsfläche, keine Sicherheitsentscheidung)
    if std::env::args().nth(1).as_deref() == Some("--version") { // nosemgrep: args
        println!("galarm {VERSION}");
        return;
    }
    let cfg = cfg_laden();
    let st: State = fs::read_to_string(&cfg.state_path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(25))
        .user_agent(&format!("privatius-galarm/{VERSION}"))
        .build();
    // Erster Lauf ohne Zustand: vorhandene Alarme still übernehmen, nur ganz frische melden (melde_neu_max_min)
    let sh: Shared = Arc::new(Mutex::new(Inner {
        cfg: cfg.clone(),
        st,
        user_id: None,
        letzte_ok: 0,
        fehler: String::new(),
        agent,
        states_gesehen: Vec::new(),
    }));
    {
        let sh = sh.clone();
        thread::spawn(move || server(sh));
    }
    log("start", json!({"version": VERSION, "poll_s": cfg.poll_s, "anruf": cfg.anruf}));
    loop {
        let warte = abfrage(&sh);
        test_pruefen(&sh);
        status_schreiben(&sh);
        let ende = jetzt() + warte.as_secs() as i64;
        while jetzt() < ende {
            thread::sleep(Duration::from_secs(1));
            test_pruefen(&sh);
        }
    }
}
