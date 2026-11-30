//! PIN-Zugang (PBKDF2), Sperrlogik (zwei Fenster), Telefon-Code als zweiter
//! Faktor, Tageslimits und die serverweiten Schalter (NOTAUS/Ruhe, nur stat).
use serde_json::{json, Value};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use sha2::Sha256;

pub struct Cfg(Value);

impl Cfg {
    pub fn new(v: Value) -> Self {
        Cfg(v)
    }
    pub fn u(&self, k: &str, d: u64) -> u64 {
        self.0.get(k).and_then(|v| v.as_u64()).unwrap_or(d)
    }
    pub fn f(&self, k: &str, d: f64) -> f64 {
        self.0.get(k).and_then(|v| v.as_f64()).unwrap_or(d)
    }
    pub fn s<'a>(&'a self, k: &str, d: &'a str) -> &'a str {
        self.0.get(k).and_then(|v| v.as_str()).unwrap_or(d)
    }
    pub fn b(&self, k: &str, d: bool) -> bool {
        self.0.get(k).and_then(|v| v.as_bool()).unwrap_or(d)
    }
    pub fn raw(&self) -> &Value {
        &self.0
    }
}

pub fn pin_hashes(cfg: &Cfg) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(h) = std::fs::read_to_string(cfg.s("pin_file", "")) {
        out.push(h.trim().to_string());
    }
    let test = cfg.s("pin_test_file", "");
    if let Ok(st) = std::fs::metadata(test) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
        let mtime = st.mtime() as f64;
        if st.uid() == 0 && now - mtime < cfg.u("pin_test_max_age", 900) as f64 {
            if let Ok(h) = std::fs::read_to_string(test) {
                out.push(h.trim().to_string());
            }
        }
    }
    out.into_iter().filter(|h| h.starts_with("pbkdf2_sha256$")).collect()
}

pub fn pin_ok(pin: &str, hashes: &[String], cfg: &Cfg) -> bool {
    let mut ok = false;
    for h in hashes {
        let parts: Vec<&str> = h.split('$').collect();
        if parts.len() != 4 {
            continue;
        }
        let Ok(it) = parts[1].parse::<u32>() else { continue };
        let Ok(salt) = hex::decode(parts[2]) else { continue };
        let mut got = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(pin.as_bytes(), &salt, it, &mut got);
        ok |= constant_eq(&hex::encode(got), parts[3]);
    }
    ok && pin.chars().count() >= std::cmp::max(4, cfg.u("pin_min_len", 4) as usize)
}

fn constant_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// pin-state.json lesen (mit Normalisierung); update(st) anwenden und atomar schreiben.
pub fn pin_state(cfg: &Cfg, update: Option<&dyn Fn(&mut Value)>) -> Value {
    let path = cfg.s("pin_state", "");
    let mut st: Value = std::fs::read_to_string(path).ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or(json!({}));
    if !st.is_object() {
        st = json!({});
    }
    if st.get("fails").and_then(|v| v.as_array()).is_none() {
        st["fails"] = json!([]);
    }
    if st.get("locked").and_then(|v| v.as_bool()).is_none() {
        st["locked"] = json!(false);
    }
    let keep = std::cmp::max(cfg.u("pin_lock_window", 86400), cfg.u("pin_lock_window_long", 30 * 86400)) as f64;
    let now = crate::now_ts();
    let fails: Vec<Value> = st.get("fails").and_then(|v| v.as_array()).cloned().unwrap_or_default()
        .into_iter()
        .filter(|t| t.as_f64().map(|x| now - x < keep).unwrap_or(false))
        .collect();
    let fails: Vec<Value> = if fails.len() > 1000 { fails[failed_index(&fails)..].to_vec() } else { fails };
    st["fails"] = Value::Array(fails);
    if let Some(u) = update {
        u(&mut st);
        let tmp = format!("{}.tmp", path);
        if std::fs::write(&tmp, serde_json::to_vec(&st).unwrap_or_default()).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
    st
}

fn failed_index(v: &[Value]) -> usize {
    v.len().saturating_sub(1000)
}

/// Sperrgrund oder None; nur Fehlversuche NACH der letzten Sperre zaehlen.
pub fn pin_lock_reason(st: &Value, cfg: &Cfg, now: f64) -> Option<String> {
    let since = st.get("locked_at").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let fails: Vec<f64> = st.get("fails").and_then(|v| v.as_array()).cloned().unwrap_or_default()
        .iter().filter_map(|t| t.as_f64()).filter(|t| *t > since).collect();
    let short = fails.iter().filter(|t| now - **t < cfg.u("pin_lock_window", 86400) as f64).count();
    let long_ = fails.iter().filter(|t| now - **t < cfg.u("pin_lock_window_long", 30 * 86400) as f64).count();
    if short as u64 >= cfg.u("pin_lock_fails", 5) {
        return Some(format!("{} falsche PIN-/Code-Eingaben in {} h", short, cfg.u("pin_lock_window", 86400) / 3600));
    }
    if long_ as u64 >= cfg.u("pin_lock_fails_long", 10) {
        return Some(format!("{} falsche PIN-/Code-Eingaben in {} Tagen", long_, cfg.u("pin_lock_window_long", 30 * 86400) / 86400));
    }
    None
}

/// Einen Fehlversuch eintragen (nur unter dem Bridge-Lock) -> (Sperrgrund|None, Anzahl).
pub fn pin_fail_record(cfg: &Cfg) -> (Option<String>, usize) {
    let now = crate::now_ts();
    let why_cell = std::cell::RefCell::new(None);
    let n;
    {
        let upd = |st: &mut Value| {
            let mut fails = st.get("fails").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            fails.push(json!(now));
            st["fails"] = Value::Array(fails);
            *why_cell.borrow_mut() = pin_lock_reason(st, cfg, now);
            if why_cell.borrow().is_some() {
                st["locked"] = json!(true);
                st["locked_at"] = json!(now);
            }
        };
        let st = pin_state(cfg, Some(&upd));
        n = st.get("fails").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    }
    (why_cell.into_inner(), n)
}

// ---- serverweite Schalter (nur stat) ----

/// Datei vorhanden? Nur stat; jeder andere Fehler gilt als aktiv (fail closed).
pub fn flag_aktiv(path: &str) -> bool {
    match std::fs::metadata(path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) if e.raw_os_error() == Some(20) => false, // ENOTDIR
        Err(_) => true,
    }
}

// ---- Tageslimits ----

/// Datum (ISO) des Servers in lokaler Zeit (Europe/Berlin, soweit eingestellt).
pub fn heute(now: f64) -> String {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t = now as i64 as libc::time_t;
    unsafe { libc::localtime_r(&t, &mut tm) };
    format!("{:04}-{:02}-{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday)
}

pub fn tag_path(cfg: &Cfg) -> String {
    let p = cfg.s("tag_file", "");
    if !p.is_empty() {
        return p.to_string();
    }
    let st = cfg.s("pin_state", "/var/lib/voice-bridge/pin-state.json");
    let dir = std::path::Path::new(st).parent().map(|d| d.to_path_buf()).unwrap_or_else(|| ".".into());
    dir.join("tag.json").to_string_lossy().to_string()
}

fn tag_valid(st: &Value, cfg: &Cfg) -> bool {
    st.is_object()
        && st.get("datum").and_then(|v| v.as_str()).is_some()
        && st.get("anrufe").and_then(|v| v.as_u64()).is_some()
        && st.get("sekunden").and_then(|v| v.as_f64()).map(|x| (0.0..=1e9).contains(&x)).unwrap_or(false)
        && st.get("gewarnt").map(|v| v.is_boolean()).unwrap_or(cfg.raw().get("gewarnt").is_none())
}

fn tag_write(path: &str, st: &Value) -> std::io::Result<()> {
    let tmp = format!("{}.tmp", path);
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(&serde_json::to_vec(st).unwrap_or_default())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Tageszaehler lesen (neuer Tag -> zuruecksetzen), fn(st) anwenden, atomar schreiben.
/// Kaputter Inhalt -> der Tag gilt als ausgeschoepft (fail closed). -> (st, Rueckgabe)
pub fn tag_update<T>(cfg: &Cfg, now: f64, f: Option<&dyn Fn(&mut Value) -> T>) -> Result<(Value, Option<T>), String> {
    let day = heute(now);
    let path = tag_path(cfg);
    let mut st: Value = match std::fs::read_to_string(&path) {
        Ok(s) => match serde_json::from_str::<Value>(&s) {
            Ok(v) if tag_valid(&v, cfg) => v,
            _ => {
                crate::log("tag_kaputt", &[("gilt_als", "ausgeschoepft".to_string())]);
                json!({"datum": day, "anrufe": cfg.u("max_calls_per_day", 20),
                       "sekunden": cfg.f("max_minutes_per_day", 120.0) * 60.0, "gewarnt": false, "kaputt": true})
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({"datum": day, "anrufe": 0, "sekunden": 0.0, "gewarnt": false}),
        Err(e) => return Err(e.to_string()),
    };
    if st.get("datum").and_then(|v| v.as_str()) != Some(day.as_str()) {
        st = json!({"datum": day, "anrufe": 0, "sekunden": 0.0, "gewarnt": false});
    }
    if st.get("gewarnt").map(|v| v.is_boolean()).unwrap_or(false) {
        st["gewarnt"] = json!(false);
    }
    let res = f.map(|f| f(&mut st));
    tag_write(&path, &st).map_err(|e| e.to_string())?;
    Ok((st, res))
}

pub fn tag_grund(st: &Value, cfg: &Cfg) -> Option<String> {
    if st.get("kaputt").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Some("Tageszähler war beschädigt".into());
    }
    if st.get("anrufe").and_then(|v| v.as_u64()).unwrap_or(0) >= cfg.u("max_calls_per_day", 20) {
        return Some(format!("{} Anrufe", cfg.u("max_calls_per_day", 20)));
    }
    if st.get("sekunden").and_then(|v| v.as_f64()).unwrap_or(0.0) >= cfg.f("max_minutes_per_day", 120.0) * 60.0 {
        return Some(format!("{} Minuten", cfg.f("max_minutes_per_day", 120.0) as u64));
    }
    None
}

/// Am Anrufbeginn: Limit pruefen und, wenn frei, den Anruf zaehlen.
/// -> (angenommen, Grund, warnen, Sekunden heute)
pub fn tag_start(cfg: &Cfg, now: f64) -> Result<(bool, Option<String>, bool, f64), String> {
    let (st, res) = tag_update::<(bool, Option<String>, bool)>(cfg, now, Some(&|st: &mut Value| {
        let why = tag_grund(st, cfg);
        if let Some(w) = why {
            let warn = !st.get("gewarnt").and_then(|v| v.as_bool()).unwrap_or(false);
            st["gewarnt"] = json!(true);
            return (false, Some(w), warn);
        }
        st["anrufe"] = json!(st.get("anrufe").and_then(|v| v.as_u64()).unwrap_or(0) + 1);
        (true, None, false)
    }))?;
    let r = res.unwrap_or((false, None, false));
    Ok((r.0, r.1, r.2, st.get("sekunden").and_then(|v| v.as_f64()).unwrap_or(0.0)))
}

/// Gespraechssekunden buchen -> (Sekunden heute, warnen).
pub fn tag_add(cfg: &Cfg, seconds: f64, now: f64) -> Result<(f64, bool), String> {
    let (st, warn) = tag_update::<bool>(cfg, now, Some(&|st: &mut Value| {
        let s = st.get("sekunden").and_then(|v| v.as_f64()).unwrap_or(0.0) + seconds.max(0.0);
        st["sekunden"] = json!(s);
        if s >= cfg.f("max_minutes_per_day", 120.0) * 60.0 && !st.get("gewarnt").and_then(|v| v.as_bool()).unwrap_or(false) {
            st["gewarnt"] = json!(true);
            return true;
        }
        false
    }))?;
    Ok((st.get("sekunden").and_then(|v| v.as_f64()).unwrap_or(0.0), warn.unwrap_or(false)))
}

pub fn dauer_text(sec: f64) -> String {
    let s = sec.round() as i64;
    if s % 60 != 0 {
        return format!("{} Sekunden", s);
    }
    if s == 60 {
        "1 Minute".into()
    } else {
        format!("{} Minuten", s / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Cfg {
        Cfg::new(json!({"pin_file": "/nichtda", "pin_state": "/tmp/vb-pin-state-test.json"}))
    }

    #[test]
    fn pin_check_ok_und_falsch() {
        let c = cfg();
        let salt = [42u8; 16];
        let mut got = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"12345", &salt, 1000, &mut got);
        let h = format!("pbkdf2_sha256$1000${}${}", hex::encode(salt), hex::encode(got));
        assert!(pin_ok("12345", &[h.clone()], &c));
        assert!(!pin_ok("99999", &[h], &c));
        assert!(!pin_ok("123", &[], &c)); // zu kurz
    }

    #[test]
    fn sperrlogik() {
        let c = cfg();
        let _ = std::fs::remove_file("/tmp/vb-pin-state-test.json");
        // 5 Fehlversuche im kurzen Fenster -> Sperre
        let (mut why, _) = (None, 0);
        for _ in 0..5 {
            let (w, n) = pin_fail_record(&c);
            why = w;
            assert!(n >= 1);
        }
        assert!(why.is_some());
        let st = pin_state(&c, None);
        assert_eq!(st.get("locked").and_then(|v| v.as_bool()), Some(true));
    }
}
