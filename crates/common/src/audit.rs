//! Audit-Zeile (JSONL): ts + event + Felder; stdout UND Anhaengen an die Datei.
use serde_json::{json, Map, Value};
use std::fs::OpenOptions;
use std::io::Write;

pub fn audit(path: &str, event: &str, felder: Map<String, Value>) {
    let mut rec = Map::new();
    rec.insert("ts".into(), json!(now_ts()));
    rec.insert("event".into(), json!(event));
    for (k, v) in felder {
        if v.is_null() {
            continue;
        }
        rec.insert(k, v);
    }
    let line = serde_json::to_string(&Value::Object(rec)).unwrap_or_default();
    println!("{}", line);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", line);
    }
}

pub fn felder(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    m
}

pub fn now_ts() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
        .mul_round3()
}

trait Round3 {
    fn mul_round3(self) -> f64;
}
impl Round3 for f64 {
    fn mul_round3(self) -> f64 {
        (self * 1000.0).round() / 1000.0
    }
}
