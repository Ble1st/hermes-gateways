//! URL-Policy: Hostnormalisierung (NFKC/IDNA), Sperrlisten, Exfil-Bremsen
//! (Laenge/Entropie), SSRF (DNS durch das Gateway, Pinning auf public IP) und
//! die Modi deny | report | strict mit Allowlist und Domain-Report.
use crate::url::{urlsplit, Split};
use regex::Regex;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug)]
pub struct ClientError(pub String);
impl ClientError {
    fn new(s: &str) -> Self {
        ClientError(s.to_string())
    }
}
pub type CEResult<T> = Result<T, ClientError>;

pub fn normalize_host(host: &str) -> CEResult<String> {
    // NFKC, IDNA-Punkte (U+3002, U+FF0E, U+FF61) -> ".", klein, ohne Schluss-Punkt
    let mapped: String = host
        .nfkc()
        .map(|c| match c {
            '\u{3002}' | '\u{FF0E}' | '\u{FF61}' => '.',
            c => c,
        })
        .collect();
    let h = mapped.trim_end_matches('.').to_lowercase();
    if h.is_empty() {
        return Err(ClientError::new("Host fehlt"));
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let h = if !h.is_ascii() {
        match idna::domain_to_ascii(&h) {
            Ok(a) => a.trim_end_matches('.').to_lowercase(),
            Err(_) => return Err(ClientError::new("Hostname ungültig (IDN)")),
        }
    } else {
        h
    };
    if h.len() > 253
        || h.is_empty()
        || !h.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
        || h.split('.').any(|l| l.is_empty())
    {
        return Err(ClientError::new("Hostname ungültig (erlaubt: a-z 0-9 . -)"));
    }
    Ok(h)
}

pub fn looks_like_ip(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let last = host.rsplit('.').next().unwrap_or(host);
    !last.is_empty()
        && (last.chars().all(|c| c.is_ascii_digit())
            || (last.starts_with("0x") && last[2..].chars().all(|c| c.is_ascii_hexdigit())))
}

pub fn shannon(s: &str) -> f64 {
    let n = s.chars().count();
    if n == 0 {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }
    -counts.values().map(|k| (*k as f64 / n as f64) * (*k as f64 / n as f64).log2()).sum::<f64>()
}

pub fn canon_path(path: &str) -> String {
    let dec = percent_decode(&path.replace('\\', "/"));
    let p = Regex::new(r"/{2,}").unwrap().replace_all(&dec, "/").to_string();
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        if seg == ".." {
            if out.len() > 1 {
                out.pop();
            }
        } else if seg != "." {
            out.push(seg);
        }
    }
    let joined = out.join("/");
    if joined.is_empty() {
        "/".to_string()
    } else {
        joined
    }
}

pub fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

/// True fuer oeffentliche Adressen; Loopback/privat/link-local/CGNAT/NetBird/ reserviert/Multicast sind nicht oeffentlich.
pub fn ip_is_public(ip: &str) -> bool {
    let Ok(a) = ip.parse::<IpAddr>() else {
        return false;
    };
    match a {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64)  // CGNAT 100.64.0.0/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)  // 192.0.0.0/24
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))  // 198.18.0.0/15
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ip_is_public(&v4.to_string());
            }
            let seg = v6.segments();
            !(v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || seg[0] == 0  // ::/128, ::1, ipv4-compatible, ipv4-mapped
                || (seg[0] == 0xfe && (seg[1] & 0xc0) == 0x80)  // link-local
                || (seg[0] & 0xfe00) == 0xfc00  // ULA fc00::/7
                || (seg[0] & 0xffc0) != 0x0200)  // nur 2000::/3 gilt als global
        }
    }
}

// ---- Modi deny / report / strict: oeffentliche Endungen, registrierbare Domain, Allowlist ----

const GENERIC_SLD: &[&str] = &["com", "net", "org", "co", "gov", "edu", "ac", "gob", "mil"];
const PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk","org.uk","me.uk","ltd.uk","plc.uk","net.uk","ac.uk","gov.uk","sch.uk","nhs.uk","police.uk",
    "com.au","net.au","org.au","edu.au","gov.au","asn.au","id.au","co.nz","net.nz","org.nz","govt.nz","ac.nz","geek.nz","school.nz",
    "co.jp","ne.jp","or.jp","ac.jp","go.jp","ad.jp","ed.jp","gr.jp","lg.jp","co.at","or.at","gv.at","ac.at","priv.at",
    "com.br","net.br","org.br","gov.br","edu.br","com.cn","net.cn","org.cn","gov.cn","edu.cn","ac.cn",
    "co.in","net.in","org.in","gov.in","ac.in","firm.in","gen.in","ind.in","co.za","org.za","gov.za","ac.za","net.za","web.za",
    "com.mx","org.mx","gob.mx","net.mx","edu.mx","com.tr","org.tr","gov.tr","net.tr","edu.tr","gen.tr","biz.tr",
    "co.il","org.il","ac.il","gov.il","net.il","muni.il","com.sg","org.sg","edu.sg","gov.sg","net.sg",
    "com.hk","org.hk","edu.hk","gov.hk","net.hk","idv.hk","com.tw","org.tw","edu.tw","gov.tw","net.tw","idv.tw",
    "co.kr","or.kr","ac.kr","go.kr","ne.kr","re.kr","com.ar","org.ar","gob.ar","net.ar","com.co","org.co","gov.co","net.co","edu.co",
    "com.pl","net.pl","org.pl","gov.pl","edu.pl","waw.pl","com.es","org.es","gob.es","nom.es","edu.es","com.pt","org.pt","gov.pt","edu.pt",
    "com.ua","org.ua","gov.ua","net.ua","in.ua","kiev.ua","com.gr","org.gr","gov.gr","edu.gr","net.gr",
    "co.th","ac.th","go.th","in.th","or.th","com.my","org.my","gov.my","edu.my","net.my","com.ph","org.ph","gov.ph","edu.ph","net.ph",
    "com.vn","net.vn","org.vn","gov.vn","edu.vn","co.id","or.id","ac.id","go.id","web.id","my.id",
    "com.sa","org.sa","gov.sa","edu.sa","net.sa","com.eg","org.eg","gov.eg","edu.eg","co.ke","or.ke","go.ke","ac.ke",
    "com.ng","org.ng","gov.ng","edu.ng","com.pk","org.pk","gov.pk","edu.pk","net.pk","com.pe","org.pe","gob.pe",
    "eu.org","eu.com","uk.com","us.com","de.com","gb.net",
    "github.io","gitlab.io","githubusercontent.com","vercel.app","netlify.app","pages.dev","workers.dev","r2.dev","fly.dev",
    "onrender.com","herokuapp.com","blogspot.com","appspot.com","web.app","firebaseapp.com","azurewebsites.net",
    "cloudfront.net","amazonaws.com","s3.amazonaws.com","elb.amazonaws.com","readthedocs.io","glitch.me","repl.co",
    "replit.dev","surge.sh","neocities.org","wixsite.com","myshopify.com","duckdns.org","ddns.net","dynv6.net","freeddns.org",
];

pub fn is_public_suffix(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() == 1 || PUBLIC_SUFFIXES.contains(&name) {
        return true;
    }
    labels.len() == 2 && GENERIC_SLD.contains(&labels[0]) && labels[1].len() == 2
}

pub fn registrable_domain(host: &str) -> String {
    if looks_like_ip(host) {
        return host.to_string();
    }
    let labels: Vec<&str> = host.split('.').collect();
    for i in 1..labels.len() {
        if is_public_suffix(&labels[i..].join(".")) {
            return labels[i - 1..].join(".");
        }
    }
    host.to_string()
}

/// policy.allow -> (exakte Hosts, Suffixe ".example.org"). Fehler bei ungueltigen Eintraegen.
pub fn parse_allow(entries: &[Value]) -> Result<(HashSet<String>, Vec<String>), String> {
    let mut exact = HashSet::new();
    let mut sfx: Vec<String> = Vec::new();
    for e in entries {
        let Value::String(raw) = e else {
            return Err("policy.allow muss eine Liste von Domains (Text) sein".into());
        };
        let raw = raw.trim();
        let glob = raw.starts_with("*.");
        let base = if glob { &raw[2..] } else { raw };
        if base.is_empty() || base.contains('*') {
            return Err(format!("policy.allow: ungültiger Eintrag {:?} (erlaubt: example.org oder *.example.org)", raw));
        }
        let h = normalize_host(base).map_err(|x| format!("policy.allow: ungültiger Eintrag {:?} ({})", raw, x.0))?;
        if looks_like_ip(&h) {
            return Err(format!("policy.allow: IP-Adressen sind nicht erlaubt ({:?})", raw));
        }
        if glob && is_public_suffix(&h) {
            return Err(format!("policy.allow: {:?} umfasst eine öffentliche Endung, unter der jeder registrieren kann — nur *.<eigene Domain>", raw));
        }
        if glob {
            sfx.push(format!(".{}", h));
        } else {
            exact.insert(h);
        }
    }
    sfx.sort();
    Ok((exact, sfx))
}

/// Neue Schluessel pruefen (policy.*, search.*): Fehler -> Start verweigert.
pub fn check_config_passed(cfg: &Value) -> Result<(), String> {
    let p = cfg.get("policy").cloned().unwrap_or(Value::Null);
    if !p.is_object() {
        return Err("policy muss ein Objekt sein".into());
    }
    let known = ["mode", "allow", "state_dir", "report_days"];
    let unknown: Vec<&str> = p.as_object().unwrap().keys().map(|s| s.as_str()).filter(|k| !known.contains(k)).collect();
    if !unknown.is_empty() {
        return Err(format!("policy: unbekannte Schlüssel {:?} (erlaubt: {:?})", unknown, known));
    }
    let mode = p.get("mode").and_then(|m| m.as_str()).unwrap_or("");
    if !["deny", "report", "strict"].contains(&mode) {
        return Err(format!("policy.mode muss einer von [deny, report, strict] sein, nicht {:?}", mode));
    }
    parse_allow(p.get("allow").and_then(|a| a.as_array()).map(|a| a.as_slice()).unwrap_or(&[]))?;
    let sd = p.get("state_dir").and_then(|v| v.as_str()).unwrap_or("");
    if !sd.starts_with('/') {
        return Err("policy.state_dir muss ein absoluter Pfad sein".into());
    }
    let rd = p.get("report_days");
    match rd {
        Some(Value::Number(n)) if n.is_u64() && (1..=90).contains(&n.as_u64().unwrap()) => {}
        _ => return Err("policy.report_days muss eine ganze Zahl von 1 bis 90 sein".into()),
    }
    let s = cfg.get("search").cloned().unwrap_or(Value::Null);
    if !s.is_object() {
        return Err("search muss ein Objekt sein".into());
    }
    let backend = s.get("backend").and_then(|b| b.as_str()).unwrap_or("");
    if !["duckduckgo_html", "searxng"].contains(&backend) {
        return Err(format!("search.backend muss einer von [duckduckgo_html, searxng] sein, nicht {:?}", backend));
    }
    let sock = s.get("searxng_socket").and_then(|v| v.as_str()).unwrap_or("");
    if !sock.starts_with('/') || sock.len() > 107 {
        return Err("search.searxng_socket muss ein absoluter Pfad (Unix-Socket, max. 107 Bytes) sein".into());
    }
    let to = s.get("searxng_timeout_s");
    match to {
        Some(Value::Number(n)) if n.as_f64().map(|x| (1.0..=60.0).contains(&x)).unwrap_or(false) => {}
        _ => return Err("search.searxng_timeout_s muss eine Zahl von 1 bis 60 sein".into()),
    }
    if !s.get("fallback_duckduckgo").map(|v| v.is_boolean()).unwrap_or(false) {
        return Err("search.fallback_duckduckgo muss true oder false sein".into());
    }
    Ok(())
}

pub fn effective_peer_uids(v: Option<&Value>) -> Result<(Vec<i64>, Option<String>), String> {
    match v {
        None | Some(Value::Null) => Ok((vec![1000], None)),
        Some(Value::Array(a)) if a.is_empty() => Ok((vec![1000], Some("allowed_peer_uids war leer -> [1000]".into()))),
        Some(Value::Array(a)) => {
            let mut out = Vec::new();
            for x in a {
                match x {
                    Value::Number(n) if n.is_u64() => out.push(n.as_u64().unwrap() as i64),
                    _ => return Err("allowed_peer_uids muss eine Liste von uids (Zahlen) sein".into()),
                }
            }
            Ok((out, None))
        }
        _ => Err("allowed_peer_uids muss eine Liste von uids (Zahlen) sein".into()),
    }
}

pub struct Policy {
    pub deny: Vec<String>,
    pub deny_url_contains: Vec<String>,
    pub mode: String,
    pub allow_exact: HashSet<String>,
    pub allow_sfx: Vec<String>,
    pub report: std::sync::Mutex<Option<DomainReport>>,
    pub allow_private_for_tests: bool,
    pub max_url_chars: usize,
    pub max_query_chars: usize,
    pub max_path_query_chars: usize,
    pub max_label_chars: usize,
    pub label_entropy_min_len: usize,
    pub label_entropy_max: f64,
    pub segment_entropy_min_len: usize,
    pub segment_entropy_max: f64,
}

static TOKEN: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
fn token_re() -> &'static Regex {
    TOKEN.get_or_init(|| Regex::new(r"[A-Za-z0-9+=]+").unwrap())
}

impl Policy {
    pub fn new(cfg: &Value) -> Result<Self, String> {
        let mut deny = Vec::new();
        if let Some(Value::Array(ds)) = cfg.get("deny_domains") {
            for d in ds {
                if let Value::String(s) = d {
                    deny.push(normalize_host(s).map(|h| h).unwrap_or_else(|_| s.to_lowercase()));
                }
            }
        }
        let pol = cfg.get("policy").cloned().unwrap_or(Value::Null);
        let mode = pol.get("mode").and_then(|m| m.as_str()).unwrap_or("deny").to_string();
        let (allow_exact, allow_sfx) = parse_allow(pol.get("allow").and_then(|a| a.as_array()).map(|a| a.as_slice()).unwrap_or(&[]))?;
        Ok(Policy {
            deny,
            deny_url_contains: cfg
                .get("deny_url_contains")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect())
                .unwrap_or_default(),
            mode: mode.clone(),
            allow_exact,
            allow_sfx,
            report: std::sync::Mutex::new(None),
            allow_private_for_tests: cfg.get("allow_private_for_tests").and_then(|v| v.as_bool()).unwrap_or(false),
            max_url_chars: cfg.get("max_url_chars").and_then(|v| v.as_u64()).unwrap_or(1024) as usize,
            max_query_chars: cfg.get("max_query_chars").and_then(|v| v.as_u64()).unwrap_or(512) as usize,
            max_path_query_chars: cfg.get("max_path_query_chars").and_then(|v| v.as_u64()).unwrap_or(512) as usize,
            max_label_chars: cfg.get("max_label_chars").and_then(|v| v.as_u64()).unwrap_or(40) as usize,
            label_entropy_min_len: cfg.get("label_entropy_min_len").and_then(|v| v.as_u64()).unwrap_or(20) as usize,
            label_entropy_max: cfg.get("label_entropy_max").and_then(|v| v.as_f64()).unwrap_or(3.8),
            segment_entropy_min_len: cfg.get("segment_entropy_min_len").and_then(|v| v.as_u64()).unwrap_or(32) as usize,
            segment_entropy_max: cfg.get("segment_entropy_max").and_then(|v| v.as_f64()).unwrap_or(4.2),
        })
    }

    pub fn allowed(&self, host: &str) -> bool {
        self.allow_exact.contains(host) || self.allow_sfx.iter().any(|s| host.ends_with(s.as_str()))
    }

    pub fn note(&self, host: &str) {
        if let Some(r) = self.report.lock().unwrap().as_mut() {
            r.note(host);
        }
    }

    pub fn check_url(&self, url: &str, internal: bool) -> CEResult<Split> {
        let len_ok = url.len() <= self.max_url_chars;
        if url.is_empty() || !len_ok {
            return Err(ClientError::new("URL fehlt oder zu lang"));
        }
        let u = urlsplit(url.trim()).map_err(|_| ClientError::new("URL ungültig"))?;
        if u.scheme != "http" && u.scheme != "https" {
            return Err(ClientError::new("nur http/https"));
        }
        if u.has_userinfo() {
            return Err(ClientError::new("keine Zugangsdaten in URLs"));
        }
        let host = normalize_host(&u.hostname())?;
        let port = u.port().map_err(|_| ClientError::new("URL ungültig"))?;
        let port = port.unwrap_or(if u.scheme == "https" { 443 } else { 80 });
        if port != 80 && port != 443 {
            return Err(ClientError::new("nur Ports 80/443"));
        }
        if self.deny.iter().any(|d| host == *d || host.ends_with(&format!(".{}", d))) {
            return Err(ClientError(format!("Domain gesperrt: {}", host)));
        }
        let canon = format!("{}{}", host, canon_path(&u.path)).to_lowercase();
        let lower = url.to_lowercase();
        if self.deny_url_contains.iter().any(|s| lower.contains(s.as_str()) || canon.contains(s.as_str())) {
            return Err(ClientError::new("Webhook-URL gesperrt"));
        }
        if u.query.chars().count() > self.max_query_chars {
            return Err(ClientError::new("Query-String zu lang (möglicher Datenabfluss)"));
        }
        if looks_like_ip(&host) && !self.allow_private_for_tests {
            return Err(ClientError::new("rohe IP-Adressen sind nicht erlaubt, bitte Domainnamen verwenden"));
        }
        self.check_exfil(&host, &u)?;
        if self.mode == "strict" && !internal && !self.allowed(&host) {
            return Err(ClientError(format!("Domain nicht freigegeben: {} — Modus strict, abrufbar sind nur Domains aus der Freigabeliste (policy.allow). Freigeben kann nur der Besitzer.", host)));
        }
        let mut netloc = if host.contains(':') { format!("[{}]", host) } else { host.clone() };
        if let Some(p) = u.port().map_err(|_| ClientError::new("URL ungültig"))? {
            netloc.push_str(&format!(":{}", p));
        }
        Ok(u.with_netloc(netloc))
    }

    fn check_exfil(&self, host: &str, u: &Split) -> CEResult<()> {
        if u.path.chars().count() + u.query.chars().count() > self.max_path_query_chars {
            return Err(ClientError::new("Pfad + Query zu lang (möglicher Datenabfluss)"));
        }
        if !looks_like_ip(host) {
            for label in host.split('.') {
                if label.chars().count() > self.max_label_chars {
                    return Err(ClientError(format!("Hostname-Teil länger als {} Zeichen (möglicher Datenabfluss)", self.max_label_chars)));
                }
                if token_re()
                    .find_iter(label)
                    .any(|m| m.as_str().chars().count() >= self.label_entropy_min_len
                        && shannon(m.as_str()) > self.label_entropy_max)
                {
                    return Err(ClientError::new("Hostname enthält eine zufällig wirkende Zeichenfolge (möglicher Datenabfluss)"));
                }
            }
        }
        for seg in u.path.split('/') {
            let dec = percent_decode(seg);
            if token_re()
                .find_iter(&dec)
                .any(|m| m.as_str().chars().count() >= self.segment_entropy_min_len
                    && shannon(m.as_str()) > self.segment_entropy_max)
            {
                return Err(ClientError::new("Pfad enthält eine zufällig wirkende Zeichenfolge (möglicher Datenabfluss)"));
            }
        }
        Ok(())
    }
}

// ---- DomainReport (Modus report) ----

pub struct DomainReport {
    dir: String,
    days: u64,
    audit_path: String,
    known: HashMap<String, serde_json::Value>,
    counter: u64,
}

impl DomainReport {
    pub fn load(state_dir: &str, days: u64, audit_path: &str) -> Self {
        let audit_path = audit_path.to_string();
        let mut r = DomainReport {
            dir: state_dir.to_string(),
            days,
            audit_path: String::new(),
            known: HashMap::new(),
            counter: 0,
        };
        if let Ok(d) = std::fs::read_to_string(format!("{}/domains-bekannt.json", state_dir)) {
            if let Ok(Value::Object(o)) = serde_json::from_str::<Value>(&d) {
                if let Some(Value::Object(dom)) = o.get("domains") {
                    for (k, v) in dom {
                        if v.get("erst").map(|x| x.is_number()).unwrap_or(false) {
                            r.known.insert(k.clone(), v.clone());
                        }
                    }
                }
                if let Some(Value::Number(c)) = o.get("zaehler") {
                    r.counter = c.as_u64().unwrap_or(0).max(r.known.len() as u64);
                }
            }
        }
        r.audit_path = audit_path;
        r
    }

    pub fn note(&mut self, host: &str) {
        let dom = registrable_domain(host);
        let now = hermes_common::audit::now_ts();
        let mut neu_nr = None;
        match self.known.get_mut(&dom) {
            None => {
                self.counter += 1;
                neu_nr = Some(self.counter);
                self.known.insert(
                    dom.clone(),
                    serde_json::json!({"erst": (now*1000.0).round()/1000.0, "zuletzt": (now*1000.0).round()/1000.0, "abrufe": 1, "host": host.chars().take(100).collect::<String>()}),
                );
            }
            Some(e) => {
                let abrufe = e.get("abrufe").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
                e["zuletzt"] = serde_json::json!(now);
                e["abrufe"] = serde_json::json!(abrufe);
            }
        }
        self.write(now);
        if let Some(nr) = neu_nr {
            let mut m = serde_json::Map::new();
            m.insert("domain".into(), serde_json::json!(dom));
            m.insert("host".into(), serde_json::json!(host.chars().take(100).collect::<String>()));
            m.insert("nr".into(), serde_json::json!(nr));
            hermes_common::audit::audit(&self.audit_path, "neue_domain", m);
        }
    }

    fn iso(ts: f64) -> String {
        chrono_iso(ts)
    }

    fn write(&self, now: f64) {
        let cut = now - self.days as f64 * 86400.0;
        let mut neu: Vec<(&String, &Value)> = self
            .known
            .iter()
            .filter(|(_, e)| e.get("erst").and_then(|v| v.as_f64()).unwrap_or(0.0) >= cut)
            .collect();
        neu.sort_by_key(|(_, e)| e.get("erst").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64);
        let domains: Vec<Value> = neu
            .iter()
            .rev()
            .take(500)
            .map(|(d, e)| {
                let erst = e.get("erst").and_then(|v| v.as_f64()).unwrap_or(0.0);
                serde_json::json!({
                    "domain": d,
                    "erstmals": DomainReport::iso(erst),
                    "zuletzt": DomainReport::iso(e.get("zuletzt").and_then(|v| v.as_f64()).unwrap_or(erst)),
                    "abrufe": e.get("abrufe").cloned().unwrap_or(serde_json::json!(0)),
                    "beispiel_host": e.get("host").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        let summary = serde_json::json!({
            "stand": DomainReport::iso(now), "tage": self.days, "anzahl": neu.len(),
            "zaehler_gesamt": self.counter, "domains": domains,
        });
        let known = serde_json::json!({"version": 1, "zaehler": self.counter,
            "domains": Value::Object(self.known.iter().map(|(k, v)| (k.clone(), v.clone())).collect())});
        for (name, data) in [("domains-bekannt.json", known), ("domains-neu.json", summary)] {
            let path = format!("{}/{}", self.dir, name);
            let tmp = format!("{}.tmp", path);
            if std::fs::write(&tmp, serde_json::to_vec(&data).unwrap_or_default()).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }
}

pub fn chrono_iso(ts: f64) -> String {
    // UTC-Zeit im ISO-Format ohne externe Crate: ueber Sekunden seit Epoch.
    let secs = ts.floor() as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(normalize_host("Example.COM.").unwrap(), "example.com");
        assert_eq!(normalize_host("discord\u{3002}com").unwrap(), "discord.com");
        assert!(normalize_host("bad host").is_err());
        assert!(normalize_host("").is_err());
    }

    #[test]
    fn ips() {
        assert!(looks_like_ip("127.0.0.1"));
        assert!(looks_like_ip("2130706433"));
        assert!(!looks_like_ip("example.com"));
        assert!(!ip_is_public("127.0.0.1"));
        assert!(!ip_is_public("10.1.2.3"));
        assert!(!ip_is_public("100.64.1.1"));
        assert!(ip_is_public("93.184.216.34"));
    }

    #[test]
    fn reg() {
        assert_eq!(registrable_domain("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("a.b.example.org"), "example.org");
    }

    #[test]
    fn entropy() {
        assert!(shannon("aaaa") < 0.1);
        assert!(shannon("aB3xQ9") > 2.0);
    }
}
