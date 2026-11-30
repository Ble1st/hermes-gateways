//! Ausleitungs-Schutz (DLP): Muster fuer Schluessel/Tokens/Zugangsdaten in
//! URL/Suchtext (dekodiert), dazu IBAN- und Kartenpruefung mit Herausgeber.
use fancy_regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

fn re(pat: &str) -> Regex {
    Regex::new(pat).unwrap()
}

struct Dlp {
    kind: &'static str,
    rx: Regex,
}

fn dlp_patterns() -> &'static Vec<Dlp> {
    static P: OnceLock<Vec<Dlp>> = OnceLock::new();
    P.get_or_init(|| {
        let mut v: Vec<(&'static str, &str)> = vec![
            ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY"),
            ("api_key", r"(?<![A-Za-z0-9])(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|tskey-[A-Za-z0-9-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,})"),
            ("jwt", r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,32}?eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
            ("credential_param", r"(?i)(?:^|[?&;/#\s])(?:pass(?:word|wort)?|passwd|pwd|kennwort|pin|puk|tan|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|private[_-]?key)=[^&#\s]{3,}"),
            ("credential_text", r"(?i)(?<![A-Za-z])(?:passwort|password|kennwort|zugangscode|geheimzahl)\s*(?:ist|lautet|is|:)\s*\S{4,}"),
            ("pin", r"(?i)(?<![A-Za-z])(?:pin|puk|tan|passwort|password|kennwort)[\s:=_-]{0,3}\d{4,8}(?!\d)"),
        ];
        v.extend([
            ("api_key", r"AIza[0-9A-Za-z_-]{35}|GOCSPX-[A-Za-z0-9_-]{28,}|ya29\.[A-Za-z0-9_-]{20,}"),
            ("api_key", r"[sr]k_(?:live|test)_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9_-]{20,}"),
            ("api_key", r"gl(?:dt|rtr?|cbt|ptt|oas|soat|ft|imt|agent|wt|ffct)-[A-Za-z0-9_-]{20,}"),
            ("api_key", r"(?:xoxe|xwfp)-[0-9A-Za-z-]{15,}|xapp-\d+-[A-Za-z0-9_]+-\d+-[a-f0-9]+"),
            ("api_key", r"(?<![A-Za-z0-9])[MNO][A-Za-z0-9]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"),
            ("api_key", r"(?<![A-Za-z0-9])SK[a-f0-9]{32}(?![A-Za-z0-9])|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|(?<![A-Za-z0-9-])key-[A-Za-z0-9]{32}(?![A-Za-z0-9])|NRAK-[A-Z0-9]{27}"),
            ("api_key", r"(?<![A-Za-z0-9])(?:hf_[A-Za-z0-9]{34,37}|fw_[A-Za-z0-9]{22}|r8_[A-Za-z0-9]{37,40}|dapi[0-9a-f]{32,40})(?![A-Za-z0-9])"),
            ("api_key", r"pplx-[A-Za-z0-9]{20,}|tvly-(?:dev-|prod-)?[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{48,}|xai-[A-Za-z0-9_-]{80,}|tok_[a-z0-9]{40,}|pcsk_[A-Za-z0-9_]{36,}"),
            ("api_key", r"do[opr]_v1_[a-f0-9]{64}|HRKU-(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_-]{60})|dp\.(?:(?:ct|pt|sa|said|scim|audit)\.|st\.(?:[a-z0-9_-]{2,35}\.)?)[A-Za-z0-9]{40,44}|hv[sbr]\.[A-Za-z0-9_-]{24,}|A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}(?:-[A-Z0-9]{5}){3}|[A-Z0-9]{6}(?:-[A-Z0-9]{5}){4})"),
            ("api_key", r"(?<![A-Za-z0-9_])(?:vercel|vc[piark])_[A-Za-z0-9]{24,}|sb_secret_[A-Za-z0-9_-]{30,}|npm_[A-Za-z0-9]{36,}|(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{85,}|lin_api_[A-Za-z0-9]{40,}|ntn_[A-Za-z0-9]{40,}|sntryu_[a-f0-9]{64}|sntrys_[A-Za-z0-9+/=_]{40,}"),
            ("cloud_secret", r#"(?i:secret[ _.-]?access[ _.-]?key)[\s\"':=]{1,8}[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])|AccountKey=[A-Za-z0-9+/]{86}==|\"type\"\s*:\s*\"service_account\"|\"private_key_id\"\s*:\s*\"[a-f0-9]{40}\""#),
            ("private_key", r"-----BEGIN\s+(?:[A-Z]+\s+){0,3}PRIVATE\s+KEY|AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}|[xyzt]prv[1-9A-HJ-NP-Za-km-z]{107,108}"),
            ("credential_url", r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,19}://[^\s/?#@:]{0,128}:[^\s/?#@]{1,256}@"),
            ("credential_param", r"(?i)(?:^|[?&;/#\s])(?:client[_-]?secret|refresh[_-]?token|private[_-]?token|secret[_-]?key|access[_-]?key)=[^&#\s]{3,}"),
            ("env_secret", r"(?<![A-Z0-9])[A-Z][A-Z0-9]*[_-](?:SECRET(?:[_-]?ACCESS)?[_-]?KEY|SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY)\b[ \t]*=[ \t]*[A-Za-z0-9_+/=~.-]\S{7,}"),
        ]);
        v.into_iter().map(|(kind, rx)| Dlp { kind, rx: re(rx) }).collect()
    })
}

fn iban_ok(raw: &str) -> bool {
    let x: String = raw.chars().filter(|c| *c != ' ').collect();
    if !(15..=34).contains(&x.len()) {
        return false;
    }
    let rotated: String = format!("{}{}", &x[4..], &x[..4]);
    let num: String = rotated
        .chars()
        .filter_map(|c| c.to_digit(36))
        .map(|d| d.to_string())
        .collect();
    let mut rest = 0u64;
    for d in num.bytes() {
        rest = (rest * 10 + (d - b'0') as u64) % 97;
    }
    rest == 1
}

fn digits(raw: &[u8]) -> Vec<u32> {
    raw.iter().filter(|c| c.is_ascii_digit()).map(|c| (c - b'0') as u32).collect()
}

fn luhn_ok(raw: &str) -> bool {
    let d = digits(raw.as_bytes());
    if !(13..=19).contains(&d.len()) || d.iter().copied().collect::<HashSet2>().len() == 1 {
        return false;
    }
    let mut tot = 0;
    for (i, n) in d.iter().rev().enumerate() {
        let mut n = *n;
        if i % 2 == 1 {
            n = if n > 4 { n * 2 - 9 } else { n * 2 };
        }
        tot += n;
    }
    tot % 10 == 0
}

type HashSet2 = std::collections::HashSet<u32>;

fn card_issuer_ok(raw: &str) -> bool {
    let d: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    let n = d.len();
    if !(14..=19).contains(&n) {
        return false;
    }
    let p4: u32 = d[..4].parse().unwrap_or(0);
    let p6: u32 = d[..6].parse().unwrap_or(0);
    let c1 = d.as_bytes()[1] - b'0';
    let c0 = d.as_bytes()[0];
    if (16..=19).contains(&n) && [5018, 5020, 5038, 5893, 6304, 6759, 6761, 6762, 6763].contains(&p4) {
        return true;
    }
    if n == 16 && (2200..=2204).contains(&p4) {
        return true;
    }
    if d.starts_with("81") {
        return n == 16;
    }
    if d.starts_with("62") {
        return (16..=19).contains(&n);
    }
    if c0 == b'4' {
        return n == 16 || n == 19;
    }
    if c0 == b'5' {
        return (1..=5).contains(&c1) && n == 16;
    }
    if c0 == b'3' {
        if n == 16 && (c1 == 6 || c1 >= 8) {
            return true;
        }
        if n == 14 && ((3000..=3059).contains(&p4) || p4 == 3095 || c1 == 6 || c1 >= 8) {
            return true;
        }
        if c1 == 4 || c1 == 7 {
            return n == 15;
        }
        return (3528..=3589).contains(&p4) && (16..=19).contains(&n);
    }
    if c0 == b'6' {
        return (p4 == 6011 || (6440..=6499).contains(&p4) || (622126..=622925).contains(&p6) || c1 == 5) && (n == 16 || n == 19);
    }
    if c0 == b'2' {
        return (2221..=2720).contains(&p4) && n == 16;
    }
    false
}

/// Erkannte Arten vertraulicher Daten in URL/Suchtext (dekodiert).
pub fn secret_kinds(text: &str) -> Vec<String> {
    let t1 = crate::policy::percent_decode(&text.replace('+', " "));
    let t2 = crate::policy::percent_decode(&t1.replace('+', " "));
    let mut found: Vec<String> = Vec::new();
    for p in dlp_patterns() {
        if p.rx.is_match(&t2).unwrap_or(false) && !found.contains(&p.kind.to_string()) {
            found.push(p.kind.to_string());
        }
    }
    let up = t2.to_uppercase();
    let iban = re(r"(?<![A-Z0-9])([A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30})(?![A-Z0-9])");
    for m in iban.captures_iter(&up).flatten() {
        if let Some(w) = m.get(1) {
            if iban_ok(w.as_str()) {
                found.push("iban".into());
                break;
            }
        }
    }
    let card = re(r"(?<!\d)(\d(?:[ -]?\d){12,18})(?!\d)");
    for m in card.captures_iter(&t2).flatten() {
        if let Some(w) = m.get(1) {
            if luhn_ok(w.as_str()) && card_issuer_ok(w.as_str()) {
                found.push("card".into());
                break;
            }
        }
    }
    found.sort();
    found
}

pub fn kinds_json(k: &[String]) -> Value {
    Value::Array(k.iter().map(|s| Value::String(s.clone())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        assert!(secret_kinds("https://x.de/?k=sk-proj-abcdefghijklmnopqrstuv").contains(&"api_key".to_string()));
        assert!(secret_kinds("OPENAI_API_KEY=abcdefgh12345678").contains(&"env_secret".to_string()));
        assert!(secret_kinds("passwort=lustig123").contains(&"credential_param".to_string()));
    }

    #[test]
    fn karte_iban() {
        // echte Pruefsummen: IBAN GB82WEST12345698765432, Visa-Testkarte 4111111111111111
        assert!(secret_kinds("iban GB82 WEST 1234 5698 7654 32").contains(&"iban".to_string()));
        assert!(secret_kinds("karte 4111 1111 1111 1111").contains(&"card".to_string()));
        // Nature-DOI ist keine Karte (kein gueltiger Luhn-Herausgeber)
        assert!(!secret_kinds("doi 10.1038/s41586-024-07123-4").contains(&"card".to_string()));
    }
}
