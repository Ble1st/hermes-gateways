//! Text fuer das Ohr: Markdown/Emojis/URLs raus, Einheiten und Uhrzeiten vorlesbar.
use regex::Regex;

pub fn speakable(t: &str) -> String {
    let mut t = t.to_string();
    let blocks = Regex::new(r"(?s)```.*?```").unwrap();
    t = blocks.replace_all(&t, " ").to_string();
    let links = Regex::new(r"\[([^\]]+)\]\([^)]+\)").unwrap();
    t = links.replace_all(&t, "$1").to_string();
    let urls = Regex::new(r"https?://\S+").unwrap();
    t = urls.replace_all(&t, "").to_string();
    let md = Regex::new(r"[*_`#>|]+").unwrap();
    t = md.replace_all(&t, "").to_string();
    let bullets = Regex::new(r"(?m)^\s*[-\u{2022}]\s+").unwrap();
    t = bullets.replace_all(&t, "").to_string();
    let emoji = Regex::new("[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}]").unwrap();
    t = emoji.replace_all(&t, "").to_string();
    for (a, b) in [("z.B.", "zum Beispiel"), ("z. B.", "zum Beispiel"), ("bzw.", "beziehungsweise"),
                   ("ca.", "circa"), ("u.a.", "unter anderem"), ("d.h.", "das heißt"),
                   ("usw.", "und so weiter"), ("Nr.", "Nummer"), ("inkl.", "inklusive"),
                   ("evtl.", "eventuell"), ("min.", "Minuten"), ("Std.", "Stunden")] {
        t = t.replace(a, b);
    }
    let units: Vec<(Regex, &str)> = [
        (Regex::new(r"(\d)\s*°\s*C\b").unwrap(), "$1 Grad"),
        (Regex::new(r"(\d)\s*°").unwrap(), "$1 Grad"),
        (Regex::new(r"(\d)\s*%").unwrap(), "$1 Prozent"),
        (Regex::new(r"(\d)\s*€").unwrap(), "$1 Euro"),
        (Regex::new(r"€\s*(\d)").unwrap(), "$1 Euro"),
        (Regex::new(r"(\d)\s*km/h\b").unwrap(), "$1 Kilometer pro Stunde"),
        (Regex::new(r"(\d)\s*km\b").unwrap(), "$1 Kilometer"),
        (Regex::new(r"(\d)\s*mm\b").unwrap(), "$1 Millimeter"),
    ].to_vec();
    for (rx, rep) in units {
        t = rx.replace_all(&t, rep).to_string();
    }
    let clock = Regex::new(r"\b([01]?\d|2[0-3]):([0-5]\d)(\s*Uhr)?\b").unwrap();
    t = clock.replace_all(&t, |c: &regex::Captures| {
        let h: i64 = c.get(1).unwrap().as_str().parse().unwrap_or(0);
        let m: i64 = c.get(2).unwrap().as_str().parse().unwrap_or(0);
        let min = if m == 0 { String::new() } else { format!(" {}", m) };
        format!("{} Uhr{}", h, min)
    }).to_string();
    t = t.replace('&', " und ").replace('/', " ");
    let ws = Regex::new(r"\s+").unwrap();
    ws.replace_all(t.trim(), " ").to_string()
}

/// -> (fertige Saetze, Rest); kurze Stuecke (< 12 Zeichen) haengen am naechsten Satz.
pub fn cut_sentences(buf: &str, final_: bool) -> (Vec<String>, String) {
    let re = Regex::new(r"[.!?\u{2026}:;](?:\s|$)|\n+").unwrap();
    let mut out: Vec<String> = Vec::new();
    let mut start = 0usize;
    for m in re.find_iter(buf) {
        let end = m.end();
        let piece = buf[start..end].trim();
        if piece.chars().count() >= 12 || (!piece.is_empty() && final_) {
            out.push(piece.to_string());
            start = end;
        }
    }
    let mut rest = buf[start..].to_string();
    if final_ && !rest.trim().is_empty() {
        out.push(rest.trim().to_string());
        rest = String::new();
    }
    (out, rest)
}

/// Perzentil wie numpy "linear" (fuer p50/p95 der Latenzstufen).
pub fn pctl(mut v: Vec<f64>, p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let k = (v.len() - 1) as f64 * p / 100.0;
    let lo = k.floor() as usize;
    let hi = (lo + 1).min(v.len() - 1);
    v[lo] + (v[hi] - v[lo]) * (k - lo as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vorlesbar() {
        assert_eq!(speakable("3 °C, 5 km/h und [Link](https://x.de) `code` 14:30"),
            "3 Grad, 5 Kilometer pro Stunde und Link code 14 Uhr 30");
        assert_eq!(speakable("z.B. https://geheim.example/a?x=1 😄 *fett*"),
            "zum Beispiel fett");
    }

    #[test]
    fn saetze() {
        let (s, r) = cut_sentences("Eins. Zwei sind mehr als genug im Test! Drei", false);
        // kurze Stuecke (< 12) haengen am naechsten Satz, wie im Original
        assert_eq!(s.len(), 1);
        assert!(s[0].starts_with("Eins."));
        assert_eq!(r.trim(), "Drei");
        let (s, r) = cut_sentences("Kurz. Und weiter", true);
        assert!(s.len() >= 2);
        assert!(r.is_empty());
    }

    #[test]
    fn perzentil() {
        assert_eq!(pctl(vec![1.0, 2.0, 3.0, 4.0], 50.0), 2.5);
    }
}
