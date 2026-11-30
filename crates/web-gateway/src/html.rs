//! HTML -> Text wie der Python-Extractor (html.parser): Skript/Stil weg,
//! Blockelemente als Umbrueche, Links (Text + href), Titel, Entities dekodiert.
pub struct Extracted {
    pub title: String,
    pub text: String,
    pub links: Vec<(String, String)>, // (Text, href)
}

const TEXT_SKIP: &[&str] = &["script", "style", "noscript", "template", "svg", "iframe", "object", "canvas", "head"];
const BLOCK: &[&str] = &["p","div","br","li","tr","h1","h2","h3","h4","h5","h6","section","article","header",
    "footer","blockquote","pre","table","ul","ol","dd","dt","hr","main","nav"];

pub fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '&' {
            let mut j = i + 1;
            while j < b.len() && j - i <= 10 && b[j] != ';' && b[j] != '&' {
                j += 1;
            }
            if j < b.len() && b[j] == ';' {
                let ent: String = b[i + 1..j].iter().collect();
                let rep = match ent.as_str() {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some('\u{a0}'),
                    e if e.starts_with("#x") || e.starts_with("#X") => {
                        u32::from_str_radix(&e[2..], 16).ok().and_then(char::from_u32)
                    }
                    e if e.starts_with('#') => e[1..].parse::<u32>().ok().and_then(char::from_u32),
                    _ => None,
                };
                if let Some(c) = rep {
                    out.push(c);
                    i = j + 1;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

struct Tag {
    name: String,
    closing: bool,
    href: Option<String>,
}

fn parse_tag(rest: &str) -> Tag {
    let rest = rest.trim();
    let closing = rest.starts_with('/');
    let rest = rest.trim_start_matches('/');
    let mut name = String::new();
    for c in rest.chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c.to_ascii_lowercase());
        } else {
            break;
        }
    }
    let mut href = None;
    if name == "a" {
        let re = regex::Regex::new(r#"(?i)href\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))"#).unwrap();
        if let Some(c) = re.captures(rest) {
            href = c
                .get(2)
                .or_else(|| c.get(3))
                .or_else(|| c.get(4))
                .map(|m| m.as_str().to_string());
        }
    }
    Tag { name, closing, href }
}

pub fn html_to_text(raw: &str) -> Extracted {
    let mut out: Vec<String> = Vec::new();
    let mut title = String::new();
    let mut in_title = false;
    let mut skip = 0usize;
    let mut links: Vec<(String, String)> = Vec::new();
    let mut cur_href: Option<String> = None;
    let mut ltext: Vec<String> = Vec::new();

    let mut rest = raw;
    while let Some(lt) = rest.find('<') {
        let data = &rest[..lt];
        if !data.is_empty() {
            if in_title {
                title.push_str(data);
            }
            if skip == 0 {
                out.push(data.to_string());
                if cur_href.is_some() {
                    ltext.push(data.to_string());
                }
            }
        }
        let after = &rest[lt + 1..];
        let close = match after.find('>') {
            Some(c) => c,
            None => break,
        };
        let inner = &after[..close];
        let is_comment = inner.starts_with("!--") || inner.starts_with("!--");
        let is_special = inner.starts_with('!') || inner.starts_with('?');
        if is_comment {
            // bis Kommentarende suchen
            if let Some(ce) = after.find("-->") {
                rest = &after[ce + 3..];
                continue;
            }
            break;
        }
        if is_special {
            rest = &after[close + 1..];
            continue;
        }
        let tag = parse_tag(inner);
        if tag.name == "title" {
            in_title = !tag.closing;
        }
        if TEXT_SKIP.contains(&tag.name.as_str()) {
            if tag.closing {
                skip = skip.saturating_sub(1);
            } else {
                skip += 1;
            }
        }
        if !tag.closing && BLOCK.contains(&tag.name.as_str()) {
            out.push("\n".into());
        }
        if !tag.closing && ["h1", "h2", "h3"].contains(&tag.name.as_str()) {
            out.push("## ".into());
        }
        if !tag.closing && tag.name == "li" {
            out.push("• ".into());
        }
        if tag.name == "a" {
            if !tag.closing && tag.href.is_some() {
                cur_href = tag.href.clone();
                ltext.clear();
            } else if tag.closing {
                if let Some(h) = cur_href.take() {
                    let t: String = ltext.join("").split_whitespace().collect::<Vec<_>>().join(" ");
                    if !t.is_empty() && links.len() < 200 {
                        links.push((t.chars().take(120).collect(), h));
                    }
                }
            }
        }
        rest = &after[close + 1..];
    }
    let mut text = out.join("");
    // Leerraum normalisieren
    let ws = regex::Regex::new(r"[ \t\r\x0c\v]+").unwrap();
    text = ws.replace_all(&text, " ").to_string();
    let ws2 = regex::Regex::new(r" *\n *").unwrap();
    text = ws2.replace_all(&text, "\n").to_string();
    let ws3 = regex::Regex::new(r"\n{3,}").unwrap();
    text = ws3.replace_all(&text, "\n\n").trim().to_string();
    Extracted {
        title: title.split_whitespace().collect::<Vec<_>>().join(" "),
        text,
        links,
    }
}

pub fn strip_tags(v: &str) -> String {
    let re = regex::Regex::new(r"<[^>]*>").unwrap();
    re.replace_all(v, "").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extraction() {
        let e = html_to_text("<html><head><title>Hi</title></head><body><script>var x=1;</script><h1>A</h1><p>Hello &amp; <a href='/x'>link text</a> world</p></body></html>");
        assert_eq!(e.title, "Hi");
        assert!(e.text.contains("A"));
        assert!(e.text.contains("Hello &"));
        assert_eq!(e.links[0].0, "link text");
        assert!(!e.text.contains("var x"));
    }
}
