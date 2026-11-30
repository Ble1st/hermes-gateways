//! URL-Zerlegung/-Auflösung wie Pythons urllib.parse (urlsplit/urljoin), soweit
//! das Gateway sie braucht: Scheme, Host (ungenormalisiert, klein geschrieben),
//! Port, Pfad, Query — plus Redirect-Auflösung (Location relativ zur Basis-URL).

#[derive(Debug, Clone, Default)]
pub struct Split {
    pub scheme: String,
    pub netloc: String,
    pub path: String,
    pub query: String,
    pub fragment: String,
}

impl Split {
    /// Host aus netloc: ohne userinfo, ohne Port, IPv6 ohne Klammern, klein.
    pub fn hostname(&self) -> String {
        let mut host = self.netloc.as_str();
        if let Some(at) = host.rfind('@') {
            host = &host[at + 1..];
        }
        let mut host = if host.starts_with('[') {
            match host.find(']') {
                Some(e) => &host[1..e],
                None => host,
            }
        } else {
            match host.rfind(':') {
                Some(c) if host[..c].matches(':').count() <= 1 => &host[..c],
                _ => host,
            }
        };
        host = host.trim_end_matches('.');
        host.to_lowercase()
    }

    /// Expliziter Port; None, wenn keiner dasteht. Fehler bei ungueltiger Zahl/Range.
    pub fn port(&self) -> Result<Option<u16>, String> {
        let mut host = self.netloc.as_str();
        if let Some(at) = host.rfind('@') {
            host = &host[at + 1..];
        }
        let p = if host.starts_with('[') {
            match host.find(']') {
                Some(e) => &host[e + 1..],
                None => "",
            }
        } else {
            match host.rfind(':') {
                Some(c) if host[..c].matches(':').count() <= 1 => &host[c..],
                _ => "",
            }
        };
        let p = p.trim_start_matches(':');
        if p.is_empty() {
            return Ok(None);
        }
        p.parse::<u16>().map(Some).map_err(|_| "URL ungültig".into())
    }

    pub fn has_userinfo(&self) -> bool {
        self.netloc.contains('@')
    }

    pub fn with_netloc(&self, netloc: String) -> Split {
        let mut u = self.clone();
        u.netloc = netloc;
        u
    }
}

pub fn urlsplit(url: &str) -> Result<Split, String> {
    let s = url.trim();
    let mut out = Split::default();
    let rest = if let Some(i) = s.find("://") {
        out.scheme = s[..i].to_lowercase();
        &s[i + 3..]
    } else {
        return Ok(out);
    };
    let end_netloc = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    out.netloc = rest[..end_netloc].to_string();
    let mut rest = &rest[end_netloc..];
    if let Some(h) = rest.find('#') {
        out.fragment = rest[h + 1..].to_string();
        rest = &rest[..h];
    }
    if let Some(q) = rest.find('?') {
        out.query = rest[q + 1..].to_string();
        rest = &rest[..q];
    }
    out.path = rest.to_string();
    let _ = out.port()?;
    Ok(out)
}

/// Redirect-Ziel wie urljoin(base, loc): absolut, protokollrelativ, pfadbezogen, relativ.
pub fn urljoin(base: &str, loc: &str) -> String {
    if loc.is_empty() {
        return base.to_string();
    }
    if let Ok(u) = urlsplit(loc) {
        if !u.scheme.is_empty() && !u.netloc.is_empty() {
            return loc.to_string();
        }
    }
    let Ok(b) = urlsplit(base) else {
        return loc.to_string();
    };
    if let Some(rest) = loc.strip_prefix("//") {
        return format!("{}://{}", b.scheme, rest);
    }
    if loc.starts_with('#') {
        return base.to_string();
    }
    let (mut path, query) = if loc.starts_with('?') {
        (b.path.clone(), loc.to_string())
    } else {
        let (p, q) = match loc.find(['?', '#']) {
            Some(i) => (&loc[..i], loc[i..].to_string()),
            None => (loc, String::new()),
        };
        if p.starts_with('/') {
            (p.to_string(), q)
        } else {
            let dir = match b.path.rfind('/') {
                Some(i) => &b.path[..=i],
                None => "/",
            };
            (format!("{}{}", dir, p), q)
        }
    };
    path = resolve_dots(&path);
    format!("{}://{}{}{}", b.scheme, b.netloc, path, query)
}

fn resolve_dots(path: &str) -> String {
    let segs: Vec<&str> = path.split('/').collect();
    let mut out: Vec<&str> = Vec::new();
    for s in segs {
        match s {
            "." => {}
            ".." => {
                out.pop();
            }
            _ => out.push(s),
        }
    }
    let joined = out.join("/");
    if joined.starts_with('/') {
        joined
    } else {
        format!("/{}", joined.trim_start_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split() {
        let u = urlsplit("https://User:pw@Example.COM:443/a/b?x=1#f").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.hostname(), "example.com");
        assert_eq!(u.port().unwrap(), Some(443));
        assert!(u.has_userinfo());
        assert_eq!(u.path, "/a/b");
        assert_eq!(u.query, "x=1");
    }

    #[test]
    fn v6() {
        let u = urlsplit("http://[2001:db8::1]:8080/x").unwrap();
        assert_eq!(u.hostname(), "2001:db8::1");
        assert_eq!(u.port().unwrap(), Some(8080));
    }

    #[test]
    fn join() {
        assert_eq!(urljoin("https://a.de/x/y", "https://b.de/z"), "https://b.de/z");
        assert_eq!(urljoin("https://a.de/x/y", "//c.de/z"), "https://c.de/z");
        assert_eq!(urljoin("https://a.de/x/y?q=1", "/p"), "https://a.de/p");
        assert_eq!(urljoin("https://a.de/x/y", "../p"), "https://a.de/p");
        assert_eq!(urljoin("https://a.de/x/y", "p"), "https://a.de/x/p");
    }

    #[test]
    fn bad_port() {
        assert!(urlsplit("https://a.de:70000/").is_err());
    }
}
