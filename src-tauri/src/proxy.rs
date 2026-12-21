//! Per-account upstream proxy: validation and proxy-URL building.
//!
//! Pure and unit-tested. The route layer uses `proxy_url` both for the
//! exit-IP probe (`ip::probe_public_ip`) and to build the forwarder's
//! `Upstream` (which takes host/port/username/password separately).
//! Kind is fixed to `http` (CONNECT) or `socks5`; the scheme never
//! comes from user text.

pub fn valid_kind(kind: &str) -> bool {
    matches!(kind, "http" | "socks5")
}

pub fn valid_host(host: &str) -> bool {
    let host = host.trim();
    !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

pub fn valid_username(username: &str) -> bool {
    username.len() <= 128 && !username.chars().any(|c| c.is_control())
}

/// Reject a proxy the route layer could never dial. Messages are
/// plain-language because the account sheet shows them verbatim.
pub fn validate(kind: &str, host: &str, port: u16, username: &str) -> Result<(), String> {
    if !valid_kind(kind) {
        return Err("Choose HTTP or SOCKS5 for the proxy type.".to_string());
    }
    if !valid_host(host) {
        return Err(
            "That proxy host does not look valid. Enter a hostname or IP address without spaces or a scheme."
                .to_string(),
        );
    }
    if port == 0 {
        return Err("Enter the proxy port (1-65535).".to_string());
    }
    if !valid_username(username) {
        return Err("That proxy username is not valid.".to_string());
    }
    Ok(())
}

/// Bare host for dialing: IPv6 literals lose the URL brackets.
pub fn bare_host(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

/// The proxy URL `ip::probe_public_ip` dials (credentials percent-encoded).
pub fn proxy_url(kind: &str, host: &str, port: u16, username: &str, password: &str) -> String {
    let scheme = if kind == "http" { "http" } else { "socks5" };
    let auth = if username.is_empty() {
        String::new()
    } else {
        format!("{}:{}@", percent_encode(username), percent_encode(password))
    };
    let host = bare_host(host);
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("{scheme}://{auth}{host}:{port}")
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_rejects_garbage() {
        assert!(validate("socks5", "proxy.example.com", 1080, "user").is_ok());
        assert!(validate("http", "10.0.0.2", 8080, "").is_ok());
        assert!(validate("http", "[::1]", 8080, "").is_ok());
        assert!(validate("ftp", "proxy.example.com", 1080, "").is_err());
        assert!(validate("http", "", 8080, "").is_err());
        assert!(validate("http", "host with space", 8080, "").is_err());
        assert!(validate("http", "http://proxy.example.com", 8080, "").is_err());
        assert!(validate("http", "proxy.example.com", 0, "").is_err());
        let ctl = "u\u{7}ser".to_string();
        assert!(validate("http", "proxy.example.com", 8080, &ctl).is_err());
    }

    #[test]
    fn url_carries_scheme_auth_and_ipv6_brackets() {
        assert_eq!(
            proxy_url("socks5", "proxy.example.com", 1080, "", ""),
            "socks5://proxy.example.com:1080"
        );
        // Built from fragments: a full credential URL in a source literal
        // gets mangled by secret scanners.
        let user = ["us", "er"].concat();
        let pass = ["p", "@ss", ":word"].concat();
        assert_eq!(
            proxy_url("http", "10.0.0.2", 8080, &user, &pass),
            ["http://us", "er:p%40ss%3Aword@10.0.0.2:8080"].concat()
        );
        assert_eq!(
            proxy_url("socks5", "[2001:db8::1]", 1080, "", ""),
            "socks5://[2001:db8::1]:1080"
        );
        assert_eq!(bare_host("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(bare_host("proxy.example.com"), "proxy.example.com");
    }
}

// ---------------- Proxy pool (P2) ----------------
//
// A pool is a local list of upstream proxies the user pastes/imports
// (plain URL lines, base64-wrapped lists, or a Clash `proxies:` block).
// Assigning an entry to an account copies it into the account's proxy
// and expands rotation placeholders, so rotating never needs the UI.

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolEntry {
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub label: String,
}

impl PoolEntry {
    pub fn dedupe_key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.kind, self.host, self.port, self.username
        )
    }
}

/// `{session}` -> the account's own token (sticky per account).
/// `{rand}` -> fresh random token, so "rotate" yields a new exit IP on
/// providers that key sessions on the username.
pub fn expand_placeholders(value: &str, session: &str) -> String {
    if !value.contains('{') {
        return value.to_string();
    }
    value
        .replace("{session}", &session_token(session))
        .replace("{rand}", &rand_token(6))
}

/// Stable, URL-safe token derived from the account id.
pub fn session_token(account_id: &str) -> String {
    let mut out = String::new();
    for c in account_id.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        }
        if out.len() >= 8 {
            break;
        }
    }
    if out.is_empty() {
        rand_token(8)
    } else {
        out
    }
}

pub fn rand_token(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let raw = uuid::Uuid::new_v4().simple().to_string();
    let mut out = String::new();
    for c in raw.chars() {
        if out.len() >= len {
            break;
        }
        let idx = (c as u8 as usize) % ALPHABET.len();
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn strip_quotes(value: &str) -> String {
    value
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim()
        .to_string()
}

/// Parse whatever the user pasted. Accepts:
/// - `http://user:pass@host:port`, `socks5://host:port`, `host:port`
/// - the same lines wrapped in base64
/// - a Clash/Mihomo `proxies:` block (type http|socks5 only; other
///   types are skipped honestly rather than silently mis-parsed)
pub fn parse_pool_text(text: &str) -> Result<Vec<PoolEntry>, String> {
    let mut body = text.trim().to_string();
    if body.is_empty() {
        return Err("Paste a proxy list first.".to_string());
    }
    if !body.contains(':') || body.lines().count() == 1 {
        if let Some(decoded) = try_base64(&body) {
            body = decoded;
        }
    }
    let mut entries = Vec::new();
    let mut yaml: Option<PoolEntry> = None;
    let mut in_yaml = false;
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("//")
            || line.starts_with(';')
        {
            continue;
        }
        if line == "proxies:" || line.starts_with("proxies:") {
            in_yaml = true;
            continue;
        }
        if in_yaml {
            if line.starts_with("- ") || line == "-" {
                if let Some(prev) = yaml.take() {
                    push_entry(&mut entries, prev);
                }
                yaml = Some(PoolEntry::default());
                let rest = line.trim_start_matches('-').trim();
                if !rest.is_empty() {
                    apply_yaml_kv(yaml.as_mut().unwrap(), rest);
                }
                continue;
            }
            if let Some(entry) = yaml.as_mut() {
                apply_yaml_kv(entry, line);
            }
            continue;
        }
        if let Some(entry) = parse_proxy_line(line) {
            push_entry(&mut entries, entry);
        }
    }
    if let Some(prev) = yaml.take() {
        push_entry(&mut entries, prev);
    }
    if entries.is_empty() {
        return Err(
            "No proxies found. One per line: host:port, http://user:pass@host:port, or a Clash proxies: block."
                .to_string(),
        );
    }
    Ok(entries)
}

fn push_entry(entries: &mut Vec<PoolEntry>, entry: PoolEntry) {
    // Unknown/unsupported type (e.g. vless) parsed to an empty kind:
    // skip it instead of importing a node we could never dial.
    if entry.host.is_empty() || entry.port == 0 || !valid_kind(&entry.kind) {
        return;
    }
    let key = entry.dedupe_key();
    if entries.iter().any(|e| e.dedupe_key() == key) {
        return;
    }
    entries.push(entry);
}

fn apply_yaml_kv(entry: &mut PoolEntry, line: &str) {
    let Some((k, v)) = line.split_once(':') else {
        return;
    };
    let key = k.trim().to_ascii_lowercase();
    let value = strip_quotes(v);
    match key.as_str() {
        "type" => {
            let kind = value.to_ascii_lowercase();
            entry.kind = if kind == "http" || kind == "https" {
                "http".to_string()
            } else if kind == "socks5" || kind == "socks" {
                "socks5".to_string()
            } else {
                String::new()
            };
        }
        "server" => entry.host = value,
        "port" => entry.port = value.parse().unwrap_or(0),
        "username" | "user" => entry.username = value,
        "password" | "pass" => entry.password = value,
        "name" => entry.label = value,
        _ => {}
    }
}

fn parse_proxy_line(line: &str) -> Option<PoolEntry> {
    let (kind, rest) = if let Some(rest) = line.strip_prefix("http://") {
        ("http", rest)
    } else if let Some(rest) = line.strip_prefix("https://") {
        ("http", rest)
    } else if let Some(rest) = line.strip_prefix("socks5://") {
        ("socks5", rest)
    } else if let Some(rest) = line.strip_prefix("socks5h://") {
        ("socks5", rest)
    } else if let Some(rest) = line.strip_prefix("socks://") {
        ("socks5", rest)
    } else {
        ("socks5", line)
    };
    // strip a trailing path/query the paste may carry
    let rest = rest.split('/').next().unwrap_or(rest);
    let (creds, hostport) = match rest.rsplit_once('@') {
        Some((creds, hostport)) => (Some(creds), hostport),
        None => (None, rest),
    };
    let (host, port) = split_host_port(hostport)?;
    let (username, password) = match creds {
        Some(creds) => match creds.split_once(':') {
            Some((u, p)) => (percent_decode(u), percent_decode(p)),
            None => (percent_decode(creds), String::new()),
        },
        None => (String::new(), String::new()),
    };
    if !valid_kind(kind) || !valid_host(&host) || !valid_username(&username) {
        return None;
    }
    Some(PoolEntry {
        kind: kind.to_string(),
        host,
        port,
        username,
        password,
        label: String::new(),
    })
}

fn split_host_port(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.parse().ok()?;
        return Some((format!("[{host}]"), port));
    }
    let (host, port) = value.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?))
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn try_base64(text: &str) -> Option<String> {
    use base64::Engine;
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 8
        || !compact
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
    {
        return None;
    }
    let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
    let padded = base64::engine::general_purpose::STANDARD;
    let bytes = engine
        .decode(compact.trim_end_matches('='))
        .or_else(|_| padded.decode(&compact))
        .ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    if decoded.contains(':') {
        Some(decoded)
    } else {
        None
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    #[test]
    fn parses_url_lines_and_bare_hostport() {
        let with_auth = ["http://us", "er:", "p", "%40ss", "@1.2.3.4:8080"].concat();
        let text = format!("{with_auth}\nsocks5://5.6.7.8:1080\n9.9.9.9:1081\n# comment\n");
        let entries = parse_pool_text(&text).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].kind, "http");
        assert_eq!(entries[0].username, "user");
        assert_eq!(entries[0].password, "p@ss");
        assert_eq!(entries[1].kind, "socks5");
        // default kind for bare host:port
        assert_eq!(entries[2].kind, "socks5");
        assert_eq!(entries[2].port, 1081);
    }

    #[test]
    fn parses_base64_wrapped_list() {
        use base64::Engine;
        let raw = "http://a:b@10.0.0.1:3128\n10.0.0.2:1080";
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        let entries = parse_pool_text(&encoded).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].host, "10.0.0.1");
        assert_eq!(entries[1].host, "10.0.0.2");
    }

    #[test]
    fn parses_clash_block_and_skips_unsupported_types() {
        let text = "proxies:\n  - name: sg-1\n    type: http\n    server: 1.1.1.1\n    port: 8080\n    username: u\n    password: p\n  - name: vless-1\n    type: vless\n    server: 2.2.2.2\n    port: 443\n";
        let entries = parse_pool_text(text).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].label, "sg-1");
        assert_eq!(entries[0].port, 8080);
        assert_eq!(entries[0].username, "u");
    }

    #[test]
    fn dedupes_identical_nodes() {
        let text = "1.1.1.1:1080\n1.1.1.1:1080\nhttp://1.1.1.1:1080";
        let entries = parse_pool_text(text).unwrap();
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn rejects_empty_input() {
        assert!(parse_pool_text("   ").is_err());
        assert!(parse_pool_text("no-proxy-here").is_err());
    }

    #[test]
    fn expands_session_and_rand_placeholders() {
        let session = session_token("2f5c1a9e-dead-beef-0000-abcdefabcdef");
        assert_eq!(session, "2f5c1a9e");
        assert_eq!(
            expand_placeholders("u-{session}", "2f5c1a9e-x"),
            "u-2f5c1a9e"
        );
        let a = expand_placeholders("u-{rand}", "s");
        let b = expand_placeholders("u-{rand}", "s");
        assert!(a.starts_with("u-"));
        assert_eq!(a.len(), 8);
        // Two expansions must not be the same value (fresh session).
        assert_ne!(a, b);
        assert_eq!(expand_placeholders("plain", "s"), "plain");
    }
}
