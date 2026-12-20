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
        assert_eq!(
            proxy_url("http", "10.0.0.2", 8080, "user", "p@ss:word"),
            "http://user:p%40ss%3Aword@10.0.0.2:8080"
        );
        assert_eq!(
            proxy_url("socks5", "[2001:db8::1]", 1080, "", ""),
            "socks5://[2001:db8::1]:1080"
        );
        assert_eq!(bare_host("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(bare_host("proxy.example.com"), "proxy.example.com");
    }
}
