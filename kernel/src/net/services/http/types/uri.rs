// ============================================================================
// kernel/src/net/services/http/types/uri.rs - サービス / HTTP / 型定義 / uri
// ============================================================================

use super::{HttpPort, HttpScheme};
use alloc::string::{String, ToString};
use core::fmt;

fn is_valid_request_target(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if value != "*" && !value.starts_with('/') {
        return false;
    }
    !value
        .bytes()
        .any(|byte| byte.is_ascii_control() || matches!(byte, b' ' | b'#'))
}

// RFC 3986 §3.5: a fragment contains pchar, "/" and "?". Validate it
// before discarding it, without decoding escapes anywhere in the URI.
fn is_valid_fragment(fragment: &str) -> bool {
    let bytes = fragment.as_bytes();
    fragment.bytes().enumerate().all(|(index, byte)| {
        byte.is_ascii_alphanumeric()
            || b"-._~!$&'()*+,;=:@/?".contains(&byte)
            || (byte == b'%'
                && bytes
                    .get(index + 1..index + 3)
                    .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit)))
    })
}

fn parse_http_port(value: &str) -> Option<HttpPort> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let parsed: u16 = value.parse().ok()?;
    HttpPort::new(parsed)
}

fn contains_disallowed_host_chars(value: &str) -> bool {
    value.bytes().any(|byte| {
        byte.is_ascii_control()
            || byte.is_ascii_whitespace()
            || byte == b'/'
            || byte == b'?'
            || byte == b'#'
    })
}

fn parse_bracketed_host(value: &str) -> Option<HttpHost> {
    if !value.ends_with(']') || value.len() <= 2 {
        return None;
    }
    let inner = &value[1..value.len() - 1];
    if inner.is_empty() || contains_disallowed_host_chars(inner) {
        return None;
    }
    Some(HttpHost(value.to_string()))
}

fn parse_plain_host(value: &str) -> Option<HttpHost> {
    if value.is_empty() || value.contains(':') {
        return None;
    }
    if contains_disallowed_host_chars(value) {
        return None;
    }
    Some(HttpHost(value.to_string()))
}

fn parse_bracketed_authority(
    authority: &str,
    default_port: HttpPort,
) -> Option<(HttpHost, HttpPort)> {
    let end = authority.find(']')?;
    let host = HttpHost::parse(&authority[..=end])?;
    if end + 1 == authority.len() {
        return Some((host, default_port));
    }

    let suffix = &authority[end + 1..];
    if !suffix.starts_with(':') {
        return None;
    }
    let port = parse_http_port(&suffix[1..])?;
    Some((host, port))
}

fn parse_plain_authority(authority: &str, default_port: HttpPort) -> Option<(HttpHost, HttpPort)> {
    if let Some((host_part, port_part)) = authority.rsplit_once(':') {
        if host_part.contains(':') {
            return None;
        }
        let host = HttpHost::parse(host_part)?;
        let port = parse_http_port(port_part)?;
        Some((host, port))
    } else {
        Some((HttpHost::parse(authority)?, default_port))
    }
}

fn parse_host_and_port(authority: &str, default_port: HttpPort) -> Option<(HttpHost, HttpPort)> {
    if authority.is_empty() {
        return None;
    }

    if authority.starts_with('[') {
        return parse_bracketed_authority(authority, default_port);
    }

    parse_plain_authority(authority, default_port)
}

/// HTTPホスト
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct HttpHost(String);

impl HttpHost {
    pub fn parse(value: &str) -> Option<Self> {
        if value.starts_with('[') {
            return parse_bracketed_host(value);
        }

        parse_plain_host(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HttpHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// HTTP request-target (origin-form)
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct HttpRequestTarget(String);

impl HttpRequestTarget {
    pub fn parse(value: &str) -> Option<Self> {
        is_valid_request_target(value).then_some(Self(value.to_string()))
    }

    fn from_absolute_suffix(suffix: &str) -> Option<Self> {
        if suffix.is_empty() {
            return Some(Self::root());
        }
        if !suffix.starts_with('?') {
            return Self::parse(suffix);
        }
        // RFC 9112 §3.2.1: supply the missing path, preserving the entire query.
        let mut target = String::new();
        target
            .try_reserve_exact(suffix.len().checked_add(1)?)
            .ok()?;
        target.push('/');
        target.push_str(suffix);
        is_valid_request_target(&target).then_some(Self(target))
    }

    pub fn root() -> Self {
        Self(String::from("/"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HttpRequestTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// HTTP request URI (client向け)
#[derive(Debug, PartialEq, Eq)]
pub enum HttpRequestUri {
    OriginForm(HttpRequestTarget),
    Absolute {
        scheme: HttpScheme,
        host: HttpHost,
        port: HttpPort,
        target: HttpRequestTarget,
    },
}

impl HttpRequestUri {
    pub fn parse(value: &str) -> Option<Self> {
        // RFC 3986 §3.1: compare only the scheme, leaving the URI bytes intact.
        match value.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => {
                Self::parse_absolute(HttpScheme::Https, rest)
            }
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => {
                Self::parse_absolute(HttpScheme::Http, rest)
            }
            _ => Self::origin_form(value),
        }
    }

    pub fn origin_form(value: &str) -> Option<Self> {
        Some(Self::OriginForm(HttpRequestTarget::parse(value)?))
    }

    pub fn as_request_target(&self) -> &HttpRequestTarget {
        match self {
            Self::OriginForm(target) => target,
            Self::Absolute { target, .. } => target,
        }
    }

    fn parse_absolute(scheme: HttpScheme, rest: &str) -> Option<Self> {
        // RFC 9110 §7.1: the client-side fragment is not part of the target URI.
        let rest = match rest.split_once('#') {
            Some((target, fragment)) if is_valid_fragment(fragment) => target,
            Some(_) => return None,
            None => rest,
        };
        let boundary = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, suffix) = rest.split_at(boundary);
        let default_port = HttpPort::new(scheme.default_port())?;
        let (host, port) = parse_host_and_port(authority, default_port)?;
        let target = HttpRequestTarget::from_absolute_suffix(suffix)?;

        Some(Self::Absolute {
            scheme,
            host,
            port,
            target,
        })
    }
}

impl fmt::Display for HttpRequestUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OriginForm(target) => write!(f, "{}", target),
            Self::Absolute {
                scheme,
                host,
                port,
                target,
            } => write!(f, "{}://{}:{}{}", scheme, host, port.as_u16(), target),
        }
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
mod tests {
    use super::HttpRequestUri;

    #[test]
    fn absolute_uri_supplies_only_the_missing_path_before_a_query() {
        for (url, expected) in [
            ("http://app.test", "/"),
            ("http://app.test?", "/?"),
            ("http://app.test?q=one", "/?q=one"),
            ("http://[::1]:8080?a=/b?c=%23", "/?a=/b?c=%23"),
            ("https://app.test/x?q=/a?b", "/x?q=/a?b"),
        ] {
            let uri = HttpRequestUri::parse(url).unwrap();
            assert_eq!(uri.as_request_target().as_str(), expected);
        }
        assert!(HttpRequestUri::origin_form("?q=one").is_none());
    }

    #[test]
    fn only_absolute_references_can_have_a_valid_client_fragment() {
        for (url, expected) in [
            ("http://app.test#section/one?view=full", "/"),
            ("http://app.test?q=x#section", "/?q=x"),
            ("https://app.test/x?#", "/x?"),
            ("https://app.test/%23#part%20two", "/%23"),
        ] {
            let uri = HttpRequestUri::parse(url).unwrap();
            assert_eq!(uri.as_request_target().as_str(), expected);
        }
        for url in [
            "http://app.test/x#two words",
            "http://app.test/x#tab\there",
            "http://app.test/x#part%2",
            "http://app.test/x#part%zz",
        ] {
            assert!(HttpRequestUri::parse(url).is_none());
        }
        assert!(HttpRequestUri::origin_form("/x#section").is_none());
        assert!(HttpRequestUri::origin_form("/x%23section").is_some());
    }
}
