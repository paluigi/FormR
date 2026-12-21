//! Client IP extraction for setups behind a reverse proxy.

use std::net::{IpAddr, SocketAddr};

use axum::http::{HeaderMap, HeaderName};

/// Set by Nginx Proxy Manager and most other reverse proxies.
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

/// Standard forwarding header; the client can append to it.
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// Best available address of the requesting client.
///
/// Behind Nginx Proxy Manager every connection arrives from the proxy, so the
/// `X-Real-IP` header is preferred, then the first `X-Forwarded-For` entry
/// (the client itself; later entries can be spoofed by the client). The peer
/// address is only used as a last resort.
///
/// Trusting these headers is only safe while the app is unreachable except
/// through the proxy, which is why the deployment exposes no host port.
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> Option<IpAddr> {
    if let Some(ip) = first_header_value(headers, &X_REAL_IP).and_then(parse_ip) {
        return Some(ip);
    }
    if let Some(ip) = first_header_value(headers, &X_FORWARDED_FOR).and_then(parse_ip) {
        return Some(ip);
    }
    peer.map(|addr| addr.ip())
}

fn first_header_value<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let value = headers.get(name)?.to_str().ok()?;
    let first = value.split(',').next()?;
    Some(first.trim())
}

/// Accepts bare addresses as well as bracketed IPv6 with a port.
fn parse_ip(value: &str) -> Option<IpAddr> {
    if let Ok(addr) = value.parse::<IpAddr>() {
        return Some(addr);
    }
    value.parse::<SocketAddr>().ok().map(|addr| addr.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                HeaderName::from_static(name),
                value.parse().expect("valid header value"),
            );
        }
        headers
    }

    fn ip(value: &str) -> Option<IpAddr> {
        value.parse().ok()
    }

    fn peer() -> SocketAddr {
        "10.0.0.1:5000".parse().expect("valid socket address")
    }

    #[test]
    fn x_real_ip_wins_over_everything_else() {
        let headers = make_headers(&[
            ("x-real-ip", "203.0.113.7"),
            ("x-forwarded-for", "198.51.100.9, 10.0.0.2"),
        ]);
        assert_eq!(client_ip(&headers, Some(peer())), ip("203.0.113.7"));
    }

    #[test]
    fn first_forwarded_entry_is_used() {
        let headers = make_headers(&[("x-forwarded-for", "198.51.100.9, 10.0.0.2")]);
        assert_eq!(client_ip(&headers, Some(peer())), ip("198.51.100.9"));
    }

    #[test]
    fn ipv6_with_port_and_junk_values_are_handled() {
        let headers = make_headers(&[("x-forwarded-for", "[2001:db8::1]:8443")]);
        assert_eq!(client_ip(&headers, Some(peer())), ip("2001:db8::1"));

        let headers = make_headers(&[("x-real-ip", "not-an-ip")]);
        assert_eq!(client_ip(&headers, Some(peer())), ip("10.0.0.1"));
    }

    #[test]
    fn peer_address_is_the_fallback() {
        assert_eq!(client_ip(&HeaderMap::new(), Some(peer())), ip("10.0.0.1"));
        assert_eq!(client_ip(&HeaderMap::new(), None), None);
    }
}
