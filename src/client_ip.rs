//! Client IP extraction for setups behind a reverse proxy.
//!
//! Forwarding headers say whatever the sender likes, so they are believed
//! only when the connection itself comes from an address that is trusted to
//! be a proxy. A client that reaches the app directly is taken at its own
//! address, whatever headers it sends.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use axum::http::{HeaderMap, HeaderName};

/// Set by Nginx Proxy Manager and most other reverse proxies.
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

/// Standard forwarding header; every proxy appends to it, and so can the
/// client.
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// A range of addresses, written `a.b.c.d/b`; a bare address is a range of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    const fn new(network: IpAddr, prefix: u8) -> Self {
        Self { network, prefix }
    }

    /// `10.0.0.0/8`, `2001:db8::/32` or `192.0.2.10`; `None` for anything else.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
            None => (text, None),
        };
        let network = address.parse::<IpAddr>().ok()?;
        let width = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        // A bare address covers exactly itself.
        let prefix = prefix.unwrap_or(width);
        (prefix <= width).then_some(Self { network, prefix })
    }

    /// Whether `ip` falls inside the range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                network.to_bits() & mask == ip.to_bits() & mask
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                network.to_bits() & mask == ip.to_bits() & mask
            }
            _ => false,
        }
    }
}

/// Addresses that may speak for the connection they forward: this machine,
/// the private networks a reverse proxy sits in, and whatever the deployment
/// names in `TRUSTED_PROXIES`.
#[derive(Debug, Clone)]
pub struct TrustedProxies {
    ranges: Vec<Cidr>,
}

impl TrustedProxies {
    /// The built-in ranges plus the `extra` ones.
    pub fn new(extra: Vec<Cidr>) -> Self {
        Self {
            ranges: built_in().into_iter().chain(extra).collect(),
        }
    }

    /// Whether a connection from `ip` comes from a proxy to believe. An IPv4
    /// address seen through an IPv6 socket counts as the IPv4 address it is.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.ranges.iter().any(|range| range.contains(ip))
    }
}

/// Loopback, private and link-local ranges of both address families, and the
/// shared address space that VPNs such as Tailscale hand out.
fn built_in() -> [Cidr; 9] {
    use IpAddr::{V4, V6};
    [
        Cidr::new(V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
        Cidr::new(V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
        Cidr::new(V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
        Cidr::new(V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
        Cidr::new(V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
        Cidr::new(V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
        Cidr::new(V6(Ipv6Addr::LOCALHOST), 128),
        Cidr::new(V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
        Cidr::new(V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
    ]
}

/// Best available address of the requesting client.
///
/// The peer address is the truth unless it is a trusted proxy's. Then the
/// last entry of `X-Forwarded-For` that is not itself a trusted proxy is
/// preferred — the client may have written entries to the left, but only a
/// proxy appends to the right — falling back to `X-Real-IP` when no
/// forwarding chain is present (or when every hop in it is a trusted proxy).
pub fn client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &TrustedProxies,
) -> Option<IpAddr> {
    let peer = peer.map(|addr| addr.ip())?.to_canonical();
    if !trusted.contains(peer) {
        // Not a proxy: nothing it says about other addresses is believed.
        return Some(peer);
    }
    if let Some(list) = headers
        .get(X_FORWARDED_FOR)
        .and_then(|value| value.to_str().ok())
    {
        let hops: Vec<IpAddr> = list.split(',').filter_map(parse_ip).collect();
        if let Some(ip) = hops.iter().rev().copied().find(|ip| !trusted.contains(*ip)) {
            return Some(ip);
        }
        if let Some(ip) = header_ip(headers, &X_REAL_IP)
            && !trusted.contains(ip)
        {
            return Some(ip);
        }
        // Every hop is a proxy: the first one is the closest to the client.
        if let Some(ip) = hops.first().copied() {
            return Some(ip);
        }
    }
    if let Some(ip) = header_ip(headers, &X_REAL_IP)
        && !trusted.contains(ip)
    {
        return Some(ip);
    }
    Some(peer)
}

/// The one address a header names, when it names one.
fn header_ip(headers: &HeaderMap, name: &HeaderName) -> Option<IpAddr> {
    let value = headers.get(name)?.to_str().ok()?;
    parse_ip(value.split(',').next()?.trim())
}

/// Accepts bare addresses as well as bracketed IPv6 with a port. A list
/// separates its entries with a comma and a space, which is dropped here.
fn parse_ip(value: &str) -> Option<IpAddr> {
    let value = value.trim();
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

    fn peer(address: &str) -> Option<SocketAddr> {
        Some(address.parse().expect("valid socket address"))
    }

    /// A proxy on a private network, like the one in the test harness.
    fn proxy() -> Option<SocketAddr> {
        peer("10.0.0.1:5000")
    }

    /// A client that reaches the app directly.
    fn direct() -> Option<SocketAddr> {
        peer("203.0.113.5:5000")
    }

    #[test]
    fn ranges_cover_their_addresses_only() {
        let ten = Cidr::parse("10.0.0.0/8").expect("parses");
        assert!(ten.contains(ip("10.1.2.3").unwrap()));
        assert!(!ten.contains(ip("11.0.0.1").unwrap()));
        assert!(!ten.contains(ip("::1").unwrap()), "other address family");

        let six = Cidr::parse("2001:db8::/32").expect("parses");
        assert!(six.contains(ip("2001:db8::dead:beef").unwrap()));
        assert!(!six.contains(ip("2001:db9::1").unwrap()));

        let one = Cidr::parse("192.0.2.10").expect("a bare address");
        assert!(one.contains(ip("192.0.2.10").unwrap()));
        assert!(!one.contains(ip("192.0.2.11").unwrap()));

        for bad in [
            "10.0.0.0/33",
            "::1/129",
            "10.0.0",
            "banana/8",
            "10.0.0.0/x",
            "/8",
            "",
        ] {
            assert!(Cidr::parse(bad).is_none(), "{bad:?}");
        }
        assert_eq!(
            Cidr::parse("  10.0.0.0/8 "),
            Some(ten),
            "whitespace is trimmed"
        );
    }

    #[test]
    fn the_built_in_ranges_are_private_networks_and_loopback() {
        let trusted = TrustedProxies::new(Vec::new());
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "172.17.0.1",
            "172.31.255.255",
            "192.168.1.5",
            "100.100.10.20",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(trusted.contains(ip(address).unwrap()), "{address}");
        }
        for address in ["203.0.113.5", "8.8.8.8", "172.32.0.1", "2001:db8::1"] {
            assert!(!trusted.contains(ip(address).unwrap()), "{address}");
        }
        // The same address seen through an IPv6 socket.
        assert!(trusted.contains(ip("::ffff:10.0.0.1").unwrap()));
        // A `/0` range is everything and must not overflow its shift.
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains(ip("8.8.8.8").unwrap())
        );
        assert!(
            Cidr::parse("::/0")
                .unwrap()
                .contains(ip("2001:db8::1").unwrap())
        );

        // A proxy on a public address counts once the deployment names it.
        let extra = Cidr::parse("203.0.113.0/24").expect("parses");
        let trusted = TrustedProxies::new(vec![extra]);
        assert!(trusted.contains(ip("203.0.113.10").unwrap()));
        assert!(!trusted.contains(ip("203.0.114.10").unwrap()));
    }

    #[test]
    fn a_trusted_proxy_is_believed() {
        let trusted = TrustedProxies::new(Vec::new());
        // `X-Forwarded-For` wins over `X-Real-IP`, so a proxy that appends to
        // `X-Forwarded-For` without stripping a client-supplied `X-Real-IP`
        // cannot be spoofed.
        let headers = make_headers(&[
            ("x-real-ip", "203.0.113.7"),
            ("x-forwarded-for", "198.51.100.9, 10.0.0.2"),
        ]);
        assert_eq!(client_ip(&headers, proxy(), &trusted), ip("198.51.100.9"));

        // Without `X-Forwarded-For`, `X-Real-IP` is used as a fallback.
        let headers = make_headers(&[("x-real-ip", "203.0.113.7")]);
        assert_eq!(client_ip(&headers, proxy(), &trusted), ip("203.0.113.7"));

        // The last entry of `X-Forwarded-For` that is not a proxy is the
        // client, whatever the client wrote to the left of it.
        let headers = make_headers(&[("x-forwarded-for", "1.2.3.4, 198.51.100.9, 10.0.0.2")]);
        assert_eq!(client_ip(&headers, proxy(), &trusted), ip("198.51.100.9"));

        let headers = make_headers(&[("x-forwarded-for", "[2001:db8::1]:8443")]);
        assert_eq!(client_ip(&headers, proxy(), &trusted), ip("2001:db8::1"));
    }

    #[test]
    fn a_proxy_behind_another_proxy_walks_to_the_client() {
        // The first proxy is named in `TRUSTED_PROXIES`, as a CDN would be.
        let trusted = TrustedProxies::new(vec![Cidr::parse("203.0.113.0/24").expect("parses")]);
        // `X-Real-IP` names that CDN, so it is skipped for the real client.
        let headers = make_headers(&[
            ("x-real-ip", "203.0.113.9"),
            ("x-forwarded-for", "198.51.100.9, 203.0.113.9"),
        ]);
        assert_eq!(client_ip(&headers, proxy(), &trusted), ip("198.51.100.9"));

        // When every hop is a proxy, the leftmost is as close as it gets.
        let headers = make_headers(&[("x-forwarded-for", "203.0.113.9, 10.0.0.2")]);
        assert_eq!(client_ip(&headers, proxy(), &trusted), ip("203.0.113.9"));
    }

    #[test]
    fn a_client_that_reaches_the_app_directly_is_not_believed() {
        let trusted = TrustedProxies::new(Vec::new());
        let headers = make_headers(&[
            ("x-real-ip", "1.2.3.4"),
            ("x-forwarded-for", "1.2.3.4, 5.6.7.8"),
        ]);
        assert_eq!(client_ip(&headers, direct(), &trusted), ip("203.0.113.5"));

        // The same over IPv6.
        let headers = make_headers(&[("x-real-ip", "1.2.3.4")]);
        assert_eq!(
            client_ip(&headers, peer("[2001:db8::5]:5000"), &trusted),
            ip("2001:db8::5")
        );
    }

    #[test]
    fn junk_values_and_missing_headers_fall_back_to_the_peer() {
        let trusted = TrustedProxies::new(Vec::new());
        let headers = make_headers(&[("x-real-ip", "not-an-ip")]);
        assert_eq!(client_ip(&headers, proxy(), &trusted), ip("10.0.0.1"));

        let headers = make_headers(&[("x-forwarded-for", "junk")]);
        assert_eq!(client_ip(&headers, proxy(), &trusted), ip("10.0.0.1"));

        assert_eq!(
            client_ip(&HeaderMap::new(), proxy(), &trusted),
            ip("10.0.0.1")
        );
        assert_eq!(client_ip(&HeaderMap::new(), None, &trusted), None);
    }
}
