use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};

/// Determine the real client IP.
///
/// Forwarded addresses are trusted only when the immediate peer is in an
/// explicitly configured trusted CIDR. The chain is then walked from right to
/// left; the first untrusted address is the effective client. Any malformed
/// chain is rejected by falling back to the socket address.
pub fn real_ip(
    headers: &axum::http::HeaderMap,
    socket_addr: SocketAddr,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let socket_ip = socket_addr.ip();
    if !is_trusted(socket_ip, trusted_proxies) {
        return socket_ip;
    }

    let Some(value) = headers.get("x-forwarded-for") else {
        return socket_ip;
    };
    let Ok(value) = value.to_str() else {
        return socket_ip;
    };
    let addresses: Option<Vec<IpAddr>> = value
        .split(',')
        .map(|part| {
            let part = part.trim();
            (!part.is_empty()).then(|| part.parse().ok()).flatten()
        })
        .collect();
    let Some(addresses) = addresses else {
        return socket_ip;
    };

    addresses
        .iter()
        .rev()
        .find(|ip| !is_trusted(**ip, trusted_proxies))
        .copied()
        .unwrap_or_else(|| addresses[0])
}

fn is_trusted(ip: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    trusted_proxies.iter().any(|network| network.contains(&ip))
}

#[cfg(test)]
mod tests {
    use super::real_ip;
    use axum::http::{HeaderMap, HeaderValue};
    use ipnet::IpNet;
    use std::net::{IpAddr, SocketAddr};

    fn cidr(value: &str) -> IpNet {
        value.parse().unwrap()
    }

    #[test]
    fn direct_and_untrusted_peers_cannot_spoof() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.1.1.1"));
        assert_eq!(
            real_ip(
                &headers,
                "203.0.113.10:80".parse().unwrap(),
                &[cidr("10.0.0.0/8")]
            ),
            "203.0.113.10".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn trusted_chain_is_walked_right_to_left() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.2, 10.1.1.1"),
        );
        assert_eq!(
            real_ip(
                &headers,
                "10.2.2.2:80".parse::<SocketAddr>().unwrap(),
                &[cidr("10.0.0.0/8")]
            ),
            "198.51.100.2".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn malformed_chain_falls_back_to_peer() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("bad, 10.1.1.1"));
        let peer: IpAddr = "10.2.2.2".parse().unwrap();
        assert_eq!(
            real_ip(
                &headers,
                "10.2.2.2:80".parse().unwrap(),
                &[cidr("10.0.0.0/8")]
            ),
            peer
        );
    }
}
