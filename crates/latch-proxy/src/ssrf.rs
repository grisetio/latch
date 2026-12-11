//! Dial-time SSRF IP guard blocking loopback, link-local, RFC1918, cloud IMDS, and IPv4-mapped IPv6.

use crate::ProxyError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::net::{TcpStream, lookup_host};

#[derive(Clone, Debug, Default)]
pub struct SsrfPolicy {
    /// Only enable in local integration tests targeting loopback mock servers.
    pub allow_loopback: bool,
    /// Only enable when explicitly configured for private LAN/tailnet services.
    pub allow_private_ips: bool,
    /// Explicit IP allowlist overriding RFC1918/loopback/metadata blocks.
    pub allowed_ips: Vec<IpAddr>,
}

impl SsrfPolicy {
    /// Effective dial policy for one configured capability route: a route opted into
    /// `allow_private_ip` may reach RFC1918/CGNAT/ULA addresses, while loopback, the explicit
    /// allowlist, and the unconditional metadata/link-local/reserved blocks stay unchanged.
    #[must_use]
    pub fn for_route(&self, route_allow_private_ip: bool) -> Self {
        Self {
            allow_loopback: self.allow_loopback,
            allow_private_ips: self.allow_private_ips || route_allow_private_ip,
            allowed_ips: self.allowed_ips.clone(),
        }
    }
}

const IMDS_AWS_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
const IMDS_ALIBABA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
const IMDS_AWS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Checks whether dialing `ip` is permitted under `policy`.
/// Unmaps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) before evaluation.
pub fn check_ip_allowed(ip: IpAddr, policy: &SsrfPolicy) -> Result<(), ProxyError> {
    let normalized = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    };

    if policy.allowed_ips.contains(&normalized) || policy.allowed_ips.contains(&ip) {
        return Ok(());
    }

    match normalized {
        IpAddr::V4(v4) => check_ipv4_allowed(v4, policy),
        IpAddr::V6(v6) => check_ipv6_allowed(v6, policy),
    }
}

fn check_ipv4_allowed(v4: Ipv4Addr, policy: &SsrfPolicy) -> Result<(), ProxyError> {
    if v4 == IMDS_AWS_V4 || v4 == IMDS_ALIBABA_V4 {
        return Err(ProxyError::SsrfBlocked {
            ip: v4.to_string(),
            reason: "cloud metadata endpoint",
        });
    }
    if v4.is_loopback() {
        if policy.allow_loopback {
            return Ok(());
        }
        return Err(ProxyError::SsrfBlocked {
            ip: v4.to_string(),
            reason: "loopback address",
        });
    }
    if v4.is_link_local() {
        return Err(ProxyError::SsrfBlocked {
            ip: v4.to_string(),
            reason: "link-local address",
        });
    }
    let octets = v4.octets();
    // "This network" 0.0.0.0/8 (RFC 1122 §3.2.1.3)
    if octets[0] == 0 {
        return Err(ProxyError::SsrfBlocked {
            ip: v4.to_string(),
            reason: "0.0.0.0/8 unspecified/this-network address",
        });
    }
    if v4.is_broadcast() || v4.is_multicast() || v4.is_documentation() {
        return Err(ProxyError::SsrfBlocked {
            ip: v4.to_string(),
            reason: "reserved/non-unicast address",
        });
    }
    // CGNAT 100.64.0.0/10 (includes Tailscale / Alibaba metadata range)
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    if v4.is_private() || is_cgnat {
        if policy.allow_private_ips {
            return Ok(());
        }
        return Err(ProxyError::SsrfBlocked {
            ip: v4.to_string(),
            reason: "private RFC1918/CGNAT address",
        });
    }
    Ok(())
}

fn check_ipv6_allowed(v6: Ipv6Addr, policy: &SsrfPolicy) -> Result<(), ProxyError> {
    if v6 == IMDS_AWS_V6 {
        return Err(ProxyError::SsrfBlocked {
            ip: v6.to_string(),
            reason: "AWS IPv6 metadata endpoint",
        });
    }
    if v6.is_loopback() {
        if policy.allow_loopback {
            return Ok(());
        }
        return Err(ProxyError::SsrfBlocked {
            ip: v6.to_string(),
            reason: "IPv6 loopback address",
        });
    }
    if v6.is_unspecified() || v6.is_multicast() {
        return Err(ProxyError::SsrfBlocked {
            ip: v6.to_string(),
            reason: "reserved IPv6 address",
        });
    }
    let segs = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) embeds an IPv4 in the last 32 bits
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        if check_ipv4_allowed(embedded, policy).is_err() {
            return Err(ProxyError::SsrfBlocked {
                ip: v6.to_string(),
                reason: "NAT64 (64:ff9b::/96) embedding blocked IPv4 address",
            });
        }
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return Err(ProxyError::SsrfBlocked {
            ip: v6.to_string(),
            reason: "NAT64 local-use (64:ff9b:1::/48) address",
        });
    }
    // 6to4 prefix 2002::/16 (RFC 3056) embeds an IPv4 in bits 16..48 (`segs[1]`, `segs[2]`)
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        if check_ipv4_allowed(embedded, policy).is_err() {
            return Err(ProxyError::SsrfBlocked {
                ip: v6.to_string(),
                reason: "6to4 (2002::/16) embedding blocked IPv4 address",
            });
        }
    }
    // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        if check_ipv4_allowed(embedded, policy).is_err() {
            return Err(ProxyError::SsrfBlocked {
                ip: v6.to_string(),
                reason: "IPv4-compatible IPv6 embedding blocked IPv4 address",
            });
        }
    }
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err(ProxyError::SsrfBlocked {
            ip: v6.to_string(),
            reason: "IPv6 link-local address",
        });
    }
    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        if policy.allow_private_ips {
            return Ok(());
        }
        return Err(ProxyError::SsrfBlocked {
            ip: v6.to_string(),
            reason: "IPv6 unique-local address",
        });
    }
    Ok(())
}

/// Resolves `host:port`, verifies EVERY resolved IP against `policy`, and connects directly
/// to the first validated `SocketAddr` (preventing DNS-rebinding TOCTOU).
pub async fn resolve_and_connect(
    host: &str,
    port: u16,
    policy: &SsrfPolicy,
) -> Result<TcpStream, ProxyError> {
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        lookup_host((host, port))
            .await
            .map_err(|e| ProxyError::DnsResolution {
                host: host.to_owned(),
                reason: e.to_string(),
            })?
            .collect()
    };

    if addrs.is_empty() {
        return Err(ProxyError::DnsResolution {
            host: host.to_owned(),
            reason: "no addresses resolved".to_owned(),
        });
    }

    for addr in &addrs {
        check_ip_allowed(addr.ip(), policy)?;
    }

    let mut last_err: Option<std::io::Error> = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }

    Err(ProxyError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotConnected, "failed to connect")
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr as _;

    #[test]
    fn blocks_imds_loopback_rfc1918_and_ipv4_mapped_ipv6() -> Result<(), Box<dyn std::error::Error>>
    {
        let strict = SsrfPolicy::default();
        let blocked = [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "100.100.100.200",
            "fd00:ec2::254",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
            "0.0.0.0",
            "0.1.2.3",
            "64:ff9b::169.254.169.254",
            "64:ff9b::10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "2002:0a00:0001::1",
        ];
        for raw in blocked {
            let ip = IpAddr::from_str(raw)?;
            assert!(
                matches!(
                    check_ip_allowed(ip, &strict),
                    Err(ProxyError::SsrfBlocked { .. })
                ),
                "expected {raw} to be blocked"
            );
        }

        // Public IP is allowed
        assert!(check_ip_allowed(IpAddr::from_str("1.1.1.1")?, &strict).is_ok());

        // Loopback opt-in works only for loopback, NOT IMDS
        let test_policy = SsrfPolicy {
            allow_loopback: true,
            allow_private_ips: false,
            allowed_ips: Vec::new(),
        };
        assert!(check_ip_allowed(IpAddr::from_str("127.0.0.1")?, &test_policy).is_ok());
        assert!(check_ip_allowed(IpAddr::from_str("169.254.169.254")?, &test_policy).is_err());
        Ok(())
    }

    #[test]
    fn route_private_opt_in_admits_private_but_never_metadata_loopback_or_reserved()
    -> Result<(), Box<dyn std::error::Error>> {
        let global = SsrfPolicy::default();
        let private_route = global.for_route(true);
        let sibling_route = global.for_route(false);
        assert!(private_route.allow_private_ips);
        assert!(!private_route.allow_loopback);
        assert!(!sibling_route.allow_private_ips);
        assert!(!global.allow_private_ips);

        let private_targets = [
            "100.89.213.27",
            "100.64.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "fd7a:115c:a1e0::1",
            "::ffff:100.89.213.27",
        ];
        for raw in private_targets {
            let ip = IpAddr::from_str(raw)?;
            assert!(
                check_ip_allowed(ip, &private_route).is_ok(),
                "expected {raw} to be allowed on a private-opt-in route"
            );
            assert!(
                matches!(
                    check_ip_allowed(ip, &sibling_route),
                    Err(ProxyError::SsrfBlocked { .. })
                ),
                "expected {raw} to stay blocked on a sibling route"
            );
        }

        let always_blocked = [
            "169.254.169.254",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
            "127.0.0.1",
            "::1",
            "169.254.1.1",
            "fe80::1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "::",
            "64:ff9b::169.254.169.254",
            "2002:a9fe:a9fe::1",
        ];
        for raw in always_blocked {
            let ip = IpAddr::from_str(raw)?;
            assert!(
                matches!(
                    check_ip_allowed(ip, &private_route),
                    Err(ProxyError::SsrfBlocked { .. })
                ),
                "expected {raw} to stay blocked on a private-opt-in route"
            );
        }

        let loopback_global = SsrfPolicy {
            allow_loopback: true,
            allow_private_ips: false,
            allowed_ips: vec![IpAddr::from_str("203.0.113.7")?],
        };
        let derived = loopback_global.for_route(true);
        assert!(derived.allow_loopback);
        assert_eq!(derived.allowed_ips, loopback_global.allowed_ips);
        assert!(!loopback_global.for_route(false).allow_private_ips);
        Ok(())
    }
}
