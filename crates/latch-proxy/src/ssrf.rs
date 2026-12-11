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
    if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.is_documentation() {
        return Err(ProxyError::SsrfBlocked {
            ip: v4.to_string(),
            reason: "reserved/non-unicast address",
        });
    }
    let octets = v4.octets();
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
}
