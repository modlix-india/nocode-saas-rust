//! The units' `/internal` routes (service to service: security lookups, cache resets, file
//! keys, uploads for any client, billing) have no authentication of their own. nginx refuses
//! them from outside (`location ~/internal { deny all; }`), but a request that reached the
//! gateway any other way was forwarded (XCLIENT-AUDIT G1, R5): on the local stack they answered
//! 200 to anonymous callers straight at the gateway's port.
//!
//! The gateway now refuses a path with an `internal` segment (the segment itself, any case,
//! percent decoded) when either holds:
//! - it came through the public edge: it carries a header only the edge sets (`x-real-ip` and
//!   `x-full-url` from nginx's vhosts, `cf-connecting-ip` from Cloudflare). nginx sets them on
//!   every location it proxies, so a public request always has one; the units, nocode-ai, the
//!   SSR renderers, the load balancer's certificate fetch and the ops tools call the gateway
//!   directly and send none (nocode-ai and SSR pass on only `Authorization` and the
//!   `X-Forwarded-Host/-Proto/-Port` of their caller);
//! - the connection does not come from an allowed source network (by default loopback and the
//!   private, shared and link local ranges, where the edge, the units and the VPN sit), so a
//!   gateway port reachable from the internet does not serve them either.
//!
//! `open_prefixes` keeps chosen internal paths open from anywhere (none by default: no provider
//! webhook or public route uses an internal path today; nginx has always refused them).

use std::net::IpAddr;

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InternalPathsConfig {
    /// Refuse internal paths that carry one of `edge_headers`.
    pub refuse_from_edge: bool,
    /// Headers only the public edge sets (lower case).
    pub edge_headers: Vec<String>,
    /// The networks (CIDR) a connection asking for an internal path must come from. Empty
    /// allows every source.
    pub allowed_sources: Vec<String>,
    /// Path prefixes with an internal segment that stay open from anywhere.
    pub open_prefixes: Vec<String>,
}

impl Default for InternalPathsConfig {
    fn default() -> Self {
        Self {
            refuse_from_edge: true,
            edge_headers: ["x-real-ip", "x-full-url", "cf-connecting-ip"].iter().map(|s| s.to_string()).collect(),
            allowed_sources: [
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "100.64.0.0/10",
                "169.254.0.0/16",
                "::1/128",
                "fc00::/7",
                "fe80::/10",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            open_prefixes: Vec::new(),
        }
    }
}

/// One `address/bits` network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    bits: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Self> {
        let (a, b) = s.trim().split_once('/').unwrap_or((s.trim(), ""));
        let addr: IpAddr = a.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = if b.is_empty() { max } else { b.parse().ok()? };
        (bits <= max).then_some(Self { addr, bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // An IPv4 peer on a dual stack socket arrives as `::ffff:a.b.c.d`.
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = if self.bits == 0 { 0 } else { u32::MAX << (32 - u32::from(self.bits)) };
                (u32::from(n) & mask) == (u32::from(i) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = if self.bits == 0 { 0 } else { u128::MAX << (128 - u32::from(self.bits)) };
                (u128::from(n) & mask) == (u128::from(i) & mask)
            }
            _ => false,
        }
    }
}

/// The rule built from [`InternalPathsConfig`].
#[derive(Debug, Clone)]
pub struct InternalGuard {
    refuse_from_edge: bool,
    edge_headers: Vec<String>,
    allowed: Vec<Cidr>,
    open_prefixes: Vec<String>,
}

impl InternalGuard {
    pub fn new(cfg: &InternalPathsConfig) -> anyhow::Result<Self> {
        let mut allowed = Vec::with_capacity(cfg.allowed_sources.len());
        for s in &cfg.allowed_sources {
            allowed.push(Cidr::parse(s).ok_or_else(|| anyhow::anyhow!("internal_paths.allowed_sources: {s} is not an address/bits network"))?);
        }
        Ok(Self {
            refuse_from_edge: cfg.refuse_from_edge,
            edge_headers: cfg.edge_headers.iter().map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect(),
            allowed,
            open_prefixes: cfg.open_prefixes.iter().map(|p| p.trim_end_matches('/').to_string()).filter(|p| !p.is_empty()).collect(),
        })
    }

    /// Why the request is refused, or `None` to serve it.
    pub fn refusal(&self, path: &str, headers: &HeaderMap, peer: IpAddr) -> Option<&'static str> {
        if !has_internal_segment(path) {
            return None;
        }
        if self.open_prefixes.iter().any(|p| path == p || path.starts_with(&format!("{p}/"))) {
            return None;
        }
        if self.refuse_from_edge && self.edge_headers.iter().any(|h| headers.contains_key(h.as_str())) {
            return Some("internal routes are not served through the public edge");
        }
        if !self.allowed.is_empty() && !self.allowed.iter().any(|c| c.contains(peer)) {
            return Some("internal routes are served only to the platform's own networks");
        }
        None
    }
}

/// A path segment `internal`, in any case, also when percent encoded (`%69nternal`), or a
/// segment that decodes to one with a `/` in it (`a%2Finternal`).
pub fn has_internal_segment(path: &str) -> bool {
    path.split('/').any(|seg| {
        let decoded = percent_decode(seg);
        decoded.split(['/', '\\']).any(|s| s.trim().eq_ignore_ascii_case("internal"))
    })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn guard() -> InternalGuard {
        InternalGuard::new(&InternalPathsConfig::default()).unwrap()
    }

    fn h(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.insert(*k, HeaderValue::from_str(v).unwrap());
        }
        m
    }

    #[test]
    fn internal_segments() {
        for p in [
            "/api/files/internal/secured/createKey",
            "/api/ui/internal/cache",
            "/api/security/clients/internal/getClientByCode",
            "/leadzump/FIN/api/core/internal/data/x",
            "/api/core/function/internal/webhook/LeadZumpV2/x",
            "/api/ui/INTERNAL/cache",
            "/api/files/%69nternal/static/file",
            "/api/files/%49NTERNAL/x",
            "/api/files/a%2Finternal/x",
            "/api/ui/internal",
        ] {
            assert!(has_internal_segment(p), "{p}");
        }
        for p in ["/api/files/static/file/SYSTEM/internalDocs/a.pdf", "/api/ui/pages/1", "/internals", "/api/core/data/x", "/page/internal-news"] {
            assert!(!has_internal_segment(p), "{p}");
        }
    }

    #[test]
    fn refused_through_the_edge_and_from_outside_networks() {
        let g = guard();
        let lan: IpAddr = "10.0.0.5".parse().unwrap();
        // Through nginx (X-Real-IP, X-Full-URL) or Cloudflare: refused.
        assert!(g.refusal("/api/files/internal/secured/createKey", &h(&[("x-real-ip", "1.2.3.4")]), lan).is_some());
        assert!(g.refusal("/api/ui/internal/cache", &h(&[("x-full-url", "https://a.com/api/ui/internal/cache")]), lan).is_some());
        assert!(g.refusal("/api/ui/internal/cache", &h(&[("cf-connecting-ip", "1.2.3.4")]), lan).is_some());
        // Straight at the port from the internet: refused.
        assert!(g.refusal("/api/ui/internal/cache", &HeaderMap::new(), "203.0.113.9".parse().unwrap()).is_some());
        assert!(g.refusal("/api/ui/internal/cache", &HeaderMap::new(), "::ffff:8.8.8.8".parse().unwrap()).is_some());
        // A unit, nocode-ai, SSR or the load balancer's certificate fetch on the platform's networks.
        let direct = h(&[("x-forwarded-host", "leadzump.ai"), ("x-forwarded-proto", "https"), ("authorization", "t")]);
        for peer in ["10.0.0.5", "127.0.0.1", "::1", "172.18.0.3", "192.168.1.20", "::ffff:10.1.2.3"] {
            assert!(g.refusal("/api/security/ssl/internal/certificates", &direct, peer.parse().unwrap()).is_none(), "{peer}");
        }
        // Everything else is untouched, edge or not.
        assert!(g.refusal("/api/ui/pages/1", &h(&[("x-real-ip", "1.2.3.4")]), "203.0.113.9".parse().unwrap()).is_none());
        assert!(g.refusal("/api/files/static/file/SYSTEM/internalDocs/a.pdf", &h(&[("x-real-ip", "1.2.3.4")]), lan).is_none());
    }

    #[test]
    fn open_prefixes_and_an_empty_source_list() {
        let cfg = InternalPathsConfig {
            open_prefixes: vec!["/api/core/function/internal/webhook/".into()],
            allowed_sources: vec![],
            ..Default::default()
        };
        let g = InternalGuard::new(&cfg).unwrap();
        let edge = h(&[("x-real-ip", "1.2.3.4")]);
        let outside: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(g.refusal("/api/core/function/internal/webhook/App/fn", &edge, outside).is_none());
        assert!(g.refusal("/api/core/function/internal/webhookX", &edge, outside).is_some());
        assert!(g.refusal("/api/ui/internal/cache", &HeaderMap::new(), outside).is_none(), "no source list: any direct peer");
        let off = InternalGuard::new(&InternalPathsConfig { refuse_from_edge: false, allowed_sources: vec![], ..Default::default() }).unwrap();
        assert!(off.refusal("/api/ui/internal/cache", &edge, outside).is_none());
        assert!(InternalGuard::new(&InternalPathsConfig { allowed_sources: vec!["nope".into()], ..Default::default() }).is_err());
    }

    #[test]
    fn networks() {
        let c = Cidr::parse("172.16.0.0/12").unwrap();
        assert!(c.contains("172.31.255.1".parse().unwrap()));
        assert!(!c.contains("172.32.0.1".parse().unwrap()));
        assert!(Cidr::parse("fc00::/7").unwrap().contains("fd12::1".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.1").unwrap().contains("10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_none());
    }
}
