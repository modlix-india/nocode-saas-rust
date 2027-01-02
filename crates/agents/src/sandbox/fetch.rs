//! `POST /box/fetch`: web requests made from the sandbox machine. agents-exec decides whether one
//! may be made; this only makes sure it goes to the public internet, which the machine's own
//! firewall enforces once more.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{redirect, Url};

use crate::protocol::{Fetch, Fetched};

/// The most one answer may hold.
pub const MAX_ANSWER: usize = 20 * 1024 * 1024;

/// An address of the public internet: not ours, not the machine's, not the cloud's own services.
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [x, y, z, _] = a.octets();
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast() || a.is_documentation())
                && x != 0
                && x < 240
                && !(x == 100 && (64..128).contains(&y))
                && !(x == 198 && (y == 18 || y == 19))
                && !(x == 192 && y == 0 && z == 0)
                && a != Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => public(v4.into()),
            // Only ordinary addresses: not the ranges that carry an IPv4 address inside (6to4, Teredo).
            None => {
                let s = a.segments();
                (s[0] & 0xe000) == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && s[1] < 0x200) && !(s[0] == 0x2001 && s[1] == 0xdb8) && a != Ipv6Addr::LOCALHOST
            }
        },
    }
}

/// The system's own lookup, less every address that is not public.
struct OnlyPublic;

impl Resolve for OnlyPublic {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.filter(|a| public(a.ip())).collect();
            if found.is_empty() {
                return Err(anyhow!("{host} has no public address").into());
            }
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

pub fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .dns_resolver(Arc::new(OnlyPublic))
        .redirect(redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(45))
        .build()?)
}

/// Headers that belong to one connection, not to the request.
const HOP: &[&str] = &[
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
    "host", "content-length", "accept-encoding",
];

pub async fn fetch(http: &reqwest::Client, f: Fetch) -> Result<Fetched> {
    let url = Url::parse(&f.url).map_err(|_| anyhow!("Not a web address"))?;
    // An address written as a number never reaches the lookup above.
    match url.host() {
        Some(url::Host::Domain(_)) => {}
        Some(url::Host::Ipv4(a)) if public(a.into()) => {}
        Some(url::Host::Ipv6(a)) if public(a.into()) => {}
        _ => bail!("That address is not on the public internet"),
    }
    if !matches!(url.scheme(), "http" | "https") {
        bail!("Only http and https");
    }
    let mut rb = http.request(f.method.parse().map_err(|_| anyhow!("Not a method"))?, url);
    for (k, v) in f.headers.iter().filter(|(k, _)| !HOP.contains(&k.to_ascii_lowercase().as_str())) {
        rb = rb.header(k, v);
    }
    if !f.body.is_empty() {
        rb = rb.body(B64.decode(&f.body).map_err(|_| anyhow!("The body is not base64"))?);
    }
    let mut resp = rb.send().await.map_err(|e| {
        let why = std::iter::successors(std::error::Error::source(&e), |e| e.source()).last().map(|e| e.to_string());
        anyhow!("The site did not answer: {}", why.unwrap_or_else(|| "no connection".into()))
    })?;
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .filter(|(k, _)| !HOP.contains(&k.as_str()) && k.as_str() != "content-encoding")
        .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
        .collect();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| anyhow!("The site stopped in the middle of its answer"))? {
        if body.len() + chunk.len() > MAX_ANSWER {
            bail!("The answer is larger than {} MB", MAX_ANSWER >> 20);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Fetched { status, headers, body: B64.encode(body) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses() {
        for no in [
            "10.0.0.5", "172.16.1.155", "192.168.1.1", "127.0.0.1", "169.254.169.254", "0.0.0.0", "100.64.0.1", "224.0.0.1", "255.255.255.255",
            "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.5", "::ffff:169.254.169.254", "2002:a00:5::1", "64:ff9b::a00:5", "2001:0:1::1", "::",
        ] {
            assert!(!public(no.parse().unwrap()), "{no}");
        }
        for yes in ["1.1.1.1", "172.32.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
            assert!(public(yes.parse().unwrap()), "{yes}");
        }
    }

    #[tokio::test]
    async fn our_own_network_is_never_asked() {
        let http = client().unwrap();
        for url in [
            "http://127.0.0.1:8116/health", "http://localhost/", "http://169.254.169.254/opc/v2/", "http://[::1]/", "http://2130706433/",
            "http://0x7f.1/", "file:///etc/passwd", "ftp://example.com/",
        ] {
            let r = fetch(&http, Fetch { method: "GET".into(), url: url.into(), ..Default::default() }).await;
            assert!(r.is_err(), "{url}");
        }
    }
}
