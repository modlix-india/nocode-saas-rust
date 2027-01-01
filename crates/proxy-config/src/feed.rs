//! What security says a host is: `GET /api/security/ssl/internal/hosts`, all of them or the named
//! ones, with the shared secret.

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

/// The header the shared secret travels in, both ways.
pub const KEY_HEADER: &str = "X-Proxy-Key";

/// One client URL with its current certificate.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Entry {
    pub url: Option<String>,
    pub client_code: Option<String>,
    pub app_code: Option<String>,
    pub private_key: Option<String>,
    pub certificate: Option<String>,
}

/// A host ready to be written.
#[derive(Clone, PartialEq, Eq)]
pub struct Host {
    pub name: String,
    pub client: String,
    pub app: String,
    pub certificate: Option<Certificate>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    pub chain: String,
    pub key: String,
}

pub struct Feed {
    http: reqwest::Client,
    url: String,
    secret: String,
}

impl Feed {
    pub fn new(gateway: &str, secret: &str) -> Result<Self> {
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30)).build()?;
        Ok(Self { http, url: format!("http://{gateway}/api/security/ssl/internal/hosts"), secret: secret.to_string() })
    }

    /// Every host, or only `names`. Anything but a 200 with a list is an error: an empty answer
    /// means "these hosts are gone", so it must never come from a failure.
    pub async fn read(&self, names: Option<&[String]>) -> Result<Vec<Entry>> {
        let mut req = self.http.get(&self.url).header(KEY_HEADER, &self.secret);
        if let Some(names) = names {
            req = req.query(&[("hosts", names.join(","))]);
        }
        let resp = req.send().await.map_err(reqwest::Error::without_url).context("security's host list")?;
        if resp.status() != reqwest::StatusCode::OK {
            bail!("security's host list answered {}", resp.status());
        }
        resp.json().await.map_err(reqwest::Error::without_url).context("security's host list")
    }
}

/// The rows by host. A host can have several rows (one per scheme); it gets the certificate of
/// whichever has one. Rows that cannot be served are an error for that host alone.
pub fn by_host(entries: Vec<Entry>) -> BTreeMap<String, Result<Host, String>> {
    let mut out: BTreeMap<String, Result<Host, String>> = BTreeMap::new();
    for e in entries {
        let name = e.url.as_deref().unwrap_or("").trim().trim_end_matches('/').to_lowercase();
        if name.is_empty() {
            continue;
        }
        let made = host(&name, &e);
        match (out.get_mut(&name), made) {
            (None, made) => {
                out.insert(name, made);
            }
            (Some(Ok(have)), Ok(new)) => {
                if have.app != new.app || have.client != new.client {
                    out.insert(name, Err("two client URLs name this host with different apps or clients".into()));
                } else if new.certificate.is_some() {
                    have.certificate = new.certificate;
                }
            }
            (Some(slot @ Ok(_)), Err(e)) => *slot = Err(e),
            (Some(Err(_)), _) => {}
        }
    }
    out
}

fn host(name: &str, e: &Entry) -> Result<Host, String> {
    if !is_host_name(name) {
        return Err("not a host name".into());
    }
    let code = |v: &Option<String>, what: &str| match v.as_deref() {
        Some(c) if !c.is_empty() && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') => Ok(c.to_string()),
        _ => Err(format!("no usable {what} code")),
    };
    let certificate = match (&e.certificate, &e.private_key) {
        (Some(c), Some(k)) if !c.trim().is_empty() && !k.trim().is_empty() => Some(Certificate { chain: c.clone(), key: k.clone() }),
        _ => None,
    };
    Ok(Host { name: name.into(), client: code(&e.client_code, "client")?, app: code(&e.app_code, "app")?, certificate })
}

/// Host names become file names and nginx directives, so nothing else may pass.
pub fn is_host_name(name: &str) -> bool {
    let edge = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_alphanumeric());
    name.len() <= 253
        && !name.contains("..")
        && edge(name.bytes().next())
        && edge(name.bytes().last())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(url: &str, client: &str, app: &str, cert: Option<&str>) -> Entry {
        Entry {
            url: Some(url.into()),
            client_code: Some(client.into()),
            app_code: Some(app.into()),
            certificate: cert.map(str::to_string),
            private_key: cert.map(|c| format!("key of {c}")),
        }
    }

    #[test]
    fn rows_of_one_host_are_joined() {
        let m = by_host(vec![entry("A.com", "C", "app", None), entry("a.com/", "C", "app", Some("crt")), entry("a.com", "C", "app", None), entry("", "C", "app", None)]);
        assert_eq!(m.len(), 1, "one host, and a blank row is nothing");
        let h = m["a.com"].as_ref().ok().unwrap();
        assert_eq!(h.certificate.as_ref().unwrap().key, "key of crt");
    }

    #[test]
    fn a_bad_row_is_only_its_own_hosts_problem() {
        let m = by_host(vec![
            entry("x.com", "C", "one", None),
            entry("x.com", "C", "two", None),
            entry("x.com", "C", "one", None),
            entry("a.com; include /etc/passwd", "C", "app", None),
            entry("../../etc/cron", "C", "app", None),
            entry("noapp.com", "C", "", None),
            entry("inject.com", "C;", "app", None),
            entry("ok.com", "C", "app", None),
        ]);
        let bad: Vec<&str> = m.iter().filter(|(_, v)| v.is_err()).map(|(k, _)| k.as_str()).collect();
        assert_eq!(bad, ["../../etc/cron", "a.com; include /etc/passwd", "inject.com", "noapp.com", "x.com"]);
        assert!(m["ok.com"].is_ok());
    }

    #[test]
    fn a_certificate_without_its_key_is_none() {
        let mut e = entry("a.com", "C", "app", Some("crt"));
        e.private_key = None;
        assert!(by_host(vec![e])["a.com"].as_ref().ok().unwrap().certificate.is_none());
    }
}
