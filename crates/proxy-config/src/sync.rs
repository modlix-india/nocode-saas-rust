//! Which files each host should have, and the whole-list comparison.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Result};
use serde::Serialize;
use tokio::sync::Mutex;

use crate::config::Config;
use crate::feed::{by_host, Feed, Host};
use crate::nginx::{Change, Done, Nginx};
use crate::{realip, vhost};

/// A whole-list comparison never deletes more than this many hosts on its own, or a tenth of
/// them when that is more: a list that came back short must not take sites off the air.
const REMOVE_AT_ONCE: usize = 5;

/// What happened to one host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum HostResult {
    Written,
    Removed,
    Unchanged,
    /// Nothing to do here, for good: not worth another try.
    Skipped { reason: String },
    Failed { reason: String },
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub hosts: usize,
    pub written: Vec<String>,
    pub removed: Vec<String>,
    /// Gone from security's list and still served, because too many went at once.
    pub held: Vec<String>,
    pub failed: BTreeMap<String, String>,
}

pub struct Sync {
    cfg: Config,
    feed: Feed,
    nginx: Nginx,
    http: reqwest::Client,
    /// One change at a time, from reading security's list to the reload: otherwise a comparison
    /// that read the list before a change could undo it.
    turn: Mutex<()>,
}

impl Sync {
    pub fn new(cfg: Config) -> Result<Self> {
        Ok(Self {
            feed: Feed::new(&cfg.gateway, &cfg.secret)?,
            nginx: Nginx::new(&cfg.conf_dir, &cfg.test_command, &cfg.reload_command),
            http: reqwest::Client::builder().timeout(std::time::Duration::from_secs(20)).build()?,
            turn: Mutex::new(()),
            cfg,
        })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Brings the named hosts to what security says they are now.
    pub async fn hosts(&self, names: &[String]) -> Result<BTreeMap<String, HostResult>> {
        let mut out = BTreeMap::new();
        let mut ask = Vec::new();
        for n in names {
            let name = n.trim().to_lowercase();
            if crate::feed::is_host_name(&name) {
                ask.push(name);
            } else {
                out.insert(n.clone(), HostResult::Skipped { reason: "not a host name".into() });
            }
        }
        if ask.is_empty() {
            return Ok(out);
        }
        let _turn = self.turn.lock().await;
        // abc.com's file depends on whether www.abc.com is there, so the two are read together,
        // and abc.com is written again when its www comes or goes.
        let mut read: BTreeSet<String> = ask.iter().cloned().collect();
        let mut also = BTreeSet::new();
        if self.cfg.redirect_address.is_some() {
            for name in &ask {
                match name.strip_prefix("www.") {
                    Some(bare) if !read.contains(bare) => {
                        also.insert(bare.to_string());
                    }
                    Some(_) => {}
                    None => {
                        read.insert(format!("www.{name}"));
                    }
                }
            }
            read.extend(also.iter().cloned());
        }
        let read: Vec<String> = read.into_iter().collect();
        let mut now = by_host(self.feed.read(Some(&read)).await?);
        let to_www = self.to_www(&now);
        let mut changes = Vec::new();
        for name in &also {
            // Only a host that is there: removing one is for a change of its own.
            if let Some(host) = now.remove(name) {
                changes.extend(self.plan(name, Some(host), to_www.contains(name)).ok());
            }
        }
        for name in ask {
            match self.plan(&name, now.remove(&name), to_www.contains(&name)) {
                Ok(c) => changes.push(c),
                Err(r) => {
                    out.insert(name, r);
                }
            }
        }
        for (name, r) in self.nginx.apply(changes).await {
            // Nobody asked about these: the next comparison tries again.
            if also.contains(&name) {
                if let Err(reason) = r {
                    tracing::error!(host = name, reason, "its redirect to www is not up to date");
                }
                continue;
            }
            out.insert(name, result(r));
        }
        Ok(out)
    }

    /// The hosts sent on to their www on the redirect address: those whose www is served too, for
    /// the same client. Another client's www must not change where this one's visitors go.
    fn to_www(&self, now: &BTreeMap<String, Result<Host, String>>) -> BTreeSet<String> {
        if self.cfg.redirect_address.is_none() {
            return BTreeSet::new();
        }
        now.values()
            .filter_map(|h| h.as_ref().ok())
            .filter(|h| !h.name.starts_with("www.") && !self.cfg.default_hosts.contains(&h.name))
            .filter(|h| matches!(now.get(&format!("www.{}", h.name)), Some(Ok(www)) if www.client == h.client))
            .map(|h| h.name.clone())
            .collect()
    }

    /// The files for a host as security has it; `None`: it is gone.
    fn plan(&self, name: &str, now: Option<Result<Host, String>>, to_www: bool) -> Result<Change, HostResult> {
        let default = self.cfg.default_hosts.iter().any(|d| d == name);
        let [crt, key, conf] = vhost::file_names(name);
        if let Some(d) = vhost::covered_by(&self.cfg, name) {
            return Err(HostResult::Skipped { reason: format!("served by *.{d}") });
        }
        let Some(host) = now else {
            if default {
                return Err(HostResult::Failed { reason: "a default host is never removed".into() });
            }
            if self.nginx.read(&conf).is_some_and(|c| !vhost::is_ours(name, &c)) {
                return Err(HostResult::Skipped { reason: format!("{conf} was not made by this service") });
            }
            return Ok(Change { name: name.into(), files: vec![(conf, None), (crt, None), (key, None)] });
        };
        let host = host.map_err(|reason| HostResult::Failed { reason })?;
        if default && host.certificate.is_none() {
            return Err(HostResult::Failed { reason: "a default host is never left without its certificate".into() });
        }
        let text = vhost::render(&self.cfg, &host, to_www);
        let (chain, private) = host.certificate.map(|c| (c.chain, c.key)).unzip();
        Ok(Change { name: name.into(), files: vec![(crt, chain), (key, private), (conf, Some(text))] })
    }

    /// The whole list: every host's files, the ones no longer listed deleted, and Cloudflare's
    /// addresses. `force` deletes however many are gone.
    pub async fn everything(&self, force: bool) -> Result<Report> {
        let _turn = self.turn.lock().await;
        let mut report = Report::default();
        let mut changes = Vec::new();

        if !self.cfg.cloudflare_ranges.is_empty() {
            match realip::read(&self.http, &self.cfg.cloudflare_ranges).await {
                Ok(text) => changes.push(Change { name: realip::FILE.into(), files: vec![(realip::FILE.into(), Some(text))] }),
                Err(e) => {
                    report.failed.insert(realip::FILE.into(), format!("{e:#}"));
                }
            }
        }

        let now = self.listed().await?;
        report.hosts = now.len();
        let mut gone = self.gone(&now)?;
        let to_www = self.to_www(&now);
        for (name, host) in now {
            match self.plan(&name, Some(host), to_www.contains(&name)) {
                Ok(c) => changes.push(c),
                Err(HostResult::Failed { reason }) => {
                    report.failed.insert(name, reason);
                }
                Err(_) => {}
            }
        }
        if !force && gone.len() > REMOVE_AT_ONCE.max(report.hosts / 10) {
            report.held = std::mem::take(&mut gone);
        }
        changes.extend(gone.iter().filter_map(|name| self.plan(name, None, false).ok()));

        for (name, r) in self.nginx.apply(changes).await {
            match r {
                Ok(Done::Written) => report.written.push(name),
                Ok(Done::Removed) => report.removed.push(name),
                Ok(Done::Unchanged) => {}
                Err(e) => {
                    report.failed.insert(name, e);
                }
            }
        }
        Ok(report)
    }

    async fn listed(&self) -> Result<BTreeMap<String, Result<Host, String>>> {
        let now = by_host(self.feed.read(None).await?);
        // Every environment has its default host. A list without it is not the list.
        if let Some(d) = self.cfg.default_hosts.first().filter(|d| !now.contains_key(*d)) {
            bail!("security's list has {} hosts and not {d}: left alone", now.len());
        }
        Ok(now)
    }

    /// Hosts with a file of ours that security no longer lists.
    fn gone(&self, now: &BTreeMap<String, Result<Host, String>>) -> Result<Vec<String>> {
        let mut gone: Vec<String> = self
            .nginx
            .hosts()?
            .into_iter()
            .filter(|h| !now.contains_key(h) && !self.cfg.default_hosts.contains(h) && vhost::covered_by(&self.cfg, h).is_none())
            .filter(|h| self.nginx.read(&format!("{h}.conf")).is_some_and(|c| vhost::is_ours(h, &c)))
            .collect();
        gone.sort();
        Ok(gone)
    }

    /// What [`Sync::everything`] would change, by name, without changing anything. Comments and
    /// spacing do not count, so it can be read against the files `nginxconf.js` left.
    pub async fn differences(&self) -> Result<Vec<String>> {
        let now = self.listed().await?;
        let mut out: Vec<String> = self.gone(&now)?.into_iter().map(|h| format!("{h}: no longer listed")).collect();
        let to_www = self.to_www(&now);
        for (name, host) in now {
            match self.plan(&name, Some(host), to_www.contains(&name)) {
                Err(HostResult::Failed { reason }) => out.push(format!("{name}: {reason}")),
                Err(_) => {}
                Ok(c) => {
                    for (file, want) in c.files {
                        let have = self.nginx.read(&file);
                        let same = if file.ends_with(".conf") {
                            have.as_deref().map(vhost::directives) == want.as_deref().map(vhost::directives)
                        } else {
                            have.as_deref().map(str::trim) == want.as_deref().map(str::trim)
                        };
                        if !same {
                            let how = match (have, want) {
                                (None, _) => "missing",
                                (_, None) => "should not be there",
                                _ => "different",
                            };
                            out.push(format!("{name}: {file} {how}"));
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    pub async fn nginx_check(&self) -> Result<()> {
        self.nginx.check().await
    }
}

fn result(r: Result<Done, String>) -> HostResult {
    match r {
        Ok(Done::Written) => HostResult::Written,
        Ok(Done::Removed) => HostResult::Removed,
        Ok(Done::Unchanged) => HostResult::Unchanged,
        Err(reason) => HostResult::Failed { reason },
    }
}
