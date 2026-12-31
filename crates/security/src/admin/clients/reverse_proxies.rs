//! Tells every reverse proxy which client URLs changed (Rust only).
//!
//! The reverse proxies and the secret are configuration (`[reverse_proxies]`). A write to a client
//! URL or its certificate is recorded once for each reverse proxy in `security_client_url_proxy`. One
//! task per process ([`spawn`]) posts the host names that are due to the `proxy-config` service on
//! that machine, which reads the hosts back from `ssl/internal/hosts`: only names travel in the
//! push, never a private key.
//!
//! What fails is tried again, later each time, and only on the reverse proxy that failed. The rows
//! of a deleted URL go with it, so its host is kept in memory until delivered. If that is lost with
//! a restart, `proxy-config` finds it: it compares the whole list every ten minutes.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};
use sqlx::{MySqlPool, Row};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::admin::AdminState;
use crate::config::ReverseProxiesConfig;
use crate::errors::AuthResult;

pub const KEY_HEADER: &str = "X-Proxy-Key";

/// Hosts in one post, of each kind. `proxy-config` checks and reloads nginx once for all of them.
const BATCH: usize = 50;
/// Longer than [`TIMEOUT`]: another instance takes the rows over only once this one has given up.
const CLAIM_SECONDS: u64 = 180;
const TIMEOUT: Duration = Duration::from_secs(120);
/// How soon a change recorded by another process, or one that is due again, is noticed.
const LOOK_EVERY: Duration = Duration::from_secs(15);
/// About two days.
const MAX_ATTEMPTS: u32 = 56;
/// A quarter of an hour: by then the comparison has found the deletion.
const DELETION_ATTEMPTS: u32 = 7;

pub struct ReverseProxies {
    secret: String,
    /// Name and base address.
    all: Vec<(String, String)>,
    http: reqwest::Client,
    wake: Notify,
    /// Hosts of deleted URLs, by reverse proxy and host.
    deleted: Mutex<HashMap<(String, String), Deleted>>,
}

struct Deleted {
    due: Instant,
    attempts: u32,
    /// Goes up when the host is deleted again, so that is not taken for delivered with this one.
    change: u64,
}

/// A row claimed for delivery.
struct Due {
    id: u64,
    host: String,
    version: u64,
    attempts: u32,
}

impl ReverseProxies {
    pub fn from_config(cfg: &ReverseProxiesConfig) -> Self {
        let all = if cfg.secret.trim().is_empty() {
            Vec::new()
        } else {
            cfg.urls.iter().map(|(n, u)| (n.clone(), u.trim_end_matches('/').to_string())).filter(|(_, u)| !u.is_empty()).collect()
        };
        Self { secret: cfg.secret.clone(), all, http: reqwest::Client::new(), wake: Notify::new(), deleted: Mutex::default() }
    }

    pub fn is_configured(&self) -> bool {
        !self.all.is_empty()
    }

    /// The URL with this id, or its certificate, changed. The change itself is done, so a failure
    /// here is logged and never raised.
    pub async fn changed(&self, db: &MySqlPool, url_id: u64) {
        if !self.is_configured() {
            return;
        }
        let mut qb = sqlx::QueryBuilder::<sqlx::MySql>::new("INSERT INTO security_client_url_proxy (URL_ID, PROXY) ");
        qb.push_values(&self.all, |mut b, (proxy, _)| {
            b.push_bind(url_id).push_bind(proxy);
        });
        qb.push(" ON DUPLICATE KEY UPDATE VERSION = VERSION + 1, STATUS = 'PENDING', ATTEMPTS = 0, NEXT_TRY_AT = CURRENT_TIMESTAMP");
        if let Err(e) = qb.build().execute(db).await {
            tracing::error!(error = %e, url_id, "the reverse proxies were not told about a changed client URL; their next comparison will find it");
        }
        self.wake.notify_one();
    }

    /// These URLs were deleted.
    pub fn deleted<'a>(&self, patterns: impl IntoIterator<Item = &'a str>) {
        let mut waiting = self.deleted.lock();
        for host in patterns.into_iter().map(host_name).filter(|h| !h.is_empty()) {
            for (proxy, _) in &self.all {
                let change = waiting.get(&(proxy.clone(), host.clone())).map_or(0, |d| d.change + 1);
                waiting.insert((proxy.clone(), host.clone()), Deleted { due: Instant::now(), attempts: 0, change });
            }
        }
        drop(waiting);
        self.wake.notify_one();
    }

    /// Delivers what is due now to every reverse proxy; how many changes were tried.
    pub async fn deliver(&self, db: &MySqlPool) -> AuthResult<usize> {
        let each = self.all.iter().map(|(proxy, url)| self.deliver_to(db, proxy, url));
        let mut tried = 0;
        let mut failed = None;
        for r in futures::future::join_all(each).await {
            match r {
                Ok(n) => tried += n,
                Err(e) => failed = Some(e),
            }
        }
        failed.map_or(Ok(tried), Err)
    }

    async fn deliver_to(&self, db: &MySqlPool, proxy: &str, url: &str) -> AuthResult<usize> {
        let due = claim(db, proxy).await?;
        let deleted = self.deletions_due(proxy);
        let mut hosts: Vec<&str> = due.iter().map(|d| d.host.as_str()).chain(deleted.iter().map(|(h, _)| h.as_str())).collect();
        hosts.sort_unstable();
        hosts.dedup();
        if hosts.is_empty() {
            return Ok(0);
        }
        let answer = self.post(url, &hosts).await;
        let outcome_of = |host: &str| match &answer {
            Ok(results) => outcome(results.get(host)),
            Err(e) => Err(e.clone()),
        };
        // Deletions first: they need no database, so an error there cannot lose their outcome.
        for (host, change) in &deleted {
            self.deletion_tried(proxy, host, *change, outcome_of(host));
        }
        for d in &due {
            record(db, proxy, d, outcome_of(&d.host)).await?;
        }
        Ok(due.len() + deleted.len())
    }

    fn deletions_due(&self, proxy: &str) -> Vec<(String, u64)> {
        let now = Instant::now();
        let waiting = self.deleted.lock();
        waiting.iter().filter(|((p, _), d)| p == proxy && d.due <= now).take(BATCH).map(|((_, h), d)| (h.clone(), d.change)).collect()
    }

    fn deletion_tried(&self, proxy: &str, host: &str, change: u64, outcome: Result<Option<String>, String>) {
        let key = (proxy.to_string(), host.to_string());
        let mut waiting = self.deleted.lock();
        let Some(d) = waiting.get_mut(&key).filter(|d| d.change == change) else { return };
        if let Err(why) = outcome {
            d.attempts += 1;
            if d.attempts < DELETION_ATTEMPTS {
                tracing::warn!(proxy, host, why, attempts = d.attempts, "deleted host still on the reverse proxy: tried again later");
                d.due = Instant::now() + Duration::from_secs(wait_seconds(d.attempts));
                return;
            }
            tracing::error!(proxy, host, why, "deleted host still on the reverse proxy: left to its own comparison");
        }
        waiting.remove(&key);
    }

    async fn post(&self, url: &str, hosts: &[&str]) -> Result<BTreeMap<String, Value>, String> {
        let r = self
            .http
            .post(format!("{url}/hosts"))
            .header(KEY_HEADER, &self.secret)
            .timeout(TIMEOUT)
            .json(&json!({"hosts": hosts}))
            .send()
            .await
            .map_err(|e| format!("not reached: {}", if e.is_timeout() { "no answer in time" } else { "no connection" }))?;
        let status = r.status();
        let body: Value = r.json().await.unwrap_or(Value::Null);
        match body.get("results").and_then(Value::as_object) {
            Some(results) if status.is_success() => Ok(results.iter().map(|(k, v)| (k.clone(), v.clone())).collect()),
            _ => Err(format!("answered {status}: {}", body.get("error").and_then(Value::as_str).unwrap_or("no reason given"))),
        }
    }
}

/// Writes down how the delivery of one row went, unless the URL changed again meanwhile.
async fn record(db: &MySqlPool, proxy: &str, d: &Due, outcome: Result<Option<String>, String>) -> AuthResult<()> {
    match outcome {
        Ok(note) => {
            sqlx::query("UPDATE security_client_url_proxy SET STATUS = 'DONE', DONE_AT = CURRENT_TIMESTAMP, ATTEMPTS = ATTEMPTS + 1, MESSAGE = ? WHERE ID = ? AND VERSION = ?")
                .bind(note)
                .bind(d.id)
                .bind(d.version)
                .execute(db)
                .await?;
        }
        Err(why) => {
            let attempts = d.attempts + 1;
            let give_up = attempts >= MAX_ATTEMPTS;
            if give_up {
                tracing::error!(proxy, host = d.host, why, "reverse proxy not brought up to date: given up");
            } else {
                tracing::warn!(proxy, host = d.host, why, attempts, "reverse proxy not brought up to date: tried again later");
            }
            sqlx::query(
                "UPDATE security_client_url_proxy SET STATUS = ?, ATTEMPTS = ?, MESSAGE = ?, NEXT_TRY_AT = CURRENT_TIMESTAMP + INTERVAL ? SECOND \
                 WHERE ID = ? AND VERSION = ?",
            )
            .bind(if give_up { "FAILED" } else { "PENDING" })
            .bind(attempts)
            .bind(why.chars().take(500).collect::<String>())
            .bind(wait_seconds(attempts))
            .bind(d.id)
            .bind(d.version)
            .execute(db)
            .await?;
        }
    }
    Ok(())
}

/// Takes the rows that are due, so that another instance does not deliver them as well.
async fn claim(db: &MySqlPool, proxy: &str) -> AuthResult<Vec<Due>> {
    let rows = sqlx::query(
        "SELECT l.ID, u.URL_PATTERN, l.VERSION, l.ATTEMPTS FROM security_client_url_proxy l JOIN security_client_url u ON u.ID = l.URL_ID \
         WHERE l.PROXY = ? AND l.STATUS = 'PENDING' AND l.NEXT_TRY_AT <= CURRENT_TIMESTAMP ORDER BY l.NEXT_TRY_AT, l.ID LIMIT ?",
    )
    .bind(proxy)
    .bind(BATCH as u64)
    .fetch_all(db)
    .await?;
    let mut mine = Vec::new();
    for r in rows {
        let host = host_name(r.try_get::<Option<String>, _>("URL_PATTERN")?.as_deref().unwrap_or(""));
        let d = Due { id: r.try_get("ID")?, host, version: r.try_get("VERSION")?, attempts: r.try_get("ATTEMPTS")? };
        if d.host.is_empty() {
            record(db, proxy, &d, Ok(Some("no host in this client URL".into()))).await?;
            continue;
        }
        let taken = sqlx::query(
            "UPDATE security_client_url_proxy SET NEXT_TRY_AT = CURRENT_TIMESTAMP + INTERVAL ? SECOND \
             WHERE ID = ? AND VERSION = ? AND STATUS = 'PENDING' AND NEXT_TRY_AT <= CURRENT_TIMESTAMP",
        )
        .bind(CLAIM_SECONDS)
        .bind(d.id)
        .bind(d.version)
        .execute(db)
        .await?;
        if taken.rows_affected() == 1 {
            mine.push(d);
        }
    }
    Ok(mine)
}

/// A host as `proxy-config` names it.
pub fn host_name(pattern: &str) -> String {
    crate::data::misc::pattern_host(pattern).trim().trim_end_matches('/').to_lowercase()
}

/// The result for one host: done with an optional note, or why not.
fn outcome(result: Option<&Value>) -> Result<Option<String>, String> {
    let text = |k: &str| result.and_then(|r| r.get(k)).and_then(Value::as_str).map(str::to_string);
    match text("status").as_deref() {
        Some("written" | "removed" | "unchanged") => Ok(None),
        // Nothing to do there, now or later: it is under *.modlix.com, for one.
        Some("skipped") => Ok(text("reason")),
        Some("failed") => Err(text("reason").unwrap_or_else(|| "no reason given".into())),
        _ => Err("no result for this host".into()),
    }
}

/// 15 s, 30 s, 1 min and so on, up to an hour.
fn wait_seconds(attempts: u32) -> u64 {
    (15u64 << attempts.saturating_sub(1).min(8)).min(3600)
}

/// Delivers for as long as the process runs. Nothing is started without a reverse proxy.
pub fn spawn(s: &AdminState) {
    if !s.hosting.proxies.is_configured() {
        tracing::info!("no [reverse_proxies] secret and urls: reverse proxies are not told about changed hosts");
        return;
    }
    let s = Arc::clone(s);
    tokio::spawn(async move {
        let b = &s.hosting.proxies;
        loop {
            match b.deliver(&s.db.pool).await {
                Ok(0) => {}
                // A full batch may have left more behind.
                Ok(_) => continue,
                Err(e) => tracing::error!(error = %e, "changed client URLs could not be read or recorded"),
            }
            let _ = tokio::time::timeout(LOOK_EVERY, b.wake.notified()).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_without_a_secret_or_an_address() {
        let urls = BTreeMap::from([("a".to_string(), "http://a:1/".to_string()), ("b".to_string(), String::new())]);
        assert!(!ReverseProxies::from_config(&ReverseProxiesConfig::default()).is_configured());
        assert!(!ReverseProxies::from_config(&ReverseProxiesConfig { secret: " ".into(), urls: urls.clone() }).is_configured());
        let on = ReverseProxies::from_config(&ReverseProxiesConfig { secret: "s".into(), urls });
        assert_eq!(on.all, [("a".to_string(), "http://a:1".to_string())]);
    }

    #[test]
    fn results_waits_and_names() {
        assert_eq!(outcome(Some(&json!({"status": "written"}))), Ok(None));
        assert_eq!(outcome(Some(&json!({"status": "skipped", "reason": "served by *.x"}))), Ok(Some("served by *.x".into())));
        assert_eq!(outcome(Some(&json!({"status": "failed", "reason": "bad"}))), Err("bad".into()));
        assert!(outcome(None).is_err() && outcome(Some(&json!({"status": "new"}))).is_err());
        assert_eq!([1, 2, 3, 8, 9, 50].map(wait_seconds), [15, 30, 60, 1920, 3600, 3600]);
        let total: u64 = (1..MAX_ATTEMPTS).map(wait_seconds).sum();
        assert!((40 * 3600..60 * 3600).contains(&total), "about two days: {total}");
        let deletion: u64 = (1..DELETION_ATTEMPTS).map(wait_seconds).sum();
        assert!(deletion > 600, "past proxy-config's next comparison: {deletion}");
        assert_eq!(host_name("HTTPS://Shop.Example.com:443/"), "shop.example.com");
    }
}
