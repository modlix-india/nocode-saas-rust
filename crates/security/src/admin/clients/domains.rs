//! Clients' own domains, looked after until they work (Rust only, `[domains] automatic`).
//!
//! Every LIVE client URL on a client's own domain has a row in `security_client_url_domain`. One task
//! per process ([`spawn`]) looks at the ones that are due:
//!
//! - **Does the host reach us?** It is asked over HTTP for a text only we know ([`Lookout`]). That
//!   holds however it gets here, a client's own Cloudflare included, and is what Let's Encrypt does.
//! - **A `www` host** is registered with Cloudflare. Cloudflare's proof is answered from
//!   `security_client_url_token`, so its certificate is ready before the client changes the DNS.
//! - **Any host that reaches our reverse proxies directly** without a certificate gets one from
//!   Let's Encrypt. Renewal is the SSL module's, as for a certificate asked for by hand.
//!
//! READY means a strict https request reached us. What does not work is looked at less and less often,
//! and after seven days not again until someone asks. Domains of ours are left out: their
//! certificates are wildcards.
//!
//! | Route | Who |
//! |---|---|
//! | `GET clienturls/domains?urlIds=1,2` | `Client_UPDATE`, managed clients' URLs; others are left out |
//! | `POST clienturls/{id}/domain/check` | `Client_UPDATE`, a managed client |

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use futures::StreamExt;
use serde_json::{json, Value};
use sqlx::{MySqlPool, Row as _};
use tokio::sync::Notify;

use super::cloudflare::{Custom, CustomHostnames, Problem};
use super::common::pre_authorize;
use super::entity::{self, Row};
use super::{csr, ssl, urls};
use crate::admin::AdminState;
use crate::config::DomainsConfig;
use crate::errors::{AuthError, AuthResult};
use crate::jackson::{json as json_resp, Obj};
use crate::model::ContextAuth;
use crate::web::{req_str, to_u64};
use crate::{web_route, web_route_path};

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// Without success for this long, nothing more is tried until someone asks.
const GIVE_UP_AFTER: u64 = 7 * DAY;
/// A host that worked is looked at this often: its DNS can change.
const READY_EVERY: u64 = DAY;
/// Let's Encrypt allows five failed proofs of a host an hour, however often someone asks.
const CERT_EVERY: u64 = 15 * MINUTE;
/// Looks that may fail before a host that worked counts as gone.
const READY_MISSES: u32 = 3;
/// Longer than one look with an order can take: another instance takes the row over after this.
const CLAIM: u64 = 10 * MINUTE;
const LOOK_EVERY: Duration = Duration::from_secs(15);
const AT_ONCE: usize = 5;
const BATCH: u64 = 25;

// ---- hosts ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `abc.com`: an A record to the redirect address, which sends visitors to its www.
    Bare,
    /// `www.abc.com`: a CNAME to Cloudflare.
    Www,
    /// `app.abc.com`: an A record to the direct address.
    Other,
}

/// What a host is, and the domain it was registered as; `None`: nothing a client has the DNS of.
pub fn kind_of(host: &str) -> Option<(Kind, String)> {
    let ace = csr::to_ace(host).ok()?;
    if ace != host || ace.parse::<IpAddr>().is_ok() || !ace.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return None;
    }
    // `co.in` and the like are no one's domain; an ending that is not on the public list is made up.
    let domain = psl::domain(ace.as_bytes()).filter(|d| d.suffix().is_known())?;
    let domain = std::str::from_utf8(domain.as_bytes()).ok()?.to_string();
    let kind = match ace.strip_suffix(domain.as_str())? {
        "" => Kind::Bare,
        "www." => Kind::Www,
        _ => Kind::Other,
    };
    Some((kind, domain))
}

/// `abc.com` and `www.abc.com` belong together; no other host has a twin.
fn twin_of(host: &str) -> Option<String> {
    match kind_of(host)? {
        (Kind::Bare, d) => Some(format!("www.{d}")),
        (Kind::Www, d) => Some(d),
        (Kind::Other, _) => None,
    }
}

/// The host of a client URL as DNS names it.
fn host_of(row: &Row) -> Option<String> {
    let host = super::reverse_proxies::host_name(entity::str_of(row, "urlPattern")?);
    Some(csr::to_ace(&host).unwrap_or(host)).filter(|h| !h.is_empty())
}

// ---- does it reach us? ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// The name has no address.
    Nowhere,
    /// It has, and someone else answers there, or nobody.
    Elsewhere(Vec<IpAddr>),
    Us {
        addresses: Vec<IpAddr>,
        cloudflare: bool,
        /// Over https as well, with a certificate a browser accepts.
        secure: bool,
    },
}

#[async_trait]
pub trait Lookout: Send + Sync {
    /// Who answers for the host: us when `/.well-known/acme-challenge/<token>` answers `value`.
    async fn see(&self, host: &str, token: &str, value: &str) -> Seen;
}

/// Asks over the network, and only hosts with public addresses: a client chooses the name.
pub struct Network;

impl Network {
    /// Whether we answered, and whether Cloudflare was on the way.
    async fn ask(scheme: &str, host: &str, addresses: &[std::net::SocketAddr], token: &str, value: &str) -> Option<bool> {
        let same = host.to_string();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .user_agent("Modlix-Domain-Check")
            .resolve_to_addrs(host, addresses)
            // A client's own Cloudflare may send http to https. Never to another host: that one was not checked.
            .redirect(reqwest::redirect::Policy::custom(move |a| if a.previous().len() < 3 && a.url().host_str() == Some(&same) { a.follow() } else { a.stop() }))
            .danger_accept_invalid_certs(scheme == "http")
            .build()
            .ok()?;
        let mut r = http.get(format!("{scheme}://{host}/.well-known/acme-challenge/{token}")).send().await.ok()?;
        let cloudflare = r.headers().contains_key("cf-ray");
        let mut body = Vec::new();
        while let Some(part) = r.chunk().await.ok()? {
            body.extend_from_slice(&part);
            if body.len() > 1024 {
                return None;
            }
        }
        (String::from_utf8_lossy(&body).trim() == value).then_some(cloudflare)
    }
}

#[async_trait]
impl Lookout for Network {
    async fn see(&self, host: &str, token: &str, value: &str) -> Seen {
        let Ok(found) = connections::outbound::lookup(host).await else { return Seen::Nowhere };
        let Ok(addresses) = connections::outbound::guard_host(host, host).await else { return Seen::Elsewhere(found) };
        let to: Vec<_> = addresses.iter().map(|a| std::net::SocketAddr::new(*a, 0)).collect();
        let (plain, strict) = tokio::join!(Self::ask("http", host, &to, token, value), Self::ask("https", host, &to, token, value));
        match plain.or(strict) {
            Some(cloudflare) => Seen::Us { addresses, cloudflare, secure: strict.is_some() },
            None => Seen::Elsewhere(addresses),
        }
    }
}

// ---- what is running ----

pub struct Domains {
    pub cfg: DomainsConfig,
    pub lookout: Arc<dyn Lookout>,
    wake: Notify,
}

impl Domains {
    pub fn new(cfg: &DomainsConfig, lookout: Arc<dyn Lookout>) -> Self {
        Self { cfg: cfg.clone(), lookout, wake: Notify::new() }
    }

    /// What the client has to put in the DNS for this host.
    fn dns(&self, kind: Kind, domain: &str, host: &str) -> Value {
        let (record, all): (&str, &[String]) = match kind {
            Kind::Www => ("CNAME", std::slice::from_ref(&self.cfg.cname_target)),
            Kind::Bare => ("A", &self.cfg.redirect_addresses),
            Kind::Other => ("A", &self.cfg.direct_addresses),
        };
        let name = host.strip_suffix(domain).map(|n| n.trim_end_matches('.')).filter(|n| !n.is_empty()).unwrap_or("@");
        json!({"type": record, "name": name, "value": all.first()})
    }
}

/// Whether this URL is looked after: LIVE, on a domain that is not ours.
fn tracked(s: &AdminState, row: &Row) -> Option<(String, Kind, String)> {
    if !s.hosting.domains.cfg.automatic || entity::str_of(row, "urlType") != Some("LIVE") {
        return None;
    }
    let host = host_of(row)?;
    let (kind, domain) = kind_of(&host)?;
    (!s.hosting.cloudflare.is_own_domain(&host)).then_some((host, kind, domain))
}

/// A URL was added: it is looked at now.
pub async fn added(s: &AdminState, row: &Row) {
    let Some(id) = entity::u64_of(row, "id").filter(|_| tracked(s, row).is_some()) else { return };
    if let Err(e) = track(&s.db.pool, id).await {
        tracing::error!(error = %e, url_id = id, "a new client domain was not written down; the next round finds it");
    }
    s.hosting.domains.wake.notify_one();
}

async fn track(db: &MySqlPool, url_id: u64) -> AuthResult<()> {
    sqlx::query("INSERT IGNORE INTO security_client_url_domain (URL_ID) VALUES (?)").bind(url_id).execute(db).await?;
    Ok(())
}

/// The other half of `abc.com` and `www.abc.com`, for the same client and app, unless some URL has
/// that host already. The URL asked for is there, so a failure is logged and not raised.
pub async fn add_twin(s: &AdminState, ca: &ContextAuth, row: &Row) -> Option<Row> {
    let (host, ..) = tracked(s, row)?;
    let twin = twin_of(&host)?;
    let made = async {
        if urls::with_host(s, &twin).await?.is_some() {
            return Ok(None);
        }
        let mut other = urls::initial();
        for k in ["clientId", "appCode"] {
            other.insert(k.into(), row.get(k).cloned().unwrap_or(Value::Null));
        }
        other.insert("urlPattern".into(), Value::from(twin.clone()));
        other.insert("createdBy".into(), Value::from(ca.user.id()));
        let id = entity::insert(&s.db, &urls::CLIENT_URL, &other).await?;
        Ok::<_, AuthError>(Some(entity::read_by_id(&s.db, &urls::CLIENT_URL, id).await?))
    };
    made.await.unwrap_or_else(|e| {
        tracing::error!(error = %e, host, twin, "the other half of a client domain was not added");
        None
    })
}

/// URLs that were there before this was switched on, or that came another way.
async fn enrol(s: &AdminState) -> AuthResult<()> {
    let sql = format!(
        "SELECT {} FROM security_client_url WHERE URL_TYPE = 'LIVE' AND NOT EXISTS \
         (SELECT 1 FROM security_client_url_domain d WHERE d.URL_ID = security_client_url.ID)",
        urls::CLIENT_URL.select_list()
    );
    for r in sqlx::query(&sql).fetch_all(&s.db.pool).await? {
        let row = urls::CLIENT_URL.read_row(&r)?;
        if let Some(id) = entity::u64_of(&row, "id").filter(|_| tracked(s, &row).is_some()) {
            track(&s.db.pool, id).await?;
        }
    }
    Ok(())
}

// ---- one look ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Waiting,
    Issuing,
    Ready,
    Failed,
    Stopped,
}

impl Status {
    const ALL: [(Status, &'static str); 5] =
        [(Status::Waiting, "WAITING"), (Status::Issuing, "ISSUING"), (Status::Ready, "READY"), (Status::Failed, "FAILED"), (Status::Stopped, "STOPPED")];
    fn name(self) -> &'static str {
        Self::ALL.iter().find(|(s, _)| *s == self).map_or("WAITING", |(_, n)| n)
    }
    fn of(name: &str) -> Self {
        Self::ALL.iter().find(|(_, n)| *n == name).map_or(Status::Waiting, |(s, _)| *s)
    }
}

/// What a row said before this look.
struct Before {
    status: Status,
    attempts: u32,
    /// Seconds since it last worked, was asked for or was added.
    age: u64,
    message: Option<String>,
}

/// How its certificate stands when a host reaches our reverse proxies without one that works.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Certificate {
    /// We hold one that has not expired; the reverse proxies may not have it yet.
    Held,
    Issued,
    Failed(String),
    /// The last try was too recent for another.
    NotYet,
}

#[derive(Debug, PartialEq, Eq)]
struct Verdict {
    status: Status,
    message: Option<String>,
    /// Seconds to the next look; `None`: when someone asks.
    wait: Option<u64>,
}

fn list(addresses: &[IpAddr]) -> String {
    addresses.iter().take(4).map(IpAddr::to_string).collect::<Vec<_>>().join(", ")
}

/// What this look found, in the end. `cdn`: how Cloudflare stands, for a host it should serve.
fn judge(before: &Before, host: &str, seen: &Seen, cdn: Option<&str>, certificate: Option<&Certificate>) -> Verdict {
    // Often at first, when someone is waiting at the screen.
    let patient = if before.age < HOUR { MINUTE } else if before.age < DAY { 10 * MINUTE } else { HOUR };
    let again = |status, message: String, wait| Verdict { status, message: Some(message), wait: Some(wait) };
    let v = match seen {
        Seen::Us { secure: true, .. } => {
            let settling = cdn.is_some_and(|c| c != "ACTIVE") && before.age < GIVE_UP_AFTER;
            return Verdict { status: Status::Ready, message: None, wait: Some(if settling { patient } else { READY_EVERY }) };
        }
        Seen::Us { cloudflare: true, .. } if cdn.is_some() => {
            again(Status::Issuing, "The DNS is right. Cloudflare is making the certificate; this takes a few minutes.".into(), patient)
        }
        Seen::Us { cloudflare: true, .. } => again(
            Status::Failed,
            format!("{host} reaches us through another Cloudflare account, and https does not work there. Check the SSL settings of that account, or switch its proxy off for this record."),
            patient,
        ),
        Seen::Us { cloudflare: false, .. } => match certificate {
            Some(Certificate::Issued) => again(Status::Issuing, "The certificate is made and on its way to our servers.".into(), 15),
            Some(Certificate::Held) if before.status != Status::Failed && before.attempts < 10 => {
                again(Status::Issuing, "The certificate is on its way to our servers.".into(), patient)
            }
            Some(Certificate::Held) => again(Status::Failed, format!("The certificate we have does not work for {host}. Upload one that does, or delete it and we make one."), patient),
            Some(Certificate::Failed(why)) => again(Status::Failed, format!("The certificate could not be made: {why}"), (CERT_EVERY << before.attempts.min(6)).min(12 * HOUR)),
            Some(Certificate::NotYet) | None => again(
                if before.status == Status::Failed { Status::Failed } else { Status::Issuing },
                before.message.clone().filter(|_| before.status == Status::Failed).unwrap_or_else(|| "The certificate is being made.".into()),
                CERT_EVERY,
            ),
        },
        // One failed look is not a changed DNS.
        Seen::Nowhere | Seen::Elsewhere(_) if before.status == Status::Ready && before.attempts + 1 < READY_MISSES => {
            return Verdict { status: Status::Ready, message: None, wait: Some(5 * MINUTE) };
        }
        Seen::Nowhere => again(Status::Waiting, format!("{host} has no DNS record yet."), patient),
        Seen::Elsewhere(a) => again(Status::Waiting, format!("{host} points to {}, which does not reach us.", list(a)), patient),
    };
    // A host that just stopped working starts its seven days now.
    if before.status != Status::Ready && before.age >= GIVE_UP_AFTER {
        return Verdict { status: Status::Stopped, message: v.message, wait: None };
    }
    v
}

/// Registers the host with Cloudflare or asks how it stands, and keeps what it has to answer.
/// The registration's id and the status; an unreachable Cloudflare leaves both as they are.
async fn sync_cdn(s: &AdminState, cf: &CustomHostnames, url_id: u64, host: &str, id: Option<String>, status: Option<String>) -> AuthResult<(Option<String>, Option<String>)> {
    let mut r = match &id {
        Some(id) => cf.look(id).await,
        None => cf.register(host).await,
    };
    if r == Err(Problem::Gone) {
        r = cf.register(host).await;
    }
    if let Ok(Custom { id, dead: true, .. }) = &r {
        r = cf.restart(id).await;
    }
    match r {
        Ok(c) => {
            keep_tokens(&s.db.pool, url_id, &c.tokens).await?;
            Ok((Some(c.id), Some(if c.active { "ACTIVE" } else { "PENDING" }.into())))
        }
        Err(Problem::Unavailable(why)) => {
            tracing::warn!(host, why, "cloudflare did not answer about a client domain");
            Ok((id, status.or(Some("PENDING".into()))))
        }
        Err(why) => {
            tracing::error!(host, ?why, "cloudflare does not take a client domain");
            Ok((None, Some("FAILED".into())))
        }
    }
}

async fn keep_tokens(db: &MySqlPool, url_id: u64, tokens: &[(String, String)]) -> AuthResult<()> {
    let have: Vec<(String, String)> = sqlx::query_as("SELECT TOKEN, VALUE FROM security_client_url_token WHERE URL_ID = ? AND KIND = 'CLOUDFLARE'").bind(url_id).fetch_all(db).await?;
    if have.len() == tokens.len() && tokens.iter().all(|t| have.contains(t)) {
        return Ok(());
    }
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM security_client_url_token WHERE URL_ID = ? AND KIND = 'CLOUDFLARE'").bind(url_id).execute(&mut *tx).await?;
    for (token, value) in tokens {
        sqlx::query("INSERT INTO security_client_url_token (URL_ID, KIND, TOKEN, VALUE) VALUES (?, 'CLOUDFLARE', ?, ?) ON DUPLICATE KEY UPDATE URL_ID = VALUES(URL_ID), VALUE = VALUES(VALUE)")
            .bind(url_id)
            .bind(token)
            .bind(value)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The text this host is asked for, made the first time.
async fn check_token(db: &MySqlPool, url_id: u64) -> AuthResult<(String, String)> {
    let have = sqlx::query_as("SELECT TOKEN, VALUE FROM security_client_url_token WHERE URL_ID = ? AND KIND = 'CHECK' LIMIT 1").bind(url_id).fetch_optional(db).await?;
    if let Some(t) = have {
        return Ok(t);
    }
    let t = (format!("modlix-{}", urls::random_hex()), urls::random_hex());
    sqlx::query("INSERT INTO security_client_url_token (URL_ID, KIND, TOKEN, VALUE) VALUES (?, 'CHECK', ?, ?)").bind(url_id).bind(&t.0).bind(&t.1).execute(db).await?;
    Ok(t)
}

/// The answer to `/.well-known/.../<token>`, when it is one of these.
pub async fn token(db: &MySqlPool, token: &str) -> AuthResult<Option<String>> {
    Ok(sqlx::query_scalar("SELECT VALUE FROM security_client_url_token WHERE TOKEN = ?").bind(token).fetch_optional(db).await?)
}

/// Looks at one URL and writes down what was found.
async fn look(s: &AdminState, url_id: u64) -> AuthResult<()> {
    let db = &s.db.pool;
    let Some(row) = entity::by_id(&s.db, &urls::CLIENT_URL, url_id).await? else { return Ok(()) };
    let Some((host, kind, _)) = tracked(s, &row) else {
        sqlx::query("DELETE FROM security_client_url_domain WHERE URL_ID = ?").bind(url_id).execute(db).await?;
        return Ok(());
    };
    let Some(r) = sqlx::query(
        "SELECT STATUS, ATTEMPTS, CAST(TIMESTAMPDIFF(SECOND, SINCE, CURRENT_TIMESTAMP) AS SIGNED) AS AGE, MESSAGE, CDN_ID, CDN_STATUS, \
         CERT_TRIED_AT > CURRENT_TIMESTAMP - INTERVAL ? SECOND AS TRIED FROM security_client_url_domain WHERE URL_ID = ?",
    )
    .bind(CERT_EVERY)
    .bind(url_id)
    .fetch_optional(db)
    .await?
    else {
        return Ok(());
    };
    let before = Before {
        status: Status::of(&r.try_get::<String, _>("STATUS")?),
        attempts: r.try_get("ATTEMPTS")?,
        age: r.try_get::<i64, _>("AGE")?.max(0) as u64,
        message: r.try_get("MESSAGE")?,
    };
    let (mut cdn_id, mut cdn): (Option<String>, Option<String>) = (r.try_get("CDN_ID")?, r.try_get("CDN_STATUS")?);
    let cf = &s.hosting.cloudflare;
    if kind == Kind::Www && cf.is_configured() {
        (cdn_id, cdn) = sync_cdn(s, cf, url_id, &host, cdn_id, cdn).await?;
    } else {
        cdn = None;
    }

    let (token, value) = check_token(db, url_id).await?;
    let seen = s.hosting.domains.lookout.see(&host, &token, &value).await;
    let certificate = match &seen {
        Seen::Us { cloudflare: false, secure: false, .. } => {
            let now = s.auth.clock.utc();
            let held: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_ssl_certificate WHERE URL_ID = ? AND CURRENT = 1 AND EXPIRY_DATE > ?").bind(url_id).bind(now).fetch_one(db).await?;
            Some(if held > 0 {
                Certificate::Held
            } else if r.try_get::<Option<bool>, _>("TRIED")?.unwrap_or(false) {
                Certificate::NotYet
            } else {
                // Written first: a process that stops half-way must not begin again at once.
                sqlx::query("UPDATE security_client_url_domain SET CERT_TRIED_AT = CURRENT_TIMESTAMP WHERE URL_ID = ?").bind(url_id).execute(db).await?;
                match ssl::issue_for(s, &s.hosting.ssl(), url_id, &host).await {
                    Ok(()) => Certificate::Issued,
                    Err(why) => Certificate::Failed(why),
                }
            })
        }
        _ => None,
    };

    let v = judge(&before, &host, &seen, cdn.as_deref(), certificate.as_ref());
    let works = matches!(seen, Seen::Us { secure: true, .. });
    let (via, points_to) = match &seen {
        Seen::Nowhere => (None, None),
        Seen::Elsewhere(a) => (None, Some(list(a))),
        Seen::Us { addresses, cloudflare, .. } => (Some(if *cloudflare { "CLOUDFLARE" } else { "DIRECT" }), Some(list(addresses))),
    };
    // A host that worked counts its misses; any other, its looks with the same outcome.
    let attempts = if works || v.status != before.status { 0 } else { before.attempts + 1 };
    if v.status != before.status {
        tracing::info!(host, from = before.status.name(), to = v.status.name(), message = v.message, "client domain");
    }
    sqlx::query(
        "UPDATE security_client_url_domain SET STATUS = ?, VIA = ?, POINTS_TO = ?, MESSAGE = ?, CDN_ID = ?, CDN_STATUS = ?, ATTEMPTS = ?, \
         SINCE = IF(?, CURRENT_TIMESTAMP, SINCE), CHECKED_AT = CURRENT_TIMESTAMP(6), NEXT_CHECK_AT = CURRENT_TIMESTAMP + INTERVAL ? SECOND WHERE URL_ID = ?",
    )
    .bind(v.status.name())
    .bind(via)
    .bind(points_to)
    .bind(v.message.map(|m| m.chars().take(500).collect::<String>()))
    .bind(cdn_id)
    .bind(cdn)
    .bind(attempts)
    .bind(works || (before.status == Status::Ready && v.status != Status::Ready))
    .bind(v.wait)
    .bind(url_id)
    .execute(db)
    .await?;
    Ok(())
}

/// Takes the URLs that are due, so that another instance does not look at them as well.
async fn claim(db: &MySqlPool, only: Option<u64>) -> AuthResult<Vec<u64>> {
    let due: Vec<u64> = sqlx::query_scalar("SELECT URL_ID FROM security_client_url_domain WHERE NEXT_CHECK_AT <= CURRENT_TIMESTAMP AND (? IS NULL OR URL_ID = ?) ORDER BY NEXT_CHECK_AT, ID LIMIT ?")
        .bind(only)
        .bind(only)
        .bind(BATCH)
        .fetch_all(db)
        .await?;
    let mut mine = Vec::new();
    for id in due {
        let taken = sqlx::query("UPDATE security_client_url_domain SET NEXT_CHECK_AT = CURRENT_TIMESTAMP + INTERVAL ? SECOND WHERE URL_ID = ? AND NEXT_CHECK_AT <= CURRENT_TIMESTAMP")
            .bind(CLAIM)
            .bind(id)
            .execute(db)
            .await?;
        if taken.rows_affected() == 1 {
            mine.push(id);
        }
    }
    Ok(mine)
}

async fn round(s: &AdminState, only: Option<u64>) -> AuthResult<usize> {
    let mine = claim(&s.db.pool, only).await?;
    futures::stream::iter(&mine)
        .for_each_concurrent(AT_ONCE, |id| async move {
            if let Err(e) = look(s, *id).await {
                tracing::error!(error = %e, url_id = id, "a client domain could not be looked at");
            }
        })
        .await;
    Ok(mine.len())
}

/// Looks for as long as the process runs. Nothing is started unless it is switched on.
pub fn spawn(s: &AdminState) {
    if !s.hosting.domains.cfg.automatic {
        tracing::info!("[domains] automatic is off: client domains are not looked after");
        return;
    }
    let s = Arc::clone(s);
    tokio::spawn(async move {
        let mut enrolled: Option<tokio::time::Instant> = None;
        loop {
            if enrolled.is_none_or(|t| t.elapsed() > Duration::from_secs(HOUR)) {
                match enrol(&s).await {
                    Ok(()) => enrolled = Some(tokio::time::Instant::now()),
                    Err(e) => tracing::error!(error = %e, "client domains could not be listed"),
                }
            }
            match round(&s, None).await {
                Ok(0) => {}
                Ok(_) => continue,
                Err(e) => tracing::error!(error = %e, "client domains that are due could not be read"),
            }
            let _ = tokio::time::timeout(LOOK_EVERY, s.hosting.domains.wake.notified()).await;
        }
    });
}

// ---- the screen ----

/// How a URL stands. `status` is null for one that is not looked after: one of our own domains, or
/// everything while this is switched off.
async fn state_of(s: &AdminState, row: &Row) -> AuthResult<Value> {
    let id = entity::u64_of(row, "id").unwrap_or(0);
    let o = Obj::new().put("urlId", id).put("host", host_of(row));
    let Some((host, kind, domain)) = tracked(s, row) else { return Ok(o.put("status", Value::Null).build()) };
    let r = sqlx::query(
        "SELECT STATUS, VIA, POINTS_TO, MESSAGE, CDN_STATUS, CAST(FLOOR(UNIX_TIMESTAMP(CHECKED_AT)) AS SIGNED) AS CHECKED, CAST(UNIX_TIMESTAMP(NEXT_CHECK_AT) AS SIGNED) AS NEXT, \
         (CHECKED_AT IS NULL OR ASKED_AT > CHECKED_AT) AS CHECKING FROM security_client_url_domain WHERE URL_ID = ?",
    )
    .bind(id)
    .fetch_optional(&s.db.pool)
    .await?;
    let text = |c: &str| -> AuthResult<Option<String>> { Ok(r.as_ref().map(|r| r.try_get::<Option<String>, _>(c)).transpose()?.flatten()) };
    let seconds = |c: &str| -> AuthResult<Option<i64>> { Ok(r.as_ref().map(|r| r.try_get::<Option<i64>, _>(c)).transpose()?.flatten()) };
    Ok(o.put("kind", match kind {
        Kind::Bare => "BARE",
        Kind::Www => "WWW",
        Kind::Other => "OTHER",
    })
    .put("domain", domain.as_str())
    .put("dns", s.hosting.domains.dns(kind, &domain, &host))
    .put("status", text("STATUS")?.unwrap_or_else(|| "WAITING".into()))
    .put("via", text("VIA")?)
    .put("pointsTo", text("POINTS_TO")?)
    .put("message", text("MESSAGE")?)
    // A www host that still comes directly can be switched without a gap once this is true.
    .put("cloudflareReady", text("CDN_STATUS")?.as_deref() == Some("ACTIVE"))
    .put("checking", r.as_ref().map(|r| r.try_get::<Option<bool>, _>("CHECKING")).transpose()?.flatten().unwrap_or(r.is_none()))
    .put("checkedAt", seconds("CHECKED")?)
    .put("nextCheckAt", seconds("NEXT")?)
    .build())
}

/// "Check again": now, and for another seven days.
async fn ask(s: &AdminState, row: &Row) -> AuthResult<Value> {
    if let Some(id) = entity::u64_of(row, "id").filter(|_| tracked(s, row).is_some()) {
        track(&s.db.pool, id).await?;
        sqlx::query(
            "UPDATE security_client_url_domain SET SINCE = CURRENT_TIMESTAMP, ASKED_AT = CURRENT_TIMESTAMP(6), NEXT_CHECK_AT = CURRENT_TIMESTAMP, \
             ATTEMPTS = IF(STATUS = 'READY', ATTEMPTS, 0), STATUS = IF(STATUS = 'STOPPED', 'WAITING', STATUS) WHERE URL_ID = ?",
        )
        .bind(id)
        .execute(&s.db.pool)
        .await?;
        s.hosting.domains.wake.notify_one();
    }
    state_of(s, row).await
}

pub fn router() -> Router<AdminState> {
    Router::new().route("/api/security/clienturls/domains", get(states_route)).route("/api/security/clienturls/{id}/domain/check", post(check_route))
}

web_route!(states_route, AdminState, "/clienturls/domains", true, |s, r, ca| {
    pre_authorize(&ca, "Authorities.Client_UPDATE")?;
    let ids = req_str(&r.params, "urlIds")?.split(',').filter(|i| !i.trim().is_empty()).map(to_u64).collect::<AuthResult<Vec<_>>>()?;
    let mut out = Vec::new();
    for id in ids.into_iter().take(200) {
        match urls::read(&s, &ca, id).await {
            Ok(row) => out.push(state_of(&s, &row).await?),
            Err(e) if e.status() == StatusCode::NOT_FOUND => {}
            Err(e) => return Err(e),
        }
    }
    Ok(json_resp(&Value::Array(out)))
});

web_route_path!(check_route, AdminState, "/clienturls/{id}/domain/check", true, |s, r, ca, id| {
    let id = to_u64(&id)?;
    pre_authorize(&ca, "Authorities.Client_UPDATE")?;
    Ok(json_resp(&ask(&s, &urls::read(&s, &ca, id).await?).await?))
});

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "www.abc.com";

    #[test]
    fn which_hosts_a_client_has_the_dns_of() {
        let k = |h: &str| kind_of(h).map(|(k, d)| (k, d));
        assert_eq!(k("abc.com"), Some((Kind::Bare, "abc.com".into())));
        assert_eq!(k("www.abc.com"), Some((Kind::Www, "abc.com".into())));
        assert_eq!(k("app.abc.com"), Some((Kind::Other, "abc.com".into())));
        assert_eq!(k("www.app.abc.com"), Some((Kind::Other, "abc.com".into())), "only the domain itself has a www");
        assert_eq!(k("abc.co.in"), Some((Kind::Bare, "abc.co.in".into())), "co.in is an ending, not a domain");
        assert_eq!(k("www.abc.co.in"), Some((Kind::Www, "abc.co.in".into())));
        for none in ["co.in", "com", "localhost", "localhost:4200", "10.0.0.1", "abc.internal", "abc", "", "*.abc.com", "a_b.com/x"] {
            assert_eq!(k(none), None, "{none}");
        }
        assert_eq!((twin_of("abc.com"), twin_of("www.abc.com"), twin_of("app.abc.com")), (Some("www.abc.com".into()), Some("abc.com".into()), None));
    }

    #[test]
    fn what_the_client_has_to_enter() {
        let cfg = DomainsConfig { redirect_addresses: vec!["1.1.1.1".into(), "2.2.2.2".into()], direct_addresses: vec!["3.3.3.3".into()], ..Default::default() };
        let d = Domains::new(&cfg, Arc::new(Network));
        assert_eq!(d.dns(Kind::Www, "abc.com", "www.abc.com"), json!({"type": "CNAME", "name": "www", "value": "cname.modlix.com"}));
        assert_eq!(d.dns(Kind::Bare, "abc.com", "abc.com"), json!({"type": "A", "name": "@", "value": "1.1.1.1"}));
        assert_eq!(d.dns(Kind::Other, "abc.com", "a.b.abc.com"), json!({"type": "A", "name": "a.b", "value": "3.3.3.3"}));
    }

    fn before(status: Status, attempts: u32, age: u64) -> Before {
        Before { status, attempts, age, message: Some("earlier".into()) }
    }

    fn us(cloudflare: bool, secure: bool) -> Seen {
        Seen::Us { addresses: vec!["1.1.1.1".parse().unwrap()], cloudflare, secure }
    }

    #[test]
    fn what_a_look_comes_to() {
        let elsewhere = Seen::Elsewhere(vec!["9.9.9.9".parse().unwrap()]);
        let j = |b: &Before, seen: &Seen, cdn: Option<&str>, c: Option<Certificate>| {
            let v = judge(b, HOST, seen, cdn, c.as_ref());
            (v.status, v.wait, v.message.unwrap_or_default())
        };
        let new = before(Status::Waiting, 0, 10);
        // It works: that is all that counts, and Cloudflare's certificate is followed until it is there.
        assert_eq!(j(&new, &us(true, true), Some("ACTIVE"), None), (Status::Ready, Some(DAY), String::new()));
        assert_eq!(j(&new, &us(false, true), Some("PENDING"), None).1, Some(MINUTE));
        // The DNS.
        assert_eq!(j(&new, &Seen::Nowhere, None, None), (Status::Waiting, Some(MINUTE), "www.abc.com has no DNS record yet.".into()));
        assert!(j(&new, &elsewhere, None, None).2.contains("points to 9.9.9.9"));
        assert_eq!(j(&before(Status::Waiting, 70, 2 * HOUR), &elsewhere, None, None).1, Some(10 * MINUTE));
        assert_eq!(j(&before(Status::Waiting, 300, 3 * DAY), &elsewhere, None, None).1, Some(HOUR));
        // The certificate.
        assert_eq!(j(&new, &us(true, false), Some("PENDING"), None).0, Status::Issuing);
        assert_eq!(j(&new, &us(true, false), None, None).0, Status::Failed, "a client's own Cloudflare without https");
        assert_eq!(j(&new, &us(false, false), None, Some(Certificate::Issued)), (Status::Issuing, Some(15), "The certificate is made and on its way to our servers.".into()));
        assert_eq!(j(&new, &us(false, false), None, Some(Certificate::Held)).0, Status::Issuing);
        assert_eq!(j(&before(Status::Issuing, 10, HOUR), &us(false, false), None, Some(Certificate::Held)).0, Status::Failed, "it does not fit");
        let failed = |n| j(&before(Status::Failed, n, DAY), &us(false, false), None, Some(Certificate::Failed("x".into()))).1.unwrap();
        assert_eq!([0, 1, 2, 5, 60].map(failed), [15 * MINUTE, 30 * MINUTE, HOUR, 8 * HOUR, 12 * HOUR], "later each time");
        let kept = j(&before(Status::Failed, 1, 100), &us(false, false), None, Some(Certificate::NotYet));
        assert_eq!((kept.0, kept.2.as_str()), (Status::Failed, "earlier"), "the reason stays while nothing new was tried");
    }

    #[test]
    fn one_miss_is_not_the_end_and_seven_days_are() {
        let wait = |b: &Before, s: &Seen| {
            let v = judge(b, HOST, s, None, None);
            (v.status, v.wait)
        };
        for misses in 0..READY_MISSES - 1 {
            assert_eq!(wait(&before(Status::Ready, misses, 90 * DAY), &Seen::Nowhere), (Status::Ready, Some(5 * MINUTE)));
        }
        let (status, next) = wait(&before(Status::Ready, READY_MISSES - 1, 90 * DAY), &Seen::Nowhere);
        assert!(status == Status::Waiting && next.is_some(), "its seven days start now");
        assert_eq!(wait(&before(Status::Waiting, 9, GIVE_UP_AFTER), &Seen::Nowhere), (Status::Stopped, None));
        assert_eq!(wait(&before(Status::Waiting, 9, GIVE_UP_AFTER), &us(false, true)), (Status::Ready, Some(DAY)), "working is never given up");
        for (s, n) in Status::ALL {
            assert!(s.name() == n && Status::of(n) == s);
        }
    }

    /// Only the right answer counts, and a host that leads inside is not asked.
    #[tokio::test]
    async fn the_network_lookout() {
        let app = Router::new()
            .route("/.well-known/acme-challenge/{t}", get(|axum::extract::Path(t): axum::extract::Path<String>| async move {
                match t.as_str() {
                    "cf" => ([("cf-ray", "1")], "v\n".to_string()).into_response(),
                    "long" => "v".repeat(5000).into_response(),
                    "away" => axum::response::Redirect::temporary("http://localhost:1/").into_response(),
                    _ => t.into_response(),
                }
            }));
        use axum::response::IntoResponse;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let ask = |t: &'static str, v: &'static str| {
            let at = at.clone();
            async move { Network::ask("http", &at, &[], t, v).await }
        };
        assert_eq!((ask("v", "v").await, ask("cf", "v").await), (Some(false), Some(true)));
        assert_eq!((ask("other", "v").await, ask("long", "v").await, ask("away", "v").await), (None, None, None));
        assert_eq!(Network::ask("http", "127.0.0.1:9", &[], "v", "v").await, None);
        let inside: connections::outbound::Resolver = Arc::new(|h: &str| (h == "inside.test.com").then(|| vec!["10.0.0.5".parse().unwrap()]));
        connections::outbound::with_resolver(inside, async {
            assert_eq!(Network.see("inside.test.com", "v", "v").await, Seen::Elsewhere(vec!["10.0.0.5".parse().unwrap()]));
            assert_eq!(Network.see("none.test.com", "v", "v").await, Seen::Nowhere);
        })
        .await;
    }
}

/// The whole way over the local database (gated: `SECURITY_AUTH_LIVE=1`): Cloudflare, Let's Encrypt and the
/// network are stand-ins, and only the URLs made here are looked at.
#[cfg(test)]
mod live {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::super::hosting::Hosting;
    use super::super::ssl::tests::{FakeAcme, FakeCrypto};
    use super::super::testlive::{owner, remove_app, remove_leftovers, row, scratch_app, scratch_code, state, system};
    use super::*;
    use crate::admin::Admin;

    #[derive(Default)]
    struct World {
        /// How each host answers now.
        seen: Mutex<BTreeMap<String, Seen>>,
        /// Cloudflare's hostnames: id, host, proven, and the calls made.
        cdn: Mutex<(BTreeMap<String, (String, bool)>, Vec<String>, u32)>,
    }

    struct Eyes(Arc<World>);

    #[async_trait]
    impl Lookout for Eyes {
        async fn see(&self, host: &str, token: &str, value: &str) -> Seen {
            assert!(token.starts_with("modlix-") && value.len() == 32);
            self.0.seen.lock().unwrap().get(host).cloned().unwrap_or(Seen::Nowhere)
        }
    }

    fn registration(id: &str, host: &str, proven: bool) -> Value {
        let s = if proven { "active" } else { "pending" };
        json!({"id": id, "status": s, "custom_origin_server": "origin.zz",
            "ownership_verification_http": {"http_url": format!("http://{host}/.well-known/cf-custom-hostname-challenge/{id}"), "http_body": format!("own-{id}")},
            "ssl": {"status": if proven { "active" } else { "pending_validation" }}})
    }

    async fn cloudflare(w: Arc<World>) -> String {
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let w = w.clone();
            async move {
                let (method, uri) = (req.method().to_string(), req.uri().clone());
                let body: Value = serde_json::from_slice(&axum::body::to_bytes(req.into_body(), 65536).await.unwrap()).unwrap_or(Value::Null);
                let mut c = w.cdn.lock().unwrap();
                let id = uri.path().rsplit('/').next().unwrap_or("").to_string();
                c.1.push(method.clone());
                let result = match method.as_str() {
                    "POST" => {
                        let host = body["hostname"].as_str().unwrap().to_string();
                        assert!(host.starts_with("www."), "only www hosts: {host}");
                        c.2 += 1;
                        let id = format!("{host}-{}", c.2);
                        c.0.insert(id.clone(), (host.clone(), false));
                        registration(&id, &host, false)
                    }
                    "GET" if id == "custom_hostnames" => {
                        let host = uri.query().unwrap_or("").trim_start_matches("hostname=").to_string();
                        Value::Array(c.0.iter().filter(|(_, v)| v.0 == host).map(|(i, v)| registration(i, &v.0, v.1)).collect())
                    }
                    "DELETE" => {
                        c.0.remove(&id);
                        json!({"id": id})
                    }
                    _ => match c.0.get(&id) {
                        Some(v) => registration(&id, &v.0, v.1),
                        None => return (StatusCode::NOT_FOUND, axum::Json(json!({"success": false, "errors": [{"code": 1436}]}))),
                    },
                };
                (StatusCode::OK, axum::Json(json!({"success": true, "result": result})))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        at
    }

    #[tokio::test]
    async fn a_client_domain_from_added_to_working() {
        let Some(base) = state().await else { return };
        remove_leftovers(&base, "zzrustdom").await;
        let w = Arc::new(World::default());
        let at = cloudflare(w.clone()).await;
        let with = |acme: FakeAcme, automatic: bool| -> AdminState {
            let cfg = DomainsConfig { automatic, redirect_addresses: vec!["1.1.1.1".into()], ..Default::default() };
            let hosting = Arc::new(Hosting {
                acme: Arc::new(acme),
                crypto: Arc::new(FakeCrypto),
                cloudflare: CustomHostnames::new("t", "z", super::super::cloudflare::OWN_DOMAINS, &at).with_origin("origin.zz"),
                domains: Domains::new(&cfg, Arc::new(Eyes(w.clone()))),
                ..Default::default()
            });
            Arc::new(Admin { internal: base.internal.clone(), events: base.events.clone(), files: base.files.clone(), hosting })
        };
        let s = with(FakeAcme::new(), true);
        let db = &s.db.pool;
        let sys = system(&s).await;
        let app = scratch_app(&s, &sys, json!({"appName": "ZZ Domains", "appCode": scratch_code("zzrustdom")})).await;
        let code = entity::str_of(&app, "appCode").unwrap().to_string();
        let bare = format!("{code}.com");
        let www = format!("www.{bare}");
        let make = |pattern: String| row(json!({"clientId": 1, "appCode": code, "urlPattern": pattern, "urlType": "LIVE"}));
        let id_of = |r: &Row| entity::u64_of(r, "id").unwrap();
        let due = |id: u64| async move {
            sqlx::query("UPDATE security_client_url_domain SET NEXT_CHECK_AT = CURRENT_TIMESTAMP - INTERVAL 1 SECOND WHERE URL_ID = ?").bind(id).execute(db).await.unwrap();
        };
        let sees = |h: &str, seen: Option<Seen>| {
            let mut all = w.seen.lock().unwrap();
            match seen {
                Some(x) => all.insert(h.into(), x),
                None => all.remove(h),
            };
        };
        let us = |cloudflare, secure| Some(Seen::Us { addresses: vec!["1.1.1.1".parse().unwrap()], cloudflare, secure });

        // Switched off: one URL, and nobody looks.
        let off = with(FakeAcme::new(), false);
        let alone = urls::create(&off, &sys, make(format!("off-{bare}"))).await.unwrap().unwrap();
        assert!(urls::with_host(&off, &format!("www.off-{bare}")).await.unwrap().is_none());
        assert_eq!(state_of(&off, &alone).await.unwrap()["status"], Value::Null);
        assert_eq!(claim(db, Some(id_of(&alone))).await.unwrap(), Vec::<u64>::new());
        urls::delete(&off, &sys, id_of(&alone)).await.unwrap();

        // On: abc.com brings www.abc.com, and adding that as well gives the one that is there.
        let a = urls::create(&s, &sys, make(format!("https://{bare}/"))).await.unwrap().unwrap();
        let twin = urls::with_host(&s, &www).await.unwrap().unwrap();
        assert_eq!((twin.get("clientId"), twin.get("appCode")), (a.get("clientId"), a.get("appCode")));
        assert_eq!(id_of(&urls::create(&s, &sys, make(www.clone())).await.unwrap().unwrap()), id_of(&twin));
        let (a_id, www_id) = (id_of(&a), id_of(&twin));
        let st = state_of(&s, &a).await.unwrap();
        assert_eq!((st["kind"].as_str(), st["status"].as_str(), st["checking"].as_bool()), (Some("BARE"), Some("WAITING"), Some(true)));
        assert_eq!(st["dns"], json!({"type": "A", "name": "@", "value": "1.1.1.1"}));
        // A draft, a subdomain and a domain of ours: no twin, and only the subdomain is looked after.
        let sub = urls::create(&s, &sys, make(format!("app.{bare}"))).await.unwrap().unwrap();
        assert!(urls::with_host(&s, &format!("www.app.{bare}")).await.unwrap().is_none());
        let ours = urls::create(&s, &sys, make(format!("{code}-x.sitezump.ai"))).await.unwrap().unwrap();
        assert!(tracked(&s, &sub).is_some() && tracked(&s, &ours).is_none());
        for r in [&sub, &ours] {
            urls::delete(&s, &sys, id_of(r)).await.unwrap();
        }

        // No DNS yet: www is registered all the same, and its proof can be answered.
        assert_eq!((round(&s, Some(a_id)).await.unwrap(), round(&s, Some(www_id)).await.unwrap()), (1, 1));
        assert_eq!(round(&s, Some(www_id)).await.unwrap(), 0, "not before its time");
        let st = state_of(&s, &twin).await.unwrap();
        assert_eq!((st["status"].as_str(), st["cloudflareReady"].as_bool(), st["checking"].as_bool()), (Some("WAITING"), Some(false), Some(false)));
        assert_eq!(st["message"], format!("{www} has no DNS record yet."));
        assert!(st["nextCheckAt"].as_i64().unwrap() > st["checkedAt"].as_i64().unwrap());
        assert_eq!(ssl::token(&s, &format!("{www}-1")).await.unwrap(), format!("own-{www}-1"));
        assert_eq!(ssl::token(&s, "modlix-nobody").await.unwrap(), "");

        // Cloudflare has the certificate before the DNS changes; then the DNS changes.
        w.cdn.lock().unwrap().0.values_mut().for_each(|v| v.1 = true);
        due(www_id).await;
        round(&s, Some(www_id)).await.unwrap();
        assert_eq!(state_of(&s, &twin).await.unwrap()["cloudflareReady"], true);
        sees(&www, us(true, true));
        ask(&s, &twin).await.unwrap();
        assert_eq!(state_of(&s, &twin).await.unwrap()["checking"], true);
        round(&s, Some(www_id)).await.unwrap();
        let st = state_of(&s, &twin).await.unwrap();
        assert_eq!((st["status"].as_str(), st["via"].as_str(), st["message"].as_str(), st["checking"].as_bool()), (Some("READY"), Some("CLOUDFLARE"), None, Some(false)));
        // Dropped by Cloudflare: registered again.
        w.cdn.lock().unwrap().0.clear();
        due(www_id).await;
        round(&s, Some(www_id)).await.unwrap();
        assert!(w.cdn.lock().unwrap().0.contains_key(&format!("{www}-2")));

        // The bare domain reaches us: a certificate is made, once, and then it works.
        sees(&bare, us(false, false));
        due(a_id).await;
        round(&s, Some(a_id)).await.unwrap();
        let st = state_of(&s, &a).await.unwrap();
        assert_eq!((st["status"].as_str(), st["message"].as_str()), (Some("ISSUING"), Some("The certificate is made and on its way to our servers.")));
        let certificates = |id: u64| async move { sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM security_ssl_certificate WHERE URL_ID = ? AND CURRENT = 1").bind(id).fetch_one(db).await.unwrap() };
        due(a_id).await;
        round(&s, Some(a_id)).await.unwrap();
        assert_eq!(certificates(a_id).await, 1);
        sees(&bare, us(false, true));
        due(a_id).await;
        round(&s, Some(a_id)).await.unwrap();
        assert_eq!(state_of(&s, &a).await.unwrap()["status"], "READY");

        // The DNS goes away: two misses are forgiven.
        sees(&bare, Some(Seen::Elsewhere(vec!["9.9.9.9".parse().unwrap()])));
        for expected in ["READY", "READY", "WAITING"] {
            due(a_id).await;
            round(&s, Some(a_id)).await.unwrap();
            assert_eq!(state_of(&s, &a).await.unwrap()["status"], expected);
        }
        // Seven days later it is left alone, until someone asks.
        sqlx::query("UPDATE security_client_url_domain SET SINCE = CURRENT_TIMESTAMP - INTERVAL 8 DAY WHERE URL_ID = ?").bind(a_id).execute(db).await.unwrap();
        due(a_id).await;
        round(&s, Some(a_id)).await.unwrap();
        let st = state_of(&s, &a).await.unwrap();
        assert_eq!((st["status"].as_str(), st["nextCheckAt"].as_i64(), st["pointsTo"].as_str()), (Some("STOPPED"), None, Some("9.9.9.9")));
        assert_eq!(ask(&s, &a).await.unwrap()["status"], "WAITING");
        round(&s, Some(a_id)).await.unwrap();
        assert_eq!(state_of(&s, &a).await.unwrap()["status"], "WAITING");

        // Let's Encrypt refuses: the reason is shown, and asking again does not try at once.
        let mut refusing = FakeAcme::new();
        refusing.trigger_status = "INVALID";
        let bad = with(refusing, true);
        let other = urls::create(&bad, &sys, make(format!("app.{bare}"))).await.unwrap().unwrap();
        sees(&format!("app.{bare}"), us(false, false));
        for _ in 0..2 {
            round(&bad, Some(id_of(&other))).await.unwrap();
            let st = state_of(&bad, &other).await.unwrap();
            assert_eq!((st["status"].as_str(), st["message"].as_str()), (Some("FAILED"), Some("The certificate could not be made: Let's Encrypt answered: refused")));
            ask(&bad, &other).await.unwrap();
        }

        // Another client does not see these.
        let stranger = owner(&s).await;
        assert!(urls::read(&s, &stranger, a_id).await.is_err());

        // Deleted: gone from Cloudflare and from both tables.
        urls::delete(&s, &sys, www_id).await.unwrap();
        assert!(w.cdn.lock().unwrap().0.is_empty());
        for table in ["security_client_url_domain", "security_client_url_token"] {
            let left: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE URL_ID = {www_id}")).fetch_one(db).await.unwrap();
            assert_eq!(left, 0, "{table}");
        }
        remove_app(&s, &sys, id_of(&app)).await;
        assert!(urls::with_host(&s, &bare).await.unwrap().is_none());
    }
}
