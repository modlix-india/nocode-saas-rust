//! When each certificate we serve ends, as a gauge on `/metrics`:
//!
//! `tls_certificate_expiry_timestamp_seconds{host, renewal}`, with `renewal` `automatic` (the nightly
//! job renews it, `ssl::renew`) or `by_hand` (a wildcard, whose DNS record a person adds, an uploaded
//! one, or one without a request, which the job passes over). Grafana alerts on it, so a new domain is
//! watched without anyone adding it to a list.
//!
//! Left out, because nobody would see them end: a client domain that does not reach us, a `www` that
//! visitors reach through our Cloudflare (it has its own certificate), and one that ended more than
//! [`FORGOTTEN_DAYS`] ago.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sqlx::MySqlPool;

use super::ssl::HTTP_01;
use super::AdminState;
use crate::errors::AuthResult;

const EXPIRY: &str = "tls_certificate_expiry_timestamp_seconds";
const READ_EVERY: Duration = Duration::from_secs(300);
const FORGOTTEN_DAYS: i64 = 30;

/// Host and how it is renewed, to the second it ends (Unix time).
type Ends = HashMap<(String, &'static str), i64>;

async fn read(db: &MySqlPool) -> AuthResult<Ends> {
    // Renewed by the job: still to be renewed, and every challenge of its request is one the job can
    // answer itself (`ssl::renew_one`).
    let rows: Vec<(String, i64, bool)> = sqlx::query_as(
        "SELECT u.URL_PATTERN, CAST(UNIX_TIMESTAMP(c.EXPIRY_DATE) AS SIGNED), \
         COALESCE(c.AUTO_RENEW_TILL > CURRENT_TIMESTAMP AND (SELECT COUNT(*) > 0 AND SUM(h.CHALLENGE_TYPE <> ?) = 0 \
           FROM security_ssl_request r JOIN security_ssl_challenge h ON h.REQUEST_ID = r.ID WHERE r.URL_ID = u.ID), 0) \
         FROM security_ssl_certificate c JOIN security_client_url u ON u.ID = c.URL_ID \
         LEFT JOIN security_client_url_domain d ON d.URL_ID = u.ID \
         WHERE c.CURRENT = 1 AND u.URL_TYPE = 'LIVE' AND c.EXPIRY_DATE > CURRENT_TIMESTAMP - INTERVAL ? DAY \
         AND (d.ID IS NULL OR d.CHECKED_AT IS NULL OR (d.VIA IS NOT NULL AND NOT (d.VIA = 'CLOUDFLARE' AND COALESCE(d.CDN_STATUS, '') = 'ACTIVE')))",
    )
    .bind(HTTP_01)
    .bind(FORGOTTEN_DAYS)
    .fetch_all(db)
    .await?;
    let mut out = Ends::new();
    for (pattern, ends, automatic) in rows {
        let key = (super::reverse_proxies::host_name(&pattern), if automatic { "automatic" } else { "by_hand" });
        // One host under two apps: the one that ends first is the one to hear about.
        out.entry(key).and_modify(|e| *e = ends.min(*e)).or_insert(ends);
    }
    Ok(out)
}

/// Sets the gauges. One that was there `before` and is gone cannot be taken back from the recorder;
/// not a number is never below a limit.
fn publish(before: &Ends, now: &Ends) {
    let set = |(host, renewal): &(String, &'static str), v: f64| metrics::gauge!(EXPIRY, "host" => host.clone(), "renewal" => *renewal).set(v);
    before.keys().filter(|k| !now.contains_key(*k)).for_each(|k| set(k, f64::NAN));
    now.iter().for_each(|(k, v)| set(k, *v as f64));
}

/// Reads them for as long as the process runs. When the database does not answer, the last ones stay.
pub fn spawn(s: &AdminState) {
    metrics::describe_gauge!(EXPIRY, metrics::Unit::Seconds, "When the certificate we serve for a host ends (Unix time), by how it is renewed (automatic, by_hand).");
    let s = Arc::clone(s);
    tokio::spawn(async move {
        let mut before = Ends::new();
        loop {
            match read(&s.db.pool).await {
                Ok(now) => {
                    publish(&before, &now);
                    before = now;
                }
                Err(e) => tracing::error!(error = %e, "the ends of the certificates could not be read"),
            }
            tokio::time::sleep(READ_EVERY).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform::meter::{capture, sample};

    #[test]
    fn a_gauge_per_host_and_none_that_alerts_for_one_that_is_gone() {
        let of = |v: &[(&str, &'static str, i64)]| -> Ends { v.iter().map(|(h, r, e)| ((h.to_string(), *r), *e)).collect() };
        let first = of(&[("a.com", "automatic", 100), ("b.com", "by_hand", 200), ("c.com", "by_hand", 300)]);
        let second = of(&[("a.com", "automatic", 900), ("c.com", "automatic", 300)]);
        let ((), text) = capture(|| {
            publish(&Ends::new(), &first);
            publish(&first, &second);
        });
        let at = |host: &str, renewal: &str| sample(&text, EXPIRY, &[("host", host), ("renewal", renewal)]);
        assert_eq!(at("a.com", "automatic"), Some(900.0));
        assert_eq!(at("c.com", "automatic"), Some(300.0));
        for gone in [at("b.com", "by_hand"), at("c.com", "by_hand")] {
            assert!(gone.is_some_and(f64::is_nan), "{gone:?}");
        }
    }
}

#[cfg(test)]
mod live {
    use super::super::entity;
    use super::super::testlive::{id_of, remove_app, remove_leftovers, row, scratch_app, scratch_code, state, system};
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn which_certificates_are_reported() {
        let Some(s) = state().await else { return };
        remove_leftovers(&s, "zzrustend").await;
        let db = &s.db.pool;
        let sys = system(&s).await;
        let app = scratch_app(&s, &sys, json!({"appName": "ZZ Ends", "appCode": scratch_code("zzrustend")})).await;
        let code = entity::str_of(&app, "appCode").unwrap().to_string();
        // A host with a certificate that ends in `days`, the challenge types of its request, and how
        // the domain stands (via, Cloudflare's status), when it is looked after.
        let add = |name: &'static str, days: i64, kinds: &'static [&'static str], domain: Option<(Option<&'static str>, Option<&'static str>)>| {
            let (code, s) = (&code, &s);
            async move {
                let host = format!("{name}.{code}.com");
                let url = entity::insert(&s.db, &super::super::urls::CLIENT_URL, &row(json!({"clientId": 1, "appCode": code, "urlPattern": format!("https://{host}/"), "urlType": "LIVE"}))).await.unwrap();
                sqlx::query("INSERT INTO security_ssl_certificate (URL_ID, CRT, CRT_CHAIN, CRT_KEY, CSR, DOMAINS, ORGANIZATION, ISSUER, EXPIRY_DATE, AUTO_RENEW_TILL, CURRENT) VALUES (?, 'c', '', 'k', 'r', ?, 'o', 'i', CURRENT_TIMESTAMP + INTERVAL ? DAY, CURRENT_TIMESTAMP + INTERVAL 300 DAY, 1)")
                    .bind(url).bind(&host).bind(days).execute(&s.db.pool).await.unwrap();
                if !kinds.is_empty() {
                    let r = sqlx::query("INSERT INTO security_ssl_request (URL_ID, DOMAINS, ORGANIZATION, CRT_KEY, CSR, VALIDITY) VALUES (?, ?, 'o', 'k', 'r', 12)").bind(url).bind(&host).execute(&s.db.pool).await.unwrap().last_insert_id();
                    for k in kinds {
                        sqlx::query("INSERT INTO security_ssl_challenge (REQUEST_ID, CHALLENGE_TYPE, DOMAIN, TOKEN, AUTHORIZATION, STATUS) VALUES (?, ?, ?, 't', 'a', 'VALID')").bind(r).bind(k).bind(&host).execute(&s.db.pool).await.unwrap();
                    }
                }
                if let Some((via, cdn)) = domain {
                    sqlx::query("INSERT INTO security_client_url_domain (URL_ID, STATUS, VIA, CDN_STATUS, CHECKED_AT) VALUES (?, 'READY', ?, ?, CURRENT_TIMESTAMP)").bind(url).bind(via).bind(cdn).execute(&s.db.pool).await.unwrap();
                }
            }
        };
        add("own", 10, &["http-01"], None).await;
        add("wild", 10, &["http-01", "dns-01"], None).await;
        add("norequest", 10, &[], None).await;
        add("ended", -3, &["http-01"], None).await;
        add("forgotten", -40, &["http-01"], None).await;
        add("direct", 10, &["http-01"], Some((Some("DIRECT"), Some("ACTIVE")))).await;
        add("cloudflare", 10, &["http-01"], Some((Some("CLOUDFLARE"), Some("ACTIVE")))).await;
        add("theirs", 10, &["http-01"], Some((Some("CLOUDFLARE"), None))).await;
        add("left", 10, &["http-01"], Some((None, None))).await;

        let all = read(db).await.unwrap();
        let mut found: Vec<(String, &str)> = all.keys().filter_map(|(h, r)| Some((h.strip_suffix(&format!(".{code}.com"))?.to_string(), *r))).collect();
        found.sort();
        let want = [("direct", "automatic"), ("ended", "automatic"), ("norequest", "by_hand"), ("own", "automatic"), ("theirs", "automatic"), ("wild", "by_hand")];
        let own = all[&(format!("own.{code}.com"), "automatic")];
        remove_app(&s, &sys, id_of(&app)).await;
        assert_eq!(found, want.map(|(h, r)| (h.to_string(), r)));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        assert!((own - now - 10 * 86_400).abs() < 120, "{own} {now}");
    }
}
