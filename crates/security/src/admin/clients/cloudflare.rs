//! `CloudflareCustomHostnameService`: a LIVE client URL's hostname registered (or removed) as a
//! Cloudflare for SaaS custom hostname, validated over HTTP: the visitor's CNAME to us is all the
//! DNS the domain needs.
//!
//! Dev, stage and prod share one zone: dev and stage name their own reverse proxy as
//! `custom_origin`, prod leaves it empty (the zone's fallback origin), and an environment only
//! removes a registration that carries its own origin.
//!
//! Configured only with an API token and a zone id (`[cloudflare] api_token`, `zone_id`,
//! `own_domains`: Java's `security.cloudflare.*`); without them (local, dev, stage) nothing is
//! called and every call answers `false`, exactly as Java does. Failures are logged and answered
//! `false`, never raised. security-admin builds one at startup ([`super::hosting::Hosting`]).

use serde_json::{json, Value};

/// `https://api.cloudflare.com/client/v4/zones/`.
pub const API_BASE: &str = "https://api.cloudflare.com/client/v4/zones/";

/// `security.cloudflare.ownDomains`' default.
pub const OWN_DOMAINS: &[&str] = &["modlix.com", "sitezump.ai", "authzump.ai", "adzump.ai", "leadzump.ai", "fincity.com", "cxzump.ai"];

#[derive(Clone)]
pub struct CustomHostnames {
    api_token: String,
    zone_id: String,
    own_domains: Vec<String>,
    /// This environment's origin in the shared zone; empty for the zone's fallback origin.
    custom_origin: String,
    /// The API's base (`API_BASE`; a local fake in tests).
    base: String,
    http: reqwest::Client,
}

impl CustomHostnames {
    pub fn new(api_token: &str, zone_id: &str, own_domains: &[&str], base: &str) -> Self {
        Self {
            api_token: api_token.to_string(),
            zone_id: zone_id.to_string(),
            own_domains: own_domains.iter().map(|d| d.to_string()).collect(),
            custom_origin: String::new(),
            base: base.to_string(),
            http: reqwest::Client::new(),
        }
    }

    #[cfg(test)]
    pub fn with_origin(self, origin: &str) -> Self {
        Self { custom_origin: origin.into(), ..self }
    }

    /// No token, no zone: the environments that must never touch the shared zone.
    pub fn unconfigured() -> Self {
        Self::new("", "", OWN_DOMAINS, API_BASE)
    }

    /// From the unit's `[cloudflare]` section, against Cloudflare's API.
    pub fn from_config(cfg: &crate::config::CloudflareConfig) -> Self {
        let own: Vec<&str> = cfg.own_domains.iter().map(String::as_str).collect();
        Self {
            custom_origin: cfg.custom_origin.trim().to_string(),
            ..Self::new(&cfg.api_token, &cfg.zone_id, &own, API_BASE)
        }
    }

    /// `isConfigured()`.
    pub fn is_configured(&self) -> bool {
        !self.api_token.trim().is_empty() && !self.zone_id.trim().is_empty()
    }

    /// `isOwnDomain(hostname)`: the apex or anything under one of our domains.
    pub fn is_own_domain(&self, hostname: &str) -> bool {
        if hostname.trim().is_empty() {
            return false;
        }
        let host = hostname.trim().to_lowercase();
        self.own_domains.iter().any(|d| {
            let apex = d.trim().to_lowercase();
            let apex = apex.strip_prefix('.').unwrap_or(&apex).to_string();
            !apex.is_empty() && (host == apex || host.ends_with(&format!(".{apex}")))
        })
    }

    fn url(&self, suffix: &str) -> String {
        format!("{}{}/custom_hostnames{suffix}", self.base, self.zone_id)
    }

    fn skip(&self, hostname: &str) -> bool {
        !self.is_configured() || hostname.trim().is_empty() || self.is_own_domain(hostname)
    }

    /// Registers a hostname, or finds it registered by this environment before.
    pub async fn register(&self, hostname: &str) -> Result<Custom, Problem> {
        if self.skip(hostname) {
            return Err(Problem::Refused("one of our own domains, or Cloudflare is not configured".into()));
        }
        let mut body = json!({"hostname": hostname, "ssl": ssl()});
        if !self.custom_origin.is_empty() {
            body["custom_origin_server"] = Value::from(self.custom_origin.as_str());
        }
        match self.answer(self.http.post(self.url("")).json(&body)).await {
            Ok(v) => {
                tracing::info!(hostname, "cloudflare custom hostname created");
                Ok(v)
            }
            Err(Problem::Taken) => match self.find_id(hostname).await {
                Some(id) => self.look(&id).await,
                None => Err(Problem::Taken),
            },
            Err(e) => Err(e),
        }
    }

    /// How a registered hostname stands.
    pub async fn look(&self, id: &str) -> Result<Custom, Problem> {
        self.answer(self.http.get(self.url(&format!("/{id}")))).await
    }

    /// Has Cloudflare prove the hostname and order its certificate again.
    pub async fn restart(&self, id: &str) -> Result<Custom, Problem> {
        self.answer(self.http.patch(self.url(&format!("/{id}"))).json(&json!({"ssl": ssl()}))).await
    }

    async fn answer(&self, req: reqwest::RequestBuilder) -> Result<Custom, Problem> {
        let sent = req.bearer_auth(&self.api_token).timeout(std::time::Duration::from_secs(30)).send().await;
        let r = sent.map_err(|e| Problem::Unavailable(e.without_url().to_string()))?;
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if status.is_success() && success(&v) {
            return Custom::from_json(&v["result"]).ok_or_else(|| Problem::Unavailable("an answer without an id".into()));
        }
        let code = v["errors"][0]["code"].as_i64().unwrap_or(0);
        Err(match (status.as_u16(), code) {
            (_, DUPLICATE) => Problem::Taken,
            (404, _) | (_, NO_SUCH_ID) => Problem::Gone,
            (429 | 500.., _) => Problem::Unavailable(format!("{status} {}", errors(&v))),
            _ => Problem::Refused(format!("{status} {}", errors(&v))),
        })
    }

    /// `removeHostname`: its id looked up first; not registered, or registered by another
    /// environment, is not an error.
    pub async fn remove_hostname(&self, hostname: &str) -> bool {
        if self.skip(hostname) {
            return false;
        }
        let Some(id) = self.find_id(hostname).await else { return false };
        let r = self.http.delete(self.url(&format!("/{id}"))).bearer_auth(&self.api_token).send().await;
        match read(r).await {
            Some(v) if success(&v) => {
                tracing::info!(hostname, "cloudflare custom hostname removed");
                true
            }
            Some(v) => {
                tracing::error!(hostname, errors = %errors(&v), "cloudflare refused to remove a custom hostname");
                false
            }
            None => false,
        }
    }

    async fn find_id(&self, hostname: &str) -> Option<String> {
        let r = self.http.get(self.url(&format!("?hostname={hostname}"))).bearer_auth(&self.api_token).send().await;
        let v = read(r).await?;
        if !success(&v) {
            return None;
        }
        let first = v.get("result")?.as_array()?.first()?;
        let origin = first.get("custom_origin_server").and_then(Value::as_str).unwrap_or("");
        if !origin.eq_ignore_ascii_case(&self.custom_origin) {
            tracing::warn!(hostname, origin, "cloudflare custom hostname belongs to another environment: left alone");
            return None;
        }
        match first.get("id")? {
            Value::String(s) => Some(s.clone()),
            Value::Null => None,
            other => Some(other.to_string()),
        }
    }
}

/// "Duplicate custom hostname found."
const DUPLICATE: i64 = 1406;
/// "The custom hostname ID is invalid."
const NO_SUCH_ID: i64 = 1435;

/// The certificate every hostname gets: proven over HTTP, by Cloudflare itself or with [`Custom::tokens`].
fn ssl() -> Value {
    json!({"method": "http", "type": "dv", "settings": {"min_tls_version": "1.2"}})
}

/// Why Cloudflare did not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// Not registered any more: Cloudflare drops a hostname it could not prove for a week.
    Gone,
    /// Registered by another environment.
    Taken,
    Refused(String),
    /// Not reached, busy or failing: worth another try.
    Unavailable(String),
}

/// A registered hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Custom {
    pub id: String,
    /// Proven and with a certificate: the DNS can be changed.
    pub active: bool,
    /// Expired or given up: nothing happens until [`CustomHostnames::restart`].
    pub dead: bool,
    /// What the host has to answer meanwhile: the last part of each path under `/.well-known`, and the text.
    pub tokens: Vec<(String, String)>,
}

impl Custom {
    fn from_json(v: &Value) -> Option<Self> {
        let text = |v: &Value| v.as_str().unwrap_or("").to_string();
        let (host, ssl) = (text(&v["status"]), &v["ssl"]);
        let certificate = text(&ssl["status"]);
        let mut tokens: Vec<(String, String)> = Vec::new();
        let records = ssl["validation_records"].as_array().cloned().unwrap_or_default();
        for r in records.iter().chain([ssl, &json!({"http_url": v["ownership_verification_http"]["http_url"], "http_body": v["ownership_verification_http"]["http_body"]})]) {
            let (Some(url), Some(body)) = (r["http_url"].as_str(), r["http_body"].as_str()) else { continue };
            let Some((_, rest)) = url.split_once("/.well-known/") else { continue };
            let token = rest.rsplit('/').next().unwrap_or("").to_string();
            if !token.is_empty() && !body.is_empty() && !tokens.iter().any(|(t, _)| *t == token) {
                tokens.push((token, body.to_string()));
            }
        }
        Some(Self {
            id: v["id"].as_str().filter(|i| !i.is_empty())?.to_string(),
            active: host.starts_with("active") && certificate == "active",
            dead: matches!(host.as_str(), "moved" | "deleted") || matches!(certificate.as_str(), "expired" | "deleted" | "inactive") || certificate.ends_with("_timed_out"),
            tokens,
        })
    }
}

async fn read(r: Result<reqwest::Response, reqwest::Error>) -> Option<Value> {
    match r {
        Ok(resp) if resp.status().is_success() => resp.json::<Value>().await.ok(),
        Ok(resp) => {
            tracing::error!(status = %resp.status(), "cloudflare custom hostname call failed");
            None
        }
        Err(e) => {
            tracing::error!(error = %e, "cloudflare custom hostname call failed");
            None
        }
    }
}

fn success(v: &Value) -> bool {
    v.get("success") == Some(&Value::Bool(true))
}

/// The errors array for a log line (never the request, which carries the token).
fn errors(v: &Value) -> String {
    v.get("errors").map(Value::to_string).unwrap_or_else(|| "no detail".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path, Query};
    use axum::routing::{delete, get};
    use axum::{Json, Router};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// An in-process stand-in for the Cloudflare API: it records calls and never leaves the host.
    async fn fake(calls: Arc<Mutex<Vec<String>>>, ok: bool) -> String {
        let c1 = calls.clone();
        let c2 = calls.clone();
        let c3 = calls.clone();
        let app = Router::new()
            .route(
                "/zone/custom_hostnames",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let c = c1.clone();
                    async move {
                        c.lock().unwrap().push(format!("find {}", q.get("hostname").cloned().unwrap_or_default()));
                        Json(json!({"success": true, "result": [{"id": "h1"}]}))
                    }
                })
                .post(move |Json(b): Json<Value>| {
                    let c = c2.clone();
                    async move {
                        c.lock().unwrap().push(format!("add {}", b["hostname"].as_str().unwrap_or("")));
                        Json(json!({"success": ok, "errors": [{"code": 1}], "result": {"id": "h1"}}))
                    }
                }),
            )
            .route(
                "/zone/custom_hostnames/{id}",
                delete(move |Path(id): Path<String>| {
                    let c = c3.clone();
                    async move {
                        c.lock().unwrap().push(format!("delete {id}"));
                        Json(json!({"success": ok}))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/")
    }

    #[test]
    fn own_domains_and_configuration() {
        let c = CustomHostnames::unconfigured();
        assert!(!c.is_configured());
        assert!(c.is_own_domain("sitezump.ai") && c.is_own_domain("A.Modlix.com") && !c.is_own_domain("example.com"));
        assert!(!c.is_own_domain(" "));
        // `doesNotOverreach`: a suffix match needs the dot.
        assert!(!c.is_own_domain("notmodlix.com") && !c.is_own_domain("modlix.com.evil.io"));
        // `apexAndWwwAreSeparate`: both are ours.
        assert!(c.is_own_domain("fincity.com") && c.is_own_domain("www.fincity.com"));
        let dotted = CustomHostnames::new("t", "z", &[".x.io", ""], API_BASE);
        assert!(dotted.is_configured() && dotted.is_own_domain("x.io"));
    }

    #[tokio::test]
    async fn calls_the_api_only_when_configured() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let base = fake(calls.clone(), true).await;
        let c = CustomHostnames::new("token", "zone", OWN_DOMAINS, &base);
        assert_eq!(c.register("shop.example.com").await.unwrap().id, "h1");
        assert!(c.remove_hostname("shop.example.com").await);
        assert!(c.register("app.modlix.com").await.is_err(), "own domains are never registered");
        assert!(CustomHostnames::new("", "zone", OWN_DOMAINS, &base).register("shop.example.com").await.is_err());
        assert_eq!(*calls.lock().unwrap(), vec!["add shop.example.com", "find shop.example.com", "delete h1"]);

        let refusing = CustomHostnames::new("token", "zone", OWN_DOMAINS, &fake(calls.clone(), false).await);
        assert!(matches!(refusing.register("a.example.com").await, Err(Problem::Refused(_))));
        assert!(!refusing.remove_hostname("a.example.com").await);
        let down = CustomHostnames::new("token", "zone", OWN_DOMAINS, "http://127.0.0.1:9/");
        assert!(matches!(down.register("a.example.com").await, Err(Problem::Unavailable(_))));
        assert!(!down.remove_hostname("a.example.com").await);
        assert_eq!(errors(&json!({})), "no detail");
    }

    #[test]
    fn what_a_registration_says() {
        let c = |v: Value| Custom::from_json(&v).unwrap();
        let new = c(json!({"id": "h1", "status": "pending",
            "ownership_verification_http": {"http_url": "http://www.a.com/.well-known/cf-custom-hostname-challenge/h1", "http_body": "own"},
            "ssl": {"status": "pending_validation", "http_url": "http://www.a.com/.well-known/acme-challenge/T1", "http_body": "one",
                "validation_records": [{"http_url": "http://www.a.com/.well-known/acme-challenge/T1", "http_body": "one"},
                    {"http_url": "http://www.a.com/.well-known/pki-validation/ca3-1.txt", "http_body": "two"}, {"txt_name": "x"}]}}));
        assert!(!new.active && !new.dead);
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(new.tokens, [pair("T1", "one"), pair("ca3-1.txt", "two"), pair("h1", "own")]);
        assert!(c(json!({"id": "h", "status": "active", "ssl": {"status": "active"}})).active);
        assert!(!c(json!({"id": "h", "status": "pending", "ssl": {"status": "active"}})).active);
        for (host, ssl) in [("active", "expired"), ("moved", "active"), ("pending", "validation_timed_out")] {
            let x = c(json!({"id": "h", "status": host, "ssl": {"status": ssl}}));
            assert!(x.dead && !x.active, "{host} {ssl}");
        }
        assert!(Custom::from_json(&json!({"status": "active"})).is_none());
    }

    /// Dev, stage and prod share the zone: the origin tells their registrations apart.
    #[tokio::test]
    async fn an_environment_registers_its_origin_and_removes_only_its_own() {
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = calls.clone();
        let app = Router::new().fallback(move |req: axum::extract::Request| {
            let seen = seen.clone();
            async move {
                let method = req.method().to_string();
                let body = axum::body::to_bytes(req.into_body(), 65536).await.unwrap();
                seen.lock().unwrap().push(format!("{method} {}", String::from_utf8_lossy(&body)));
                let one = json!({"id": "h1", "custom_origin_server": "origin-dev.x.io"});
                Json(json!({"success": true, "result": if method == "POST" { one } else { json!([one]) }}))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let prod = CustomHostnames::new("t", "z", OWN_DOMAINS, &base);
        let dev = CustomHostnames { custom_origin: "origin-dev.x.io".into(), ..prod.clone() };

        assert!(prod.register("www.example.com").await.is_ok() && dev.register("www.example.com").await.is_ok());
        let bodies: Vec<Value> = calls.lock().unwrap().drain(..).map(|c| serde_json::from_str(c.strip_prefix("POST ").unwrap()).unwrap()).collect();
        assert_eq!(bodies[0]["ssl"]["method"], "http");
        assert!(bodies[0].get("custom_origin_server").is_none(), "prod uses the fallback origin");
        assert_eq!(bodies[1]["custom_origin_server"], "origin-dev.x.io");

        assert!(!prod.remove_hostname("www.example.com").await, "dev's registration is not prod's to remove");
        assert!(!calls.lock().unwrap().iter().any(|c| c.starts_with("DELETE")));
        assert!(dev.remove_hostname("www.example.com").await);
        assert!(calls.lock().unwrap().iter().any(|c| c.starts_with("DELETE")));
    }
}
