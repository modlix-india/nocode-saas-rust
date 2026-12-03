//! With `block_private_targets` on, the REST guard judges the URI that is sent, after the
//! `{name}` placeholders are filled (DIFFERENCES.md #42, PLAT-607). It used to judge the URL
//! template, which `java.net.URI` cannot read, so every templated call was refused as "not a
//! valid web address" on dev, stage and prod.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use connections::connection::{Connection, ConnectionStore};
use connections::error::ConnResult;
use connections::outbound::{self, Resolver};
use connections::rest::auth::{AuthTokenFunction, EventResult};
use connections::rest::{basic, RestRequest};
use connections::tokens::{CoreToken, TokenStore, TokenType};
use connections::{Connections, ConnectionsConfig};
use serde_json::json;

struct NoStore;
#[async_trait]
impl ConnectionStore for NoStore {
    async fn read_internal(&self, _: &str, _: &str, _: &str, _: &str) -> ConnResult<Option<Connection>> {
        Ok(None)
    }
}

struct NoTokens;
#[async_trait]
impl TokenStore for NoTokens {
    async fn active_access_token_tuple(&self, _: &str, _: &str, _: &str) -> ConnResult<Option<(Option<String>, Option<chrono::NaiveDateTime>)>> {
        Ok(None)
    }
    async fn active_token(&self, _: &str, _: &str, _: &str, _: TokenType) -> ConnResult<Option<CoreToken>> {
        Ok(None)
    }
    async fn by_state(&self, _: Option<&str>) -> ConnResult<Option<CoreToken>> {
        Ok(None)
    }
    async fn revoke(&self, _: &str, _: &str, _: &str, _: Option<TokenType>) -> ConnResult<bool> {
        Ok(false)
    }
    async fn create(&self, t: &CoreToken) -> ConnResult<CoreToken> {
        Ok(t.clone())
    }
    async fn update(&self, t: &CoreToken) -> ConnResult<Option<CoreToken>> {
        Ok(Some(t.clone()))
    }
}

struct NoFunctions;
#[async_trait]
impl AuthTokenFunction for NoFunctions {
    async fn execute(&self, _: Option<&str>, _: &str, _: Option<&str>, _: Option<&str>) -> ConnResult<Option<Vec<EventResult>>> {
        Ok(None)
    }
}

fn guarded() -> Connections {
    Connections::new(
        ConnectionsConfig { block_private_targets: true, ..Default::default() },
        Arc::new(NoStore),
        Arc::new(NoTokens),
        platform::cache::CacheService::new("cmn", "evictionChannel", None).unwrap(),
        Arc::new(NoFunctions),
    )
}

/// `api.example.com` is public (TEST-NET-3, nothing answers there), `inside.example.com` is a
/// private address.
fn dns() -> Resolver {
    Arc::new(|name: &str| match name {
        "api.example.com" => Some(vec!["203.0.113.10".parse::<IpAddr>().unwrap()]),
        "inside.example.com" => Some(vec!["10.0.0.5".parse::<IpAddr>().unwrap()]),
        _ => None,
    })
}

fn get(url: &str, path: &[(&str, &str)]) -> RestRequest {
    RestRequest {
        url: url.into(),
        headers: None,
        path_parameters: path.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>(),
        query_parameters: None,
        timeout: 1,
        method: "GET".into(),
        payload: None,
        ignore_default_headers: false,
    }
}

/// The call's error message when the guard refused it, `None` when it went past the guard
/// (to a host where nothing answers, so it then times out or fails to connect).
async fn refusal(url: &str, path: &[(&str, &str)]) -> Option<String> {
    let svc = guarded();
    let conn = Connection::from_json(json!({"name": "c", "connectionType": "REST_API", "connectionDetails": {"timeout": 1}})).unwrap();
    match outbound::with_resolver(dns(), basic::call(&svc, &conn, get(url, path), false)).await {
        Err(e) if e.message().starts_with("Refusing to call") => Some(e.message().to_string()),
        _ => None,
    }
}

#[tokio::test]
async fn templated_urls_to_public_hosts_pass_the_guard() {
    assert_eq!(refusal("https://api.example.com/v1/items/{id}", &[("id", "42")]).await, None);
    assert_eq!(refusal("https://api.example.com/search?input={input}", &[("input", "hello world")]).await, None);
    // A URL with no placeholder is judged as before.
    assert_eq!(refusal("https://api.example.com/v1/items", &[]).await, None);
}

#[tokio::test]
async fn the_guard_judges_the_host_a_placeholder_becomes() {
    let e = refusal("http://{host}/x", &[("host", "127.0.0.1")]).await.expect("refused");
    assert!(e.contains("\"http://127.0.0.1/x\"") && e.contains("'127.0.0.1' is a private or internal address"), "{e}");

    let e = refusal("https://{host}/v1/{id}", &[("host", "inside.example.com"), ("id", "7")]).await.expect("refused");
    assert!(e.contains("\"https://inside.example.com/v1/7\"") && e.contains("resolves to 10.0.0.5"), "{e}");

    // A private host with a templated path is still refused, now for its host.
    let e = refusal("https://inside.example.com/v1/{id}", &[("id", "7")]).await.expect("refused");
    assert!(e.contains("resolves to 10.0.0.5"), "{e}");
}
