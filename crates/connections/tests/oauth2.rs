//! OAuth2 connections end to end against local token and API endpoints: which token a call
//! uses, when it refreshes, what it stores, and the consent callback and revoke.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration, NaiveDateTime};
use connections::connection::{Connection, ConnectionStore};
use connections::context::Caller;
use connections::error::ConnResult;
use connections::rest::auth::{AuthTokenFunction, EventResult};
use connections::rest::oauth2::{self, CallbackOutcome};
use connections::rest::{RestData, RestRequest};
use connections::tokens::{CoreToken, JavaClock, TokenStore, TokenType};
use connections::{Connections, ConnectionsConfig};
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// `core_tokens` in memory, with the DAO's filters.
#[derive(Default)]
struct MemTokens {
    rows: Mutex<Vec<CoreToken>>,
    clock: JavaClock,
}

#[async_trait]
impl TokenStore for MemTokens {
    async fn active_access_token_tuple(&self, c: &str, a: &str, n: &str) -> ConnResult<Option<(Option<String>, Option<NaiveDateTime>)>> {
        let now = self.clock.now();
        Ok(self
            .rows
            .lock()
            .iter()
            .find(|t| {
                t.client_code.as_deref() == Some(c)
                    && t.app_code.as_deref() == Some(a)
                    && t.connection_name.as_deref() == Some(n)
                    && t.is_revoked != Some(true)
                    && t.expires_at.is_some_and(|e| e > now)
            })
            .map(|t| (t.token.clone(), t.expires_at)))
    }
    async fn active_token(&self, c: &str, a: &str, n: &str, ty: TokenType) -> ConnResult<Option<CoreToken>> {
        let now = self.clock.now();
        Ok(self
            .rows
            .lock()
            .iter()
            .find(|t| {
                t.client_code.as_deref() == Some(c)
                    && t.app_code.as_deref() == Some(a)
                    && t.connection_name.as_deref() == Some(n)
                    && t.token_type == Some(ty)
                    && t.token.is_some()
                    && t.is_revoked != Some(true)
                    && match t.expires_at {
                        None => t.is_lifetime_token == Some(true),
                        Some(e) => e > now,
                    }
            })
            .cloned())
    }
    async fn by_state(&self, state: Option<&str>) -> ConnResult<Option<CoreToken>> {
        Ok(self.rows.lock().iter().find(|t| state.is_some() && t.state.as_deref() == state).cloned())
    }
    async fn revoke(&self, c: &str, a: &str, n: &str, ty: Option<TokenType>) -> ConnResult<bool> {
        let mut changed = false;
        for t in self.rows.lock().iter_mut() {
            if t.client_code.as_deref() == Some(c)
                && t.app_code.as_deref() == Some(a)
                && t.connection_name.as_deref() == Some(n)
                && ty.is_none_or(|ty| t.token_type == Some(ty))
                && t.is_revoked != Some(true)
            {
                t.is_revoked = Some(true);
                changed = true;
            }
        }
        Ok(changed)
    }
    async fn create(&self, t: &CoreToken) -> ConnResult<CoreToken> {
        let mut rows = self.rows.lock();
        let mut t = t.clone();
        t.id = Some(rows.len() as u64 + 1);
        t.is_revoked.get_or_insert(false);
        t.is_lifetime_token.get_or_insert(false);
        rows.push(t.clone());
        Ok(t)
    }
    async fn update(&self, t: &CoreToken) -> ConnResult<Option<CoreToken>> {
        let mut rows = self.rows.lock();
        let Some(row) = rows.iter_mut().find(|r| r.id == t.id) else { return Ok(None) };
        let keep_revoked = row.is_revoked;
        let keep_lifetime = row.is_lifetime_token;
        *row = t.clone();
        row.is_revoked = t.is_revoked.or(keep_revoked);
        row.is_lifetime_token = t.is_lifetime_token.or(keep_lifetime);
        Ok(Some(row.clone()))
    }
}

struct OneConnection(Connection);
#[async_trait]
impl ConnectionStore for OneConnection {
    async fn read_internal(&self, name: &str, _: &str, _: &str, _: &str) -> ConnResult<Option<Connection>> {
        Ok((self.0.name() == name).then(|| self.0.clone()))
    }
}

struct NoFunctions;
#[async_trait]
impl AuthTokenFunction for NoFunctions {
    async fn execute(&self, _: Option<&str>, _: &str, _: Option<&str>, _: Option<&str>) -> ConnResult<Option<Vec<EventResult>>> {
        Ok(None)
    }
}

/// Answers `/token*` with a token JSON and everything else with the request it got.
async fn server(log: Arc<Mutex<Vec<(String, String, Vec<(String, String)>)>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let log = log.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 8192];
                while !data.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                }
                let head = String::from_utf8_lossy(&data).to_string();
                let mut lines = head.split("\r\n");
                let first: Vec<&str> = lines.next().unwrap().split(' ').collect();
                let headers: Vec<(String, String)> = lines
                    .take_while(|l| !l.is_empty())
                    .filter_map(|l| l.split_once(':').map(|(k, v)| (k.to_string(), v.trim().to_string())))
                    .collect();
                let (method, target) = (first[0].to_string(), first[1].to_string());
                log.lock().push((method.clone(), target.clone(), headers.clone()));
                let body = if target.starts_with("/token") {
                    json!({"access_token": "new-access", "expires_in": 3600, "refresh_token": "new-refresh", "refresh_expires_in": 86400})
                        .to_string()
                } else {
                    json!({"method": method, "target": target}).to_string()
                };
                let out = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(out.as_bytes()).await;
            });
        }
    });
    port
}

fn connection(port: u16, grant: &str) -> Connection {
    Connection::from_json(json!({
        "name": "META_API", "appCode": "marketingai", "clientCode": "SYSTEM",
        "connectionType": "REST_API", "connectionSubType": "REST_API_OAUTH2", "isAppLevel": true,
        "connectionDetails": {
            "baseUrl": format!("http://127.0.0.1:{port}/api"),
            "grantType": grant,
            "authHeaderPrefix": "Bearer",
            "headers": {"developer-token": "dev-1"},
            "tokenKey": "access_token", "expireAtKey": "expires_in",
            "refreshTokenKey": "refresh_token", "refreshExpireAtKey": "refresh_expires_in",
            "consentDetails": {"url": "https://www.facebook.com/v21.0/dialog/oauth", "queryParams": {"client_id": "123", "scope": "ads_read,pages_show_list"}},
            "tokenDetails": {"url": format!("http://127.0.0.1:{port}/token"), "queryParams": {"client_id": "123", "client_secret": "s3"}},
            "updateToken": {"url": format!("http://127.0.0.1:{port}/token/refresh"), "methodType": "POST", "queryParams": {"grant_type": "refresh_token"}},
            "pagePath": "/settings/integrations"
        }
    }))
    .unwrap()
}

fn caller() -> Caller {
    Caller {
        present: true,
        authenticated: true,
        user_id: Some(142),
        client_code: Some("SYSTEM".into()),
        url_client_code: Some("SYSTEM".into()),
        url_app_code: Some("leadzumptwo".into()),
        in_kirun: true,
        authorities: vec!["Authorities.Connection_UPDATE".into()],
        ..Default::default()
    }
}

fn setup(conn: Connection) -> (Connections, Arc<MemTokens>) {
    let tokens = Arc::new(MemTokens::default());
    let svc = Connections::new(
        ConnectionsConfig { block_private_targets: false, ..Default::default() },
        Arc::new(OneConnection(conn)),
        tokens.clone(),
        platform::cache::CacheService::new("cmn", "evictionChannel", None).unwrap(),
        Arc::new(NoFunctions),
    );
    (svc, tokens)
}

fn token(ty: TokenType, value: &str, expires_in_secs: Option<i64>, clock: JavaClock) -> CoreToken {
    CoreToken {
        client_code: Some("SYSTEM".into()),
        app_code: Some("marketingai".into()),
        connection_name: Some("META_API".into()),
        token_type: Some(ty),
        token: Some(value.into()),
        expires_at: expires_in_secs.map(|s| clock.now() + Duration::seconds(s)),
        state: Some("st-1".into()),
        user_id: Some(142),
        ..Default::default()
    }
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    h.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
}

#[tokio::test]
async fn valid_access_token_is_used_as_is_under_the_connections_app() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, tokens) = setup(connection(port, "AUTHORIZATION_CODE"));
    tokens.create(&token(TokenType::Access, "live-token", Some(600), tokens.clock)).await.unwrap();

    let conn = connection(port, "AUTHORIZATION_CODE");
    let r = oauth2::call(&svc, &caller(), &conn, RestRequest { url: "/me".into(), ..Default::default() }, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.status, 200);
    let calls = log.lock().clone();
    assert_eq!(calls.len(), 1, "no token endpoint call");
    assert_eq!(calls[0].1, "/api/me");
    assert_eq!(header(&calls[0].2, "authorization"), vec!["Bearer live-token"]);
    assert_eq!(header(&calls[0].2, "developer-token"), vec!["dev-1"]);
}

#[tokio::test]
async fn authorization_code_refreshes_with_the_refresh_token() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, tokens) = setup(connection(port, "AUTHORIZATION_CODE"));
    tokens.create(&token(TokenType::Access, "old", Some(-10), tokens.clock)).await.unwrap();
    tokens.create(&token(TokenType::Refresh, "the-refresh", None, tokens.clock)).await.unwrap();
    tokens.rows.lock()[1].is_lifetime_token = Some(true);

    let conn = connection(port, "AUTHORIZATION_CODE");
    let r = oauth2::call(&svc, &caller(), &conn, RestRequest { url: "me".into(), ..Default::default() }, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.data, RestData::Json(json!({"method": "GET", "target": "/api/me"})));

    let calls = log.lock().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "POST");
    assert_eq!(calls[0].1, "/token/refresh?refresh_token=the-refresh&grant_type=refresh_token");
    assert_eq!(header(&calls[1].2, "authorization"), vec!["Bearer new-access"]);

    let rows = tokens.rows.lock().clone();
    assert_eq!(rows[0].is_revoked, Some(true), "old access token revoked");
    let new_access = rows.iter().find(|t| t.token.as_deref() == Some("new-access")).unwrap();
    assert_eq!(new_access.token_type, Some(TokenType::Access));
    assert_eq!(new_access.state.as_deref(), Some("st-1"), "carried over from the refresh row");
    let expires = new_access.expires_at.unwrap();
    let expected = tokens.clock.now() + Duration::seconds(3600);
    assert!((expires - expected).num_seconds().abs() <= 2);
    assert_eq!(new_access.token_metadata.as_ref().unwrap()["refresh_token"], json!("new-refresh"));
}

#[tokio::test]
async fn without_a_refresh_token_access_is_denied() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, _tokens) = setup(connection(port, "AUTHORIZATION_CODE"));
    let conn = connection(port, "AUTHORIZATION_CODE");
    let e = oauth2::call(&svc, &caller(), &conn, RestRequest { url: "/me".into(), ..Default::default() }, false)
        .await
        .unwrap_err();
    assert_eq!(e.message(), "Access denied: Integration token unavailable or expired");
    assert_eq!(e.status(), http::StatusCode::BAD_REQUEST);
    assert!(log.lock().is_empty());
}

#[tokio::test]
async fn client_credentials_fetches_a_new_token_when_expired() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, tokens) = setup(connection(port, "CLIENT_CREDENTIALS"));
    let conn = connection(port, "CLIENT_CREDENTIALS");
    let t = oauth2::access_token(&svc, &caller(), Some("marketingai"), Some("SYSTEM"), &conn).await.unwrap();
    assert_eq!(t.as_deref(), Some("new-access"));
    let calls = log.lock().clone();
    assert_eq!(calls[0].0, "POST");
    assert_eq!(calls[0].1, "/token?client_id=123&client_secret=s3");
    let row = tokens.rows.lock()[0].clone();
    assert_eq!((row.client_code.as_deref(), row.app_code.as_deref(), row.user_id), (Some("SYSTEM"), Some("marketingai"), Some(142)));

    // Now valid: served from the cache, no second fetch.
    let t = oauth2::access_token(&svc, &caller(), Some("marketingai"), Some("SYSTEM"), &conn).await.unwrap();
    assert_eq!(t.as_deref(), Some("new-access"));
    assert_eq!(log.lock().len(), 1);
}

#[tokio::test]
async fn consent_callback_and_revoke() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, tokens) = setup(connection(port, "AUTHORIZATION_CODE"));
    let mut c = caller();
    c.url_app_code = Some("marketingai".into());

    let url = oauth2::evoke_consent(&svc, &c, "META_API", Some("app.example.com")).await.unwrap().unwrap();
    let state = tokens.rows.lock()[0].state.clone().unwrap();
    assert_eq!(
        url,
        format!(
            "https://www.facebook.com/v21.0/dialog/oauth?client_id=123&scope=ads_read,pages_show_list&redirect_uri=https://app.example.com/api/core/connections/oauth/callback&state={state}"
        )
    );

    let out = oauth2::oauth2_callback(&svc, &c, Some("the-code"), Some(&state), Some("app.example.com"), "/api/core/connections/oauth/callback")
        .await
        .unwrap();
    assert_eq!(out, CallbackOutcome::Redirect("https://app.example.com/settings/integrations?META_API=success".into()));
    let calls = log.lock().clone();
    assert_eq!(calls[0].0, "GET", "token exchange defaults to GET");
    assert_eq!(
        calls[0].1,
        "/token?code=the-code&redirect_uri=https://app.example.com/api/core/connections/oauth/callback&client_id=123&client_secret=s3"
    );
    let rows = tokens.rows.lock().clone();
    assert_eq!(rows[0].token.as_deref(), Some("new-access"));
    assert_eq!(rows[0].is_revoked, Some(false), "the state row is written back unrevoked, as Java does");
    assert_eq!(rows[1].token_type, Some(TokenType::Refresh));
    assert_eq!(rows[1].is_lifetime_token, Some(false));

    // A callback without a code goes back to the page as invalid.
    let out = oauth2::oauth2_callback(&svc, &c, None, Some(&state), Some("app.example.com"), "/x").await.unwrap();
    assert_eq!(out, CallbackOutcome::Redirect("https://app.example.com/settings/integrations?META_API=invalid".into()));

    assert!(oauth2::revoke_connection_token(&svc, &c, "META_API").await.unwrap());
    let e = oauth2::revoke_connection_token(&svc, &c, "META_API").await.unwrap_err();
    assert_eq!(e.message(), "No active token found to revoke for connection META_API");
    let _ = Value::Null;
}

/// Only an authority named in the expression passes, as KIRun's `or` reads it for these.
struct Named;

impl connections::context::AuthorityCheck for Named {
    fn has_authority(&self, expression: Option<&str>, authorities: &[String]) -> bool {
        expression.unwrap_or("").split(" or ").any(|want| authorities.iter().any(|a| a == want.trim()))
    }
}

#[tokio::test]
async fn consent_auth_gates_the_consent_and_not_the_callback() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let mut conn = connection(port, "AUTHORIZATION_CODE");
    conn.consent_auth = Some("Authorities.ADZUMPTWO.ROLE_Account_MANAGE or Authorities.ROLE_Owner".into());
    let (svc, tokens) = setup(conn);
    let svc = svc.with_authority_check(Arc::new(Named));
    let mut viewer = caller();
    viewer.url_app_code = Some("marketingai".into());
    viewer.authorities = vec!["Authorities.Logged_IN".into(), "Authorities.ADZUMPTWO.ROLE_Report_READ".into()];

    let e = oauth2::evoke_consent(&svc, &viewer, "META_API", Some("app.example.com")).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 403);
    assert_eq!(e.code().map(|c| c.code.as_ref()), Some("CORE.CONNECTION_CONSENT_FORBIDDEN"));
    assert!(tokens.rows.lock().is_empty(), "a refused consent writes no state row");

    let mut manager = viewer.clone();
    manager.authorities.push("Authorities.ADZUMPTWO.ROLE_Account_MANAGE".into());
    let url = oauth2::evoke_consent(&svc, &manager, "META_API", Some("app.example.com")).await.unwrap().unwrap();
    assert!(url.starts_with("https://www.facebook.com/v21.0/dialog/oauth?client_id=123"), "{url}");
    let state = tokens.rows.lock()[0].state.clone().unwrap();

    // The callback completes the consent whoever the browser's caller is.
    let out = oauth2::oauth2_callback(&svc, &viewer, Some("the-code"), Some(&state), Some("app.example.com"), "/api/core/connections/oauth/callback")
        .await
        .unwrap();
    assert_eq!(out, CallbackOutcome::Redirect("https://app.example.com/settings/integrations?META_API=success".into()));

    // Revoking the token is gated the same way: the viewer is refused and nothing is revoked.
    let active = |rows: &[CoreToken]| rows.iter().filter(|t| t.is_revoked != Some(true)).count();
    let before = active(&tokens.rows.lock());
    assert!(before > 0);
    let e = oauth2::revoke_connection_token(&svc, &viewer, "META_API").await.unwrap_err();
    assert_eq!(e.status().as_u16(), 403);
    assert_eq!(e.code().map(|c| c.code.as_ref()), Some("CORE.CONNECTION_REVOKE_FORBIDDEN"));
    assert_eq!(active(&tokens.rows.lock()), before, "a refused revoke revokes nothing");
    assert!(oauth2::revoke_connection_token(&svc, &manager, "META_API").await.unwrap());
    assert_eq!(active(&tokens.rows.lock()), 0);
    let again = oauth2::revoke_connection_token(&svc, &manager, "META_API").await.unwrap_err();
    assert_eq!(again.message(), "No active token found to revoke for connection META_API", "then the normal path");

    // Without a supplied evaluator the gated consent stays shut, even for an owner.
    let (unwired, _) = setup(connection(port, "AUTHORIZATION_CODE"));
    let mut gated = connection(port, "AUTHORIZATION_CODE");
    gated.consent_auth = Some("Authorities.ROLE_Owner".into());
    let (unwired_gated, _) = setup(gated);
    let mut owner = manager.clone();
    owner.authorities = vec!["Authorities.ROLE_Owner".into()];
    assert_eq!(oauth2::evoke_consent(&unwired_gated, &owner, "META_API", Some("h")).await.unwrap_err().status().as_u16(), 403);
    // No consentAuth: the connection editors and the owner only (XCLIENT-AUDIT F3).
    assert_eq!(oauth2::evoke_consent(&unwired, &viewer, "META_API", Some("h")).await.unwrap_err().status().as_u16(), 403);
    assert!(oauth2::evoke_consent(&unwired, &owner, "META_API", Some("h")).await.unwrap().is_some());
    assert_eq!(oauth2::revoke_connection_token(&unwired_gated, &owner, "META_API").await.unwrap_err().status().as_u16(), 403);
    let e = oauth2::revoke_connection_token(&unwired, &viewer, "META_API").await.unwrap_err();
    assert_eq!(e.status().as_u16(), 400, "no consentAuth: the normal path ({})", e.message());
}

type Seen = Arc<Mutex<Vec<(String, Vec<(String, String)>, String)>>>;

/// A token endpoint that keeps each request's target, headers and body.
async fn body_server(seen: Seen) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 8192];
                let head_end = loop {
                    if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                };
                let head = String::from_utf8_lossy(&data[..head_end]).to_string();
                let mut lines = head.split("\r\n");
                let target = lines.next().unwrap().split(' ').nth(1).unwrap().to_string();
                let headers: Vec<(String, String)> = lines
                    .take_while(|l| !l.is_empty())
                    .filter_map(|l| l.split_once(':').map(|(k, v)| (k.to_string(), v.trim().to_string())))
                    .collect();
                let len: usize = header(&headers, "content-length").first().and_then(|v| v.parse().ok()).unwrap_or(0);
                while data.len() < head_end + len {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                }
                let body = String::from_utf8_lossy(&data[head_end..]).to_string();
                seen.lock().push((target, headers, body));
                let out = json!({"access_token": "cc-token", "expires_in": 60}).to_string();
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

fn cc_connection(port: u16, token_details: Value, top: Value) -> Connection {
    let mut details = json!({
        "baseUrl": format!("http://127.0.0.1:{port}/api"), "grantType": "CLIENT_CREDENTIALS",
        "tokenKey": "access_token", "expireAtKey": "expires_in",
    });
    let mut td = token_details;
    td["url"] = json!(format!("http://127.0.0.1:{port}/oauth/token"));
    details["tokenDetails"] = td;
    for (k, v) in top.as_object().unwrap() {
        details[k] = v.clone();
    }
    Connection::from_json(json!({"name": "CC", "appCode": "app", "clientCode": "SYSTEM", "connectionType": "REST_API",
        "connectionSubType": "REST_API_OAUTH2", "connectionDetails": details}))
    .unwrap()
}

#[tokio::test]
async fn client_credentials_token_request_with_a_body_and_basic_authentication() {
    let seen: Seen = Arc::default();
    let port = body_server(seen.clone()).await;
    let fetch = |token_details: Value, top: Value| {
        let conn = cc_connection(port, token_details, top);
        async move {
            let (svc, _) = setup(conn.clone());
            oauth2::create_client_credentials_token(&svc, &caller(), &conn).await
        }
    };

    // A form body (the default) with Basic client authentication from tokenDetails.
    let t = fetch(json!({"body": {"grant_type": "client_credentials", "scope": "calls read"}, "clientAuthentication": "basic",
                         "clientId": "id:1", "clientSecret": "s&2"}), json!({}))
        .await
        .unwrap();
    assert_eq!(t.as_deref(), Some("cc-token"));
    let (target, headers, body) = seen.lock().pop().unwrap();
    assert_eq!(target, "/oauth/token");
    assert_eq!(body, "grant_type=client_credentials&scope=calls+read");
    assert_eq!(header(&headers, "content-type"), vec!["application/x-www-form-urlencoded"]);
    // base64("id%3A1:s%262")
    assert_eq!(header(&headers, "authorization"), vec!["Basic aWQlM0ExOnMlMjYy"]);
    assert_eq!(header(&headers, "accept"), vec!["application/json"]);

    // A JSON body, no client authentication; query parameters still go on the URL.
    fetch(json!({"body": {"grant_type": "client_credentials", "n": 1}, "bodyType": "JSON", "queryParams": {"a": "b"}}), json!({})).await.unwrap();
    let (target, headers, body) = seen.lock().pop().unwrap();
    assert_eq!(target, "/oauth/token?a=b");
    assert_eq!(body, r#"{"grant_type":"client_credentials","n":1}"#);
    assert_eq!(header(&headers, "content-type"), vec!["application/json"]);
    assert!(header(&headers, "authorization").is_empty());

    // Basic only: the id and secret from the connection details, then from the query parameters.
    fetch(json!({"clientAuthentication": "basic"}), json!({"clientId": "top", "clientSecret": "sec"})).await.unwrap();
    let (_, headers, body) = seen.lock().pop().unwrap();
    assert_eq!(header(&headers, "authorization"), vec!["Basic dG9wOnNlYw=="]);
    assert_eq!(body, "", "no body asked for");
    fetch(json!({"clientAuthentication": "Basic", "queryParams": {"client_id": "q", "client_secret": "w"}}), json!({})).await.unwrap();
    let (target, headers, _) = seen.lock().pop().unwrap();
    assert_eq!(target, "/oauth/token?client_id=q&client_secret=w");
    assert_eq!(header(&headers, "authorization"), vec!["Basic cTp3"]);

    // The query-parameter form is unchanged: no body, no extra headers.
    fetch(json!({"queryParams": {"client_id": "q"}}), json!({})).await.unwrap();
    let (target, headers, body) = seen.lock().pop().unwrap();
    assert_eq!((target.as_str(), body.as_str()), ("/oauth/token?client_id=q", ""));
    assert!(header(&headers, "authorization").is_empty() && header(&headers, "content-type").is_empty());
    assert_eq!(header(&headers, "accept"), vec!["*/*"], "the client's own default");

    // Refusals: Basic without the secret, a body that is not an object, nothing at all.
    let e = fetch(json!({"clientAuthentication": "basic", "clientId": "x"}), json!({})).await.unwrap_err();
    assert_eq!(e.code().map(|c| c.code.to_string()).as_deref(), Some("CORE.CONNECTION_CLIENT_CREDENTIALS_MISSING"));
    let e = fetch(json!({"body": "grant_type=x"}), json!({})).await.unwrap_err();
    assert_eq!(e.code().map(|c| c.code.to_string()).as_deref(), Some("CORE.CONNECTION_TOKEN_BODY_INVALID"));
    let e = fetch(json!({"body": null}), json!({})).await.unwrap_err();
    assert!(e.message().contains("java.util.Map.forEach"), "{}", e.message());
    assert!(seen.lock().is_empty());
}

// ---------------------------------------------------------------- LZT-2106: whose token

/// Security's hierarchy as pairs (managing, managed).
struct Hierarchy(Vec<(&'static str, &'static str)>);
#[async_trait]
impl connections::notification::HierarchyChecks for Hierarchy {
    async fn is_user_part_of_hierarchy(&self, _: i128, _: &str) -> ConnResult<bool> {
        Ok(false)
    }
    async fn does_client_manage_client(&self, _: u64, _: i128) -> ConnResult<bool> {
        Ok(false)
    }
    async fn does_client_manage_client_code(&self, managing: &str, client: &str) -> ConnResult<bool> {
        Ok(self.0.iter().any(|(m, c)| *m == managing && *c == client))
    }
}

/// The intake's caller: SYSTEM's anonymous event runner inside a KIRun definition.
fn system_event_runner() -> Caller {
    Caller {
        present: true,
        authenticated: false,
        user_id: Some(0),
        client_code: Some("SYSTEM".into()),
        url_client_code: Some("SYSTEM".into()),
        url_app_code: Some("leadzumptwo".into()),
        system_client: true,
        authorities: vec!["Authorities._Anonymous".into(), "Authorities._Event_Runner".into()],
        in_kirun: true,
        ..Default::default()
    }
}

fn signed_in(client: &str) -> Caller {
    Caller {
        client_code: Some(client.into()),
        url_client_code: Some(client.into()),
        user_id: Some(7),
        ..caller()
    }
}

fn client_token(client: &str, value: &str, clock: JavaClock) -> CoreToken {
    CoreToken { client_code: Some(client.into()), is_lifetime_token: Some(true), expires_at: None, ..token(TokenType::Access, value, None, clock) }
}

/// The Authorization header the Graph call carried, or the error the call failed with.
async fn meta_call(svc: &Connections, log: &Mutex<Vec<(String, String, Vec<(String, String)>)>>, caller: &Caller, client: &str) -> Result<String, String> {
    log.lock().clear();
    let request = RestRequest { url: "/1275441844766420".into(), ..Default::default() };
    match connections::rest::do_call(svc, caller, Some("marketingai"), Some(client), "META_API", request, false).await {
        Ok(r) => {
            assert_eq!(r.status, 200, "{:?}", r.data);
            let calls = log.lock().clone();
            Ok(header(&calls.last().unwrap().2, "authorization").join(","))
        }
        Err(e) => Err(e.message().to_string()),
    }
}

const DENIED: &str = "Access denied: Integration token unavailable or expired";

#[tokio::test]
async fn system_run_naming_a_client_uses_that_clients_token() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, tokens) = setup(connection(port, "AUTHORIZATION_CODE"));
    tokens.create(&client_token("FIN", "fin-token", tokens.clock)).await.unwrap();

    // Before LZT-2106 this looked up (SYSTEM, marketingai, META_API), found nothing and was denied.
    let runner = system_event_runner();
    assert_eq!(meta_call(&svc, &log, &runner, "FIN").await.as_deref(), Ok("Bearer fin-token"));
    // A signed-in SYSTEM user's function the same.
    let mut user = signed_in("SYSTEM");
    user.system_client = true;
    assert_eq!(meta_call(&svc, &log, &user, "FIN").await.as_deref(), Ok("Bearer fin-token"));
    // A webhook run too.
    let mut hook = system_event_runner();
    hook.authorities = vec!["Authorities._Anonymous".into(), "Authorities._Webhook".into()];
    assert_eq!(meta_call(&svc, &log, &hook, "FIN").await.as_deref(), Ok("Bearer fin-token"));

    // SYSTEM naming itself (or naming no client) keeps its own token: none here, so denied.
    assert_eq!(meta_call(&svc, &log, &runner, "SYSTEM").await, Err(DENIED.into()));
    tokens.create(&client_token("SYSTEM", "system-token", tokens.clock)).await.unwrap();
    // A fresh service, so nothing from the denied lookup is cached.
    let svc = Connections::new(
        ConnectionsConfig { block_private_targets: false, ..Default::default() },
        Arc::new(OneConnection(connection(port, "AUTHORIZATION_CODE"))),
        tokens.clone(),
        platform::cache::CacheService::new("cmn", "evictionChannel", None).unwrap(),
        Arc::new(NoFunctions),
    );
    assert_eq!(meta_call(&svc, &log, &runner, "SYSTEM").await.as_deref(), Ok("Bearer system-token"));
    // Both tokens are cached under their own client: neither answers for the other.
    assert_eq!(meta_call(&svc, &log, &runner, "FIN").await.as_deref(), Ok("Bearer fin-token"));
    assert_eq!(meta_call(&svc, &log, &runner, "SYSTEM").await.as_deref(), Ok("Bearer system-token"));
}

#[tokio::test]
async fn a_client_that_does_not_manage_the_named_client_never_gets_its_token() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, tokens) = setup(connection(port, "AUTHORIZATION_CODE"));
    let svc = svc.with_hierarchy_checks(Arc::new(Hierarchy(vec![("PARENT", "FIN")])));
    tokens.create(&client_token("FIN", "fin-token", tokens.clock)).await.unwrap();
    tokens.create(&client_token("OTHER", "other-token", tokens.clock)).await.unwrap();

    // OTHER names FIN: its own token, as before; FIN's is never sent.
    let other = signed_in("OTHER");
    assert_eq!(meta_call(&svc, &log, &other, "FIN").await.as_deref(), Ok("Bearer other-token"));
    // The same for an event run of OTHER.
    let mut other_run = system_event_runner();
    other_run.system_client = false;
    other_run.client_code = Some("OTHER".into());
    assert_eq!(meta_call(&svc, &log, &other_run, "FIN").await.as_deref(), Ok("Bearer other-token"));
    // A client with no token of its own is denied rather than handed FIN's.
    assert_eq!(meta_call(&svc, &log, &signed_in("STRANGER"), "FIN").await, Err(DENIED.into()));
    assert!(log.lock().iter().all(|(_, _, h)| !header(h, "authorization").contains(&"Bearer fin-token")));

    // The client that manages FIN acts for it.
    assert_eq!(meta_call(&svc, &log, &signed_in("PARENT"), "FIN").await.as_deref(), Ok("Bearer fin-token"));
}

#[tokio::test]
async fn the_callers_own_client_is_unchanged() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, tokens) = setup(connection(port, "AUTHORIZATION_CODE"));
    let svc = svc.with_hierarchy_checks(Arc::new(Hierarchy(vec![("FIN", "SUB")])));
    tokens.create(&client_token("FIN", "fin-token", tokens.clock)).await.unwrap();
    let fin = signed_in("FIN");
    assert_eq!(meta_call(&svc, &log, &fin, "FIN").await.as_deref(), Ok("Bearer fin-token"));
    // No client named: the caller's own.
    log.lock().clear();
    let r = connections::rest::do_call(&svc, &fin, Some("marketingai"), None, "META_API", RestRequest { url: "/me".into(), ..Default::default() }, false)
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(header(&log.lock()[0].2, "authorization"), vec!["Bearer fin-token"]);
}

#[tokio::test]
async fn only_a_kirun_run_or_signed_in_caller_acts_for_another_client() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, tokens) = setup(connection(port, "AUTHORIZATION_CODE"));
    tokens.create(&client_token("FIN", "fin-token", tokens.clock)).await.unwrap();

    // CoreServices.REST.* executed straight over HTTP (no KIRun definition running): the HTTP
    // caller chose the arguments, so SYSTEM's own token only.
    let mut direct = system_event_runner();
    direct.in_kirun = false;
    assert_eq!(meta_call(&svc, &log, &direct, "FIN").await, Err(DENIED.into()));
    // A browser's anonymous visitor on a SYSTEM site: neither a webhook nor an event run.
    let mut visitor = system_event_runner();
    visitor.authorities = vec!["Authorities._Anonymous".into()];
    assert_eq!(meta_call(&svc, &log, &visitor, "FIN").await, Err(DENIED.into()));
    assert!(log.lock().is_empty(), "no Graph call was made");
}

/// XCLIENT-AUDIT F3: nobody starts a consent without signing in, nor for a client its own
/// client does not manage; a consent finishes only for the user who started it.
#[tokio::test]
async fn a_consent_needs_a_signed_in_user_of_the_business() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = server(log.clone()).await;
    let (svc, tokens) = setup(connection(port, "AUTHORIZATION_CODE"));
    let mut anonymous = caller();
    anonymous.authenticated = false;
    anonymous.user_id = Some(0);
    let e = oauth2::evoke_consent(&svc, &anonymous, "META_API", Some("h")).await.unwrap_err();
    assert_eq!(e.code().map(|c| c.code.as_ref()), Some("CORE.CONNECTION_CONSENT_SIGN_IN"));
    // A signed-in user of another client naming the business in the header.
    let mut other = caller();
    other.client_code = Some("FIN".into());
    let e = oauth2::evoke_consent(&svc, &other, "META_API", Some("h")).await.unwrap_err();
    assert_eq!(e.code().map(|c| c.code.as_ref()), Some("CORE.CONNECTION_CONSENT_CLIENT"));
    assert!(tokens.rows.lock().is_empty(), "a refused consent writes no state row");

    // The business's own user starts it; another signed-in user cannot finish it.
    oauth2::evoke_consent(&svc, &caller(), "META_API", Some("h")).await.unwrap().unwrap();
    let state = tokens.rows.lock()[0].state.clone().unwrap();
    let mut someone_else = caller();
    someone_else.user_id = Some(7);
    let out = oauth2::oauth2_callback(&svc, &someone_else, Some("c"), Some(&state), Some("h"), "/cb").await.unwrap();
    assert_eq!(out, CallbackOutcome::Empty);
    assert!(tokens.rows.lock()[0].token.is_none(), "nothing stored");
    // A state made without a user (as an anonymous consent was before) never completes.
    tokens.rows.lock()[0].user_id = None;
    let out = oauth2::oauth2_callback(&svc, &anonymous, Some("c"), Some(&state), Some("h"), "/cb").await.unwrap();
    assert_eq!(out, CallbackOutcome::Empty);
}
