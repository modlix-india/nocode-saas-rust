//! ui-shell end to end: the router driven in process against a scratch database, with fake
//! security, core, CDN and analytics engine services on local ports. The Java ui has no
//! controller tests for these routes beyond the ones ported as unit tests (BeaconHostTest,
//! HasssoBounceTest, SsoRedirectGuardTest, UriPathModelDiffTest, URIPathKIRunRouteTest,
//! AnalyticsServiceTest, AnalyticsAuthorizationTest); these cover the wiring.
//!
//! Gated: `#[ignore]` and `MODLIX__MONGO__URI`. The Redis cases also need `MODLIX__REDIS__URL`
//! and touch only keys and channels named for the test.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use common::{get_req, Env, Req, APP};
use mongodb::bson::doc;
use platform::upstream::Upstream;
use ui::shell::config::ShellConfig;
use ui::shell::server::{router, ShellInner, ShellState};

/// Every call the fakes received, as `METHOD path?query | headers | body`.
#[derive(Default)]
struct Calls(Mutex<Vec<String>>);

impl Calls {
    fn push(&self, s: String) {
        self.0.lock().unwrap().push(s);
    }
    fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
    fn last(&self) -> String {
        self.0.lock().unwrap().last().cloned().unwrap_or_default()
    }
}

fn q(m: &HashMap<String, String>, k: &str) -> String {
    m.get(k).cloned().unwrap_or_default()
}

/// The security routes the shell adds to the engine's.
fn security_extra(calls: Arc<Calls>) -> Router {
    Router::new()
        .route(
            "/api/security/internal/billing/hosting",
            get(|Query(m): Query<HashMap<String, String>>| async move {
                match q(&m, "urlAppCode").as_str() {
                    "suspended" => axum::Json(serde_json::json!({"suspended": true, "serveAppCode": APP, "serveClientCode": "SYSTEM"}))
                        .into_response(),
                    "boom" => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    "silent" => StatusCode::OK.into_response(),
                    a => axum::Json(serde_json::json!({"suspended": false, "serveAppCode": a, "serveClientCode": q(&m, "urlClientCode")}))
                        .into_response(),
                }
            }),
        )
        .route(
            "/api/security/clients/internal/getClientNAppCodeNType",
            get(|Query(m): Query<HashMap<String, String>>| async move {
                match q(&m, "host").as_str() {
                    "app.example" => axum::Json(serde_json::json!(["SYSTEM", APP, "LIVE"])).into_response(),
                    "error.example" => (StatusCode::BAD_GATEWAY, axum::Json(serde_json::json!({"message": "broken"}))).into_response(),
                    "text.example" => (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response(),
                    "empty.example" => StatusCode::OK.into_response(),
                    _ => axum::Json(serde_json::json!(["SYSTEM", "nothing", "LIVE"])).into_response(),
                }
            }),
        )
        .route(
            "/api/security/ssl/token/{token}",
            get(|Path(t): Path<String>| async move {
                if t == "known" {
                    "proof".into_response()
                } else {
                    StatusCode::OK.into_response()
                }
            }),
        )
        .route(
            "/api/security/authenticateWithOneTimeToken/{token}",
            get(move |Path(t): Path<String>, h: HeaderMap| {
                let calls = calls.clone();
                async move {
                    let hv = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
                    calls.push(format!("OTT {t} ip={} host={} cc={} app={}", hv("x-real-ip"), hv("x-forwarded-host"), hv("clientcode"), hv("appcode")));
                    match t.as_str() {
                        "good" => axum::Json(serde_json::json!({"accessToken": "tok'en", "accessTokenExpiryAt": 1792038531})).into_response(),
                        "odd" => axum::Json(serde_json::json!({"accessTokenExpiryAt": "later"})).into_response(),
                        "empty" => StatusCode::OK.into_response(),
                        _ => (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({"message": "User credentials mismatch"}))).into_response(),
                    }
                }
            }),
        )
        .route(
            "/api/security/clients/internal/getClientByCode",
            get(|Query(m): Query<HashMap<String, String>>| async move {
                match q(&m, "clientCode").as_str() {
                    "NYC" => axum::Json(serde_json::json!({"code": "NYC", "timeZone": "America/New_York"})).into_response(),
                    "GONE" => StatusCode::OK.into_response(),
                    "FAILS" => (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({"message": "no client"}))).into_response(),
                    c => axum::Json(serde_json::json!({"code": c})).into_response(),
                }
            }),
        )
        .route(
            "/api/security/applications/internal/hasWriteAccess",
            get(|Query(m): Query<HashMap<String, String>>| async move {
                match q(&m, "clientCode").as_str() {
                    "NOWRITE" => "false".into_response(),
                    "BROKEN" => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    _ => "true".into_response(),
                }
            }),
        )
        .route(
            "/api/security/clients/internal/doesClientManageClientCode",
            get(|Query(m): Query<HashMap<String, String>>| async move { (q(&m, "managingClientCode") == "MGR").to_string() }),
        )
}

/// The core service: `execute/{ns}/{name}` answers by the function name.
/// ` | ip=<X-Real-IP>` when the call carried one (ui-shell sends the caller's address on).
fn real_ip(h: &HeaderMap) -> String {
    h.get("x-real-ip").and_then(|v| v.to_str().ok()).map(|ip| format!(" | ip={ip}")).unwrap_or_default()
}

fn fake_core(calls: Arc<Calls>) -> Router {
    async fn execute(
        State(calls): State<Arc<Calls>>,
        Path((ns, name)): Path<(String, String)>,
        uri: axum::http::Uri,
        method: axum::http::Method,
        h: HeaderMap,
        body: Bytes,
    ) -> Response {
        let hv = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
        calls.push(format!(
            "{method} {ns}.{name}?{} | auth={} host={} port={} app={} cc={} draft={} debug={} ct={} | {}",
            uri.query().unwrap_or(""),
            hv("authorization"),
            hv("x-forwarded-host"),
            hv("x-forwarded-port"),
            hv("appcode"),
            hv("clientcode"),
            hv("x-draft"),
            hv("x-debug"),
            hv("content-type"),
            String::from_utf8_lossy(&body)
        ) + &real_ip(&h));
        match name.as_str() {
            "echo" => {
                let arg = if body.is_empty() { serde_json::json!(uri.query().unwrap_or("")) } else { serde_json::from_slice(&body).unwrap() };
                axum::Json(serde_json::json!([{"name": "output", "result": {"result": {"arg": arg, "n": 1.5}}}])).into_response()
            }
            "empty" => StatusCode::OK.into_response(),
            "blank" => "   ".into_response(),
            "conflict" => axum::Json(serde_json::json!([{"name": "error", "result": {"status": 409, "body": "conflict"}}])).into_response(),
            "nothing" => axum::Json(serde_json::json!([{"name": "other"}])).into_response(),
            "missing" => (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({"message": "Function with id x not found"}))).into_response(),
            "nomessage" => (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"code": 1}))).into_response(),
            "numbermessage" => (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"message": 7}))).into_response(),
            "badjson" => (StatusCode::NOT_FOUND, [("content-type", "application/json")], "not json").into_response(),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response(),
        }
    }
    /// The internal webhook route: answers by the function name, from the arguments it got.
    async fn webhook(State(calls): State<Arc<Calls>>, Path((ns, name)): Path<(String, String)>, h: HeaderMap, body: Bytes) -> Response {
        let hv = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
        calls.push(format!(
            "WEBHOOK {ns}.{name} | auth={} host={} app={} cc={} draft={} | {}",
            hv("authorization"),
            hv("x-forwarded-host"),
            hv("appcode"),
            hv("clientcode"),
            hv("x-draft"),
            String::from_utf8_lossy(&body)
        ) + &real_ip(&h));
        let args: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let out = |result: serde_json::Value| axum::Json(serde_json::json!([{"name": "output", "result": result}])).into_response();
        match name.as_str() {
            "echo" => out(serde_json::json!({"args": args})),
            "challenge" => out(serde_json::json!({"body": args["query"]["hub.challenge"]})),
            "json" => out(serde_json::json!({"reply": {"status": 201, "headers": {"X-Call": "c1"}, "body": {"select": args["From"]}}})),
            "empty" => out(serde_json::json!({"status": 200})),
            "plain" => out(serde_json::json!({"ok": 1})),
            "badstatus" => out(serde_json::json!({"status": "abc"})),
            "refused" => axum::Json(serde_json::json!([{"name": "error", "result": {"status": 401, "body": "bad signature"}}])).into_response(),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response(),
        }
    }
    Router::new()
        .route("/api/core/function/execute/{ns}/{name}", get(execute).post(execute))
        .route("/api/core/function/internal/webhook/{ns}/{name}", post(webhook))
        .with_state(calls)
}

/// The CDN behind `ui.jsURL`.
fn fake_cdn() -> Router {
    Router::new().route(
        "/js/dist/{*path}",
        get(|Path(p): Path<String>| async move {
            match p.as_str() {
                "app.js" => "console.log('app')".into_response(),
                "a b.css" => "body{}".into_response(),
                "data.json" => "{}".into_response(),
                "page.html" => "<p>".into_response(),
                "font.woff2" => "bin".into_response(),
                "empty.js" => StatusCode::OK.into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }),
    )
}

/// The analytics engine: `POST /q` with the shared secret.
fn fake_engine(calls: Arc<Calls>) -> Router {
    Router::new().route(
        "/q",
        post(move |h: HeaderMap, body: Bytes| {
            let calls = calls.clone();
            async move {
                calls.push(format!("ENGINE {} | {}", h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("-"), String::from_utf8_lossy(&body)));
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                match v["widget"].as_str().unwrap_or("") {
                    "bad" => StatusCode::BAD_REQUEST.into_response(),
                    "empty" => StatusCode::OK.into_response(),
                    "garbage" => "not json".into_response(),
                    _ => axum::Json(serde_json::json!({"widget": v["widget"], "site": v["site"], "timezone": v["timezone"], "rows": [1.0, 2]}))
                        .into_response(),
                }
            }
        }),
    )
}

struct Shell {
    env: Env,
    router: Router,
    calls: Arc<Calls>,
    state: ShellState,
}

impl Shell {
    async fn call(&self, r: Req) -> common::Answer {
        use tower::ServiceExt;
        let mut b = axum::http::Request::builder().method(r.method).uri(&r.path);
        for (k, v) in &r.headers {
            b = b.header(k, v);
        }
        let req = b.body(r.body.map(axum::body::Body::from).unwrap_or_else(axum::body::Body::empty)).unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec();
        common::Answer { status, headers, body }
    }

    async fn done(self) {
        self.env.done().await;
    }
}

fn gw(path: &str) -> Req {
    get_req(path).header("X-Forwarded-Host", "testapp.example").header("X-Forwarded-Port", "443")
}

async fn shell_with(redis: Option<redis::Client>, prefix_channel: Option<(&str, &str)>, tweak: impl FnOnce(&mut ShellConfig)) -> Option<Shell> {
    let calls = Arc::new(Calls::default());
    let env = common::env_with(security_extra(calls.clone())).await?;
    let core = common::serve(fake_core(calls.clone())).await;
    let cdn = common::serve(fake_cdn()).await;
    let engine = common::serve(fake_engine(calls.clone())).await;
    let mut cfg = ShellConfig::default();
    cfg.shell.cdn_host_name = "cdn.example".into();
    cfg.shell.app_code_suffix = ".local".into();
    cfg.shell.js_url = format!("{cdn}/js/dist/");
    cfg.shell.analytics_ingestion_host = "https://engine.example".into();
    cfg.shell.analytics_engine_url = engine;
    cfg.shell.analytics_engine_secret = "s3cret".into();
    if let Some((_, channel)) = prefix_channel {
        cfg.shell.ssr_channel = channel.into();
        cfg.redis.eviction_channel = channel.into();
    }
    tweak(&mut cfg);
    let cache = match prefix_channel {
        Some((prefix, channel)) => {
            platform::cache::CacheService::new(prefix, channel, std::env::var("MODLIX__REDIS__URL").ok().as_deref()).unwrap()
        }
        None => env.state.inner().cache.clone(),
    };
    let ui_state = if prefix_channel.is_some() {
        let inner = env.state.inner();
        ui::state::AppState::new(ui::state::Inner {
            store: inner.store.clone(),
            security: inner.security.clone(),
            properties: cache.family(),
            fillers: cache.family(),
            app_status: cache.family(),
            app_dependencies: cache.family(),
            cache: cache.clone(),
            config: inner.config.clone(),
        })
    } else {
        env.state.clone()
    };
    // Counted in memory: these tests need no Redis.
    let counter: Arc<dyn platform::ratelimit::WindowCounter> = Arc::new(platform::ratelimit::MemoryCounter::default());
    let ratelimit = platform::ratelimit::RateLimiter::new(&cfg.ratelimit, Some(counter));
    let state = ShellState::new(ShellInner {
        ui: ui_state,
        cfg,
        http: reqwest::Client::new(),
        core: Upstream::fixed(&[&core]),
        index: cache.family(),
        js: cache.family(),
        patterns: cache.family(),
        analytics: cache.family(),
        aeo: cache.family(),
        entrypoints: vec!["app.js".into()],
        redis,
        ratelimit,
    });
    Some(Shell { router: router(state.clone()), env, calls, state })
}

async fn shell() -> Option<Shell> {
    shell_with(None, None, |_| {}).await
}

async fn seed(s: &Shell) {
    s.env
        .insert(
            "application",
            doc! {"name": APP, "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32,
            "properties": {"title": "Test App", "manifest": {"name": "m"},
                "analytics": {"enabled": true},
                "csp": {"defaultSrc": "'self'"}, "cspReport": {"imgSrc": "*"}}},
        )
        .await;
    s.env
        .insert("application", doc! {"name": "owned", "appCode": "owned", "clientCode": "SYSTEM", "version": 1_i32,
            "properties": {"title": "Owned", "analytics": {"enabled": true, "collectAt": "owner"}}})
        .await;
    s.env
        .insert("application", doc! {"name": "plain", "appCode": "plain", "clientCode": "SYSTEM", "version": 1_i32, "properties": {"title": "Plain"}})
        .await;
    s.env
        .insert("application", doc! {"name": "badorder", "appCode": "badorder", "clientCode": "SYSTEM", "version": 1_i32,
            "properties": {"links": {"a": {"order": "x", "href": "/a"}, "b": {"href": "/b"}}}})
        .await;
    let fx = |name: &str| {
        doc! {"uriType": "KIRUN_FUNCTION", "kiRunFxDefinition": {"namespace": "ns", "name": name,
            "pathParamMapping": {"code": "code"}, "queryParamMapping": {"q": "query"},
            "headersMapping": {"X-Forwarded-Host": "host"}, "outputEventName": "output",
            "outputEventParamName": "result.result", "errorEventName": "error"}}
    };
    for (name, path_string, defs, extra) in [
        ("/api/route/**", "/api/route/{code}", doc! {"GET": fx("echo"), "POST": fx("echo"), "PUT": fx("conflict"), "PATCH": fx("nothing")}, doc! {}),
        ("/api/raw/*", "/api/raw/{code}", doc! {"GET": {"uriType": "KIRUN_FUNCTION", "kiRunFxDefinition": {"namespace": "ns", "name": "echo"}},
            "POST": {"uriType": "KIRUN_FUNCTION", "kiRunFxDefinition": {"namespace": "ns", "name": "echo"}}}, doc! {}),
        ("/api/redirect", "/api/redirect", doc! {"GET": {"uriType": "REDIRECTION", "redirectionDefinition": {"targetUrl": "https://x/"}},
            "POST": {"uriType": "REDIRECTION"}}, doc! {}),
        ("/api/typeless", "/api/typeless", doc! {"GET": {"kiRunFxDefinition": {"namespace": "ns", "name": "echo"}}}, doc! {}),
        ("/api/nofx", "/api/nofx", doc! {"GET": {"uriType": "KIRUN_FUNCTION"}}, doc! {}),
        ("/api/secret", "/api/secret", doc! {"GET": fx("echo")}, doc! {"permission": "Authorities.ROLE_Owner"}),
        ("/api/unpublished", "/api/unpublished", doc! {"GET": fx("echo")}, doc! {"published": false}),
    ] {
        let mut d = doc! {"name": name, "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32, "pathString": path_string, "pathDefinitions": defs};
        d.extend(extra);
        s.env.insert("uri_path", d).await;
    }
    // Webhook routes (Rust only): the permission does not stop a provider.
    for (name, output, param) in [
        ("echo", None, None),
        ("challenge", Some("output"), None),
        ("json", Some("output"), Some("result.reply")),
        ("empty", Some("output"), None),
        ("plain", Some("output"), None),
        ("badstatus", Some("output"), None),
        ("refused", Some("output"), None),
        ("crash", Some("output"), None),
    ] {
        let mut fx = doc! {"namespace": "hooks", "name": name, "errorEventName": "error",
            "queryParamMapping": {"mapped": "mappedArg"}};
        if let Some(o) = output {
            fx.insert("outputEventName", o);
        }
        if let Some(p) = param {
            fx.insert("outputEventParamName", p);
        }
        let def = doc! {"uriType": "KIRUN_FUNCTION", "kiRunFxDefinition": fx};
        s.env
            .insert(
                "uri_path",
                doc! {"name": format!("/api/hook/{name}"), "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32,
                "pathString": format!("/api/hook/{name}"), "webhook": true, "permission": "Authorities.ROLE_Owner",
                "pathDefinitions": {"GET": def.clone(), "POST": def}},
            )
            .await;
    }
    // Address lists (Rust only), per method: a webhook route that takes POSTs from one network,
    // and an ordinary route that refuses another.
    let hook = doc! {"uriType": "KIRUN_FUNCTION", "kiRunFxDefinition": {"namespace": "hooks", "name": "echo"}};
    let mut guarded_post = hook.clone();
    guarded_post.insert("whitelist", vec!["203.0.113.0/24", "2001:db8::/32", "not an address"]);
    guarded_post.insert("blacklist", "203.0.113.66");
    s.env
        .insert(
            "uri_path",
            doc! {"name": "/api/hook/guarded", "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32,
            "pathString": "/api/hook/guarded", "webhook": true, "pathDefinitions": {"GET": hook, "POST": guarded_post}},
        )
        .await;
    s.env
        .insert(
            "uri_path",
            doc! {"name": "/api/guarded", "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32, "pathString": "/api/guarded",
            "pathDefinitions": {"GET": {"uriType": "KIRUN_FUNCTION", "kiRunFxDefinition": {"namespace": "ns", "name": "echo"},
                "blacklist": ["10.0.0.0/8", ""]}}},
        )
        .await;
    for name in ["empty", "blank", "missing", "nomessage", "numbermessage", "badjson", "crash"] {
        s.env
            .insert(
                "uri_path",
                doc! {"name": format!("/api/fn/{name}"), "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32,
                "pathString": "/api/fn/x", "pathDefinitions": {"GET": {"uriType": "KIRUN_FUNCTION",
                "kiRunFxDefinition": {"namespace": "ns", "name": name, "outputEventName": "output"}},
                "POST": {"uriType": "KIRUN_FUNCTION", "kiRunFxDefinition": {"namespace": "ns", "name": name, "outputEventName": "output"}}}},
            )
            .await;
    }
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn index_pages_behind_the_hosting_gate() {
    let Some(s) = shell().await else { return };
    seed(&s).await;
    let a = s.call(gw("/")).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(a.header("content-type").as_deref(), Some("text/html"));
    assert_eq!(a.header("cache-control").as_deref(), Some("max-age=604800, must-revalidate"));
    assert_eq!(a.headers.get_all("x-frame-options").iter().count(), 2);
    assert_eq!(a.header("content-security-policy").as_deref(), Some("default-src 'self' cdn.example;"));
    assert_eq!(a.header("content-security-policy-report-only").as_deref(), Some("img-src * cdn.example;"));
    let html = a.text();
    assert!(html.contains("<title>Test App</title>"));
    assert!(html.contains("<link rel=\"manifest\" href=\"api/manifest/manifest.json\" />"), "the app's manifest is linked");
    assert!(html.contains("data-autocapture"), "analytics beacon");
    assert!(html.ends_with("<script src=\"https://cdn.example/js/dist/app.js\"></script></body></html>"));
    let tag = a.etag();
    assert!(tag.starts_with("W/\""));
    let nm = s.call(gw("/some/page").etag(&tag)).await;
    assert_eq!(nm.status, StatusCode::NOT_MODIFIED);
    assert_eq!(nm.header("cache-control").as_deref(), Some("max-age=604800, must-revalidate"));

    // The draft surface is its own cache entry and marks the document.
    let d = s.call(gw("/").draft()).await;
    assert!(d.text().starts_with("<!DOCTYPE html><html lang=\"en\" data-draft=\"true\">"));
    // A suspended app serves the configured one; a gate that fails or says nothing serves what
    // was asked for.
    let sus = s.call(gw("/").app("suspended")).await;
    assert!(sus.text().contains("<title>Test App</title>"));
    for app in ["boom", "silent", "plain"] {
        let p = s.call(gw("/").app(app)).await;
        assert_eq!(p.status, StatusCode::OK);
        let want = if app == "plain" { "<title>Plain</title>" } else { "<title>Error</title>" };
        assert!(p.text().contains(want), "{app}: {}", &p.text()[..200]);
    }
    let bad = s.call(gw("/").app("badorder")).await;
    assert_eq!(bad.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(bad.obj()["debugMessage"], common::s("For input string: \"x\""));
    // The gateway's headers are required, in order.
    for (missing, name) in [("X-Forwarded-Host", "X-Forwarded-Host"), ("X-Forwarded-Port", "X-Forwarded-Port"), ("appCode", "appCode"), ("clientCode", "clientCode")] {
        let r = s.call(gw("/").no_header(missing)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.obj()["debugMessage"], common::s(&format!("400 BAD_REQUEST \"Required header '{name}' is not present.\"")));
    }
    // A refused token is refused before anything else.
    assert_eq!(s.call(gw("/").header("Authorization", "refuse")).await.status, StatusCode::UNAUTHORIZED);
    // An unknown method is Spring's 405 (behind the firewall only the seven reach here).
    let r = s.call(gw("/").method("OPTIONS")).await;
    assert_eq!(r.header("allow").as_deref(), Some("DELETE,POST,GET,PUT,PATCH,HEAD,OPTIONS"));
    s.done().await;
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn manifest_api_docs_js_and_acme() {
    let Some(s) = shell().await else { return };
    seed(&s).await;
    for path in ["/manifest/manifest.json", "/api/manifest/manifest.json"] {
        let m = s.call(gw(path)).await;
        assert_eq!(m.status, StatusCode::OK);
        assert_eq!(m.header("content-type").as_deref(), Some("application/json;charset=UTF-8"));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&m.text()).unwrap(), serde_json::json!({"name": "m"}), "{path}");
    }
    assert_eq!(s.call(gw("/manifest/manifest.json").app("nosuchapp")).await.status, StatusCode::OK);
    assert_eq!(s.call(gw("/manifest/manifest.json").no_header("clientCode")).await.status, StatusCode::BAD_REQUEST);
    let d = s.call(gw("/apiDocs")).await;
    assert_eq!(d.text(), "Coming soon...");
    assert_eq!(d.header("etag").as_deref(), Some("W/\"20c0cfafdfe0b514bedd6af52e0231f\""));
    assert_eq!(d.header("content-type").as_deref(), Some("text/html;charset=UTF-8"));
    assert_eq!(s.call(gw("/apiDocs").no_header("appCode")).await.status, StatusCode::BAD_REQUEST);

    for (file, ct) in [
        ("app.js", "text/javascript"),
        ("a%20b.css", "text/css"),
        ("data.json", "application/json"),
        ("page.html", "text/html"),
        ("font.woff2", "application/octet-stream"),
    ] {
        let r = s.call(get_req(&format!("/js/dist/{file}"))).await;
        assert_eq!(r.status, StatusCode::OK, "{file}");
        assert_eq!(r.header("content-type").as_deref(), Some(ct), "{file}");
        let again = s.call(get_req(&format!("/js/dist/{file}")).etag(&r.etag())).await;
        assert_eq!(again.status, StatusCode::NOT_MODIFIED);
    }
    let e = s.call(get_req("/js/dist/empty.js")).await;
    assert_eq!(e.header("content-type").as_deref(), Some("text/plain;charset=UTF-8"));
    assert_eq!(e.header("etag").as_deref(), Some("W/\"d41d8cd98f00b204e9800998ecf8427e\""));
    let missing = s.call(get_req("/js/dist/missing.js")).await;
    assert_eq!(missing.status, StatusCode::INTERNAL_SERVER_ERROR);
    let dm = missing.obj()["debugMessage"].java_to_string();
    assert!(dm.starts_with("404 Not Found from GET http://127.0.0.1:") && dm.ends_with("/js/dist/missing.js"), "{dm}");

    for path in ["acme-challenge", "pki-validation", "cf-custom-hostname-challenge"] {
        assert_eq!(s.call(get_req(&format!("/.well-known/{path}/known"))).await.text(), "proof", "{path}");
    }
    let unknown = s.call(get_req("/.well-known/acme-challenge/other")).await;
    assert_eq!(unknown.status, StatusCode::OK);
    assert!(unknown.body.is_empty() && unknown.header("content-type").is_none());
    s.done().await;

    // No jsURL: an empty answer.
    let Some(s) = shell_with(None, None, |c| c.shell.js_url = String::new()).await else { return };
    let r = s.call(get_req("/js/dist/app.js")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.is_empty());
    // The CDN not answering at all.
    s.done().await;
    let Some(s) = shell_with(None, None, |c| c.shell.js_url = "http://127.0.0.1:1/js/dist/".into()).await else { return };
    assert_eq!(s.call(get_req("/js/dist/app.js")).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    s.done().await;
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn sso_bounce_logout_and_one_time_tokens() {
    let Some(s) = shell().await else { return };
    let r = s.call(get_req("/hassso")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.obj()["debugMessage"], common::s("400 BAD_REQUEST \"Required query parameter 'targetAppCode' is not present.\""));
    let ok = s.call(get_req("/hassso?targetAppCode=testapp&targetClientCode=SYSTEM&returnUrl=https%3A%2F%2Fapp.example%2Fx")).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.header("content-security-policy").as_deref(), Some("frame-ancestors *"));
    assert_eq!(ok.header("cache-control").as_deref(), Some("no-store"));
    assert_eq!(ok.header("x-frame-options").as_deref(), Some("DENY"));
    assert!(ok.text().contains("var back='https://app.example/x';var targetAppCode='testapp';var targetClientCode='SYSTEM';"));
    // PLAT-1779: the one-time token asks for rememberMe, so a Remember me session stays one.
    assert!(ok.text().contains("authMode:'COOKIE',rememberMe:true"));
    let out = s.call(get_req("/hassso?targetAppCode=testapp&mode=logout&returnUrl=https://app.example:8443/")).await;
    assert!(out.text().contains("window.location.replace('https://app.example:8443/');"));
    for (query, status) in [
        ("targetAppCode=&returnUrl=https://app.example/", StatusCode::BAD_REQUEST),
        ("targetAppCode=testapp&returnUrl=ftp://app.example/", StatusCode::BAD_REQUEST),
        ("targetAppCode=other&returnUrl=https://app.example/", StatusCode::NOT_FOUND),
        ("targetAppCode=testapp&returnUrl=https://empty.example/", StatusCode::NOT_FOUND),
        ("targetAppCode=testapp&returnUrl=https://error.example/", StatusCode::BAD_GATEWAY),
        ("targetAppCode=testapp&returnUrl=https://text.example/", StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        assert_eq!(s.call(get_req(&format!("/hassso?{query}"))).await.status, status, "{query}");
    }

    let sso = s.call(get_req("/sso/good?redirectUrl=https%3A%2F%2Fapp.example%2Fhome").header("X-Real-IP", "10.0.0.9").header("X-Forwarded-Host", "testapp.example")).await;
    assert_eq!(sso.status, StatusCode::OK);
    assert_eq!(
        sso.text(),
        "<html><head><title>SSO</title><script>window.localStorage.setItem('AuthToken', '\"tok\\'en\"');window.localStorage.setItem('AuthTokenExpiry', '1792038531');window.location.href = 'https://app.example/home';</script></head><body></body></html>"
    );
    assert_eq!(sso.header("content-security-policy").as_deref(), Some("frame-ancestors *"));
    assert!(sso.header("cache-control").unwrap().starts_with("no-cache"), "no Cache-Control of its own");
    assert_eq!(s.calls.last(), "OTT good ip=10.0.0.9 host=testapp.example cc=SYSTEM app=testapp");
    for (redirect, want) in [
        ("", "'/'"),
        ("redirectUrl=", "'/'"),
        ("redirectUrl=%2Fdeals", "'/deals'"),
        ("redirectUrl=%2F%2Fevil.example", "'/'"),
        ("redirectUrl=https%3A%2F%2Fother.example%2F", "'/'"),
        ("redirectUrl=https%3A%2F%2Fempty.example%2F", "'/'"),
        ("redirectUrl=javascript%3Aalert(1)", "'/'"),
    ] {
        let r = s.call(get_req(&format!("/sso/good?{redirect}"))).await;
        assert!(r.text().contains(&format!("window.location.href = {want};")), "{redirect}: {}", r.text());
    }
    // The request's own host when no proxy names one.
    let own = s.call(get_req("/sso/good?redirectUrl=http%3A%2F%2Fmine.example%3A8080%2Fp").header("Host", "mine.example:8080")).await;
    assert!(own.text().contains("window.location.href = 'http://mine.example:8080/p';"));
    let odd = s.call(get_req("/sso/odd")).await;
    assert!(odd.text().contains("'\"null\"'") && odd.text().contains("'AuthTokenExpiry', '0'"));
    let empty = s.call(get_req("/sso/empty")).await;
    assert_eq!(empty.status, StatusCode::OK);
    assert!(empty.body.is_empty());
    let bad = s.call(get_req("/sso/bad")).await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
    assert_eq!(bad.obj()["message"], common::s("User credentials mismatch"));
    let lookup_fails = s.call(get_req("/sso/good?redirectUrl=https%3A%2F%2Ferror.example%2F")).await;
    assert_eq!(lookup_fails.status, StatusCode::BAD_GATEWAY);
    s.done().await;
}

fn calls_matching(s: &Shell, prefix: &str) -> Vec<String> {
    s.calls.all().into_iter().filter(|c| c.starts_with(prefix)).collect()
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn uri_path_routes_run_kirun_functions_on_core() {
    let Some(s) = shell().await else { return };
    seed(&s).await;
    // GET: mapped path variable, query parameter and header; the output parameter picked.
    let r = s.call(gw("/api/route/P%201?q=a%2Bb&z=1").header("Authorization", "user SYSTEM Authorities.Logged_IN").header("x-debug", "dbg")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.header("content-type").as_deref(), Some("text/plain;charset=UTF-8"));
    assert_eq!(r.text(), r#"{"arg":"query=a%2Bb&code=P%201&host=testapp.example","n":1.5}"#);
    assert_eq!(
        s.calls.last(),
        "GET ns.echo?query=a%2Bb&code=P%201&host=testapp.example | auth=user SYSTEM Authorities.Logged_IN host=testapp.example port=443 app=testapp cc=SYSTEM draft=- debug=dbg ct=- | "
    );
    // POST: the body with the mapped values over it.
    let p = s.call(gw("/api/route/P1?q=x").method("POST").header("Content-Type", "application/json").body(r#"{"code":"body","n":1.50}"#).draft()).await;
    assert_eq!(p.status, StatusCode::OK, "{}", p.text());
    assert_eq!(p.header("content-type").as_deref(), Some("application/json;charset=UTF-8"));
    assert_eq!(p.text(), r#"{"arg":{"code":"P1","n":1.5,"query":"x","host":"testapp.example"},"n":1.5}"#);
    assert!(s.calls.last().ends_with(r#"draft=true debug=- ct=application/json | {"code":"P1","n":1.50,"query":"x","host":"testapp.example"}"#), "{}", s.calls.last());
    // No mapping: every query parameter, path variable and header goes along.
    let raw = s.call(gw("/api/raw/R1?a=1&a=2&e=")).await;
    assert!(raw.text().starts_with(r#"[{"name":"output""#), "no output event named: the raw answer");
    let sent = s.calls.last();
    assert!(sent.starts_with("GET ns.echo?a=1&a=2&e=&code=R1&appCode=testapp&clientCode=SYSTEM&X-Forwarded-Host=testapp.example&X-Forwarded-Port=443"), "{sent}");
    let raw_post = s.call(gw("/api/raw/R1").method("PUT").header("Content-Type", "application/json").body("{}")).await;
    assert_eq!(raw_post.status, StatusCode::INTERNAL_SERVER_ERROR, "no PUT definition: {}", raw_post.text());
    assert_eq!(raw_post.obj()["debugMessage"], common::s("value"));
    let no_value = s.call(gw("/api/raw/R1?flag")).await;
    assert_eq!(no_value.obj()["debugMessage"], common::s("Cannot invoke \"Object.toString()\" because \"element\" is null"));
    // Error events, no event, empty and blank answers.
    let c = s.call(gw("/api/route/x").method("PUT").header("Content-Type", "application/json").body("{}")).await;
    assert_eq!((c.status, c.text()), (StatusCode::CONFLICT, "conflict".to_string()));
    let n = s.call(gw("/api/route/x").method("PATCH").header("Content-Type", "application/json").body("{}")).await;
    assert_eq!(n.status, StatusCode::BAD_REQUEST, "no event: a bare 400");
    assert!(n.body.is_empty());
    let page = s.call(gw("/api/fn/empty")).await;
    assert!(page.text().contains("<title>Test App</title>"), "an empty answer serves the page");
    assert_eq!(s.call(gw("/api/fn/empty").method("POST").body("{}")).await.status, StatusCode::BAD_REQUEST);
    let blank = s.call(gw("/api/fn/blank")).await;
    assert_eq!((blank.status, blank.text()), (StatusCode::OK, String::new()));
    // Core's refusals: JSON relayed, anything else the generic 500.
    let missing = s.call(gw("/api/fn/missing")).await;
    assert_eq!((missing.status, missing.obj()["message"].clone()), (StatusCode::NOT_FOUND, common::s("Function with id x not found")));
    assert_eq!(s.call(gw("/api/fn/nomessage")).await.obj()["message"], common::s(""));
    assert_eq!(s.call(gw("/api/fn/numbermessage")).await.obj()["message"], common::s("7"));
    for f in ["badjson", "crash"] {
        let r = s.call(gw(&format!("/api/fn/{f}"))).await;
        assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{f}");
        assert!(r.obj()["debugMessage"].java_to_string().contains("IFeignCoreService#executeWith"), "{f}");
    }
    // Redirections answer nothing (GET serves the page, a body method a bare 400).
    assert!(s.call(gw("/api/redirect")).await.text().contains("<title>Test App</title>"));
    assert_eq!(s.call(gw("/api/redirect").method("POST").body("{}")).await.status, StatusCode::BAD_REQUEST);
    let typeless = s.call(gw("/api/typeless")).await;
    assert!(typeless.obj()["debugMessage"].java_to_string().contains("getUriType()"));
    assert_eq!(s.call(gw("/api/nofx")).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    // The route's permission.
    let secret = s.call(gw("/api/secret")).await;
    assert_eq!((secret.status, secret.coded()), (StatusCode::FORBIDDEN, ("UI.SIGN_IN_REQUIRED".into(), "Authorization Authorities.ROLE_Owner is required".into())));
    let not_held = s.call(gw("/api/secret").header("Authorization", "user SYSTEM Authorities.Logged_IN")).await;
    assert_eq!(not_held.coded().0, "UI.FORBIDDEN_EXECUTION");
    assert_eq!(not_held.obj()["message"], common::s("You can't use this address: your account does not have the Owner role."));
    // Past the permission, the mapped `code` the path does not have is Feign's null parameter.
    let held = s.call(gw("/api/secret").header("Authorization", "user SYSTEM Authorities.ROLE_Owner")).await;
    assert_eq!(held.obj()["debugMessage"], common::s("Cannot invoke \"Object.toString()\" because \"element\" is null"));
    // A never-published route is not a candidate.
    assert!(s.call(gw("/api/unpublished")).await.text().contains("<title>"));
    // Bodies.
    let body_cases: [(Option<&str>, Option<&str>, StatusCode, &str); 5] = [
        (None, None, StatusCode::BAD_REQUEST, "400 BAD_REQUEST \"No request body\""),
        (Some("multipart/form-data"), Some("a=b"), StatusCode::BAD_REQUEST, "400 BAD_REQUEST \"Failed to read HTTP message: the multipart boundary is missing\""),
        (Some("application/json"), Some("[1]"), StatusCode::INTERNAL_SERVER_ERROR, "Expected a com.google.gson.JsonObject but was com.google.gson.JsonArray; at path $"),
        (Some("application/json"), Some("null"), StatusCode::INTERNAL_SERVER_ERROR, "Expected a com.google.gson.JsonObject but was com.google.gson.JsonNull; at path $"),
        (None, Some("x"), StatusCode::INTERNAL_SERVER_ERROR, "Expected a com.google.gson.JsonObject but was com.google.gson.JsonPrimitive; at path $"),
    ];
    for (ct, body, status, debug) in body_cases {
        let mut r = gw("/api/route/x").method("POST");
        if let Some(ct) = ct {
            r = r.header("Content-Type", ct);
        }
        if let Some(b) = body {
            r = r.body(b);
        }
        let a = s.call(r).await;
        assert_eq!(a.status, status, "{body:?}");
        assert_eq!(a.obj()["debugMessage"], common::s(debug));
    }
    // A form, multipart text fields and text are read too (Java answered 415 and 500).
    let form = s.call(gw("/api/route/F1").method("POST").header("Content-Type", "application/x-www-form-urlencoded").body("a=1&a=2&b=x+y")).await;
    assert_eq!(form.status, StatusCode::OK, "{}", form.text());
    assert_eq!(form.text(), r#"{"arg":{"a":["1","2"],"b":"x y","code":"F1","host":"testapp.example"},"n":1.5}"#);
    let text = s.call(gw("/api/route/T1").method("POST").header("Content-Type", "text/plain").body("x")).await;
    assert_eq!(text.text(), r#"{"arg":{"body":"x","code":"T1","host":"testapp.example"},"n":1.5}"#);
    let multipart = s
        .call(
            gw("/api/route/M1")
                .method("POST")
                .header("Content-Type", "multipart/form-data; boundary=B")
                .body("--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--B--\r\n"),
        )
        .await;
    assert_eq!(multipart.text(), r#"{"arg":{"k":"v","code":"M1","host":"testapp.example"},"n":1.5}"#);
    let blank_body = s.call(gw("/api/route/x").method("DELETE").body("  ")).await;
    assert_eq!(blank_body.status, StatusCode::INTERNAL_SERVER_ERROR, "no DELETE definition");
    // A signed-in caller's routes are looked up in its own client.
    s.env.chain("OTHER", &["SYSTEM", "OTHER"]);
    let other = s.call(gw("/api/route/x?q=1").header("Authorization", "user OTHER Authorities.Logged_IN")).await;
    assert_eq!(other.status, StatusCode::OK);
    assert!(s.calls.last().contains("cc=OTHER"));
    // Missing headers come before the body.
    let h = s.call(gw("/api/route/x").method("POST").no_header("X-Forwarded-Port").body("x")).await;
    assert_eq!(h.obj()["debugMessage"], common::s("400 BAD_REQUEST \"Required header 'X-Forwarded-Port' is not present.\""));
    s.done().await;

    // The core service down.
    let Some(s) = shell().await else { return };
    seed(&s).await;
    let state_down = ShellState::new(ShellInner {
        ui: s.state.inner().ui.clone(),
        cfg: s.state.inner().cfg.clone(),
        http: reqwest::Client::new(),
        core: Upstream::fixed(&["http://127.0.0.1:1"]),
        index: s.state.inner().index.clone(),
        js: s.state.inner().js.clone(),
        patterns: s.state.inner().patterns.clone(),
        analytics: s.state.inner().analytics.clone(),
        aeo: s.state.inner().aeo.clone(),
        entrypoints: vec![],
        redis: None,
        ratelimit: s.state.inner().ratelimit.clone(),
    });
    let down = Shell { router: router(state_down.clone()), env: s.env, calls: s.calls, state: state_down };
    assert_eq!(down.call(gw("/api/route/x?q=1")).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    down.done().await;
}

fn webhook_args(answer: &common::Answer) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&answer.body).unwrap_or(serde_json::Value::Null);
    v[0]["result"]["args"].clone()
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn webhook_routes_run_as_the_url_client() {
    let Some(s) = shell().await else { return };
    seed(&s).await;
    // A form from a provider: anonymous though the route names a permission; the URL's client,
    // no Authorization passed on, the request as it came next to the parsed body.
    let form = "From=%2B9198&tag=a&tag=b&rawBody=spoofed";
    let r = s
        .call(gw("/api/hook/echo?mapped=m1&k=1&k=2").method("POST").header("Content-Type", "application/x-www-form-urlencoded").header("X-Exotel-Signature", "s1").body(form))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let args = webhook_args(&r);
    assert_eq!(args["From"], "+9198");
    assert_eq!(args["tag"], serde_json::json!(["a", "b"]));
    assert_eq!(args["rawBody"], form, "the raw body wins over a field of that name");
    assert_eq!(args["rawBodyEncoding"], "utf8");
    assert_eq!(args["headers"]["x-exotel-signature"], "s1");
    assert_eq!(args["headers"]["content-type"], "application/x-www-form-urlencoded");
    assert_eq!(args["query"], serde_json::json!({"mapped": "m1", "k": ["1", "2"]}));
    assert_eq!(args["mappedArg"], "m1");
    let call = calls_matching(&s, "WEBHOOK").pop().unwrap();
    assert!(call.starts_with("WEBHOOK hooks.echo | auth=- host=testapp.example app=testapp cc=SYSTEM draft=- | "), "{call}");

    // A tenant with no copy of its own is served the app owner's route, and its function runs
    // for the tenant.
    s.env.chain("TEN", &["SYSTEM", "TEN"]);
    let tenant = s.call(gw("/api/hook/echo").client("TEN").method("POST").body("{}")).await;
    assert_eq!(tenant.status, StatusCode::OK, "{}", tenant.text());
    assert!(calls_matching(&s, "WEBHOOK").pop().unwrap().contains("app=testapp cc=TEN"));
    // A signed-in caller (or a refused credential) still runs as the URL's client.
    s.env.chain("OTHER", &["SYSTEM", "OTHER"]);
    let signed = s.call(gw("/api/hook/echo").method("POST").header("Authorization", "user OTHER Authorities.Logged_IN").body("{}")).await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.text());
    assert!(calls_matching(&s, "WEBHOOK").pop().unwrap().contains("auth=- host=testapp.example app=testapp cc=SYSTEM"));
    let refused = s.call(gw("/api/hook/echo").method("POST").header("Authorization", "refuse").header("Content-Type", "application/json").body(r#"{"a":1}"#)).await;
    assert_eq!(refused.status, StatusCode::OK, "{}", refused.text());
    assert_eq!(webhook_args(&refused)["a"], 1);
    // Any other route still answers with the refusal, and so does no route.
    assert_eq!(s.call(gw("/api/route/x").method("POST").header("Authorization", "refuse").body("{}")).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(s.call(gw("/api/nothing/here").method("POST").header("Authorization", "refuse").body("{}")).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(s.call(gw("/api/route/x?q=1").header("Authorization", "refuse")).await.status, StatusCode::UNAUTHORIZED);
    let broken = s.call(gw("/api/hook/echo").method("POST").header("Authorization", "broken").body("{}")).await;
    assert_eq!(broken.status, StatusCode::OK, "a credential security can not read is left out too");

    // Bodies: JSON, text, XML, multipart, none, and one that does not read.
    let json = r#"{ "entry" : [ {"id":"1"} ],"object":"page" }"#;
    let j = webhook_args(&s.call(gw("/api/hook/echo").method("POST").header("Content-Type", "application/json").body(json)).await);
    assert_eq!((j["object"].clone(), j["rawBody"].clone()), (serde_json::json!("page"), serde_json::json!(json)));
    let t = webhook_args(&s.call(gw("/api/hook/echo").method("POST").header("Content-Type", "text/plain; charset=utf-8").body("hello  there")).await);
    assert_eq!((t["body"].clone(), t["rawBody"].clone()), (serde_json::json!("hello  there"), serde_json::json!("hello  there")));
    let x = webhook_args(&s.call(gw("/api/hook/echo").method("POST").header("Content-Type", "application/xml").body("<Call><Sid>1</Sid></Call>")).await);
    assert_eq!(x["body"], "<Call><Sid>1</Sid></Call>");
    let m = webhook_args(
        &s.call(
            gw("/api/hook/echo")
                .method("POST")
                .header("Content-Type", "multipart/form-data; boundary=B")
                .body("--B\r\nContent-Disposition: form-data; name=\"CallSid\"\r\n\r\nc9\r\n--B--\r\n"),
        )
        .await,
    );
    assert_eq!(m["CallSid"], "c9");
    let none = s.call(gw("/api/hook/echo").method("POST")).await;
    assert_eq!(none.status, StatusCode::OK, "a webhook may come without a body: {}", none.text());
    assert_eq!(webhook_args(&none)["rawBody"], "");
    let bad = webhook_args(&s.call(gw("/api/hook/echo").method("POST").header("Content-Type", "application/json").body("[1, 2")).await);
    assert_eq!((bad["rawBody"].clone(), bad.get("0").is_none()), (serde_json::json!("[1, 2"), true), "a body that does not read is still raw");

    // Replies the function sets.
    let challenge = s.call(gw("/api/hook/challenge?hub.mode=subscribe&hub.challenge=1158201444&hub.verify_token=t")).await;
    assert_eq!((challenge.status, challenge.text()), (StatusCode::OK, "1158201444".to_string()));
    assert_eq!(challenge.header("content-type").as_deref(), Some("text/plain;charset=UTF-8"));
    let j = s.call(gw("/api/hook/json").method("POST").header("Content-Type", "application/x-www-form-urlencoded").body("From=0981")).await;
    assert_eq!((j.status, j.text()), (StatusCode::CREATED, r#"{"select":"0981"}"#.to_string()));
    assert_eq!((j.header("content-type").as_deref(), j.header("x-call").as_deref()), (Some("application/json;charset=UTF-8"), Some("c1")));
    let empty = s.call(gw("/api/hook/empty").method("POST").body("x=1")).await;
    assert_eq!((empty.status, empty.body.len(), empty.header("content-type")), (StatusCode::OK, 0, None));
    let plain = s.call(gw("/api/hook/plain").method("POST").body("{}")).await;
    assert_eq!((plain.status, plain.text()), (StatusCode::OK, r#"{"ok":1}"#.to_string()), "no reply keys: the usual answer");
    let refused = s.call(gw("/api/hook/refused").method("POST").body("{}")).await;
    assert_eq!((refused.status, refused.text()), (StatusCode::UNAUTHORIZED, "bad signature".to_string()), "the error event as before");
    let badstatus = s.call(gw("/api/hook/badstatus").method("POST").body("{}")).await;
    assert_eq!((badstatus.status, badstatus.coded().0), (StatusCode::INTERNAL_SERVER_ERROR, "UI.WEBHOOK_REPLY_STATUS_INVALID".to_string()));
    let crash = s.call(gw("/api/hook/crash").method("POST").body("{}")).await;
    assert_eq!(crash.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(crash.obj()["debugMessage"].java_to_string().contains("IFeignCoreService#webhook"), "{}", crash.text());
    // Anonymous non-webhook routes are unchanged: the permission still stops them.
    assert_eq!(s.call(gw("/api/secret")).await.coded().0, "UI.SIGN_IN_REQUIRED");
    assert!(calls_matching(&s, "WEBHOOK").iter().all(|c| c.contains("auth=-")));
    s.done().await;
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn address_lists_guard_uri_path_routes() {
    let Some(s) = shell().await else { return };
    seed(&s).await;
    let post = |ip: Option<&str>| {
        let r = gw("/api/hook/guarded").method("POST").header("Content-Type", "application/json").body(r#"{"a":1}"#);
        match ip {
            Some(ip) => r.header("X-Real-IP", ip),
            None => r,
        }
    };
    let hooks = || calls_matching(&s, "WEBHOOK hooks.echo").len();

    // On the whitelist (IPv4 and IPv6): the function runs.
    for ip in ["203.0.113.5", "2001:db8::7"] {
        let ok = s.call(post(Some(ip))).await;
        assert_eq!(ok.status, StatusCode::OK, "{ip}: {}", ok.text());
        assert_eq!(webhook_args(&ok)["a"], 1);
    }
    let before = hooks();
    // On the blacklist, though inside the whitelist's range: refused before the function runs.
    let blocked = s.call(post(Some("203.0.113.66"))).await;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);
    assert_eq!(blocked.coded().0, "UI.URI_PATH_ADDRESS_BLOCKED");
    assert!(blocked.text().contains("203.0.113.66"), "{}", blocked.text());
    // Outside the whitelist, or with no address at all.
    let outside = s.call(post(Some("198.51.100.1"))).await;
    assert_eq!((outside.status, outside.coded().0), (StatusCode::FORBIDDEN, "UI.URI_PATH_ADDRESS_NOT_ALLOWED".to_string()));
    assert_eq!(s.call(post(None)).await.coded().0, "UI.URI_PATH_ADDRESS_NOT_ALLOWED");
    assert_eq!(hooks(), before, "no refused call reached core");
    // X-Real-IP is nginx's; without it, the gateway's own hop (the last X-Forwarded-For entry),
    // never what the caller wrote in front of it.
    let forwarded = s.call(post(None).header("X-Forwarded-For", "198.51.100.1, 203.0.113.9")).await;
    assert_eq!(forwarded.status, StatusCode::OK, "{}", forwarded.text());
    let spoofed = s.call(post(None).header("X-Forwarded-For", "203.0.113.9, 198.51.100.1")).await;
    assert_eq!(spoofed.status, StatusCode::FORBIDDEN);
    // Per method: GET has no lists.
    let get = s.call(gw("/api/hook/guarded?x=1").header("X-Real-IP", "198.51.100.1")).await;
    assert_eq!(get.status, StatusCode::OK, "{}", get.text());

    // Not only webhooks: an ordinary route's blacklist.
    let refused = s.call(gw("/api/guarded").header("X-Real-IP", "10.9.8.7")).await;
    assert_eq!((refused.status, refused.coded().0), (StatusCode::FORBIDDEN, "UI.URI_PATH_ADDRESS_BLOCKED".to_string()));
    let fine = s.call(gw("/api/guarded").header("X-Real-IP", "192.0.2.1")).await;
    assert_eq!(fine.status, StatusCode::OK, "{}", fine.text());
    assert!(calls_matching(&s, "GET ns.echo").len() == 1);
    s.done().await;
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn anonymous_runs_are_limited_per_address() {
    let Some(s) = shell_with(None, None, |c| c.ratelimit.anonymous_per_minute = 2).await else { return };
    seed(&s).await;
    let from = |path: &str, ip: &str| gw(path).header("X-Real-IP", ip);
    let runs = || calls_matching(&s, "GET ns.echo").len();

    // Two runs a minute from one address, the caller's address sent on to core as X-Real-IP.
    for _ in 0..2 {
        let ok = s.call(from("/api/guarded", "192.0.2.1")).await;
        assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    }
    assert!(s.calls.last().ends_with(" | ip=192.0.2.1"), "{}", s.calls.last());
    let before = runs();
    let limited = s.call(from("/api/guarded", "192.0.2.1")).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS, "{}", limited.text());
    let retry: u64 = limited.header("retry-after").unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry));
    assert_eq!(limited.coded().0, "CORE.TOO_MANY_REQUESTS");
    assert!(limited.text().contains(&format!("Try again in {retry} seconds")), "{}", limited.text());
    assert_eq!(runs(), before, "the refused call never reached core");

    // One budget per address across routes: a webhook route without a whitelist counts too.
    let hook = s.call(from("/api/hook/guarded?x=1", "192.0.2.1")).await;
    assert_eq!(hook.status, StatusCode::TOO_MANY_REQUESTS, "{}", hook.text());
    // Another address has its own.
    assert_eq!(s.call(from("/api/guarded", "192.0.2.2")).await.status, StatusCode::OK);
    // Signed in: never counted.
    let signed_in = s.call(from("/api/guarded", "192.0.2.1").user("SYSTEM", "Authorities.Logged_IN")).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text());
    // A whitelisted route (POST of /api/hook/guarded) is exempt.
    for _ in 0..4 {
        let r = gw("/api/hook/guarded").method("POST").header("Content-Type", "application/json").header("X-Real-IP", "203.0.113.5").body(r#"{"a":1}"#);
        let ok = s.call(r).await;
        assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    }
    assert!(s.calls.last().starts_with("WEBHOOK hooks.echo") && s.calls.last().ends_with(" | ip=203.0.113.5"), "{}", s.calls.last());
    s.done().await;
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn analytics_queries() {
    let Some(s) = shell().await else { return };
    seed(&s).await;
    let raw = |body: &str| gw("/api/ui/analytics/query").method("POST").header("Content-Type", "application/json").body(body);
    let q = |body: &str| raw(body).user("SYSTEM", "Authorities.Application_UPDATE");
    let anon = s.call(gw("/api/ui/analytics/query").method("POST").body("{}")).await;
    assert_eq!((anon.status, anon.coded()), (StatusCode::FORBIDDEN, ("UI.ANALYTICS_LOGIN_REQUIRED".into(), "Sign in to read this application's analytics.".into())));
    let ok = s.call(q(r#"{"widget":"topPages","site":"x_Y"}"#)).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(ok.header("content-type").as_deref(), Some("application/json"));
    assert_eq!(ok.text(), "{\n  \"widget\" : \"topPages\",\n  \"site\" : \"testapp_SYSTEM\",\n  \"timezone\" : \"Asia/Kolkata\",\n  \"rows\" : [ 1.0, 2 ]\n}");
    assert_eq!(s.calls.last(), r#"ENGINE Bearer s3cret | {"widget":"topPages","site":"testapp_SYSTEM","timezone":"Asia/Kolkata"}"#);
    // Cached: the engine is not asked again.
    let before = calls_matching(&s, "ENGINE").len();
    assert_eq!(s.call(q(r#"{"widget":"topPages","site":"x_Y"}"#)).await.status, StatusCode::OK);
    assert_eq!(calls_matching(&s, "ENGINE").len(), before);
    let zone = s.call(q(r#"{"widget":"z","timezone":"Europe/London"}"#)).await;
    assert!(zone.text().contains("Europe/London"));
    let bad_zone = s.call(q(r#"{"widget":"z","timezone":"Mars/Base"}"#)).await;
    assert_eq!((bad_zone.status, bad_zone.coded()), (StatusCode::BAD_REQUEST, ("UI.ANALYTICS_UNKNOWN_TIMEZONE".into(), "Mars/Base is not a known IANA time zone.".into())));
    assert_eq!(bad_zone.obj()["message"], common::s("Mars/Base is not a time zone we know."));
    let engine_refuses = s.call(q(r#"{"widget":"bad"}"#)).await;
    assert_eq!(engine_refuses.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(engine_refuses.obj()["debugMessage"].java_to_string().starts_with("400 Bad Request from POST http://127.0.0.1:"));
    let empty = s.call(q(r#"{"widget":"empty"}"#)).await;
    assert_eq!((empty.status, empty.body.len()), (StatusCode::OK, 0));
    assert_eq!(s.call(q(r#"{"widget":"garbage"}"#)).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    // The client's zone, and a client that cannot be read.
    for c in ["NYC", "GONE", "FAILS"] {
        s.env.chain(c, &["SYSTEM", c]);
    }
    let nyc = s.call(raw(r#"{"widget":"n"}"#).client("NYC").user("NYC", "Authorities.Application_UPDATE")).await;
    assert!(nyc.text().contains("America/New_York"), "{}", nyc.text());
    let gone = s.call(raw(r#"{"widget":"g"}"#).client("GONE").user("GONE", "Authorities.Application_UPDATE")).await;
    assert!(gone.text().contains("Asia/Kolkata"));
    let fails = s.call(raw(r#"{"widget":"f"}"#).client("FAILS").user("FAILS", "Authorities.Application_UPDATE")).await;
    assert_eq!(fails.status, StatusCode::NOT_FOUND);
    // An app that collects at its owner: the owner reads every client, or one it names; a client
    // reads its own.
    let asked = |c: &Arc<Calls>| c.last().split_once(" | ").unwrap().1.to_string();
    assert_eq!(s.call(q(r#"{"widget":"o1"}"#).app("owned")).await.status, StatusCode::OK);
    assert_eq!(asked(&s.calls), r#"{"widget":"o1","site":"owned_*","timezone":"Asia/Kolkata"}"#);
    assert_eq!(s.call(q(r#"{"widget":"o2","client":"NYC"}"#).app("owned")).await.status, StatusCode::OK);
    assert_eq!(asked(&s.calls), r#"{"widget":"o2","site":"owned_NYC","timezone":"Asia/Kolkata"}"#);
    assert_eq!(s.call(raw(r#"{"widget":"o3"}"#).app("owned").client("NYC").user("NYC", "Authorities.Application_UPDATE")).await.status, StatusCode::OK);
    assert_eq!(asked(&s.calls), r#"{"widget":"o3","site":"owned_NYC","timezone":"America/New_York"}"#);
    for r in [
        raw(r#"{"widget":"o4","client":"GONE"}"#).app("owned").client("NYC").user("NYC", "Authorities.Application_UPDATE"),
        q(r#"{"widget":"o5","client":"NYC"}"#),
        q(r#"{"widget":"o6","client":"*"}"#).app("owned"),
    ] {
        assert_eq!(s.call(r).await.coded().0, "UI.ANALYTICS_CLIENT_NOT_MANAGED");
    }
    // Refusals in order.
    assert_eq!(s.call(raw("{}").user("SYSTEM", "Authorities.Logged_IN")).await.coded().1, "You do not have write access to this application.");
    assert_eq!(s.call(raw("{}").user("NOWRITE", "Authorities.Application_UPDATE")).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.call(raw("{}").user("BROKEN", "Authorities.Application_UPDATE")).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        s.call(raw("{}").client("ELSE").user("OTHER", "Authorities.Application_UPDATE")).await.coded(),
        ("UI.ANALYTICS_CLIENT_NOT_MANAGED".to_string(), "Your client does not manage the requested client code.".to_string())
    );
    let not_enabled = s.call(q("{}").app("plain")).await;
    assert_eq!(not_enabled.coded(), ("UI.ANALYTICS_NOT_ENABLED".into(), "Analytics is not enabled for this application.".into()));
    let no_app = s.call(q("{}").app("nosuchapp")).await;
    assert_eq!((no_app.status, no_app.body.len()), (StatusCode::OK, 0), "Java's chain ends empty");
    // Bodies and headers.
    assert_eq!(s.call(gw("/api/ui/analytics/query").method("POST")).await.obj()["debugMessage"], common::s("400 BAD_REQUEST \"No request body\""));
    assert_eq!(s.call(q("[1]")).await.obj()["debugMessage"], common::s("400 BAD_REQUEST \"Failed to read HTTP message\""));
    assert_eq!(s.call(q("{}").no_header("clientCode")).await.status, StatusCode::BAD_REQUEST);
    // GET is the ** mapping.
    assert!(s.call(gw("/api/ui/analytics/query")).await.text().contains("<title>Test App</title>"));
    s.done().await;

    let Some(s) = shell_with(None, None, |c| c.shell.analytics_engine_secret = String::new()).await else { return };
    let r = s.call(gw("/api/ui/analytics/query").method("POST").body("{}").user("SYSTEM", "Authorities.Application_UPDATE")).await;
    assert_eq!((r.status, r.coded()), (StatusCode::SERVICE_UNAVAILABLE, ("UI.ANALYTICS_NOT_CONFIGURED".into(), "Analytics is not configured on this server.".into())));
    s.done().await;
    let Some(s) = shell_with(None, None, |c| c.shell.analytics_engine_url = "http://127.0.0.1:1".into()).await else { return };
    seed(&s).await;
    let r = s.call(gw("/api/ui/analytics/query").method("POST").body(r#"{"widget":"x"}"#).user("SYSTEM", "Authorities.Application_UPDATE")).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    s.done().await;
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn cache_endpoints_without_redis() {
    let Some(s) = shell().await else { return };
    seed(&s).await;
    s.call(gw("/")).await;
    s.call(gw("/")).await;
    let names = s.call(get_req("/api/ui/internal/cache")).await;
    assert_eq!(names.header("content-type").as_deref(), Some("application/json"));
    assert!(names.text().contains("\"ApplicationCache_testapp_indexNewCache_testapp\""), "{}", names.text());
    let stats = s.call(get_req("/api/ui/internal/cache/stats")).await;
    let st = stats.obj();
    let idx = st["ApplicationCache_testapp_indexNewCache_testapp"].as_object().unwrap().clone();
    assert!(idx["entries"].as_i64().unwrap() <= 1, "Moka counts entries lazily");
    assert_eq!(idx["hitCount"].as_i64(), Some(1));
    assert_eq!(idx["missCount"].as_i64(), Some(1));
    assert_eq!(idx["weightedBytes"].as_i64(), Some(-1));
    assert_eq!(idx["hitRate"], overridable::JValue::Float(0.5));
    let one = s.call(get_req("/api/ui/internal/cache/ApplicationCache_testapp_indexNewCache_testapp").method("DELETE")).await;
    assert_eq!(one.text(), "true");
    let stats_name = s.call(get_req("/api/ui/internal/cache/stats").method("DELETE")).await;
    assert_eq!(stats_name.text(), "true");
    let all = s.call(get_req("/api/ui/internal/cache").method("DELETE")).await;
    assert_eq!(all.text(), "false", "no Redis: the SSR invalidation could not be sent");
    assert_eq!(s.call(get_req("/api/ui/newdeployment")).await.status, StatusCode::BAD_REQUEST);
    // Signed in is not enough: a SYSTEM admin only (XCLIENT-AUDIT M4).
    let plain = s.call(get_req("/api/ui/newdeployment").user("SYSTEM", "Authorities.Logged_IN")).await;
    assert_eq!(plain.status, StatusCode::FORBIDDEN);
    let nd = s.call(get_req("/api/ui/newdeployment").user("SYSTEM", "Authorities.Logged_IN,Authorities.Application_UPDATE")).await;
    assert_eq!(nd.text(), "1");
    // Other methods are the ** mappings.
    assert!(s.call(gw("/api/ui/internal/cache/x")).await.text().contains("<title>"));
    assert_eq!(s.call(gw("/api/ui/internal/cache").method("POST").body("{}")).await.status, StatusCode::BAD_REQUEST);
    s.done().await;
}

#[tokio::test]
#[ignore = "needs the local MongoDB and Redis (MODLIX__MONGO__URI, MODLIX__REDIS__URL)"]
async fn cache_reset_publishes_on_redis() {
    let Ok(url) = std::env::var("MODLIX__REDIS__URL") else { return };
    let prefix = format!("rusttest{}", std::process::id());
    let channel = format!("rusttest:{}", std::process::id());
    let client = redis::Client::open(platform::cache::normalize_redis_url(&url).as_str()).unwrap();
    let Some(s) = shell_with(Some(client.clone()), Some((&prefix, &channel)), |_| {}).await else { return };
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let mut pubsub = client.get_async_pubsub().await.unwrap();
    pubsub.subscribe(&channel).await.unwrap();
    // Nothing under the prefix: Java's zip of an empty side answers no body.
    let empty = s.call(get_req("/api/ui/internal/cache").method("DELETE")).await;
    assert_eq!((empty.status, empty.body.len()), (StatusCode::OK, 0));
    let key = format!("{prefix}-parityCache");
    let _: () = redis::cmd("HSET").arg(&key).arg("k").arg("v").query_async(&mut conn).await.unwrap();
    let all = s.call(get_req("/api/ui/internal/cache").method("DELETE")).await;
    assert_eq!(all.text(), "true");
    let exists: i64 = redis::cmd("EXISTS").arg(&key).query_async(&mut conn).await.unwrap();
    assert_eq!(exists, 0);
    use futures::StreamExt;
    let mut stream = pubsub.on_message();
    let mut got = Vec::new();
    for _ in 0..3 {
        match tokio::time::timeout(std::time::Duration::from_secs(5), stream.next()).await {
            Ok(Some(m)) => got.push(m.get_payload::<String>().unwrap()),
            _ => break,
        }
    }
    assert!(got.contains(&format!("{key}:*")), "{got:?}");
    let ssr = got.iter().find(|m| m.contains("evictAll")).expect("the SSR message");
    assert!(ssr.starts_with("{\n  \"evictAll\" : true,\n  \"timestamp\" : "), "{ssr}");
    drop(stream);
    s.done().await;
}

#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn entry_points_from_a_file_the_cdn_or_the_fallback() {
    let dir = std::env::temp_dir().join(format!("ui-shell-it-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("asset-manifest.json");
    std::fs::write(&file, r#"{"entrypoints":{"index":["v.js","i.js"]}}"#).unwrap();
    let http = reqwest::Client::new();
    let mut cfg = ShellConfig::default();
    cfg.shell.asset_manifest_file = file.display().to_string();
    assert_eq!(ui::shell::server::load_entrypoints(&cfg, &http).await, vec!["v.js".to_string(), "i.js".to_string()]);
    std::fs::write(&file, "{}").unwrap();
    cfg.shell.cdn_host_name = "127.0.0.1:1".into();
    assert_eq!(ui::shell::server::load_entrypoints(&cfg, &http).await, vec!["vendors.js".to_string(), "index.js".to_string()]);
    cfg.shell.asset_manifest_file = dir.join("none.json").display().to_string();
    cfg.shell.cdn_host_name = String::new();
    assert_eq!(ui::shell::server::load_entrypoints(&cfg, &http).await.len(), 2);
    let _ = std::fs::remove_dir_all(dir);
    assert!(common::mongo_uri().is_some() || common::mongo_uri().is_none());
}

/// Rust only (PLAT-1547, PLAT-1549, PLAT-1550, SZ-930): robots.txt, sitemap.xml, llms.txt and
/// the IndexNow key, per app, from the request's host.
#[tokio::test]
#[ignore = "needs the local MongoDB (MODLIX__MONGO__URI)"]
async fn discovery_files() {
    let Some(s) = shell().await else { return };
    s.env
        .insert(
            "application",
            doc! {"name": APP, "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32,
            "properties": {"title": "Test App", "description": "What it does", "defaultPage": "home", "loginPage": "login",
                "aiVisibility": {"allowTrainingBots": false}}},
        )
        .await;
    s.env.insert("application", doc! {"name": "quiet", "appCode": "quiet", "clientCode": "SYSTEM", "version": 1_i32,
        "properties": {"aiVisibility": {"llmsTxt": false}}}).await;
    let at = mongodb::bson::DateTime::from_millis(1_762_400_000_000);
    for (name, permission, props) in [
        ("home", None, doc! {"title": {"name": {"value": "Welcome"}}}),
        ("about", None, doc! {"seo": {"description": {"value": "Who we are"}}}),
        ("admin", Some("Authorities.ROLE_Owner"), doc! {}),
        ("login", None, doc! {}),
    ] {
        let mut d = doc! {"name": name, "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32, "updatedAt": at, "properties": props};
        if let Some(p) = permission {
            d.insert("permission", p);
        }
        s.env.insert("page", d).await;
    }
    s.env.insert("page", doc! {"name": "draftonly", "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32, "published": false}).await;
    s.env
        .insert("uri_path", doc! {"name": "/who", "appCode": APP, "clientCode": "SYSTEM", "version": 1_i32, "pathString": "/who",
            "pathDefinitions": {"GET": {"uriType": "REDIRECTION", "redirectionDefinition": {"targetUrl": "/about"}}}})
        .await;

    let r = s.call(gw("/robots.txt")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("content-type").as_deref(), Some("text/plain;charset=UTF-8"));
    assert_eq!(r.header("cache-control").as_deref(), Some("no-cache"));
    let robots = r.text();
    assert!(robots.starts_with("User-agent: *\nAllow: /\n"), "{robots}");
    assert!(robots.contains("User-agent: GPTBot\n") && robots.contains("User-agent: CCBot\n"), "{robots}");
    assert!(!robots.contains("Googlebot") && !robots.contains("admin"), "{robots}");
    assert!(robots.ends_with("Sitemap: https://testapp.example/sitemap.xml\n"), "{robots}");
    let etag = r.header("etag").unwrap();
    assert_eq!(s.call(gw("/robots.txt").header("If-None-Match", &etag)).await.status, StatusCode::NOT_MODIFIED);

    let m = s.call(gw("/sitemap.xml")).await;
    assert_eq!(m.status, StatusCode::OK);
    assert_eq!(m.header("content-type").as_deref(), Some("application/xml;charset=UTF-8"));
    let xml = m.text();
    for loc in ["https://testapp.example/", "https://testapp.example/about", "https://testapp.example/who"] {
        assert!(xml.contains(&format!("<loc>{loc}</loc>")), "{loc}: {xml}");
    }
    for hidden in ["admin", "login", "draftonly", "/home"] {
        assert!(!xml.contains(hidden), "{hidden}: {xml}");
    }
    assert!(xml.contains("<lastmod>"), "{xml}");

    let l = s.call(gw("/llms.txt")).await;
    assert_eq!(l.status, StatusCode::OK);
    assert_eq!(
        l.text(),
        "# Test App\n\n> What it does\n\n## Pages\n\n- [Welcome](https://testapp.example/)\n- [about](https://testapp.example/about): Who we are\n"
    );
    assert_eq!(s.call(gw("/llms.txt").app("quiet")).await.status, StatusCode::NOT_FOUND);
    assert_eq!(s.call(gw("/llms.txt").app("nosuchapp")).await.status, StatusCode::NOT_FOUND);

    let k = s.call(gw("/indexnow.txt")).await;
    assert_eq!(k.status, StatusCode::OK);
    assert_eq!(k.text(), ui::aeo::indexnow_key("modlix-indexnow", APP));

    // A preview (draft) host is closed to crawlers and lists nothing.
    let d = s.call(gw("/robots.txt").header("x-draft", "true")).await;
    assert!(d.text().contains("User-agent: *\nDisallow: /\n"), "{}", d.text());
    assert_eq!(s.call(gw("/sitemap.xml").header("x-draft", "true")).await.status, StatusCode::NOT_FOUND);
    s.done().await;
}
