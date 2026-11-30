//! Every route through `handlers::router`, against a fake security and a `RUSTTEST_notif_*`
//! scratch schema (gated: `NOTIFICATION_LOCAL_STACK=1`, dropped afterwards). The expected
//! answers are the ones Java notification gave on 2026-10-16.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::middleware;
use axum::response::Response;
use axum::Router;
use common::{context, local_stack, with_scratch, Answer, Fake, AUTH_PATH};
use futures::StreamExt;
use notification::calls::{CoreClient, DirectoryClient};
use notification::config::PushSection;
use notification::dao::{Dao, DeviceRow};
use notification::handlers::{router, AppState};
use notification::inapp::{InAppService, InAppSink};
use notification::push::Push;
use notification::push_send::{PushService, Uploaded};
use notification::model::{CoreNotification, NotificationUser};
use notification::preference::PreferenceService;
use notification::sse::Hub;
use platform::cache::CacheService;
use platform::security::SecurityClient;
use platform::upstream::Upstream;
use serde_json::{json, Map, Value};
use sqlx::MySqlPool;
use tower::ServiceExt;

const BASIC: &str = "Basic MTQyOlBhc3NAMTIzNA==";

struct Rig {
    app: Router,
    security: Arc<Fake>,
    hub: Arc<Hub>,
    inapp: InAppService,
    pool: MySqlPool,
}

async fn rig(pool: MySqlPool) -> Rig {
    let (security, base) = Fake::start().await;
    security.answer("GET", AUTH_PATH, Answer::json(context(true)));
    let hub = Hub::new(16);
    let dao = Dao::new(pool.clone());
    let st = Arc::new(AppState {
        security: SecurityClient::new(Upstream::fixed(&[&base]), 0).unwrap(),
        inapp: InAppService { dao: dao.clone(), push: Push::local(hub.clone()) },
        prefs: PreferenceService {
            dao: dao.clone(),
            directory: DirectoryClient::new(Upstream::fixed(&[&base]), Duration::from_secs(5)).unwrap(),
            cache: Some(CacheService::new("cmn", "evictionChannel", None).unwrap()),
        },
        hub: hub.clone(),
        server_port: 8114,
        devices: Some(Arc::new(PushService::new(dao.clone(), CoreClient::new(Upstream::fixed(&[&base]), Duration::from_secs(5)).unwrap(), &vapid()).unwrap())),
    });
    Rig { app: with_scope(router(st)), security, hub: hub.clone(), inapp: InAppService { dao, push: Push::local(hub) }, pool }
}

/// The routes with the message scope the service runs them in (`platform::app::Service`).
fn with_scope(app: Router) -> Router {
    app.layer(middleware::from_fn(platform::messages::layer))
}

struct Got {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Got {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// A coded error: its status and code (the body checked for the platform's shape).
    fn coded(&self) -> (StatusCode, String) {
        let v = self.json();
        assert_eq!(v["stackTrace"], "", "{}", self.body);
        assert!(v["exceptionId"].as_str().is_some_and(|i| !i.is_empty()), "{}", self.body);
        assert!(v["message"].as_str().is_some_and(|m| !m.is_empty() && !m.contains('{')), "{}", self.body);
        assert_eq!(self.header("content-type"), Some("application/json"));
        (self.status, v["code"].as_str().unwrap_or("").to_string())
    }

    /// An unexpected failure: 500 with the error id in the message.
    fn is_internal_500(&self) -> bool {
        self.coded() == (StatusCode::INTERNAL_SERVER_ERROR, "COMMON.INTERNAL_ERROR".to_string())
    }
}

fn is(status: StatusCode, code: &str) -> (StatusCode, String) {
    (status, code.to_string())
}

async fn call(app: &Router, req: Request<Body>) -> Got {
    let resp: Response = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = String::from_utf8(to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
    Got { status, headers, body }
}

fn req(method: &str, uri: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", BASIC)
        .header("clientCode", "SYSTEM")
        .header("appCode", "appbuilder")
        .header("host", "localhost:8114")
}

async fn get(app: &Router, uri: &str) -> Got {
    call(app, req("GET", uri).body(Body::empty()).unwrap()).await
}

async fn post(app: &Router, uri: &str, body: &str) -> Got {
    call(app, req("POST", uri).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap()).await
}

async fn delete(app: &Router, uri: &str, body: &str) -> Got {
    call(app, req("DELETE", uri).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap()).await
}

/// RFC 8291 appendix A's application server key pair, as the platform's VAPID keys.
const VAPID_PUBLIC: &str = "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8";

fn vapid() -> PushSection {
    PushSection { vapid_public_key: VAPID_PUBLIC.into(), vapid_private_key: "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw".into(), ..Default::default() }
}

fn notification() -> CoreNotification {
    CoreNotification::from_json(&json!({
        "name": "rsNotifParity", "notificationType": "ALERT", "defaultLanguage": "en",
        "channelTemplates": {"inapp": {"templateParts": {"en": {
            "title": "H\u{e9}llo ${who}", "description": "Line one\nline \"two\" ${n}", "image": "api/files/x.svg", "url": "/page/${who}"
        }}}}
    }))
    .unwrap()
}

fn users(ids: &[i64]) -> Vec<NotificationUser> {
    ids.iter().map(|i| NotificationUser { id: Some(*i), ..Default::default() }).collect()
}

fn payload(who: &str) -> Map<String, Value> {
    json!({"who": who, "n": 3}).as_object().unwrap().clone()
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn the_security_gate_and_spring_answers() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        // Not signed in: Spring Security's 403, with the servlet header set, now asking to sign in.
        r.security.answer("GET", AUTH_PATH, Answer::json(context(false)));
        let anonymous = Request::builder().uri("/api/notification/new?appCode=a").header("host", "localhost:8114").body(Body::empty()).unwrap();
        let g = call(&r.app, anonymous).await;
        assert_eq!(g.coded(), is(StatusCode::FORBIDDEN, "COMMON.SIGN_IN_REQUIRED"));
        assert_eq!(g.json()["message"], "Please sign in to continue.");
        assert_eq!(g.header("x-frame-options"), Some("SAMEORIGIN"));
        assert_eq!(g.header("content-security-policy"), Some("frame-ancestors 'self'"));
        assert_eq!(g.header("cache-control"), Some("no-cache, no-store, max-age=0, must-revalidate"));
        assert!(g.headers.get("referrer-policy").is_none());
        assert_eq!(g.headers.get_all("vary").iter().count(), 3);
        // Credentials security does not accept: "signed out".
        let g = get(&r.app, "/api/notification/new?appCode=a").await;
        assert_eq!(g.coded(), is(StatusCode::FORBIDDEN, "COMMON.SIGNED_OUT"));
        assert_eq!(g.json()["message"], "You're signed out. Please sign in again.");
        // Not signed in on an unmapped path and an unsupported method: still the 403.
        assert_eq!(get(&r.app, "/api/notification/nothing").await.status, StatusCode::FORBIDDEN);
        assert_eq!(call(&r.app, req("DELETE", "/api/notification/preference").body(Body::empty()).unwrap()).await.status, StatusCode::FORBIDDEN);
        // A token security refuses.
        r.security.answer("GET", AUTH_PATH, Answer::error(401, "expired"));
        let g = get(&r.app, "/api/notification/new").await;
        assert_eq!(g.coded(), is(StatusCode::FORBIDDEN, "COMMON.SIGNED_OUT"));
        assert!(g.json()["debugMessage"].as_str().unwrap().contains("refused"));
        // OPTIONS needs no caller: Spring's Allow answer, or the unmapped path's 404.
        let o = call(&r.app, req("OPTIONS", "/api/notification/preference").body(Body::empty()).unwrap()).await;
        assert_eq!((o.status, o.header("allow"), o.header("accept-patch")), (StatusCode::OK, Some("GET,HEAD,POST,OPTIONS"), Some("")));
        let o = call(&r.app, req("OPTIONS", "/api/notification/new").body(Body::empty()).unwrap()).await;
        assert_eq!(o.header("allow"), Some("GET,HEAD,OPTIONS"));
        let o = call(&r.app, req("OPTIONS", "/api/notification/nothing").body(Body::empty()).unwrap()).await;
        assert_eq!(o.coded(), is(StatusCode::NOT_FOUND, "COMMON.NOT_FOUND"));
        // A CORS preflight, answered before security.
        let pre = call(
            &r.app,
            req("OPTIONS", "/api/notification/subscribe")
                .header("origin", "http://x.com")
                .header("access-control-request-method", "GET")
                .header("access-control-request-headers", "authorization,clientcode")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(pre.status, StatusCode::OK);
        assert_eq!(pre.header("access-control-allow-origin"), Some("*"));
        assert_eq!(pre.header("access-control-allow-methods"), Some("GET"));
        assert_eq!(pre.header("access-control-allow-headers"), Some("authorization, clientcode"));
        assert!(pre.headers.get("access-control-max-age").is_none());
        // A cross-origin request carries the origin header.
        let x = call(&r.app, req("GET", "/api/notification/new").header("origin", "http://x.com").body(Body::empty()).unwrap()).await;
        assert_eq!(x.header("access-control-allow-origin"), Some("*"));

        // Signed in: unmapped paths are 404s, unsupported methods 405s.
        r.security.answer("GET", AUTH_PATH, Answer::json(context(true)));
        assert_eq!(get(&r.app, "/api/notification/nothing").await.coded(), is(StatusCode::NOT_FOUND, "COMMON.NOT_FOUND"));
        assert_eq!(get(&r.app, "/api/notification/new/").await.coded(), is(StatusCode::NOT_FOUND, "COMMON.NOT_FOUND"));
        let d = call(&r.app, req("DELETE", "/api/notification/preference?appCode=x").body(Body::empty()).unwrap()).await;
        assert_eq!(d.coded(), is(StatusCode::METHOD_NOT_ALLOWED, "COMMON.METHOD_NOT_ALLOWED"));
        assert_eq!(d.json()["message"], "This address does not accept DELETE requests.");
        let p = call(&r.app, req("POST", "/api/notification/notifications").body(Body::empty()).unwrap()).await;
        assert_eq!(p.coded(), is(StatusCode::METHOD_NOT_ALLOWED, "COMMON.METHOD_NOT_ALLOWED"));
        let head = call(&r.app, req("HEAD", "/api/notification/new").body(Body::empty()).unwrap()).await;
        assert_eq!((head.status, head.body.as_str()), (StatusCode::OK, ""));

        // Security unreachable: a 500.
        let dead = Arc::new(AppState {
            security: SecurityClient::new(Upstream::fixed(&["http://127.0.0.1:1"]), 0).unwrap(),
            inapp: InAppService { dao: Dao::new(r.pool.clone()), push: Push::local(r.hub.clone()) },
            prefs: PreferenceService {
                dao: Dao::new(r.pool.clone()),
                directory: DirectoryClient::new(Upstream::fixed(&["http://127.0.0.1:1"]), Duration::from_secs(1)).unwrap(),
                cache: None,
            },
            hub: r.hub.clone(),
            server_port: 8114,
            devices: None,
        });
        assert!(get(&with_scope(router(dead)), "/api/notification/new").await.is_internal_500());
    })
    .await;
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn in_app_notifications_count_list_and_mark_read() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        // Nothing yet.
        let g = get(&r.app, "/api/notification/new?appCode=rsapp").await;
        assert_eq!((g.status, g.body.as_str(), g.header("content-type")), (StatusCode::OK, "0", Some("application/json")));
        let g = get(&r.app, "/api/notification/notifications?appCode=rsapp").await;
        assert_eq!(
            g.json(),
            json!({"pageable": {"pageNumber": 0, "pageSize": 20, "sort": [], "offset": 0, "unpaged": false, "paged": true},
                   "last": true, "totalElements": 0, "totalPages": 0, "first": true, "sort": [], "numberOfElements": 0,
                   "size": 20, "number": 0, "empty": true})
        );

        // Two sends for 142 (and one other user), in different seconds so the order is fixed.
        r.inapp.send_in_app(&users(&[142, 7]), &notification(), Some("rsapp"), Some("Parity"), &payload("Ann")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let mut info = notification();
        info.notification_type = Some("INFO".into());
        info.name = Some("rsNotifOther".into());
        r.inapp.send_in_app(&users(&[142]), &info, Some("rsapp"), None, &payload("Bob")).await.unwrap();

        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp").await.body, "2");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&type=ALERT").await.body, "1");
        // N19: by notification name, comma separated or repeated; blanks dropped.
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&name=rsNotifOther").await.body, "1");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&name=rsNotifOther,rsNotifParity").await.body, "2");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&name=rsNotifOther&name=rsNotifParity").await.body, "2");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&name=nope").await.body, "0");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&name=,").await.body, "2", "a blank name filters nothing");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&type=ALERT,INFO").await.body, "2", "several types");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&type=INFO&type=ALERT").await.body, "2", "a repeated type");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&type=INFO,WARNING").await.body, "1");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&type=ALERT&name=rsNotifOther").await.body, "0", "type and name together");
        let g = get(&r.app, "/api/notification/notifications?appCode=rsapp&type=INFO,WARNING&markRead=false").await;
        let infos = g.json()["content"].clone();
        assert_eq!(infos.as_array().unwrap().len(), 1);
        assert_eq!(infos[0]["notificationType"], "INFO");
        let g = get(&r.app, "/api/notification/notifications?appCode=rsapp&name=rsNotifParity&markRead=false").await;
        let only = g.json()["content"].clone();
        assert_eq!(only.as_array().unwrap().len(), 1);
        assert_eq!((only[0]["notificationName"].clone(), only[0]["notificationType"].clone()), (json!("rsNotifParity"), json!("ALERT")));
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp&type=").await.body, "2", "a blank type filters nothing");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=").await.body, "0", "a blank app code counts nothing");
        assert_eq!(get(&r.app, "/api/notification/new").await.body, "0", "the appCode header is appbuilder");
        let by_header = call(&r.app, req("GET", "/api/notification/new").header("appcode", "rsapp").body(Body::empty()).unwrap()).await;
        // The request carries two appCode headers now; Spring joins them.
        assert_eq!(by_header.body, "0");

        // A filtered page leaves the other row unread.
        let g = get(&r.app, "/api/notification/notifications?appCode=rsapp&category=Default").await;
        let content = g.json()["content"].clone();
        assert_eq!(content.as_array().unwrap().len(), 1);
        assert_eq!(content[0]["title"], "H\u{e9}llo Bob");
        assert_eq!(content[0]["notificationCategory"], "Default");
        assert!(content[0].get("readAt").is_none(), "the page shows the rows as they were read");
        assert!(content[0].get("type").is_none(), "Java never fills `type`");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp").await.body, "1");

        // The full page, newest first; then everything is read.
        let g = get(&r.app, "/api/notification/notifications?appCode=rsapp&size=1&sort=title,desc").await;
        let v = g.json();
        assert_eq!(v["content"][0]["title"], "H\u{e9}llo Bob");
        assert!(v["content"][0]["readAt"].as_i64().is_some(), "read by the filtered page");
        // A full first page: the supplier's -1, which PageImpl replaces with the page's own count.
        assert_eq!((v["totalElements"].clone(), v["totalPages"].clone(), v["last"].clone()), (json!(1), json!(1), json!(true)));
        assert_eq!(v["pageable"]["sort"][0]["property"], "title");
        let g = get(&r.app, "/api/notification/notifications?appCode=rsapp&page=1&size=1").await;
        let v = g.json();
        assert_eq!(v["content"][0]["title"], "H\u{e9}llo Ann");
        assert_eq!(v["content"][0]["message"], "Line one\nline \"two\" 3");
        assert_eq!(v["content"][0]["url"], "/page/Ann");
        assert_eq!(v["content"][0]["mimeUrl"], "api/files/x.svg");
        assert!(v["content"][0]["createdAt"].as_i64().unwrap() > 1_700_000_000);
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp").await.body, "0");
        let g = get(&r.app, "/api/notification/notifications?appCode=rsapp&page=5&size=5&type=ALERT").await;
        assert_eq!(g.json()["totalElements"], -1);
        let g = get(&r.app, "/api/notification/notifications").await;
        assert_eq!(g.json()["empty"], true, "appbuilder from the header has nothing");

        // The other user's row is untouched.
        let unread: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM notification_inapp WHERE USER_ID = 7 AND READ_AT IS NULL")
            .fetch_one(&r.pool)
            .await
            .unwrap();
        assert_eq!(unread.0, 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn an_app_can_keep_rows_unread_and_mark_them_one_by_one_or_all() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        for who in ["Ann", "Bob", "Cy"] {
            r.inapp.send_in_app(&users(&[142, 7]), &notification(), Some("rsapp"), None, &payload(who)).await.unwrap();
        }
        r.inapp.send_in_app(&users(&[142]), &notification(), Some("otherapp"), None, &payload("Dee")).await.unwrap();

        // markRead=false lists without reading.
        let g = get(&r.app, "/api/notification/notifications?appCode=rsapp&markRead=false").await;
        let ids: Vec<u64> = g.json()["content"].as_array().unwrap().iter().map(|c| c["id"].as_u64().unwrap()).collect();
        assert_eq!(ids.len(), 3);
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp").await.body, "3");

        // One read; an id twice, as a string, and an already read one count once.
        let p = post(&r.app, "/api/notification/read?appCode=rsapp", &json!({"ids": [ids[0]]}).to_string()).await;
        assert_eq!((p.status, p.json()), (StatusCode::OK, json!({"read": 1})));
        let p = post(&r.app, "/api/notification/read?appCode=rsapp", &json!({"ids": [ids[0], ids[1].to_string()]}).to_string()).await;
        assert_eq!(p.json(), json!({"read": 1}));
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp").await.body, "1");

        // Another user's row cannot be marked by this caller.
        let theirs: (u64,) = sqlx::query_as("SELECT ID FROM notification_inapp WHERE USER_ID = 7 LIMIT 1").fetch_one(&r.pool).await.unwrap();
        assert_eq!(post(&r.app, "/api/notification/read?appCode=rsapp", &json!({"ids": [theirs.0]}).to_string()).await.json(), json!({"read": 0}));

        // All: the rest of this app only.
        assert_eq!(post(&r.app, "/api/notification/read?appCode=rsapp", r#"{"all": true}"#).await.json(), json!({"read": 1}));
        assert_eq!(get(&r.app, "/api/notification/new?appCode=rsapp").await.body, "0");
        assert_eq!(get(&r.app, "/api/notification/new?appCode=otherapp").await.body, "1");
        let unread: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM notification_inapp WHERE USER_ID = 7 AND READ_AT IS NULL")
            .fetch_one(&r.pool)
            .await
            .unwrap();
        assert_eq!(unread.0, 3);

        // A body that names nothing, or not numbers, is refused; GET is not allowed.
        assert_eq!(post(&r.app, "/api/notification/read?appCode=rsapp", "{}").await.status, StatusCode::BAD_REQUEST);
        assert_eq!(post(&r.app, "/api/notification/read?appCode=rsapp", r#"{"ids": ["x"]}"#).await.status, StatusCode::BAD_REQUEST);
        assert_eq!(get(&r.app, "/api/notification/read?appCode=rsapp").await.status, StatusCode::METHOD_NOT_ALLOWED);
    })
    .await;
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn the_sender_reads_the_saved_choices() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        let choice = json!({"channels": {"email": true}, "categories": {"comment": {"inapp": false}}});
        assert_eq!(post(&r.app, "/api/notification/preference?appCode=rsapp", &choice.to_string()).await.status, StatusCode::OK);
        post(&r.app, "/api/notification/preference?appCode=otherapp", r#"{"channels": {"email": false}}"#).await;
        let found = Dao::new(r.pool.clone()).preferences_of("rsapp", &[142, 7]).await.unwrap();
        assert_eq!(found.len(), 1, "7 saved nothing");
        assert_eq!(Value::Object(found[&142].clone()), choice);
        assert!(Dao::new(r.pool.clone()).preferences_of("rsapp", &[]).await.unwrap().is_empty());
    })
    .await;
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn in_app_send_rules() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        let p = payload("Ann");
        // No title: TITLE is NOT NULL, the insert fails and nothing is sent.
        let no_title = CoreNotification::from_json(&json!({"name": "n", "channelTemplates": {"inapp": {"templateParts": {"en": {"description": "d"}}}}})).unwrap();
        assert!(r.inapp.send_in_app(&users(&[1]), &no_title, Some("a"), None, &p).await.is_err());
        // Parts that render to nothing: no rows.
        let empty = CoreNotification::from_json(&json!({"name": "n", "channelTemplates": {"inapp": {"templateParts": {"en": {}}}}})).unwrap();
        r.inapp.send_in_app(&users(&[1]), &empty, Some("a"), None, &p).await.unwrap();
        // A null notification type, a null user id, no app code, a failing language expression.
        let mut null_type = notification();
        null_type.notification_type = None;
        assert!(r.inapp.send_in_app(&users(&[1]), &null_type, Some("a"), None, &p).await.is_err());
        assert!(r.inapp.send_in_app(&[NotificationUser::default()], &notification(), Some("a"), None, &p).await.is_err());
        assert!(r.inapp.send_in_app(&users(&[-1]), &notification(), Some("a"), None, &p).await.is_err());
        assert!(r.inapp.send_in_app(&users(&[1]), &notification(), None, None, &p).await.is_err());
        let mut bad_lang = notification();
        bad_lang.language_expression = Some("${nope}".into());
        assert!(r.inapp.send_in_app(&users(&[1]), &bad_lang, Some("a"), None, &p).await.is_err());
        // An empty category is Default.
        r.inapp.send_in_app(&users(&[1]), &notification(), Some("a"), Some(""), &p).await.unwrap();
        let rows: Vec<(String, String)> = sqlx::query_as("SELECT NOTIFICATION_CATEGORY, NOTIFICATION_TYPE FROM notification_inapp").fetch_all(&r.pool).await.unwrap();
        assert_eq!(rows, vec![("Default".to_string(), "ALERT".to_string())]);
    })
    .await;
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn the_stream_delivers_notifications() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        let resp = r
            .app
            .clone()
            .oneshot(req("GET", "/api/notification/subscribe?appCode=rsapp").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let h = resp.headers().clone();
        assert_eq!(h["content-type"], "text/event-stream;charset=UTF-8");
        assert_eq!(h["cache-control"], "no-cache");
        assert_eq!(h["x-accel-buffering"], "no");
        assert_eq!(h["connection"], "keep-alive");
        assert_eq!(h["x-frame-options"], "SAMEORIGIN");
        assert!(h.get("pragma").is_none());
        let mut body = resp.into_body().into_data_stream();
        let init = String::from_utf8(body.next().await.unwrap().unwrap().to_vec()).unwrap();
        assert!(init.starts_with("event:init\ndata:connected\nid:") && init.ends_with("\nretry:5000\n\n"), "{init}");
        assert_eq!(r.hub.open_streams(), 1);

        r.inapp.send_in_app(&users(&[142, 7]), &notification(), Some("rsapp"), Some("Parity"), &payload("Ann")).await.unwrap();
        let event = String::from_utf8(body.next().await.unwrap().unwrap().to_vec()).unwrap();
        let id: (u64,) = sqlx::query_as("SELECT ID FROM notification_inapp WHERE USER_ID = 142").fetch_one(&r.pool).await.unwrap();
        let expected_head = format!(
            "event:notification\ndata:{{\ndata:  \"id\" : {},\ndata:  \"userId\" : 142,\ndata:  \"appCode\" : \"rsapp\",\ndata:  \"notificationName\" : \"rsNotifParity\",\ndata:  \"title\" : \"H\u{e9}llo Ann\",\ndata:  \"message\" : \"Line one\\nline \\\"two\\\" 3\",\ndata:  \"mimeUrl\" : \"api/files/x.svg\",\ndata:  \"notificationType\" : \"ALERT\"\ndata:}}\nid:",
            id.0
        );
        assert!(event.starts_with(&expected_head), "{event}");
        assert!(event.ends_with("\nretry:5000\n\n"));

        // Another app's notification does not reach this stream; the keepalive does.
        r.inapp.send_in_app(&users(&[142]), &notification(), Some("other"), None, &payload("X")).await.unwrap();
        assert_eq!(r.hub.heartbeat(), 1);
        assert_eq!(body.next().await.unwrap().unwrap(), ":keepalive\n\n");
        drop(body);
        assert_eq!(r.hub.open_streams(), 0);

        // appCode is required; a request that does not accept an event stream finds no handler.
        let g = get(&r.app, "/api/notification/subscribe").await;
        assert_eq!(g.coded(), is(StatusCode::BAD_REQUEST, "COMMON.PARAM_MISSING"));
        assert_eq!(g.json()["message"], "The request is missing the appCode parameter.");
        let g = call(&r.app, req("GET", "/api/notification/subscribe?appCode=a").header("accept", "application/json").body(Body::empty()).unwrap()).await;
        assert_eq!(g.coded(), is(StatusCode::NOT_ACCEPTABLE, "NOTIF.STREAM_NOT_ACCEPTABLE"));
        let ok = r
            .app
            .clone()
            .oneshot(req("GET", "/api/notification/subscribe?appCode=a").header("accept", "text/event-stream").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
    })
    .await;
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn preferences_read_and_write() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        let url = "/api/notification/preference?appCode=rsapp";
        assert_eq!(get(&r.app, url).await.body, "{ }");
        // Create: the answer is what was sent, in the order sent.
        let p = post(&r.app, url, r#"{"zz":1,"a":{"y":2,"b":1.0},"n":null}"#).await;
        assert_eq!(p.status, StatusCode::OK);
        assert_eq!(p.body, "{\n  \"zz\" : 1,\n  \"a\" : {\n    \"y\" : 2,\n    \"b\" : 1.0\n  },\n  \"n\" : null\n}");
        // Read back in MySQL's key order.
        assert_eq!(get(&r.app, url).await.body, "{\n  \"a\" : {\n    \"b\" : 1.0,\n    \"y\" : 2\n  },\n  \"n\" : null,\n  \"zz\" : 1\n}");
        // Update.
        assert_eq!(post(&r.app, url, r#"{"email":false}"#).await.json(), json!({"email": false}));
        assert_eq!(get(&r.app, url).await.json(), json!({"email": false}));
        let by: (u64, u64) = sqlx::query_as("SELECT CREATED_BY, UPDATED_BY FROM notification_preference").fetch_one(&r.pool).await.unwrap();
        assert_eq!(by, (142, 142));
        // An empty map deletes the row.
        assert_eq!(post(&r.app, url, "{}").await.body, "{ }");
        assert_eq!(sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM notification_preference").fetch_one(&r.pool).await.unwrap().0, 0);
        // No body for a new row: a row with no preference, and an empty answer.
        let none = call(&r.app, req("POST", url).body(Body::empty()).unwrap()).await;
        assert_eq!((none.status, none.body.as_str()), (StatusCode::OK, ""));
        assert_eq!(get(&r.app, url).await.body, "{ }");
        // JSON null for the existing row: deleted.
        assert_eq!(post(&r.app, url, "null").await.body, "{ }");
        // An empty map for a new row is stored.
        assert_eq!(post(&r.app, url, "{}").await.body, "{ }");
        assert_eq!(sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM notification_preference").fetch_one(&r.pool).await.unwrap().0, 1);

        // Binding errors name what is wrong.
        let g = post(&r.app, url, "[1]").await;
        assert_eq!(g.coded(), is(StatusCode::BAD_REQUEST, "COMMON.BODY_INVALID"));
        assert_eq!(g.json()["message"], "The request body does not have the expected shape: a value should be an object.");
        assert_eq!(post(&r.app, url, "{nope").await.coded(), is(StatusCode::BAD_REQUEST, "COMMON.BODY_UNREADABLE"));
        let text = call(&r.app, req("POST", url).header("content-type", "text/plain").body(Body::from("{}")).unwrap()).await;
        assert_eq!(text.coded(), is(StatusCode::UNSUPPORTED_MEDIA_TYPE, "COMMON.BODY_NOT_JSON"));
        let bare = call(&r.app, req("POST", url).body(Body::from("{}")).unwrap()).await;
        assert_eq!(bare.coded(), is(StatusCode::UNSUPPORTED_MEDIA_TYPE, "COMMON.BODY_NOT_JSON"), "a body without a content type");
        assert_eq!(bare.json()["debugMessage"], "Content-Type 'application/octet-stream' is not supported");
        let big = call(&r.app, req("POST", url).header("content-type", "application/json").body(Body::from(vec![b' '; 16 * 1024 * 1024 + 1])).unwrap()).await;
        assert_eq!(big.coded(), is(StatusCode::PAYLOAD_TOO_LARGE, "COMMON.PAYLOAD_TOO_LARGE"));
        assert_eq!(get(&r.app, "/api/notification/preference").await.coded(), is(StatusCode::BAD_REQUEST, "COMMON.PARAM_MISSING"));
        assert_eq!(post(&r.app, "/api/notification/preference", "{}").await.coded(), is(StatusCode::BAD_REQUEST, "COMMON.PARAM_MISSING"));
        let g = get(&r.app, &format!("{url}&userId=abc")).await;
        assert_eq!(g.coded(), is(StatusCode::BAD_REQUEST, "COMMON.PARAM_INVALID"));
        assert_eq!(g.json()["message"], "The value of the userId parameter is not valid: it should be a whole number.");

        // Two rows for one user and app: jOOQ's fetchOne fails.
        sqlx::query("INSERT INTO notification_preference (USER_ID, APP_CODE, CREATED_BY, UPDATED_BY) VALUES (142, 'rsapp', 1, 1)")
            .execute(&r.pool)
            .await
            .unwrap();
        assert!(get(&r.app, url).await.is_internal_500());
    })
    .await;
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn another_users_preference_needs_the_management_check() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        let sec = &r.security;
        let url = "/api/notification/preference?appCode=rsapp&userId=7";
        // Without User_READ / User_UPDATE another user's preference is refused before security
        // is asked (XCLIENT-AUDIT H3).
        assert_eq!(get(&r.app, url).await.coded(), is(StatusCode::FORBIDDEN, "NOTIF.USER_PREFERENCE_FORBIDDEN"));
        let mut admin = context(true);
        admin["user"]["stringAuthorities"] = json!(["Authorities.Logged_IN", "Authorities.User_READ", "Authorities.User_UPDATE"]);
        sec.answer("GET", AUTH_PATH, Answer::json(admin));
        sec.answer("GET", "/api/security/users/internal/", Answer::json(json!({"id": 7, "clientId": 4})));
        sec.answer("GET", "/api/security/clients/internal/isUserClientManageClient", Answer::json(json!(true)));
        assert_eq!(post(&r.app, url, r#"{"x":1}"#).await.json(), json!({"x": 1}));
        assert_eq!(get(&r.app, url).await.json(), json!({"x": 1}));
        let row: (u64, u64) = sqlx::query_as("SELECT USER_ID, CREATED_BY FROM notification_preference").fetch_one(&r.pool).await.unwrap();
        assert_eq!(row, (7, 142), "stored for the named user, by the caller");
        // The check's arguments: the caller's user and client manage the named user's client
        // (Java asked the reverse).
        let check = sec.calls_to("/api/security/clients/internal/isUserClientManageClient").last().unwrap().clone();
        assert_eq!(check.query, "appCode=appbuilder&userId=142&userClientId=1&targetClientId=4");
        assert_eq!(sec.calls_to("/api/security/users/internal/").last().unwrap().path, "/api/security/users/internal/7");

        // Not managed: the 403 Java raises, in plain words.
        sec.answer("GET", "/api/security/clients/internal/isUserClientManageClient", Answer::json(json!(false)));
        let g = get(&r.app, url).await;
        assert_eq!(g.coded(), is(StatusCode::FORBIDDEN, "NOTIF.USER_PREFERENCE_FORBIDDEN"));
        assert_eq!(g.json()["message"], "You can't manage this user's notification preferences: you don't manage their account.");
        assert_eq!(g.json()["debugMessage"], "User don't have access to this user Id : 7");
        // No answer: Java unboxes null.
        sec.answer("GET", "/api/security/clients/internal/isUserClientManageClient", Answer::empty());
        assert!(get(&r.app, url).await.is_internal_500());
        // An unknown user: Java dereferences null.
        sec.answer("GET", "/api/security/users/internal/", Answer::empty());
        assert!(get(&r.app, url).await.is_internal_500());
        // A Java service's error is relayed with its status and message.
        sec.answer("GET", "/api/security/users/internal/", Answer::error(400, "Please try again. A server error - 2026-10-16-bb6969"));
        let g = get(&r.app, url).await;
        assert_eq!(g.status, StatusCode::BAD_REQUEST);
        assert_eq!(g.json()["message"], "Please try again. A server error - 2026-10-16-bb6969");
        // A Rust unit's coded error is passed on as it came.
        let sent = json!({"exceptionId": "2026-10-17-aa", "code": "SEC.OBJECT_NOT_FOUND", "message": "We couldn't find the user.",
                          "stackTrace": "", "debugMessage": "x", "params": {}, "locale": "en"})
        .to_string();
        sec.answer("GET", "/api/security/users/internal/", Answer { status: 404, content_type: Some("application/json"), body: sent.clone() });
        let g = get(&r.app, url).await;
        assert_eq!((g.status, g.body.as_str()), (StatusCode::NOT_FOUND, sent.as_str()));
        assert_eq!(g.header("x-frame-options"), Some("SAMEORIGIN"));
        // A negative id passes the checks and then fails as a ULong.
        sec.answer("GET", "/api/security/users/internal/", Answer::json(json!({"id": -5, "clientId": 1})));
        sec.answer("GET", "/api/security/clients/internal/isUserClientManageClient", Answer::json(json!(true)));
        assert!(get(&r.app, "/api/notification/preference?appCode=rsapp&userId=-5").await.is_internal_500());
        // The caller's own id named explicitly.
        assert_eq!(get(&r.app, "/api/notification/preference?appCode=rsapp&userId=142").await.body, "{ }");
    })
    .await;
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn push_devices_register_move_and_leave() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        let dao = Dao::new(r.pool.clone());
        // The worker goes to anyone, allowed to control the whole site.
        let anonymous = Request::builder().uri("/api/notification/push/sw.js").header("host", "localhost:8114").body(Body::empty()).unwrap();
        let g = call(&r.app, anonymous).await;
        assert_eq!(g.status, StatusCode::OK);
        assert_eq!(g.header("service-worker-allowed"), Some("/"));
        assert!(g.body.contains("notificationclick"));

        let web = json!({"platform": "WEB", "token": "https://fcm.googleapis.com/fcm/send/abc",
                         "keys": {"p256dh": "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "auth": "BTBZMqHH6r4Tts7J_aSIgg"}})
        .to_string();
        // An app without notifications (a site): push is off, and nothing is kept for it.
        r.security.answer("GET", "/api/core/notifications/internal/app/quietsite", Answer::json(json!({"count": 0})));
        assert_eq!(get(&r.app, "/api/notification/push/config?appCode=quietsite").await.json(), json!({"enabled": false, "vapidPublicKey": null}));
        assert_eq!(dao.app_vapid_key("quietsite").await.unwrap(), None, "no key is made for an app without push");
        assert_eq!(post(&r.app, "/api/notification/push/devices?appCode=quietsite", &web).await.json()["registered"], false);
        assert!(dao.devices_of("quietsite", &[142]).await.unwrap().is_empty());

        // An app with notifications.
        r.security.answer("GET", "/api/core/notifications/internal/app/rsapp", Answer::json(json!({"count": 2})));
        let config = get(&r.app, "/api/notification/push/config?appCode=rsapp").await.json();
        assert_eq!(config["enabled"], true);
        // Until someone allowed to change the app makes its own key, browsers get the platform's.
        assert_eq!(config["vapidPublicKey"], VAPID_PUBLIC);
        assert_eq!(dao.app_vapid_key("rsapp").await.unwrap(), None, "using the app makes no key");

        // Making it needs application write ...
        const APP_KEY: &str = "/api/notification/push/app-key?appCode=rsapp";
        const WRITE: &str = "/api/security/applications/internal/hasWriteAccess";
        const MANAGES: &str = "/api/security/clients/internal/doesClientManageClientCode";
        assert_eq!(post(&r.app, APP_KEY, "{}").await.json()["code"], "COMMON.PERMISSION_REQUIRED");
        let mut writer = context(true);
        writer["user"]["stringAuthorities"] = json!(["Authorities.Logged_IN", "Authorities.Application_UPDATE"]);
        r.security.answer("GET", AUTH_PATH, Answer::json(writer));
        // ... and write access to the app for the caller's client ...
        r.security.answer("GET", WRITE, Answer::json(json!(false)));
        assert_eq!(post(&r.app, APP_KEY, "{}").await.json()["code"], "COMMON.FORBIDDEN");
        assert!(r.security.calls_to(WRITE).last().unwrap().query.contains("clientCode=SYSTEM"));
        // ... or, for another client, one the caller's client manages and that has write access.
        r.security.answer("GET", WRITE, Answer::json(json!(true)));
        r.security.answer("GET", MANAGES, Answer::json(json!(false)));
        assert_eq!(post(&r.app, APP_KEY, r#"{"clientCode": "TENANT1"}"#).await.json()["code"], "COMMON.FORBIDDEN");
        r.security.answer("GET", MANAGES, Answer::json(json!(true)));
        let made = post(&r.app, APP_KEY, r#"{"clientCode": "TENANT1"}"#).await;
        assert_eq!(made.status, StatusCode::OK, "{}", made.body);
        assert!(r.security.calls_to(WRITE).last().unwrap().query.contains("clientCode=TENANT1"));
        let app_key = made.json()["publicKey"].as_str().unwrap().to_string();
        assert_ne!(app_key, VAPID_PUBLIC);
        assert_eq!(dao.app_vapid_key("rsapp").await.unwrap().map(|k| k.0), Some(app_key.clone()));
        // Made once: asking again keeps it. Browsers get it from now on.
        assert_eq!(post(&r.app, APP_KEY, "{}").await.json()["publicKey"], app_key.as_str());
        assert_eq!(get(&r.app, APP_KEY).await.json()["publicKey"], app_key.as_str());
        assert_eq!(get(&r.app, "/api/notification/push/config?appCode=rsapp").await.json()["vapidPublicKey"], app_key.as_str());
        let fresh = PushService::new(dao.clone(), CoreClient::new(Upstream::fixed(&["http://127.0.0.1:9"]), Duration::from_secs(1)).unwrap(), &vapid()).unwrap();
        assert_eq!(fresh.web_key("rsapp").await.unwrap().public_key(), app_key, "another instance reads the same key");
        assert_eq!(fresh.web_key("otherapp").await.unwrap().public_key(), VAPID_PUBLIC, "an app without its own");
        for _ in 0..2 {
            assert_eq!(post(&r.app, "/api/notification/push/devices?appCode=rsapp", &web).await.json()["registered"], true);
        }
        let ios = json!({"platform": "IOS", "token": "ABCDEF0123", "appIdentifier": "com.modlix.apps.system.rs", "providerAccount": "TEAM1"}).to_string();
        assert_eq!(post(&r.app, "/api/notification/push/devices?appCode=rsapp", &ios).await.json()["registered"], true);
        let mine = dao.devices_of("rsapp", &[142]).await.unwrap();
        assert_eq!(mine.len(), 2, "registering again refreshes the row");
        assert_eq!(mine[1].apns_env.as_deref(), Some("production"));
        assert_eq!(mine[1].provider_account.as_deref(), Some("TEAM1"));
        // A browser is kept with the key it subscribed with, and is sent with that key: the
        // app's, or the platform's for one registered before the app had its own.
        let browser = mine[0].clone();
        assert_eq!(browser.provider_account.as_deref(), Some(app_key.as_str()));
        let key_of = |account: Option<&str>| {
            let d = DeviceRow { provider_account: account.map(str::to_string), ..browser.clone() };
            let fresh = &fresh;
            async move { fresh.web_key_of(&d).await.map(|k| k.public_key().to_string()) }
        };
        assert_eq!(key_of(Some(&app_key)).await.as_deref(), Some(app_key.as_str()));
        assert_eq!(key_of(None).await.as_deref(), Some(VAPID_PUBLIC));
        assert_eq!(key_of(Some(VAPID_PUBLIC)).await.as_deref(), Some(VAPID_PUBLIC));
        assert_eq!(key_of(Some("BSomeOtherKey")).await, None, "a key this service never handed out");
        // Replaced: the new key from now on, and the old subscriptions get nothing (they
        // subscribe again at their next sign-in), even on an instance that read the old one.
        let replaced = post(&r.app, APP_KEY, r#"{"replace": true}"#).await.json()["publicKey"].as_str().unwrap().to_string();
        assert_ne!(replaced, app_key);
        assert_eq!(key_of(Some(&replaced)).await.as_deref(), Some(replaced.as_str()));
        assert_eq!(key_of(Some(&app_key)).await, None);
        // The count is kept: core was asked once per app.
        assert_eq!(r.security.calls_to("/api/core/notifications/internal/app/rsapp").len(), 1);

        // What is refused.
        for bad in [
            json!({"platform": "WEB", "token": "https://10.0.0.5/x", "keys": {"p256dh": "a", "auth": "b"}}),
            json!({"platform": "WEB", "token": "https://fcm.googleapis.com/fcm/send/abc"}),
            json!({"platform": "IOS", "token": "not-hex", "appIdentifier": "b"}),
            json!({"platform": "IOS", "token": "ab"}),
            json!({"platform": "IOS", "token": "ab", "appIdentifier": "b", "apnsEnv": "staging"}),
            json!({"platform": "PAGER", "token": "ab"}),
        ] {
            let g = post(&r.app, "/api/notification/push/devices?appCode=rsapp", &bad.to_string()).await;
            assert_eq!(g.status, StatusCode::BAD_REQUEST, "{bad}: {}", g.body);
        }
        assert_eq!(post(&r.app, "/api/notification/push/devices", &web).await.status, StatusCode::OK, "the appCode header is enough");

        // Someone else signs in on the same browser: the device moves to them.
        let mut other = context(true);
        other["user"]["id"] = json!(143);
        r.security.answer("GET", AUTH_PATH, Answer::json(other));
        assert_eq!(post(&r.app, "/api/notification/push/devices?appCode=rsapp", &web).await.json()["registered"], true);
        assert_eq!(dao.devices_of("rsapp", &[142]).await.unwrap().len(), 1, "only the phone stays with 142");
        assert_eq!(dao.devices_of("rsapp", &[143]).await.unwrap()[0].platform.name(), "WEB");
        // Someone with only the endpoint (not the browser's keys) cannot take it over
        // (XCLIENT-AUDIT M6).
        let mut thief = context(true);
        thief["user"]["id"] = json!(144);
        r.security.answer("GET", AUTH_PATH, Answer::json(thief));
        let stolen = json!({"platform": "WEB", "token": "https://fcm.googleapis.com/fcm/send/abc", "keys": {"p256dh": "other", "auth": "other"}}).to_string();
        post(&r.app, "/api/notification/push/devices?appCode=rsapp", &stolen).await;
        assert!(dao.devices_of("rsapp", &[144]).await.unwrap().is_empty());
        assert_eq!(dao.devices_of("rsapp", &[143]).await.unwrap().len(), 1, "the browser stays with 143");
        let mut other = context(true);
        other["user"]["id"] = json!(143);
        r.security.answer("GET", AUTH_PATH, Answer::json(other));

        // Signing out removes only the caller's own device.
        let key = json!({"platform": "IOS", "token": "ABCDEF0123"}).to_string();
        assert_eq!(delete(&r.app, "/api/notification/push/devices?appCode=rsapp", &key).await.json()["removed"], 0);
        let web_key = json!({"platform": "WEB", "token": "https://fcm.googleapis.com/fcm/send/abc"}).to_string();
        assert_eq!(delete(&r.app, "/api/notification/push/devices?appCode=rsapp", &web_key).await.json()["removed"], 1);
        assert!(dao.devices_of("rsapp", &[143]).await.unwrap().is_empty());
        assert_eq!(dao.devices_of("rsapp", &[142]).await.unwrap().len(), 1);
    })
    .await;
}

/// A fresh P-256 key as Apple hands out a `.p8`, then base64 of the file as the screens send it.
fn apple_key_upload() -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &ring::rand::SystemRandom::new()).unwrap();
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(der.as_ref()));
    STANDARD.encode(pem)
}

#[tokio::test]
#[ignore = "needs the local MySQL: NOTIFICATION_LOCAL_STACK=1"]
async fn push_keys_upload_list_and_stay_with_their_client() {
    if !local_stack() {
        return;
    }
    with_scratch(|pool, _| async move {
        let r = rig(pool).await;
        let as_client = |client: u64, can: bool| {
            let mut c = context(true);
            c["user"]["clientId"] = json!(client);
            if can {
                c["user"]["stringAuthorities"] = json!(["Authorities.Logged_IN", "Authorities.ROLE_MobileApp_CREATE"]);
            }
            Answer::json(c)
        };
        let ios = json!({"platform": "IOS", "teamId": "TEAMX", "keyId": "KEY1", "privateKey": apple_key_upload()}).to_string();

        // Only whoever may make the app's mobile apps.
        r.security.answer("GET", AUTH_PATH, as_client(1, false));
        assert_eq!(post(&r.app, "/api/notification/push/keys?appCode=rsapp", &ios).await.coded(), is(StatusCode::FORBIDDEN, "COMMON.PERMISSION_REQUIRED"));

        r.security.answer("GET", AUTH_PATH, as_client(1, true));
        let g = post(&r.app, "/api/notification/push/keys?appCode=rsapp", &ios).await;
        assert_eq!(g.json(), json!({"platform": "IOS", "account": "TEAMX", "keyId": "KEY1"}), "{}", g.body);
        assert_eq!(post(&r.app, "/api/notification/push/keys?appCode=rsapp", &ios).await.status, StatusCode::OK, "the owner replaces it");
        let listed = get(&r.app, "/api/notification/push/keys?appCode=rsapp").await;
        assert_eq!(listed.json(), json!([{"platform": "IOS", "account": "TEAMX", "keyId": "KEY1"}]));
        assert!(!listed.body.contains("PRIVATE"), "never the secret");
        assert_eq!(get(&r.app, "/api/notification/push/keys?appCode=rsapp&platform=IOS&account=TEAMX").await.json().as_array().map(Vec::len), Some(1));
        assert_eq!(get(&r.app, "/api/notification/push/keys?appCode=rsapp&platform=ANDROID").await.json(), json!([]));
        assert_eq!(get(&r.app, "/api/notification/push/keys?appCode=rsapp&account=TEAMY").await.json(), json!([]));

        // What is refused.
        for (bad, code) in [
            (json!({"platform": "ANDROID", "serviceAccount": "not a key"}), "NOTIF.PUSH_KEY_NOT_FIREBASE"),
            (json!({"platform": "ANDROID", "serviceAccount": "{\"project_id\": \"p\"}"}), "NOTIF.PUSH_KEY_NOT_FIREBASE"),
            (json!({"platform": "IOS", "teamId": "TEAMX", "privateKey": apple_key_upload()}), "NOTIF.PUSH_KEY_NOT_APPLE"),
            (json!({"platform": "IOS", "teamId": "TEAMX", "keyId": "K", "privateKey": "aGVsbG8="}), "NOTIF.PUSH_KEY_NOT_APPLE"),
            (json!({"platform": "WEB"}), "COMMON.PARAM_INVALID"),
        ] {
            let g = post(&r.app, "/api/notification/push/keys?appCode=rsapp", &bad.to_string()).await;
            assert_eq!(g.coded(), is(StatusCode::BAD_REQUEST, code), "{bad}");
        }

        // Another client can neither replace nor see it.
        r.security.answer("GET", AUTH_PATH, as_client(2, true));
        assert_eq!(post(&r.app, "/api/notification/push/keys?appCode=rsapp", &ios).await.coded(), is(StatusCode::FORBIDDEN, "NOTIF.PUSH_KEY_TAKEN"));
        assert_eq!(get(&r.app, "/api/notification/push/keys?appCode=rsapp").await.json(), json!([]));

        // The sender finds it for a device of the app built against that team, and only then.
        let push = PushService::new(Dao::new(r.pool.clone()), CoreClient::new(Upstream::fixed(&["http://127.0.0.1:9"]), Duration::from_secs(1)).unwrap(), &vapid()).unwrap();
        r.security.answer("GET", "/api/core/notifications/internal/app/rsapp", Answer::json(json!({"count": 1})));
        let phone = json!({"platform": "IOS", "token": "ABCD", "appIdentifier": "com.client.app", "providerAccount": "TEAMX"}).to_string();
        assert_eq!(post(&r.app, "/api/notification/push/devices?appCode=rsapp", &phone).await.json()["registered"], true);
        let mut device = Dao::new(r.pool.clone()).devices_of("rsapp", &[142]).await.unwrap().remove(0);
        assert!(matches!(push.uploaded(&device).await, Some(Uploaded::Apns(a)) if a.team_id == "TEAMX"));
        device.provider_account = Some("TEAMY".into());
        assert!(push.uploaded(&device).await.is_none());
        device.app_code = "otherapp".into();
        device.provider_account = Some("TEAMX".into());
        assert!(push.uploaded(&device).await.is_none(), "keys are per app");
    })
    .await;
}
