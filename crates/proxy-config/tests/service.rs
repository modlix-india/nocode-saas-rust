//! The service against a stand-in for security and for nginx: the folder it leaves behind.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use proxy_config::config::Config;
use proxy_config::server::{router, App};
use proxy_config::sync::{HostResult, Sync};
use serde_json::{json, Value};
use tower::ServiceExt;

const SECRET: &str = "a-secret-of-enough-characters";

type Rows = Arc<Mutex<Result<Vec<Value>, StatusCode>>>;

struct Lab {
    dir: PathBuf,
    rows: Rows,
    cfg: Config,
}

fn row(url: &str, cert: bool) -> Value {
    if cert {
        json!({"url": url, "clientCode": "CL", "appCode": "app", "certificate": format!("chain {url}"), "privateKey": format!("key {url}")})
    } else {
        json!({"url": url, "clientCode": "CL", "appCode": "app"})
    }
}

async fn feed(State(rows): State<Rows>, headers: HeaderMap, Query(q): Query<Vec<(String, String)>>) -> Result<Json<Vec<Value>>, StatusCode> {
    if headers.get("X-Proxy-Key").is_none_or(|k| k != SECRET) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let only: Option<Vec<String>> = q.iter().find(|(k, _)| k == "hosts").map(|(_, v)| v.split(',').map(str::to_string).collect());
    let rows = rows.lock().unwrap().clone()?;
    Ok(Json(rows.into_iter().filter(|r| only.as_ref().is_none_or(|o| o.iter().any(|h| r["url"] == **h))).collect()))
}

impl Lab {
    async fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("proxy-config-service-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rows: Rows = Arc::new(Mutex::new(Ok(vec![row("main.test", true)])));
        let app = Router::new().route("/api/security/ssl/internal/hosts", get(feed)).with_state(rows.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let sh = |s: String| vec!["sh".to_string(), "-c".into(), s];
        let cfg = Config {
            listen: "unused".into(),
            secret: SECRET.into(),
            gateway,
            default_hosts: vec!["main.test".into()],
            conf_dir: dir.clone(),
            test_command: sh("true".into()),
            reload_command: sh(format!("echo r >> {}/reloads.log", dir.display())),
            cloudflare_ranges: vec![],
            ..Default::default()
        };
        Self { dir, rows, cfg }
    }

    fn sync(&self) -> Sync {
        Sync::new(self.cfg.clone()).unwrap()
    }

    fn list(&self, rows: Vec<Value>) {
        *self.rows.lock().unwrap() = Ok(rows);
    }

    fn has(&self, file: &str) -> bool {
        Path::new(&self.dir).join(file).exists()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn a_host_is_added_changed_and_removed() {
    let lab = Lab::new("one").await;
    let s = lab.sync();
    lab.list(vec![row("main.test", true), row("a.com", false), row("other.com", false)]);
    let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let r = s.hosts(&names(&["A.com", "x.main.test", "bad host"])).await.unwrap();
    assert_eq!(r["a.com"], HostResult::Written);
    assert!(matches!(&r["x.main.test"], HostResult::Skipped { reason } if reason == "served by *.main.test"));
    assert!(matches!(&r["bad host"], HostResult::Skipped { .. }));
    assert!(lab.has("a.com.conf") && !lab.has("a.com.crt") && !lab.has("other.com.conf"), "only what was named");

    lab.list(vec![row("main.test", true), row("a.com", true)]);
    assert_eq!(s.hosts(&names(&["a.com"])).await.unwrap()["a.com"], HostResult::Written);
    assert_eq!(std::fs::read_to_string(lab.dir.join("a.com.key")).unwrap(), "key a.com");
    assert_eq!(s.hosts(&names(&["a.com"])).await.unwrap()["a.com"], HostResult::Unchanged);

    lab.list(vec![]);
    let r = s.hosts(&names(&["a.com", "main.test"])).await.unwrap();
    assert_eq!(r["a.com"], HostResult::Removed);
    assert!(matches!(&r["main.test"], HostResult::Failed { .. }), "the default host stays, whatever security says");
    assert!(!lab.has("a.com.conf") && !lab.has("a.com.crt") && !lab.has("a.com.key"));
}

#[tokio::test]
async fn a_failing_security_removes_nothing() {
    let lab = Lab::new("down").await;
    let s = lab.sync();
    lab.list(vec![row("main.test", true), row("a.com", true)]);
    s.everything(false).await.unwrap();
    *lab.rows.lock().unwrap() = Err(StatusCode::INTERNAL_SERVER_ERROR);
    assert!(s.hosts(&["a.com".into()]).await.is_err() && s.everything(true).await.is_err());
    // An answer without the default host is not the list, even when forced.
    lab.list(vec![]);
    assert!(s.everything(true).await.is_err());
    assert!(lab.has("a.com.conf") && lab.has("main.test.conf"));
    // The wrong secret.
    let wrong = Sync::new(Config { secret: "another-secret-of-enough-size".into(), ..lab.cfg.clone() }).unwrap();
    assert!(wrong.everything(false).await.unwrap_err().to_string().contains("401"));
}

#[tokio::test]
async fn the_comparison_takes_over_and_holds_back_a_mass_removal() {
    let lab = Lab::new("all").await;
    let s = lab.sync();
    let many = |n: usize| std::iter::once(row("main.test", true)).chain((0..n).map(|i| row(&format!("h{i}.com"), i % 2 == 0))).collect::<Vec<_>>();
    // Someone's own file, and one nginxconf.js left for a host that is gone.
    std::fs::write(lab.dir.join("own.conf"), "server { server_name own; }").unwrap();
    std::fs::write(lab.dir.join("left.com.conf"), "server { listen 80 ;\n server_name left.com;\n proxy_set_header X-clientCode CL;\n}").unwrap();
    lab.list(many(20));
    assert_eq!(s.differences().await.unwrap().iter().filter(|d| d.contains("missing")).count(), 21 + 2 * 11, "files, and a pair for each certificate");
    let r = s.everything(false).await.unwrap();
    assert_eq!((r.hosts, r.written.len(), r.removed.clone(), r.failed.len()), (21, 21, vec!["left.com".to_string()], 0));
    assert!(lab.has("own.conf"));
    assert!(s.differences().await.unwrap().is_empty());
    let r = s.everything(false).await.unwrap();
    assert!(r.written.is_empty() && r.removed.is_empty());
    assert_eq!(std::fs::read_to_string(lab.dir.join("reloads.log")).unwrap().lines().count(), 1);

    // Two rows that disagree: that host keeps what it has.
    let mut rows = many(20);
    rows.push(json!({"url": "h3.com", "clientCode": "CL", "appCode": "second"}));
    lab.list(rows);
    let r = s.everything(false).await.unwrap();
    assert!(r.failed.contains_key("h3.com") && lab.has("h3.com.conf"));

    lab.list(many(4));
    let r = s.everything(false).await.unwrap();
    assert!(r.held.len() == 16 && r.removed.is_empty() && lab.has("h19.com.conf"));
    let r = s.everything(true).await.unwrap();
    assert!(r.removed.len() == 16 && !lab.has("h19.com.conf") && lab.has("h3.com.conf") && lab.has("own.conf"));
}

#[tokio::test]
async fn the_routes_need_the_key() {
    let lab = Lab::new("routes").await;
    lab.list(vec![row("main.test", true), row("a.com", false)]);
    let app = App::new(lab.sync());
    let r = router(app);
    let call = |method: &str, path: &str, key: Option<&str>, body: &str| {
        let mut b = Request::builder().method(method).uri(path);
        if let Some(k) = key {
            b = b.header("X-Proxy-Key", k);
        }
        let (r, req) = (r.clone(), b.body(Body::from(body.to_string())).unwrap());
        async move {
            let resp = r.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null))
        }
    };
    let hosts = r#"{"hosts":["a.com"]}"#;
    for (m, p) in [("POST", "/hosts"), ("POST", "/compare?force=true"), ("GET", "/status")] {
        assert_eq!(call(m, p, None, hosts).await.0, StatusCode::UNAUTHORIZED, "{p}");
        assert_eq!(call(m, p, Some("wrong"), hosts).await.0, StatusCode::UNAUTHORIZED, "{p}");
    }
    assert!(!lab.has("a.com.conf"));
    assert_eq!(call("POST", "/hosts", Some(SECRET), "{").await.0, StatusCode::BAD_REQUEST);
    let (s, body) = call("POST", "/hosts", Some(SECRET), hosts).await;
    assert_eq!((s, body), (StatusCode::OK, json!({"results": {"a.com": {"status": "written"}}})));
    assert_eq!(call("POST", "/compare", Some(SECRET), "").await.1["written"], json!(["main.test"]));
    let status = call("GET", "/status", Some(SECRET), "").await.1;
    assert!(status["lastGoodAt"].is_string() && status["lastError"].is_null() && !status.to_string().contains(SECRET));
    assert_eq!(call("GET", "/health", None, "").await.0, StatusCode::OK);
    *lab.rows.lock().unwrap() = Err(StatusCode::BAD_GATEWAY);
    assert_eq!(call("POST", "/hosts", Some(SECRET), hosts).await.0, StatusCode::BAD_GATEWAY, "so security tries again");
}

#[tokio::test]
async fn the_bare_domain_is_sent_to_its_www_while_that_is_served() {
    let mut lab = Lab::new("www").await;
    let conf = |lab: &Lab, h: &str| std::fs::read_to_string(lab.dir.join(format!("{h}.conf"))).unwrap();
    let sent = |lab: &Lab| conf(lab, "a.com").contains("https://www.a.com$request_uri");
    let www = || vec!["www.a.com".to_string()];
    let client = |mut r: Value, c: &str| {
        r["clientCode"] = json!(c);
        r
    };
    let both = || vec![row("main.test", true), row("www.main.test", true), row("a.com", true), row("www.a.com", false), row("app.a.com", true)];

    // Without the setting nothing changes, and turning it on is a change to every host.
    lab.list(both());
    lab.sync().everything(false).await.unwrap();
    assert!(!sent(&lab));
    lab.cfg.redirect_address = Some("10.0.0.9".parse().unwrap());
    let s = lab.sync();
    assert_eq!(s.everything(false).await.unwrap().written, ["a.com", "app.a.com", "main.test", "www.a.com"]);
    assert!(sent(&lab) && s.differences().await.unwrap().is_empty());
    for h in ["main.test", "www.a.com", "app.a.com"] {
        assert!(conf(&lab, h).contains("listen 10.0.0.9:80") && !conf(&lab, h).contains("https://www."), "{h} is served there");
    }

    // www goes: the bare domain is served itself again, though only www was named.
    lab.list(vec![row("main.test", true), row("a.com", true)]);
    let r = s.hosts(&www()).await.unwrap();
    assert_eq!((r.len(), r["www.a.com"].clone()), (1, HostResult::Removed), "the answer is about what was asked");
    assert!(!sent(&lab) && conf(&lab, "a.com").contains("listen 10.0.0.9:443"));
    // And comes back, for another client and then for this one.
    lab.list(vec![row("main.test", true), row("a.com", true), client(row("www.a.com", true), "OTHER")]);
    s.hosts(&www()).await.unwrap();
    assert!(!sent(&lab), "another client's www");
    lab.list(both());
    s.hosts(&www()).await.unwrap();
    assert!(sent(&lab));
    // A change to the bare domain alone keeps its redirect.
    assert_eq!(s.hosts(&["a.com".to_string()]).await.unwrap()["a.com"], HostResult::Unchanged);
    // The bare domain gone, its www named: nothing of it is made or reported.
    lab.list(vec![row("main.test", true), row("www.b.com", true)]);
    assert_eq!(s.hosts(&["www.b.com".to_string()]).await.unwrap().len(), 1);
    assert!(!lab.has("b.com.conf") && lab.has("www.b.com.conf"));
}
