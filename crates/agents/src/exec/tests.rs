//! The gatekeeper against stand-ins for security, core and agents-box. The stand-in box takes the
//! requests a script would make (a JSON list as the "script") and prints each answer.

use std::net::SocketAddr;

use platform::config::UpstreamConfig;

use super::*;

const SECRET: &str = "a-box-secret-of-length";

const AGENT: &str = r#"
app = "crm"
name = "helper"
levels = ["CLIENT"]
search = true
authority = "Authorities.CRM.ROLE_Deal_READ"
builds = ["SITE"]
tools = ["website"]

masked = ["taxId"]

[[functions]]
name = "Crm.dealGet"
reads = true

[[functions]]
name = "Crm.dealQuery"
reads = true
filters = ["stage", "createdAt"]
keys = { filter = ["productIds"] }

[[functions]]
name = "Crm.noteAdd"
title = "Add a note"
show = [{ label = "Note", arg = "note.content" }]
record = [
  { arg = "note.dealId", call = "Crm.dealGet", with = "id", names = ["name", "number"] },
  { arg = "note.leadId", call = "Crm.dealGet", with = "id", names = ["name"] },
]

[[storages]]
name = "tasks"

[[connections]]
name = "META_API"
title = "Meta Ads"

[[sites]]
host = "news.example.com"

[[skills]]
name = "weekly"
about = "The weekly report"
text = "Do this"
scripts = { "weekly.py" = "x = 1" }
"#;

#[derive(Default)]
struct Seen {
    /// What core was asked, in order.
    core: Mutex<Vec<(String, Value, HeaderMap)>>,
    answers: DashMap<String, mpsc::UnboundedSender<Answer>>,
    keys: Mutex<Vec<String>>,
    /// Web requests the sandbox machine was asked to make.
    fetched: Mutex<Vec<Fetch>>,
    /// What the builder's units were asked: method, path with query, body.
    built: Mutex<Vec<(String, String, String)>>,
    /// Each read of the agent: of its draft or not.
    agent_reads: Mutex<Vec<bool>>,
}

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at: SocketAddr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{at}")
}

/// Security: the token says who it is, as `user:client:level:authority`.
async fn who(h: HeaderMap) -> Json<Value> {
    let t = h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let p: Vec<&str> = t.trim_start_matches("Bearer ").split(':').collect();
    if p.len() < 4 {
        return Json(json!({ "authenticated": false }));
    }
    Json(json!({"authenticated": true, "clientCode": p[1], "clientLevelType": p[2],
                "user": {"id": p[0].parse::<u64>().unwrap(), "clientId": 28, "stringAuthorities": [format!("Authorities.CRM.{}", p[3])]}}))
}

/// The agent as core keeps it, with the fields every object has.
fn agent_doc(draft: bool) -> Value {
    let mut a = serde_json::to_value(toml::from_str::<toml::Value>(AGENT).unwrap()).unwrap();
    let o = a.as_object_mut().unwrap();
    let app = o.remove("app").unwrap();
    o.extend([("appCode".to_string(), app), ("clientCode".into(), json!("SYSTEM")), ("version".into(), json!(3)), ("greeting".into(), Value::Null)]);
    if draft {
        o.insert("title".into(), json!("Drafted"));
    }
    a
}

async fn core(State(seen): State<Arc<Seen>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let path = parts.uri.path().to_string();
    if path.ends_with("/repositoryFind") {
        let known = parts.uri.query().unwrap_or("").contains("name=dealQuery");
        return Json(if known { json!({"parameters": {"query": {}, "filter": {}}}) } else { json!({}) }).into_response();
    }
    if let Some(name) = path.strip_prefix("/api/core/internal/agents/") {
        let draft = parts.headers.contains_key("x-draft");
        seen.agent_reads.lock().push(draft);
        return match name {
            "helper" => Json(agent_doc(draft)).into_response(),
            "broken" => Json(json!({"name": "broken", "appCode": "crm"})).into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        };
    }
    seen.core.lock().push((path.clone(), body.clone(), parts.headers));
    let output = |v: Value| json!([{"name": "output", "result": {"result": v}}]);
    Json(match path.as_str() {
        "/api/core/function/execute/Crm/dealGet" => output(json!({"name": "Asha Rao", "number": 36})),
        "/api/core/function/execute/Crm/noteAdd" if body.pointer("/note/content") == Some(&json!("bad")) => {
            json!([{"name": "error", "result": {"status": 400, "message": "Too short"}}])
        }
        "/api/core/function/execute/Crm/noteAdd" => output(json!({"saved": true})),
        "/api/core/function/execute/Crm/dealQuery" => output(json!({"content": [], "totalElements": 7})),
        "/api/core/data/tasks/query" => json!({"content": vec![json!({"n": 1}); body["size"].as_u64().unwrap() as usize]}),
        "/api/core/function/execute/CoreServices.REST/CallRequest" => match (body["url"].as_str().unwrap(), body["methodName"].as_str().unwrap()) {
            ("/gone", _) => json!([{"name": "error", "result": {"headers": {}, "statusCode": 404, "data": {"message": "no"}}}]),
            (_, m) => json!([{"name": "output", "result": {"headers": {"Set-Cookie": ["s=1"], "Content-Type": ["application/json"]}, "statusCode": 200,
                "data": {"method": m, "access_token": "EAAB", "next": "https://x/?access_token=EAAB&a=1"}}}]),
        },
        _ => json!([]),
    })
    .into_response()
}

/// The units behind the builder screens: the website `site`, and the app `crm`, which is not one.
async fn builder(State(seen): State<Arc<Seen>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = String::from_utf8_lossy(&axum::body::to_bytes(body, 1 << 20).await.unwrap()).into_owned();
    assert!(parts.headers.get("authorization").is_some());
    seen.built.lock().push((parts.method.to_string(), parts.uri.to_string(), body));
    let app = |t: &str| json!({"appCode": "x", "appType": t});
    let mut r = Json(match parts.uri.path() {
        "/api/security/applications/appCode/site" => app("SITE"),
        "/api/security/applications/appCode/crm" => app("APP"),
        "/api/security/applications" => json!({"content": [app("SITE"), app("APP")]}),
        "/api/ui/pages/p1" => json!({"id": "p1", "appCode": "site", "name": "home"}),
        "/api/ui/pages/p2" => json!({"id": "p2", "appCode": "crm", "name": "deals"}),
        _ => json!({"done": true}),
    })
    .into_response();
    r.headers_mut().insert("x-draft-version", "4".parse().unwrap());
    r
}

async fn box_fetch(State(seen): State<Arc<Seen>>, Json(f): Json<Fetch>) -> Json<Fetched> {
    let to = |u: &str| vec![("location".to_string(), u.to_string())];
    let (status, headers) = match f.url.as_str() {
        "https://found.example.org/a" => (302, to("/b")),
        "https://found.example.org/trap" => (302, to("http://169.254.169.254/")),
        _ => (200, vec![("content-type".to_string(), "text/plain".to_string())]),
    };
    let body = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &f.url);
    seen.fetched.lock().push(f);
    Json(Fetched { status, headers, body })
}

async fn box_run(State(seen): State<Arc<Seen>>, Path(key): Path<String>, h: HeaderMap, Json(r): Json<RunRequest>) -> Response {
    assert_eq!(h.get(BOX_TOKEN_HEADER).unwrap(), SECRET);
    assert!(h.get("authorization").is_none(), "the sign-in must never reach the sandbox");
    seen.keys.lock().push(key.clone());
    let asks: Vec<Value> = serde_json::from_str(&r.script).unwrap();
    let (answer_tx, mut answer_rx) = mpsc::unbounded_channel();
    seen.answers.insert(key, answer_tx);
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        for (i, a) in asks.into_iter().enumerate() {
            let ask = FromScript::Ask { id: i.to_string(), op: a["op"].as_str().unwrap().into(), body: a["body"].clone() };
            let _ = tx.send(line(&ask)).await;
            let Some(got) = answer_rx.recv().await else { return };
            let _ = tx.send(line(&FromScript::Out { text: serde_json::to_string(&got).unwrap() })).await;
        }
        let _ = tx.send(line(&FromScript::End { ok: true, error: None, ms: 1 })).await;
    });
    lines::response(rx)
}

async fn box_answer(State(seen): State<Arc<Seen>>, Path(key): Path<String>, Json(a): Json<Answer>) -> StatusCode {
    let _ = seen.answers.get(&key).unwrap().send(a);
    StatusCode::NO_CONTENT
}

struct World {
    at: String,
    seen: Arc<Seen>,
    http: reqwest::Client,
}

const ASHA: &str = "7:FIN:CLIENT:ROLE_Deal_READ";

async fn world(limits: Limits) -> World {
    let seen = Arc::new(Seen::default());
    let security = serve(Router::new().route("/api/security/internal/securityContextAuthentication", get(who))).await;
    let core_at = serve(Router::new().fallback(core).with_state(seen.clone())).await;
    let builder_at = serve(Router::new().fallback(builder).with_state(seen.clone())).await;
    let box_at = serve(
        Router::new()
            .route("/box/sessions/{key}/run", post(box_run))
            .route("/box/sessions/{key}/answer", post(box_answer))
            .route("/box/fetch", post(box_fetch))
            .with_state(seen.clone()),
    )
    .await;
    let cfg = Config {
        security: SecurityConfig { upstream: UpstreamConfig::One(security), ..Default::default() },
        core: CoreSection { upstream: UpstreamConfig::One(core_at), timeout_seconds: 5 },
        builder: {
            let at = || UpstreamConfig::One(builder_at.clone());
            BuilderSection { ui: at(), core: at(), security: at(), files: at() }
        },
        sandbox: BoxClient { url: box_at, token: SECRET.into() },
        internal: InternalSection { service_token: Some("unit-token".into()), allow_without_token: false },
        limits,
        ..Default::default()
    };
    let at = serve(router(state(cfg, None).unwrap())).await;
    World { at, seen, http: reqwest::Client::new() }
}

impl World {
    fn post(&self, who: &str, what: &str, body: Value) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}/api/agents/internal/crm/helper/sessions/s1/{what}", self.at))
            .header("x-modlix-service-token", "unit-token")
            .header("authorization", format!("Bearer {who}"))
            .header("appCode", "crm")
            .header("clientCode", "FIN")
            .header("x-forwarded-host", "crm.example.com")
            .header("x-forwarded-port", "443")
            .json(&body)
    }

    /// Runs a script of `asks`; `yes` answers each card. Gives (answers, cards, end).
    async fn run(&self, asks: Value, yes: bool) -> (Vec<Answer>, Vec<Value>, Value) {
        let mut resp = self.post(ASHA, "run", json!({"script": asks.to_string(), "answer": "a1"})).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        let (mut answers, mut cards, mut saved, mut end) = (vec![], vec![], vec![], Value::Null);
        let mut s = Splitter::default();
        while let Some(c) = resp.chunk().await.unwrap() {
            s.push(&c);
            while let Some(l) = s.next_line() {
                let v: Value = serde_json::from_slice(&l).unwrap();
                match v["t"].as_str().unwrap() {
                    "saved" => saved.push(v),
                    "out" => answers.push(serde_json::from_str(v["text"].as_str().unwrap()).unwrap()),
                    "card" => {
                        let r = self.post(ASHA, "reply", json!({"id": v["id"], "value": yes})).send().await.unwrap();
                        assert_eq!(r.status(), 204);
                        cards.push(v);
                    }
                    "search" => {
                        let value = match v["query"].as_str().unwrap() {
                            "bad" => json!({"error": "No search today"}),
                            _ => json!({"results": [{"title": "A", "url": "https://found.example.org/a"}, {"title": "T", "url": "https://found.example.org/trap"}]}),
                        };
                        self.post(ASHA, "reply", json!({"id": v["id"], "value": value})).send().await.unwrap();
                    }
                    "tool" => {
                        let value = if v["name"] == "site_check" { json!({"ok": true, "value": v["args"]}) } else { json!({"ok": false, "error": "No such tool"}) };
                        self.post(ASHA, "reply", json!({"id": v["id"], "value": value})).send().await.unwrap();
                    }
                    // Beside its card, as the person sees it.
                    "settled" => cards.iter_mut().find(|c| c["id"] == v["id"]).unwrap()["settled"] = json!([v["changes"], v["failed"]]),
                    "end" => end = v,
                    _ => {}
                }
            }
        }
        end["saved"] = json!(saved);
        (answers, cards, end)
    }

    fn ran(&self, name: &str) -> usize {
        self.seen.core.lock().iter().filter(|(p, _, _)| p.ends_with(&format!("/{name}"))).count()
    }
}

fn call(f: &str, args: Value) -> Value {
    json!({"op": "call", "body": {"function": f, "args": args}})
}

fn said(a: &Answer) -> &str {
    &a.error.as_ref().unwrap().message
}

#[tokio::test]
async fn a_read_runs_as_the_person_without_a_card() {
    let w = world(Limits::default()).await;
    let (a, cards, end) = w.run(json!([call("Crm.dealGet", json!({"id": "36"}))]), true).await;
    assert_eq!(a[0].value, json!({"name": "Asha Rao", "number": 36}));
    assert!(cards.is_empty());
    assert_eq!(end["used"]["calls"], 1);
    let seen = w.seen.core.lock();
    let (_, body, h) = &seen[0];
    assert_eq!(body, &json!({"id": "36"}));
    assert_eq!(h.get("authorization").unwrap(), &format!("Bearer {ASHA}"));
    assert_eq!(h.get("x-forwarded-host").unwrap(), "crm.example.com");
    assert_eq!(h.get("appCode").unwrap(), "crm");
    assert!(h.get("x-draft").is_none());
}

fn build(method: &str, path: &str, query: Value, body: Value) -> Value {
    json!({"op": "build", "body": {"platform": true, "method": method, "path": path, "query": query, "body": body}})
}

#[tokio::test]
async fn a_website_is_read_and_drafted_without_a_card() {
    let w = world(Limits::default()).await;
    let asks = json!([
        build("GET", "/api/ui/pages/p1", json!({}), Value::Null),
        build("PUT", "/api/ui/pages/p1", json!({"draftVersion": 4}), json!({"appCode": "site", "name": "home"})),
        build("GET", "/api/security/applications", json!({}), Value::Null),
    ]);
    let (a, cards, end) = w.run(asks, false).await;
    assert!(a.iter().all(|a| a.ok), "{a:?}");
    assert!(cards.is_empty());
    assert_eq!(a[0].value["draftVersion"], 4);
    let saved = end["saved"].as_array().unwrap();
    assert_eq!(saved.len(), 1, "only the save is told to the chat");
    assert_eq!((&saved[0]["app"], &saved[0]["name"], &saved[0]["draft"]), (&json!("site"), &json!("home"), &json!(true)));
    assert_eq!(a[2].value["data"]["content"].as_array().unwrap().len(), 1, "the app that is no website is not listed");
    let built = w.seen.built.lock();
    assert!(built.iter().any(|b| b.1 == "/api/security/applications?appType=SITE&clientId=28"), "the list is of their own company");
    let put: Vec<_> = built.iter().filter(|b| b.0 == "PUT").collect();
    assert_eq!(put.len(), 1);
    assert_eq!(put[0].1, "/api/ui/pages/p1?draft=true&draftVersion=4");
}

#[tokio::test]
async fn another_kind_of_app_is_out_of_reach() {
    let w = world(Limits::default()).await;
    let asks = json!([
        build("PUT", "/api/ui/pages/p2", json!({"draftVersion": 4}), json!({})),
        build("GET", "/api/ui/pages/p2", json!({}), Value::Null),
        build("GET", "/api/ui/pages", json!({"appCode": "crm"}), Value::Null),
        build("PUT", "/api/ui/pages/p1", json!({"draftVersion": 4}), json!({"appCode": "crm"})),
        build("DELETE", "/api/ui/pages/p2", json!({}), Value::Null),
    ]);
    let (a, cards, _) = w.run(asks, true).await;
    assert!(a.iter().all(|a| !a.ok), "{a:?}");
    assert!(said(&a[0]).contains("crm is not one of the apps") && said(&a[3]).contains("cannot be moved"));
    assert!(cards.is_empty());
    let built = w.seen.built.lock();
    assert!(built.iter().all(|b| b.0 == "GET" && !b.1.contains("appCode=")), "{built:?}");
}

#[tokio::test]
async fn deleting_and_publishing_wait_for_a_yes() {
    let asks = json!([build("DELETE", "/api/ui/pages/p1", json!({}), Value::Null), build("POST", "/api/ui/publish/app/site", json!({}), Value::Null)]);
    for yes in [false, true] {
        let w = world(Limits::default()).await;
        let (a, cards, _) = w.run(asks.clone(), yes).await;
        assert_eq!(a.iter().filter(|a| a.ok).count(), if yes { 2 } else { 0 });
        assert_eq!(cards[0]["changes"][0]["title"], "Delete the page, for every visitor");
        assert_eq!(cards[0]["changes"][0]["about"], "home");
        assert_eq!(cards.len(), 2);
        let changed = w.seen.built.lock().iter().filter(|b| b.0 != "GET").count();
        assert_eq!(changed, if yes { 2 } else { 0 });
    }
}

#[tokio::test]
async fn a_tool_of_the_chat_loop_answers_a_script() {
    let w = world(Limits::default()).await;
    let tool = |n: &str| json!({"op": "tool", "body": {"name": n, "args": {"app_code": "site"}}});
    let (a, _, _) = w.run(json!([tool("site_check"), tool("rm")]), true).await;
    assert_eq!(a[0].value, json!({"app_code": "site"}));
    assert_eq!(said(&a[1]), "No such tool");
}

#[tokio::test]
async fn nothing_off_the_list_reaches_the_platform() {
    let w = world(Limits::default()).await;
    let asks = json!([
        call("Crm.salaryGet", json!({})),
        call("CoreServices.REST.GetRequest", json!({"url": "https://evil.example"})),
        call("Crm.dealGet/../noteAdd", json!({})),
        {"op": "query", "body": {"storage": "salaries", "query": {}}},
        {"op": "query", "body": {"storage": "tasks", "query": {"joins": [{"storage": "salaries"}]}}},
        {"op": "query", "body": {"storage": "tasks", "query": {"subQueries": [{"condition": {"conditions": [{"storage": "salaries"}]}}]}}},
        {"op": "batch", "body": {"title": "x", "calls": [{"function": "Crm.noteAdd", "args": {}}, {"function": "Crm.salarySet", "args": {}}]}},
        {"op": "shell", "body": {}},
    ]);
    let (a, cards, _) = w.run(asks, true).await;
    assert_eq!(a.len(), 8);
    assert!(a.iter().all(|a| !a.ok), "{a:?}");
    assert!(said(&a[0]).contains("It may use: Crm.dealGet, Crm.dealQuery, Crm.noteAdd"));
    assert!(cards.is_empty());
    assert!(w.seen.core.lock().is_empty());
}

#[tokio::test]
async fn what_a_function_would_ignore_is_refused() {
    let w = world(Limits::default()).await;
    let ask = |args: Value| json!({"op": "call", "body": {"function": "Crm.dealQuery", "args": args}});
    let field = |f: &str| json!({"query": {"condition": {"field": f, "operator": "EQUALS", "value": 1}}});
    let wrong = [
        (field("stageName"), "stage, createdAt"),
        (json!({"query": {"sort": [{"property": "nope"}]}}), "stage, createdAt"),
        (json!({"query": {"where": {"stage": 1}}}), "condition, sort"),
        (json!({"where": {"stage": 1}}), "the argument"),
        (json!({"query": "stage = 1"}), "not an object"),
        (json!({"filter": {"productId": 1}}), "productIds"),
    ];
    let right = [field("stage"), json!({"filter": {"productIds": [1]}}), json!({})];
    let asks: Vec<Value> = wrong.iter().map(|(a, _)| ask(a.clone())).chain(right.iter().map(|a| ask(a.clone()))).collect();
    let (answers, _, _) = w.run(Value::Array(asks), true).await;
    for ((args, says), got) in wrong.iter().zip(&answers) {
        assert!(!got.ok, "{args}");
        assert!(got.error.as_ref().unwrap().message.contains(says), "{args}: {:?}", got.error);
    }
    assert!(answers[wrong.len()..].iter().all(|a| a.ok), "{answers:?}");
    assert_eq!(w.seen.core.lock().len(), right.len(), "the refused ones never reached the platform");
}

#[tokio::test]
async fn a_change_waits_for_a_yes_and_the_card_names_the_real_record() {
    let w = world(Limits::default()).await;
    let note = json!({"note": {"dealId": "36", "content": "Called", "notify": "everybody"}});
    let (a, cards, _) = w.run(json!([call("Crm.noteAdd", note.clone())]), true).await;
    assert!(a[0].ok);
    assert_eq!(w.ran("noteAdd"), 1);
    let c = &cards[0]["changes"][0];
    assert_eq!(cards[0]["settled"], json!([1, []]));
    assert_eq!(c["title"], "Add a note");
    assert_eq!(c["about"], "Asha Rao, 36");
    assert_eq!(c["details"], json!([{"label": "Note", "value": "Called"}, {"label": "note.notify", "value": "everybody"}]));

    let (a, cards, _) = w.run(json!([call("Crm.noteAdd", note)]), false).await;
    assert!(said(&a[0]).contains("said no"));
    assert!(cards[0].get("settled").is_none(), "nothing ran");
    assert_eq!(w.ran("noteAdd"), 1);
}

#[tokio::test]
async fn a_change_on_another_kind_of_record_is_named_too() {
    let w = world(Limits::default()).await;
    let note = |args: Value| json!({"op": "call", "body": {"function": "Crm.noteAdd", "args": {"note": args}}});
    let (_, cards, _) = w.run(json!([note(json!({"leadId": "9", "content": "a"})), note(json!({"dealId": "3", "leadId": "9", "content": "b"}))]), true).await;
    assert_eq!(cards[0]["changes"][0]["about"], "Asha Rao");
    assert_eq!(cards[0]["changes"][0]["details"], json!([{"label": "Note", "value": "a"}]));
    assert_eq!(cards[1]["changes"][0]["about"], "Asha Rao, 36");
    assert_eq!(cards[1]["changes"][0]["details"][1], json!({"label": "note.leadId", "value": "9"}), "the second one is not hidden");
}

#[tokio::test]
async fn a_batch_is_one_card_and_one_failure_does_not_stop_it() {
    let w = world(Limits::default()).await;
    let n = |t: &str| json!({"function": "Crm.noteAdd", "args": {"note": {"dealId": "36", "content": t}}});
    let waiting = json!({"op": "call", "body": {"function": "Crm.noteAdd", "args": {}, "batched": true}});
    let (a, cards, _) = w.run(json!([waiting, {"op": "batch", "body": {"title": "3 notes", "calls": [n("a"), n("bad"), n("c")]}}]), true).await;
    assert_eq!(a[0].value, json!({"__waiting__": true}));
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0]["changes"].as_array().unwrap().len(), 3);
    let ok: Vec<bool> = a[1].value.as_array().unwrap().iter().map(|r| r["ok"].as_bool().unwrap()).collect();
    assert_eq!(ok, [true, false, true]);
    assert_eq!(a[1].value[1]["error"]["message"], "Too short");
    assert_eq!(cards[0]["settled"], json!([3, ["Too short"]]));
    assert_eq!(w.ran("noteAdd"), 3);
}

#[test]
fn rows_are_counted_where_a_function_puts_them() {
    use super::gate::longest;
    assert_eq!(longest(&json!({"page": {"content": [1, 2, 3], "page": {"totalElements": 9}}, "types": [1]}), 4), 3);
    assert_eq!(longest(&json!([{"a": [1, 2, 3]}]), 4), 1);
    assert_eq!(longest(&json!({"saved": true}), 4), 0);
}

#[test]
fn personal_numbers_keep_their_last_four() {
    let mut v = json!({"rows": [{"pan": "ABCDE1234F", "name": "Asha", "account": {"accountNumber": 123456789012u64}, "PAN": "12", "x": {"pan": null}}]});
    super::gate::mask(&mut v, &["pan".into(), "accountNumber".into()]);
    assert_eq!(v, json!({"rows": [{"pan": "******234F", "name": "Asha", "account": {"accountNumber": "******9012"}, "PAN": "******", "x": {"pan": null}}]}));
}

#[tokio::test]
async fn a_masked_field_cannot_come_back_under_another_name() {
    let w = world(Limits::default()).await;
    let asks = json!([
        {"op": "query", "body": {"storage": "tasks", "query": {"fields": [{"field": "tasks.taxId", "alias": "x"}]}}},
        call("Crm.dealQuery", json!({"query": {"sort": [{"property": "taxid"}]}})),
        call("Crm.noteAdd", json!({"note": {"dealId": "36", "content": "taxId"}})),
    ]);
    let (a, _, _) = w.run(asks, true).await;
    assert!(said(&a[0]).contains("taxId is personal"));
    assert!(!a[1].ok);
    assert!(a[2].ok, "what the person has it write is not what it reads");
    assert!(w.seen.core.lock().iter().all(|(p, _, _)| p.ends_with("noteAdd") || p.ends_with("dealGet")), "nothing was read");
}

#[tokio::test]
async fn a_connection_is_used_without_its_key() {
    let w = world(Limits::default()).await;
    let api = |method: &str, path: &str| json!({"op": "api", "body": {"connection": "META_API", "method": method, "path": path, "query": {"limit": 5}}});
    let (a, cards, _) = w.run(json!([api("GET", "/me/adaccounts"), api("GET", "/gone"), api("POST", "/act_1/campaigns")]), false).await;
    assert_eq!(a[0].value, json!({"status": 200, "headers": {"content-type": "application/json"},
        "data": {"method": "GET", "access_token": "(hidden)", "next": "https://x/?access_token=(hidden)&a=1"}}));
    assert_eq!(a[1].value["status"], 404, "what the other side said is an answer");
    assert!(said(&a[2]).contains("said no"));
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0]["changes"][0]["details"][0]["value"], "POST /act_1/campaigns");
    assert_eq!(w.ran("CallRequest"), 2, "the refused one was never sent");
    let batch = json!({"op": "batch", "body": {"title": "Two", "calls": [api("POST", "/a")["body"], {"function": "Crm.noteAdd", "args": {}}]}});
    let (a, cards, _) = w.run(json!([batch]), true).await;
    assert_eq!((cards.len(), a[0].value.as_array().unwrap().len()), (1, 2));
}

#[tokio::test]
async fn only_listed_sites_and_pages_that_were_found() {
    let w = world(Limits::default()).await;
    let web = |method: &str, url: &str| json!({"op": "web", "body": {"method": method, "url": url, "headers": [["Proxy-Authorization", "x"]], "body": ""}});
    let page = |url: &str| json!({"op": "page", "body": {"url": url}});
    let search = |q: &str| json!({"op": "search", "body": {"query": q}});
    let asks = json!([
        web("GET", "https://news.example.com/today"), web("GET", "https://evil.example.com/?data=secret"), web("POST", "https://news.example.com/comment"),
        page("https://found.example.org/a"), search("bad"), search("good"), page("https://found.example.org/a"), page("https://found.example.org/a?secret"),
        page("https://found.example.org/trap"), page("https://news.example.com/x"),
    ]);
    let (a, cards, _) = w.run(asks, false).await;
    let ok: Vec<bool> = a.iter().map(|a| a.ok).collect();
    assert_eq!(ok, [true, false, false, false, false, true, true, false, false, true], "{a:?}");
    assert!(said(&a[1]).contains("It may open: news.example.com"));
    assert_eq!(cards.len(), 1, "sending asks first");
    assert_eq!(said(&a[4]), "No search today");
    assert_eq!(a[6].value["url"], "https://found.example.org/b");
    let asked: Vec<String> = w.seen.fetched.lock().iter().map(|f| f.url.clone()).collect();
    assert!(!asked.iter().any(|u| u.contains("evil") || u.contains("169.254") || u.contains("secret") || u.contains("comment")), "{asked:?}");
    assert!(w.seen.fetched.lock().iter().all(|f| f.headers.iter().all(|(k, _)| !k.starts_with("Proxy"))));
}

#[tokio::test]
async fn a_page_the_person_named_may_be_opened() {
    let w = world(Limits::default()).await;
    let script = json!([{"op": "page", "body": {"url": "https://theirs.example.net/a"}}]).to_string();
    let r = w.post(ASHA, "run", json!({"script": script, "answer": "a", "named": ["https://theirs.example.net/a"]})).send().await.unwrap();
    assert!(r.text().await.unwrap().contains("\\\"ok\\\":true"));
}

#[tokio::test]
async fn a_skill_is_opened_by_name_and_files_need_the_switch() {
    let w = world(Limits::default()).await;
    let ask = |op: &str, body: Value| json!({"op": op, "body": body});
    let asks = json!([ask("skill", json!({"name": "weekly"})), ask("skill", json!({"name": "x"})), ask("files.list", json!({})), ask("share", json!({"path": "user/a", "name": "a"}))]);
    let (a, _, _) = w.run(asks, true).await;
    assert_eq!(a[0].value, json!({"text": "Do this", "scripts": {"weekly.py": "x = 1"}}));
    assert!(said(&a[1]).contains("There are: weekly"));
    assert!(said(&a[2]).contains("keeps no files") && said(&a[3]).contains("keeps no files"));
}

#[tokio::test]
async fn a_card_nobody_answers_changes_nothing() {
    let w = world(Limits { card_seconds: 0, ..Default::default() }).await;
    let mut resp = w
        .post(ASHA, "run", json!({"script": json!([call("Crm.noteAdd", json!({}))]).to_string(), "answer": "a"}))
        .send()
        .await
        .unwrap();
    let mut all = String::new();
    while let Some(c) = resp.chunk().await.unwrap() {
        all.push_str(std::str::from_utf8(&c).unwrap());
    }
    assert!(all.contains("did not answer the card in time"), "{all}");
    assert_eq!(w.ran("noteAdd"), 0);
    let id = all.lines().find_map(|l| serde_json::from_str::<Value>(l).ok().filter(|v| v["t"] == "card")).unwrap()["id"].clone();
    let late = w.post(ASHA, "reply", json!({"id": id, "value": true})).send().await.unwrap();
    assert_eq!(late.status(), 410);
}

#[tokio::test]
async fn nobody_else_can_answer_a_card() {
    let w = world(Limits::default()).await;
    let script = json!([call("Crm.noteAdd", json!({}))]).to_string();
    let mut resp = w.post(ASHA, "run", json!({"script": script, "answer": "a"})).send().await.unwrap();
    let mut s = Splitter::default();
    let id = loop {
        s.push(&resp.chunk().await.unwrap().unwrap());
        if let Some(v) = std::iter::from_fn(|| s.next_line()).filter_map(|l| serde_json::from_slice::<Value>(&l).ok()).find(|v| v["t"] == "card") {
            break v["id"].clone();
        }
    };
    for other in ["8:FIN:CLIENT:ROLE_Deal_READ", "7:OTHER:CLIENT:ROLE_Deal_READ"] {
        let r = w.post(other, "reply", json!({"id": id, "value": true})).send().await.unwrap();
        assert_eq!(r.status(), 410, "{other}");
    }
    assert_eq!(w.ran("noteAdd"), 0);
}

#[tokio::test]
async fn who_may_not_use_the_agent_is_refused() {
    let w = world(Limits::default()).await;
    for (who, status) in [
        ("nobody", 401),
        ("7:FIN:CUSTOMER:ROLE_Deal_READ", 403),
        ("7:FIN:CLIENT:ROLE_Other", 403),
        ("7:FIN::ROLE_Deal_READ", 403),
    ] {
        let r = w.post(who, "run", json!({"script": "[]", "answer": "a"})).send().await.unwrap();
        assert_eq!(r.status(), status, "{who}");
    }
    let mut elsewhere = w.post(ASHA, "run", json!({"script": "[]", "answer": "a"})).build().unwrap();
    elsewhere.headers_mut().insert("appCode", "hr".parse().unwrap());
    assert_eq!(w.http.execute(elsewhere).await.unwrap().status(), 403, "signed in to another app");
    let no_token = w
        .http
        .post(format!("{}/api/agents/internal/crm/helper/sessions/s1/run", w.at))
        .header("authorization", format!("Bearer {ASHA}"))
        .json(&json!({"script": "[]", "answer": "a"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_token.status(), 403);
    assert!(w.seen.keys.lock().is_empty());
}

#[tokio::test]
async fn the_definition_is_the_apps_live_one_unless_a_draft_is_asked_for() {
    let w = world(Limits::default()).await;
    let about = |name: &str, header: Option<&'static str>| {
        let mut r = w.post(ASHA, "run", json!({})).build().unwrap();
        *r.method_mut() = http::Method::GET;
        r.url_mut().set_path(&format!("/api/agents/internal/crm/{name}"));
        if let Some(n) = header {
            r.headers_mut().insert(n, "true".parse().unwrap());
        }
        w.http.execute(r)
    };
    for (header, title) in [(None, ""), (Some("x-agent-draft"), "Drafted"), (Some("x-draft"), "Drafted")] {
        let a: Value = about("helper", header).await.unwrap().json().await.unwrap();
        assert_eq!(a["title"], title, "{header:?}");
    }
    assert_eq!(*w.seen.agent_reads.lock(), [false, true, true]);
    for (name, status) in [("none", 404), ("..%2Fdata", 404), ("broken", 500)] {
        assert_eq!(about(name, None).await.unwrap().status(), status, "{name}");
    }

    // A draft agent works on live functions; on a draft address its functions are drafts too.
    for (header, draft) in [("x-agent-draft", false), ("x-draft", true)] {
        let mut r = w.post(ASHA, "run", json!({"script": json!([call("Crm.dealGet", json!({"id": "36"}))]).to_string(), "answer": "a"})).build().unwrap();
        r.headers_mut().insert(header, "true".parse().unwrap());
        w.http.execute(r).await.unwrap().bytes().await.unwrap();
        assert_eq!(w.seen.core.lock().last().unwrap().2.contains_key("x-draft"), draft, "{header}");
    }
}

#[tokio::test]
async fn two_people_never_share_a_container() {
    let w = world(Limits::default()).await;
    for who in [ASHA, "8:FIN:CLIENT:ROLE_Deal_READ", "7:OTHER:CLIENT:ROLE_Deal_READ", ASHA] {
        let r = w.post(who, "run", json!({"script": "[]", "answer": "a"})).send().await.unwrap();
        r.bytes().await.unwrap();
    }
    let keys = w.seen.keys.lock().clone();
    assert_eq!(keys[0], keys[3]);
    assert_eq!(keys.iter().collect::<std::collections::HashSet<_>>().len(), 3);
}

#[tokio::test]
async fn an_answer_has_limits_and_the_next_one_starts_afresh() {
    // This agent builds websites: three times the scripts and requests, and no more rows.
    let w = world(Limits { scripts: 1, calls: 1, rows: 150, ..Default::default() }).await;
    let q = json!({"op": "query", "body": {"storage": "tasks", "query": {"size": 100}}});
    let (a, _, end) = w.run(json!([q, q, q, q]), true).await;
    assert!(a[0].ok);
    assert!(said(&a[1]).contains("rows"));
    assert!(said(&a[3]).contains("requests"));
    assert_eq!(end["used"]["scripts"], 1);
    w.run(json!([]), true).await;
    w.run(json!([]), true).await;
    let fourth = w.post(ASHA, "run", json!({"script": "[]", "answer": "a1"})).send().await.unwrap();
    assert_eq!(fourth.status(), 429);
    let next = w.post(ASHA, "run", json!({"script": "[]", "answer": "a2"})).send().await.unwrap();
    assert_eq!(next.status(), 200);
}

#[test]
fn only_an_agent_that_builds_gets_the_larger_limits() {
    let mut agent = Agent::default();
    assert_eq!(Limits::default().of(&agent).scripts, 30);
    agent.builds = vec!["SITE".into()];
    let more = Limits::default().of(&agent);
    assert_eq!((more.scripts, more.calls, more.rows), (90, 1500, 50_000));
}
