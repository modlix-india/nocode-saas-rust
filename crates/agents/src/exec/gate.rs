//! The gatekeeper: every request of a script is decided here, whatever the model or the agent's
//! instructions say.
//!
//! The platform alone is not enough. A function or storage with no authority set is open to
//! everybody signed in, `CoreServices.*` functions skip the authority check, and there is no
//! sign-in limited to a few functions. So: only names on the agent's list, only as the person,
//! and nothing that changes something without the person's yes.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;

use base64::{engine::general_purpose::STANDARD as B64, Engine};

use super::build::{self, About, Build};
use super::cards;
use super::files::{Files, Folder};
use super::outside::{self, Api, Site, Web};
use super::platform_calls::{Person, PlatformCalls};
use super::{BoxCalls, Limits, Live};
use crate::definition::{Agent, FunctionUse, Record};
use crate::lines::line;
use crate::protocol::{AnswerError, Fetch, Fetched};

pub struct Gate {
    pub agent: Arc<Agent>,
    pub person: Person,
    pub calls: PlatformCalls,
    pub live: Arc<Live>,
    pub limits: Limits,
    pub sandbox: BoxCalls,
    pub files: Option<Files>,
    pub folder: Folder,
    /// The apps and objects this script's builds were about, so each is looked up once.
    pub built: parking_lot::Mutex<HashMap<String, (String, Option<String>)>>,
    /// To the chat loop: cards, searches and steps.
    pub out: mpsc::Sender<Bytes>,
}

type Decided = Result<Value, AnswerError>;

/// One change, as the script asked for it.
struct Change<'a> {
    function: &'a FunctionUse,
    args: Map<String, Value>,
}

/// Anything a script asks for that may change something.
enum Wanted<'a> {
    Function(Change<'a>),
    Api(Api<'a>),
    Site(Site),
    /// A request to the platform's own APIs, with its app and the object's name.
    Build(Box<Build>, String, Option<String>),
    /// A file for the whole team, or one taken back: the words for the card, then what to do.
    Share { path: String, name: String, key: String },
    Unshare { name: String, key: String },
}

impl Wanted<'_> {
    fn reads(&self) -> bool {
        match self {
            Self::Function(c) => c.function.reads,
            Self::Api(a) => a.reads,
            Self::Site(s) => s.reads,
            Self::Build(b, ..) => b.reads(),
            Self::Share { .. } | Self::Unshare { .. } => false,
        }
    }

    fn title(&self) -> String {
        match self {
            Self::Function(c) => c.function.title.clone(),
            Self::Api(a) => a.of.title.clone(),
            Self::Site(s) => s.host.clone(),
            Self::Build(b, app, name) => b.card(app, name.as_deref())["title"].as_str().unwrap_or("Change the app").to_string(),
            Self::Share { .. } => "Share a file with the team".into(),
            Self::Unshare { .. } => "Stop sharing a file".into(),
        }
    }
}

/// The longest list in an answer: its rows, wherever a function puts them (`content`, `page.content`, `payments`).
pub(super) fn longest(v: &Value, depth: u8) -> usize {
    match v {
        Value::Array(a) => a.len(),
        Value::Object(o) if depth > 0 => o.values().map(|v| longest(v, depth - 1)).max().unwrap_or(0),
        _ => 0,
    }
}

/// Leaves the last 4 characters of every value kept under one of these names, at any depth.
pub(super) fn mask(v: &mut Value, names: &[String]) {
    if names.is_empty() {
        return;
    }
    match v {
        Value::Object(o) => {
            for (k, v) in o.iter_mut() {
                let whole = match &*v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                };
                match whole.filter(|s| !s.is_empty() && names.iter().any(|n| n.eq_ignore_ascii_case(k))) {
                    Some(s) => {
                        let (all, keep) = (s.chars().count(), 4);
                        let last: String = if all > keep { s.chars().skip(all - keep).collect() } else { String::new() };
                        *v = json!(format!("******{last}"));
                    }
                    None => mask(v, names),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|v| mask(v, names)),
        _ => {}
    }
}

/// What a function's `query` argument is made of.
const QUERY_KEYS: &[&str] = &["condition", "sort", "page", "size", "eager", "eagerFields"];

/// The largest page of a storage read.
const MAX_PAGE: i64 = 2000;

/// How long a tool of the chat loop may take: copying a page or making a picture takes minutes.
const TOOL_TIME: Duration = Duration::from_secs(600);

impl Gate {
    pub async fn decide(&self, op: &str, mut body: Value) -> Decided {
        // Bringing files in and out is the runner's work, not the script's, and has limits of its own.
        if let Some(what) = op.strip_prefix("files.") {
            return self.file(what, &mut body).await;
        }
        if !self.live.call(&self.limits) {
            return Err(AnswerError::new(format!("This answer already made {} requests. Answer with what you have.", self.limits.calls)));
        }
        match op {
            "call" | "api" | "build" => self.one(&mut body).await,
            "tool" => self.tool(&mut body).await,
            "batch" => self.batch(&mut body).await,
            "query" => self.query(&mut body).await,
            "web" => self.web(body).await,
            "page" => self.page(&body).await,
            "search" => self.search(&body).await,
            "share" | "unshare" => self.share(op, &body).await,
            "skill" => self.skill(&body),
            "help" => self.help(&body).await,
            _ => Err(AnswerError::new("Unknown request")),
        }
    }

    /// A function or a connection's request, checked but not yet run.
    async fn wanted<'a>(&'a self, body: &mut Value) -> Result<Wanted<'a>, AnswerError> {
        if body.get("connection").is_some() {
            return Api::read(&self.agent, body).map(Wanted::Api);
        }
        if body.get("platform").is_some() {
            let mut b = Build::read(&self.agent, body)?;
            b.of_company(self.person.client_id, &self.agent.builds);
            let (app, name) = self.built_in(&b).await?;
            return Ok(Wanted::Build(Box::new(b), app, name));
        }
        let change = self.change(body)?;
        self.understood(&change).await?;
        Ok(Wanted::Function(change))
    }

    fn change<'a>(&'a self, body: &mut Value) -> Result<Change<'a>, AnswerError> {
        let name = body.get("function").and_then(Value::as_str).unwrap_or("").to_string();
        let Some(function) = self.agent.function(&name) else {
            let listed: Vec<&str> = self.agent.functions.iter().map(|f| f.name.as_str()).collect();
            return Err(AnswerError::status(
                format!("This agent may not use the function {name:?}. It may use: {}.", listed.join(", ")),
                403,
            ));
        };
        let args = match body.get_mut("args").map(Value::take) {
            Some(Value::Object(m)) => m,
            None | Some(Value::Null) => Map::new(),
            _ => return Err(AnswerError::new("Arguments are given by name")),
        };
        Ok(Change { function, args })
    }

    async fn one(&self, body: &mut Value) -> Decided {
        let batched = body.get("batched").and_then(Value::as_bool).unwrap_or(false);
        let wanted = self.wanted(body).await?;
        if batched && !wanted.reads() {
            // Nothing runs yet; the batch brings it back and the person is asked then.
            return Ok(json!({ "__waiting__": true }));
        }
        self.asked(wanted).await
    }

    /// Runs it, after the person's yes when it changes something.
    async fn asked(&self, wanted: Wanted<'_>) -> Decided {
        if wanted.reads() {
            return self.run(&wanted).await;
        }
        let card = self.ask(&wanted.title(), std::slice::from_ref(&wanted)).await?;
        let done = self.run(&wanted).await;
        self.settled(&card, 1, done.as_ref().err().into_iter()).await;
        done
    }

    /// Tells the chat what became of an approved card, so the card on screen says it too. One script
    /// can show several, so the script's own end does not.
    async fn settled(&self, card: &str, changes: usize, failed: impl Iterator<Item = &AnswerError>) {
        let failed: Vec<&str> = failed.map(|e| e.message.as_str()).collect();
        let _ = self.out.send(line(&json!({ "t": "settled", "id": card, "changes": changes, "failed": failed }))).await;
    }

    async fn batch(&self, body: &mut Value) -> Decided {
        let title = body.get("title").and_then(Value::as_str).unwrap_or("").chars().take(200).collect::<String>();
        let Some(calls) = body.get_mut("calls").and_then(Value::as_array_mut) else {
            return Err(AnswerError::new("A batch needs calls"));
        };
        if calls.len() > self.limits.changes_per_card {
            return Err(AnswerError::new(format!(
                "{} changes are too many for one card; at most {}. Nothing was changed.",
                calls.len(),
                self.limits.changes_per_card
            )));
        }
        let mut changes = Vec::with_capacity(calls.len());
        for c in calls.iter_mut() {
            changes.push(self.wanted(c).await?);
        }
        if changes.is_empty() {
            return Ok(json!([]));
        }
        let card = self.ask(&title, &changes).await?;
        let mut done = Vec::with_capacity(changes.len());
        for c in &changes {
            if self.out.is_closed() {
                // The person pressed Stop: what has not started stays undone.
                return Err(AnswerError::new("Stopped"));
            }
            done.push(self.run(c).await);
        }
        self.settled(&card, done.len(), done.iter().filter_map(|d| d.as_ref().err())).await;
        let told = done.into_iter().map(|d| match d {
            Ok(v) => json!({ "ok": true, "value": v }),
            Err(e) => json!({ "ok": false, "error": e }),
        });
        Ok(Value::Array(told.collect()))
    }

    /// Refuses what the function would silently ignore: an app's function takes any argument, filter
    /// or key it does not know without a word, and answers as if it had not been asked for.
    async fn understood(&self, c: &Change<'_>) -> Result<(), AnswerError> {
        let name = &c.function.name;
        let no = |what: String, knows: String| Err(AnswerError::status(format!("{name} does not know {what}, so nothing was run. It knows: {knows}."), 400));
        let inputs = self.calls.inputs(&self.person, name).await;
        if let Some(a) = c.args.keys().find(|a| !inputs.is_empty() && !inputs.contains(a)) {
            return no(format!("the argument {a:?}"), inputs.join(", "));
        }
        for (arg, keys) in &c.function.keys {
            let held = c.args.get(arg).and_then(Value::as_object);
            if let Some(k) = held.and_then(|o| o.keys().find(|k| !keys.contains(k))) {
                return no(format!("{k:?} in {arg}"), keys.join(", "));
            }
        }
        if c.function.filters.is_empty() {
            return Ok(());
        }
        let Some(query) = c.args.get("query").filter(|q| !q.is_null()) else { return Ok(()) };
        let Some(parts) = query.as_object() else { return no("a query that is not an object".into(), QUERY_KEYS.join(", ")) };
        if let Some(k) = parts.keys().find(|k| !QUERY_KEYS.contains(&k.as_str())) {
            return no(format!("{k:?} in query (modlix.query_of(where=..., sort=...) writes one)"), QUERY_KEYS.join(", "));
        }
        if let Some(f) = fields_in(query).into_iter().find(|f| !c.function.filters.contains(f)) {
            return no(format!("the field {f:?} to filter or sort on"), c.function.filters.join(", "));
        }
        Ok(())
    }

    async fn run(&self, wanted: &Wanted<'_>) -> Decided {
        match wanted {
            Wanted::Function(c) => {
                if c.function.reads {
                    c.args.values().try_for_each(|v| self.not_about_masked(v))?;
                }
                let mut value = self.calls.function(&self.person, &c.function.name, &c.args).await?;
                self.count_rows(&value)?;
                mask(&mut value, &self.agent.masked);
                Ok(value)
            }
            Wanted::Api(a) => {
                let mut value = self.calls.connection(&self.person, &a.args()).await?;
                outside::without_keys(&mut value);
                tracing::info!(connection = a.of.name, method = a.method, status = value["status"].as_u64(), "connection used");
                Ok(value)
            }
            Wanted::Site(s) => self.open(&s.host, &s.fetch).await.map(|f| json!(f)),
            Wanted::Build(b, app, name) => {
                let (mut data, draft_version) = self.calls.build(&self.person, b).await?;
                if b.about == About::Apps {
                    build::only_kinds(&mut data, &self.agent.builds);
                }
                tracing::info!(app, method = b.method, path = b.path, user = self.person.user_id, "built");
                self.saved(b, app, name.as_deref(), &data).await;
                mask(&mut data, &self.agent.masked);
                Ok(json!({ "data": data, "draftVersion": draft_version }))
            }
            Wanted::Share { path, key, .. } => self.store()?.share(&self.folder, path, key).await.map(|()| Value::Null),
            Wanted::Unshare { key, .. } => self.store()?.unshare(key).await.map(|()| Value::Null),
        }
    }

    /// Tells the chat which definition changed, so the page shown beside it is the new one.
    async fn saved(&self, b: &Build, app: &str, name: Option<&str>, data: &Value) {
        if b.method == "GET" || b.service == build::Service::Files {
            return;
        }
        let id = data.get("id").and_then(Value::as_str).unwrap_or("");
        let name = name.or_else(|| data.get("name").and_then(Value::as_str)).unwrap_or("");
        let draft = b.act == build::Act::Draft;
        let _ = self.out.send(line(&json!({ "t": "saved", "path": b.path, "method": b.method, "id": id, "name": name, "app": app, "draft": draft }))).await;
    }

    /// The app a build is about, and its object's name. Refused when the app is not of a kind this agent builds.
    async fn built_in(&self, b: &Build) -> Result<(String, Option<String>), AnswerError> {
        let (app, name) = match &b.about {
            About::Apps => return Ok((String::new(), None)),
            About::App(a) => (a.clone(), b.body.get("name").and_then(Value::as_str).map(str::to_string)),
            About::Object { collection, id } => {
                let key = format!("{collection}/{id}");
                let known = self.built.lock().get(&key).cloned();
                match known {
                    Some(k) => k,
                    None => {
                        let found = self.calls.built_object(&self.person, b.service, &key).await?;
                        self.built.lock().insert(key, found.clone());
                        found
                    }
                }
            }
        };
        if let Some(other) = b.body.get("appCode").and_then(Value::as_str).filter(|a| *a != app) {
            return Err(AnswerError::status(format!("This object is {app}'s, and cannot be moved to {other}."), 400));
        }
        let key = format!("app {app}");
        if !self.built.lock().contains_key(&key) {
            let kind = self.calls.app_type(&self.person, &app).await?;
            if !self.agent.builds.contains(&kind) {
                return Err(AnswerError::status(format!("{app} is not one of the apps this agent may work on ({}).", self.agent.builds.join(", ")), 403));
            }
            self.built.lock().insert(key, (kind, None));
        }
        Ok((app, name))
    }

    /// One of the chat loop's own tools, run from a script. The loop decides which may be.
    async fn tool(&self, body: &mut Value) -> Decided {
        if self.agent.tools.is_empty() {
            return Err(AnswerError::status("This agent has no tools besides Python.", 403));
        }
        let asked = json!({ "name": body["name"].take(), "args": body["args"].take() });
        match self.ask_loop("tool", asked, TOOL_TIME).await {
            Some(mut v) if v.get("ok").and_then(Value::as_bool) == Some(true) => Ok(v["value"].take()),
            Some(v) => Err(AnswerError::new(v["error"].as_str().unwrap_or("The tool failed").chars().take(4000).collect::<String>())),
            None if self.out.is_closed() => Err(AnswerError::new("Stopped")),
            None => Err(AnswerError::status("The tool did not answer in time. Look at what it did before trying again.", 504)),
        }
    }

    async fn open(&self, host: &str, fetch: &Fetch) -> Result<Fetched, AnswerError> {
        let got = self.sandbox.fetch(fetch).await;
        tracing::info!(host, method = fetch.method, user = self.person.user_id, status = got.as_ref().map_or(0, |g| g.status), "site opened");
        got
    }

    async fn web(&self, body: Value) -> Decided {
        match Web::read(&self.agent, body)? {
            Web::Site(s) => self.asked(Wanted::Site(s)).await,
            // A program signed in by a connection: the connection's answer, put back as a web answer.
            Web::Api(a) => {
                let v = self.asked(Wanted::Api(a)).await?;
                let bytes = match &v["data"] {
                    Value::Null => vec![],
                    Value::String(s) => s.clone().into_bytes(),
                    other => other.to_string().into_bytes(),
                };
                let headers = v["headers"].as_object().into_iter().flatten().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect();
                Ok(json!(Fetched { status: v["status"].as_u64().unwrap_or(200) as u16, headers, body: B64.encode(bytes) }))
            }
        }
    }

    /// Opens a page a search found or the person named, besides the listed sites. Not any address:
    /// the address itself could carry what the script read to somebody else.
    async fn page(&self, body: &Value) -> Decided {
        let asked = body.get("url").and_then(Value::as_str).unwrap_or("").to_string();
        let (_, host) = outside::address(&asked)?;
        if !(self.live.has_seen(&asked) || self.agent.open_internet || self.agent.site(&host).is_some()) {
            return Err(AnswerError::status(
                "Only pages a search found, pages the person named, and this agent's own sites can be opened. Search for it first.",
                403,
            ));
        }
        let mut url = asked;
        for _ in 0..5 {
            let (here, host) = outside::address(&url)?;
            let accept = vec![("accept".to_string(), "text/html,application/pdf,text/*;q=0.9,*/*;q=0.5".to_string())];
            let got = self.open(&host, &Fetch { method: "GET".into(), url: url.clone(), headers: accept, body: String::new() }).await?;
            let next = got.headers.iter().find(|(k, _)| k == "location").filter(|_| (300..400).contains(&got.status));
            let Some((_, to)) = next else {
                let kind = got.headers.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()).unwrap_or("");
                return Ok(json!({ "url": url, "status": got.status, "type": kind, "body": got.body }));
            };
            url = here.join(to).map_err(|_| AnswerError::new("The page sent us to an address that is not one"))?.to_string();
        }
        Err(AnswerError::new("The page kept sending us on to another one"))
    }

    /// The chat loop searches: it holds the search services' keys.
    async fn search(&self, body: &Value) -> Decided {
        if !self.agent.search {
            return Err(AnswerError::status("This agent may not search the web.", 403));
        }
        let query: String = body.get("query").and_then(Value::as_str).unwrap_or("").trim().chars().take(400).collect();
        if query.is_empty() {
            return Err(AnswerError::status("Say what to search for.", 400));
        }
        let count = body.get("count").and_then(Value::as_u64).unwrap_or(8).clamp(1, 20);
        let got = self.ask_loop("search", json!({ "query": query, "count": count }), Duration::from_secs(60)).await;
        match got {
            Some(v) if v.get("error").is_none() => {
                let found = v.get("results").cloned().unwrap_or(json!([]));
                self.live.see(found.as_array().into_iter().flatten().filter_map(|r| r.get("url")?.as_str()));
                Ok(found)
            }
            Some(v) => Err(AnswerError::new(v["error"].as_str().unwrap_or("The search failed").chars().take(300).collect::<String>())),
            None => Err(AnswerError::status("The search did not answer. Try once more, or go on without it.", 504)),
        }
    }

    /// Sends the chat loop a question and waits for its answer.
    async fn ask_loop(&self, kind: &str, question: Value, wait: Duration) -> Option<Value> {
        self.ask_as(&new_id(kind), kind, question, wait).await
    }

    async fn ask_as(&self, id: &str, kind: &str, mut question: Value, wait: Duration) -> Option<Value> {
        question["t"] = json!(kind);
        question["id"] = json!(id);
        let answer = self.live.wait_for(id);
        let sent = self.out.send(line(&question)).await;
        let got = tokio::select! {
            a = tokio::time::timeout(wait, answer), if sent.is_ok() => a.ok().and_then(Result::ok),
            _ = self.out.closed() => None,
        };
        self.live.answered(id);
        got
    }

    fn store(&self) -> Result<&Files, AnswerError> {
        if !self.agent.files {
            return Err(AnswerError::status("This agent keeps no files.", 403));
        }
        self.files.as_ref().ok_or_else(|| AnswerError::status("Files are not set up here.", 503))
    }

    async fn file(&self, what: &str, body: &mut Value) -> Decided {
        let store = self.store()?;
        if !self.live.file(&self.limits) {
            return Err(AnswerError::new(format!("This answer already moved {} files.", self.limits.files)));
        }
        let path = body.get("path").and_then(Value::as_str).unwrap_or("").to_string();
        match what {
            "list" => store.list(&self.folder).await.map(|f| json!(f)),
            "get" => store.get(&self.folder, &path).await.map(|(b, tag)| json!({ "data": B64.encode(b), "tag": tag })),
            "put" => {
                let data = B64.decode(body.get("data").and_then(Value::as_str).unwrap_or("")).map_err(|_| AnswerError::status("Not base64", 400))?;
                let size = data.len();
                let tag = store.put(&self.folder, &path, data.into()).await?;
                let _ = self.out.send(line(&json!({ "t": "file", "path": path, "size": size }))).await;
                Ok(json!({ "tag": tag }))
            }
            "delete" => {
                store.delete(&self.folder, &path).await?;
                let _ = self.out.send(line(&json!({ "t": "file", "path": path, "gone": true }))).await;
                Ok(Value::Null)
            }
            _ => Err(AnswerError::new("Unknown request")),
        }
    }

    async fn share(&self, op: &str, body: &Value) -> Decided {
        let store = self.store()?;
        let text = |k: &str| body.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (path, name) = (text("path"), text("name"));
        let wanted = if op == "share" {
            if path.starts_with("team/") {
                return Err(AnswerError::status("That file is already the team's.", 400));
            }
            self.folder.key(&path)?;
            Wanted::Share { key: store.may_share(&self.folder, &name, false).await?, path, name }
        } else {
            Wanted::Unshare { key: store.may_share(&self.folder, &name, true).await?, name }
        };
        self.asked(wanted).await
    }

    fn skill(&self, body: &Value) -> Decided {
        let name = body.get("name").and_then(Value::as_str).unwrap_or("");
        let skill = self.agent.skills.iter().find(|s| s.name == name);
        skill.map(|s| json!({ "text": s.text, "scripts": s.scripts })).ok_or_else(|| {
            let has: Vec<&str> = self.agent.skills.iter().map(|s| s.name.as_str()).collect();
            AnswerError::status(format!("There is no skill {name:?}. There are: {}.", has.join(", ")), 404)
        })
    }

    fn count_rows(&self, page: &Value) -> Result<(), AnswerError> {
        let n = longest(page, 4) as u64;
        if self.live.rows(n, &self.limits) {
            return Ok(());
        }
        Err(AnswerError::new(format!(
            "This answer already read {} rows. Ask for totals, or narrow what you read.",
            self.limits.rows
        )))
    }

    /// Shows the person a card and waits for their yes. Gives the card's id.
    async fn ask(&self, title: &str, changes: &[Wanted<'_>]) -> Result<String, AnswerError> {
        let mut items = Vec::with_capacity(changes.len());
        let mut looked = HashMap::new();
        for w in changes {
            items.push(match w {
                Wanted::Function(c) => self.function_card(c, &mut looked).await,
                Wanted::Api(a) => a.card(),
                Wanted::Site(s) => s.card(),
                Wanted::Build(b, app, name) => b.card(app, name.as_deref()),
                Wanted::Share { path, name, .. } => json!({ "title": w.title(), "about": name, "details": [
                    { "label": "File", "value": path }, { "label": "Who will see it", "value": "Everyone in your company who uses this app's assistant" }] }),
                Wanted::Unshare { name, .. } => json!({ "title": w.title(), "about": name, "details": [] }),
            });
        }
        let card = json!({ "title": title, "seconds": self.limits.card_seconds, "changes": items });
        let id = new_id("card");
        match self.ask_as(&id, "card", card, Duration::from_secs(self.limits.card_seconds)).await {
            Some(Value::Bool(true)) => Ok(id),
            Some(_) => Err(AnswerError::status("The person said no. Nothing was changed. Do not ask for this again unless they bring it up.", 403)),
            None if self.out.is_closed() => Err(AnswerError::new("Stopped")),
            None => Err(AnswerError::status("The person did not answer the card in time. Nothing was changed. Say so and ask whether to try again.", 408)),
        }
    }

    async fn function_card(&self, c: &Change<'_>, looked: &mut HashMap<String, Value>) -> Value {
        let found = self.record(c).await;
        let about = found.as_ref().and_then(|(r, v)| cards::name(v, &r.names));
        let names = self.names(c, found.as_ref().map(|(_, v)| v), looked).await;
        let arg = found.as_ref().map(|(r, _)| r.arg.as_str());
        json!({ "function": c.function.name, "title": c.function.title, "about": about, "details": cards::details(c.function, &c.args, arg, &names) })
    }

    /// The record a change is about, read fresh, so the card does not rest on what the script or
    /// the model says it is. Null: it could not be found.
    async fn record<'a>(&self, c: &Change<'a>) -> Option<(&'a Record, Value)> {
        let (r, id) = c.function.record.iter().find_map(|r| Some((r, cards::at(&c.args, &r.arg).filter(|v| !v.is_null())?)))?;
        let reader = self.agent.function(&r.call)?;
        let args = Map::from_iter([(r.with.clone(), id.clone())]);
        Some((r, self.calls.function(&self.person, &reader.name, &args).await.unwrap_or(Value::Null)))
    }

    /// The names of the ids a card shows. `looked` keeps the answers for the other changes of the card.
    async fn names(&self, c: &Change<'_>, record: Option<&Value>, looked: &mut HashMap<String, Value>) -> HashMap<String, String> {
        let mut names = HashMap::new();
        for s in &c.function.show {
            let Some(id) = cards::at(&c.args, &s.arg) else { continue };
            for look in &s.look {
                let Some(reader) = self.agent.function(&look.call) else { continue };
                let from_record = look.args.iter().map(|(arg, field)| (arg.clone(), record.and_then(|r| r.get(field)).cloned().unwrap_or(Value::Null)));
                let args: Map<String, Value> = from_record.chain(look.fixed.iter().map(|(k, v)| (k.clone(), json!(v)))).collect();
                let key = format!("{} {}", reader.name, Value::Object(args.clone()));
                if !looked.contains_key(&key) {
                    let found = self.calls.function(&self.person, &reader.name, &args).await.unwrap_or(Value::Null);
                    looked.insert(key.clone(), found);
                }
                if let Some(name) = cards::named(&looked[&key], id) {
                    names.insert(s.arg.clone(), name);
                    break;
                }
            }
        }
        names
    }

    async fn query(&self, body: &mut Value) -> Decided {
        let storage = body.get("storage").and_then(Value::as_str).unwrap_or("").to_string();
        self.may_read(&storage)?;
        let mut query = match body.get_mut("query").map(Value::take) {
            Some(Value::Object(m)) => m,
            None | Some(Value::Null) => Map::new(),
            _ => return Err(AnswerError::new("A query is an object")),
        };
        tidy_query(&mut query);
        let query = Value::Object(query);
        for other in storages_in(&query) {
            self.may_read(&other)?;
        }
        self.not_about_masked(&query)?;
        let mut page = self.calls.query(&self.person, &storage, &query).await?;
        self.count_rows(&page)?;
        mask(&mut page, &self.agent.masked);
        Ok(page)
    }

    /// A masked field may not be named in what is read: under another name, or as a group, it would come back whole.
    fn not_about_masked(&self, asked: &Value) -> Result<(), AnswerError> {
        match asked {
            Value::String(s) => match self.agent.masked.iter().find(|m| s.split('.').any(|part| part.eq_ignore_ascii_case(m))) {
                Some(m) => Err(AnswerError::status(format!("{m} is personal: this agent only sees its last characters, and may not select, group or sort by it."), 403)),
                None => Ok(()),
            },
            Value::Array(a) => a.iter().try_for_each(|v| self.not_about_masked(v)),
            Value::Object(o) => o.values().try_for_each(|v| self.not_about_masked(v)),
            _ => Ok(()),
        }
    }

    fn may_read(&self, storage: &str) -> Result<(), AnswerError> {
        if self.agent.storage(storage).is_some() {
            return Ok(());
        }
        let listed: Vec<&str> = self.agent.storages.iter().map(|s| s.name.as_str()).collect();
        let may = if listed.is_empty() { "no storages, only its functions".to_string() } else { listed.join(", ") };
        Err(AnswerError::status(format!("This agent may not read the storage {storage:?}. It may use: {may}."), 403))
    }

    async fn help(&self, body: &Value) -> Decided {
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return Ok(json!({
                "functions": self.agent.functions.iter().map(|f| json!({"name": f.name, "changes": !f.reads, "about": f.about})).collect::<Vec<_>>(),
                "storages": self.agent.storages,
                "connections": self.agent.connections,
                "sites": self.agent.sites,
                "builds": self.agent.builds,
                "skills": self.agent.skills.iter().map(|s| json!({"name": s.name, "about": s.about})).collect::<Vec<_>>(),
            }));
        };
        if name == "api" && !self.agent.builds.is_empty() {
            return Ok(build::routes(&self.agent));
        }
        if let Some(s) = self.agent.storage(name) {
            return Ok(json!(s));
        }
        if let Some(c) = self.agent.connection(name) {
            return Ok(json!(c));
        }
        let f = self.agent.function(name).ok_or_else(|| {
            let tools = if self.agent.tools.is_empty() { "" } else { " What your own tools take is in your list of tools." };
            AnswerError::status(format!("There is no {name:?} here.{tools}"), 403)
        })?;
        let mut out = json!({ "name": f.name, "changes": !f.reads, "about": f.about });
        let signature = self.calls.signature(&self.person, name).await?;
        if let (Some(o), Value::Object(s)) = (out.as_object_mut(), signature) {
            o.extend(s);
        }
        Ok(out)
    }
}

/// An id nobody can guess, so only who was sent it can answer.
fn new_id(kind: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("{kind}-{}-{:016x}", NEXT.fetch_add(1, Ordering::Relaxed), rand::random::<u64>())
}

/// A bounded page, and no related records: following a relation reads another storage, which the
/// list may not hold.
fn tidy_query(q: &mut Map<String, Value>) {
    let size = q.get("size").and_then(Value::as_i64).unwrap_or(100).clamp(1, MAX_PAGE);
    q.insert("size".into(), json!(size));
    q.insert("eager".into(), json!(false));
    q.remove("eagerFields");
}

/// Every field a query's conditions and sort name.
fn fields_in(query: &Value) -> Vec<String> {
    fn walk(v: &Value, key: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(o) => o.iter().for_each(|(k, v)| match v {
                Value::String(s) if k == key => out.push(s.clone()),
                _ => walk(v, key, out),
            }),
            Value::Array(a) => a.iter().for_each(|v| walk(v, key, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(query.get("condition").unwrap_or(&Value::Null), "field", &mut out);
    walk(query.get("sort").unwrap_or(&Value::Null), "property", &mut out);
    out
}

/// Every storage named anywhere inside a query: joins, sub-queries, and whatever holds one later.
fn storages_in(v: &Value) -> Vec<String> {
    match v {
        Value::Object(o) => o
            .iter()
            .flat_map(|(k, v)| match v {
                Value::String(s) if k.eq_ignore_ascii_case("storage") || k.eq_ignore_ascii_case("storageName") => vec![s.clone()],
                _ => storages_in(v),
            })
            .collect(),
        Value::Array(a) => a.iter().flat_map(storages_in).collect(),
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_storages_are_found() {
        let q = json!({"joins": [{"storage": "salaries"}], "subQueries": [{"condition": {"conditions": [{"x": {"storage": "secrets"}}]}}]});
        assert_eq!(storages_in(&q), vec!["salaries", "secrets"]);
    }

    #[test]
    fn every_field_of_a_condition_and_a_sort_is_seen() {
        let q = json!({
            "condition": {"operator": "AND", "conditions": [{"field": "stage", "value": "field"}, {"operator": "OR", "conditions": [{"field": "nope"}]}]},
            "sort": [{"property": "createdAt", "direction": "DESC"}], "page": 0,
        });
        assert_eq!(fields_in(&q), vec!["stage", "nope", "createdAt"]);
        assert!(fields_in(&json!({"page": 0})).is_empty());
    }

    #[test]
    fn a_page_is_bounded_and_follows_no_relation() {
        let Value::Object(mut q) = json!({"size": 1000000, "eager": true, "eagerFields": ["owner"]}) else { unreachable!() };
        tidy_query(&mut q);
        assert_eq!(Value::Object(q), json!({"size": 2000, "eager": false}));
    }
}
