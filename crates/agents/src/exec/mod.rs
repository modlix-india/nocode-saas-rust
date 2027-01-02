//! agents-exec: runs an agent's scripts for the person chatting, and is the gatekeeper between a
//! script and the platform.
//!
//! Only the chat loop (nocode-ai) calls it, on `/internal` routes, passing the person's own
//! sign-in. That sign-in stays here: the script's requests come back on the connection to
//! agents-box and are decided and made by [`gate`].

pub mod build;
pub mod cards;
pub mod files;
pub mod gate;
pub mod outside;
pub mod platform_calls;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use dashmap::DashMap;
use http::{HeaderMap, StatusCode};
use parking_lot::Mutex;
use platform::app::Service;
use platform::config::{RegistryConfig, SecurityConfig, ServerConfig, TelemetryConfig, UpstreamConfig};
use platform::error::AppError;
use platform::health::Health;
use platform::http::with_route;
use platform::registry::Registry;
use platform::security::{CallerContext, ContextAuthentication, SecurityClient, SecurityRefused};
use platform::upstream::Upstream;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};

use crate::definition::{self, Agent};
use crate::lines::{self, line, Splitter};
use crate::clis;
use crate::protocol::{Answer, AnswerError, Fetch, Fetched, FromScript, RunRequest, Setup, BOX_TOKEN_HEADER};
use files::{Files, FilesSection, Folder};
use gate::Gate;
use platform_calls::{Builder, Person, PlatformCalls, DRAFT};

pub const NAME: &str = "agents-exec";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub telemetry: TelemetryConfig,
    pub registry: RegistryConfig,
    pub security: SecurityConfig,
    pub internal: InternalSection,
    pub core: CoreSection,
    pub builder: BuilderSection,
    #[serde(rename = "box")]
    pub sandbox: BoxClient,
    pub files: FilesSection,
    pub limits: Limits,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig { port: 8115, ..Default::default() },
            telemetry: TelemetryConfig::default(),
            registry: RegistryConfig::default(),
            security: SecurityConfig::default(),
            internal: InternalSection::default(),
            core: CoreSection::default(),
            builder: BuilderSection::default(),
            sandbox: BoxClient::default(),
            files: FilesSection::default(),
            limits: Limits::default(),
        }
    }
}

/// Who may call: the platform's own units, by the shared service token.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InternalSection {
    #[serde(skip_serializing)]
    pub service_token: Option<String>,
    /// Takes calls without a token when none is configured. For a developer's own machine only.
    pub allow_without_token: bool,
}

/// core-exec: runs server functions, reads storages, and holds the agents' definitions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreSection {
    pub upstream: UpstreamConfig,
    pub timeout_seconds: u64,
}

impl Default for CoreSection {
    fn default() -> Self {
        Self { upstream: UpstreamConfig::One("lighthouse:CORE-EXEC".into()), timeout_seconds: 130 }
    }
}

/// The units an agent that builds apps reaches (`build.rs`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BuilderSection {
    pub ui: UpstreamConfig,
    pub core: UpstreamConfig,
    pub security: UpstreamConfig,
    pub files: UpstreamConfig,
}

impl Default for BuilderSection {
    fn default() -> Self {
        let at = |app: &str| UpstreamConfig::One(format!("lighthouse:{app}"));
        Self { ui: at("UI-EDITOR"), core: at("CORE-EDITOR"), security: at("SECURITY-ADMIN"), files: at("FILES-MANAGE") }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BoxClient {
    /// agents-box, `http://<sandbox machine>:8116`.
    pub url: String,
    #[serde(skip_serializing)]
    pub token: String,
}

/// What one answer (one message of the person) may use.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    pub scripts: u32,
    pub calls: u32,
    pub rows: u64,
    /// Files brought in or kept.
    pub files: u32,
    /// The most changes on one card.
    pub changes_per_card: usize,
    /// How long a card waits for the person.
    pub card_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { scripts: 30, calls: 500, rows: 50_000, files: 2000, changes_per_card: 100, card_seconds: 300 }
    }
}

impl Limits {
    /// Making a website is many small steps (build, look, correct) where a question is a few: an agent that builds
    /// gets three times the scripts and requests.
    fn of(&self, agent: &Agent) -> Self {
        let more = if agent.builds.is_empty() { 1 } else { 3 };
        Self { scripts: self.scripts * more, calls: self.calls * more, ..self.clone() }
    }
}

/// What one chat has used in the answer being written, and its open cards.
#[derive(Default)]
pub struct Live {
    used: Mutex<Used>,
    /// What the chat loop was asked and has not answered: cards, searches.
    waits: Mutex<HashMap<String, oneshot::Sender<Value>>>,
    /// Addresses a search found or the person wrote, which `read_page` may open.
    seen: Mutex<HashSet<String>>,
    touched: Mutex<Option<Instant>>,
}

#[derive(Default, Clone, Debug, PartialEq)]
pub struct Used {
    answer: String,
    pub scripts: u32,
    pub calls: u32,
    pub rows: u64,
    pub files: u32,
}

/// The most addresses remembered for one chat.
const SEEN: usize = 2000;

impl Live {
    /// Counts a script of `answer`; a new answer starts from nothing. False: too many.
    fn script(&self, answer: &str, limits: &Limits) -> bool {
        *self.touched.lock() = Some(Instant::now());
        let mut u = self.used.lock();
        if u.answer != answer {
            *u = Used { answer: answer.to_string(), ..Default::default() };
        }
        u.scripts += 1;
        u.scripts <= limits.scripts
    }

    fn call(&self, limits: &Limits) -> bool {
        let mut u = self.used.lock();
        u.calls += 1;
        u.calls <= limits.calls
    }

    fn rows(&self, n: u64, limits: &Limits) -> bool {
        let mut u = self.used.lock();
        u.rows += n;
        u.rows <= limits.rows
    }

    fn used(&self) -> Used {
        self.used.lock().clone()
    }

    fn file(&self, limits: &Limits) -> bool {
        let mut u = self.used.lock();
        u.files += 1;
        u.files <= limits.files
    }

    fn wait_for(&self, id: &str) -> oneshot::Receiver<Value> {
        let (tx, rx) = oneshot::channel();
        self.waits.lock().insert(id.to_string(), tx);
        rx
    }

    fn answered(&self, id: &str) -> Option<oneshot::Sender<Value>> {
        self.waits.lock().remove(id)
    }

    fn see<'a>(&self, urls: impl Iterator<Item = &'a str>) {
        let mut seen = self.seen.lock();
        for u in urls.filter(|u| u.len() <= 2000) {
            if seen.len() < SEEN {
                seen.insert(u.to_string());
            }
        }
    }

    fn has_seen(&self, url: &str) -> bool {
        self.seen.lock().contains(url)
    }
}

/// agents-box, as the gatekeeper uses it.
#[derive(Clone)]
pub struct BoxCalls {
    http: reqwest::Client,
    cfg: BoxClient,
}

impl BoxCalls {
    async fn send<T: Serialize>(&self, method: http::Method, path: &str, body: Option<&T>) -> reqwest::Result<reqwest::Response> {
        let url = format!("{}/box{path}", self.cfg.url.trim_end_matches('/'));
        let mut rb = self.http.request(method, url).header(BOX_TOKEN_HEADER, &self.cfg.token);
        if let Some(b) = body {
            rb = rb.json(b);
        }
        rb.send().await
    }

    /// One web request, from the sandbox machine.
    pub async fn fetch(&self, fetch: &Fetch) -> Result<Fetched, AnswerError> {
        let lost = |_| AnswerError::status("The site could not be reached.", 502);
        let resp = self.send(http::Method::POST, "/fetch", Some(fetch)).await.map_err(lost)?;
        if resp.status().is_success() {
            return resp.json().await.map_err(lost);
        }
        let said: Value = resp.json().await.unwrap_or_default();
        Err(AnswerError::status(said.get("message").and_then(Value::as_str).unwrap_or("The site could not be reached."), 502))
    }
}

pub struct Inner {
    cfg: Config,
    security: SecurityClient,
    calls: PlatformCalls,
    sandbox: BoxCalls,
    files: Option<Files>,
    live: DashMap<String, Arc<Live>>,
}

pub type AppState = Arc<Inner>;

pub fn state(cfg: Config, registry: Option<&Registry>) -> Result<AppState> {
    let core = Upstream::from_config(&cfg.core.upstream, registry)?;
    let at = |u: &UpstreamConfig| Upstream::from_config(u, registry);
    let builder = Builder { ui: at(&cfg.builder.ui)?, core: at(&cfg.builder.core)?, security: at(&cfg.builder.security)?, files: at(&cfg.builder.files)? };
    Ok(Arc::new(Inner {
        security: SecurityClient::from_config(&cfg.security, registry)?,
        calls: PlatformCalls::new(core, builder, Duration::from_secs(cfg.core.timeout_seconds.max(1)))?,
        sandbox: BoxCalls { http: reqwest::Client::builder().connect_timeout(Duration::from_secs(5)).build()?, cfg: cfg.sandbox.clone() },
        files: Files::new(&cfg.files),
        live: DashMap::new(),
        cfg,
    }))
}

const BASE: &str = "/api/agents/internal/{app}/{name}";

pub fn router(st: AppState) -> Router {
    Router::new()
        .route(BASE, get(describe))
        .route("/api/agents/internal/{app}/{name}/sessions/{session}/run", post(run_script))
        .route("/api/agents/internal/{app}/{name}/sessions/{session}/reply", post(reply))
        .route("/api/agents/internal/{app}/{name}/sessions/{session}/files", get(list_files))
        .route(
            "/api/agents/internal/{app}/{name}/sessions/{session}/files/{*path}",
            get(read_file).put(keep_file).delete(drop_file).layer(DefaultBodyLimit::max((st.cfg.files.max_file_mb as usize + 1) << 20)),
        )
        .route("/api/agents/internal/{app}/{name}/sessions/{session}/stop", post(stop))
        .route("/api/agents/internal/{app}/{name}/sessions/{session}", delete(close))
        .layer(middleware::from_fn_with_state(st.clone(), only_units))
        .with_state(st)
}

/// Sent by the chat loop when a builder tries out an agent: its draft definition, with the app's live
/// functions and data ([`DRAFT`] is the whole draft surface).
const AGENT_DRAFT: &str = "x-agent-draft";

/// Marks a request the public edge passed on (`core::internal_guard`).
async fn only_units(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if !platform::service_token::admits(req.headers(), st.cfg.internal.service_token.as_deref(), st.cfg.internal.allow_without_token) {
        return AppError::new(StatusCode::FORBIDDEN, "This route is for the platform's own services").into_response();
    }
    next.run(req).await
}

/// The person, the agent they may use, and their key for this chat.
struct Chat {
    agent: Arc<Agent>,
    person: Person,
    key: String,
    folder: Folder,
}

fn error(status: StatusCode, message: &str) -> AppError {
    AppError::new(status, message)
}

/// Whether this person may use this agent.
fn may_use(agent: &Agent, auth: &ContextAuthentication) -> bool {
    let level = auth.client_level_type.as_deref().unwrap_or("");
    agent.levels.iter().any(|l| l.eq_ignore_ascii_case(level))
        && (agent.authority.is_empty() || auth.has_authority(&agent.authority))
}

/// Names a session without saying whose it is, and never the same for two people, two companies,
/// two apps or two agents.
fn session_key(auth: &ContextAuthentication, agent: &Agent, session: &str) -> String {
    let mut h = Sha256::new();
    for part in [auth.client_code(), &auth.user.id.to_string(), &agent.app, &agent.name, session] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(h.finalize())
}

impl Inner {
    async fn chat(&self, h: &HeaderMap, app: &str, name: &str, session: &str) -> Result<Chat, AppError> {
        let caller = CallerContext::from_headers(h, self.cfg.server.port);
        let auth = self.security.context_authentication(&caller).await.map_err(|e| {
            if e.downcast_ref::<SecurityRefused>().is_some() {
                return error(StatusCode::UNAUTHORIZED, "Not signed in");
            }
            tracing::error!(error = %format!("{e:#}"), "security did not answer");
            error(StatusCode::BAD_GATEWAY, "Sign-in could not be checked")
        })?;
        if !auth.authenticated || auth.user.id == 0 {
            return Err(error(StatusCode::UNAUTHORIZED, "Not signed in"));
        }
        if caller.app_code.as_deref() != Some(app) {
            return Err(error(StatusCode::FORBIDDEN, "You may not use this agent"));
        }
        if !definition::plain(name) {
            return Err(error(StatusCode::NOT_FOUND, "No such agent"));
        }
        let on = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let person = Person::new(caller, &auth, on(DRAFT));
        let found = self.calls.agent(&person, name, on(AGENT_DRAFT)).await.map_err(refused)?;
        let Some(found) = found else {
            return Err(error(StatusCode::NOT_FOUND, "No such agent"));
        };
        let agent = definition::from_doc(&found).map_err(|e| {
            tracing::error!(app, name, error = %format!("{e:#}"), "agent definition");
            error(StatusCode::INTERNAL_SERVER_ERROR, "This agent is not set up correctly")
        })?;
        if agent.app != app || !may_use(&agent, &auth) {
            return Err(error(StatusCode::FORBIDDEN, "You may not use this agent"));
        }
        let key = session_key(&auth, &agent, session);
        let folder = Folder { client: auth.client_code().to_string(), user: auth.user.id, app: app.to_string(), session: session.to_string() };
        Ok(Chat { person, agent: Arc::new(agent), key, folder })
    }

    fn live(&self, key: &str) -> Arc<Live> {
        self.live.entry(key.to_string()).or_default().clone()
    }

    async fn to_box<T: Serialize>(&self, method: http::Method, key: &str, what: &str, body: Option<&T>) -> reqwest::Result<reqwest::Response> {
        self.sandbox.send(method, &format!("/sessions/{key}{what}"), body).await
    }

    async fn answer_script(&self, key: &str, answer: &Answer) {
        match self.to_box(http::Method::POST, key, "/answer", Some(answer)).await {
            Ok(r) if r.status().is_success() => {}
            // The script ended meanwhile (stopped, or out of time).
            Ok(r) => tracing::debug!(status = r.status().as_u16(), "answer not taken"),
            Err(e) => tracing::warn!(error = %e, "answer not sent"),
        }
    }

    fn sweep(&self) {
        let old = Duration::from_secs(3600);
        self.live.retain(|_, l| l.touched.lock().is_none_or(|t| t.elapsed() < old) || Arc::strong_count(l) > 1);
    }
}

/// `GET ...`: what the chat loop needs to talk as this agent.
async fn describe(State(st): State<AppState>, Path((app, name)): Path<(String, String)>, h: HeaderMap) -> Response {
    let r = st.chat(&h, &app, &name, "").await.map(|c| Json(json!(*c.agent)).into_response());
    with_route(r.unwrap_or_else(IntoResponse::into_response), BASE)
}

#[derive(Debug, Deserialize)]
pub struct Script {
    pub script: String,
    /// Names the answer this script belongs to; its limits are counted per answer.
    pub answer: String,
    /// Addresses the person wrote in this chat, which the script may open.
    #[serde(default)]
    pub named: Vec<String>,
}

/// What the runner prepares for this agent's scripts.
fn setup(agent: &Agent, files: bool) -> Setup {
    let mut env = BTreeMap::new();
    for (mine, known) in agent.clis.iter().filter_map(|c| Some((c, clis::find(&c.name)?))) {
        env.extend(mine.env.clone());
        if !known.key.is_empty() {
            env.insert(known.key.clone(), clis::STAND_IN.to_string());
        }
    }
    if agent.memory && files {
        env.insert("MODLIX_MEMORY".into(), files::memory_path(&agent.name));
    }
    Setup { files: agent.files && files, net: agent.uses_internet(), env }
}

const RUN: &str = "/api/agents/internal/{app}/{name}/sessions/{session}/run";

async fn run_script(
    State(st): State<AppState>,
    Path((app, name, session)): Path<(String, String, String)>,
    h: HeaderMap,
    Json(script): Json<Script>,
) -> Response {
    let r = start(st, &h, &app, &name, &session, script).await;
    with_route(r.unwrap_or_else(IntoResponse::into_response), RUN)
}

async fn start(st: AppState, h: &HeaderMap, app: &str, name: &str, session: &str, script: Script) -> Result<Response, AppError> {
    let chat = st.chat(h, app, name, session).await?;
    let live = st.live(&chat.key);
    let limits = st.cfg.limits.of(&chat.agent);
    if !live.script(&script.answer, &limits) {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("This answer already ran {} scripts. Answer with what you have.", limits.scripts),
        ));
    }
    live.see(script.named.iter().map(String::as_str));
    let body = RunRequest { script: script.script, setup: setup(&chat.agent, st.files.is_some()) };
    let resp = st.to_box(http::Method::POST, &chat.key, "/run", Some(&body)).await.map_err(|e| {
        tracing::error!(error = %e, "agents-box did not answer");
        error(StatusCode::BAD_GATEWAY, "The sandbox did not answer")
    })?;
    if !resp.status().is_success() {
        let status = resp.status();
        let said: Value = resp.json().await.unwrap_or_default();
        let message = said.get("message").and_then(Value::as_str).unwrap_or("The sandbox refused the script");
        return Err(error(StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY), message));
    }
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(carry(st, chat, live, resp, tx));
    Ok(lines::response(rx))
}

/// Passes the script's lines to the chat loop and answers its requests, until it ends.
async fn carry(st: AppState, chat: Chat, live: Arc<Live>, mut resp: reqwest::Response, tx: mpsc::Sender<Bytes>) {
    let began = Instant::now();
    let gate = Arc::new(Gate {
        agent: chat.agent.clone(),
        person: chat.person,
        calls: st.calls.clone(),
        live: live.clone(),
        limits: st.cfg.limits.of(&chat.agent),
        sandbox: st.sandbox.clone(),
        files: st.files.clone(),
        folder: chat.folder.clone(),
        built: Mutex::default(),
        out: tx.clone(),
    });
    let mut lines = Splitter::default();
    let mut ended = false;
    'read: loop {
        let chunk = tokio::select! {
            c = resp.chunk() => c,
            // The chat loop went away (the person pressed Stop): dropping `resp` ends the script.
            _ = tx.closed() => break,
        };
        let Ok(Some(chunk)) = chunk else { break };
        lines.push(&chunk);
        if lines.too_long() {
            break;
        }
        while let Some(text) = lines.next_line() {
            match serde_json::from_slice::<FromScript>(&text) {
                Ok(FromScript::Ask { id, op, body }) => {
                    let (st, gate, key) = (st.clone(), gate.clone(), chat.key.clone());
                    tokio::spawn(async move {
                        let result = gate.decide(&op, body).await;
                        st.answer_script(&key, &Answer::from_result(id, result)).await;
                    });
                }
                Ok(FromScript::End { ok, error, ms }) => {
                    ended = true;
                    let used = live.used();
                    tracing::info!(
                        agent = chat.agent.name, app = chat.agent.app, user = gate.person.user_id, client = gate.person.client_code,
                        ok, ms, scripts = used.scripts, calls = used.calls, rows = used.rows, "script ended"
                    );
                    metrics::counter!("agents_scripts_total", "ok" => if ok { "true" } else { "false" }).increment(1);
                    let _ = tx
                        .send(line(&json!({"t": "end", "ok": ok, "error": error, "ms": ms,
                                           "used": {"scripts": used.scripts, "calls": used.calls, "rows": used.rows}})))
                        .await;
                    break 'read;
                }
                Ok(other) => {
                    if tx.send(line(&other)).await.is_err() {
                        break 'read;
                    }
                }
                Err(_) => {}
            }
        }
    }
    if !ended {
        let _ = tx
            .send(line(&json!({"t": "end", "ok": false, "error": "The sandbox connection was lost.",
                               "ms": began.elapsed().as_millis() as u64})))
            .await;
    }
}

#[derive(Debug, Deserialize)]
struct Reply {
    id: String,
    /// A card: true or false. A search: `{results}` or `{error}`.
    value: Value,
}

/// `POST .../reply`: the chat loop's answer to a card or a search. The key is the person's, so
/// nobody else can answer.
async fn reply(State(st): State<AppState>, Path((app, name, session)): Path<(String, String, String)>, h: HeaderMap, Json(a): Json<Reply>) -> Response {
    let r = async {
        let chat = st.chat(&h, &app, &name, &session).await?;
        let waiting = st.live.get(&chat.key).and_then(|l| l.answered(&a.id));
        if waiting.is_some_and(|tx| tx.send(a.value).is_ok()) {
            Ok(StatusCode::NO_CONTENT.into_response())
        } else {
            Err(error(StatusCode::GONE, "This is no longer waited for"))
        }
    }
    .await;
    with_route(r.unwrap_or_else(IntoResponse::into_response), "/api/agents/internal/{app}/{name}/sessions/{session}/reply")
}

const FILES: &str = "/api/agents/internal/{app}/{name}/sessions/{session}/files/{path}";

type FileAt = (String, String, String, String);

impl Inner {
    /// The person's files, for the page beside the chat. What the agent itself has is decided in the gate.
    async fn files_of(&self, h: &HeaderMap, app: &str, name: &str, session: &str) -> Result<(Folder, &Files), AppError> {
        let chat = self.chat(h, app, name, session).await?;
        match &self.files {
            Some(f) if chat.agent.files => Ok((chat.folder, f)),
            _ => Err(error(StatusCode::NOT_FOUND, "This agent keeps no files")),
        }
    }
}

fn refused(e: AnswerError) -> AppError {
    error(StatusCode::from_u16(e.status.unwrap_or(500)).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &e.message)
}

async fn list_files(State(st): State<AppState>, Path((app, name, session)): Path<(String, String, String)>, h: HeaderMap) -> Response {
    let r = async {
        let (folder, files) = st.files_of(&h, &app, &name, &session).await?;
        Ok::<_, AppError>(Json(files.list(&folder).await.map_err(refused)?).into_response())
    };
    with_route(r.await.unwrap_or_else(IntoResponse::into_response), "/api/agents/internal/{app}/{name}/sessions/{session}/files")
}

async fn read_file(State(st): State<AppState>, Path((app, name, session, path)): Path<FileAt>, h: HeaderMap) -> Response {
    let r = async {
        let (folder, files) = st.files_of(&h, &app, &name, &session).await?;
        let (body, _) = files.get(&folder, &path).await.map_err(refused)?;
        // Never a type a browser would run: who shows it decides.
        Ok::<_, AppError>(([(http::header::CONTENT_TYPE, "application/octet-stream")], body).into_response())
    };
    with_route(r.await.unwrap_or_else(IntoResponse::into_response), FILES)
}

async fn keep_file(State(st): State<AppState>, Path((app, name, session, path)): Path<FileAt>, h: HeaderMap, body: Bytes) -> Response {
    let r = async {
        let (folder, files) = st.files_of(&h, &app, &name, &session).await?;
        files.put(&folder, &path, body).await.map_err(refused)?;
        Ok::<_, AppError>(StatusCode::NO_CONTENT.into_response())
    };
    with_route(r.await.unwrap_or_else(IntoResponse::into_response), FILES)
}

async fn drop_file(State(st): State<AppState>, Path((app, name, session, path)): Path<FileAt>, h: HeaderMap) -> Response {
    let r = async {
        let (folder, files) = st.files_of(&h, &app, &name, &session).await?;
        files.delete(&folder, &path).await.map_err(refused)?;
        Ok::<_, AppError>(StatusCode::NO_CONTENT.into_response())
    };
    with_route(r.await.unwrap_or_else(IntoResponse::into_response), FILES)
}

async fn stop(State(st): State<AppState>, Path((app, name, session)): Path<(String, String, String)>, h: HeaderMap) -> Response {
    passed(&st, &h, (&app, &name, &session), http::Method::POST, false).await
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Close {
    /// The chat itself is deleted, so its own files go too.
    forget: bool,
}

async fn close(
    State(st): State<AppState>, Path((app, name, session)): Path<(String, String, String)>, Query(q): Query<Close>, h: HeaderMap,
) -> Response {
    passed(&st, &h, (&app, &name, &session), http::Method::DELETE, q.forget).await
}

async fn passed(st: &AppState, h: &HeaderMap, at: (&str, &str, &str), method: http::Method, forget: bool) -> Response {
    let r = async {
        let chat = st.chat(h, at.0, at.1, at.2).await?;
        let closing = method == http::Method::DELETE;
        if closing {
            st.live.remove(&chat.key);
        }
        st.to_box::<Value>(method, &chat.key, if closing { "" } else { "/stop" }, None)
            .await
            .map_err(|_| error(StatusCode::BAD_GATEWAY, "The sandbox did not answer"))?;
        if let (true, Some(files)) = (forget, &st.files) {
            files.forget_session(&chat.folder).await.map_err(refused)?;
        }
        Ok::<_, AppError>(StatusCode::NO_CONTENT.into_response())
    }
    .await;
    with_route(r.unwrap_or_else(IntoResponse::into_response), "/api/agents/internal/{app}/{name}/sessions/{session}")
}

pub async fn run() -> Result<()> {
    let loaded = platform::config::load_async::<Config>(NAME).await?;
    let telemetry = platform::telemetry::init(NAME, &loaded.config.telemetry)?;
    loaded.log_source(NAME);
    let cfg = loaded.config;
    if cfg.sandbox.url.is_empty() || cfg.sandbox.token.is_empty() {
        bail!("[box] url and token are needed: where agents-box is, and its secret");
    }
    let registry = if cfg.registry.register || !cfg.registry.zones.is_empty() {
        Some(Registry::new(&cfg.registry, cfg.server.port)?)
    } else {
        None
    };
    let st = state(cfg.clone(), registry.as_ref())?;
    {
        let st = st.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(300)).await;
                st.sweep();
            }
        });
    }
    let health = Health::new(telemetry.metrics.clone());
    Service { name: NAME.to_string(), server: cfg.server.clone(), telemetry, health, registry, cors: false }.run(router(st)).await
}

#[cfg(test)]
mod tests;
