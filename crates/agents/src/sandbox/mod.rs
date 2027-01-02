//! agents-box: the sealed containers scripts run in.
//!
//! One container per session, started with its first script and kept while the session is active:
//! between scripts, while a card waits for the person, between messages. It goes after
//! `idle_minutes` without a script, or when agents-exec says the session is over. Stopping a
//! script ends the script, not the container.
//!
//! The unit knows no person, no app and no address of ours. It sees an opaque session key, a
//! script, and the requests it carries out to agents-exec.

mod docker;
pub mod fetch;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use axum::{Json, Router};
use bytes::Bytes;
use dashmap::DashMap;
use futures::FutureExt;
use http::StatusCode;
use parking_lot::Mutex;
use platform::app::Service;
use platform::config::{ServerConfig, TelemetryConfig};
use platform::error::AppError;
use platform::health::Health;
use platform::http::with_route;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};

use crate::lines::{self, line, Splitter};
use crate::protocol::{Answer, Fetch, FromScript, RunRequest, BOX_TOKEN_HEADER};
use platform::service_token::same;

pub const NAME: &str = "agents-box";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub telemetry: TelemetryConfig,
    #[serde(rename = "box")]
    pub sandbox: BoxSection,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig { port: 8116, ..Default::default() },
            telemetry: TelemetryConfig::default(),
            sandbox: BoxSection::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BoxSection {
    /// What agents-exec must present. Blank: the unit does not start.
    #[serde(skip_serializing)]
    pub token: String,
    /// Tells apart the boxes of one machine, such as `dev` and `stage`: each removes only its own containers.
    pub instance: String,
    pub docker: String,
    pub image: String,
    /// The container runtime. `runsc` is gVisor: the script talks to gVisor's kernel, not ours.
    pub runtime: String,
    /// Lets a runtime other than gVisor be used. For a developer's own machine only.
    pub allow_weak_runtime: bool,
    pub memory_mb: u32,
    pub cpus: f32,
    pub processes: u32,
    /// The size of `/work`, and of `/files`. What they hold counts towards the memory.
    pub work_mb: u32,
    pub files_mb: u32,
    /// How long one script may work. Time it spends waiting for an answer does not count.
    pub script_seconds: u64,
    /// The longest a script may last in all, waiting included.
    pub script_total_seconds: u64,
    pub idle_minutes: u64,
    pub max_containers: usize,
    /// The most one script may print; the rest is dropped.
    pub max_output_bytes: usize,
}

impl Default for BoxSection {
    fn default() -> Self {
        Self {
            token: String::new(),
            instance: String::new(),
            docker: "docker".into(),
            image: "modlix-agent-python:local".into(),
            runtime: "runsc".into(),
            allow_weak_runtime: false,
            memory_mb: 768,
            cpus: 1.0,
            processes: 128,
            work_mb: 256,
            files_mb: 200,
            script_seconds: 60,
            script_total_seconds: 1500,
            idle_minutes: 30,
            max_containers: 20,
            max_output_bytes: 200_000,
        }
    }
}

impl BoxSection {
    pub fn check(&self) -> Result<()> {
        if self.token.trim().len() < 16 {
            bail!("[box] token is not set (at least 16 characters): anybody could run scripts here");
        }
        if self.instance.len() > 20 || !self.instance.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
            bail!("[box] instance is a short word of small letters and digits");
        }
        if self.runtime != "runsc" && !self.allow_weak_runtime {
            bail!("[box] runtime is {:?}, not gVisor (runsc); only a developer's machine may set allow_weak_runtime", self.runtime);
        }
        Ok(())
    }
}

/// One session's container.
struct Session {
    container: String,
    started: tokio::sync::Mutex<bool>,
    /// Held while a script runs: one at a time.
    busy: Arc<tokio::sync::Mutex<()>>,
    used: Mutex<Instant>,
    /// Where answers for the running script go.
    answers: Mutex<Option<mpsc::UnboundedSender<Answer>>>,
    stop: Notify,
}

pub struct Inner {
    cfg: BoxSection,
    web: reqwest::Client,
    sessions: DashMap<String, Arc<Session>>,
}

pub type AppState = Arc<Inner>;

pub fn state(cfg: BoxSection) -> AppState {
    Arc::new(Inner { cfg, web: fetch::client().expect("a client with fixed settings"), sessions: DashMap::new() })
}

pub fn router(st: AppState) -> Router {
    Router::new()
        .route("/box/sessions/{key}/run", post(run_script))
        .route("/box/sessions/{key}/answer", post(answer))
        .route("/box/sessions/{key}/stop", post(stop))
        .route("/box/sessions/{key}", delete(close))
        .route("/box/fetch", post(open_site))
        // An answer may hold a whole file.
        .layer(DefaultBodyLimit::max(lines::MAX_LINE))
        .layer(middleware::from_fn_with_state(st.clone(), only_agents_exec))
        .with_state(st)
}

async fn only_agents_exec(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let got = req.headers().get(BOX_TOKEN_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !same(&st.cfg.token, got) {
        return AppError::new(StatusCode::FORBIDDEN, "Not allowed").into_response();
    }
    next.run(req).await
}

fn refused(status: StatusCode, message: &str, route: &'static str) -> Response {
    with_route(AppError::new(status, message).into_response(), route)
}

fn valid(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Inner {
    fn session(&self, key: &str) -> Arc<Session> {
        self.sessions
            .entry(key.to_string())
            .or_insert_with(|| {
                Arc::new(Session {
                    container: docker::name(&self.cfg, key),
                    started: tokio::sync::Mutex::new(false),
                    busy: Arc::new(tokio::sync::Mutex::new(())),
                    used: Mutex::new(Instant::now()),
                    answers: Mutex::new(None),
                    stop: Notify::new(),
                })
            })
            .clone()
    }

    /// Makes sure the session's container runs. True when it had to start one.
    async fn ready(&self, s: &Session) -> Result<bool> {
        let mut started = s.started.lock().await;
        if *started && docker::alive(&self.cfg, &s.container).await {
            return Ok(false);
        }
        docker::remove(&self.cfg, &s.container).await;
        docker::start(&self.cfg, &s.container).await?;
        *started = true;
        Ok(true)
    }

    /// Room for one more container: the one idle longest makes way.
    async fn make_room(&self, key: &str) -> bool {
        if self.sessions.contains_key(key) || self.sessions.len() < self.cfg.max_containers {
            return true;
        }
        let oldest = self
            .sessions
            .iter()
            .filter(|e| e.busy.try_lock().is_ok())
            .min_by_key(|e| *e.used.lock())
            .map(|e| e.key().clone());
        match oldest {
            Some(k) => {
                self.drop_session(&k).await;
                true
            }
            None => false,
        }
    }

    async fn drop_session(&self, key: &str) -> bool {
        let Some((_, s)) = self.sessions.remove(key) else { return false };
        s.stop.notify_one();
        docker::remove(&self.cfg, &s.container).await;
        true
    }

    /// Ends the containers nobody used for a while.
    async fn sweep(&self) {
        let limit = Duration::from_secs(self.cfg.idle_minutes * 60);
        let idle: Vec<String> = self
            .sessions
            .iter()
            .filter(|e| e.busy.try_lock().is_ok() && e.used.lock().elapsed() > limit)
            .map(|e| e.key().clone())
            .collect();
        for key in idle {
            self.drop_session(&key).await;
        }
        metrics::gauge!("agents_box_containers").set(self.sessions.len() as f64);
    }
}

const RUN: &str = "/box/sessions/{key}/run";
const GONE: &str = "nobody is listening any more";

async fn run_script(State(st): State<AppState>, Path(key): Path<String>, Json(req): Json<RunRequest>) -> Response {
    if !valid(&key) {
        return refused(StatusCode::BAD_REQUEST, "Not a session key", RUN);
    }
    if !st.make_room(&key).await {
        return refused(StatusCode::SERVICE_UNAVAILABLE, "Every sandbox is busy, try again in a moment", RUN);
    }
    let s = st.session(&key);
    let Ok(busy) = s.busy.clone().try_lock_owned() else {
        return refused(StatusCode::CONFLICT, "A script is already running in this session", RUN);
    };
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let _busy = busy;
        let end = match st.ready(&s).await {
            Ok(fresh) => {
                let _ = tx.send(line(&FromScript::Start { fresh })).await;
                run_in(&st.cfg, &s, &req, &tx).await
            }
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "no container");
                FromScript::End { ok: false, error: Some("The sandbox could not be started.".into()), ms: 0 }
            }
        };
        *s.answers.lock() = None;
        *s.used.lock() = Instant::now();
        let _ = tx.send(line(&end)).await;
    });
    with_route(lines::response(rx), RUN)
}

/// Runs the script and passes its lines on; what comes back is its end.
async fn run_in(cfg: &BoxSection, s: &Session, req: &RunRequest, tx: &mpsc::Sender<Bytes>) -> FromScript {
    let failed = |m: &str| FromScript::End { ok: false, error: Some(m.to_string()), ms: 0 };
    let mut child = match docker::runner(cfg, &s.container) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "docker exec");
            return failed("The sandbox could not be reached.");
        }
    };
    let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return failed("The sandbox could not be reached.");
    };
    if stdin.write_all(&line(req)).await.is_err() {
        return failed("The sandbox could not be reached.");
    }
    // A stop meant for the script before this one.
    let _ = s.stop.notified().now_or_never();
    let (answer_tx, mut answer_rx) = mpsc::unbounded_channel::<Answer>();
    *s.answers.lock() = Some(answer_tx);

    let (mut held, mut chunk) = (Splitter::default(), vec![0u8; 64 * 1024]);
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let began = Instant::now();
    let (mut worked, mut last) = (Duration::ZERO, Instant::now());
    let (mut waiting, mut printed) = (0usize, 0usize);
    let why = 'script: loop {
        tokio::select! {
            got = stdout.read(&mut chunk) => match got {
                Ok(n) if n > 0 => {
                    held.push(&chunk[..n]);
                    // A script can write to the pipe itself, and never end its line.
                    if held.too_long() {
                        break "It sent too much at once.";
                    }
                    while let Some(text) = held.next_line() {
                        match serde_json::from_slice::<FromScript>(&text) {
                            Ok(FromScript::End { ok, error, .. }) => {
                                // The runner ends itself here. A script that only said so does not.
                                if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
                                    docker::end_script(cfg, &s.container).await;
                                }
                                return FromScript::End { ok, error, ms: began.elapsed().as_millis() as u64 };
                            }
                            Ok(FromScript::Out { text }) => {
                                let before = printed;
                                printed += text.len();
                                if before < cfg.max_output_bytes && tx.send(line(&FromScript::Out { text })).await.is_err() {
                                    break 'script GONE;
                                }
                            }
                            Ok(ask @ FromScript::Ask { .. }) => {
                                waiting += 1;
                                if tx.send(line(&ask)).await.is_err() {
                                    break 'script GONE;
                                }
                            }
                            // `Start` is ours to say, and a line that is not one of these is a
                            // script writing to the pipe itself.
                            _ => {}
                        }
                    }
                }
                _ => break "",
            },
            Some(a) = answer_rx.recv() => {
                waiting = waiting.saturating_sub(1);
                if stdin.write_all(&line(&a)).await.is_err() {
                    break "";
                }
            }
            _ = s.stop.notified() => break "It was stopped.",
            _ = tick.tick() => {
                if waiting == 0 {
                    worked += last.elapsed();
                }
                last = Instant::now();
                if worked > Duration::from_secs(cfg.script_seconds) {
                    break "It took too long";
                }
                if began.elapsed() > Duration::from_secs(cfg.script_total_seconds) {
                    break "It waited too long";
                }
                if tx.is_closed() {
                    break GONE;
                }
            }
        }
    };
    docker::end_script(cfg, &s.container).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    let error = match why {
        "It took too long" => format!("The script was stopped after {} seconds of work. Do less in one script.", cfg.script_seconds),
        "It waited too long" => "The script was stopped: it waited too long.".to_string(),
        "" => format!("The script was killed. It most likely used more than its {} MB of memory (files in /work count).", cfg.memory_mb),
        other => other.to_string(),
    };
    FromScript::End { ok: false, error: Some(error), ms: began.elapsed().as_millis() as u64 }
}

async fn answer(State(st): State<AppState>, Path(key): Path<String>, Json(a): Json<Answer>) -> Response {
    const ROUTE: &str = "/box/sessions/{key}/answer";
    let sent = st.sessions.get(&key).is_some_and(|s| s.answers.lock().as_ref().is_some_and(|tx| tx.send(a).is_ok()));
    if sent {
        with_route(StatusCode::NO_CONTENT.into_response(), ROUTE)
    } else {
        refused(StatusCode::NOT_FOUND, "No script is waiting", ROUTE)
    }
}

async fn stop(State(st): State<AppState>, Path(key): Path<String>) -> Response {
    if let Some(s) = st.sessions.get(&key) {
        if s.busy.try_lock().is_err() {
            s.stop.notify_one();
        }
    }
    with_route(StatusCode::NO_CONTENT.into_response(), "/box/sessions/{key}/stop")
}

async fn close(State(st): State<AppState>, Path(key): Path<String>) -> Response {
    st.drop_session(&key).await;
    with_route(StatusCode::NO_CONTENT.into_response(), "/box/sessions/{key}")
}

async fn open_site(State(st): State<AppState>, Json(f): Json<Fetch>) -> Response {
    const ROUTE: &str = "/box/fetch";
    match fetch::fetch(&st.web, f).await {
        Ok(got) => with_route(Json(got).into_response(), ROUTE),
        Err(e) => refused(StatusCode::BAD_GATEWAY, &format!("{e}"), ROUTE),
    }
}

pub async fn run() -> Result<()> {
    let loaded = platform::config::load_async::<Config>(NAME).await?;
    let telemetry = platform::telemetry::init(NAME, &loaded.config.telemetry)?;
    loaded.log_source(NAME);
    let cfg = loaded.config;
    cfg.sandbox.check()?;
    if cfg.sandbox.runtime != "runsc" {
        tracing::warn!(runtime = cfg.sandbox.runtime, "scripts run WITHOUT gVisor: for a developer's machine only");
    }
    docker::remove_all(&cfg.sandbox).await?;

    let st = state(cfg.sandbox.clone());
    let health = Health::new(telemetry.metrics.clone());
    {
        let sandbox = cfg.sandbox.clone();
        health.check("docker", move || {
            let sandbox = sandbox.clone();
            async move { docker::ping(&sandbox).await }
        });
    }
    {
        let st = st.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                st.sweep().await;
            }
        });
    }
    let served = Service { name: NAME.to_string(), server: cfg.server.clone(), telemetry, health, registry: None, cors: false }
        .run(router(st))
        .await;
    docker::remove_all(&cfg.sandbox).await?;
    served
}

#[cfg(test)]
mod tests;
