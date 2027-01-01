//! What security-admin and a person on the machine call.
//!
//! | Route | Key | Does |
//! |---|---|---|
//! | `POST /hosts` `{"hosts": [...]}` | yes | brings those hosts up to date, answers a result for each |
//! | `POST /compare?force=true` | yes | compares the whole list now; `force` also deletes a large number |
//! | `GET /status` | yes | the last comparison |
//! | `GET /health` | no | 200 while comparisons succeed, 503 when none has for three intervals |

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::feed::KEY_HEADER;
use crate::sync::{Report, Sync};

/// More than security sends at once; a larger body is a mistake.
const MAX_HOSTS: usize = 500;

#[derive(Default)]
struct Last {
    good_at: Option<DateTime<Utc>>,
    report: Option<Report>,
    error: Option<String>,
}

pub struct App {
    sync: Sync,
    started: DateTime<Utc>,
    last: RwLock<Last>,
}

impl App {
    pub fn new(sync: Sync) -> Arc<Self> {
        Arc::new(Self { sync, started: Utc::now(), last: RwLock::default() })
    }

    /// Compares the whole list and remembers how it went.
    pub async fn compare(&self, force: bool) -> Result<Report, String> {
        let r = self.sync.everything(force).await.map_err(|e| format!("{e:#}"));
        let mut last = self.last.write().await;
        match &r {
            Ok(report) => {
                tracing::info!(hosts = report.hosts, written = ?report.written, removed = ?report.removed, "compared with security's list");
                if !report.held.is_empty() {
                    tracing::error!(held = ?report.held, "too many hosts are gone from security's list: still served, POST /compare?force=true removes them");
                }
                for (host, reason) in &report.failed {
                    tracing::error!(host, reason, "not brought up to date");
                }
                *last = Last { good_at: Some(Utc::now()), report: Some(report.clone()), error: None };
            }
            Err(e) => {
                tracing::error!(error = e, "could not compare with security's list");
                last.error = Some(e.clone());
            }
        }
        r
    }

    /// At start, then every interval. A failure is tried again after half a minute.
    pub async fn compare_forever(self: Arc<Self>) {
        let every = Duration::from_secs(self.sync.config().compare_every_seconds.max(60));
        loop {
            let ok = self.compare(false).await.is_ok();
            tokio::time::sleep(if ok { every } else { Duration::from_secs(30) }).await;
        }
    }

    /// Compared as digests, so the time taken says nothing about the secret.
    fn allowed(&self, headers: &HeaderMap) -> bool {
        let sent = headers.get(KEY_HEADER).map(|v| v.as_bytes()).unwrap_or_default();
        Sha256::digest(sent) == Sha256::digest(self.sync.config().secret.as_bytes())
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/hosts", post(hosts))
        .route("/compare", post(compare))
        .route("/status", get(status))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .with_state(app)
}

#[derive(Deserialize)]
struct Hosts {
    hosts: Vec<String>,
}

fn refused() -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({"error": "the key is missing or wrong"}))).into_response()
}

async fn hosts(State(app): State<Arc<App>>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    if !app.allowed(&headers) {
        return refused();
    }
    let Ok(Hosts { hosts }) = serde_json::from_slice(&body) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "expected {\"hosts\": [...]}"}))).into_response();
    };
    if hosts.len() > MAX_HOSTS {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "too many hosts"}))).into_response();
    }
    // In its own task: a caller that gives up must not stop it between writing and checking.
    let work = tokio::spawn(async move { app.sync.hosts(&hosts).await });
    match work.await {
        Ok(Ok(results)) => {
            tracing::info!(results = %json!(results), "hosts brought up to date");
            Json(json!({"results": results})).into_response()
        }
        Ok(Err(e)) => {
            tracing::error!(error = format!("{e:#}"), "hosts not brought up to date");
            (StatusCode::BAD_GATEWAY, Json(json!({"error": format!("{e:#}")}))).into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "stopped unexpectedly"}))).into_response(),
    }
}

async fn compare(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    if !app.allowed(&headers) {
        return refused();
    }
    let force = q.get("force").is_some_and(|v| v == "true");
    let work = tokio::spawn(async move { app.compare(force).await });
    match work.await {
        Ok(Ok(report)) => Json(json!(report)).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_GATEWAY, Json(json!({"error": e}))).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "stopped unexpectedly"}))).into_response(),
    }
}

async fn status(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if !app.allowed(&headers) {
        return refused();
    }
    let last = app.last.read().await;
    Json(json!({"startedAt": app.started, "lastGoodAt": last.good_at, "lastReport": last.report, "lastError": last.error})).into_response()
}

async fn health(State(app): State<Arc<App>>) -> Response {
    let since = app.last.read().await.good_at.unwrap_or(app.started);
    let limit = app.sync.config().compare_every_seconds.max(60) * 3;
    if (Utc::now() - since).num_seconds() > limit as i64 {
        return (StatusCode::SERVICE_UNAVAILABLE, "no successful comparison lately").into_response();
    }
    "ok".into_response()
}
