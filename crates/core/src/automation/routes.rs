//! core-exec's automation routes (Rust only): a client's runs, stopping one, and a test run.
//!
//! - `GET  /api/core/eventRuns/automations?appCode=&automation=&subject=&status=&page=&size=`
//! - `GET  /api/core/eventRuns/automations/stats?appCode=&days=` (LZT-3119)
//! - `GET  /api/core/eventRuns/automations/{id}`
//! - `POST /api/core/eventRuns/automations/{id}/cancel`
//! - `POST /api/core/eventRuns/automations/test` with `{ automation: {...}, trigger: {...} }`
//!
//! They sit under `/api/core/eventRuns` because every gateway already sends that prefix to
//! core-exec; anything else under `/api/core/automations` goes to core-editor.
//!
//! Reading needs `Authorities.Automation_READ`; stopping and testing `Automation_UPDATE`. A
//! caller sees its own client's runs; the SYSTEM client may name another with `clientCode`.
//!
//! A test run starts the automation as given (saved or not), as the client's event runner, with
//! every wait cut to a minute at most. Its steps read and write the data the body's `data` names:
//! `"live"` (the app's real records, so a test can run on a real deal) or `"draft"` (the draft
//! app's copy). Without `data`, the surface the request came from: the live app tests on live
//! data, a draft host on draft data. A live test's steps really act (messages go out); only the
//! built-in notification is kept to the tester. It answers once the run first stops or parks, so
//! the editor can draw how far it got.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};

use super::engine::{Engine, RunStore, Timers};
use super::runtime::{run_json, MongoRuns};
use crate::context::{self, RequestContext};
use crate::data_routes::query_params;
use crate::error::CoreError;
use crate::handlers::{finish, request_context};
use crate::state::AppState;

pub const AUTOMATION_READ: &str = "Authorities.Automation_READ";
pub const AUTOMATION_UPDATE: &str = "Authorities.Automation_UPDATE";
const MAX_PAGE_SIZE: i64 = 200;
const LIST: &str = "/api/core/eventRuns/automations";
const TEST: &str = "/api/core/eventRuns/automations/test";
const STATS: &str = "/api/core/eventRuns/automations/stats";
/// The days `stats` counts by default, and at most: runs are kept 90 days.
const STATS_DAYS: i64 = 30;
const DAY_MS: i64 = 86_400_000;

/// What the routes run on; set once by core-exec.
#[derive(Clone)]
pub struct Services {
    pub engine: Arc<Engine>,
    pub runs: Arc<MongoRuns>,
    pub timers: Arc<dyn Timers>,
    pub clients: Arc<dyn crate::events::ClientLookup>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(LIST, get(list))
        .route(STATS, get(stats))
        .route("/api/core/eventRuns/automations/{id}", get(read))
        .route("/api/core/eventRuns/automations/{id}/cancel", post(cancel))
        .route(TEST, post(test))
}

fn json_response(v: &Value) -> Response {
    let mut resp = (StatusCode::OK, serde_json::to_string_pretty(v).unwrap_or_default()).into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn coded(status: StatusCode, message: &str) -> Response {
    let mut resp = (status, json!({ "message": message }).to_string()).into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn services(st: &AppState) -> Result<&Services, Response> {
    st.inner().automations.get().ok_or_else(|| coded(StatusCode::SERVICE_UNAVAILABLE, "Automations are not available here."))
}

/// The caller, refused unless signed in and holding `authority`.
async fn caller(st: &AppState, h: &HeaderMap, authority: &str) -> Result<Arc<RequestContext>, Result<Response, CoreError>> {
    let ctx = request_context(st, h).await.map_err(Err)?;
    if !ctx.auth.is_authenticated() {
        return Err(Ok(crate::unmapped::unauthorized()));
    }
    if !ctx.auth.ca.has_authority(authority) {
        return Err(Ok(crate::unmapped::access_denied(&[authority])));
    }
    Ok(ctx)
}

/// The client whose runs are read: the caller's own, or one the SYSTEM client names.
fn client_of(ctx: &RequestContext, asked: Option<&str>) -> Result<String, Response> {
    let own = ctx.auth.ca.client_code().to_string();
    match asked.map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) if c != own && !ctx.auth.ca.is_system_client() => Err(coded(StatusCode::FORBIDDEN, "You can only see your own runs.")),
        Some(c) => Ok(c.to_string()),
        None => Ok(own),
    }
}

fn param<'a>(q: &'a [(String, Option<String>)], name: &str) -> Option<&'a str> {
    q.iter().find(|(k, _)| k == name).and_then(|(_, v)| v.as_deref()).filter(|v| !v.trim().is_empty())
}

async fn list(State(st): State<AppState>, RawQuery(raw): RawQuery, h: HeaderMap) -> Response {
    const R: &str = LIST;
    let r = async {
        let ctx = match caller(&st, &h, AUTOMATION_READ).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let s = match services(&st) {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        let q = query_params(raw.as_deref());
        let Some(app) = param(&q, "appCode").map(str::to_string).or_else(|| ctx.app_code.clone()) else {
            return Ok(coded(StatusCode::BAD_REQUEST, "Say which app's runs to list (appCode)."));
        };
        let client = match client_of(&ctx, param(&q, "clientCode")) {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let page = param(&q, "page").and_then(|p| p.parse::<u64>().ok()).unwrap_or(0);
        let size = param(&q, "size").and_then(|p| p.parse::<i64>().ok()).unwrap_or(20).clamp(1, MAX_PAGE_SIZE);
        let (runs, total) = s.runs.list(&app, &client, param(&q, "automation"), param(&q, "subject"), param(&q, "status"), page, size).await?;
        // LZT-3079: each run's question stages by their names now, so a rename shows on the record.
        let mut current: HashMap<(String, bool), Option<Value>> = HashMap::new();
        for r in &runs {
            let k = (r.automation.clone(), r.draft);
            if !current.contains_key(&k) {
                let a = s.engine.automations.named(&app, &client, r.draft, &r.automation).await.unwrap_or_else(|e| {
                    tracing::warn!("Automation {} could not be read for its stage names: {}", r.automation, e.text());
                    None
                });
                current.insert(k, a);
            }
        }
        let content: Vec<Value> = runs
            .iter()
            .map(|r| {
                let mut v = run_json(r);
                let now = current.get(&(r.automation.clone(), r.draft)).cloned().flatten();
                if let Value::Object(m) = &mut v {
                    m.insert("stageNames".into(), Value::Object(stage_names(&r.flow, now.as_ref())));
                }
                v
            })
            .collect();
        Ok(json_response(&json!({
            "content": content,
            "page": page, "size": size, "totalElements": total,
        })))
    }
    .await;
    finish(r, R)
}

/// `GET /api/core/eventRuns/automations/stats?appCode=&clientCode=&days=` (LZT-3119): each
/// automation's runs and failures in the last `days` (30 by default, 1 to 90) and its newest run,
/// counted over all of the client's runs, test runs left out:
/// `{ days, since, automations: { <name>: { lastRun, runs, failures } } }`. An automation
/// without a kept run is not named.
async fn stats(State(st): State<AppState>, RawQuery(raw): RawQuery, h: HeaderMap) -> Response {
    const R: &str = STATS;
    let r = async {
        let ctx = match caller(&st, &h, AUTOMATION_READ).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let s = match services(&st) {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        let q = query_params(raw.as_deref());
        let Some(app) = param(&q, "appCode").map(str::to_string).or_else(|| ctx.app_code.clone()) else {
            return Ok(coded(StatusCode::BAD_REQUEST, "Say which app's runs to count (appCode)."));
        };
        let client = match client_of(&ctx, param(&q, "clientCode")) {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let days = stats_days(param(&q, "days"));
        let since = chrono::Utc::now().timestamp_millis() - days * DAY_MS;
        let automations = s.runs.stats(&app, &client, since).await?;
        Ok(json_response(&json!({ "days": days, "since": since, "automations": automations })))
    }
    .await;
    finish(r, R)
}

/// The days `stats` counts: `days` when it is a whole number, held to 1 to 90.
fn stats_days(asked: Option<&str>) -> i64 {
    asked.and_then(|d| d.trim().parse::<i64>().ok()).unwrap_or(STATS_DAYS).clamp(1, super::runtime::RUN_RETENTION_DAYS)
}

/// The stages of the `ASK` steps of a run's `flow`, `{id: name}` (LZT-3079), with the names the
/// automation `now` gives the same ids, so a stage renamed after the run started shows renamed.
pub fn stage_names(flow: &Value, now: Option<&Value>) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    for f in [Some(flow), now].into_iter().flatten() {
        let Some(nodes) = f.get("nodes").and_then(Value::as_object) else { continue };
        for n in nodes.values().filter(|n| n.get("type").and_then(Value::as_str) == Some(super::ASK)) {
            let Some(stage) = n.get("stage") else { continue };
            let text = |k: &str| stage.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
            if let (Some(id), Some(name)) = (text("id"), text("name")) {
                out.insert(id, json!(name));
            }
        }
    }
    out
}

/// The run, when the caller may see it.
async fn owned_run(s: &Services, ctx: &RequestContext, id: &str) -> Result<Result<super::engine::Run, Response>, CoreError> {
    let Some(run) = s.runs.get(id).await? else { return Ok(Err(coded(StatusCode::NOT_FOUND, "No such run."))) };
    if run.client_code != ctx.auth.ca.client_code() && !ctx.auth.ca.is_system_client() {
        return Ok(Err(coded(StatusCode::NOT_FOUND, "No such run.")));
    }
    Ok(Ok(run))
}

async fn read(State(st): State<AppState>, Path(id): Path<String>, h: HeaderMap) -> Response {
    const R: &str = "/api/core/eventRuns/automations/{id}";
    let r = async {
        let ctx = match caller(&st, &h, AUTOMATION_READ).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let s = match services(&st) {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        Ok(match owned_run(s, &ctx, &id).await? {
            Ok(run) => json_response(&run_json(&run)),
            Err(r) => r,
        })
    }
    .await;
    finish(r, R)
}

async fn cancel(State(st): State<AppState>, Path(id): Path<String>, h: HeaderMap) -> Response {
    const R: &str = "/api/core/eventRuns/automations/{id}/cancel";
    let r = async {
        let ctx = match caller(&st, &h, AUTOMATION_UPDATE).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let s = match services(&st) {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        let run = match owned_run(s, &ctx, &id).await? {
            Ok(run) => run,
            Err(r) => return Ok(r),
        };
        if run.status.finished() {
            return Ok(coded(StatusCode::CONFLICT, "This run has already finished."));
        }
        let by = ctx.auth.user_id().to_string();
        Ok(match s.engine.cancel(&id, &format!("Stopped by user {by}.")).await? {
            Some(run) => json_response(&run_json(&run)),
            None => coded(StatusCode::CONFLICT, "The run moved on while it was being stopped; try again."),
        })
    }
    .await;
    finish(r, R)
}

async fn test(State(st): State<AppState>, h: HeaderMap, body: Bytes) -> Response {
    const R: &str = TEST;
    let r = async {
        let ctx = match caller(&st, &h, AUTOMATION_UPDATE).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let s = match services(&st) {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        let Ok(Value::Object(b)) = serde_json::from_slice::<Value>(&body) else {
            return Ok(coded(StatusCode::BAD_REQUEST, "Send { automation, trigger }."));
        };
        let Some(Value::Object(automation)) = b.get("automation") else {
            return Ok(coded(StatusCode::BAD_REQUEST, "Send the automation to test."));
        };
        let trigger = b.get("trigger").cloned().unwrap_or_else(|| json!({}));
        let draft = match b.get("data").and_then(Value::as_str).map(str::trim) {
            None | Some("") => ctx.draft,
            Some(d) if d.eq_ignore_ascii_case("live") => false,
            Some(d) if d.eq_ignore_ascii_case("draft") => true,
            Some(_) => return Ok(coded(StatusCode::BAD_REQUEST, "Say \"live\" or \"draft\" for the data a test runs on.")),
        };
        let Some(app) = automation.get("appCode").and_then(Value::as_str).map(str::to_string).or_else(|| ctx.app_code.clone()) else {
            return Ok(coded(StatusCode::BAD_REQUEST, "Say which app the automation is in."));
        };
        let jdoc = match overridable::json::parse(&serde_json::to_vec(automation).unwrap_or_default()) {
            Ok(overridable::JValue::Object(m)) => m,
            _ => return Ok(coded(StatusCode::BAD_REQUEST, "The automation could not be read.")),
        };
        let report = super::check::check(&jdoc);
        if !report.ok() {
            let mut resp = json_response(&json!({ "check": serde_json::to_value(report.to_json()).unwrap_or(Value::Null) }));
            *resp.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
            return Ok(resp);
        }
        // The automation's own client: the caller's, or any client for the SYSTEM client
        // (testing a tenant's automation from the builder account).
        let own = ctx.auth.ca.client_code().to_string();
        let client = match automation.get("clientCode").and_then(Value::as_str).map(str::trim).filter(|c| !c.is_empty()) {
            Some(c) if c == own || ctx.auth.ca.is_system_client() => c.to_string(),
            Some(_) => return Ok(coded(StatusCode::FORBIDDEN, "You can only test your own automations.")),
            None => own.clone(),
        };
        // XCLIENT-AUDIT F6: the caller's client must be allowed to use the app, and the steps
        // must be ones the save-time guard would let it save.
        if !ctx.auth.ca.is_system_client() {
            let readable = st.inner().integrations.checks.security.has_read_access(&app, &own).await?.unwrap_or(false);
            if !readable && ctx.auth.verified_app_code() != Some(app.as_str()) {
                return Ok(coded(StatusCode::FORBIDDEN, "You can only test automations of an app your business uses."));
            }
        }
        if let Err(e) = super::guard::check_steps_in_store(st.inner().definitions.store(), &ctx.auth.ca, &jdoc, &app, &client).await {
            return Ok(coded(e.status(), &e.text()));
        }
        let runner = event_runner(s, &app, &client, draft).await?;
        let engine = s.engine.clone();
        let auto = Value::Object(automation.clone());
        let auto_for_labels = auto.clone();
        let trigger_for_explain = trigger.clone();
        let (app_for_words, client_for_words) = (app.clone(), client.clone());
        let user = ctx.auth.user_id();
        let run = context::with_request(runner, async move { engine.start_test(&app, &client, draft, &auto, &trigger, user).await }).await?;
        Ok(match run {
            Some(run) => json_response(&run_json(&run)),
            None => {
                let message = "The trigger's filter does not hold for this record, so the automation would not start.";
                let filter = auto_for_labels.get("trigger").and_then(|t| t.get("filter"));
                let words = trigger_words(&st, &ctx, &app_for_words, &client_for_words, draft, &auto_for_labels).await;
                let label = |field: &str| words.label(field);
                let name = |field: &str, value: &str| words.name(field, value);
                let why = super::expr::explain_filter_in(filter, &json!({ "trigger": trigger_for_explain }), &super::expr::Words { label: &label, name: &name });
                let mut body = json!({ "message": message });
                if let (Some(Value::Object(w)), Value::Object(m)) = (why, &mut body) {
                    m.extend(w);
                }
                let mut resp = (StatusCode::OK, body.to_string()).into_response();
                resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
                resp
            }
        })
    }
    .await;
    finish(r, R)
}

/// What a test's explanation calls the trigger's fields and their values (LZT-2903): each field's
/// label, and, for a field with an options function, the name of each of its values (a stage's
/// name for its id). Keys are field names without `trigger.`.
#[derive(Debug, Default)]
struct TriggerWords {
    labels: HashMap<String, String>,
    names: HashMap<String, HashMap<String, String>>,
}

fn field_key(field: &str) -> &str {
    field.strip_prefix("trigger.").unwrap_or(field)
}

impl TriggerWords {
    fn label(&self, field: &str) -> Option<String> {
        self.labels.get(field_key(field)).cloned()
    }

    fn name(&self, field: &str, value: &str) -> Option<String> {
        self.names.get(field_key(field))?.get(value).cloned()
    }
}

/// The trigger's fields: the app's catalog entry for its key (the EventDefinition's
/// `automation` block, the one the editor and the test form draw), then the ones the
/// automation itself lists, for a field the catalog does not have.
fn trigger_fields(catalog_trigger: Option<&Value>, automation: &Value) -> Vec<Value> {
    let list = |v: Option<&Value>| v.and_then(|t| t.get("fields")).and_then(Value::as_array).cloned().unwrap_or_default();
    let mut fields = list(catalog_trigger);
    for f in list(automation.get("trigger")) {
        let name = f.get("name").and_then(Value::as_str);
        if !fields.iter().any(|g| g.get("name").and_then(Value::as_str) == name) {
            fields.push(f);
        }
    }
    fields
}

/// Every field a condition reads, without `trigger.`.
fn filter_fields(condition: &Value, out: &mut BTreeSet<String>) {
    match condition.get("conditions") {
        Some(Value::Array(parts)) => parts.iter().for_each(|p| filter_fields(p, out)),
        Some(_) => {}
        None => {
            if let Some(f) = condition.get("field").and_then(Value::as_str).filter(|f| !f.trim().is_empty()) {
                out.insert(field_key(f.trim()).to_string());
            }
        }
    }
}

/// An options function's `options` (`[{label, value}]`) as value to label.
fn option_names(options: &Value) -> HashMap<String, String> {
    let Some(list) = options.as_array() else { return HashMap::new() };
    list.iter()
        .filter_map(|o| {
            let value = o.get("value").map(super::expr::text_of)?.trim().to_string();
            let label = o.get("label").map(super::expr::text_of)?.trim().to_string();
            (!value.is_empty() && !label.is_empty()).then_some((value, label))
        })
        .collect()
}

/// The `options` an options function answers, run as the person testing: the same call, with the
/// same rights, the test form makes to fill its pickers. Nothing when it fails (the explanation
/// then shows the values as they are).
async fn options_of(st: &AppState, as_caller: &Arc<RequestContext>, app: &str, client: &str, namespace: &str, name: &str) -> HashMap<String, String> {
    let ran = context::with_request(as_caller.clone(), crate::exec::run(st, Some(namespace), name, app, client, crate::exec::Arguments::Body(kirun::Map::new()))).await;
    let mut out = match ran {
        Ok(Some(out)) => out,
        Ok(None) => return HashMap::new(),
        Err(e) => {
            tracing::warn!("Options {namespace}.{name} for an automation test in {app} for {client} could not be read: {}", e.text());
            return HashMap::new();
        }
    };
    while let Some(er) = out.next() {
        if er.get_name() == "output" {
            return er.get_result().get("options").map(option_names).unwrap_or_default();
        }
    }
    HashMap::new()
}

/// The [`TriggerWords`] of the automation's trigger, for the fields its filter reads. Each
/// options function runs once, however many fields use it. A part that cannot be read is left
/// out: the explanation then falls back to the field's key or the raw value.
async fn trigger_words(st: &AppState, ctx: &Arc<RequestContext>, app: &str, client: &str, draft: bool, automation: &Value) -> TriggerWords {
    let mut words = TriggerWords::default();
    let mut used = BTreeSet::new();
    if let Some(f) = automation.get("trigger").and_then(|t| t.get("filter")) {
        filter_fields(f, &mut used);
    }
    if used.is_empty() {
        return words;
    }
    let key = automation.get("trigger").and_then(|t| t.get("key")).and_then(Value::as_str).map(str::trim).filter(|k| !k.is_empty());
    let catalog_trigger = match key {
        Some(key) => match st.inner().definitions.store().read(&crate::docs::EventDefinitionDoc, key, app, client, client, draft).await {
            Ok(Some(r)) => super::catalog::trigger(&r.entity).and_then(|t| serde_json::to_value(t).ok()),
            Ok(None) => None,
            Err(e) => {
                tracing::warn!("Trigger {key} of {app} for an automation test could not be read: {e}");
                None
            }
        },
        None => None,
    };
    // The options functions run as the caller, on the surface the test runs on.
    let as_caller = Arc::new(RequestContext {
        auth: ctx.auth.clone(),
        app_code: Some(app.to_string()),
        client_code: ctx.client_code.clone(),
        forwarded_host: ctx.forwarded_host.clone(),
        forwarded_port: ctx.forwarded_port.clone(),
        draft,
        ..Default::default()
    });
    let mut ran: HashMap<(String, String), HashMap<String, String>> = HashMap::new();
    for f in trigger_fields(catalog_trigger.as_ref(), automation) {
        let Some(name) = f.get("name").and_then(Value::as_str).map(field_key).filter(|n| used.contains(*n)) else { continue };
        if let Some(label) = f.get("label").and_then(Value::as_str).map(str::trim).filter(|l| !l.is_empty()) {
            words.labels.insert(name.to_string(), label.to_string());
        }
        let options = f.get("options");
        let text = |k: &str| options.and_then(|o| o.get(k)).and_then(Value::as_str).map(str::trim).filter(|t| !t.is_empty()).map(str::to_string);
        let (Some(ns), Some(func)) = (text("namespace"), text("name")) else { continue };
        let names = match ran.get(&(ns.clone(), func.clone())) {
            Some(n) => n.clone(),
            None => {
                let n = options_of(st, &as_caller, app, client, &ns, &func).await;
                ran.insert((ns, func), n.clone());
                n
            }
        };
        if !names.is_empty() {
            words.names.insert(name.to_string(), names);
        }
    }
    words
}

/// The client's event runner on the surface a test runs on: what a test run's actions run as.
async fn event_runner(s: &Services, app: &str, client: &str, draft: bool) -> Result<Arc<RequestContext>, CoreError> {
    let found = s.clients.client_by_code(client).await?;
    let Some(found) = found else { return Err(CoreError::unknown(format!("The client '{client}' could not be found"))) };
    let auth = crate::events::anonymous_authentication(Some(app), Some(client), &found)?;
    Ok(Arc::new(RequestContext {
        auth: Arc::new(auth),
        app_code: Some(app.to_string()),
        client_code: Some(client.to_string()),
        draft,
        ..Default::default()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fields_a_filter_reads() {
        let f = json!({"operator": "AND", "conditions": [
            {"field": "trigger.stage", "operator": "EQUALS", "value": "1"},
            {"operator": "OR", "conditions": [{"field": "status", "operator": "IS_EMPTY"}, {"field": " ", "operator": "IS_EMPTY"}]}
        ]});
        let mut used = BTreeSet::new();
        filter_fields(&f, &mut used);
        assert_eq!(used.into_iter().collect::<Vec<_>>(), vec!["stage".to_string(), "status".to_string()]);
    }

    #[test]
    fn the_catalog_fields_come_first() {
        let catalog = json!({"fields": [{"name": "stage", "label": "Stage", "options": {"namespace": "N", "name": "stages"}}]});
        let automation = json!({"trigger": {"fields": [{"name": "stage", "label": "old"}, {"name": "extra", "label": "Extra"}]}});
        let fields = trigger_fields(Some(&catalog), &automation);
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0]["label"], "Stage");
        assert_eq!(fields[1]["name"], "extra");
        assert_eq!(trigger_fields(None, &json!({})).len(), 0);
    }

    #[test]
    fn options_as_names() {
        let names = option_names(&json!([{"label": "Fresh", "value": "3154"}, {"label": "Visit", "value": 3168}, {"label": "", "value": "1"}, {"value": "2"}]));
        assert_eq!(names.len(), 2);
        assert_eq!(names["3168"], "Visit");
        let words = TriggerWords { labels: HashMap::from([("stage".into(), "Stage".into())]), names: HashMap::from([("stage".into(), names)]) };
        assert_eq!(words.label("trigger.stage").as_deref(), Some("Stage"));
        assert_eq!(words.name("trigger.stage", "3154").as_deref(), Some("Fresh"));
        assert_eq!(words.name("trigger.status", "3154"), None);
        assert!(option_names(&json!("nope")).is_empty());
    }

    #[test]
    fn the_days_stats_counts() {
        assert_eq!(stats_days(None), 30);
        assert_eq!(stats_days(Some("7")), 7);
        assert_eq!(stats_days(Some(" 14 ")), 14);
        assert_eq!(stats_days(Some("0")), 1);
        assert_eq!(stats_days(Some("400")), 90);
        assert_eq!(stats_days(Some("week")), 30);
    }

    #[test]
    fn stage_names_follow_a_rename() {
        let flow = json!({"nodes": {
            "q1": {"type": "ASK", "stage": {"id": "stg_a", "name": "Budget"}},
            "q2": {"type": "ASK", "stage": {"id": "stg_b", "name": "Visit day"}},
            "q3": {"type": "ASK", "stage": {"id": "", "name": "No id"}},
            "s": {"type": "ACTION", "stage": {"id": "stg_x", "name": "Not a question"}}
        }});
        let names = stage_names(&flow, None);
        assert_eq!(names.len(), 2);
        assert_eq!(names["stg_a"], "Budget");
        let now = json!({"nodes": {"q1": {"type": "ASK", "stage": {"id": "stg_a", "name": "Price range"}}}});
        let names = stage_names(&flow, Some(&now));
        assert_eq!(names["stg_a"], "Price range", "renamed after the run started");
        assert_eq!(names["stg_b"], "Visit day", "a stage the automation no longer has keeps the run's name");
    }
}
