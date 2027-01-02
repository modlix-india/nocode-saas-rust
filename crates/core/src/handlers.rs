//! core-exec's routes: `FunctionExecutionController` and the `repositoryFind` /
//! `repositoryFilter` routes of `FunctionController` and `SchemaController`. All of them are
//! open (`CoreConfiguration` lists them as unauthenticated), but the caller is still asked of
//! security, as `JWTTokenFilter` does for every request. The internal webhook route (Rust only)
//! is in [`webhook`]. The execute routes' answers pass the privacy safety net
//! ([`crate::storage::privacy::watch`], Rust only, LZT-2828): a private value read in full only
//! because a storage's `realValueFunctions` ran is masked again if the run returns it.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use platform::http::with_route;
use platform::security::CallerContext;
use serde_json::Value;

use crate::context::{self, RequestContext};
use crate::error::{security_headers_layer, CoreError};
use crate::exec::{self, Arguments};
use crate::gson::{to_gson, to_jackson_pretty};
use crate::java_model::jackson_schema;
use crate::repos::app::{app_function_repository, app_schema_repository};
use crate::repos::{signature_json, FunctionSource, Hybrid, SchemaSource};
use crate::run_pool::RunPool;
use crate::state::AppState;

mod webhook;

pub fn router(state: AppState) -> Router {
    router_on(state, None)
}

/// [`router`], with the function executions (the execute routes and the webhook) run on `pool`
/// when there is one ([`crate::run_pool`]); the other routes stay on the server's runtime.
pub fn router_on(state: AppState, pool: Option<RunPool>) -> Router {
    let internal = state.inner().config.internal.clone();
    crate::internal_guard::guarded(crate::unmapped::without_allow_header(routes(state, pool)), &internal)
}

fn routes(state: AppState, pool: Option<RunPool>) -> Router {
    let mut executions = Router::new()
        .route("/api/core/function/execute/{namespace}/{name}", get(execute_get).post(execute_post))
        .route("/api/core/function/execute/{full_name}", get(execute_full_get).post(execute_full_post))
        .merge(webhook::router());
    if let Some(pool) = pool {
        executions = executions.route_layer(middleware::from_fn_with_state(pool, crate::run_pool::offload));
    }
    Router::new()
        .merge(executions)
        .route("/api/core/functions/repositoryFind", get(functions_find))
        .route("/api/core/functions/repositoryFilter", get(functions_filter))
        .route("/api/core/schemas/repositoryFind", get(schemas_find))
        .route("/api/core/schemas/repositoryFilter", get(schemas_filter))
        .route("/api/core/internal/agents/{name}", get(agent_read))
        .merge(crate::data_routes::router())
        .merge(crate::connection_routes::router())
        .merge(crate::event_routes::router())
        .merge(crate::automation::routes::router())
        .merge(crate::debug_runs::router())
        .merge(crate::seal_certs::router())
        // Unmapped paths and methods: Spring Security's verdict first (`crate::unmapped`).
        .method_not_allowed_fallback(crate::unmapped::exec_method_not_allowed)
        .fallback(crate::unmapped::exec_not_found)
        .layer(middleware::from_fn(security_headers_layer))
        .with_state(state)
}

fn header(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// The caller, as `JWTTokenFilter` makes it, in a request context.
pub(crate) async fn request_context(st: &AppState, h: &HeaderMap) -> Result<Arc<RequestContext>, CoreError> {
    let caller = CallerContext::from_headers(h, st.inner().config.server.port);
    let auth = st.inner().auth.authenticate(&caller).await?;
    let user_agent = context::user_agent(h);
    if is_python_client(&user_agent) {
        log_python_call(&auth, &caller, &context::client_ip(h), &user_agent);
    }
    Ok(Arc::new(RequestContext {
        auth: Arc::new(auth),
        app_code: caller.app_code.clone(),
        client_code: caller.client_code.clone(),
        forwarded_host: header(h, "x-forwarded-host").unwrap_or_default(),
        forwarded_port: header(h, "x-forwarded-port").unwrap_or_default(),
        draft: h
            .get("x-draft")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true")),
        debug: caller.debug.clone(),
        client_ip: context::client_ip(h),
        user_agent,
        raised: Default::default(),
        set_aside: Default::default(),
    }))
}

/// A Python HTTP library rather than a browser or one of our services. Scripts calling core
/// this way (`python-requests` pulling dealQuery pages in bursts, a daily run at 02:30 UTC)
/// trip the prod edge latency alert, and the nginx log shows only their IP.
fn is_python_client(user_agent: &str) -> bool {
    let ua = user_agent.to_ascii_lowercase();
    ua.starts_with("python") || ua.contains("aiohttp") || ua.contains("httpx") || ua.contains("urllib")
}

/// One INFO line per Python call: who it ran as. The request span adds the method and path,
/// and the unit's `slow request` / `request failed` lines carry the status and time. Never the
/// token.
fn log_python_call(auth: &crate::auth::Authentication, caller: &CallerContext, ip: &str, user_agent: &str) {
    let ca = &auth.ca;
    tracing::info!(
        user_id = ca.user.id,
        user_name = ca.user.user_name.as_deref().unwrap_or(""),
        user_client_id = ca.user.client_id,
        user_client_code = ca.client_code.as_deref().unwrap_or(""),
        logged_in_from = ca.logged_in_from_client_code.as_deref().unwrap_or(""),
        authenticated = ca.authenticated,
        basic_auth = caller.is_basic,
        app_code = caller.app_code.as_deref().unwrap_or(""),
        client_code = caller.client_code.as_deref().unwrap_or(""),
        host = %caller.forwarded_host,
        ip,
        user_agent,
        "python call"
    );
}

fn json_response(body: String) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

/// `ResponseEntity.ok()` of an empty `Mono`: 200, no body.
fn empty_ok() -> Response {
    let mut resp = StatusCode::OK.into_response();
    resp.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

pub(crate) fn finish(r: Result<Response, CoreError>, route: &'static str) -> Response {
    with_route(r.unwrap_or_else(IntoResponse::into_response), route)
}

/// The four `@RequestHeader`s the execute routes require, in the order Spring resolves them.
fn required_headers(h: &HeaderMap) -> Result<(String, String), CoreError> {
    for name in ["X-Forwarded-Host", "X-Forwarded-Port", "appCode", "clientCode"] {
        if h.get(name).is_none() {
            return Err(crate::error::spring::header_missing(name));
        }
    }
    Ok((header(h, "appCode").unwrap_or_default(), header(h, "clientCode").unwrap_or_default()))
}

/// What the request carries for the arguments.
enum Input {
    Query(Option<String>),
    Body(Bytes),
}

/// The order Spring takes things in: the security filter, the `@RequestHeader`s, the
/// `@RequestBody` (an absent body is refused), then the method (name split, body parse).
///
/// Before all of it but the caller, `[ratelimit]` (Rust only, `crate::ratelimit`): a caller who
/// is not signed in, through the gateway, gets 429 over the per address limit.
async fn run_execute(st: AppState, h: HeaderMap, path: Result<(String, String), String>, input: Input) -> Result<Response, CoreError> {
    let ctx = request_context(&st, &h).await?;
    if let Err(limited) = crate::ratelimit::check_execute(&st.inner().ratelimit, &h, &ctx).await {
        return Ok(limited.into_response());
    }
    let (app_code, client_code) = required_headers(&h)?;
    if let Input::Body(b) = &input {
        if b.is_empty() {
            return Err(crate::error::spring::body("No request body"));
        }
    }
    let (namespace, name) = match path {
        Ok(p) => p,
        Err(full) => exec::split_name(&full)?,
    };
    let arguments = match input {
        Input::Query(q) => Arguments::Query(exec::parse_query(q.as_deref())),
        Input::Body(b) => body_arguments(&b)?,
    };
    context::with_request(ctx, async move {
        let (events, revealed) =
            crate::storage::privacy::watch(exec::execute_value(&st, Some(&namespace), &name, &app_code, &client_code, arguments)).await;
        let mut events = events?;
        revealed.scrub(&mut events);
        Ok::<_, CoreError>(events)
    })
    .await
    .map(|events| json_response(to_gson(&events)))
}

/// `gson.fromJson(body, JsonObject.class)`; a blank body is `{}`.
fn body_arguments(body: &Bytes) -> Result<Arguments, CoreError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Arguments::Body(kirun::Map::new()));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => Ok(Arguments::Body(m.into_iter().collect())),
        Ok(other) => Err(CoreError::unknown(format!(
            "Expected a com.google.gson.JsonObject but was {}",
            match other {
                Value::Array(_) => "com.google.gson.JsonArray",
                Value::Null => "com.google.gson.JsonNull",
                _ => "com.google.gson.JsonPrimitive",
            }
        ))),
        Err(e) => Err(CoreError::unknown(format!("com.google.gson.stream.MalformedJsonException: {e}"))),
    }
}

const EXECUTE: &str = "/api/core/function/execute/{namespace}/{name}";
const EXECUTE_FULL: &str = "/api/core/function/execute/{name}";

async fn execute_get(
    State(st): State<AppState>,
    Path((namespace, name)): Path<(String, String)>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    finish(run_execute(st, h, Ok((namespace, name)), Input::Query(q)).await, EXECUTE)
}

async fn execute_post(
    State(st): State<AppState>,
    Path((namespace, name)): Path<(String, String)>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    finish(run_execute(st, h, Ok((namespace, name)), Input::Body(body)).await, EXECUTE)
}

async fn execute_full_get(
    State(st): State<AppState>,
    Path(full): Path<String>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    finish(run_execute(st, h, Err(full), Input::Query(q)).await, EXECUTE_FULL)
}

async fn execute_full_post(State(st): State<AppState>, Path(full): Path<String>, h: HeaderMap, body: Bytes) -> Response {
    finish(run_execute(st, h, Err(full), Input::Body(body)).await, EXECUTE_FULL)
}

/// The query parameters of the repository routes.
struct RepoQuery {
    app_code: Option<String>,
    client_code: Option<String>,
    include_kirun: bool,
    namespace: Option<String>,
    name: Option<String>,
    filter: Option<String>,
}

fn repo_query(raw: Option<&str>) -> Result<RepoQuery, CoreError> {
    let q = exec::parse_query(raw);
    let first = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    // Spring's boolean conversion.
    let include_kirun = match first("includeKIRunRepos").map(|v| v.trim().to_ascii_lowercase()) {
        None => false,
        Some(v) if v.is_empty() => false,
        Some(v) if matches!(v.as_str(), "true" | "on" | "yes" | "1") => true,
        Some(v) if matches!(v.as_str(), "false" | "off" | "no" | "0") => false,
        Some(v) => {
            return Err(crate::error::spring::type_mismatch(Some("includeKIRunRepos"), Some("true or false"), Some(&format!("Invalid boolean value [{v}]"))))
        }
    };
    Ok(RepoQuery {
        app_code: first("appCode"),
        client_code: first("clientCode"),
        include_kirun,
        namespace: first("namespace"),
        name: first("name"),
        filter: first("filter"),
    })
}

/// `SecurityContextUtil.resolveAppAndClientCode`: the parameters when both are given,
/// otherwise the caller's url app code and own client code fill the gaps.
fn resolve_codes(q: &RepoQuery) -> (String, String) {
    let given = |v: &Option<String>| v.clone().filter(|s| !s.trim().is_empty());
    let auth = context::authentication();
    let app = given(&q.app_code).or_else(|| auth.url_app_code().map(str::to_string)).unwrap_or_default();
    let client = given(&q.client_code).or_else(|| auth.client_code().map(str::to_string)).unwrap_or_default();
    (app, client)
}

/// [`resolve_codes`], refused (403) when the client named is not the url's client and the caller
/// is not a signed-in user of it, of a client managing it, or of one it manages (XCLIENT-AUDIT
/// F7b: anyone could list another client's functions and read their signatures and schemas).
/// A page on a client's own site asks for that client's repository, which stays open.
async fn checked_codes(st: &AppState, q: &RepoQuery) -> Result<(String, String), CoreError> {
    let (app, client) = resolve_codes(q);
    let auth = context::authentication();
    let url = auth.url_client_code().unwrap_or_default();
    let own = auth.client_code().unwrap_or_default();
    if client.is_empty() || client == url || client == own {
        return Ok((app, client));
    }
    let refused = || {
        CoreError::coded(StatusCode::FORBIDDEN, "CORE.REPOSITORY_CLIENT_FORBIDDEN", format!("The definitions of {client} are not yours to list"))
            .param("client", client.clone())
    };
    if !auth.is_authenticated() || own.is_empty() {
        return Err(refused());
    }
    if own == "SYSTEM" {
        return Ok((app, client));
    }
    let security = &st.inner().integrations.checks.security;
    let manages = |a: &str, b: &str| {
        let (a, b) = (a.to_string(), b.to_string());
        async move { security.does_client_manage_client_code(&a, &b).await.map(|r| r.unwrap_or(false)) }
    };
    if manages(own, &client).await? || manages(&client, own).await? {
        return Ok((app, client));
    }
    Err(refused())
}

async fn function_repository(st: &AppState, q: &RepoQuery) -> Result<Arc<dyn FunctionSource>, CoreError> {
    let (app, client) = checked_codes(st, q).await?;
    let s = st.inner();
    let app_repo = app_function_repository(&s.definitions, &app, &client).await?;
    let remote = s.remote.repositories(&app, &client).await?;
    let mut sources: Vec<Arc<dyn FunctionSource>> = Vec::new();
    if q.include_kirun {
        sources.push(s.kirun_functions.clone());
    }
    // `CoreServices.Platform.*` are listed only for the platform app (Java has none to list);
    // execution resolves them everywhere, so elsewhere their guard answers 403.
    sources.push(crate::functions::platform::listed(s.core_functions.clone(), &app));
    sources.push(app_repo);
    if let Some(r) = remote {
        sources.push(r.functions);
    }
    Ok(Arc::new(Hybrid::new(sources)))
}

async fn schema_repository(st: &AppState, q: &RepoQuery) -> Result<Arc<dyn SchemaSource>, CoreError> {
    let (app, client) = checked_codes(st, q).await?;
    let s = st.inner();
    let app_repo = app_schema_repository(&s.definitions, &app, &client).await?;
    let remote = s.remote.repositories(&app, &client).await?;
    let mut sources: Vec<Arc<dyn SchemaSource>> = Vec::new();
    if q.include_kirun {
        sources.push(s.kirun_schemas.clone());
    }
    sources.push(s.core_schemas.clone());
    sources.push(app_repo);
    if let Some(r) = remote {
        sources.push(r.schemas);
    }
    Ok(Arc::new(Hybrid::new(sources)))
}

async fn in_request<F, Fut>(st: AppState, h: HeaderMap, raw: Option<String>, f: F) -> Result<Response, CoreError>
where
    F: FnOnce(AppState, RepoQuery) -> Fut,
    Fut: std::future::Future<Output = Result<Response, CoreError>>,
{
    let ctx = request_context(&st, &h).await?;
    let q = repo_query(raw.as_deref())?;
    context::with_request(ctx, f(st, q)).await
}

/// A `List<String>` as Jackson (`INDENT_OUTPUT`) writes it.
fn jackson_list(names: Vec<String>) -> Response {
    json_response(to_jackson_pretty(&Value::Array(names.into_iter().map(Value::String).collect())))
}

/// `GET /api/core/internal/agents/{name}` (Rust only): the app's agent as the caller's company
/// resolves it, for agents-exec. An internal route: a definition holds instructions, which people
/// chatting do not get to read. 404 when the app has no such agent.
async fn agent_read(State(st): State<AppState>, Path(name): Path<String>, h: HeaderMap) -> Response {
    let r = in_request(st, h, None, |st, _| async move {
        let auth = context::authentication();
        let app = auth.url_app_code().unwrap_or_default();
        let own = auth.client_code().unwrap_or_default();
        let url = auth.url_client_code().unwrap_or(own);
        let store = st.inner().definitions.store();
        let served = store.served_client_code(Some(&auth.ca), app, own).await;
        match store.read(&crate::docs::AgentDoc, &name, app, url, &served, context::is_draft()).await? {
            Some(found) => Ok(json_response(crate::editor::storage::gson_of(&found.entity).to_string())),
            None => Err(CoreError::coded(StatusCode::NOT_FOUND, "CORE.NO_AGENT", format!("No agent named {name}")).param("name", name.clone())),
        }
    })
    .await;
    finish(r, "/api/core/internal/agents/{name}")
}

async fn functions_find(State(st): State<AppState>, RawQuery(raw): RawQuery, h: HeaderMap) -> Response {
    let r = in_request(st, h, raw, |st, q| async move {
        let repo = function_repository(&st, &q).await?;
        let Some(name) = q.name.as_deref() else {
            return Ok(empty_ok());
        };
        Ok(match repo.find(q.namespace.as_deref(), name).await? {
            Some(f) => json_response(to_gson(&serde_json::json!({ "definition": signature_json(f.as_ref()) }))),
            None => empty_ok(),
        })
    })
    .await;
    finish(r, "/api/core/functions/repositoryFind")
}

async fn functions_filter(State(st): State<AppState>, RawQuery(raw): RawQuery, h: HeaderMap) -> Response {
    let r = in_request(st, h, raw, |st, q| async move {
        let repo = function_repository(&st, &q).await?;
        Ok(jackson_list(repo.filter(q.filter.as_deref().unwrap_or("")).await?))
    })
    .await;
    finish(r, "/api/core/functions/repositoryFilter")
}

async fn schemas_find(State(st): State<AppState>, RawQuery(raw): RawQuery, h: HeaderMap) -> Response {
    let r = in_request(st, h, raw, |st, q| async move {
        let repo = schema_repository(&st, &q).await?;
        let Some(name) = q.name.as_deref() else {
            return Ok(empty_ok());
        };
        Ok(match repo.find(q.namespace.as_deref(), name).await? {
            Some(s) => json_response(to_jackson_pretty(&jackson_schema(&s.json))),
            None => empty_ok(),
        })
    })
    .await;
    finish(r, "/api/core/schemas/repositoryFind")
}

async fn schemas_filter(State(st): State<AppState>, RawQuery(raw): RawQuery, h: HeaderMap) -> Response {
    let r = in_request(st, h, raw, |st, q| async move {
        let repo = schema_repository(&st, &q).await?;
        Ok(jackson_list(repo.filter(q.filter.as_deref().unwrap_or("")).await?))
    })
    .await;
    finish(r, "/api/core/schemas/repositoryFilter")
}

#[cfg(test)]
mod python_call_tests {
    use super::is_python_client;

    #[test]
    fn python_http_libraries_are_python_clients() {
        for ua in ["python-requests/2.32.5", "Python-urllib/3.12", "python-httpx/0.27.0", "Python/3.11 aiohttp/3.9.5"] {
            assert!(is_python_client(ua), "{ua}");
        }
    }

    #[test]
    fn browsers_and_our_own_callers_are_not() {
        for ua in [
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Blackbox-Exporter/0.28.0",
            "node",
            "",
        ] {
            assert!(!is_python_client(ua), "{ua}");
        }
    }
}
