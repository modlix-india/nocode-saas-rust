//! The caller, as `JWTTokenFilter` establishes it, resolved once per request by a layer
//! around the whole editor router and kept for the request's task: the overridable routers
//! read it through [`EditorCallers`], and the hooks that act on the caller's behalf
//! (a schema save creating its storage overrides, a storage's definition triggers) read it
//! with [`current`].

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use overridable::write::router::CallerSource;
use platform::error::AppResult;
use platform::security::ContextAuthentication;

use crate::context::{self, RequestContext};

tokio::task_local! {
    static CALLER: Arc<ContextAuthentication>;
}

/// The request's caller, when a request is being served.
pub fn current() -> Option<ContextAuthentication> {
    CALLER.try_with(|c| (**c).clone()).ok()
}

/// Runs `fut` as `ca`.
pub async fn with_caller<F: std::future::Future>(ca: ContextAuthentication, fut: F) -> F::Output {
    CALLER.scope(Arc::new(ca), fut).await
}

/// The caller the routers see: the one the layer resolved, else asked of `inner`.
pub struct EditorCallers {
    pub inner: Arc<dyn CallerSource>,
}

#[async_trait]
impl CallerSource for EditorCallers {
    async fn caller(&self, headers: &HeaderMap) -> AppResult<ContextAuthentication> {
        match current() {
            Some(ca) => Ok(ca),
            None => self.inner.caller(headers).await,
        }
    }
}

/// What the layer needs: how to resolve a caller, and how to make core's request context
/// (for definition triggers, which run core functions).
#[async_trait]
pub trait Resolver: Send + Sync {
    async fn caller(&self, headers: &HeaderMap) -> AppResult<ContextAuthentication>;
    /// Core's request context, for the requests whose hooks run core functions.
    async fn request_context(&self, headers: &HeaderMap) -> Option<Arc<RequestContext>>;
}

/// Whether a request's hooks run core functions as the caller: a write to a storage (its
/// definition triggers), or to an automation (the one-live rule asks the trigger setting's
/// options function for the picked value's name, LZT-3074; without the caller's request context
/// that function runs anonymous, is refused, and the refusal named the raw id).
fn runs_functions(req: &Request) -> bool {
    writes_with_functions(req.method(), req.uri().path())
}

fn writes_with_functions(method: &axum::http::Method, path: &str) -> bool {
    method != axum::http::Method::GET && (path.starts_with("/api/core/storages") || path.starts_with("/api/core/automations"))
}

pub use crate::unmapped::permitted;

/// The layer: the caller resolved once; a refusal answered as the routes would answer it, and
/// an anonymous caller outside the permitted paths refused with Spring Security's bare 401.
pub async fn layer(resolver: Arc<dyn Resolver>, req: Request, next: Next) -> Response {
    let ca = match resolver.caller(req.headers()).await {
        Ok(ca) => ca,
        Err(e) => return overridable::write::controller::error_response(e),
    };
    if !ca.authenticated && !permitted(req.uri().path()) {
        return crate::unmapped::unauthorized();
    }
    if runs_functions(&req) {
        if let Some(ctx) = resolver.request_context(req.headers()).await {
            return with_caller(ca, context::with_request(ctx, next.run(req))).await.into_response();
        }
    }
    with_caller(ca, next.run(req)).await.into_response()
}

#[cfg(test)]
mod tests {
    use axum::http::Method;

    use super::writes_with_functions;

    #[test]
    fn storage_and_automation_writes_run_functions_as_the_caller() {
        assert!(writes_with_functions(&Method::POST, "/api/core/storages"));
        assert!(writes_with_functions(&Method::PUT, "/api/core/automations/abc"), "resume");
        assert!(writes_with_functions(&Method::POST, "/api/core/automations/abc/publish"), "publish");
        assert!(writes_with_functions(&Method::POST, "/api/core/automations/check"), "the editor's check");
        assert!(!writes_with_functions(&Method::GET, "/api/core/automations/abc"));
        assert!(!writes_with_functions(&Method::PUT, "/api/core/functions/abc"));
    }
}
