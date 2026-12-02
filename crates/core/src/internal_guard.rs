//! The guard on core's `/internal` routes (XCLIENT-AUDIT G1, 2026-11-28).
//!
//! The internal routes serve secrets and run code for any client: a connection with its
//! credentials (`/api/core/connections/internal/{name}`), a live OAuth token
//! (`.../internal/oauth2/token/{name}`), a webhook run as any client's `_Webhook` user
//! (`/api/core/function/internal/webhook/**`), `onlyThruKIRun` rows (`/api/core/internal/data`).
//! Until now only nginx kept the public out (it refuses every path containing `/internal`). This
//! guard does not rely on that alone:
//!
//! 1. A request that carries a public edge mark is refused (403 `CORE.INTERNAL_ROUTE`): the
//!    headers Cloudflare adds to every request it passes (`cf-connecting-ip`, `cf-ray`), and
//!    `x-modlix-edge`, which the gateway is to set on whatever it takes from the public side. No
//!    unit sends these on its own calls (ui-shell, notification, files and security build their
//!    requests from scratch), so this refuses only traffic that came in from outside.
//! 2. When `[internal] service_token` is set (from `MODLIX__INTERNAL__SERVICE_TOKEN`, never
//!    logged), a caller presenting `x-modlix-service-token` with that value is a unit. With
//!    `mode = "enforce"` a request without it is refused; with `report` (the default, until
//!    every caller sends it) it is counted and logged; `off` skips this step. Every Rust unit
//!    sends it on its `/internal` calls through `platform::meter::send_to_service`, read from the
//!    same `[internal] service_token` (PLAT-606); the AI service sends it on the OAuth token read.
//!
//! The paths guarded are every path with an `/internal/` segment, on core-exec and core-editor.

use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::config::AnonymousMode;
use crate::error::CoreError;

/// The header a unit presents its service token in.
pub const SERVICE_TOKEN_HEADER: &str = "x-modlix-service-token";
/// The header the gateway sets (to `public`) on what it takes from the public side.
pub const EDGE_HEADER: &str = "x-modlix-edge";
/// Headers only the public edge (Cloudflare) adds.
const PUBLIC_EDGE_HEADERS: &[&str] = &["cf-connecting-ip", "cf-ray"];
/// Counted when a guarded request comes without a valid service token.
pub const INTERNAL_WITHOUT_TOKEN: &str = "core_internal_route_without_service_token_total";

/// `[internal]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InternalSection {
    /// The shared secret units present in [`SERVICE_TOKEN_HEADER`]. Blank: not checked.
    #[serde(skip_serializing)]
    pub service_token: Option<String>,
    /// What a guarded request without the token gets (`report` by default).
    pub mode: AnonymousMode,
}

impl InternalSection {
    fn token(&self) -> Option<&str> {
        self.service_token.as_deref().map(str::trim).filter(|t| !t.is_empty())
    }
}

/// Whether `path` is one of the guarded internal routes.
pub fn is_internal(path: &str) -> bool {
    path.contains("/internal/") || path.ends_with("/internal")
}

/// Equal without leaking where they differ through timing.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn refused(why: &str) -> CoreError {
    CoreError::coded(StatusCode::FORBIDDEN, "CORE.INTERNAL_ROUTE", format!("This route is for the platform's own services: {why}"))
}

/// The decision for a request to a guarded path.
pub fn check(h: &HeaderMap, cfg: &InternalSection) -> Result<(), CoreError> {
    let presented = h.get(SERVICE_TOKEN_HEADER).map(|v| v.as_bytes());
    let token_ok = match (cfg.token(), presented) {
        (Some(want), Some(got)) => same(want.as_bytes(), got),
        _ => false,
    };
    if token_ok {
        return Ok(());
    }
    let edge = h.get(EDGE_HEADER).and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case("public"));
    if edge || PUBLIC_EDGE_HEADERS.iter().any(|n| h.contains_key(*n)) {
        return Err(refused("it was reached from the public side"));
    }
    if cfg.token().is_none() || cfg.mode == AnonymousMode::Off {
        return Ok(());
    }
    let enforce = cfg.mode == AnonymousMode::Enforce;
    metrics::counter!(INTERNAL_WITHOUT_TOKEN, "mode" => if enforce { "enforce" } else { "report" }).increment(1);
    tracing::warn!(presented = presented.is_some(), enforce, "internal route called without a valid service token");
    if enforce {
        return Err(refused("no valid service token"));
    }
    Ok(())
}

/// The middleware: guarded paths go through [`check`], every other path straight on.
pub async fn layer(cfg: InternalSection, req: Request, next: Next) -> Response {
    if is_internal(req.uri().path()) {
        if let Err(e) = check(req.headers(), &cfg) {
            return crate::handlers::finish(Err::<Response, _>(e), "/internal").into_response();
        }
    }
    next.run(req).await
}

/// `router` with the guard on every guarded path.
pub fn guarded(router: axum::Router, cfg: &InternalSection) -> axum::Router {
    let cfg = cfg.clone();
    router.layer(axum::middleware::from_fn(move |req: Request, next: Next| {
        let cfg = cfg.clone();
        async move { layer(cfg, req, next).await }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, HeaderValue::from_static(v));
        }
        h
    }

    fn cfg(token: Option<&str>, mode: AnonymousMode) -> InternalSection {
        InternalSection { service_token: token.map(str::to_string), mode }
    }

    #[test]
    fn the_guarded_paths() {
        assert!(is_internal("/api/core/connections/internal/META_API"));
        assert!(is_internal("/api/core/connections/internal/oauth2/token/G"));
        assert!(is_internal("/api/core/function/internal/webhook/Ns/name"));
        assert!(is_internal("/api/core/internal/data/rows"));
        assert!(!is_internal("/api/core/function/execute/CoreServices.REST/GetRequest"));
        assert!(!is_internal("/api/core/data/internalNotes"));
    }

    #[test]
    fn a_request_from_the_public_edge_is_refused_whatever_the_mode() {
        for mode in [AnonymousMode::Off, AnonymousMode::Report, AnonymousMode::Enforce] {
            for h in [headers(&[("cf-connecting-ip", "203.0.113.9")]), headers(&[("cf-ray", "8a1")]), headers(&[("x-modlix-edge", "public")])] {
                let e = check(&h, &cfg(None, mode)).unwrap_err();
                assert_eq!(e.status(), StatusCode::FORBIDDEN);
                assert_eq!(e.code().map(|c| c.code.to_string()).as_deref(), Some("CORE.INTERNAL_ROUTE"));
            }
        }
    }

    #[test]
    fn a_unit_call_passes() {
        // ui-shell's webhook call: its own headers, X-Real-IP among them, no edge mark.
        let unit = headers(&[("appCode", "leadzumptwo"), ("clientCode", "FIN"), ("x-real-ip", "203.0.113.9")]);
        assert!(check(&unit, &cfg(None, AnonymousMode::Enforce)).is_ok(), "no token configured: nothing more is asked");
        assert!(check(&unit, &cfg(Some("s3cret"), AnonymousMode::Report)).is_ok(), "report only logs");
        assert!(check(&unit, &cfg(Some("s3cret"), AnonymousMode::Enforce)).is_err());
        let with_token = headers(&[("x-modlix-service-token", "s3cret")]);
        assert!(check(&with_token, &cfg(Some("s3cret"), AnonymousMode::Enforce)).is_ok());
        let wrong = headers(&[("x-modlix-service-token", "s3creX")]);
        assert!(check(&wrong, &cfg(Some("s3cret"), AnonymousMode::Enforce)).is_err());
        // A valid token wins over an edge header a unit passed along by mistake.
        let both = headers(&[("x-modlix-service-token", "s3cret"), ("cf-ray", "1")]);
        assert!(check(&both, &cfg(Some("s3cret"), AnonymousMode::Enforce)).is_ok());
    }

    #[test]
    fn the_token_is_never_serialized() {
        let s = serde_json::to_string(&cfg(Some("s3cret"), AnonymousMode::Report)).unwrap();
        assert!(!s.contains("s3cret"), "{s}");
    }
}
