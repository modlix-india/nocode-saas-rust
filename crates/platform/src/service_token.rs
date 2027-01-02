//! The unit-to-unit service token on calls to another unit's `/internal` routes (PLAT-606).
//!
//! Core's `/internal` routes (connections with their credentials, live OAuth tokens, webhooks run
//! as any client) take a caller presenting `x-modlix-service-token` with the value of
//! `[internal] service_token` as one of the platform's own units (`core::internal_guard`). Until
//! every caller sends it, core can only report the calls without it, never refuse them.
//!
//! The token is read where every unit reads its configuration ([`crate::config`]): the same
//! `[internal] service_token` key, from the TOML file, the Lighthouse document or
//! `MODLIX__INTERNAL__SERVICE_TOKEN`, so a unit sends exactly the value core checks. A unit
//! that never loaded a configuration reads the environment variable. [`crate::meter::send_to_service`]
//! adds it to every call whose path has an `/internal` segment; nothing else sees it, and it is
//! never logged.

use std::sync::RwLock;

/// The header a unit presents the token in (`core::internal_guard::SERVICE_TOKEN_HEADER`).
pub const HEADER: &str = "x-modlix-service-token";
/// The configuration key, as a figment path.
pub const CONFIG_KEY: &str = "internal.service_token";
/// The environment variable that sets [`CONFIG_KEY`].
pub const ENV: &str = "MODLIX__INTERNAL__SERVICE_TOKEN";

/// `None` until a configuration was loaded; then the token it held (blank is no token).
static TOKEN: RwLock<Option<Option<String>>> = RwLock::new(None);

fn clean(t: Option<String>) -> Option<String> {
    t.map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}

/// Remembers the token a loaded configuration holds ([`crate::config`] calls this).
pub fn set(token: Option<String>) {
    if let Ok(mut t) = TOKEN.write() {
        *t = Some(clean(token));
    }
}

/// The token this unit presents, if any.
pub fn token() -> Option<String> {
    if let Ok(t) = TOKEN.read() {
        if let Some(loaded) = t.as_ref() {
            return loaded.clone();
        }
    }
    clean(std::env::var(ENV).ok())
}

/// Equal without leaking where they differ through timing. Two blanks are never equal.
pub fn same(want: &str, got: &str) -> bool {
    let (a, b) = (want.as_bytes(), got.as_bytes());
    !a.is_empty() && a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Headers only the public edge adds.
const EDGE_HEADERS: &[&str] = &["cf-connecting-ip", "cf-ray"];

/// Whether a call to a route that is for units alone carries the token `want`. Without one configured only
/// `allow_without` (a developer's own machine) lets a call in, and never one from the public edge.
pub fn admits(h: &http::HeaderMap, want: Option<&str>, allow_without: bool) -> bool {
    let want = want.map(str::trim).unwrap_or("");
    if same(want, h.get(HEADER).and_then(|v| v.to_str().ok()).unwrap_or("")) {
        return true;
    }
    let edge = EDGE_HEADERS.iter().any(|n| h.contains_key(*n))
        || h.get("x-modlix-edge").and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case("public"));
    want.is_empty() && allow_without && !edge
}

/// Whether `path` is an internal route: it has an `/internal` segment.
pub fn is_internal(path: &str) -> bool {
    path.split('/').any(|s| s == "internal")
}

/// Adds this unit's token to `request` when it goes to an internal route and does not carry one
/// yet.
pub fn add_to(request: &mut reqwest::Request) {
    if is_internal(request.url().path()) {
        add_token(request, token().as_deref());
    }
}

fn add_token(request: &mut reqwest::Request, token: Option<&str>) {
    if !is_internal(request.url().path()) || request.headers().contains_key(HEADER) {
        return;
    }
    if let Some(mut v) = token.and_then(|t| reqwest::header::HeaderValue::from_str(t).ok()) {
        v.set_sensitive(true);
        request.headers_mut().insert(HEADER, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(url: &str) -> reqwest::Request {
        reqwest::Client::new().get(url).build().unwrap()
    }

    #[test]
    fn only_the_same_non_blank_secret_passes() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "ab"));
        assert!(!same("", ""));
    }

    #[test]
    fn only_our_own_units_are_admitted() {
        let headers = |h: &[(&'static str, &'static str)]| h.iter().map(|(k, v)| (http::HeaderName::from_static(k), http::HeaderValue::from_static(v))).collect::<http::HeaderMap>();
        assert!(!admits(&headers(&[]), None, false), "no token configured is not an open door");
        assert!(admits(&headers(&[]), None, true));
        assert!(!admits(&headers(&[("cf-ray", "x")]), None, true));
        assert!(!admits(&headers(&[("x-modlix-edge", "public")]), None, true));
        assert!(!admits(&headers(&[]), Some("t"), true));
        assert!(!admits(&headers(&[(HEADER, "u")]), Some("t"), true));
        assert!(admits(&headers(&[(HEADER, "t")]), Some("t"), false));
    }

    #[test]
    fn internal_paths() {
        assert!(is_internal("/api/core/connections/internal/notification/N"));
        assert!(is_internal("/api/core/notifications/internal/app/x"));
        assert!(is_internal("/api/security/users/internal"));
        assert!(!is_internal("/api/core/data/internalNotes"));
        assert!(!is_internal("/api/core/function/execute/A/B"));
    }

    #[test]
    fn the_token_goes_only_on_internal_calls() {
        let mut r = request("http://core:8105/api/core/connections/internal/notification/N?appCode=a");
        add_token(&mut r, Some("s3cret"));
        assert_eq!(r.headers()[HEADER], "s3cret");
        assert!(r.headers()[HEADER].is_sensitive(), "kept out of debug output");

        let mut r = request("http://core:8105/api/core/function/execute/A/B");
        add_token(&mut r, Some("s3cret"));
        assert!(r.headers().get(HEADER).is_none(), "not on a public route");

        let mut r = reqwest::Client::new().get("http://core:8105/api/core/internal/data").header(HEADER, "given").build().unwrap();
        add_token(&mut r, Some("s3cret"));
        assert_eq!(r.headers()[HEADER], "given", "a token the caller set is kept");

        let mut r = request("http://core:8105/api/core/connections/internal/oauth2/token/G");
        add_token(&mut r, None);
        assert!(r.headers().get(HEADER).is_none(), "no token configured: nothing sent");
    }

    #[test]
    fn blank_is_no_token() {
        assert_eq!(clean(Some("  s3cret ".into())).as_deref(), Some("s3cret"));
        assert!(clean(Some("   ".into())).is_none());
        assert!(clean(None).is_none());
    }
}
