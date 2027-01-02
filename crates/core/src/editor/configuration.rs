//! The Configuration kind's own rules on the write path (Rust only, LZT-2828; the object is
//! [`crate::configuration`]).
//!
//! **Who may write.** No authorities of its own: a configuration is part of the app.
//! - The app's own copy (the app owner's, or an EXPLICIT app's explicit owner's): the base access
//!   check under the `Application` authorities, so `Authorities.Application_CREATE` /
//!   `_UPDATE` / `_DELETE` and write access to the app for the caller's client (and the
//!   copy's).
//! - A company's override of the value (any other client's copy, which must stand on the app's
//!   copy): `Authorities.Application_UPDATE`, the caller's client being that company or
//!   managing it, and the company having access to the app ([`access_for`]).
//! - Reads in the builder: `Authorities.Application_READ` (the base check). The platform's own
//!   reads (a storage's privacy rules, `CoreServices.Configuration.Get`) need no authority.
//!
//! **What is saved.** A type from the closed list and a value that type accepts; a company's
//! copy keeps the app's type and only overrides the value, checked merged onto the app's; a
//! privacy rule defined in two configurations of the app is refused.

use axum::http::StatusCode;
use overridable::backend::ExplicitApp;
use overridable::difference::apply_value;
use overridable::pojo::str_field;
use overridable::write::kind::Method;
use overridable::write::Commons;
use overridable::{DocType, JMap, JValue};
use platform::error::{AppError, AppResult};
use platform::security::ContextAuthentication;

use crate::configuration::{self as conf, PRIVACY_RULES};
use crate::editor::kinds::{CONFIGURATION_OVERRIDE_ONLY, INVALID_CONFIGURATION};

/// The authority a company's override of a configuration's value needs.
pub const OVERRIDE_AUTHORITY: &str = "Authorities.Application_UPDATE";

fn internal(e: anyhow::Error) -> AppError {
    AppError::Internal(e)
}

/// Whether `client`'s copy is the app's own: the app owner's, or an EXPLICIT app's explicit
/// owner's. An app security does not know is treated as the app's own (the base check then
/// refuses it).
pub(super) fn is_app_copy(app: Option<&ExplicitApp>, client: &str) -> bool {
    match app {
        None => true,
        Some(a) => a.client_code.as_deref() == Some(client) || a.explicit_owner_client_code.as_deref() == Some(client),
    }
}

pub(super) async fn app_copy(cx: &Commons, app: &str, client: &str) -> AppResult<bool> {
    let info = cx.directory().app_explicit_info(app).await.map_err(internal)?;
    Ok(is_app_copy(info.as_ref(), client))
}

/// The access check for a write of a company's copy (see the module); `None` (the app's own
/// copy, or a read) leaves it to the base check under the `Application` authorities.
pub async fn access_for(cx: &Commons, ca: &ContextAuthentication, method: Method, app: &str, client: &str) -> AppResult<Option<bool>> {
    if method == Method::Read {
        return Ok(None);
    }
    let dir = cx.directory();
    let info = dir.app_explicit_info(app).await.map_err(internal)?;
    if is_app_copy(info.as_ref(), client) {
        return Ok(None);
    }
    if !ca.has_authority(OVERRIDE_AUTHORITY) {
        return Ok(Some(false));
    }
    let mine = ca.client_code();
    if mine != client && !dir.does_client_manage_client_code(mine, client).await.map_err(internal)? {
        return Ok(Some(false));
    }
    Ok(Some(dir.has_read_access(app, client).await.map_err(internal)?))
}

fn invalid(cx: &Commons, problems: &[String]) -> AppError {
    cx.error(StatusCode::BAD_REQUEST, INVALID_CONFIGURATION, &[&problems.join("; ")])
}

fn type_of(m: &JMap) -> Option<&str> {
    str_field(m, "type").map(str::trim).filter(|t| !t.is_empty())
}

/// A company's copy: the app's type kept (another is refused), the value checked merged onto
/// the app's.
fn check_override(cx: &Commons, e: &mut JMap, base: &JMap) -> AppResult<()> {
    let base_type = type_of(base).map(str::to_string);
    if let Some(t) = type_of(e) {
        if Some(t) != base_type.as_deref() {
            return Err(invalid(cx, &[format!("a company's copy keeps the app's type ({})", base_type.as_deref().unwrap_or("none"))]));
        }
    }
    e.insert("type".into(), base_type.clone().map(JValue::Str).unwrap_or_default());
    let merged = apply_value(e.get("value"), base.get("value")).or_else(|| base.get("value").cloned());
    let problems = conf::problems(base_type.as_deref(), merged.as_ref());
    if !problems.is_empty() {
        return Err(invalid(cx, &problems));
    }
    Ok(())
}

/// The app's own copy: a type from the list, a value it accepts, and for `privacyRules` no rule
/// another configuration of the app already defines.
async fn check_own(cx: &Commons, e: &JMap) -> AppResult<()> {
    let mut problems = conf::problems(type_of(e), e.get("value"));
    if problems.is_empty() && type_of(e) == Some(PRIVACY_RULES) {
        let (app, client, name) = (str_field(e, "appCode").unwrap_or(""), str_field(e, "clientCode").unwrap_or(""), str_field(e, "name").unwrap_or(""));
        let mine = conf::rules_of(e.get("value"));
        for draft in [false, true] {
            let others = conf::app_configurations(&cx.store, app, client, client, draft).await.map_err(internal)?;
            let others: Vec<JMap> = others.into_iter().filter(|c| str_field(c, "name") != Some(name)).collect();
            for (rule, (_, from)) in conf::PrivacyRules::of(&others).rules {
                let p = format!("rule {rule} is already defined in configuration {from}");
                if mine.contains_key(&rule) && !problems.contains(&p) {
                    problems.push(p);
                }
            }
        }
    }
    if !problems.is_empty() {
        return Err(invalid(cx, &problems));
    }
    Ok(())
}

/// Before a create: the name, then the app's own copy checked, or a company's copy that stands
/// on the app's.
pub async fn before_create(cx: &Commons, dt: &dyn DocType, ca: &ContextAuthentication, e: &mut JMap) -> AppResult<()> {
    match str_field(e, "name") {
        Some(n) if conf::name_ok(n) => {}
        Some(_) => return Err(invalid(cx, &["the name may hold letters, digits, _ and - only".into()])),
        None => return Err(cx.error(StatusCode::BAD_REQUEST, overridable::write::messages::NAME_MISSING, &[])),
    }
    let app = str_field(e, "appCode").unwrap_or("").to_string();
    // The create names the caller's client when the body names none, after this hook.
    let client = str_field(e, "clientCode").filter(|c| !c.trim().is_empty()).unwrap_or(ca.client_code()).to_string();
    if app_copy(cx, &app, &client).await? {
        let mut own = e.clone();
        own.insert("clientCode".into(), JValue::Str(client));
        return check_own(cx, &own).await;
    }
    let base = cx.store.merged_sources(dt, e).await.map_err(internal)?;
    let Some(base) = base else {
        return Err(cx.error(StatusCode::FORBIDDEN, CONFIGURATION_OVERRIDE_ONLY, &[]));
    };
    check_override(cx, e, &base)
}

/// Before an update: the stored copy decides which rules apply (an unknown id is left to the
/// update's own refusal). The app's own copy keeps its type.
pub async fn before_update(cx: &Commons, dt: &dyn DocType, e: &mut JMap) -> AppResult<()> {
    let Some(id) = str_field(e, "id").map(str::to_string) else { return Ok(()) };
    let Some(stored) = cx.store.find_by_id(dt, &id).await.map_err(internal)? else { return Ok(()) };
    if let Some(base) = cx.store.merged_sources(dt, &stored).await.map_err(internal)? {
        return check_override(cx, e, &base);
    }
    let stored_type = type_of(&stored).map(str::to_string);
    match type_of(e) {
        None => {
            e.insert("type".into(), stored_type.clone().map(JValue::Str).unwrap_or_default());
        }
        Some(t) if stored_type.is_some() && Some(t) != stored_type.as_deref() => {
            return Err(invalid(cx, &[format!("the type of a configuration does not change ({}); make a new one", stored_type.unwrap_or_default())]));
        }
        Some(_) => {}
    }
    let mut own = e.clone();
    for f in ["appCode", "clientCode", "name"] {
        own.insert(f.into(), stored.get(f).cloned().unwrap_or_default());
    }
    check_own(cx, &own).await
}

/// After any save, delete or eviction of a configuration of `app`: the privacy rules resolved
/// from the app's configurations, everywhere.
pub async fn evict(cx: &Commons, app: &str) {
    cx.evict_all(&conf::rules_cache_name(app)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_copy_is_the_owners_or_the_explicit_owners() {
        let app = ExplicitApp { app_access_type: Some("EXPLICIT".into()), client_code: Some("SYSTEM".into()), explicit_owner_client_code: Some("FIN".into()) };
        assert!(is_app_copy(Some(&app), "SYSTEM") && is_app_copy(Some(&app), "FIN") && !is_app_copy(Some(&app), "ACME"));
        assert!(is_app_copy(None, "ACME"));
    }
}
