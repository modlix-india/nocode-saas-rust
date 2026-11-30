//! Cross-client guards (XCLIENT-AUDIT 2026-11-28): every decision here is made on the STORED row
//! and the TOKEN client (`ca.user.client_id()`), walking the hierarchy downward only
//! (`caller_manages_client`). `loggedInFromClientId` (the URL client the user signed in on, SYSTEM
//! for any customer signing in on a SYSTEM host) is never proof of ownership.
//!
//! The pure functions hold each rule so the attack and the legitimate cases are unit tested
//! without a database; the async ones look up what the rules need.

use axum::http::StatusCode;

use super::common::{err, OBJECT_NOT_FOUND};
use crate::admin::AdminState;
use crate::errors::{AuthError, AuthResult};
use crate::model::ContextAuth;

/// The caller may see or act on rows of `client_id`: SYSTEM, its own client, or a client it
/// manages (downward only).
pub async fn sees_client(s: &AdminState, ca: &ContextAuth, client_id: u64) -> AuthResult<bool> {
    if ca.is_system_client() || ca.user.client_id() == client_id {
        return Ok(true);
    }
    s.caller_manages_client(ca, client_id).await
}

/// `client_id` is the caller's own client or one above it (an ancestor the caller buys from).
pub async fn is_ancestor_or_self(s: &AdminState, ca: &ContextAuth, client_id: u64) -> AuthResult<bool> {
    s.is_client_being_managed_by(client_id, ca.user.client_id()).await
}

/// The 404 a row the caller may not see answers with (the same as a missing row).
pub fn hidden(what: &str, id: impl std::fmt::Display) -> AuthError {
    err(StatusCode::NOT_FOUND, OBJECT_NOT_FOUND, &[what, &id.to_string()])
}

/// X4: `DELETE applications/everything/{id}` only for SYSTEM or the app's owner client.
pub fn may_delete_everything(is_system: bool, own_client: u64, app_client: u64) -> bool {
    is_system || own_client == app_client
}

/// X6: who may add an access row on an app. The caller must be SYSTEM, the app's owner, or
/// manage the owner; only the owner (or SYSTEM) may hand out edit access.
pub fn may_grant_access(is_system: bool, own_client: u64, app_client: u64, manages_owner: bool, write: bool) -> bool {
    let owner = own_client == app_client;
    if !(is_system || owner || manages_owner) {
        return false;
    }
    !write || owner || is_system
}

/// X4b: a client policy row may be written when the caller is SYSTEM, or manages the row's
/// client AND its own client may write the app (edit access, or it manages the app's owner).
pub fn may_write_policy(is_system: bool, manages_row_client: bool, token_write_access: bool, manages_app_owner: bool) -> bool {
    is_system || (manages_row_client && (token_write_access || manages_app_owner))
}

/// X13: a client never changes its own code or status; a manager above it (or SYSTEM) may.
/// `None` means the field is not being set.
pub fn own_client_change_refused(
    is_system: bool,
    own_client: u64,
    target: u64,
    stored: (Option<&str>, Option<&str>),
    wanted: (Option<&str>, Option<&str>),
) -> bool {
    if is_system || own_client != target {
        return false;
    }
    let differs = |w: Option<&str>, s: Option<&str>| w.is_some_and(|w| Some(w) != s);
    differs(wanted.0, stored.0) || differs(wanted.1, stored.1)
}

/// X13: activating or deactivating a client, never one's own (unless SYSTEM).
pub fn may_set_active(is_system: bool, own_client: u64, target: u64, manages_target: bool) -> bool {
    is_system || (own_client != target && manages_target)
}

/// X14: an admin credit never lands in the caller's own wallet (unless SYSTEM).
pub fn may_credit_wallet(is_system: bool, own_client: u64, wallet_client: u64) -> bool {
    is_system || own_client != wallet_client
}

/// X11: a profile or app scoped role named by an app registration row must belong to the same app
/// and be owned by the caller's client or one below it (platform roles: [`platform_role_allowed`]).
pub fn reg_object_allowed(object_app: Option<u64>, app: u64, owner_is_own_or_below: bool) -> bool {
    object_app == Some(app) && owner_is_own_or_below
}

/// X11: a platform role (no app) only when the client already holds it through a profile it can
/// see, or owns it (SYSTEM callers are not checked).
pub fn platform_role_allowed(held_or_own: bool) -> bool {
    held_or_own
}

/// X18: a client URL for an app only when the URL's client may read that app (owner or an
/// access row), or the app is `ANY` and its owner manages the URL's client. No app code: allowed.
pub fn may_bind_url_app(app_code_given: bool, client_reads_app: bool, any_app_owned_above: bool) -> bool {
    !app_code_given || client_reads_app || any_app_owned_above
}

/// X15: registration events for a user only by that user or a caller managing their client.
pub fn may_evoke_events(authenticated: bool, own_user: u64, target_user: u64, sees_users_client: bool) -> bool {
    authenticated && (own_user == target_user || sees_users_client)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYS: u64 = 1;
    const OWNER: u64 = 10;
    const XAVIE2: u64 = 77;

    #[test]
    fn delete_everything_only_system_or_owner() {
        assert!(may_delete_everything(true, SYS, OWNER));
        assert!(may_delete_everything(false, OWNER, OWNER));
        // The attack: a fresh client deleting a SYSTEM app (it signed in on the SYSTEM host).
        assert!(!may_delete_everything(false, XAVIE2, SYS));
        assert!(!may_delete_everything(false, XAVIE2, OWNER));
    }

    #[test]
    fn granting_access() {
        // Owner grants read and edit; SYSTEM may too.
        assert!(may_grant_access(false, OWNER, OWNER, true, false));
        assert!(may_grant_access(false, OWNER, OWNER, true, true));
        assert!(may_grant_access(true, SYS, OWNER, false, true));
        // A managing parent may grant read, never edit.
        assert!(may_grant_access(false, 5, OWNER, true, false));
        assert!(!may_grant_access(false, 5, OWNER, true, true));
        // The attack: self grant with edit on a SYSTEM ANY app.
        assert!(!may_grant_access(false, XAVIE2, SYS, false, true));
        assert!(!may_grant_access(false, XAVIE2, SYS, false, false));
    }

    #[test]
    fn policy_writes() {
        assert!(may_write_policy(true, false, false, false));
        // An owner on its own app, for its own client.
        assert!(may_write_policy(false, true, true, false));
        // A parent acting for a child on the child's app.
        assert!(may_write_policy(false, true, false, true));
        // The attack: another client's policy row, whatever the app access.
        assert!(!may_write_policy(false, false, true, true));
        // Own row on an app it only reads (was allowed through loggedInFrom = SYSTEM).
        assert!(!may_write_policy(false, true, false, false));
    }

    #[test]
    fn own_client_code_and_status() {
        let stored = (Some("XAV"), Some("ACTIVE"));
        // Self: renaming the code or changing the status is refused, the same values pass.
        assert!(own_client_change_refused(false, XAVIE2, XAVIE2, stored, (Some("SYSTEM2"), None)));
        assert!(own_client_change_refused(false, XAVIE2, XAVIE2, (Some("XAV"), Some("INACTIVE")), (None, Some("ACTIVE"))));
        assert!(own_client_change_refused(false, XAVIE2, XAVIE2, stored, (None, Some("DELETED"))));
        assert!(!own_client_change_refused(false, XAVIE2, XAVIE2, stored, (Some("XAV"), Some("ACTIVE"))));
        assert!(!own_client_change_refused(false, XAVIE2, XAVIE2, stored, (None, None)));
        // A manager above, or SYSTEM, may.
        assert!(!own_client_change_refused(false, OWNER, XAVIE2, stored, (Some("NEW"), Some("INACTIVE"))));
        assert!(!own_client_change_refused(true, SYS, SYS, stored, (Some("NEW"), None)));
        assert!(may_set_active(false, OWNER, XAVIE2, true));
        assert!(!may_set_active(false, XAVIE2, XAVIE2, true));
        assert!(!may_set_active(false, OWNER, XAVIE2, false));
        assert!(may_set_active(true, SYS, SYS, true));
    }

    #[test]
    fn wallet_credit() {
        assert!(!may_credit_wallet(false, XAVIE2, XAVIE2));
        assert!(may_credit_wallet(false, OWNER, XAVIE2));
        assert!(may_credit_wallet(true, SYS, SYS));
    }

    #[test]
    fn registration_objects() {
        assert!(reg_object_allowed(Some(3), 3, true));
        // An ancestor's profile, or one of another app, or a role without an app.
        assert!(!reg_object_allowed(Some(3), 3, false));
        assert!(!reg_object_allowed(Some(4), 3, true));
        assert!(!reg_object_allowed(None, 3, true));
        // Platform roles: one the client holds through a visible profile (Owner of its apps), not
        // a sibling's.
        assert!(platform_role_allowed(true));
        assert!(!platform_role_allowed(false));
    }

    #[test]
    fn urls_and_events() {
        assert!(may_bind_url_app(false, false, false));
        assert!(may_bind_url_app(true, true, false));
        assert!(may_bind_url_app(true, false, true));
        assert!(!may_bind_url_app(true, false, false));
        assert!(may_evoke_events(true, 9, 9, false));
        assert!(may_evoke_events(true, 9, 8, true));
        assert!(!may_evoke_events(false, 0, 8, false));
        assert!(!may_evoke_events(true, 9, 8, false));
    }

    #[test]
    fn hidden_is_a_404() {
        assert_eq!(hidden("Application", 5).status(), StatusCode::NOT_FOUND);
    }
}
