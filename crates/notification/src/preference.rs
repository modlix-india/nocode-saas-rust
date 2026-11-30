//! `NotificationPreferenceService`: a user's preference map per app.
//!
//! A caller reads and writes its own preference, or, naming `userId`, another user's when it
//! holds `Authorities.User_READ` (to read) or `Authorities.User_UPDATE` (to write) and
//! security's `isUserClientManageClient` says the CALLER manages the named user's client. Java
//! asked it the other way round (the named user's id and client, then the caller's client), so
//! any user reached the preferences of everyone in its own client and of the users of the
//! clients above it (XCLIENT-AUDIT H3). A write evicts `notificationPreference` everywhere, as
//! Java's does; nothing reads that cache today.

use anyhow::{anyhow, Result};
use platform::cache::CacheService;
use platform::error::{AppError, Coded};
use platform::security::ContextAuthentication;
use serde_json::{Map, Value};

use crate::calls::DirectoryClient;
use crate::dao::{preference_map, Dao};

pub const CACHE_NAME_NOTIFICATION_PREFERENCE: &str = "notificationPreference";

pub struct PreferenceService {
    pub dao: Dao,
    pub directory: DirectoryClient,
    pub cache: Option<CacheService>,
}

/// A JSON number or numeric string as a `BigInteger`'s text.
fn big_integer_text(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

/// The authority a caller needs to read (`false`) or write (`true`) another user's preference.
pub fn other_user_authority(write: bool) -> &'static str {
    if write {
        "Authorities.User_UPDATE"
    } else {
        "Authorities.User_READ"
    }
}

/// `isUserClientManageClient`'s user and user client: the CALLER's, never the named user's.
fn manage_check_args(ca: &ContextAuthentication) -> (String, String) {
    (ca.user.id.to_string(), ca.user.client_id.to_string())
}

impl PreferenceService {
    /// `getValidatedUserId`: the caller when no user is named (or the caller is named);
    /// otherwise the named user after the authority and management checks.
    pub async fn validated_user_id(&self, ca: &ContextAuthentication, user_id: Option<i128>, write: bool, debug: Option<&str>) -> Result<u64> {
        let Some(uid) = user_id else { return Ok(ca.user.id) };
        if uid == i128::from(ca.user.id) {
            return Ok(ca.user.id);
        }
        let uid_text = uid.to_string();
        let forbidden = || -> anyhow::Error {
            let coded = Coded::new("NOTIF.USER_PREFERENCE_FORBIDDEN").param("id", uid).debug(format!("User don't have access to this user Id : {uid}"));
            crate::catalogue::register();
            AppError::from(coded).into()
        };
        if !ca.authenticated || !ca.has_authority(other_user_authority(write)) {
            return Err(forbidden());
        }

        let user = self
            .directory
            .user_internal(&uid_text, debug)
            .await?
            .ok_or_else(|| anyhow!("Cannot invoke \"com.modlix.saas.commons2.security.model.User.getClientId()\" because \"user\" is null"))?;
        let target_client_id = big_integer_text(user.get("clientId"));
        if target_client_id.is_none() {
            return Err(forbidden());
        }

        // The caller (its user and client) must manage the named user's client.
        let (caller_id, caller_client_id) = manage_check_args(ca);
        let managed = self
            .directory
            .is_user_client_manage_client(ca.url_app_code.as_deref(), &caller_id, Some(caller_client_id), target_client_id, debug)
            .await?
            .and_then(|v| v.as_bool())
            .ok_or_else(|| anyhow!("Cannot invoke \"java.lang.Boolean.booleanValue()\" because \"isManaged\" is null"))?;
        if !managed {
            return Err(forbidden());
        }
        // ULong.valueOf(BigInteger).
        u64::try_from(uid).map_err(|_| anyhow!("Value is out of range : {uid}"))
    }

    /// `getNotificationPreference`: the stored map, `{}` when there is none.
    pub async fn get(&self, ca: &ContextAuthentication, app_code: &str, user_id: Option<i128>, debug: Option<&str>) -> Result<Map<String, Value>> {
        let uid = self.validated_user_id(ca, user_id, false, debug).await?;
        Ok(self.dao.preference(app_code, uid).await?.map(|r| preference_map(r.preference.as_deref())).unwrap_or_default())
    }

    /// `setNotificationPreference`: creates the row (even for no preference), replaces it, or
    /// deletes it when an existing row is given an empty or absent preference. The answer is
    /// what was given (`None` when nothing was given for a new row), `{}` after a delete.
    pub async fn set(
        &self,
        ca: &ContextAuthentication,
        app_code: &str,
        user_id: Option<i128>,
        preference: Option<Map<String, Value>>,
        debug: Option<&str>,
    ) -> Result<Option<Map<String, Value>>> {
        let uid = self.validated_user_id(ca, user_id, true, debug).await?;
        if let Some(cache) = &self.cache {
            // cacheService.evict(name, appCode, userId): the key is the two joined.
            cache.evict_everywhere(CACHE_NAME_NOTIFICATION_PREFERENCE, &format!("{app_code}{uid}")).await;
        }
        let by = ca.user.id;
        let stored = preference.as_ref().map(|p| Value::Object(p.clone()).to_string());
        match self.dao.preference(app_code, uid).await? {
            None => {
                self.dao.insert_preference(app_code, uid, stored.as_deref(), by).await?;
                Ok(preference)
            }
            Some(row) => match stored.filter(|_| preference.as_ref().is_some_and(|p| !p.is_empty())) {
                None => {
                    self.dao.delete_preference(row.id).await?;
                    Ok(Some(Map::new()))
                }
                Some(json) => {
                    self.dao.update_preference(row.id, &json, by).await?;
                    Ok(preference)
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_manage_check_asks_about_the_caller_and_needs_a_user_authority() {
        let mut ca = ContextAuthentication { authenticated: true, client_code: Some("CHILD".into()), ..Default::default() };
        ca.user.id = 77;
        ca.user.client_id = 12;
        // XCLIENT-AUDIT H3: the caller's user and client go first; the target's client is the target.
        assert_eq!(manage_check_args(&ca), ("77".to_string(), "12".to_string()));
        assert_eq!(other_user_authority(false), "Authorities.User_READ");
        assert_eq!(other_user_authority(true), "Authorities.User_UPDATE");
    }

    #[tokio::test]
    async fn own_preference_needs_nothing_and_another_users_needs_the_authority() {
        let svc = PreferenceService {
            dao: Dao::new(sqlx::mysql::MySqlPoolOptions::new().connect_lazy("mysql://u:p@127.0.0.1:1/x").unwrap()),
            directory: DirectoryClient::new(platform::upstream::Upstream::fixed(&["http://127.0.0.1:1"]), std::time::Duration::from_millis(50)).unwrap(),
            cache: None,
        };
        let mut ca = ContextAuthentication { authenticated: true, client_code: Some("CHILD".into()), ..Default::default() };
        ca.user.id = 77;
        ca.user.client_id = 12;
        assert_eq!(svc.validated_user_id(&ca, None, true, None).await.unwrap(), 77);
        assert_eq!(svc.validated_user_id(&ca, Some(77), true, None).await.unwrap(), 77);
        // Another user without User_READ / User_UPDATE: refused before security is asked.
        for write in [false, true] {
            let e = svc.validated_user_id(&ca, Some(5), write, None).await.unwrap_err();
            assert!(e.to_string().contains("USER_PREFERENCE_FORBIDDEN") || format!("{e:?}").contains("USER_PREFERENCE_FORBIDDEN"), "{e:?}");
        }
    }

    #[test]
    fn ids_from_security_answers() {
        assert_eq!(big_integer_text(Some(&json!(1))).as_deref(), Some("1"));
        assert_eq!(big_integer_text(Some(&json!(" 7 "))).as_deref(), Some("7"));
        assert_eq!(big_integer_text(Some(&json!(""))), None);
        assert_eq!(big_integer_text(Some(&json!(null))), None);
        assert_eq!(big_integer_text(None), None);
    }
}
