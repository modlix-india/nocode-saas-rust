//! Standing sign-ins (Rust only): a person's lasting permission to be signed in while they are away, for an agent they
//! scheduled. Made and used by the platform's own AI service alone, which shows the service token on every call here.
//!
//! - `POST /api/security/internal/standingSignIns` `{purpose}`, as the person: `{id, secret}`. For the app and the host
//!   they are at.
//! - `POST /api/security/internal/standingSignIns/{id}/signIn` `{secret}`, as nobody: the session, for half an hour.
//!   Refused when the person is not active, left the app, or the permission is gone. It carries the rights the person has
//!   at that moment, as any sign-in does.
//! - `DELETE /api/security/internal/standingSignIns/{id}` `{secret}`, as nobody.

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::context::check_user_and_client;
use crate::errors::{AuthError, AuthResult, UNKNOWN_TOKEN, USER_CREDENTIALS_MISMATCHED};
use crate::jackson::Obj;
use crate::model::ContextAuth;
use crate::request::RequestInfo;
use crate::service::Auth;
use crate::signin::{random_uuid_hex, MintOptions, Minted};
use crate::store::{IdentifierType, NewStandingSignIn, StandingSignInRow};

/// How long a sign-in made with one lasts.
pub const MINUTES: i64 = 30;
/// The most one person may have.
pub const MOST: i64 = 50;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Wanted {
    pub purpose: String,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub struct Secret {
    pub secret: String,
}

fn hash(secret: &str) -> String {
    Sha256::digest(secret.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn refused() -> AuthError {
    AuthError::msg(StatusCode::FORBIDDEN, USER_CREDENTIALS_MISMATCHED, &[])
}

/// The gateway adds its own host to the one the person was at; a token is good where the host holds the one it was made for.
fn own_host(host: &str) -> String {
    host.split(',').next().unwrap_or("").split(':').next().unwrap_or("").trim().to_lowercase()
}

impl Auth {
    pub async fn make_standing_sign_in(&self, body: &Wanted, req: &RequestInfo, ca: &ContextAuth) -> AuthResult<Value> {
        if !ca.authenticated {
            return Err(AuthError::msg(StatusCode::UNAUTHORIZED, UNKNOWN_TOKEN, &[]));
        }
        let missing = |what: &str| AuthError::literal(StatusCode::BAD_REQUEST, "SEC.STANDING_SIGN_IN", what);
        let app_code = ca.verified_app_code.clone().filter(|a| !a.trim().is_empty()).ok_or_else(|| missing("Sign in to the app first."))?;
        let url_client_code = req.client_code().filter(|c| !c.trim().is_empty()).ok_or_else(|| missing("Say which client's address this is."))?;
        let host = own_host(&req.forwarded_host());
        let purpose: String = body.purpose.trim().chars().take(255).collect();
        if host.is_empty() || purpose.is_empty() {
            return Err(missing("Say what it is for."));
        }
        if self.dir.store.count_standing_sign_ins(ca.user.id()).await? >= MOST {
            return Err(missing("You have as many schedules as one person may have."));
        }
        let secret = format!("{}{}", random_uuid_hex(), random_uuid_hex());
        let row = NewStandingSignIn { user_id: ca.user.id(), app_code, url_client_code, host, secret_hash: hash(&secret), purpose };
        let id = self.dir.store.insert_standing_sign_in(&row).await?;
        Ok(Obj::new().put("id", id).put("secret", secret).build())
    }

    async fn standing_sign_in(&self, id: u64, secret: &str) -> AuthResult<StandingSignInRow> {
        let row = self.dir.store.standing_sign_in(id).await?.ok_or_else(refused)?;
        if !platform::service_token::same(&row.secret_hash, &hash(secret)) {
            return Err(refused());
        }
        Ok(row)
    }

    /// Signs the person in where they were when they gave it, whatever host and app the request names.
    pub async fn use_standing_sign_in(&self, id: u64, secret: &str, req: &RequestInfo) -> AuthResult<Minted> {
        let row = self.standing_sign_in(id, secret).await?;
        let (client, app) = (Some(row.url_client_code.as_str()), Some(row.app_code.as_str()));
        // None when the person is deleted; an error when their client, or one above it, is not active.
        let found = self.find_user(None, Some(row.user_id), client, app, IdentifierType::UserName, false).await?.ok_or_else(refused)?;
        self.check_user_status(&found.user).await?;
        if !check_user_and_client(&found, client) || !self.dir.store.user_has_any_profile(row.user_id, &row.app_code).await? {
            return Err(refused());
        }
        let opts = MintOptions { minutes: Some(MINUTES), ..MintOptions::default() };
        let minted = self.log_and_make_token(opts, &req.at_host(&row.host), app, &found, row.user_id).await?;
        self.dir.store.touch_standing_sign_in(id).await?;
        Ok(minted)
    }

    pub async fn drop_standing_sign_in(&self, id: u64, secret: &str) -> AuthResult<()> {
        self.standing_sign_in(id, secret).await?;
        self.dir.store.delete_standing_sign_in(id).await
    }
}

#[cfg(test)]
mod tests {
    use super::own_host;

    #[test]
    fn the_persons_host_is_the_first_one() {
        assert_eq!(own_host("FIN.leadzump.ai:443, localhost:8080"), "fin.leadzump.ai");
        assert_eq!(own_host(""), "");
    }
}
