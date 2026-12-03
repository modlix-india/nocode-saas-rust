//! `AppRegistrationIntegrationController` (`AbstractJOOQDataController` over
//! `AppRegistrationIntegrationService`): an app's social sign-in integrations, and
//! `TransportController`, whose service is a stub in Java.
//!
//! | Route | Who |
//! |---|---|
//! | `POST appRegIntegration` | `Integration_CREATE` |
//! | `GET appRegIntegration`, `POST appRegIntegration/query`, `GET appRegIntegration/{id}` | `Integration_READ` |
//!
//! `intgSecret` is write only: every reply masks it. Writes and the read by id are limited to the
//! caller's own and managed clients (XCLIENT-AUDIT X12, X12b). It is neither searchable nor
//! sortable either, so a page filter cannot rebuild it (PLAT-246).
//! | `DELETE appRegIntegration/{id}` | `Integration_DELETE` |
//! | `GET transports/makeTransport`, `POST transports/createAndApply` | signed in: always empty |

use axum::routing::{get, post};
use axum::Router;
use serde_json::Value;

use crate::web::page_of;
use super::common::{cache, no_content, object_body, pre_authorize, Kind};
use super::entity::{self, col, Col, Entity, Row, CREATED_AT, CREATED_BY, ID, UPDATED_AT, UPDATED_BY};
use crate::admin::AdminState;
use crate::condition::{ColType, Table};
use crate::errors::AuthResult;
use crate::jackson::json as json_resp;
use crate::model::ContextAuth;
use crate::spring::Pageable;
use crate::web::{self, query_body, req_str, to_u64};
use crate::{web_route, web_route_path};

pub const PLATFORMS: &[&str] = &["GOOGLE", "META", "APPLE", "SSO", "MICROSOFT", "X"];

static COLS: [Col; 12] = [
    ID,
    CREATED_AT,
    CREATED_BY,
    UPDATED_AT,
    UPDATED_BY,
    col("clientId", "CLIENT_ID", Kind::U64, true),
    col("appId", "APP_ID", Kind::U64, true),
    col("platform", "PLATFORM", Kind::Enum(PLATFORMS), true),
    col("intgId", "INTG_ID", Kind::Str, true),
    col("intgSecret", "INTG_SECRET", Kind::Str, true),
    col("loginUri", "LOGIN_URI", Kind::Str, true),
    col("signupUri", "SIGNUP_URI", Kind::Str, true),
];

/// The `AppRegistrationIntegration` DTO (`AppRegistrationIntegrationDAO` is a client-check DAO).
pub static INTEGRATION: Entity = Entity {
    pojo: "AppRegistrationIntegration",
    table: "security_app_reg_integration",
    cols: &COLS,
    setters: &[
        ("clientId", "clientId"),
        ("appId", "appId"),
        ("platform", "platform"),
        ("intgId", "intgId"),
        ("intgSecret", "intgSecret"),
        ("loginUri", "loginUri"),
        ("signupUri", "signupUri"),
    ],
    aliases: &[],
    filter: Table {
        name: "security_app_reg_integration",
        columns: &[
            ("ID", ColType::Num),
            ("APP_ID", ColType::Num),
            ("CLIENT_ID", ColType::Num),
            ("PLATFORM", ColType::Enum),
            ("INTG_ID", ColType::Str),
            ("INTG_SECRET", ColType::Str),
            ("LOGIN_URI", ColType::Str),
            ("SIGNUP_URI", ColType::Str),
            ("CREATED_BY", ColType::Num),
            ("CREATED_AT", ColType::Ts),
            ("UPDATED_BY", ColType::Num),
            ("UPDATED_AT", ColType::Ts),
        ],
    },
    client_column: Some("CLIENT_ID"),
};

/// `getCacheKeys(clientId, appId, platform)`: `String.join(clientId, ":", appId, ":", platform)`,
/// which uses the client id as the separator; kept, so the keys match Java's.
pub fn integration_cache_key(client_id: &str, app_id: &str, platform: &str) -> String {
    [":", app_id, ":", platform].join(client_id)
}

/// What every reply carries in place of a stored `intgSecret` (X12: the secret is write only).
pub const SECRET_MASK: &str = "********";

/// An integration as the API returns it: a set secret replaced by [`SECRET_MASK`].
pub fn masked_json(r: &Row) -> Value {
    let mut v = INTEGRATION.to_json(r, vec![]);
    if let Some(x) = v.get_mut("intgSecret") {
        if x.as_str().is_some_and(|s| !s.is_empty()) {
            *x = Value::String(SECRET_MASK.to_string());
        }
    }
    v
}

/// The caller's own (token) client may write the app: SYSTEM, the owner, or edit access.
async fn may_write_app(s: &AdminState, ca: &ContextAuth, app_id: Option<u64>) -> AuthResult<bool> {
    if ca.is_system_client() {
        return Ok(true);
    }
    let Some(app_id) = app_id else { return Ok(false) };
    super::dao::has_access_by_id(&s.db.pool, app_id, Some(ca.user.client_id()), true).await
}

/// The stored integration when the caller may see its client (SYSTEM, own or managed), else the
/// same 404 as a missing row (X12).
pub async fn read_visible(s: &AdminState, ca: &ContextAuth, id: u64) -> AuthResult<Row> {
    let r = entity::read_by_id(&s.db, &INTEGRATION, id).await?;
    match entity::u64_of(&r, "clientId") {
        Some(c) if super::guard::sees_client(s, ca, c).await? => Ok(r),
        _ => Err(INTEGRATION.not_found(id)),
    }
}

/// `AppRegistrationIntegrationService.create` (X12b): the client defaults to the caller's own;
/// the caller must see that client, and its own client must be able to write the app; no creator.
pub async fn create(s: &AdminState, ca: &ContextAuth, mut entity: Row) -> AuthResult<Row> {
    if entity.get("clientId").is_none_or(Value::is_null) {
        entity.insert("clientId".into(), Value::from(ca.user.client_id()));
    }
    let client = entity::u64_of(&entity, "clientId").unwrap_or(0);
    let refused = || super::common::err(axum::http::StatusCode::FORBIDDEN, super::common::FORBIDDEN_CREATE, &["Integration"]);
    if !super::guard::sees_client(s, ca, client).await? || !may_write_app(s, ca, entity::u64_of(&entity, "appId")).await? {
        return Err(refused());
    }
    entity.insert("createdBy".into(), Value::Null);
    let id = entity::insert(&s.db, &INTEGRATION, &entity).await?;
    entity::read_by_id(&s.db, &INTEGRATION, id).await
}

/// `delete(id)` (X12b): 404 unless the caller sees the row's client, 403 unless its client may
/// write the app; then the row and its cache entry.
pub async fn delete(s: &AdminState, ca: &ContextAuth, id: u64) -> AuthResult<u64> {
    let r = read_visible(s, ca, id).await?;
    if !may_write_app(s, ca, entity::u64_of(&r, "appId")).await? {
        return Err(super::common::err(axum::http::StatusCode::FORBIDDEN, super::common::FORBIDDEN_PERMISSION, &["Integration DELETE"]));
    }
    let n = entity::delete(&s.db, &INTEGRATION, id).await?;
    let text = |k: &str| match r.get(k) {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => "null".into(),
    };
    let key = integration_cache_key(&text("clientId"), &text("appId"), &text("platform"));
    s.caches().service.evict_everywhere(cache::INTEGRATION_PLATFORM, &key).await;
    Ok(n)
}

/// The columns a page filter may name: [`INTEGRATION`]'s filter columns without `INTG_SECRET`
/// (PLAT-246). A filter on `intgSecret` (also inside a `fieldExpr`) is then ignored, like a filter
/// on any unknown field, so prefix searches cannot rebuild the masked secret. `INTEGRATION.filter`
/// keeps the column: it is also the SELECT list, and social sign-in reads the secret through it.
static SEARCH: Table = Table {
    name: "security_app_reg_integration",
    columns: &[
        ("ID", ColType::Num),
        ("APP_ID", ColType::Num),
        ("CLIENT_ID", ColType::Num),
        ("PLATFORM", ColType::Enum),
        ("INTG_ID", ColType::Str),
        ("LOGIN_URI", ColType::Str),
        ("SIGNUP_URI", ColType::Str),
        ("CREATED_BY", ColType::Num),
        ("CREATED_AT", ColType::Ts),
        ("UPDATED_BY", ColType::Num),
        ("UPDATED_AT", ColType::Ts),
    ],
};

/// The page request with every sort the search may not use dropped: ordering by `intgSecret`
/// against rows of known secrets leaks it as well as a filter does (PLAT-246).
fn searchable(pageable: &Pageable) -> Pageable {
    let mut p = pageable.clone();
    p.sort.retain(|o| SEARCH.column(&o.property).is_some());
    p
}

/// `readPageFilter`: the client-check restriction, then the page. The secret is neither
/// searchable nor sortable (PLAT-246) and every row comes back masked (X12).
pub async fn page(s: &AdminState, ca: &ContextAuth, pageable: &Pageable, cond: Option<&crate::condition::Cond>) -> AuthResult<Value> {
    let sql = cond.map(|c| crate::condition::to_sql(c, &SEARCH)).transpose()?.flatten();
    let (rows, count) = entity::page(&s.db, &INTEGRATION, crate::data::crud::client_check(ca), sql, &searchable(pageable)).await?;
    Ok(page_of(rows.iter().map(masked_json).collect(), pageable, count))
}

pub fn router() -> Router<AdminState> {
    Router::new()
        .route("/api/security/appRegIntegration", get(read_page).post(create_route))
        .route("/api/security/appRegIntegration/query", post(query))
        .route("/api/security/appRegIntegration/{id}", get(read_route).delete(delete_route))
        .route("/api/security/transports/makeTransport", get(make_transport))
        .route("/api/security/transports/createAndApply", post(create_and_apply))
}

web_route!(read_page, AdminState, "/appRegIntegration", true, |s, r, ca| {
    let pageable = Pageable::from_params(&r.params);
    let cond = crate::condition::from_params(&r.params.0);
    pre_authorize(&ca, "Authorities.Integration_READ")?;
    Ok(json_resp(&page(&s, &ca, &pageable, cond.as_ref()).await?))
});

web_route!(query, AdminState, "/appRegIntegration/query", true, |s, r, ca| {
    let (pageable, cond) = query_body(&r.body)?;
    pre_authorize(&ca, "Authorities.Integration_READ")?;
    Ok(json_resp(&page(&s, &ca, &pageable, cond.as_ref()).await?))
});

web_route!(create_route, AdminState, "/appRegIntegration", true, |s, r, ca| {
    let body = object_body(&r.body)?;
    let entity = INTEGRATION.from_body(&body, Row::new())?;
    pre_authorize(&ca, "Authorities.Integration_CREATE")?;
    Ok(json_resp(&masked_json(&create(&s, &ca, entity).await?)))
});

web_route_path!(read_route, AdminState, "/appRegIntegration/{id}", true, |s, r, ca, id| {
    let id = to_u64(&id)?;
    pre_authorize(&ca, "Authorities.Integration_READ")?;
    Ok(json_resp(&masked_json(&read_visible(&s, &ca, id).await?)))
});

web_route_path!(delete_route, AdminState, "/appRegIntegration/{id}", true, |s, r, ca, id| {
    let id = to_u64(&id)?;
    pre_authorize(&ca, "Authorities.Integration_DELETE")?;
    delete(&s, &ca, id).await?;
    Ok(no_content())
});

// `TransportService.makeTransport` / `createAndApply` return `Mono.empty()`.
web_route!(make_transport, AdminState, "/transports/makeTransport", true, |s, r, ca| {
    req_str(&r.params, "applicationCode")?;
    Ok(web::nothing())
});

web_route!(create_and_apply, AdminState, "/transports/createAndApply", true, |s, r, ca| {
    object_body(&r.body)?;
    Ok(web::nothing())
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn javas_cache_key() {
        // String.join("1", ":", "2", ":", "GOOGLE")
        assert_eq!(integration_cache_key("1", "2", "GOOGLE"), ":121:1GOOGLE");
        let r = INTEGRATION.from_body(&serde_json::json!({"platform": "GOOGLE", "intgId": "x"}), Row::new()).unwrap();
        assert_eq!(INTEGRATION.to_json(&r, vec![])["platform"], "GOOGLE");
        assert!(INTEGRATION.from_body(&serde_json::json!({"platform": "NOPE"}), Row::new()).is_err());
    }

    #[test]
    fn secrets_are_masked_in_every_reply() {
        let r = INTEGRATION.from_body(&serde_json::json!({"platform": "GOOGLE", "intgId": "id", "intgSecret": "GOCSPX-real"}), Row::new()).unwrap();
        let v = masked_json(&r);
        assert_eq!(v["intgSecret"], SECRET_MASK);
        assert_eq!(v["intgId"], "id");
        let empty = INTEGRATION.from_body(&serde_json::json!({"platform": "META"}), Row::new()).unwrap();
        assert!(masked_json(&empty).get("intgSecret").is_none_or(|x| x != SECRET_MASK));
    }

    #[test]
    fn secret_is_not_searchable_or_sortable() {
        use crate::condition::{order_by, parse, to_sql};
        use serde_json::json;
        // SEARCH is the filter table without the secret, nothing more and nothing less.
        let want: Vec<_> = INTEGRATION.filter.columns.iter().filter(|(c, _)| *c != "INTG_SECRET").copied().collect();
        assert_eq!(SEARCH.columns, &want[..]);
        assert!(INTEGRATION.filter.column("intgSecret").is_some(), "sign-in still reads the secret");

        let sql = |v: serde_json::Value| to_sql(&parse(&v).unwrap().unwrap(), &SEARCH).unwrap();
        assert!(sql(json!({"field": "intgSecret", "operator": "LIKE", "value": "GOCSPX-a%"})).is_none());
        assert!(sql(json!({"field": "intgSecret", "operator": "STRING_LOOSE_EQUAL", "value": "a"})).is_none());
        assert!(sql(json!({"fieldExpr": {"function": "UPPER", "fields": ["intgSecret"]}, "operator": "LIKE", "value": "A%"})).is_none());
        assert!(sql(json!({"fieldExpr": {"function": "CONCAT", "fields": ["intgId", "intgSecret"]}, "operator": "LIKE", "value": "A%"})).is_none());
        // The secret drops out of a compound condition; the rest still filters.
        let both = sql(json!({"operator": "AND", "conditions": [
            {"field": "intgSecret", "operator": "LIKE", "value": "a%"},
            {"field": "platform", "value": "GOOGLE"}]}));
        assert!(both.is_some());
        assert!(sql(json!({"field": "intgId", "operator": "LIKE", "value": "a%"})).is_some());

        let p = Pageable::of(0, 20, vec![crate::spring::Order::new("intgSecret", true), crate::spring::Order::new("id", false)]);
        let s = searchable(&p);
        assert_eq!(order_by(&s.sort, &INTEGRATION.filter), " ORDER BY security_app_reg_integration.ID DESC");
    }
}
