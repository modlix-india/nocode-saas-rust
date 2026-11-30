//! `notification_inapp` and `notification_preference`, with the statements jOOQ runs for the
//! Java services, and `notification_push_device` (Rust only, V5 in the repository's
//! `sql/notification`).
//!
//! Tables are named without a schema (Java's generated code writes `notification`.`...`), so a
//! pool on any schema with the same DDL works, which is how the tests use scratch schemas.
//! Timestamps are read as epoch seconds (`CommonsSerializationModule` writes a `LocalDateTime`
//! as its UTC epoch second) and written as the current instant in the session's UTC.

use std::collections::HashMap;

use anyhow::{bail, Result};
use serde_json::{Map, Value};
use sqlx::mysql::MySqlPool;
use sqlx::Row;

/// A `notification_inapp` row, as the in-app event and the list read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InAppRow {
    pub id: u64,
    pub user_id: u64,
    pub app_code: String,
    pub notification_name: String,
    pub title: String,
    pub message: String,
    pub mime_url: Option<String>,
    pub notification_type: String,
    pub notification_category: String,
    pub url: Option<String>,
    pub read_at: Option<i64>,
    pub created_at: i64,
}

/// One row to insert (`NotificationInappRecord` with the fields `sendInApp` sets).
#[derive(Debug, Clone, Default)]
pub struct NewInApp<'a> {
    pub user_id: u64,
    pub app_code: &'a str,
    pub notification_name: Option<&'a str>,
    pub notification_type: &'a str,
    pub notification_category: &'a str,
    pub title: Option<&'a str>,
    pub message: Option<&'a str>,
    pub mime_url: Option<&'a str>,
    pub url: Option<&'a str>,
}

/// The filters of the list and count reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct InAppFilter<'a> {
    pub app_code: &'a str,
    pub user_id: u64,
    /// Only these notification types (one value as Java; several Rust only, N19); empty: any type.
    pub types: &'a [String],
    pub category: Option<&'a str>,
    /// Only these notification names (Rust only, N19); empty: any name.
    pub names: &'a [String],
}

const INAPP_COLUMNS: &str = "ID, USER_ID, APP_CODE, NOTIFICATION_NAME, TITLE, MESSAGE, MIME_URL, NOTIFICATION_TYPE, \
     NOTIFICATION_CATEGORY, URL, CAST(UNIX_TIMESTAMP(READ_AT) AS SIGNED) AS READ_AT_S, \
     CAST(UNIX_TIMESTAMP(CREATED_AT) AS SIGNED) AS CREATED_AT_S";

fn inapp_row(r: &sqlx::mysql::MySqlRow) -> Result<InAppRow> {
    Ok(InAppRow {
        id: r.try_get("ID")?,
        user_id: r.try_get("USER_ID")?,
        app_code: r.try_get("APP_CODE")?,
        notification_name: r.try_get("NOTIFICATION_NAME")?,
        title: r.try_get("TITLE")?,
        message: r.try_get("MESSAGE")?,
        mime_url: r.try_get("MIME_URL")?,
        notification_type: r.try_get("NOTIFICATION_TYPE")?,
        notification_category: r.try_get("NOTIFICATION_CATEGORY")?,
        url: r.try_get("URL")?,
        read_at: r.try_get("READ_AT_S")?,
        created_at: r.try_get::<Option<i64>, _>("CREATED_AT_S")?.unwrap_or(0),
    })
}

/// A value bound to a filter's placeholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bind<'a> {
    Text(&'a str),
    Id(u64),
}

type Query<'q> = sqlx::query::Query<'q, sqlx::MySql, sqlx::mysql::MySqlArguments>;

impl<'a> Bind<'a> {
    fn onto<'q>(self, q: Query<'q>) -> Query<'q>
    where
        'a: 'q,
    {
        match self {
            Self::Text(s) => q.bind(s),
            Self::Id(i) => q.bind(i),
        }
    }
}

/// A `notification_preference` row: its id and the `PREFERENCE` JSON as MySQL prints it.
#[derive(Debug, Clone, PartialEq)]
pub struct PreferenceRow {
    pub id: u64,
    pub preference: Option<String>,
}

/// Where a push device is reached: Web Push, FCM or APNs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Platform {
    Web,
    Android,
    Ios,
}

impl Platform {
    pub fn name(self) -> &'static str {
        match self {
            Self::Web => "WEB",
            Self::Android => "ANDROID",
            Self::Ios => "IOS",
        }
    }

    /// The column's value, any case.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "WEB" => Some(Self::Web),
            "ANDROID" => Some(Self::Android),
            "IOS" => Some(Self::Ios),
            _ => None,
        }
    }
}

/// A `notification_push_device` row, as the sender reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRow {
    pub id: u64,
    pub user_id: u64,
    pub app_code: String,
    pub platform: Platform,
    pub token: String,
    pub web_p256dh: Option<String>,
    pub web_auth: Option<String>,
    pub app_identifier: Option<String>,
    pub provider_account: Option<String>,
    pub apns_env: Option<String>,
}

/// A device to register.
#[derive(Debug, Clone)]
pub struct NewDevice<'a> {
    pub user_id: u64,
    pub client_id: u64,
    pub app_code: &'a str,
    pub platform: Platform,
    pub token: &'a str,
    pub web_p256dh: Option<&'a str>,
    pub web_auth: Option<&'a str>,
    pub app_identifier: Option<&'a str>,
    pub provider_account: Option<&'a str>,
    pub apns_env: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

/// A `notification_push_key` row: a client's own Firebase service account (Android) or Apple
/// push key (iOS) for an app. No `Debug`, so the secret never reaches a log.
#[derive(Clone)]
pub struct PushKeyRow {
    pub client_id: u64,
    pub platform: Platform,
    /// The Firebase project id or Apple team id.
    pub account: String,
    pub key_id: Option<String>,
    pub secret: String,
}

const PUSH_KEY_COLUMNS: &str = "CLIENT_ID, PLATFORM, ACCOUNT, KEY_ID, SECRET";

fn push_key_row(r: &sqlx::mysql::MySqlRow) -> Result<PushKeyRow> {
    let platform: String = r.try_get("PLATFORM")?;
    Ok(PushKeyRow {
        client_id: r.try_get("CLIENT_ID")?,
        platform: Platform::parse(&platform).ok_or_else(|| anyhow::anyhow!("unknown push platform {platform}"))?,
        account: r.try_get("ACCOUNT")?,
        key_id: r.try_get("KEY_ID")?,
        secret: r.try_get("SECRET")?,
    })
}

/// The unique key of a device: SHA-256 hex of `PLATFORM:token` (the token is too long to index).
pub fn token_hash(platform: Platform, token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(format!("{}:{token}", platform.name()).as_bytes()))
}

const DEVICE_COLUMNS: &str =
    "ID, USER_ID, APP_CODE, PLATFORM, TOKEN, WEB_P256DH, WEB_AUTH, APP_IDENTIFIER, PROVIDER_ACCOUNT, APNS_ENV";

fn device_row(r: &sqlx::mysql::MySqlRow) -> Result<DeviceRow> {
    let platform: String = r.try_get("PLATFORM")?;
    Ok(DeviceRow {
        id: r.try_get("ID")?,
        user_id: r.try_get("USER_ID")?,
        app_code: r.try_get("APP_CODE")?,
        platform: Platform::parse(&platform).ok_or_else(|| anyhow::anyhow!("unknown push platform {platform}"))?,
        token: r.try_get("TOKEN")?,
        web_p256dh: r.try_get("WEB_P256DH")?,
        web_auth: r.try_get("WEB_AUTH")?,
        app_identifier: r.try_get("APP_IDENTIFIER")?,
        provider_account: r.try_get("PROVIDER_ACCOUNT")?,
        apns_env: r.try_get("APNS_ENV")?,
    })
}

#[derive(Clone)]
pub struct Dao {
    pool: MySqlPool,
}

impl Dao {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    /// `insertInto(NOTIFICATION_INAPP).set(record).returning().fetchOne()`: the insert, then
    /// the row as stored (jOOQ reads it back by the generated id on MySQL).
    pub async fn insert_inapp(&self, n: &NewInApp<'_>) -> Result<InAppRow> {
        let done = sqlx::query(
            "INSERT INTO notification_inapp (USER_ID, APP_CODE, NOTIFICATION_NAME, TITLE, MESSAGE, MIME_URL, \
             NOTIFICATION_TYPE, NOTIFICATION_CATEGORY, URL) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(n.user_id)
        .bind(n.app_code)
        .bind(n.notification_name)
        .bind(n.title)
        .bind(n.message)
        .bind(n.mime_url)
        .bind(n.notification_type)
        .bind(n.notification_category)
        .bind(n.url)
        .execute(&self.pool)
        .await?;
        let id = done.last_insert_id();
        let row = sqlx::query(&format!("SELECT {INAPP_COLUMNS} FROM notification_inapp WHERE ID = ?"))
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        inapp_row(&row)
    }

    fn filtered<'a>(f: &InAppFilter<'a>, unread_only: bool) -> (String, Vec<Bind<'a>>) {
        let mut sql = String::from(" WHERE (APP_CODE = ? AND USER_ID = ?");
        let mut binds = vec![Bind::Text(f.app_code), Bind::Id(f.user_id)];
        if unread_only {
            sql.push_str(" AND READ_AT IS NULL");
        }
        sql.push(')');
        Self::one_of(&mut sql, &mut binds, "NOTIFICATION_TYPE", f.types);
        if let Some(c) = f.category {
            sql.push_str(" AND NOTIFICATION_CATEGORY = ?");
            binds.push(Bind::Text(c));
        }
        Self::one_of(&mut sql, &mut binds, "NOTIFICATION_NAME", f.names);
        (sql, binds)
    }

    /// `AND <column> = ?` for one value (the statement jOOQ ran), `IN (?, ..)` for several, nothing
    /// for none: the shared list filter of the list and count reads (N19).
    fn one_of<'a>(sql: &mut String, binds: &mut Vec<Bind<'a>>, column: &str, values: &'a [String]) {
        match values {
            [] => {}
            [one] => {
                sql.push_str(&format!(" AND {column} = ?"));
                binds.push(Bind::Text(one.as_str()));
            }
            many => {
                sql.push_str(&format!(" AND {column} IN ({})", vec!["?"; many.len()].join(", ")));
                binds.extend(many.iter().map(|v| Bind::Text(v.as_str())));
            }
        }
    }

    /// `checkForNewNotifications`: the unread rows of the user in the app (and type, and names).
    pub async fn count_unread(&self, f: &InAppFilter<'_>) -> Result<i64> {
        let (cond, binds) = Self::filtered(&InAppFilter { category: None, ..*f }, true);
        let sql = format!("SELECT COUNT(*) FROM notification_inapp{cond}");
        let mut q = sqlx::query(&sql);
        for b in binds {
            q = b.onto(q);
        }
        Ok(q.fetch_one(&self.pool).await?.try_get::<i64, _>(0)?)
    }

    /// `readNotifications`' select: newest first, one page; only the unread rows when
    /// `unread_only` (Rust only).
    pub async fn page(&self, f: &InAppFilter<'_>, unread_only: bool, limit: i64, offset: i64) -> Result<Vec<InAppRow>> {
        let (cond, binds) = Self::filtered(f, unread_only);
        let sql = format!("SELECT {INAPP_COLUMNS} FROM notification_inapp{cond} ORDER BY CREATED_AT DESC LIMIT ? OFFSET ?");
        let mut q = sqlx::query(&sql);
        for b in binds {
            q = b.onto(q);
        }
        let rows = q.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        rows.iter().map(inapp_row).collect()
    }

    /// The rows just read are marked read now.
    pub async fn mark_read(&self, ids: &[u64]) -> Result<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        let marks = vec!["?"; ids.len()].join(", ");
        let sql = format!("UPDATE notification_inapp SET READ_AT = CURRENT_TIMESTAMP WHERE ID IN ({marks})");
        let mut q = sqlx::query(&sql);
        for id in ids {
            q = q.bind(*id);
        }
        Ok(q.execute(&self.pool).await?.rows_affected())
    }

    /// The rows of these users that are theirs and still unread, or all of the user's unread
    /// rows in the app when `ids` is `None`, marked read now. Answers how many changed.
    pub async fn mark_read_of(&self, app_code: &str, user_id: u64, ids: Option<&[u64]>) -> Result<u64> {
        let mut sql = String::from("UPDATE notification_inapp SET READ_AT = CURRENT_TIMESTAMP WHERE APP_CODE = ? AND USER_ID = ? AND READ_AT IS NULL");
        if let Some(ids) = ids {
            if ids.is_empty() {
                return Ok(0);
            }
            sql.push_str(&format!(" AND ID IN ({})", vec!["?"; ids.len()].join(", ")));
        }
        let mut q = sqlx::query(&sql).bind(app_code).bind(user_id);
        for id in ids.unwrap_or_default() {
            q = q.bind(*id);
        }
        Ok(q.execute(&self.pool).await?.rows_affected())
    }

    /// The preference maps of these users in the app, for the sender. Where a user has more
    /// than one row (there is no unique key), the newest wins.
    pub async fn preferences_of(&self, app_code: &str, user_ids: &[u64]) -> Result<HashMap<u64, Map<String, Value>>> {
        let mut out = HashMap::new();
        if user_ids.is_empty() {
            return Ok(out);
        }
        let sql = format!(
            "SELECT USER_ID, CAST(PREFERENCE AS CHAR) AS P FROM notification_preference WHERE APP_CODE = ? AND USER_ID IN ({}) ORDER BY ID",
            vec!["?"; user_ids.len()].join(", ")
        );
        let mut q = sqlx::query(&sql).bind(app_code);
        for id in user_ids {
            q = q.bind(*id);
        }
        for r in q.fetch_all(&self.pool).await? {
            let uid: u64 = r.try_get("USER_ID")?;
            let p: Option<String> = r.try_get("P")?;
            out.insert(uid, preference_map(p.as_deref()));
        }
        Ok(out)
    }

    /// `getNotificationPreferenceRecord`: jOOQ's `fetchOne` fails when more than one row
    /// matches (there is no unique key on user and app).
    pub async fn preference(&self, app_code: &str, user_id: u64) -> Result<Option<PreferenceRow>> {
        let rows = sqlx::query(
            "SELECT ID, CAST(PREFERENCE AS CHAR) AS P FROM notification_preference WHERE USER_ID = ? AND APP_CODE = ?",
        )
        .bind(user_id)
        .bind(app_code)
        .fetch_all(&self.pool)
        .await?;
        if rows.len() > 1 {
            bail!("Cursor returned more than one result");
        }
        rows.first()
            .map(|r| Ok(PreferenceRow { id: r.try_get("ID")?, preference: r.try_get("P")? }))
            .transpose()
    }

    pub async fn insert_preference(&self, app_code: &str, user_id: u64, preference: Option<&str>, by: u64) -> Result<u64> {
        let done = sqlx::query(
            "INSERT INTO notification_preference (USER_ID, APP_CODE, PREFERENCE, CREATED_BY, CREATED_AT, UPDATED_BY, UPDATED_AT) \
             VALUES (?, ?, CAST(? AS JSON), ?, CURRENT_TIMESTAMP, ?, CURRENT_TIMESTAMP)",
        )
        .bind(user_id)
        .bind(app_code)
        .bind(preference)
        .bind(by)
        .bind(by)
        .execute(&self.pool)
        .await?;
        Ok(done.last_insert_id())
    }

    pub async fn update_preference(&self, id: u64, preference: &str, by: u64) -> Result<u64> {
        let done = sqlx::query(
            "UPDATE notification_preference SET PREFERENCE = CAST(? AS JSON), UPDATED_BY = ?, UPDATED_AT = CURRENT_TIMESTAMP WHERE ID = ?",
        )
        .bind(preference)
        .bind(by)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected())
    }

    pub async fn delete_preference(&self, id: u64) -> Result<u64> {
        let done = sqlx::query("DELETE FROM notification_preference WHERE ID = ?").bind(id).execute(&self.pool).await?;
        Ok(done.rows_affected())
    }
}

/// The device upsert. On a duplicate token every column changes only when [`MAY_MOVE`] holds;
/// the condition stays true once it is (the update makes the row this request's), so the order
/// of the assignments does not matter.
const UPSERT_DEVICE_SQL: &str = concat!(
    "INSERT INTO notification_push_device (USER_ID, CLIENT_ID, APP_CODE, PLATFORM, TOKEN, TOKEN_HASH, WEB_P256DH, WEB_AUTH, ",
    "APP_IDENTIFIER, PROVIDER_ACCOUNT, APNS_ENV, USER_AGENT) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ",
    "ON DUPLICATE KEY UPDATE ",
    "CLIENT_ID = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), VALUES(CLIENT_ID), CLIENT_ID), ",
    "APP_CODE = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), VALUES(APP_CODE), APP_CODE), ",
    "APP_IDENTIFIER = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), VALUES(APP_IDENTIFIER), APP_IDENTIFIER), ",
    "PROVIDER_ACCOUNT = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), VALUES(PROVIDER_ACCOUNT), PROVIDER_ACCOUNT), ",
    "APNS_ENV = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), VALUES(APNS_ENV), APNS_ENV), ",
    "USER_AGENT = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), VALUES(USER_AGENT), USER_AGENT), ",
    "LAST_SEEN_AT = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), CURRENT_TIMESTAMP, LAST_SEEN_AT), ",
    "USER_ID = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), VALUES(USER_ID), USER_ID), ",
    "WEB_P256DH = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), VALUES(WEB_P256DH), WEB_P256DH), ",
    "WEB_AUTH = IF(PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH)), VALUES(WEB_AUTH), WEB_AUTH)"
);

/// When a duplicate token may be taken over (see [`UPSERT_DEVICE_SQL`]).
pub const MAY_MOVE: &str = "PLATFORM <> 'WEB' OR USER_ID = VALUES(USER_ID) OR (WEB_P256DH <=> VALUES(WEB_P256DH) AND WEB_AUTH <=> VALUES(WEB_AUTH))";

impl Dao {
    /// Registers a device for the user, or refreshes it. A token already registered (by this user
    /// or another, as on a shared phone or browser) moves to this user and app: a device reaches
    /// only whoever registered it last. A browser subscription moves to another user only when
    /// the request carries the subscription's own keys (`p256dh` and `auth`, which only that
    /// browser has); an endpoint alone no longer re-points another user's device
    /// (XCLIENT-AUDIT M6). Native tokens still move: a shared phone registers the same token for
    /// whoever signs in, and the token is read only on the device.
    pub async fn upsert_device(&self, d: &NewDevice<'_>) -> Result<()> {
        sqlx::query(UPSERT_DEVICE_SQL)
        .bind(d.user_id)
        .bind(d.client_id)
        .bind(d.app_code)
        .bind(d.platform.name())
        .bind(d.token)
        .bind(token_hash(d.platform, d.token))
        .bind(d.web_p256dh)
        .bind(d.web_auth)
        .bind(d.app_identifier)
        .bind(d.provider_account)
        .bind(d.apns_env)
        .bind(d.user_agent)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The user's own device with this token removed (sign-out); another user's is left alone.
    pub async fn delete_device(&self, user_id: u64, platform: Platform, token: &str) -> Result<u64> {
        let done = sqlx::query("DELETE FROM notification_push_device WHERE TOKEN_HASH = ? AND USER_ID = ?")
            .bind(token_hash(platform, token))
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }

    /// The devices of these users in the app.
    pub async fn devices_of(&self, app_code: &str, user_ids: &[u64]) -> Result<Vec<DeviceRow>> {
        if user_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT {DEVICE_COLUMNS} FROM notification_push_device WHERE APP_CODE = ? AND USER_ID IN ({}) ORDER BY ID",
            vec!["?"; user_ids.len()].join(", ")
        );
        let mut q = sqlx::query(&sql).bind(app_code);
        for id in user_ids {
            q = q.bind(*id);
        }
        q.fetch_all(&self.pool).await?.iter().map(device_row).collect()
    }

    /// Devices the push services said are gone.
    pub async fn delete_devices(&self, ids: &[u64]) -> Result<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        let sql = format!("DELETE FROM notification_push_device WHERE ID IN ({})", vec!["?"; ids.len()].join(", "));
        let mut q = sqlx::query(&sql);
        for id in ids {
            q = q.bind(*id);
        }
        Ok(q.execute(&self.pool).await?.rows_affected())
    }

    /// The app's web push key pair: its public half and its stored private half.
    pub async fn app_vapid_key(&self, app_code: &str) -> Result<Option<(String, String)>> {
        let row = sqlx::query("SELECT PUBLIC_KEY, PRIVATE_KEY FROM notification_push_app_key WHERE APP_CODE = ?")
            .bind(app_code)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| Ok((r.try_get("PUBLIC_KEY")?, r.try_get("PRIVATE_KEY")?))).transpose()
    }

    /// Keeps a new pair for the app: unless it already has one (two requests may race: the
    /// first one kept wins), or in place of the one it has with `replace`.
    pub async fn add_app_vapid_key(&self, app_code: &str, public: &str, private: &str, replace: bool) -> Result<()> {
        let sql = if replace {
            "INSERT INTO notification_push_app_key (APP_CODE, PUBLIC_KEY, PRIVATE_KEY) VALUES (?, ?, ?) \
             ON DUPLICATE KEY UPDATE PUBLIC_KEY = VALUES(PUBLIC_KEY), PRIVATE_KEY = VALUES(PRIVATE_KEY), CREATED_AT = CURRENT_TIMESTAMP"
        } else {
            "INSERT IGNORE INTO notification_push_app_key (APP_CODE, PUBLIC_KEY, PRIVATE_KEY) VALUES (?, ?, ?)"
        };
        sqlx::query(sql)
            .bind(app_code)
            .bind(public)
            .bind(private)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The key the app's devices built against this project or team are reached with.
    pub async fn push_key(&self, app_code: &str, platform: Platform, account: &str) -> Result<Option<PushKeyRow>> {
        let sql = format!("SELECT {PUSH_KEY_COLUMNS} FROM notification_push_key WHERE APP_CODE = ? AND PLATFORM = ? AND ACCOUNT = ?");
        let row = sqlx::query(&sql).bind(app_code).bind(platform.name()).bind(account).fetch_optional(&self.pool).await?;
        row.as_ref().map(push_key_row).transpose()
    }

    /// The keys a client uploaded for the app.
    pub async fn push_keys_of(&self, client_id: u64, app_code: &str) -> Result<Vec<PushKeyRow>> {
        let sql = format!("SELECT {PUSH_KEY_COLUMNS} FROM notification_push_key WHERE CLIENT_ID = ? AND APP_CODE = ? ORDER BY ID");
        sqlx::query(&sql).bind(client_id).bind(app_code).fetch_all(&self.pool).await?.iter().map(push_key_row).collect()
    }

    /// Stores the key for the app and account, replacing the one there. The caller checks that
    /// a key already there is the same client's.
    pub async fn save_push_key(&self, client_id: u64, app_code: &str, key: &PushKeyRow, by: u64) -> Result<()> {
        sqlx::query(
            "INSERT INTO notification_push_key (CLIENT_ID, APP_CODE, PLATFORM, ACCOUNT, KEY_ID, SECRET, CREATED_BY, UPDATED_BY) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE KEY_ID = VALUES(KEY_ID), SECRET = VALUES(SECRET), UPDATED_BY = VALUES(UPDATED_BY)",
        )
        .bind(client_id)
        .bind(app_code)
        .bind(key.platform.name())
        .bind(&key.account)
        .bind(key.key_id.as_deref())
        .bind(&key.secret)
        .bind(by)
        .bind(by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

/// `JSONMysqlMapConvertor.from`: the column's JSON as a map in MySQL's key order; a null or
/// unreadable value is an empty map.
pub fn preference_map(stored: Option<&str>) -> Map<String, Value> {
    let Some(s) = stored else { return Map::new() };
    match serde_json::from_str::<Value>(s) {
        Ok(Value::Object(m)) => m,
        _ => {
            tracing::error!("Unable to convert {s} to map of string and objects.");
            Map::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_web_token_moves_to_another_user_only_with_its_keys() {
        // XCLIENT-AUDIT M6: every column of a duplicate is guarded by the same condition.
        let (_, update) = UPSERT_DEVICE_SQL.split_once("ON DUPLICATE KEY UPDATE ").unwrap();
        assert_eq!(update.matches(" = IF(").count(), 10, "{update}");
        assert_eq!(update.matches(&format!(" = IF({MAY_MOVE}, ")).count(), 10, "{update}");
        for col in ["USER_ID", "CLIENT_ID", "APP_CODE", "WEB_P256DH", "WEB_AUTH", "LAST_SEEN_AT"] {
            assert!(update.contains(&format!("{col} = IF(")), "{col}");
        }
    }

    #[test]
    fn preference_column_reading() {
        assert!(preference_map(None).is_empty());
        assert!(preference_map(Some("[1]")).is_empty());
        assert!(preference_map(Some("nope")).is_empty());
        let m = preference_map(Some(r#"{"b": 1, "aa": {"x": null}}"#));
        assert_eq!(m.keys().collect::<Vec<_>>(), ["b", "aa"]);
    }

    #[test]
    fn device_keys() {
        assert_eq!(Platform::parse(" ios "), Some(Platform::Ios));
        assert_eq!(Platform::parse("WEB").map(Platform::name), Some("WEB"));
        assert_eq!(Platform::parse("sms"), None);
        let h = token_hash(Platform::Android, "t");
        assert_eq!(h.len(), 64);
        assert_ne!(h, token_hash(Platform::Ios, "t"), "the platform is part of the key");
    }

    #[test]
    fn filters_like_jooq() {
        let info = ["INFO".to_string()];
        let (sql, binds) = Dao::filtered(&InAppFilter { app_code: "a", user_id: 3, types: &info, category: Some("c"), names: &[] }, false);
        assert_eq!(sql, " WHERE (APP_CODE = ? AND USER_ID = ?) AND NOTIFICATION_TYPE = ? AND NOTIFICATION_CATEGORY = ?");
        assert_eq!(binds, [Bind::Text("a"), Bind::Id(3), Bind::Text("INFO"), Bind::Text("c")]);
        let (sql, _) = Dao::filtered(&InAppFilter { app_code: "a", user_id: 3, ..Default::default() }, true);
        assert_eq!(sql, " WHERE (APP_CODE = ? AND USER_ID = ? AND READ_AT IS NULL)");
    }

    #[test]
    fn filters_by_names() {
        let names = ["taskDigest".to_string(), "taskReminder".to_string()];
        let (sql, binds) = Dao::filtered(&InAppFilter { app_code: "a", user_id: 3, names: &names, ..Default::default() }, true);
        assert_eq!(sql, " WHERE (APP_CODE = ? AND USER_ID = ? AND READ_AT IS NULL) AND NOTIFICATION_NAME IN (?, ?)");
        assert_eq!(binds, [Bind::Text("a"), Bind::Id(3), Bind::Text("taskDigest"), Bind::Text("taskReminder")]);
        let one = ["dealCreated".to_string()];
        let types = ["INFO".to_string(), "REMINDER".to_string()];
        let (sql, binds) = Dao::filtered(&InAppFilter { app_code: "a", user_id: 3, types: &types, names: &one, ..Default::default() }, false);
        assert_eq!(sql, " WHERE (APP_CODE = ? AND USER_ID = ?) AND NOTIFICATION_TYPE IN (?, ?) AND NOTIFICATION_NAME = ?");
        assert_eq!(binds, [Bind::Text("a"), Bind::Id(3), Bind::Text("INFO"), Bind::Text("REMINDER"), Bind::Text("dealCreated")]);
    }
}
