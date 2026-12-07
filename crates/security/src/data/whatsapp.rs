//! The WhatsApp billing tables (V93) as security reads them for charging, the reports and the
//! reconciliation: Meta's rate card, a client's own terms, the per message rows and Meta's own
//! figures. Rows are [`Rec`]s over the schemas in `billing_admin`, so the admin service writes
//! them with the generic store.

use chrono::{NaiveDate, NaiveDateTime};
use serde_json::Value;
use sqlx::{MySql, QueryBuilder, Row};

use super::billing_admin::{sql, Rec, Val, CLIENT_PRICE, WA_RATE, WA_USAGE};
use super::Db;
use crate::decimal::Dec;
use crate::errors::AuthResult;

/// What the reports select: the config, maybe one client, a time range on the first status.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UsageScope {
    pub config_id: u64,
    pub client_id: Option<u64>,
    pub from: Option<NaiveDateTime>,
    pub to: Option<NaiveDateTime>,
    /// Only rows of this category (upper case), status (lower case) or charge state.
    pub category: Option<String>,
    pub status: Option<String>,
    pub charge_state: Option<String>,
}

impl UsageScope {
    fn push_where(&self, qb: &mut QueryBuilder<'_, MySql>) {
        qb.push(" WHERE BILLING_CONFIG_ID = ").push_bind(self.config_id);
        if let Some(c) = self.client_id {
            qb.push(" AND CLIENT_ID = ").push_bind(c);
        }
        if let Some(f) = self.from {
            qb.push(" AND SENT_AT >= ").push_bind(f);
        }
        if let Some(t) = self.to {
            qb.push(" AND SENT_AT < ").push_bind(t);
        }
        if let Some(c) = self.category.clone().filter(|c| !c.is_empty()) {
            qb.push(" AND CATEGORY = ").push_bind(c);
        }
        if let Some(s) = self.status.clone().filter(|s| !s.is_empty()) {
            if s == "delivered" {
                qb.push(" AND DELIVERY_STATUS IN ('delivered', 'read')");
            } else {
                qb.push(" AND DELIVERY_STATUS = ").push_bind(s);
            }
        }
        if let Some(c) = self.charge_state.clone().filter(|c| !c.is_empty()) {
            qb.push(" AND CHARGE_STATE = ").push_bind(c);
        }
    }
}

/// One group of the report (all, a category or a client).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UsageTotals {
    /// The category or the client id; empty for the whole scope.
    pub key: String,
    pub messages: i64,
    pub billable: i64,
    pub delivered: i64,
    pub failed: i64,
    pub charged: i64,
    pub unpriced: i64,
    pub reversed: i64,
    pub cost: Dec,
    pub price: Dec,
    pub tax: Dec,
    pub total: Dec,
}

impl UsageTotals {
    /// What the platform keeps: the client price less the provider cost (charged messages).
    pub fn margin(&self) -> Dec {
        self.price.sub(self.cost)
    }
}

/// Our side and Meta's side of one (WABA, day, category).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReconRow {
    pub provider_account: String,
    pub day: NaiveDate,
    pub category: String,
    pub our_messages: i64,
    pub our_cost: Dec,
    pub our_currency: Option<String>,
    pub meta_messages: Option<i64>,
    pub meta_cost: Option<Dec>,
    pub meta_currency: Option<String>,
}

fn dec(row: &sqlx::mysql::MySqlRow, name: &str) -> AuthResult<Dec> {
    Ok(row.try_get::<Option<String>, _>(name)?.as_deref().and_then(Dec::parse).unwrap_or(Dec::ZERO))
}

const TOTALS: &str = "COUNT(*) N, \
     CAST(COALESCE(SUM(BILLABLE = 1), 0) AS SIGNED) BILLABLE_N, \
     CAST(COALESCE(SUM(DELIVERY_STATUS IN ('delivered', 'read')), 0) AS SIGNED) DELIVERED_N, \
     CAST(COALESCE(SUM(DELIVERY_STATUS = 'failed'), 0) AS SIGNED) FAILED_N, \
     CAST(COALESCE(SUM(CHARGE_STATE = 'CHARGED'), 0) AS SIGNED) CHARGED_N, \
     CAST(COALESCE(SUM(CHARGE_STATE = 'UNPRICED'), 0) AS SIGNED) UNPRICED_N, \
     CAST(COALESCE(SUM(CHARGE_STATE = 'REVERSED'), 0) AS SIGNED) REVERSED_N, \
     CAST(COALESCE(SUM(CASE WHEN CHARGE_STATE = 'CHARGED' THEN COST END), 0) AS CHAR) COST_SUM, \
     CAST(COALESCE(SUM(CASE WHEN CHARGE_STATE = 'CHARGED' THEN PRICE END), 0) AS CHAR) PRICE_SUM, \
     CAST(COALESCE(SUM(CASE WHEN CHARGE_STATE = 'CHARGED' THEN TAX END), 0) AS CHAR) TAX_SUM, \
     CAST(COALESCE(SUM(CASE WHEN CHARGE_STATE = 'CHARGED' THEN TOTAL END), 0) AS CHAR) TOTAL_SUM";

impl Db {
    /// Every ACTIVE rate (the card is small: markets times five categories times its changes).
    pub async fn wa_rates_active(&self) -> AuthResult<Vec<Rec>> {
        let mut c = self.pool.acquire().await?;
        let q = format!("SELECT {} FROM security_whatsapp_rate WHERE STATUS = 'ACTIVE'", sql::select_list(&WA_RATE));
        let rows = sqlx::query(&q).fetch_all(&mut *c).await?;
        rows.iter().map(|r| sql::read_row(&WA_RATE, r)).collect()
    }

    /// A client's own terms on a meter of a config (not deleted).
    pub async fn client_meter_price(&self, config_id: u64, client_id: u64, meter_key: &str) -> AuthResult<Option<Rec>> {
        let mut c = self.pool.acquire().await?;
        let q = format!(
            "SELECT {} FROM security_client_meter_price WHERE BILLING_CONFIG_ID = ? AND CLIENT_ID = ? AND METER_KEY = ? AND STATUS <> 'DELETED' LIMIT 1",
            sql::select_list(&CLIENT_PRICE)
        );
        let row = sqlx::query(&q).bind(config_id).bind(client_id).bind(meter_key).fetch_optional(&mut *c).await?;
        row.map(|r| sql::read_row(&CLIENT_PRICE, &r)).transpose()
    }

    /// The row of one message of a client on an app.
    pub async fn wa_usage_by_message(&self, client_id: u64, app_id: u64, message_id: &str) -> AuthResult<Option<Rec>> {
        let mut c = self.pool.acquire().await?;
        let q = format!("SELECT {} FROM security_whatsapp_usage WHERE CLIENT_ID = ? AND APP_ID = ? AND MESSAGE_ID = ? LIMIT 1", sql::select_list(&WA_USAGE));
        let row = sqlx::query(&q).bind(client_id).bind(app_id).bind(message_id).fetch_optional(&mut *c).await?;
        row.map(|r| sql::read_row(&WA_USAGE, &r)).transpose()
    }

    /// Inserts a message row unless one is there already (a webhook raced it): `true` when this
    /// call made it.
    pub async fn wa_usage_insert(&self, rec: &Rec) -> AuthResult<bool> {
        Ok(sql::insert_ignore(&mut *self.pool.acquire().await?, rec).await? > 0)
    }

    pub async fn wa_usage_update(&self, rec: &Rec) -> AuthResult<u64> {
        sql::update(&mut *self.pool.acquire().await?, rec).await
    }

    /// Totals of the scope, grouped by `group` (`CATEGORY`, `CLIENT_ID`) or as one row.
    pub async fn wa_usage_totals(&self, scope: &UsageScope, group: Option<&str>) -> AuthResult<Vec<UsageTotals>> {
        let key = match group {
            Some("CATEGORY") => "COALESCE(CATEGORY, '')",
            Some("CLIENT_ID") => "CAST(CLIENT_ID AS CHAR)",
            _ => "''",
        };
        let mut qb: QueryBuilder<MySql> = QueryBuilder::new(format!("SELECT {key} K, {TOTALS} FROM security_whatsapp_usage"));
        scope.push_where(&mut qb);
        if group.is_some() {
            qb.push(format!(" GROUP BY {key} ORDER BY {key}"));
        }
        let rows = qb.build().fetch_all(&mut *self.pool.acquire().await?).await?;
        rows.iter()
            .map(|r| {
                Ok(UsageTotals {
                    key: r.try_get::<Option<String>, _>("K")?.unwrap_or_default(),
                    messages: r.try_get("N")?,
                    billable: r.try_get("BILLABLE_N")?,
                    delivered: r.try_get("DELIVERED_N")?,
                    failed: r.try_get("FAILED_N")?,
                    charged: r.try_get("CHARGED_N")?,
                    unpriced: r.try_get("UNPRICED_N")?,
                    reversed: r.try_get("REVERSED_N")?,
                    cost: dec(r, "COST_SUM")?,
                    price: dec(r, "PRICE_SUM")?,
                    tax: dec(r, "TAX_SUM")?,
                    total: dec(r, "TOTAL_SUM")?,
                })
            })
            .collect()
    }

    /// The message rows of the scope, newest first, and how many there are.
    pub async fn wa_usage_page(&self, scope: &UsageScope, offset: i64, size: i64) -> AuthResult<(Vec<Rec>, i64)> {
        let mut c = self.pool.acquire().await?;
        let mut qb: QueryBuilder<MySql> = QueryBuilder::new(format!("SELECT {} FROM security_whatsapp_usage", sql::select_list(&WA_USAGE)));
        scope.push_where(&mut qb);
        qb.push(" ORDER BY SENT_AT DESC, ID DESC LIMIT ").push_bind(size).push(" OFFSET ").push_bind(offset);
        let rows = qb.build().fetch_all(&mut *c).await?;
        let recs = rows.iter().map(|r| sql::read_row(&WA_USAGE, r)).collect::<AuthResult<Vec<_>>>()?;
        let mut cq: QueryBuilder<MySql> = QueryBuilder::new("SELECT COUNT(*) FROM security_whatsapp_usage");
        scope.push_where(&mut cq);
        let total: i64 = cq.build().fetch_one(&mut *c).await?.try_get(0)?;
        Ok((recs, total))
    }

    /// Our charged provider cost per (WABA, day, category) of a config, next to what Meta
    /// reported for the same, for the days in `[from, to)`. A side with no figures is empty.
    pub async fn wa_reconciliation(&self, config_id: u64, from: NaiveDate, to: NaiveDate) -> AuthResult<Vec<ReconRow>> {
        let mut c = self.pool.acquire().await?;
        let ours = sqlx::query(
            "SELECT COALESCE(PROVIDER_ACCOUNT, '') A, DATE(SENT_AT) D, COALESCE(CATEGORY, '') C, COUNT(*) N, \
             CAST(COALESCE(SUM(PROVIDER_COST), 0) AS CHAR) COST_SUM, MAX(PROVIDER_CURRENCY) CUR \
             FROM security_whatsapp_usage WHERE BILLING_CONFIG_ID = ? AND ACCOUNT_MODE = 'PLATFORM_PAYS' AND BILLABLE = 1 \
             AND CHARGE_STATE IN ('CHARGED', 'UNPRICED') AND SENT_AT >= ? AND SENT_AT < ? GROUP BY A, D, C",
        )
        .bind(config_id)
        .bind(from)
        .bind(to)
        .fetch_all(&mut *c)
        .await?;
        let theirs = sqlx::query(
            "SELECT p.PROVIDER_ACCOUNT A, p.USAGE_DATE D, p.CATEGORY C, CAST(SUM(p.VOLUME) AS SIGNED) N, CAST(SUM(p.COST) AS CHAR) COST_SUM, MAX(p.CURRENCY) CUR \
             FROM security_whatsapp_provider_cost p WHERE p.USAGE_DATE >= ? AND p.USAGE_DATE < ? AND p.PROVIDER_ACCOUNT IN \
             (SELECT DISTINCT PROVIDER_ACCOUNT FROM security_client_meter_price WHERE BILLING_CONFIG_ID = ? AND PROVIDER_ACCOUNT IS NOT NULL \
              UNION SELECT DISTINCT PROVIDER_ACCOUNT FROM security_whatsapp_usage WHERE BILLING_CONFIG_ID = ? AND PROVIDER_ACCOUNT IS NOT NULL) \
             GROUP BY p.PROVIDER_ACCOUNT, p.USAGE_DATE, p.CATEGORY",
        )
        .bind(from)
        .bind(to)
        .bind(config_id)
        .bind(config_id)
        .fetch_all(&mut *c)
        .await?;
        let mut out: Vec<ReconRow> = Vec::new();
        for r in &ours {
            out.push(ReconRow {
                provider_account: r.try_get("A")?,
                day: r.try_get("D")?,
                category: r.try_get::<String, _>("C")?.to_ascii_uppercase(),
                our_messages: r.try_get("N")?,
                our_cost: dec(r, "COST_SUM")?,
                our_currency: r.try_get("CUR")?,
                ..Default::default()
            });
        }
        for r in &theirs {
            let (a, d, cat): (String, NaiveDate, String) = (r.try_get("A")?, r.try_get("D")?, r.try_get::<String, _>("C")?.to_ascii_uppercase());
            let n: i64 = r.try_get("N")?;
            let cost = dec(r, "COST_SUM")?;
            let cur: Option<String> = r.try_get("CUR")?;
            match out.iter_mut().find(|o| o.provider_account == a && o.day == d && o.category == cat) {
                Some(o) => {
                    o.meta_messages = Some(n);
                    o.meta_cost = Some(cost);
                    o.meta_currency = cur;
                }
                None => out.push(ReconRow {
                    provider_account: a,
                    day: d,
                    category: cat,
                    meta_messages: Some(n),
                    meta_cost: Some(cost),
                    meta_currency: cur,
                    ..Default::default()
                }),
            }
        }
        out.sort_by(|x, y| (x.day, &x.provider_account, &x.category).cmp(&(y.day, &y.provider_account, &y.category)));
        Ok(out)
    }

    /// Stores Meta's figure for one (WABA, day, market, category), replacing an earlier load.
    pub async fn wa_provider_cost_put(&self, rec: &Rec) -> AuthResult<()> {
        let s = |p: &str| rec.str(p).unwrap_or("").to_string();
        let d = |p: &str| rec.dec(p).unwrap_or(Dec::ZERO).to_string();
        sqlx::query(
            "INSERT INTO security_whatsapp_provider_cost (PROVIDER_ACCOUNT, USAGE_DATE, MARKET, CATEGORY, VOLUME, COST, CURRENCY, SOURCE, CREATED_BY) \
             VALUES (?, ?, ?, ?, ?, CAST(? AS DECIMAL(19,6)), ?, ?, ?) \
             ON DUPLICATE KEY UPDATE VOLUME = VALUES(VOLUME), COST = VALUES(COST), CURRENCY = VALUES(CURRENCY), SOURCE = VALUES(SOURCE)",
        )
        .bind(s("providerAccount"))
        .bind(rec.date_of("usageDate"))
        .bind(s("market"))
        .bind(s("category").to_ascii_uppercase())
        .bind(rec.int("volume").unwrap_or(0))
        .bind(d("cost"))
        .bind(s("currency"))
        .bind(s("source"))
        .bind(rec.u64("createdBy"))
        .execute(&mut *self.pool.acquire().await?)
        .await?;
        Ok(())
    }

    /// The WhatsApp lines of an invoiced client's monthly usage not invoiced yet: per category,
    /// the priced events less reversals (`security_usage_record` of the meter, by FIGURES.category).
    pub async fn usage_by_category(&self, meter_id: u64, client_id: u64, from: NaiveDate, to: NaiveDate) -> AuthResult<Vec<(String, i64, Dec)>> {
        let rows = sqlx::query(
            "SELECT COALESCE(JSON_UNQUOTE(JSON_EXTRACT(FIGURES, '$.category')), '') C, \
             CAST(SUM(CASE WHEN KIND = 'EVENT' THEN 1 ELSE -1 END) AS SIGNED) N, \
             CAST(COALESCE(SUM(CASE WHEN KIND = 'EVENT' THEN QUANTITY ELSE -QUANTITY END), 0) AS CHAR) Q \
             FROM security_usage_record WHERE METER_ID = ? AND CLIENT_ID = ? AND USAGE_DATE >= ? AND USAGE_DATE < ? \
             AND INVOICE_ID IS NULL AND KIND IN ('EVENT', 'REVERSAL') GROUP BY C ORDER BY C",
        )
        .bind(meter_id)
        .bind(client_id)
        .bind(from)
        .bind(to)
        .fetch_all(&mut *self.pool.acquire().await?)
        .await?;
        rows.iter().map(|r| Ok((r.try_get::<String, _>("C")?, r.try_get::<i64, _>("N")?, dec(r, "Q")?))).collect()
    }

    /// Whether an invoice has a line of this meter.
    pub async fn invoice_has_meter(&self, invoice_id: u64, meter_ids: &[u64]) -> AuthResult<bool> {
        if meter_ids.is_empty() {
            return Ok(false);
        }
        let mut qb: QueryBuilder<MySql> = QueryBuilder::new("SELECT COUNT(*) FROM security_invoice_line WHERE INVOICE_ID = ");
        qb.push_bind(invoice_id).push(" AND METER_ID IN (");
        let mut sep = qb.separated(", ");
        for m in meter_ids {
            sep.push_bind(*m);
        }
        qb.push(")");
        let n: i64 = qb.build().fetch_one(&mut *self.pool.acquire().await?).await?.try_get(0)?;
        Ok(n > 0)
    }
}

/// A JSON number from a decimal (for maps written to the database or `Value` built by hand).
pub fn num(d: Dec) -> Value {
    serde_json::from_str::<Value>(&d.to_string()).unwrap_or(Value::Null)
}

/// The strings of a `Val::Json` list: `{"codes": [...]}` as the table keeps it (JSON columns are
/// read as maps), or a bare list; else empty.
pub fn str_list(v: &Val) -> Vec<String> {
    let list = match v {
        Val::Json(Value::Array(a)) => a,
        Val::Json(Value::Object(m)) => match m.get("codes") {
            Some(Value::Array(a)) => a,
            _ => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    list.iter().filter_map(|x| x.as_str().map(str::to_string).or_else(|| x.as_i64().map(|n| n.to_string()))).collect()
}

/// A list of strings as the table keeps it.
pub fn codes_json(codes: Vec<String>) -> Val {
    let mut m = serde_json::Map::new();
    m.insert("codes".into(), Value::Array(codes.into_iter().map(Value::String).collect()));
    Val::Json(Value::Object(m))
}
