//! `CoreBillingMeteringService`: core's slice of the 15-minute token metering loop. Core
//! counts two gauges for security, which prices them and ignores a window it has already
//! charged:
//!
//! - `core.storage.rows`: for every (config client, app, billed client) security says carries a
//!   storage-rows meter, the billed client's estimated row count in the app's data database.
//! - `core.storage.count` (Rust only, PLAT-1646): for every STORAGE_COUNT meter (ad accounts,
//!   projects, cases), the rows of the meter's storage (`sourceConfig.storageName`) the billed
//!   client has, narrowed by the meter's optional `sourceConfig.filter` (a storage condition).
//!   Sent with the meter's id, so two such meters of one config are counted apart.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{NaiveDate, Timelike, Utc};
use serde_json::Value;

use crate::editor::storage::DataStores;

pub const ACTION_STORAGE_ROWS: &str = "core.storage.rows";
pub const ACTION_STORAGE_COUNT: &str = "core.storage.count";

/// The two security calls (`IFeignSecurityBillingService`).
#[async_trait]
pub trait BillingSecurity: Send + Sync {
    async fn instructions(&self, action: &str) -> anyhow::Result<Value>;
    async fn charge(&self, body: String) -> anyhow::Result<Value>;
}

#[async_trait]
impl BillingSecurity for platform::security::SecurityClient {
    async fn instructions(&self, action: &str) -> anyhow::Result<Value> {
        self.billing_instructions(action).await
    }
    async fn charge(&self, body: String) -> anyhow::Result<Value> {
        self.billing_charge(body).await
    }
}

fn id_of(v: &Value) -> String {
    match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) if !s.is_empty() => s.clone(),
        _ => "null".into(),
    }
}

/// The charge requests of one storage-rows instruction (see [`charges_json_for`]).
pub fn charges_json(instr: &Value, count: i64, date: NaiveDate, windows: &[u32]) -> String {
    charges_json_for(ACTION_STORAGE_ROWS, instr, count, date, windows)
}

/// The charge requests of one instruction: the raw count as the quantity, the date as epoch
/// seconds of its start in UTC (`CommonsSerializationModule`), and the instruction's meter id
/// when it names one (a storage count).
pub fn charges_json_for(action: &str, instr: &Value, count: i64, date: NaiveDate, windows: &[u32]) -> String {
    let date_secs = date.and_hms_opt(0, 0, 0).map(|d| d.and_utc().timestamp()).unwrap_or(0);
    let meter = match &instr["meterId"] {
        Value::Null => String::new(),
        m => format!(",\"meterId\":{}", id_of(m)),
    };
    let items: Vec<String> = windows
        .iter()
        .map(|w| {
            format!(
                "{{\"configClientId\":{},\"billedClientId\":{},\"appId\":{},\"actionKey\":\"{action}\",\"quantity\":{count},\"date\":{date_secs},\"windowIndex\":{w}{meter}}}",
                id_of(&instr["configClientId"]),
                id_of(&instr["billedClientId"]),
                id_of(&instr["appId"]),
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

pub struct Billing {
    pub security: Arc<dyn BillingSecurity>,
    pub data: Arc<dyn DataStores>,
}

impl Billing {
    /// Both gauges; a failure to fetch one action's instructions does not stop the other, and
    /// the first such failure is the run's answer.
    async fn run(&self, date: NaiveDate, windows: &[u32]) -> anyhow::Result<bool> {
        let rows = self.run_action(ACTION_STORAGE_ROWS, date, windows).await;
        let counts = self.run_action(ACTION_STORAGE_COUNT, date, windows).await;
        rows.and(counts)
    }

    async fn run_action(&self, action: &str, date: NaiveDate, windows: &[u32]) -> anyhow::Result<bool> {
        let Value::Array(instructions) = self.security.instructions(action).await? else { return Ok(true) };
        for instr in instructions {
            let app = instr["appCode"].as_str().unwrap_or("").to_string();
            let client = instr["billedClientCode"].as_str().unwrap_or("").to_string();
            let count = match action {
                ACTION_STORAGE_COUNT => {
                    let config = &instr["sourceConfig"];
                    let Some(storage) = config["storageName"].as_str().map(str::trim).filter(|s| !s.is_empty()) else { continue };
                    let filter = Some(&config["filter"]).filter(|f| f.is_object());
                    match self.data.storage_count(&app, &client, storage, filter).await {
                        Ok(n) => n,
                        Err(e) => {
                            tracing::error!(app, client, storage, error = %e, "core storage count failed");
                            continue;
                        }
                    }
                }
                _ => self.data.estimated_row_count(&app, &client).await,
            };
            if count <= 0 {
                continue;
            }
            if let Err(e) = self.security.charge(charges_json_for(action, &instr, count, date, windows)).await {
                tracing::error!(app, client, action, error = %e, "core metering failed");
            }
        }
        Ok(true)
    }

    /// The JVM's local now (the configured Java zone offset).
    fn local_now() -> chrono::NaiveDateTime {
        Utc::now().naive_utc() + chrono::Duration::seconds(overridable::pojo::java_zone_offset_seconds() as i64)
    }

    /// `meterCurrentWindow`: this window of today.
    pub async fn meter(&self) -> anyhow::Result<bool> {
        let now = Self::local_now();
        self.run(now.date(), &[now.num_seconds_from_midnight() / 900]).await
    }

    /// `reconcile(date)`: every window of a day, yesterday by default.
    pub async fn reconcile(&self, date: Option<NaiveDate>) -> anyhow::Result<bool> {
        let day = date.unwrap_or_else(|| Self::local_now().date() - chrono::Duration::days(1));
        let windows: Vec<u32> = (0..96).collect();
        self.run(day, &windows).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use serde_json::json;

    struct Sec {
        instructions: anyhow::Result<Value>,
        charges: Mutex<Vec<String>>,
        fail_charge: bool,
    }

    #[async_trait]
    impl BillingSecurity for Sec {
        async fn instructions(&self, _action: &str) -> anyhow::Result<Value> {
            match &self.instructions {
                Ok(v) => Ok(v.clone()),
                Err(e) => Err(anyhow::anyhow!("{e}")),
            }
        }
        async fn charge(&self, body: String) -> anyhow::Result<Value> {
            self.charges.lock().push(body);
            if self.fail_charge {
                anyhow::bail!("refused");
            }
            Ok(Value::Bool(true))
        }
    }

    struct Rows;

    #[async_trait]
    impl DataStores for Rows {
        async fn reconcile(&self, _: &str, _: &overridable::JMap, _: &str) {}
        async fn drop_draft_storage(&self, _: &str, _: &str, _: &overridable::JMap) -> Result<bool, String> {
            Ok(true)
        }
        async fn drop_draft_data(&self, _: &str, _: &str) -> Result<bool, String> {
            Ok(true)
        }
        async fn estimated_row_count(&self, _app: &str, client: &str) -> i64 {
            if client == "EMPTY" {
                0
            } else {
                42
            }
        }
        async fn storage_count(&self, app: &str, client: &str, storage: &str, filter: Option<&Value>) -> Result<i64, String> {
            match (client, storage) {
                ("EMPTY", _) => Ok(0),
                (_, "broken") => Err("no storage broken".into()),
                // A filter narrows the count; the fake says which one it saw.
                _ => Ok(if filter.is_some_and(|f| f["field"] == "status") { 2 } else { 5 } + if app == "cx" { 100 } else { 0 }),
            }
        }
    }

    /// Security's answers by action: rows to one list, storage counts to another.
    struct ByAction {
        rows: Value,
        counts: anyhow::Result<Value>,
        asked: Mutex<Vec<String>>,
        charges: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl BillingSecurity for ByAction {
        async fn instructions(&self, action: &str) -> anyhow::Result<Value> {
            self.asked.lock().push(action.to_string());
            match action {
                ACTION_STORAGE_COUNT => match &self.counts {
                    Ok(v) => Ok(v.clone()),
                    Err(e) => Err(anyhow::anyhow!("{e}")),
                },
                _ => Ok(self.rows.clone()),
            }
        }
        async fn charge(&self, body: String) -> anyhow::Result<Value> {
            self.charges.lock().push(body);
            Ok(Value::Bool(true))
        }
    }

    #[tokio::test]
    async fn storage_counts_are_charged_per_meter_with_its_storage_and_filter() {
        let sec = Arc::new(ByAction {
            rows: json!([]),
            counts: Ok(json!([
                {"configClientId": 1, "appId": 7, "billedClientId": 9, "appCode": "adz", "billedClientCode": "CLIA",
                 "meterId": 31, "sourceConfig": {"storageName": "adAccount"}},
                {"configClientId": 1, "appId": 8, "billedClientId": 9, "appCode": "cx", "billedClientCode": "CLIA",
                 "meterId": 32, "sourceConfig": {"storageName": "cxCase", "filter": {"field": "status", "value": "OPEN"}}},
                {"configClientId": 1, "appId": 7, "billedClientId": 10, "appCode": "adz", "billedClientCode": "EMPTY",
                 "meterId": 31, "sourceConfig": {"storageName": "adAccount"}},
                {"configClientId": 1, "appId": 7, "billedClientId": 9, "appCode": "adz", "billedClientCode": "CLIA",
                 "meterId": 33, "sourceConfig": {"storageName": "broken"}},
                {"configClientId": 1, "appId": 7, "billedClientId": 9, "appCode": "adz", "billedClientCode": "CLIA",
                 "meterId": 34, "sourceConfig": {}}
            ])),
            asked: Mutex::new(Vec::new()),
            charges: Mutex::new(Vec::new()),
        });
        let b = Billing { security: sec.clone(), data: Arc::new(Rows) };
        assert!(b.reconcile(Some(NaiveDate::from_ymd_opt(2026, 12, 1).unwrap())).await.unwrap());
        assert_eq!(*sec.asked.lock(), vec![ACTION_STORAGE_ROWS.to_string(), ACTION_STORAGE_COUNT.to_string()]);
        let charges = sec.charges.lock().clone();
        assert_eq!(charges.len(), 2, "no rows, a failing storage and a meter without a storage are not charged");
        let ad: Value = serde_json::from_str(&charges[0]).unwrap();
        assert_eq!(ad.as_array().unwrap().len(), 96);
        assert_eq!((ad[0]["actionKey"].as_str(), ad[0]["meterId"].clone(), ad[0]["quantity"].clone()), (Some("core.storage.count"), json!(31), json!(5)));
        let cases: Value = serde_json::from_str(&charges[1]).unwrap();
        assert_eq!((cases[0]["meterId"].clone(), cases[0]["quantity"].clone(), cases[0]["appId"].clone()), (json!(32), json!(102), json!(8)), "the filter narrowed it");
    }

    #[tokio::test]
    async fn one_action_failing_still_runs_the_other_and_fails_the_run() {
        let sec = Arc::new(ByAction {
            rows: json!([{"configClientId": 1, "appId": 7, "billedClientId": 9, "appCode": "a", "billedClientCode": "CLIA"}]),
            counts: Err(anyhow::anyhow!("down")),
            asked: Mutex::new(Vec::new()),
            charges: Mutex::new(Vec::new()),
        });
        let b = Billing { security: sec.clone(), data: Arc::new(Rows) };
        assert!(b.meter().await.is_err());
        let charges = sec.charges.lock().clone();
        assert_eq!(charges.len(), 1, "the storage rows were still charged");
        let v: Value = serde_json::from_str(&charges[0]).unwrap();
        assert_eq!(v[0]["actionKey"], "core.storage.rows");
        assert!(v[0].get("meterId").is_none(), "a storage-rows charge names no meter");
    }

    // ── CoreBillingMeteringServiceTest ──

    #[tokio::test]
    async fn every_instruction_with_rows_is_charged_per_window() {
        let sec = Arc::new(Sec {
            instructions: Ok(json!([
                {"configClientId": 1, "appId": 7, "billedClientId": 9, "appCode": "a", "billedClientCode": "CLIA"},
                {"configClientId": 1, "appId": 7, "billedClientId": 10, "appCode": "a", "billedClientCode": "EMPTY"}
            ])),
            charges: Mutex::new(Vec::new()),
            fail_charge: false,
        });
        let b = Billing { security: sec.clone(), data: Arc::new(Rows) };
        assert!(b.reconcile(Some(NaiveDate::from_ymd_opt(2026, 10, 14).unwrap())).await.unwrap());
        let charges = sec.charges.lock().clone();
        assert_eq!(charges.len(), 1, "a client without rows is not charged");
        let v: Value = serde_json::from_str(&charges[0]).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 96);
        assert_eq!(v[0]["quantity"], 42);
        assert_eq!(v[0]["actionKey"], "core.storage.rows");
        assert_eq!(v[95]["windowIndex"], 95);
        assert!(b.meter().await.unwrap());
        assert!(b.reconcile(None).await.unwrap());
    }

    #[tokio::test]
    async fn a_failed_charge_does_not_stop_the_others_but_no_instructions_fails() {
        let sec = Arc::new(Sec { instructions: Ok(json!([{"appCode": "a", "billedClientCode": "X"}])), charges: Mutex::new(Vec::new()), fail_charge: true });
        assert!(Billing { security: sec, data: Arc::new(Rows) }.meter().await.unwrap());
        let down = Arc::new(Sec { instructions: Err(anyhow::anyhow!("down")), charges: Mutex::new(Vec::new()), fail_charge: false });
        assert!(Billing { security: down, data: Arc::new(Rows) }.meter().await.is_err());
        let none = Arc::new(Sec { instructions: Ok(Value::Null), charges: Mutex::new(Vec::new()), fail_charge: false });
        assert!(Billing { security: none, data: Arc::new(Rows) }.meter().await.unwrap());
        let body = charges_json(&json!({"configClientId": "5", "appId": null}), 3, NaiveDate::from_ymd_opt(1970, 1, 2).unwrap(), &[1]);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!((v[0]["configClientId"].clone(), v[0]["appId"].clone(), v[0]["date"].clone()), (json!(5), Value::Null, json!(86400)));
        let body = charges_json_for(ACTION_STORAGE_COUNT, &json!({"configClientId": 5, "meterId": "12"}), 3, NaiveDate::from_ymd_opt(1970, 1, 2).unwrap(), &[4]);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!((v[0]["actionKey"].as_str(), v[0]["meterId"].clone(), v[0]["windowIndex"].clone()), (Some("core.storage.count"), json!(12), json!(4)));
    }
}
