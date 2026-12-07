//! WhatsApp as a Service (LZT-2889), the admin side: Meta's rate card (SYSTEM), each client's
//! terms with their audit (the seller's admin), the usage report with its Excel export (the
//! seller sees every client it governs, a client only its own), reconciliation against Meta's
//! figures, and the monthly invoices with WhatsApp on them held for review.
//!
//! How a message is charged is `crate::internal::whatsapp`.

use axum::http::StatusCode;
use chrono::{Datelike, NaiveDate, NaiveDateTime};
use serde_json::{Map, Value};

use super::service::{forbidden, pre_authorize, Billing, APPLICATION_CREATE, INVOICE_READ, ROLE_OWNER};

const APPLICATION_UPDATE: &str = "Authorities.Application_UPDATE";
use super::xlsx::{workbook, Cell, Sheet};
use crate::data::billing_admin::{Find, Rec, Val, CLIENT_PRICE, CLIENT_PRICE_AUDIT, INVOICE, WA_CATEGORIES, WA_PROVIDER_COST, WA_RATE};
use crate::data::whatsapp::{num, str_list, UsageScope, UsageTotals};
use crate::decimal::Dec;
use crate::errors::{AuthError, AuthResult};
use crate::internal::whatsapp::{markets_missing_rates, Rate, METER_KEY};
use crate::jackson::{opt, Obj};
use crate::model::ContextAuth;

/// Who may act as the seller's admin: with the config owned by their own client and the manage
/// check passed, an app admin of either side (the billing admin in appbuilder holds
/// Application_CREATE, a builder signed into the app itself holds Application_UPDATE) or the Owner.
pub const SELLER_AUTHORITIES: [&str; 3] = [APPLICATION_CREATE, APPLICATION_UPDATE, ROLE_OWNER];

/// Rows one export carries at most.
pub const EXPORT_LIMIT: i64 = 50_000;

fn invalid(what: &str) -> AuthError {
    AuthError::literal(StatusCode::BAD_REQUEST, "SEC.BILLING_INVALID", what.to_string()).with_param("reason", what)
}

/// A market as the rate card keeps it: a calling code's digits, or `*`.
pub fn market_code(s: &str) -> Option<String> {
    let t = s.trim();
    if t == "*" {
        return Some("*".into());
    }
    let d: String = t.trim_start_matches('+').chars().filter(|c| !c.is_whitespace()).collect();
    (!d.is_empty() && d.len() <= 4 && d.chars().all(|c| c.is_ascii_digit())).then_some(d)
}

/// A date from `yyyy-MM-dd`, or epoch seconds.
pub fn date_of(v: Option<&Value>) -> Option<NaiveDate> {
    match v? {
        Value::String(s) => NaiveDate::parse_from_str(s.trim().get(..10).unwrap_or(s.trim()), "%Y-%m-%d").ok(),
        Value::Number(n) => chrono::DateTime::from_timestamp(n.as_i64()?, 0).map(|t| t.date_naive()),
        _ => None,
    }
}

fn dec_of(v: Option<&Value>) -> Option<Dec> {
    v.and_then(Dec::from_json)
}

fn str_of<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn bool_of(m: &Map<String, Value>, k: &str) -> Option<bool> {
    match m.get(k)? {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => Some(n.as_i64() != Some(0)),
        Value::String(s) => Some(matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")),
        _ => None,
    }
}

/// The report's filters from a request body.
#[derive(Debug, Clone, Default)]
pub struct UsageQuery {
    pub app_code: Option<String>,
    pub client_id: Option<u64>,
    pub client_code: Option<String>,
    pub from: Option<NaiveDate>,
    pub to: Option<NaiveDate>,
    pub category: Option<String>,
    pub status: Option<String>,
    pub charge_state: Option<String>,
    /// THIS_MONTH (the default), LAST_MONTH, LAST_7, LAST_30 or ALL, when no dates are given.
    pub period: Option<String>,
    pub page: i64,
    pub size: i64,
}

impl UsageQuery {
    /// The dates of the named period when none are given (`to` is exclusive).
    pub fn resolved(mut self, today: NaiveDate) -> Self {
        if self.from.is_some() || self.to.is_some() {
            return self;
        }
        let first = today.with_day0(0).unwrap_or(today);
        let tomorrow = today + chrono::Duration::days(1);
        let (from, to) = match self.period.as_deref() {
            Some("ALL") => (None, None),
            Some("LAST_MONTH") => (first.checked_sub_months(chrono::Months::new(1)), Some(first)),
            Some("LAST_7") => (Some(today - chrono::Duration::days(6)), Some(tomorrow)),
            Some("LAST_30") => (Some(today - chrono::Duration::days(29)), Some(tomorrow)),
            _ => (Some(first), Some(tomorrow)),
        };
        self.from = from;
        self.to = to;
        self
    }

    pub fn of(m: &Map<String, Value>) -> Self {
        let n = |k: &str| m.get(k).and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())));
        Self {
            app_code: str_of(m, "appCode").map(str::to_string),
            client_id: n("clientId").filter(|c| *c > 0).map(|c| c as u64),
            client_code: str_of(m, "clientCode").map(str::to_string),
            from: date_of(m.get("from")),
            // `to` is the last day shown, so the range ends the day after it.
            to: date_of(m.get("to")).map(|d| d + chrono::Duration::days(1)),
            category: str_of(m, "category").map(str::to_ascii_uppercase),
            status: str_of(m, "status").map(str::to_ascii_lowercase),
            charge_state: str_of(m, "chargeState").map(str::to_ascii_uppercase),
            period: str_of(m, "period").map(str::to_ascii_uppercase),
            page: n("page").unwrap_or(0).max(0),
            size: n("size").unwrap_or(50).clamp(1, 500),
        }
    }
}

/// A group's totals; a client sees its charges, never Meta's cost or the margin.
fn totals_json(t: &UsageTotals, seller: bool) -> Value {
    let mut v = totals_all(t);
    if !seller {
        if let Value::Object(m) = &mut v {
            m.remove("providerCost");
            m.remove("margin");
        }
    }
    v
}

fn totals_all(t: &UsageTotals) -> Value {
    Obj::new()
        .put("key", t.key.as_str())
        .put("messages", t.messages)
        .put("billable", t.billable)
        .put("delivered", t.delivered)
        .put("failed", t.failed)
        .put("charged", t.charged)
        .put("unpriced", t.unpriced)
        .put("reversed", t.reversed)
        .put("providerCost", num(t.cost))
        .put("clientCharges", num(t.price))
        .put("margin", num(t.margin()))
        .put("tax", num(t.tax))
        .put("total", num(t.total))
        .build()
}

/// What only the seller sees of a message row: Meta's cost and the markup on it.
const SELLER_ONLY: [&str; 6] = ["providerCost", "providerCurrency", "rateId", "cost", "markup", "accountMode"];

/// A message row for the report: its figures as numbers, its times as text.
fn usage_json(r: &Rec, client: Option<(&str, &str)>, seller: bool) -> Value {
    let mut v = r.to_json();
    if let Value::Object(m) = &mut v {
        if !seller {
            for k in SELLER_ONLY {
                m.remove(k);
            }
        }
        for k in ["providerCost", "cost", "markup", "price", "taxPercent", "tax", "total"] {
            if !seller && SELLER_ONLY.contains(&k) {
                continue;
            }
            if let Some(d) = r.dec(k) {
                m.insert(k.into(), num(d));
            }
        }
        for k in ["sentAt", "statusAt"] {
            if let Some(t) = r.ts(k) {
                m.insert(k.into(), Value::String(t.format("%Y-%m-%d %H:%M:%S").to_string()));
            }
        }
        if let Some((code, name)) = client {
            m.insert("clientCode".into(), Value::String(code.into()));
            m.insert("clientName".into(), Value::String(name.into()));
        }
    }
    v
}

/// Who is asking about a config: its seller's admin (every client it governs) or a client (its
/// own rows only).
#[derive(Debug, Clone)]
pub struct Scope {
    pub config: Rec,
    pub seller: bool,
    pub client_id: Option<u64>,
}

impl Billing<'_> {
    fn system(ca: &ContextAuth) -> AuthResult<()> {
        if ca.is_system_client() {
            Ok(())
        } else {
            Err(forbidden("the platform's WhatsApp rates (SYSTEM only)"))
        }
    }

    // ---- the rate card (SYSTEM) ----

    pub async fn wa_rates(&self, ca: &ContextAuth) -> AuthResult<Vec<Rec>> {
        Self::system(ca)?;
        let mut rows = self.store.find(&WA_RATE, &Find { not_deleted: true, ..Default::default() }).await?;
        rows.sort_by(|a, b| (a.str("market"), a.str("category"), b.date_of("effectiveFrom")).cmp(&(b.str("market"), b.str("category"), a.date_of("effectiveFrom"))));
        Ok(rows)
    }

    fn rate_from(&self, m: &Map<String, Value>, mut rec: Rec) -> AuthResult<Rec> {
        if let Some(x) = m.get("market") {
            let code = x.as_str().and_then(market_code).ok_or_else(|| invalid("A market is a country calling code (91, 1, 971) or * for every other market."))?;
            rec.set("market", Val::Str(code));
        }
        if let Some(x) = m.get("category") {
            let c = x.as_str().map(|s| s.trim().to_ascii_uppercase()).filter(|c| WA_CATEGORIES.contains(&c.as_str())).ok_or_else(|| invalid("The category is MARKETING, UTILITY, AUTHENTICATION, AUTHENTICATION_INTERNATIONAL or SERVICE."))?;
            rec.set("category", Val::Str(c));
        }
        if let Some(x) = m.get("price") {
            let p = Dec::from_json(x).filter(|p| p.signum() >= 0).ok_or_else(|| invalid("The price is a number, zero or more."))?;
            rec.set("price", Val::Dec(p));
        }
        if let Some(x) = m.get("currency") {
            let c = x.as_str().and_then(crate::internal::billing::currency_code).ok_or_else(|| invalid("The currency is a three-letter code such as USD."))?;
            rec.set("currency", Val::Str(c));
        }
        if let Some(x) = m.get("effectiveFrom") {
            rec.set("effectiveFrom", Val::Date(date_of(Some(x)).ok_or_else(|| invalid("Effective from is a date (yyyy-MM-dd)."))?));
        }
        if let Some(x) = str_of(m, "status") {
            if !["ACTIVE", "INACTIVE"].contains(&x) {
                return Err(invalid("A rate is ACTIVE or INACTIVE."));
            }
            rec.set("status", Val::Str(x.into()));
        }
        Ok(rec)
    }

    /// A new rate. A price change is a new row from its date, so past messages keep theirs.
    pub async fn wa_rate_create(&self, ca: &ContextAuth, m: &Map<String, Value>) -> AuthResult<Option<Rec>> {
        Self::system(ca)?;
        let mut rec = self.rate_from(m, Rec::new(&WA_RATE))?;
        for (p, what) in [("market", "market"), ("category", "category"), ("price", "price")] {
            if matches!(rec.get(p), Val::Null) {
                return Err(invalid(&format!("A rate needs its {what}.")));
            }
        }
        if matches!(rec.get("currency"), Val::Null) {
            rec.set("currency", Val::Str("USD".into()));
        }
        if matches!(rec.get("effectiveFrom"), Val::Null) {
            rec.set("effectiveFrom", Val::Date(self.today()));
        }
        rec.set("status", Val::Str(rec.str("status").unwrap_or("ACTIVE").to_string()));
        rec.set("createdBy", Val::Id(ca.user.id()));
        let same = Find::eq(vec![
            ("MARKET", rec.get("market").clone()),
            ("CATEGORY", rec.get("category").clone()),
            ("EFFECTIVE_FROM", rec.get("effectiveFrom").clone()),
        ]);
        if let Some(old) = self.store.find(&WA_RATE, &same).await?.into_iter().next() {
            if old.str("status") != Some("DELETED") {
                return Err(invalid("This market and category already have a rate from that date: change that one, or pick another date."));
            }
            // A deleted row of the same key comes back with the new figures.
            let mut back = old.clone();
            for p in ["price", "currency", "status"] {
                back.set(p, rec.get(p).clone());
            }
            back.set("updatedBy", Val::Id(ca.user.id()));
            self.store.update(&back).await?;
            return self.store.by_id(&WA_RATE, back.id().unwrap_or(0)).await;
        }
        let id = self.store.insert(&rec).await?;
        self.store.by_id(&WA_RATE, id).await
    }

    /// Corrects a rate. Messages already charged keep the price they were charged at.
    pub async fn wa_rate_update(&self, ca: &ContextAuth, id: u64, m: &Map<String, Value>) -> AuthResult<Rec> {
        Self::system(ca)?;
        let old = self.read(&WA_RATE, Some(id)).await?;
        let mut rec = self.rate_from(m, old)?;
        rec.set("updatedBy", Val::Id(ca.user.id()));
        self.update_row(&rec).await
    }

    pub async fn wa_rate_delete(&self, ca: &ContextAuth, id: u64) -> AuthResult<u64> {
        Self::system(ca)?;
        let mut rec = self.read(&WA_RATE, Some(id)).await?;
        rec.set("status", Val::Str("DELETED".into()));
        rec.set("updatedBy", Val::Id(ca.user.id()));
        self.store.update(&rec).await
    }

    // ---- who asks ----

    /// The config of `app_code` the caller asks about: its own (it sells the app: every client
    /// under it, with `APPLICATION_CREATE` and managing the config) or, for anyone else, the one
    /// that governs its client (its own rows only, with Owner or Invoice READ).
    pub async fn wa_scope(&self, ca: &ContextAuth, app_code: Option<&str>, client_id: Option<u64>, client_code: Option<&str>) -> AuthResult<Scope> {
        let app = self.app_by_code(app_code).await?.ok_or_else(|| invalid("Name the app (appCode)."))?;
        let own = self.config_of(app.id, ca.user.client_id()).await?;
        if let Some(config) = own.filter(|_| pre_authorize(ca, &SELLER_AUTHORITIES).is_ok()) {
            self.assert_manageable_config(ca, config.id()).await?;
            let client = match (client_id, client_code) {
                (Some(id), _) => Some(id),
                (None, Some(code)) => Some(self.client_by_code(Some(code)).await?.ok_or_else(|| invalid("No client has that code."))?.id()),
                _ => None,
            };
            if let Some(c) = client {
                let governing = self.internal.governing_config(app.id, c).await?;
                if governing.map(|g| g.id) != config.id() {
                    return Err(forbidden("this client: your billing config does not govern it"));
                }
            }
            return Ok(Scope { config, seller: true, client_id: client });
        }
        pre_authorize(ca, &[ROLE_OWNER, INVOICE_READ, APPLICATION_CREATE])?;
        let mine = ca.user.client_id();
        if client_id.is_some_and(|c| c != mine) {
            return Err(forbidden("another client's WhatsApp usage"));
        }
        let governing = self.internal.governing_config(app.id, mine).await?.ok_or_else(|| invalid("This app has no billing for your account."))?;
        let config = self.read(&crate::data::billing_admin::CONFIG, Some(governing.id)).await?;
        Ok(Scope { config, seller: false, client_id: Some(mine) })
    }

    async fn client_label(&self, id: u64) -> (String, String) {
        match self.client_info(id).await {
            Ok(Some(c)) => (c.code().to_string(), c.name.clone().unwrap_or_default()),
            _ => (id.to_string(), String::new()),
        }
    }

    // ---- a client's terms (the seller's admin) ----

    /// The terms rows of the config, each with the client's code and name.
    pub async fn wa_terms_list(&self, ca: &ContextAuth, app_code: Option<&str>) -> AuthResult<Value> {
        let scope = self.wa_scope(ca, app_code, None, None).await?;
        if !scope.seller {
            return Err(forbidden("the WhatsApp terms of clients"));
        }
        let f = Find { not_deleted: true, ..Find::eq(vec![("BILLING_CONFIG_ID", Val::Id(scope.config.id().unwrap_or(0))), ("METER_KEY", Val::Str(METER_KEY.into()))]) };
        let mut out = Vec::new();
        for r in self.store.find(&CLIENT_PRICE, &f).await? {
            out.push(self.terms_json(&r).await);
        }
        Ok(Value::Array(out))
    }

    async fn terms_json(&self, r: &Rec) -> Value {
        let mut v = r.to_json();
        let (code, name) = self.client_label(r.u64("clientId").unwrap_or(0)).await;
        if let Value::Object(m) = &mut v {
            if let Some(d) = r.dec("markup") {
                m.insert("markup".into(), num(d));
            }
            m.insert("enabled".into(), Value::Bool(r.int("enabled").unwrap_or(1) != 0));
            m.insert("marketsText".into(), Value::String(str_list(r.get("markets")).join(", ")));
            m.insert("clientCode".into(), Value::String(code));
            m.insert("clientName".into(), Value::String(name));
        }
        v
    }

    /// One client's terms (its row, or the defaults it has without one).
    pub async fn wa_terms_read(&self, ca: &ContextAuth, app_code: Option<&str>, client_id: Option<u64>, client_code: Option<&str>) -> AuthResult<Value> {
        let scope = self.wa_scope(ca, app_code, client_id, client_code).await?;
        let client = scope.client_id.ok_or_else(|| invalid("Name the client (clientId or clientCode)."))?;
        let config_id = scope.config.id().unwrap_or(0);
        match self.internal.db.client_meter_price(config_id, client, METER_KEY).await? {
            Some(r) => Ok(self.terms_json(&r).await),
            None => {
                let (code, name) = self.client_label(client).await;
                Ok(Obj::new()
                    .put("id", Value::Null)
                    .put("billingConfigId", config_id)
                    .put("clientId", client)
                    .put("clientCode", code)
                    .put("clientName", name)
                    .put("meterKey", METER_KEY)
                    .put("enabled", true)
                    .put("accountMode", "CLIENT_PAYS")
                    .put("chargeMode", "TOKENS")
                    .put("priceMode", "MARKUP")
                    .put("markup", Value::Null)
                    .put("fixedPrices", Value::Null)
                    .put("markets", Value::Null)
                    .put("billingCycle", "MONTH")
                    .put("status", "ACTIVE")
                    .build())
            }
        }
    }

    /// Sets a client's terms (creates its row the first time), with the audit row. Putting the
    /// client on the platform's credit line needs the markets it sends to, each with a rate for
    /// marketing, utility and authentication today (Kiran, 2026-12-07).
    pub async fn wa_terms_put(&self, ca: &ContextAuth, m: &Map<String, Value>) -> AuthResult<Value> {
        let client_id = m.get("clientId").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())));
        let scope = self.wa_scope(ca, str_of(m, "appCode"), client_id, str_of(m, "clientCode")).await?;
        if !scope.seller {
            return Err(forbidden("the WhatsApp terms of clients"));
        }
        let client = scope.client_id.ok_or_else(|| invalid("Name the client (clientId or clientCode)."))?;
        let config_id = scope.config.id().unwrap_or(0);
        let old = self.internal.db.client_meter_price(config_id, client, METER_KEY).await?;
        let mut rec = old.clone().unwrap_or_else(|| {
            Rec::new(&CLIENT_PRICE)
                .with("billingConfigId", Val::Id(config_id))
                .with("clientId", Val::Id(client))
                .with("meterKey", Val::Str(METER_KEY.into()))
                .with("enabled", Val::Int(1))
                .with("accountMode", Val::Str("CLIENT_PAYS".into()))
                .with("chargeMode", Val::Str("TOKENS".into()))
                .with("priceMode", Val::Str("MARKUP".into()))
                .with("billingCycle", Val::Str("MONTH".into()))
                .with("status", Val::Str("ACTIVE".into()))
        });
        if let Some(b) = bool_of(m, "enabled") {
            rec.set("enabled", Val::Int(i64::from(b)));
        }
        let pick = |k: &str, allowed: &[&str], what: &str| -> AuthResult<Option<String>> {
            match str_of(m, k) {
                None => Ok(None),
                Some(x) if allowed.contains(&x) => Ok(Some(x.to_string())),
                Some(_) => Err(invalid(what)),
            }
        };
        if let Some(x) = pick("accountMode", &["CLIENT_PAYS", "PLATFORM_PAYS"], "Who pays Meta is CLIENT_PAYS or PLATFORM_PAYS.")? {
            rec.set("accountMode", Val::Str(x));
        }
        if let Some(x) = pick("chargeMode", &["TOKENS", "INVOICE"], "The client pays from prepaid credits (TOKENS) or on the monthly invoice (INVOICE).")? {
            rec.set("chargeMode", Val::Str(x));
        }
        if let Some(x) = pick("priceMode", &["MARKUP", "FIXED"], "The price is a MARKUP on cost or a FIXED price per category.")? {
            rec.set("priceMode", Val::Str(x));
        }
        if let Some(x) = pick("status", &["ACTIVE", "INACTIVE"], "Terms are ACTIVE or INACTIVE.")? {
            rec.set("status", Val::Str(x));
        }
        if m.contains_key("markup") {
            match m.get("markup") {
                None | Some(Value::Null) => rec.set("markup", Val::Null),
                Some(Value::String(s)) if s.trim().is_empty() => rec.set("markup", Val::Null),
                v => rec.set("markup", Val::Dec(dec_of(v).filter(|d| d.signum() > 0).ok_or_else(|| invalid("The markup multiplies the cost: 1.2 is 20 percent over cost."))?)),
            };
        }
        if let Some(v) = m.get("fixedPrices") {
            match v {
                Value::Null => rec.set("fixedPrices", Val::Null),
                Value::Object(o) => {
                    let mut clean = Map::new();
                    for (k, x) in o {
                        let c = k.trim().to_ascii_uppercase();
                        if !WA_CATEGORIES.contains(&c.as_str()) {
                            return Err(invalid(&format!("{k} is not a WhatsApp category.")));
                        }
                        if matches!(x, Value::Null) || x.as_str().is_some_and(|s| s.trim().is_empty()) {
                            continue;
                        }
                        let p = Dec::from_json(x).filter(|p| p.signum() >= 0).ok_or_else(|| invalid("A fixed price is a number, zero or more."))?;
                        clean.insert(c, num(p));
                    }
                    rec.set("fixedPrices", Val::Json(Value::Object(clean)))
                }
                _ => return Err(invalid("Fixed prices are {\"MARKETING\": 0.02, ...}.")),
            };
        }
        if let Some(v) = m.get("markets") {
            let list: Vec<String> = match v {
                Value::Null => Vec::new(),
                Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string).or_else(|| x.as_i64().map(|n| n.to_string()))).collect(),
                Value::String(s) => s.split([',', ' ']).map(str::to_string).collect(),
                _ => return Err(invalid("Markets are calling codes: 91, 971.")),
            };
            let mut codes = Vec::new();
            for x in list.iter().map(|x| x.trim()).filter(|x| !x.is_empty()) {
                let c = market_code(x).ok_or_else(|| invalid(&format!("{x} is not a calling code.")))?;
                if !codes.contains(&c) {
                    codes.push(c);
                }
            }
            rec.set("markets", if codes.is_empty() { Val::Null } else { crate::data::whatsapp::codes_json(codes) });
        }
        for p in ["providerAccount", "phoneNumbers", "notes"] {
            if m.contains_key(p) {
                rec.set(p, str_of(m, p).map(|s| Val::Str(s.to_string())).unwrap_or(Val::Null));
            }
        }
        // The guard: the credit line only once every market the client sends to has its rates.
        if rec.str("accountMode") == Some("PLATFORM_PAYS") && rec.str("status") != Some("INACTIVE") {
            let markets = str_list(rec.get("markets"));
            if markets.is_empty() {
                return Err(invalid("List the countries this client sends to (calling codes) before the platform pays Meta for it."));
            }
            let rates: Vec<Rate> = self.internal.db.wa_rates_active().await?.iter().filter_map(Rate::of).collect();
            let missing = markets_missing_rates(&rates, &markets, self.today());
            if !missing.is_empty() {
                return Err(invalid(&format!("Enter Meta's rates first. Missing today: {}.", missing.join(", "))));
            }
            if rec.str("priceMode") == Some("FIXED") && rec.map("fixedPrices").is_empty() {
                return Err(invalid("A fixed price needs a price for each category the client sends."));
            }
        }
        rec.set("updatedBy", Val::Id(ca.user.id()));
        let saved_id = match rec.id() {
            Some(id) => {
                self.store.update(&rec).await?;
                id
            }
            None => {
                rec.set("createdBy", Val::Id(ca.user.id()));
                self.store.insert(&rec).await?
            }
        };
        let saved = self.read(&CLIENT_PRICE, Some(saved_id)).await?;
        let audit = Rec::new(&CLIENT_PRICE_AUDIT)
            .with("createdBy", Val::Id(ca.user.id()))
            .with("priceId", Val::Id(saved_id))
            .with("billingConfigId", Val::Id(config_id))
            .with("clientId", Val::Id(client))
            .with("meterKey", Val::Str(METER_KEY.into()))
            .with("action", Val::Str(if old.is_some() { "UPDATE" } else { "CREATE" }.into()))
            .with("oldValue", old.as_ref().map(|o| Val::Json(audit_view(o))).unwrap_or(Val::Null))
            .with("newValue", Val::Json(audit_view(&saved)));
        self.store.insert(&audit).await?;
        Ok(self.terms_json(&saved).await)
    }

    /// The changes to a client's terms, newest first.
    pub async fn wa_terms_audit(&self, ca: &ContextAuth, app_code: Option<&str>, client_id: Option<u64>, client_code: Option<&str>) -> AuthResult<Value> {
        let scope = self.wa_scope(ca, app_code, client_id, client_code).await?;
        if !scope.seller {
            return Err(forbidden("the WhatsApp terms of clients"));
        }
        let client = scope.client_id.ok_or_else(|| invalid("Name the client (clientId or clientCode)."))?;
        let f = Find::eq(vec![("BILLING_CONFIG_ID", Val::Id(scope.config.id().unwrap_or(0))), ("CLIENT_ID", Val::Id(client)), ("METER_KEY", Val::Str(METER_KEY.into()))]);
        let mut rows = self.store.find(&CLIENT_PRICE_AUDIT, &f).await?;
        rows.sort_by_key(|r| std::cmp::Reverse(r.id()));
        Ok(Value::Array(rows.iter().map(Rec::to_json).collect()))
    }

    // ---- the report ----

    fn usage_scope(scope: &Scope, q: &UsageQuery) -> UsageScope {
        UsageScope {
            config_id: scope.config.id().unwrap_or(0),
            client_id: scope.client_id,
            from: q.from.and_then(|d| d.and_hms_opt(0, 0, 0)),
            to: q.to.and_then(|d| d.and_hms_opt(0, 0, 0)),
            category: q.category.clone(),
            status: q.status.clone(),
            charge_state: q.charge_state.clone(),
        }
    }

    /// The totals (all, by category, and by client for the seller) and one page of messages.
    pub async fn wa_usage(&self, ca: &ContextAuth, q: &UsageQuery) -> AuthResult<Value> {
        let q = &q.clone().resolved(self.today());
        let scope = self.wa_scope(ca, q.app_code.as_deref(), q.client_id, q.client_code.as_deref()).await?;
        let us = Self::usage_scope(&scope, q);
        let db = &self.internal.db;
        let all = db.wa_usage_totals(&us, None).await?.into_iter().next().unwrap_or_default();
        let by_category = db.wa_usage_totals(&us, Some("CATEGORY")).await?;
        let mut by_client = Vec::new();
        if scope.seller && scope.client_id.is_none() {
            for t in db.wa_usage_totals(&us, Some("CLIENT_ID")).await? {
                let mut v = totals_json(&t, true);
                let (code, name) = self.client_label(t.key.parse().unwrap_or(0)).await;
                if let Value::Object(m) = &mut v {
                    m.insert("clientId".into(), Value::String(t.key.clone()));
                    m.insert("clientCode".into(), Value::String(code));
                    m.insert("clientName".into(), Value::String(name));
                }
                by_client.push(v);
            }
        }
        let (rows, total) = db.wa_usage_page(&us, q.page * q.size, q.size).await?;
        let mut content = Vec::new();
        for r in &rows {
            let (code, name) = self.client_label(r.u64("clientId").unwrap_or(0)).await;
            content.push(usage_json(r, Some((&code, &name)), scope.seller));
        }
        Ok(Obj::new()
            .put("currency", scope.config.str("currency").unwrap_or(""))
            .put("seller", scope.seller)
            .put("from", q.from.map(|d| d.to_string()))
            .put("to", q.to.map(|d| (d - chrono::Duration::days(1)).to_string()))
            .put("totals", totals_json(&all, scope.seller))
            .put("byCategory", Value::Array(by_category.iter().map(|t| totals_json(t, scope.seller)).collect()))
            .put("byClient", Value::Array(by_client))
            .put("content", Value::Array(content))
            .put("totalElements", total)
            .put("page", q.page)
            .put("size", q.size)
            .build())
    }

    /// The report as an Excel workbook: a summary sheet, one by client (the seller), one with
    /// every message (at most [`EXPORT_LIMIT`]).
    pub async fn wa_export(&self, ca: &ContextAuth, q: &UsageQuery) -> AuthResult<Vec<u8>> {
        let q = &q.clone().resolved(self.today());
        let scope = self.wa_scope(ca, q.app_code.as_deref(), q.client_id, q.client_code.as_deref()).await?;
        let us = Self::usage_scope(&scope, q);
        let db = &self.internal.db;
        let cur = scope.config.str("currency").unwrap_or("").to_string();
        let head = |extra: &str| {
            let mut h = vec![Cell::text(extra)];
            for t in ["Messages", "Billable", "Delivered", "Failed", "Charged", "Unpriced", "Reversed"] {
                h.push(Cell::text(t));
            }
            for t in ["Provider cost", "Client charges", "Margin", "Tax", "Final amount"] {
                h.push(Cell::text(format!("{t} ({cur})")));
            }
            h
        };
        let line = |label: String, t: &UsageTotals| {
            let mut r = vec![Cell::Text(label)];
            for n in [t.messages, t.billable, t.delivered, t.failed, t.charged, t.unpriced, t.reversed] {
                r.push(Cell::Num(n.to_string()));
            }
            for d in [t.cost, t.price, t.margin(), t.tax, t.total] {
                r.push(Cell::Num(d.to_string()));
            }
            r
        };
        let mut summary = vec![head("Category")];
        summary.push(line("All".into(), &db.wa_usage_totals(&us, None).await?.into_iter().next().unwrap_or_default()));
        for t in db.wa_usage_totals(&us, Some("CATEGORY")).await? {
            summary.push(line(if t.key.is_empty() { "(none)".into() } else { t.key.clone() }, &t));
        }
        let mut sheets = vec![Sheet { name: "Summary".into(), rows: summary }];
        if scope.seller && scope.client_id.is_none() {
            let mut rows = vec![head("Client")];
            for t in db.wa_usage_totals(&us, Some("CLIENT_ID")).await? {
                let (code, name) = self.client_label(t.key.parse().unwrap_or(0)).await;
                rows.push(line(format!("{code} {name}").trim().to_string(), &t));
            }
            sheets.push(Sheet { name: "By client".into(), rows });
        }
        let cols = [
            "Client code", "Client name", "Client id", "WhatsApp Business Account", "Phone number id", "Message id", "Category", "Template", "Sent at", "Status", "Billable",
            "Market", "Who pays Meta", "Paid by", "Charge state",
        ];
        let mut msg = vec![cols.iter().map(|c| Cell::text(*c)).chain(["Provider cost", "Provider currency"].iter().map(|c| Cell::text(*c))).chain(
            ["Cost", "Markup", "Client price", "Tax %", "Tax", "Final amount"].iter().map(|c| Cell::text(if *c == "Markup" || *c == "Tax %" { c.to_string() } else { format!("{c} ({cur})") })),
        ).collect::<Vec<_>>()];
        let (rows, _) = db.wa_usage_page(&us, 0, EXPORT_LIMIT).await?;
        let mut names: std::collections::HashMap<u64, (String, String)> = std::collections::HashMap::new();
        for r in &rows {
            let cid = r.u64("clientId").unwrap_or(0);
            if !names.contains_key(&cid) {
                let l = self.client_label(cid).await;
                names.insert(cid, l);
            }
            let (code, name) = names.get(&cid).cloned().unwrap_or_default();
            let t = |p: &str| r.str(p).map(|s| Cell::text(s)).unwrap_or(Cell::Empty);
            let n = |p: &str| r.dec(p).map(|d| Cell::Num(d.to_string())).unwrap_or(Cell::Empty);
            msg.push(vec![
                Cell::Text(code),
                Cell::Text(name),
                Cell::Num(cid.to_string()),
                t("providerAccount"),
                t("phoneNumberId"),
                t("messageId"),
                t("category"),
                t("templateName"),
                r.ts("sentAt").map(|x| Cell::Text(x.format("%Y-%m-%d %H:%M:%S").to_string())).unwrap_or(Cell::Empty),
                t("deliveryStatus"),
                Cell::text(if r.int("billable") == Some(1) { "yes" } else { "no" }),
                t("recipientMarket"),
                t("accountMode"),
                t("chargeMode"),
                t("chargeState"),
                n("providerCost"),
                t("providerCurrency"),
                n("cost"),
                n("markup"),
                n("price"),
                n("taxPercent"),
                n("tax"),
                n("total"),
            ]);
        }
        sheets.push(Sheet { name: "Messages".into(), rows: msg });
        if !scope.seller {
            // A client's own workbook: its charges, never Meta's cost, the markup or the margin.
            for sh in &mut sheets {
                drop_columns(sh, &["Provider cost", "Provider currency", "Cost (", "Markup", "Margin", "Who pays Meta"]);
            }
        }
        Ok(workbook(&sheets)?)
    }

    // ---- reconciliation (the seller's admin; loading Meta's figures is SYSTEM) ----

    /// Loads Meta's figures (`pricing_analytics` rows or its invoice), replacing an earlier load of
    /// the same WABA, day, market and category.
    pub async fn wa_provider_costs_put(&self, ca: &ContextAuth, m: &Map<String, Value>) -> AuthResult<Value> {
        Self::system(ca)?;
        let rows = m.get("rows").and_then(Value::as_array).ok_or_else(|| invalid("Send {\"rows\": [{providerAccount, usageDate, category, volume, cost, currency}]}."))?;
        let mut n = 0;
        for r in rows {
            let Some(o) = r.as_object() else { return Err(invalid("Each row is an object.")) };
            let account = str_of(o, "providerAccount").ok_or_else(|| invalid("Each row names its WhatsApp Business Account (providerAccount)."))?;
            let day = date_of(o.get("usageDate")).ok_or_else(|| invalid("Each row has its day (usageDate, yyyy-MM-dd)."))?;
            let category = str_of(o, "category").map(crate::internal::whatsapp::category_of).ok_or_else(|| invalid("Each row has its category."))?;
            let cost = dec_of(o.get("cost")).ok_or_else(|| invalid("Each row has its cost."))?;
            let rec = Rec::new(&WA_PROVIDER_COST)
                .with("createdBy", Val::Id(ca.user.id()))
                .with("providerAccount", Val::Str(account.into()))
                .with("usageDate", Val::Date(day))
                .with("market", Val::Str(str_of(o, "market").unwrap_or("*").to_ascii_uppercase()))
                .with("category", Val::Str(category))
                .with("volume", Val::Int(o.get("volume").and_then(Value::as_i64).unwrap_or(0)))
                .with("cost", Val::Dec(cost))
                .with("currency", Val::Str(str_of(o, "currency").and_then(crate::internal::billing::currency_code).unwrap_or_else(|| "USD".into())))
                .with("source", Val::Str(str_of(o, "source").unwrap_or("pricing_analytics").into()));
            self.internal.db.wa_provider_cost_put(&rec).await?;
            n += 1;
        }
        Ok(Obj::new().put("loaded", n).build())
    }

    /// Our provider cost per WABA, day and category against Meta's, with the differences marked
    /// (more than one message, or more than one cent).
    pub async fn wa_reconciliation(&self, ca: &ContextAuth, q: &UsageQuery) -> AuthResult<Value> {
        let q = &q.clone().resolved(self.today());
        let scope = self.wa_scope(ca, q.app_code.as_deref(), None, None).await?;
        if !scope.seller {
            return Err(forbidden("the reconciliation"));
        }
        let today = self.today();
        let from = q.from.unwrap_or(today - chrono::Duration::days(30));
        let to = q.to.unwrap_or(today + chrono::Duration::days(1));
        let rows = self.internal.db.wa_reconciliation(scope.config.id().unwrap_or(0), from, to).await?;
        let mut out = Vec::new();
        let mut differences = 0;
        for r in rows {
            let count_diff = r.meta_messages.map(|m| m - r.our_messages);
            let cost_diff = r.meta_cost.map(|m| m.sub(r.our_cost));
            let differs = match (count_diff, r.meta_cost) {
                (Some(c), Some(meta)) => c != 0 || cost_differs(r.our_cost, meta),
                _ => true,
            };
            if differs {
                differences += 1;
            }
            out.push(
                Obj::new()
                    .put("key", format!("{}:{}:{}", r.provider_account, r.day, r.category))
                    .put("providerAccount", r.provider_account.as_str())
                    .put("day", r.day.to_string())
                    .put("category", r.category.as_str())
                    .put("ourMessages", r.our_messages)
                    .put("ourCost", num(r.our_cost))
                    .put("ourCurrency", opt(r.our_currency.clone()))
                    .put("metaMessages", opt(r.meta_messages))
                    .put("metaCost", r.meta_cost.map(num).unwrap_or(Value::Null))
                    .put("metaCurrency", opt(r.meta_currency.clone()))
                    .put("messageDifference", opt(count_diff))
                    .put("costDifference", cost_diff.map(num).unwrap_or(Value::Null))
                    .put("differs", differs)
                    .put("missing", if r.meta_messages.is_none() { "meta" } else if r.our_messages == 0 { "ours" } else { "" })
                    .build(),
            );
        }
        Ok(Obj::new().put("from", from.to_string()).put("to", (to - chrono::Duration::days(1)).to_string()).put("differences", differences).put("rows", Value::Array(out)).build())
    }

    // ---- invoices held for review ----

    /// The seller's monthly invoices of the app waiting for review (WhatsApp on them).
    pub async fn wa_invoices_to_review(&self, ca: &ContextAuth, app_code: Option<&str>) -> AuthResult<Value> {
        let scope = self.wa_scope(ca, app_code, None, None).await?;
        if !scope.seller {
            return Err(forbidden("the invoices to review"));
        }
        let f = Find::eq(vec![
            ("SELLER_CLIENT_ID", Val::Id(scope.config.u64("clientId").unwrap_or(0))),
            ("APP_ID", Val::Id(scope.config.u64("appId").unwrap_or(0))),
            ("STATUS", Val::Str("UNDER_REVIEW".into())),
            ("KIND", Val::Str("MONTHLY".into())),
        ]);
        let mut out = Vec::new();
        for inv in self.store.find(&INVOICE, &f).await? {
            let mut v = inv.to_json();
            let (code, name) = self.client_label(inv.u64("clientId").unwrap_or(0)).await;
            let lines = self.store.find(&crate::data::billing_admin::INVOICE_LINE, &Find::eq(vec![("INVOICE_ID", Val::Id(inv.id().unwrap_or(0)))])).await?;
            if let Value::Object(m) = &mut v {
                for k in ["baseAmount", "gstAmount", "totalAmount"] {
                    if let Some(d) = inv.dec(k) {
                        m.insert(k.into(), num(d));
                    }
                }
                m.insert("clientCode".into(), Value::String(code));
                m.insert("clientName".into(), Value::String(name));
                m.insert(
                    "lines".into(),
                    Value::Array(lines.iter().map(|l| Obj::new().put("description", l.str("description").unwrap_or("")).put("quantity", l.dec("quantity").map(num).unwrap_or(Value::Null)).put("amount", l.dec("amount").map(num).unwrap_or(Value::Null)).build()).collect()),
                );
            }
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    /// Approves an invoice held for review: PENDING from today, due after the config's due days,
    /// and the buyer is told (`INVOICE_ISSUED`).
    pub async fn wa_invoice_approve(&self, ca: &ContextAuth, id: u64) -> AuthResult<Value> {
        let mut inv = self.read(&INVOICE, Some(id)).await?;
        if inv.str("status") != Some("UNDER_REVIEW") || inv.str("kind") != Some("MONTHLY") {
            return Err(invalid("Only a monthly invoice waiting for review can be approved."));
        }
        let config = self.config_of(inv.u64("appId").unwrap_or(0), inv.u64("sellerClientId").unwrap_or(0)).await?.ok_or_else(|| forbidden("this invoice"))?;
        pre_authorize(ca, &SELLER_AUTHORITIES)?;
        self.assert_manageable_config(ca, config.id()).await?;
        let due_days = config.int("invoiceDueDays").unwrap_or(15);
        inv.set("status", Val::Str("PENDING".into()));
        inv.set("dueDate", Val::Date(self.today() + chrono::Duration::days(due_days)));
        inv.set("updatedBy", Val::Id(ca.user.id()));
        self.store.update(&inv).await?;
        let saved = self.read(&INVOICE, Some(id)).await?;
        self.internal.raise_invoice_notice(ca, crate::internal::billing_cycle::INVOICE_ISSUED, &saved).await;
        Ok(Obj::new().put("id", id).put("status", "PENDING").put("dueDate", saved.date_of("dueDate").map(|d| d.to_string())).build())
    }
}

/// Whether our recorded provider cost and Meta's differ enough to check: by more than one percent of
/// Meta's figure, and at least 0.0001 (a message costs a tenth of a cent in some markets).
pub fn cost_differs(ours: Dec, meta: Dec) -> bool {
    let diff = meta.sub(ours);
    let diff = diff.max(diff.mul(Dec::from_i64(-1)));
    let floor = Dec::parse("0.0001").unwrap_or(Dec::ZERO);
    let pct = meta.max(meta.mul(Dec::from_i64(-1))).div(Dec::from_i64(100), 6).unwrap_or(Dec::ZERO);
    diff.cmp_value(&floor.max(pct)) == std::cmp::Ordering::Greater
}

/// Removes the columns whose header starts with one of `prefixes`.
pub fn drop_columns(sheet: &mut Sheet, prefixes: &[&str]) {
    let Some(head) = sheet.rows.first() else { return };
    let gone: Vec<usize> = head
        .iter()
        .enumerate()
        .filter(|(_, c)| matches!(c, Cell::Text(t) if prefixes.iter().any(|p| t.starts_with(p))))
        .map(|(i, _)| i)
        .collect();
    for row in &mut sheet.rows {
        for i in gone.iter().rev() {
            if *i < row.len() {
                row.remove(*i);
            }
        }
    }
}

/// A terms row as the audit keeps it.
fn audit_view(r: &Rec) -> Value {
    let mut v = r.to_json();
    if let Value::Object(m) = &mut v {
        if let Some(d) = r.dec("markup") {
            m.insert("markup".into(), num(d));
        }
        for k in ["createdAt", "updatedAt", "createdBy"] {
            m.remove(k);
        }
    }
    v
}

/// A stamp for an export's file name.
pub fn export_name(now: NaiveDateTime) -> String {
    format!("whatsapp-usage-{}.xlsx", now.format("%Y%m%d-%H%M"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn small_cost_differences_still_count() {
        let d = |x: &str| Dec::parse(x).unwrap();
        assert!(cost_differs(d("0.0014"), d("0.0020")), "0.0006 on a 0.002 bill is 30 percent");
        assert!(!cost_differs(d("0.0118"), d("0.0118")));
        assert!(!cost_differs(d("100.00"), d("100.50")), "half a percent of a large bill is rounding");
        assert!(cost_differs(d("100.00"), d("102.00")));
        assert!(!cost_differs(d("0.00005"), d("0.0001")), "below the floor");
    }

    #[test]
    fn a_client_workbook_has_no_cost_columns() {
        let mut sh = Sheet {
            name: "Messages".into(),
            rows: vec![
                vec![Cell::text("Category"), Cell::text("Provider cost (USD)"), Cell::text("Client charges (USD)"), Cell::text("Margin (USD)"), Cell::text("Markup")],
                vec![Cell::text("MARKETING"), Cell::Num("0.0118".into()), Cell::Num("0.01475".into()), Cell::Num("0.00295".into()), Cell::Num("1.25".into())],
            ],
        };
        drop_columns(&mut sh, &["Provider cost", "Margin", "Markup"]);
        assert_eq!(sh.rows[0], vec![Cell::text("Category"), Cell::text("Client charges (USD)")]);
        assert_eq!(sh.rows[1], vec![Cell::text("MARKETING"), Cell::Num("0.01475".into())]);
    }

    #[test]
    fn markets_are_calling_codes_or_the_wildcard() {
        assert_eq!(market_code("+91").as_deref(), Some("91"));
        assert_eq!(market_code(" 971 ").as_deref(), Some("971"));
        assert_eq!(market_code("*").as_deref(), Some("*"));
        assert_eq!(market_code("IN"), None);
        assert_eq!(market_code("12345"), None);
    }

    #[test]
    fn report_filters_read_from_the_body() {
        let q = UsageQuery::of(json!({"appCode": "leadzumptwo", "from": "2026-12-01", "to": "2026-12-07", "clientId": "7", "category": "marketing", "size": 9999}).as_object().unwrap());
        assert_eq!(q.from, NaiveDate::from_ymd_opt(2026, 12, 1));
        assert_eq!(q.to, NaiveDate::from_ymd_opt(2026, 12, 8), "the last day shown is included");
        assert_eq!(q.client_id, Some(7));
        assert_eq!(q.category.as_deref(), Some("MARKETING"));
        assert_eq!(q.size, 500);
        let today = NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
        let p = |x: &str| UsageQuery::of(json!({"period": x}).as_object().unwrap()).resolved(today);
        assert_eq!((p("THIS_MONTH").from, p("THIS_MONTH").to), (NaiveDate::from_ymd_opt(2026, 12, 1), NaiveDate::from_ymd_opt(2026, 12, 8)));
        assert_eq!((p("LAST_MONTH").from, p("LAST_MONTH").to), (NaiveDate::from_ymd_opt(2026, 11, 1), NaiveDate::from_ymd_opt(2026, 12, 1)));
        assert_eq!(p("LAST_7").from, NaiveDate::from_ymd_opt(2026, 12, 1));
        assert_eq!((p("ALL").from, p("ALL").to), (None, None));
        assert_eq!(q.clone().resolved(today).from, q.from, "given dates win");
    }
}
