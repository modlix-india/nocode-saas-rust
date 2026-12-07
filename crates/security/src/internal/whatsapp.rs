//! WhatsApp as a Service (LZT-2889): each message a client sends through the platform, recorded
//! and priced on its own terms.
//!
//! **Who pays Meta.** Kiran, 2026-12-07: the platform pays (Meta's credit line on the client's own
//! WABA) and the client keeps its WABA. A client's terms (`security_client_meter_price`, set by
//! the seller's admin) say whether it is on that line (`PLATFORM_PAYS`) or still pays Meta itself
//! (`CLIENT_PAYS`, the default: its messages are recorded, never charged).
//!
//! **What a message costs.** Meta's webhook says whether a message is billable and its category,
//! never its price, so the price comes from the rate card the admin keeps
//! (`security_whatsapp_rate`): the recipient's market (longest calling code its number starts
//! with, else `*`) and the category, the newest row in effect that day. That cost, in the config's
//! currency (the AI exchange rates), times the client's markup (else the meter's MARKUP rate), or
//! the client's fixed price for the category, is the client price. Tax is the config's GST percent
//! of it. All of it is frozen on the message row, so a later change of rate or terms never moves a
//! past message.
//!
//! **When.** On the first billable status (sent, delivered or read); a `failed` after a charge
//! reverses it. The message id (wamid) is the reference everywhere, so a retried or repeated
//! webhook never charges twice. A message to a market with no rate is kept `UNPRICED` for review.
//!
//! **How it is paid.** The generic meter `messages.whatsapp`: prepaid credits by default (a debit
//! on the wallet), or the monthly invoice when the client's terms say INVOICE (a priced usage
//! event, invoiced per category by `billing_cycle`).

use chrono::{NaiveDate, NaiveDateTime};
use serde_json::{Map, Value};

use super::billing_cycle::Line;
use super::billing::{RecordRequest, RecordResult, INVOICE_OVERDUE_REASON, SCALE, WALLET_SUSPENDED_REASON};
use super::Internal;
use crate::admin::billing::money::divide_half_up;
use crate::data::billing::{platform_meter, BillingConfig, Meter, NewLot, Txn, Usage};
use crate::data::billing_admin::{Rec, Val, WA_USAGE};
use crate::data::whatsapp::{num, str_list};
use crate::decimal::Dec;
use crate::errors::AuthResult;
use crate::jackson::Obj;
use crate::model::ContextAuth;

pub const METER_KEY: &str = platform_meter::WHATSAPP;
pub const SERVICE_OFF_REASON: &str = "WhatsApp is switched off for this account";
pub const NO_CREDITS_REASON: &str = "Add credits to send WhatsApp messages";
/// How a monthly invoice line of WhatsApp starts (an invoice with one waits for review).
pub const LINE_PREFIX: &str = "WhatsApp ";

/// A delivery status the billing follows, lower case; `None` for the others.
pub fn status_of(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "sent" | "accepted" => Some("sent"),
        "delivered" => Some("delivered"),
        "read" | "played" => Some("read"),
        "failed" | "undelivered" => Some("failed"),
        _ => None,
    }
}

/// The order of statuses: a later webhook never moves a message back (read, then a late sent).
/// `failed` is final.
pub fn status_rank(s: &str) -> i32 {
    match s {
        "sent" => 1,
        "delivered" => 2,
        "read" => 3,
        "failed" => 9,
        _ => 0,
    }
}

/// Meta's category as the rate card names it (`marketing_lite` prices as marketing).
pub fn category_of(s: &str) -> String {
    let c = s.trim().to_ascii_uppercase();
    match c.as_str() {
        "MARKETING_LITE" => "MARKETING".into(),
        _ => c,
    }
}

/// The digits of a phone number.
pub fn digits(phone: &str) -> String {
    phone.chars().filter(char::is_ascii_digit).collect()
}

/// A rate as charging reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Rate {
    pub id: u64,
    pub market: String,
    pub category: String,
    pub price: Dec,
    pub currency: String,
    pub from: NaiveDate,
}

impl Rate {
    pub fn of(r: &Rec) -> Option<Self> {
        Some(Self {
            id: r.id()?,
            market: r.str("market")?.trim().to_string(),
            category: r.str("category")?.to_string(),
            price: r.dec("price")?,
            currency: r.str("currency").unwrap_or("USD").to_string(),
            from: r.date_of("effectiveFrom")?,
        })
    }
}

/// The market a number falls in among `markets`: the longest calling code it starts with, else
/// `*` when the list has it.
pub fn market_for<'m>(number: &str, markets: impl IntoIterator<Item = &'m str>) -> Option<String> {
    let d = digits(number);
    let mut best: Option<&str> = None;
    let mut any = false;
    for m in markets {
        if m == "*" {
            any = true;
        } else if !m.is_empty() && d.starts_with(m) && best.is_none_or(|b| m.len() > b.len()) {
            best = Some(m);
        }
    }
    best.map(str::to_string).or_else(|| any.then(|| "*".to_string()))
}

/// The rate of a message: its category, the recipient's market, the newest row in effect on `day`.
pub fn pick_rate<'r>(rates: &'r [Rate], number: &str, category: &str, day: NaiveDate) -> Option<&'r Rate> {
    let live: Vec<&Rate> = rates.iter().filter(|r| r.category == category && r.from <= day).collect();
    let market = market_for(number, live.iter().map(|r| r.market.as_str()))?;
    live.into_iter().filter(|r| r.market == market).max_by_key(|r| r.from)
}

/// Whether every market a client sends to has a rate for each charged category today: the
/// guard before the client is put on the platform's credit line.
pub fn markets_missing_rates(rates: &[Rate], markets: &[String], day: NaiveDate) -> Vec<String> {
    const NEEDED: [&str; 3] = ["MARKETING", "UTILITY", "AUTHENTICATION"];
    let mut missing = Vec::new();
    for m in markets {
        let m = m.trim();
        let probe = if m == "*" { String::new() } else { m.to_string() };
        for c in NEEDED {
            let found = rates.iter().any(|r| r.category == c && r.from <= day && (r.market == m || (m != "*" && r.market == "*") || (!probe.is_empty() && probe.starts_with(&r.market) && r.market != "*")));
            if !found {
                missing.push(format!("{m} {}", c.to_ascii_lowercase()));
            }
        }
    }
    missing
}

/// A client's terms on the WhatsApp meter (its row, or the defaults: switched on, the client pays
/// Meta itself, prepaid credits, markup).
#[derive(Debug, Clone, PartialEq)]
pub struct Terms {
    pub enabled: bool,
    pub platform_pays: bool,
    pub invoiced: bool,
    pub fixed: bool,
    pub markup: Option<Dec>,
    pub fixed_prices: Map<String, Value>,
    pub markets: Vec<String>,
    pub provider_account: Option<String>,
}

impl Default for Terms {
    fn default() -> Self {
        Self { enabled: true, platform_pays: false, invoiced: false, fixed: false, markup: None, fixed_prices: Map::new(), markets: Vec::new(), provider_account: None }
    }
}

impl Terms {
    pub fn of(r: Option<&Rec>) -> Self {
        let Some(r) = r.filter(|r| r.str("status") != Some("DELETED")) else { return Self::default() };
        let active = r.str("status") != Some("INACTIVE");
        Self {
            enabled: r.int("enabled").unwrap_or(1) != 0,
            // An INACTIVE row is set aside: the client is back on its own Meta bill.
            platform_pays: active && r.str("accountMode") == Some("PLATFORM_PAYS"),
            invoiced: active && r.str("chargeMode") == Some("INVOICE"),
            fixed: r.str("priceMode") == Some("FIXED"),
            markup: r.dec("markup").filter(|m| m.signum() > 0),
            fixed_prices: r.map("fixedPrices"),
            markets: str_list(r.get("markets")),
            provider_account: r.str("providerAccount").map(str::to_string),
        }
    }
}

/// The client price of a message before tax, and the markup used: cost times the markup (the
/// client's, else the meter's MARKUP rate, else 1), or the client's fixed price for the category.
/// `None` when a fixed price is missing for the category.
pub fn client_price(terms: &Terms, meter: &Meter, cost: Dec, category: &str) -> Option<(Dec, Option<Dec>)> {
    if terms.fixed {
        let p = terms.fixed_prices.get(category).or_else(|| terms.fixed_prices.get(&category.to_ascii_lowercase())).and_then(Dec::from_json)?;
        return Some((p.max(Dec::ZERO).round_down(SCALE), None));
    }
    let meter_markup = (meter.rate_unit == "MARKUP" && meter.rate.signum() > 0).then_some(meter.rate);
    let markup = terms.markup.or(meter_markup).unwrap_or(Dec::ONE);
    Some((cost.mul(markup).round_down(SCALE), Some(markup)))
}

/// The tax on a price at the config's GST percent, at six decimals.
pub fn tax_on(price: Dec, percent: Dec) -> Dec {
    divide_half_up(price.mul(percent), 100, SCALE)
}

fn s(v: Option<&str>) -> Val {
    v.filter(|x| !x.trim().is_empty()).map(|x| Val::Str(x.trim().to_string())).unwrap_or(Val::Null)
}

fn fig<'a>(f: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    f.get(k).and_then(Value::as_str).filter(|x| !x.trim().is_empty())
}

fn fig_bool(f: &Map<String, Value>, k: &str) -> Option<bool> {
    match f.get(k)? {
        Value::Bool(b) => Some(*b),
        Value::String(x) => Some(x.eq_ignore_ascii_case("true")),
        Value::Number(n) => Some(n.as_i64() == Some(1)),
        _ => None,
    }
}

impl Internal {
    /// The monthly invoice lines of a client's invoiced WhatsApp messages not invoiced yet, in
    /// `[from, to)`: one per category, the messages priced when they were sent.
    pub async fn whatsapp_invoice_lines(&self, config: &BillingConfig, client_id: u64, from: NaiveDate, to: NaiveDate) -> AuthResult<Vec<Line>> {
        let Some(meter) = self.billing.meters_of_config(config.id).await?.into_iter().find(|m| m.key == METER_KEY) else { return Ok(Vec::new()) };
        let period = format!("{} to {}", from.format("%d %b %Y"), (to - chrono::Duration::days(1)).format("%d %b %Y"));
        let mut out = Vec::new();
        for (i, (category, n, amount)) in self.db.usage_by_category(meter.id, client_id, from, to).await?.into_iter().enumerate() {
            let amount = divide_half_up(amount, 1, 2);
            if n <= 0 || amount.signum() <= 0 {
                continue;
            }
            let what = if category.is_empty() { "messages".to_string() } else { format!("{} messages", category.to_ascii_lowercase().replace('_', " ")) };
            out.push(Line {
                kind: "METER",
                meter_id: Some(meter.id),
                plan_id: None,
                description: format!("{LINE_PREFIX}{what}, {period}"),
                period_start: from,
                period_end: to,
                quantity: Dec::from_i64(n),
                free: Dec::ZERO,
                rate: amount.div(Dec::from_i64(n), SCALE).unwrap_or(Dec::ZERO),
                amount,
                order: meter.display_order + 1 + i as i64,
            });
        }
        Ok(out)
    }

    /// A client's terms on the WhatsApp meter of a config.
    pub async fn whatsapp_terms(&self, config_id: u64, client_id: u64) -> AuthResult<Terms> {
        Ok(Terms::of(self.db.client_meter_price(config_id, client_id, METER_KEY).await?.as_ref()))
    }

    /// May the client send a WhatsApp message now: not when its admin switched the service off;
    /// on the platform's credit line, not with a suspended or missing wallet (prepaid) or an
    /// overdue invoice. A client paying Meta itself is never stopped by billing.
    pub async fn whatsapp_allowed(&self, app_code: &str, client_code: &str) -> AuthResult<Value> {
        let yes = || super::billing::allowed_json(true, None);
        let Some(app) = self.dir().app_by_code(app_code).await? else { return Ok(yes()) };
        let Some(client) = self.client_by_code(client_code).await? else { return Ok(yes()) };
        let Some(config) = self.governing_config(app.id, client.id()).await? else { return Ok(yes()) };
        if !config.is_active() || !self.billing.meters_of_config(config.id).await?.iter().any(|m| m.key == METER_KEY && m.status == "ACTIVE") {
            return Ok(yes());
        }
        let terms = self.whatsapp_terms(config.id, client.id()).await?;
        if !terms.enabled {
            return Ok(super::billing::allowed_json(false, Some(SERVICE_OFF_REASON)));
        }
        if !terms.platform_pays {
            return Ok(yes());
        }
        let wallet = self.billing.wallet(client.id(), app.id).await?;
        if wallet.is_some() && self.billing.has_overdue_invoice(client.id(), app.id).await? {
            return Ok(super::billing::allowed_json(false, Some(INVOICE_OVERDUE_REASON)));
        }
        if terms.invoiced {
            return Ok(yes());
        }
        Ok(match wallet {
            None => super::billing::allowed_json(false, Some(NO_CREDITS_REASON)),
            Some(w) if w.suspended() => super::billing::allowed_json(false, Some(WALLET_SUSPENDED_REASON)),
            Some(_) => yes(),
        })
    }

    /// One status of a WhatsApp message (`RecordUsage` on `messages.whatsapp`, reference = wamid,
    /// figures: status, billable, category, pricingModel, pricingType, recipient, providerAccount,
    /// phoneNumberId, templateName). The first call keeps the message; the first billable status
    /// charges it; a later status moves it on; `failed` after a charge reverses the charge.
    pub async fn record_whatsapp(&self, ca: &ContextAuth, req: &RecordRequest) -> AuthResult<RecordResult> {
        let nothing = RecordResult { recorded: false, over_limit: false, charged: Dec::ZERO, suspended: false };
        let f = &req.figures;
        let (Some(app_code), Some(client_code), Some(wamid)) = (req.app_code.as_deref(), req.client_code.as_deref(), req.reference.as_deref().map(str::trim).filter(|r| !r.is_empty())) else {
            return Ok(nothing);
        };
        let Some(status) = fig(f, "status").and_then(status_of) else { return Ok(nothing) };
        let Some(app) = self.dir().app_by_code(app_code).await? else { return Ok(nothing) };
        let Some(client) = self.client_by_code(client_code).await? else { return Ok(nothing) };
        let Some(config) = self.governing_config(app.id, client.id()).await? else { return Ok(nothing) };
        if !config.is_active() {
            return Ok(nothing);
        }
        let Some(meter) = self.billing.meters_of_config(config.id).await?.into_iter().find(|m| m.key == METER_KEY && m.status == "ACTIVE") else {
            tracing::warn!(app = app_code, client = client_code, "WhatsApp usage UNBILLED: the config has no messages.whatsapp meter");
            return Ok(nothing);
        };
        let terms = self.whatsapp_terms(config.id, client.id()).await?;
        let rates: Vec<Rate> = self.db.wa_rates_active().await?.iter().filter_map(Rate::of).collect();
        let now = self.auth.clock.local();
        let recipient = fig(f, "recipient").map(digits).filter(|d| !d.is_empty());
        let billable = fig_bool(f, "billable");
        let category = fig(f, "category").map(category_of);
        let mut row = match self.db.wa_usage_by_message(client.id(), app.id, wamid).await? {
            Some(r) => r,
            None => {
                let fresh = Rec::new(&WA_USAGE)
                    .with("clientId", Val::Id(client.id()))
                    .with("appId", Val::Id(app.id))
                    .with("billingConfigId", Val::Id(config.id))
                    .with("meterId", Val::Id(meter.id))
                    .with("messageId", Val::Str(wamid.to_string()))
                    .with("providerAccount", s(fig(f, "providerAccount").or(terms.provider_account.as_deref())))
                    .with("phoneNumberId", s(fig(f, "phoneNumberId")))
                    .with("recipientMarket", s(recipient.as_deref().and_then(|n| market_for(n, rates.iter().map(|r| r.market.as_str()))).as_deref()))
                    .with("category", s(category.as_deref()))
                    .with("pricingModel", s(fig(f, "pricingModel")))
                    .with("pricingType", s(fig(f, "pricingType")))
                    .with("templateName", s(fig(f, "templateName")))
                    .with("billable", Val::Int(i64::from(billable.unwrap_or(false))))
                    .with("deliveryStatus", Val::Str(status.into()))
                    .with("sentAt", Val::Ts(now))
                    .with("statusAt", Val::Ts(now))
                    .with("accountMode", Val::Str(if terms.platform_pays { "PLATFORM_PAYS" } else { "CLIENT_PAYS" }.into()))
                    .with("chargeMode", Val::Str(if terms.invoiced { "INVOICE" } else { "TOKENS" }.into()))
                    .with("chargeState", Val::Str("NOT_CHARGED".into()))
                    .with("currency", Val::Str(config.currency.clone()));
                self.db.wa_usage_insert(&fresh).await?;
                match self.db.wa_usage_by_message(client.id(), app.id, wamid).await? {
                    Some(r) => r,
                    None => return Ok(nothing),
                }
            }
        };
        // Move the row on: a later status, and the pricing block when an earlier status lacked it.
        let was = row.str("deliveryStatus").unwrap_or("").to_string();
        if status_rank(status) > status_rank(&was) && was != "failed" {
            row.set("deliveryStatus", Val::Str(status.into()));
            row.set("statusAt", Val::Ts(now));
        }
        if billable == Some(true) {
            row.set("billable", Val::Int(1));
        }
        if row.str("category").is_none() {
            if let Some(c) = category.as_deref() {
                row.set("category", Val::Str(c.into()));
            }
        }
        for p in ["pricingModel", "pricingType", "templateName", "providerAccount", "phoneNumberId"] {
            if row.str(p).is_none() {
                if let Some(v) = fig(f, p) {
                    row.set(p, Val::Str(v.to_string()));
                }
            }
        }
        let state = row.str("chargeState").unwrap_or("NOT_CHARGED").to_string();
        let platform = row.str("accountMode") == Some("PLATFORM_PAYS");
        let mut result = RecordResult { recorded: true, over_limit: false, charged: Dec::ZERO, suspended: false };
        if status == "failed" {
            if state == "CHARGED" {
                self.reverse_whatsapp(ca, &config, &meter, &row, client.id(), app.id, &app.app_code, wamid).await?;
                row.set("chargeState", Val::Str("REVERSED".into()));
            }
        } else if platform && state == "NOT_CHARGED" && row.int("billable") == Some(1) {
            // The number when this status carries it, else the market kept from the first one.
            let number = recipient.clone().or_else(|| row.str("recipientMarket").map(str::to_string)).unwrap_or_default();
            let r = self.charge_whatsapp(ca, &config, &meter, &terms, &rates, &mut row, &number, (client.id(), app.id, &app.app_code), wamid, now).await?;
            result.charged = r.0;
            result.suspended = r.1;
        }
        self.db.wa_usage_update(&row).await?;
        Ok(result)
    }

    /// Prices the message on the client's terms and charges it: a wallet debit (prepaid) or a
    /// priced usage event (invoiced). Sets the row's figures; `UNPRICED` when there is no rate (or
    /// no exchange rate, or no fixed price) for it. The charged amount and whether the wallet is
    /// now suspended.
    #[allow(clippy::too_many_arguments)]
    async fn charge_whatsapp(&self, ca: &ContextAuth, config: &BillingConfig, meter: &Meter, terms: &Terms, rates: &[Rate], row: &mut Rec, number: &str, who: (u64, u64, &str), wamid: &str, now: NaiveDateTime) -> AuthResult<(Dec, bool)> {
        let (client_id, app_id, app_code) = who;
        let category = row.str("category").unwrap_or("").to_string();
        let unpriced = |row: &mut Rec, why: &str| {
            tracing::warn!(message = wamid, client = client_id, category, why, "WhatsApp message UNPRICED: kept for review");
            row.set("chargeState", Val::Str("UNPRICED".into()));
            (Dec::ZERO, false)
        };
        let Some(rate) = pick_rate(rates, number, &category, now.date()) else { return Ok(unpriced(row, "no rate for its market and category")) };
        row.set("recipientMarket", Val::Str(rate.market.clone()));
        row.set("providerCost", Val::Dec(rate.price));
        row.set("providerCurrency", Val::Str(rate.currency.clone()));
        row.set("rateId", Val::Id(rate.id));
        let fx = match self.fx(&rate.currency, &config.currency).await {
            Ok(x) => x,
            Err(_) => return Ok(unpriced(row, "no exchange rate into the config currency")),
        };
        let cost = rate.price.mul(fx).round_down(SCALE);
        row.set("cost", Val::Dec(cost));
        let Some((price, markup)) = client_price(terms, meter, cost, &category) else { return Ok(unpriced(row, "no fixed price for the category")) };
        let tax = tax_on(price, config.gst_percentage);
        row.set("markup", markup.map(Val::Dec).unwrap_or(Val::Null));
        row.set("price", Val::Dec(price));
        row.set("taxPercent", Val::Dec(config.gst_percentage));
        row.set("tax", Val::Dec(tax));
        row.set("total", Val::Dec(price.add(tax)));
        let figures = Obj::new()
            .put("messageId", wamid)
            .put("category", category.as_str())
            .put("market", rate.market.as_str())
            .put("cost", num(cost))
            .put("price", num(price))
            .build();
        let today = now.date();
        if terms.invoiced {
            let u = Usage {
                client_id,
                app_id,
                meter_id: meter.id,
                date: today,
                kind: "EVENT",
                quantity: price,
                figures: figures.as_object().cloned(),
                reference: Some(wamid.to_string()),
            };
            self.billing.record_usage(&u).await?;
            row.set("chargeState", Val::Str("CHARGED".into()));
            return Ok((price, false));
        }
        let Some(wallet) = self.wallet_ready(ca, client_id, app_id, Some(config), true).await? else {
            return Ok(unpriced(row, "no wallet"));
        };
        let txn = Txn {
            wallet_id: wallet.id,
            kind: "DEBIT",
            tokens: price,
            balance_after: wallet.balance.sub(price),
            action_key: Some(meter.action_key(app_code)),
            app_id: Some(app_id),
            quantity: Some(Dec::ONE),
            charge_date: Some(today),
            idempotency_key: format!("ev:{METER_KEY}:{wamid}"),
            reason: format!("WhatsApp {} message", category.to_ascii_lowercase()),
            description: Some(figures.to_string()),
            ..Default::default()
        };
        row.set("chargeState", Val::Str("CHARGED".into()));
        if price.signum() <= 0 {
            self.billing.record_txn(&Txn { tokens: Dec::ZERO, balance_after: wallet.balance, ..txn }).await?;
            return Ok((Dec::ZERO, wallet.suspended()));
        }
        let r = self.apply_debit(ca, &wallet, Some(config), txn).await?;
        Ok((if r.charged { price } else { Dec::ZERO }, r.suspended))
    }

    /// Undoes a message's charge after Meta says it failed: credits back the debit (prepaid) or
    /// writes the reversal of the usage event (invoiced; one already invoiced comes off the next
    /// invoice).
    #[allow(clippy::too_many_arguments)]
    async fn reverse_whatsapp(&self, ca: &ContextAuth, config: &BillingConfig, meter: &Meter, row: &Rec, client_id: u64, app_id: u64, _app_code: &str, wamid: &str) -> AuthResult<()> {
        if row.str("chargeMode") == Some("INVOICE") {
            if let Some((u, _)) = self.billing.usage_by_reference(meter.id, client_id, wamid).await? {
                let rev = Usage { kind: "REVERSAL", date: self.auth.clock.local().date(), figures: u.figures.clone(), ..u };
                self.billing.record_usage(&rev).await?;
            }
            return Ok(());
        }
        let Some(wallet) = self.billing.wallet(client_id, app_id).await? else { return Ok(()) };
        let Some((txn, _)) = self.billing.txn_by_key(wallet.id, &format!("ev:{METER_KEY}:{wamid}")).await? else { return Ok(()) };
        if txn.tokens.signum() <= 0 {
            return Ok(());
        }
        let expires = self.purchase_expiry(config, self.auth.clock.local());
        self.credit_wallet(ca, &wallet, config, txn.tokens, &format!("rev:{METER_KEY}:{wamid}"), "Refund of a failed WhatsApp message", NewLot {
            source: "ADJUST",
            reference_type: Some("REFUND".into()),
            reference_id: None,
            expires_at: expires,
        })
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn d(x: &str) -> Dec {
        Dec::parse(x).unwrap()
    }

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn rate(id: u64, market: &str, cat: &str, price: &str, from: &str) -> Rate {
        Rate { id, market: market.into(), category: cat.into(), price: d(price), currency: "USD".into(), from: day(from) }
    }

    #[test]
    fn statuses_only_move_forward() {
        assert_eq!(status_of("DELIVERED"), Some("delivered"));
        assert_eq!(status_of("warning"), None);
        assert!(status_rank("read") > status_rank("delivered"));
        assert!(status_rank("failed") > status_rank("read"));
        assert_eq!(category_of("marketing_lite"), "MARKETING");
        assert_eq!(category_of("utility"), "UTILITY");
    }

    #[test]
    fn the_longest_calling_code_wins_then_the_wildcard() {
        let markets = ["1", "91", "971", "*"];
        assert_eq!(market_for("+91 98450 12345", markets).as_deref(), Some("91"));
        assert_eq!(market_for("971501234567", markets).as_deref(), Some("971"));
        assert_eq!(market_for("4479460000", markets).as_deref(), Some("*"));
        assert_eq!(market_for("4479460000", ["91"]), None);
    }

    #[test]
    fn the_newest_rate_in_effect_prices_the_message() {
        let rates = vec![
            rate(1, "91", "MARKETING", "0.0107", "2026-01-01"),
            rate(2, "91", "MARKETING", "0.0118", "2026-12-01"),
            rate(3, "91", "MARKETING", "0.0200", "2027-01-01"),
            rate(4, "*", "MARKETING", "0.0500", "2026-01-01"),
            rate(5, "91", "UTILITY", "0.0014", "2026-01-01"),
        ];
        assert_eq!(pick_rate(&rates, "919845012345", "MARKETING", day("2026-12-07")).map(|r| r.id), Some(2));
        assert_eq!(pick_rate(&rates, "919845012345", "MARKETING", day("2026-11-30")).map(|r| r.id), Some(1));
        assert_eq!(pick_rate(&rates, "14155550100", "MARKETING", day("2026-12-07")).map(|r| r.id), Some(4));
        assert_eq!(pick_rate(&rates, "14155550100", "UTILITY", day("2026-12-07")), None);
        assert_eq!(pick_rate(&rates, "919845012345", "SERVICE", day("2026-12-07")), None);
    }

    #[test]
    fn a_client_goes_on_the_credit_line_only_with_rates_for_its_markets() {
        let rates = vec![rate(1, "91", "MARKETING", "1", "2026-01-01"), rate(2, "91", "UTILITY", "1", "2026-01-01"), rate(3, "91", "AUTHENTICATION", "1", "2026-01-01")];
        assert!(markets_missing_rates(&rates, &["91".into()], day("2026-12-07")).is_empty());
        assert_eq!(markets_missing_rates(&rates, &["971".into()], day("2026-12-07")).len(), 3);
        assert_eq!(markets_missing_rates(&rates, &["91".into()], day("2025-12-07")).len(), 3, "a rate from a later date does not count yet");
        let wild = vec![rate(4, "*", "MARKETING", "1", "2026-01-01"), rate(5, "*", "UTILITY", "1", "2026-01-01"), rate(6, "*", "AUTHENTICATION", "1", "2026-01-01")];
        assert!(markets_missing_rates(&wild, &["44".into(), "*".into()], day("2026-12-07")).is_empty());
    }

    #[test]
    fn price_is_cost_times_markup_or_the_fixed_price() {
        let meter = Meter { key: METER_KEY.into(), rate: d("1.5"), rate_unit: "MARKUP".into(), ..Default::default() };
        let mut t = Terms::default();
        assert_eq!(client_price(&t, &meter, d("0.0118"), "MARKETING"), Some((d("0.017700"), Some(d("1.5")))), "the meter's markup by default");
        t.markup = Some(d("1.2"));
        assert_eq!(client_price(&t, &meter, d("0.0118"), "MARKETING"), Some((d("0.014160"), Some(d("1.2")))));
        t.fixed = true;
        t.fixed_prices = json!({"MARKETING": 0.02}).as_object().cloned().unwrap();
        assert_eq!(client_price(&t, &meter, d("0.0118"), "MARKETING"), Some((d("0.020000"), None)));
        assert_eq!(client_price(&t, &meter, d("0.0118"), "UTILITY"), None, "no fixed price: unpriced");
        let plain = Meter { rate_unit: "EACH".into(), rate: d("3"), ..meter };
        assert_eq!(client_price(&Terms::default(), &plain, d("0.01"), "UTILITY"), Some((d("0.010000"), Some(Dec::ONE))), "no markup anywhere: at cost");
        assert_eq!(tax_on(d("0.014160"), d("18")), d("0.002549"));
    }

    #[test]
    fn terms_default_to_the_client_paying_meta() {
        let t = Terms::of(None);
        assert!(t.enabled && !t.platform_pays && !t.invoiced);
        let r = Rec::new(&crate::data::billing_admin::CLIENT_PRICE)
            .with("enabled", Val::Int(1))
            .with("accountMode", Val::Str("PLATFORM_PAYS".into()))
            .with("chargeMode", Val::Str("INVOICE".into()))
            .with("priceMode", Val::Str("MARKUP".into()))
            .with("markets", Val::Json(json!({"codes": ["91", 971]})))
            .with("status", Val::Str("ACTIVE".into()));
        let t = Terms::of(Some(&r));
        assert!(t.platform_pays && t.invoiced);
        assert_eq!(t.markets, vec!["91".to_string(), "971".to_string()]);
        let off = r.clone().with("status", Val::Str("INACTIVE".into()));
        assert!(!Terms::of(Some(&off)).platform_pays, "an inactive row puts the client back on its own Meta bill");
    }
}
