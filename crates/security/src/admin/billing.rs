//! Billing: billing bundles, billing configs, billing profile, bundle purchase (with the Razorpay
//! webhook), invoices, wallets (piece 3 of security-admin, see SPLIT.md).
//!
//! - [`configs`]: `AppBillingConfigService`, `AppBillingBundleService`;
//! - [`meters`]: a config's meters and plans, subscribing to a plan, the platform AI rates;
//! - [`invoices`]: `InvoiceService`, `BillingProfileService`;
//! - [`purchase`]: `BundlePurchaseService`, `RazorpayPaymentService` (quote, order, webhook);
//! - [`wallets`]: `WalletService`'s owner views, credits and adjustments;
//! - [`whatsapp`]: WhatsApp as a Service (LZT-2889): the rate card, each client's terms and their
//!   audit, the usage report and its Excel export, reconciliation, invoices held for review;
//! - [`service`]: the [`service::Billing`] context they share and the calls that leave the
//!   process; [`body`]: Jackson's reading of the request bodies; [`money`]: `BigDecimal`;
//!   [`settings`]: the `[billing]` configuration section.
//!
//! The tables are `crate::data::billing_admin`; the debits and the gates security-internal
//! serves stay in `crate::internal::billing`.

pub mod body;
pub mod configs;
pub mod invoices;
pub mod meters;
pub mod money;
pub mod purchase;
mod routes;
pub mod service;
pub mod settings;
pub mod wallets;
pub mod whatsapp;
pub mod xlsx;

use axum::Router;

use super::AdminState;

/// This piece's routes, with the `[billing]` section of security-admin's configuration;
/// [`super::router`] merges them.
pub fn router() -> Router<AdminState> {
    router_with(settings::BillingSettings::load(super::NAME))
}

/// The routes with the given settings.
pub fn router_with(settings: settings::BillingSettings) -> Router<AdminState> {
    routes::router(std::sync::Arc::new(settings))
}
