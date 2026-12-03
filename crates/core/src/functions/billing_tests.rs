//! `CoreServices.Billing` against the stand-in security service: which client a function bills,
//! and the optional `clientCode` (PLAT-1646) taken only within the caller's hierarchy.

use std::sync::Arc;

use platform::upstream::Upstream;
use serde_json::{json, Value};

use super::billing::all;
use super::security_world::{anonymous, find, run, user, World};
use crate::clients::SecurityCalls;

const RECORD: &str = "/api/security/internal/billing/record";
const ALLOWED: &str = "/api/security/internal/billing/allowed";
const MANAGES: &str = "/api/security/clients/internal/doesClientManageClientCode";

async fn setup() -> (Arc<World>, Vec<Arc<dyn kirun::function::Function>>) {
    let world = World::new();
    let base = world.serve().await;
    world.answer("POST", RECORD, 200, r#"{"recorded":true,"overLimit":false,"charged":0,"suspended":false}"#);
    world.answer("GET", ALLOWED, 200, r#"{"allowed":true,"reason":null}"#);
    let security = Arc::new(SecurityCalls::new(Upstream::fixed(&[&base])).unwrap());
    (world, all(&security))
}

fn record_body(w: &World) -> Value {
    serde_json::from_str(&w.last(RECORD).body).unwrap()
}

#[tokio::test]
async fn the_signed_in_client_by_default_and_when_named() {
    let (w, fns) = setup().await;
    let f = find(&fns, "RecordUsage");
    let r = run(f.as_ref(), json!({"meterKey": "leads", "reference": "L1"}), user(110, 7, "FIN", &[]), true, true).await.unwrap();
    assert_eq!(r["recorded"], json!(true));
    let b = record_body(&w);
    assert_eq!((b["clientCode"].as_str(), b["appCode"].as_str(), b["reference"].as_str()), (Some("FIN"), Some("leadzumptwo"), Some("L1")));
    run(f.as_ref(), json!({"meterKey": "leads", "clientCode": "FIN"}), user(110, 7, "FIN", &[]), true, true).await.unwrap();
    assert_eq!(record_body(&w)["clientCode"], "FIN");
    assert_eq!(w.count(MANAGES), 0, "its own client needs no hierarchy check");
}

#[tokio::test]
async fn a_managed_client_is_billed_and_any_other_is_refused() {
    let (w, fns) = setup().await;
    w.set_manages_code(|m, c| m == "FIN" && c == "BP1");
    let f = find(&fns, "RecordUsage");
    run(f.as_ref(), json!({"meterKey": "messages.whatsapp", "clientCode": "BP1", "reference": "wamid.1"}), user(110, 7, "FIN", &[]), true, true)
        .await
        .unwrap();
    assert_eq!(record_body(&w)["clientCode"], "BP1", "FIN manages BP1");
    let before = w.count(RECORD);
    let r = run(f.as_ref(), json!({"meterKey": "messages.whatsapp", "clientCode": "OTHER"}), user(110, 7, "FIN", &[]), true, true).await.unwrap();
    assert_eq!(r["recorded"], json!(false), "the run goes on; the refusal is logged");
    assert_eq!(w.count(RECORD), before, "nothing recorded for a client outside the hierarchy");
    let e = run(find(&fns, "Allowed").as_ref(), json!({"meterKey": "leads", "clientCode": "OTHER"}), user(110, 7, "FIN", &[]), true, true).await.unwrap_err();
    assert_eq!(e.status(), axum::http::StatusCode::FORBIDDEN, "a gate refuses loudly");
}

#[tokio::test]
async fn security_down_does_not_fail_a_record() {
    let (w, fns) = setup().await;
    w.answer("POST", RECORD, 503, r#"{"message":"down"}"#);
    let r = run(find(&fns, "RecordUsage").as_ref(), json!({"meterKey": "messages.whatsapp", "reference": "wamid.2"}), user(110, 7, "FIN", &[]), true, true)
        .await
        .unwrap();
    assert_eq!((r["recorded"].clone(), r["suspended"].clone()), (json!(false), json!(false)));
    assert_eq!(w.count(RECORD), 1);
}

#[tokio::test]
async fn a_signed_out_webhook_bills_a_client_under_the_url_client() {
    let (w, fns) = setup().await;
    // The URL client of the run is SYSTEM; it manages FIN.
    w.set_manages_code(|m, c| m == "SYSTEM" && c == "FIN");
    let f = find(&fns, "RecordUsage");
    run(f.as_ref(), json!({"meterKey": "calls.minutes", "quantity": 3, "clientCode": "FIN", "reference": "call-9"}), anonymous(0, ""), true, true)
        .await
        .unwrap();
    let b = record_body(&w);
    assert_eq!((b["clientCode"].as_str(), b["quantity"].clone()), (Some("FIN"), json!(3)));
    let before = w.count(RECORD);
    let r = run(f.as_ref(), json!({"meterKey": "calls.minutes", "clientCode": "OTHER"}), anonymous(0, ""), true, true).await.unwrap();
    assert_eq!(r["recorded"], json!(false));
    assert_eq!(w.count(RECORD), before);
}

#[tokio::test]
async fn allowed_and_reverse_take_the_named_client_too() {
    let (w, fns) = setup().await;
    w.answer("POST", "/api/security/internal/billing/reverse", 200, r#"{"reversed":true}"#);
    w.set_manages_code(|m, c| m == "FIN" && c == "BP1");
    let r = run(find(&fns, "Allowed").as_ref(), json!({"meterKey": "leads", "clientCode": "BP1"}), user(110, 7, "FIN", &[]), true, true).await.unwrap();
    assert_eq!(r["allowed"], json!(true));
    assert_eq!(w.last(ALLOWED).query.get("clientCode").map(String::as_str), Some("BP1"));
    run(find(&fns, "ReverseUsage").as_ref(), json!({"meterKey": "leads", "reference": "L1", "clientCode": "BP1"}), user(110, 7, "FIN", &[]), true, true)
        .await
        .unwrap();
    let b: Value = serde_json::from_str(&w.last("/api/security/internal/billing/reverse").body).unwrap();
    assert_eq!(b["clientCode"], "BP1");
    assert!(run(find(&fns, "Allowed").as_ref(), json!({"clientCode": "OTHER"}), user(110, 7, "FIN", &[]), true, true).await.is_err());
}

#[test]
fn every_billing_function_declares_client_code() {
    let security = Arc::new(SecurityCalls::new(Upstream::fixed(&["http://127.0.0.1:9"])).unwrap());
    for f in all(&security) {
        assert!(f.get_signature().get_parameters().contains_key("clientCode"), "{}", f.get_signature().get_full_name());
    }
}
