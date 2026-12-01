//! Privacy fields (Rust only, LZT-2828): the masks and paths, who sees what, the unmask
//! functions (once per read, kept, fail closed), the write guard and the safety net; then the
//! storage service's reads and writes against the in-memory doubles.

use std::sync::Arc;

use appdata::model::{AggregateQuery, DataObject, MaskKind, PrivacyField, Query, Storage};
use appdata::value::{Document, Value};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::json;

use super::*;
use crate::context::{self, EventActionRun, RunScope};
use crate::error::{CoreError, CoreResult};
use crate::storage::service::{AppDataService, TriggerRunner};
use crate::testing::{auth, policy, request, security_stub, MemoryCatalog, MemoryEngine, RecordingEvents};

fn v(j: serde_json::Value) -> Value {
    Value::from_json(&j)
}

fn doc(j: serde_json::Value) -> Document {
    match v(j) {
        Value::Object(o) => o,
        _ => panic!("object"),
    }
}

fn field(path: &str, mask: Option<MaskKind>, chars: Option<i64>) -> PrivacyField {
    PrivacyField { field: path.into(), mask, chars, ..Default::default() }
}

// ------------------------------------------------------------------------------ masks and paths

#[test]
fn the_four_masks_keep_the_length() {
    let n = "+919800012345";
    assert_eq!(mask_text(n, MaskKind::Full, None), "*************");
    assert_eq!(mask_text(n, MaskKind::Full, Some(2)), "*************", "chars is ignored by full");
    assert_eq!(mask_text(n, MaskKind::First, None), "******0012345", "empty is half");
    assert_eq!(mask_text(n, MaskKind::Last, None), "+919800******");
    assert_eq!(mask_text(n, MaskKind::Middle, Some(6)), "+919******345", "the ends kept evenly");
    assert_eq!(mask_text(n, MaskKind::Middle, None), "+919******345");
    assert_eq!(mask_text(n, MaskKind::First, Some(3)), "***9800012345");
    assert_eq!(mask_text(n, MaskKind::Last, Some(4)), "+91980001****");
    assert_eq!(mask_text("abcd", MaskKind::Middle, Some(2)), "a**d");
    assert_eq!(mask_text("abcde", MaskKind::Middle, Some(2)), "ab**e");
    // More than the value has: all of it.
    assert_eq!(mask_text("abc", MaskKind::Last, Some(10)), "***");
    assert_eq!(mask_text("abc", MaskKind::Middle, Some(10)), "***");
    // Characters, not bytes.
    assert_eq!(mask_text("ñandú", MaskKind::First, Some(2)), "**ndú");
    assert_eq!(mask_text("", MaskKind::Full, None), "");
}

#[test]
fn values_are_masked_as_text_and_empty_ones_stay() {
    let mut n = Value::Int(919800012345);
    assert!(mask_value(&mut n, MaskKind::Middle, Some(6)));
    assert_eq!(n, Value::String("919******345".into()));
    for keep in [Value::Null, Value::Bool(true), Value::String(String::new())] {
        let mut k = keep.clone();
        assert!(!mask_value(&mut k, MaskKind::Full, None));
        assert_eq!(k, keep);
    }
    let mut list = v(json!(["12345678", {"a": "1234"}, null]));
    mask_value(&mut list, MaskKind::Last, Some(2));
    assert_eq!(list, v(json!(["123456**", {"a": "12**"}, null])));
}

#[test]
fn paths_name_fields_objects_and_lists() {
    assert_eq!(parse_path("phone").unwrap(), vec![Seg { name: "phone".into(), each: false }]);
    assert_eq!(
        parse_path(" contacts[].phone ").unwrap(),
        vec![Seg { name: "contacts".into(), each: true }, Seg { name: "phone".into(), each: false }]
    );
    assert_eq!(parse_path("tags[]").unwrap(), vec![Seg { name: "tags".into(), each: true }]);
    for bad in ["", " ", "a..b", "a.", "[]", "a[0].b", "a[x]"] {
        assert!(parse_path(bad).is_err(), "{bad}");
    }
    assert_eq!(plain_path("contacts[].phone"), "contacts.phone");

    let mut row = doc(json!({"addr": {"pin": "560001"}, "contacts": [{"phone": "9876543210"}, {"phone": "1234567890"}, {}],
                             "tags": ["abcd", "efgh"], "phone": 98765}));
    let p = |s: &str| parse_path(s).unwrap();
    for (path, kind) in [("addr.pin", MaskKind::Full), ("contacts[].phone", MaskKind::Last), ("tags[]", MaskKind::First), ("phone", MaskKind::Full), ("nope.x", MaskKind::Full)] {
        walk_doc_mut(&mut row, &p(path), &mut |x| {
            mask_value(x, kind, Some(2));
        });
    }
    assert_eq!(
        row,
        doc(json!({"addr": {"pin": "******"}, "contacts": [{"phone": "98765432**"}, {"phone": "12345678**"}, {}],
                   "tags": ["**cd", "**gh"], "phone": "*****"}))
    );
    // A list met without `[]` is still walked element by element.
    let row = doc(json!({"contacts": [{"phone": "1"}, {"phone": "2"}]}));
    assert_eq!(values_at(&row, &p("contacts.phone")), vec![v(json!("1")), v(json!("2"))]);
}

// --------------------------------------------------------------------------------- who sees it

fn signed_in(auths: &[&str]) -> Caller {
    Caller { signed_in: true, authorities: auths.iter().map(|a| a.to_string()).collect(), ..Default::default() }
}

#[test]
fn the_five_rules() {
    let f = PrivacyField {
        field: "phone".into(),
        unmask_auth: Some("Authorities.ROLE_Phone".into()),
        unmask_function: Some("Lz.mine".into()),
        ..Default::default()
    };
    let bare = field("pan", Some(MaskKind::Full), None);
    // 1. An event or automation run: real, whoever.
    let event = Caller { event_run: true, ..Default::default() };
    assert_eq!(sight(&f, &event), Sight::Real);
    assert_eq!(sight(&bare, &event), Sight::Real);
    // 2. Inside a realValueFunctions run: real, remembered unless the caller may see it anyway.
    let run = Caller { real_value_run: true, ..signed_in(&[]) };
    assert_eq!(sight(&f, &run), Sight::RealInRun);
    assert_eq!(sight(&bare, &Caller { real_value_run: true, ..Default::default() }), Sight::RealInRun, "a visitor's run too");
    assert_eq!(sight(&f, &Caller { real_value_run: true, ..signed_in(&["Authorities.ROLE_Phone"]) }), Sight::Real);
    // 3. The field's unmaskAuth.
    assert_eq!(sight(&f, &signed_in(&["Authorities.ROLE_Phone"])), Sight::Real);
    // 4. Its unmask function.
    assert_eq!(sight(&f, &signed_in(&["Authorities.Other"])), Sight::Ask("Lz.mine".into()));
    // 5. Otherwise masked; a caller not signed in always, whatever it holds.
    assert_eq!(sight(&bare, &signed_in(&["Authorities.ROLE_Phone"])), Sight::Masked);
    assert_eq!(sight(&f, &Caller { authorities: vec!["Authorities.ROLE_Phone".into()], ..Default::default() }), Sight::Masked);
    // An unmaskAuth that does not parse holds for nobody.
    let broken = PrivacyField { unmask_auth: Some("Authorities.A and (".into()), ..bare.clone() };
    assert_eq!(sight(&broken, &signed_in(&["Authorities.A"])), Sight::Masked);
}

#[tokio::test]
async fn the_caller_is_read_from_the_run() {
    let p = PrivacyFields { fields: vec![field("x", None, None)], real_value_functions: vec!["Lz.send".into()] };
    let c = Caller::now(&p);
    assert!(!c.event_run && !c.real_value_run && !c.signed_in);
    let run = EventActionRun { app_code: "lz".into(), client_code: "FIN".into(), event_name: "E".into() };
    assert!(context::with_event_action(run, async { Caller::now(&p) }).await.event_run);
    let runner = request(auth(json!({"user": {"id": 0, "stringAuthorities": [crate::events::EVENT_RUNNER_AUTHORITY]}}), Some("FIN"), Some("lz")), false, None);
    assert!(context::with_request(runner, async { Caller::now(&p) }).await.event_run);
    // The listed function, or a definition it runs.
    let inside = |names: &[&str]| RunScope { functions: names.iter().map(|n| n.to_string()).collect(), ..Default::default() };
    assert!(context::with_run(inside(&["Lz.send"]), async { Caller::now(&p) }).await.real_value_run);
    assert!(context::with_run(inside(&["Lz.send", "Lz.helper"]), async { Caller::now(&p) }).await.real_value_run);
    assert!(!context::with_run(inside(&["Lz.other"]), async { Caller::now(&p) }).await.real_value_run);
    // Inside an unmask function: its own reads are real, and ask no unmask function again.
    assert!(IN_UNMASK_CHECK.scope((), async { Caller::now(&p) }).await.event_run);
}

#[test]
fn an_unmask_answer_is_a_list_of_row_ids() {
    let out = |result: serde_json::Value| json!([{"name": "output", "result": result}]);
    let ids = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<HashSet<String>>();
    assert_eq!(ids_from(&out(json!({"ids": ["a", 7]}))), Some(ids(&["a", "7"])));
    assert_eq!(ids_from(&out(json!({"mine": ["b"]}))), Some(ids(&["b"])), "the one value of the answer");
    assert_eq!(ids_from(&out(json!({"ids": []}))), Some(HashSet::new()));
    for bad in [json!({"a": [1], "b": [2]}), json!({"ids": "a"}), json!({"ids": [{"x": 1}]}), json!(["a"])] {
        assert_eq!(ids_from(&out(bad.clone())), None, "{bad}");
    }
    assert_eq!(ids_from(&json!([{"name": "error", "result": {"ids": ["a"]}}])), None);
}

// ------------------------------------------------------------------------- write guard and net

fn private(fields: serde_json::Value) -> Storage {
    Storage::from_value(&v(json!({"name": "deal", "appCode": "leadzumptwo", "clientCode": "SYSTEM",
                                   "privacyFields": {"fields": fields, "realValueFunctions": ["Lz.send"]}})))
    .unwrap()
}

#[test]
fn a_masked_value_sent_back_is_left_as_stored() {
    let s = private(json!([{"field": "phone", "mask": "middle", "chars": 6}, {"field": "addr.pin", "mask": "full"},
                           {"field": "contacts[].phone", "mask": "last", "chars": 4}]));
    let stored = doc(json!({"_id": "d1", "phone": "+919800012345", "addr": {"pin": "560001"},
                            "contacts": [{"phone": "9876543210"}, {"phone": "1234567890"}]}));
    // A page saving the row it was shown.
    let mut incoming = doc(json!({"_id": "d1", "phone": "+919******345", "addr": {"pin": "******"},
                                  "contacts": [{"phone": "123456****"}, {"phone": "987654****"}, {"phone": "5555"}]}));
    assert!(may_hold_masked(&s, &incoming));
    assert_eq!(guard_write(&s, &stored, &mut incoming), 4);
    assert_eq!(
        incoming,
        doc(json!({"_id": "d1", "phone": "+919800012345", "addr": {"pin": "560001"},
                   "contacts": [{"phone": "1234567890"}, {"phone": "9876543210"}, {"phone": "5555"}]})),
        "swapped list elements find their own values; a new one is kept"
    );
    // A new value is written as sent.
    let mut changed = doc(json!({"_id": "d1", "phone": "+918888888888"}));
    assert!(!may_hold_masked(&s, &changed));
    assert_eq!(guard_write(&s, &stored, &mut changed), 0);
    assert_eq!(changed["phone"], v(json!("+918888888888")));
    // Stars that are not the stored value's masked form are written as sent.
    let mut other = doc(json!({"_id": "d1", "phone": "+91*******999"}));
    assert_eq!(guard_write(&s, &stored, &mut other), 0);
    // A storage without privacy fields is never touched.
    let plain = Storage::from_value(&v(json!({"name": "x"}))).unwrap();
    let mut row = doc(json!({"phone": "***"}));
    assert!(!may_hold_masked(&plain, &row));
    assert_eq!(guard_write(&plain, &stored, &mut row), 0);
}

#[test]
fn the_safety_net_masks_what_a_run_returns() {
    let mut r = Revealed::default();
    r.add("+919800012345".into(), "+919******345".into());
    r.add("919800012345".into(), "919******345".into());
    r.add("42".into(), "**".into());
    r.add("".into(), "".into());
    let mut out = json!([{"name": "output", "result": {"to": "+919800012345", "n": 919800012345u64, "text": "Calling +919800012345 now",
                                                        "bare": "sent to 919800012345", "short": "42", "inside": "1424", "count": 42}}]);
    r.scrub(&mut out);
    assert_eq!(
        out,
        json!([{"name": "output", "result": {"to": "+919******345", "n": "919******345", "text": "Calling +919******345 now",
                                               "bare": "sent to 919******345", "short": "**", "inside": "1424", "count": "**"}}])
    );
    assert!(Revealed::default().is_empty());
}

// ------------------------------------------------------------------------- the storage service

/// Answers the unmask function's calls: the ids it is told, or an error, or nothing (missing).
#[derive(Default)]
struct Unmask {
    calls: Mutex<Vec<serde_json::Value>>,
    shows: Mutex<Vec<String>>,
    fail: Mutex<Option<CoreError>>,
    missing: Mutex<bool>,
}

#[async_trait]
impl TriggerRunner for Unmask {
    async fn run(&self, _: &str, _: &str, _: &str, _: &str, _: kirun::Map<serde_json::Value>) -> CoreResult<()> {
        Ok(())
    }

    async fn call(&self, ns: &str, name: &str, app: &str, client: &str, args: kirun::Map<serde_json::Value>)
        -> CoreResult<Option<serde_json::Value>> {
        let args: serde_json::Map<String, serde_json::Value> = args.into_iter().collect();
        self.calls.lock().push(json!({"function": format!("{ns}.{name}"), "app": app, "client": client, "args": args}));
        if let Some(e) = self.fail.lock().clone() {
            return Err(e);
        }
        if *self.missing.lock() {
            return Ok(None);
        }
        Ok(Some(json!([{"name": "output", "result": {"ids": self.shows.lock().clone()}}])))
    }
}

struct Fixture {
    svc: AppDataService,
    engine: Arc<MemoryEngine>,
    unmask: Arc<Unmask>,
}

fn deal() -> Storage {
    Storage::from_value(&v(json!({
        "name": "deal", "appCode": "leadzumptwo", "clientCode": "SYSTEM", "isVersioned": true,
        "relations": {"account": {"storageName": "account", "relationType": "TO_ONE"}},
        "privacyFields": {"fields": [
            {"field": "phone", "mask": "middle", "chars": 6, "unmaskAuth": "Authorities.ROLE_Phone", "unmaskFunction": "Lz.mine"},
            {"field": "email", "mask": "first", "unmaskFunction": "Lz.mine"},
            {"field": "contacts[].phone", "mask": "last", "chars": 4}
        ], "realValueFunctions": ["Lz.send"]}
    })))
    .unwrap()
}

fn account() -> Storage {
    Storage::from_value(&v(json!({"name": "account", "appCode": "leadzumptwo", "clientCode": "SYSTEM",
                                   "privacyFields": {"fields": [{"field": "phone", "mask": "full"}]}})))
    .unwrap()
}

async fn fixture() -> Fixture {
    const MANAGES: &[(&str, &str)] = &[("FIN", "BP1")];
    let base = security_stub(MANAGES, &["leadzumptwo"]).await;
    let catalog = MemoryCatalog::with(vec![deal(), account()]);
    let engine = Arc::new(MemoryEngine::default());
    let svc = policy(catalog, engine.clone(), &base, Arc::new(RecordingEvents::default()));
    let unmask = Arc::new(Unmask::default());
    svc.set_trigger_runner(unmask.clone());
    engine.insert("account", "a1", doc(json!({"name": "Acme", "phone": "08012345678"})));
    for (id, phone) in [("d1", "+919800012345"), ("d2", "+919811112222"), ("d3", "+919833334444")] {
        engine.insert(
            "deal",
            id,
            doc(json!({"name": id, "phone": phone, "email": "kiran@example.com", "account": "a1",
                       "contacts": [{"phone": "9876543210"}]})),
        );
    }
    Fixture { svc, engine, unmask }
}

/// A signed-in FIN user holding `authorities`.
fn user(authorities: &[&str]) -> Arc<context::RequestContext> {
    request(
        auth(
            json!({"user": {"id": 110, "clientId": 28, "stringAuthorities": authorities}, "authenticated": true,
                   "clientCode": "FIN", "clientLevelType": "CLIENT", "verifiedAppCode": "leadzumptwo"}),
            Some("FIN"),
            Some("leadzumptwo"),
        ),
        false,
        None,
    )
}

fn visitor() -> Arc<context::RequestContext> {
    request(auth(json!({"user": {"id": 0, "stringAuthorities": []}, "authenticated": false}), Some("FIN"), Some("leadzumptwo")), false, None)
}

fn s(row: &Document, k: &str) -> String {
    row.get(k).map(Value::java_string).unwrap_or_default()
}

const MASKED: &str = "+919******345";

#[tokio::test]
async fn a_read_shows_each_field_as_the_rules_say() {
    let f = fixture().await;
    let read = |ctx| context::with_request(ctx, f.svc.read(None, None, "deal", "d1", None, None));
    // Nobody special: masked, the unmask function asked once for both fields naming it.
    let row = read(user(&[])).await.unwrap();
    assert_eq!((s(&row, "phone"), s(&row, "email")), (MASKED.to_string(), "********ample.com".to_string()));
    assert_eq!(row["contacts"], v(json!([{"phone": "987654****"}])));
    assert_eq!(s(&row, "name"), "d1", "other fields as stored");
    let calls = f.unmask.calls.lock().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["function"], "Lz.mine");
    assert_eq!(calls[0]["client"], "FIN");
    assert_eq!(calls[0]["args"]["storageName"], "deal");
    assert_eq!(calls[0]["args"]["fields"], json!(["phone", "email"]));
    assert_eq!(calls[0]["args"]["userId"], 110);
    assert_eq!(calls[0]["args"]["rows"][0]["phone"], "+919800012345", "the function sees the real rows");
    // The unmask permission shows that field on every row.
    let row = read(user(&["Authorities.ROLE_Phone"])).await.unwrap();
    assert_eq!(s(&row, "phone"), "+919800012345");
    assert_eq!(s(&row, "email"), "********ample.com");
    // A visitor: masked, nothing asked.
    let before = f.unmask.calls.lock().len();
    let row = read(visitor()).await.unwrap();
    assert_eq!(s(&row, "phone"), MASKED);
    assert_eq!(f.unmask.calls.lock().len(), before);
    // An event run: real.
    let run = EventActionRun { app_code: "leadzumptwo".into(), client_code: "FIN".into(), event_name: "E".into() };
    let row = context::with_event_action(run, read(user(&[]))).await.unwrap();
    assert_eq!((s(&row, "phone"), s(&row, "email")), ("+919800012345".to_string(), "kiran@example.com".to_string()));
    assert_eq!(row["contacts"], v(json!([{"phone": "9876543210"}])));
}

#[tokio::test]
async fn the_unmask_function_is_asked_once_per_read_and_its_answer_kept() {
    let f = fixture().await;
    *f.unmask.shows.lock() = vec!["d2".into()];
    let q = Query::default();
    let page = || context::with_request(user(&[]), f.svc.read_page(None, None, "deal", &q));
    let rows = page().await.unwrap().content;
    let phones: Vec<String> = rows.iter().map(|r| s(r, "phone")).collect();
    assert_eq!(phones, vec![MASKED.to_string(), "+919811112222".into(), "+919******444".into()]);
    assert_eq!(s(&rows[1], "email"), "kiran@example.com", "both fields naming it follow its answer");
    assert_eq!(f.unmask.calls.lock().len(), 1);
    assert_eq!(f.unmask.calls.lock()[0]["args"]["rows"].as_array().unwrap().len(), 3);
    // Kept: the same rows again ask nothing.
    *f.unmask.shows.lock() = vec!["d1".into(), "d2".into(), "d3".into()];
    let again = page().await.unwrap().content;
    assert_eq!(s(&again[0], "phone"), MASKED);
    assert_eq!(f.unmask.calls.lock().len(), 1);
    // A row not asked yet: asked alone, the kept answer used for the others.
    *f.unmask.shows.lock() = vec!["d1".into(), "d4".into()];
    f.engine.insert("deal", "d4", doc(json!({"phone": "+919855556666"})));
    let rows = page().await.unwrap().content;
    assert_eq!(f.unmask.calls.lock().len(), 2);
    let second = f.unmask.calls.lock()[1].clone();
    assert_eq!(second["args"]["rows"].as_array().unwrap().iter().map(|r| r["_id"].clone()).collect::<Vec<_>>(), vec![json!("d4")]);
    assert_eq!((s(&rows[0], "phone"), s(&rows[3], "phone")), (MASKED.to_string(), "+919855556666".to_string()));
    // Another user is asked for afresh.
    let other = request(
        auth(json!({"user": {"id": 111, "stringAuthorities": []}, "authenticated": true, "clientCode": "FIN", "verifiedAppCode": "leadzumptwo"}), Some("FIN"), Some("leadzumptwo")),
        false,
        None,
    );
    context::with_request(other, f.svc.read_page(None, None, "deal", &Query::default())).await.unwrap();
    assert_eq!(f.unmask.calls.lock().len(), 3);
}

#[tokio::test]
async fn a_failing_or_missing_unmask_function_masks_every_row() {
    for missing in [false, true] {
        let f = fixture().await;
        *f.unmask.shows.lock() = vec!["d1".into(), "d2".into()];
        if missing {
            *f.unmask.missing.lock() = true;
        } else {
            *f.unmask.fail.lock() = Some(CoreError::unknown("boom"));
        }
        let q = Query::default();
    let page = || context::with_request(user(&[]), f.svc.read_page(None, None, "deal", &q));
        let rows = page().await.unwrap().content;
        assert!(rows.iter().all(|r| s(r, "phone").contains('*') && s(r, "email").contains('*')), "{rows:?}");
        // The failure is kept a short while: not asked again at once.
        page().await.unwrap();
        assert_eq!(f.unmask.calls.lock().len(), 1);
    }
}

#[tokio::test]
async fn eviction_forgets_the_kept_answers() {
    let f = fixture().await;
    const MANAGES: &[(&str, &str)] = &[];
    let base = security_stub(MANAGES, &["leadzumptwo"]).await;
    let security = platform::security::SecurityClient::new(platform::upstream::Upstream::fixed(&[base.as_str()]), 0).unwrap();
    let cache = platform::cache::CacheService::new("cmn", "evictionChannel", None).unwrap();
    let svc = AppDataService::new(
        MemoryCatalog::with(vec![deal(), account()]),
        security,
        crate::storage::service::Backends { mongo: f.engine.clone(), mysql: f.engine.clone(), mysql_admin: Arc::new(crate::testing::NoMySql) },
        vec![],
        Arc::new(RecordingEvents::default()),
    )
    .with_privacy_cache(&cache);
    svc.set_trigger_runner(f.unmask.clone());
    let q = Query::default();
    let page = || context::with_request(user(&[]), svc.read_page(None, None, "deal", &q));
    page().await.unwrap();
    page().await.unwrap();
    assert_eq!(f.unmask.calls.lock().len(), 1);
    evict(&cache, "leadzumptwo", "FIN").await;
    page().await.unwrap();
    assert_eq!(f.unmask.calls.lock().len(), 2);
}

#[tokio::test]
async fn a_real_value_function_reads_in_full_but_cannot_return_it() {
    let f = fixture().await;
    let send = RunScope { functions: vec!["Lz.send".into()], ..Default::default() };
    let (row, revealed) = context::with_request(user(&[]), watch(context::with_run(send, f.svc.read(None, None, "deal", "d1", None, None)))).await;
    let row = row.unwrap();
    assert_eq!(s(&row, "phone"), "+919800012345");
    assert_eq!(row["contacts"], v(json!([{"phone": "9876543210"}])));
    assert!(f.unmask.calls.lock().is_empty(), "nothing to ask inside the run");
    // What the run would answer the browser.
    let mut out = json!([{"name": "output", "result": {"sentTo": "+919800012345", "contact": "9876543210", "mail": "kiran@example.com"}}]);
    revealed.scrub(&mut out);
    assert_eq!(out[0]["result"], json!({"sentTo": MASKED, "contact": "987654****", "mail": "********ample.com"}));
    // Another function is not one of them.
    let other = RunScope { functions: vec!["Lz.page".into()], ..Default::default() };
    let row = context::with_request(user(&[]), context::with_run(other, f.svc.read(None, None, "deal", "d1", None, None))).await.unwrap();
    assert_eq!(s(&row, "phone"), MASKED);
}

#[tokio::test]
async fn versions_downloads_and_writes_answer_masked_rows() {
    let f = fixture().await;
    f.engine.versions.lock().push(doc(json!({"_id": "v1", "objectId": "d1", "operation": "UPDATE",
                                              "object": {"_id": "d1", "phone": "+919800012345", "email": "kiran@example.com"}})));
    *f.unmask.shows.lock() = vec!["d1".into()];
    let ctx = || user(&[]);
    // The function decides by the row's id (objectId) and shows d1's email.
    let row = context::with_request(ctx(), f.svc.read_version(None, None, "deal", "v1")).await.unwrap();
    assert_eq!(row["object"].as_object().map(|o| s(o, "phone")), Some("+919800012345".to_string()));
    *f.unmask.shows.lock() = vec![];
    let other = request(
        auth(json!({"user": {"id": 112, "stringAuthorities": []}, "authenticated": true, "clientCode": "FIN", "verifiedAppCode": "leadzumptwo"}), Some("FIN"), Some("leadzumptwo")),
        false,
        None,
    );
    let page = context::with_request(other.clone(), f.svc.read_page_version(None, None, "deal", "d1", &Query::default(), Some(true))).await.unwrap();
    assert_eq!(page.content[0]["object"].as_object().map(|o| s(o, "phone")), Some(MASKED.to_string()));
    assert_eq!(s(&page.content[0], "operation"), "UPDATE");
    let (_, rows) = context::with_request(other.clone(), f.svc.read_rows_for_download(None, None, "deal", &Query::default())).await.unwrap();
    assert!(rows.iter().all(|r| s(r, "phone").contains('*')));
    // Create and update answer the row masked too.
    let made = context::with_request(other.clone(), f.svc.create(None, None, "deal", DataObject::of(doc(json!({"phone": "+917000000001"}))), None, None)).await.unwrap();
    assert_eq!(s(&made, "phone"), "+917******001");
    let id = s(&made, "_id");
    assert_eq!(f.engine.rows.lock()["deal"][&id]["phone"], v(json!("+917000000001")), "stored as sent");
}

#[tokio::test]
async fn relation_expansion_masks_each_storage_by_its_own_fields() {
    let f = fixture().await;
    let row = context::with_request(user(&["Authorities.ROLE_Phone"]), f.svc.read(None, None, "deal", "d1", Some(true), None)).await.unwrap();
    assert_eq!(s(&row, "phone"), "+919800012345", "the deal's own field, by the deal's rules");
    let account = row["account"].as_object().unwrap();
    assert_eq!((s(account, "name"), s(account, "phone")), ("Acme".to_string(), "***********".to_string()));
    let page = context::with_request(user(&[]), f.svc.read_page(None, None, "deal", &Query { eager: Some(true), ..Query::default() })).await.unwrap();
    assert!(page.content.iter().all(|r| s(r["account"].as_object().unwrap(), "phone") == "***********"));
}

#[tokio::test]
async fn aggregate_group_keys_and_picked_values_are_masked() {
    let f = fixture().await;
    *f.engine.aggregate_rows.lock() = Some(vec![doc(json!({"phone": "+919800012345", "max_email": "kiran@example.com", "count": 2, "name": "x"}))]);
    let q = AggregateQuery::from_value(&v(json!({
        "groupBy": [{"field": "phone"}, {"field": "name"}],
        "aggregations": [{"function": "MAX", "field": "email"}, {"function": "COUNT"}]
    })))
    .unwrap();
    let rows = context::with_request(user(&[]), f.svc.aggregate(None, None, "deal", &q)).await.unwrap().content;
    assert_eq!(rows[0], doc(json!({"phone": MASKED, "max_email": "********ample.com", "count": 2, "name": "x"})));
    assert!(f.unmask.calls.lock().is_empty(), "no row ids in an aggregate: the function is not asked");
    let rows = context::with_request(user(&["Authorities.ROLE_Phone"]), f.svc.aggregate(None, None, "deal", &q)).await.unwrap().content;
    assert_eq!(s(&rows[0], "phone"), "+919800012345");
}

#[tokio::test]
async fn saving_a_masked_row_back_keeps_the_real_values() {
    let f = fixture().await;
    let ctx = || user(&[]);
    let shown = context::with_request(ctx(), f.svc.read(None, None, "deal", "d1", None, None)).await.unwrap();
    assert_eq!(s(&shown, "phone"), MASKED);
    // The whole row back (PUT), with one real change.
    let mut sent = shown.clone();
    sent.insert("name".into(), Value::String("renamed".into()));
    let back = context::with_request(ctx(), f.svc.update(None, None, "deal", DataObject::of(sent), true, None, None)).await.unwrap();
    assert_eq!(s(&back, "phone"), MASKED, "answered masked");
    let stored = f.engine.rows.lock()["deal"]["d1"].clone();
    assert_eq!((s(&stored, "phone"), s(&stored, "email"), s(&stored, "name")), ("+919800012345".to_string(), "kiran@example.com".to_string(), "renamed".to_string()));
    assert_eq!(stored["contacts"], v(json!([{"phone": "9876543210"}])));
    // A patch and a many-row update the same way; a new number is saved.
    let patch = doc(json!({"_id": "d2", "phone": "+919******222"}));
    context::with_request(ctx(), f.svc.update(None, None, "deal", DataObject::of(patch), false, None, None)).await.unwrap();
    assert_eq!(s(&f.engine.rows.lock()["deal"]["d2"], "phone"), "+919811112222");
    let many = vec![DataObject::of(doc(json!({"_id": "d3", "phone": "+919******444"}))), DataObject::of(doc(json!({"_id": "d2", "phone": "+917000000002"})))];
    let out = context::with_request(ctx(), f.svc.update_many(None, None, "deal", many, false, None, None)).await.unwrap();
    assert!(out.iter().all(|r| s(r, "phone").contains('*')));
    let rows = f.engine.rows.lock()["deal"].clone();
    assert_eq!((s(&rows["d3"], "phone"), s(&rows["d2"], "phone")), ("+919833334444".to_string(), "+917000000002".to_string()));
}
