//! XCLIENT-AUDIT H1, H2, F13 (A2): definitions of one client never read, copied or written by
//! another that does not manage it, whatever `clientCode` header or body codes it sends; and
//! the legitimate paths (own, managed, the manager's host, EXPLICIT owners) still work.

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::StatusCode;
use common::*;
use overridable::backend::{Directory, ExplicitApp, FakeDirectory, MemBackend};
use overridable::json::JValue;
use overridable::pojo::str_field;
use overridable::write::version::UI_AUTH_NAMES;
use overridable::write::{Commons, Messages, OverridableService};
use overridable::Store;
use platform::cache::CacheService;
use platform::security::{ContextAuthentication, OnBehalfOf};

const VICTIM: &str = "VICTIM";
const ATTACK: &str = "ATTACK";
const PARENT: &str = "PARENT";
const CHILD: &str = "CHILD";

/// [`FakeDirectory`] with security's own inheritance rule (`AppDAO.appInheritance`): the
/// owner, then the URL client and the client where they differ. The fake's own rule ignores
/// the URL client, which is what hid H1.
struct SecurityLike(Arc<FakeDirectory>);

#[async_trait]
impl Directory for SecurityLike {
    async fn app_inheritance(&self, app_code: &str, url: &str, client: &str) -> anyhow::Result<Vec<String>> {
        let owner = self.0.app_explicit_info(app_code).await?.and_then(|a| a.client_code).unwrap_or_default();
        let mut v = vec![owner.clone()];
        if !url.is_empty() && url != client && url != owner {
            v.push(url.to_string());
        }
        if client != owner {
            v.push(client.to_string());
        }
        Ok(v)
    }
    async fn has_read_access(&self, a: &str, c: &str) -> anyhow::Result<bool> {
        self.0.has_read_access(a, c).await
    }
    async fn has_write_access(&self, a: &str, c: &str) -> anyhow::Result<bool> {
        self.0.has_write_access(a, c).await
    }
    async fn does_client_manage_client_code(&self, m: &str, c: &str) -> anyhow::Result<bool> {
        // Security: a client manages itself.
        Ok(m == c || self.0.does_client_manage_client_code(m, c).await?)
    }
    async fn app_explicit_info(&self, a: &str) -> anyhow::Result<Option<ExplicitApp>> {
        self.0.app_explicit_info(a).await
    }
    async fn has_delete_access(&self, caller: &OnBehalfOf, a: &str, c: &str) -> anyhow::Result<bool> {
        self.0.has_delete_access(caller, a, c).await
    }
    async fn find_base_client_code_for_override(&self, caller: &OnBehalfOf, a: &str) -> anyhow::Result<Option<(String, bool)>> {
        self.0.find_base_client_code_for_override(caller, a).await
    }
    async fn client_hierarchy_codes(&self, c: &str) -> anyhow::Result<Vec<String>> {
        self.0.client_hierarchy_codes(c).await
    }
}

struct X {
    mem: Arc<MemBackend>,
    dir: Arc<FakeDirectory>,
    cx: Commons,
    pages: OverridableService<PageKind>,
}

/// Nobody manages anybody, except PARENT its CHILD; every client reads and writes the app.
fn x() -> X {
    let mem = Arc::new(MemBackend::new());
    let dir = Arc::new(FakeDirectory::new());
    dir.isolate_tenants();
    dir.set(|a| {
        a.managed.insert((PARENT.into(), CHILD.into()));
        a.hierarchies.insert(CHILD.into(), vec![CHILD.into(), PARENT.into(), SYSTEM.into()]);
        a.hierarchies.insert(PARENT.into(), vec![PARENT.into(), SYSTEM.into()]);
        a.hierarchies.insert(ATTACK.into(), vec![ATTACK.into(), SYSTEM.into()]);
        a.hierarchies.insert(VICTIM.into(), vec![VICTIM.into(), SYSTEM.into()]);
    });
    let cache = CacheService::new("cmn", "evictionChannel", None).unwrap();
    let store = Store::with_parts(mem.clone(), Arc::new(SecurityLike(dir.clone())), &cache).unwrap();
    let cx = Commons::new(store, cache, Messages::ui(), UI_AUTH_NAMES);
    let pages = OverridableService::new(PageKind::default(), cx.clone());
    X { mem, dir, cx, pages }
}

impl X {
    fn page(&self, name: &str, client: &str) -> String {
        let d = overridable::write::persist::to_document(&PAGE, &obj(&page_json(name, client, "secret", "r", "")), None, &[]);
        overridable::bson_conv::to_java_string(&self.mem.put_raw("page", d)).java_to_string()
    }
}

/// `client` signed in with every page authority, its `clientCode` header naming `header`.
fn caller(client: &str, header: &str) -> ContextAuthentication {
    let mut ca = auth_for(client, &all_for("Page"));
    ca.url_client_code = Some(header.to_string());
    ca
}

// ── H1: reads by id ──────────────────────────────────────────────────────

#[tokio::test]
async fn a_header_naming_another_tenant_reads_nothing_of_it() {
    let e = x();
    let id = e.page("hrPage", VICTIM);
    let err = e.pages.read(&caller(ATTACK, VICTIM), &id).await.unwrap_err();
    assert_eq!(err.status(), StatusCode::NOT_FOUND, "sideways, by naming the victim in clientCode");
    // Its version history neither.
    e.pages.update(&caller(VICTIM, VICTIM), {
        let mut p = e.pages.read(&caller(VICTIM, VICTIM), &id).await.unwrap();
        p.insert("message".into(), JValue::from("v2"));
        p
    })
    .await
    .unwrap();
    let vid = overridable::bson_conv::to_java_string(e.mem.all("version")[0].get("_id").unwrap()).java_to_string();
    assert!(e.cx.versions.read(&caller(ATTACK, VICTIM), &vid).await.unwrap().is_none());
    assert!(e.cx.versions.read(&caller(VICTIM, VICTIM), &vid).await.unwrap().is_some(), "the owner reads its own history");
}

#[tokio::test]
async fn own_managed_and_the_managers_host_still_read() {
    let e = x();
    let own = e.page("p", ATTACK);
    assert!(e.pages.read(&caller(ATTACK, ATTACK), &own).await.is_ok());
    // A manager reads its customer's copy (the editor on the customer's codes).
    let child = e.page("c", CHILD);
    assert!(e.pages.read(&caller(PARENT, CHILD), &child).await.is_ok());
    // A customer signed in on its manager's host reads the copy it is served there.
    let parent = e.page("q", PARENT);
    assert!(e.pages.read(&caller(CHILD, PARENT), &parent).await.is_ok());
    // The app owner's base copy is in everyone's chain.
    let base = e.page("b", SYSTEM);
    assert!(e.pages.read(&caller(ATTACK, ATTACK), &base).await.is_ok());
}

#[tokio::test]
async fn a_draft_save_never_forks_another_tenants_row() {
    let e = x();
    let id = e.page("hrPage", VICTIM);
    let body = obj(&format!(r#"{{"id":"{id}","properties":{{"title":"mine now"}}}}"#));
    assert!(e.pages.save_draft(&caller(ATTACK, VICTIM), body, None).await.is_err());
    let rows = e.mem.all("page");
    assert_eq!(rows.len(), 1, "no copy was made in the attacker's client");
    // Forking the app owner's base copy into the caller's own override still works.
    let base = e.page("basePage", SYSTEM);
    let body = obj(&format!(r#"{{"id":"{base}","properties":{{"title":"my override"}}}}"#));
    let saved = e.pages.save_draft(&caller(ATTACK, ATTACK), body, None).await.unwrap();
    assert_eq!(str_field(&saved, "clientCode"), Some(ATTACK));
}

// ── H2: copies ───────────────────────────────────────────────────────────

#[tokio::test]
async fn create_for_client_reads_its_source_as_the_caller() {
    let e = x();
    let id = e.page("hrPage", VICTIM);
    let err = e.pages.create_for_client(&caller(ATTACK, ATTACK), &id, ATTACK).await.unwrap_err();
    assert_eq!(err.status(), StatusCode::NOT_FOUND);
    assert_eq!(e.mem.all("page").len(), 1);
    // An unknown id stays Java's empty answer.
    assert!(e.pages.create_for_client(&caller(ATTACK, ATTACK), "64b7f1c2e4b0a1c2d3e4f5a6", ATTACK).await.unwrap().is_none());
    // A manager copies its own object down to its customer.
    let mine = e.page("shared", PARENT);
    let copy = e.pages.create_for_client(&caller(PARENT, PARENT), &mine, CHILD).await.unwrap().unwrap();
    assert_eq!((str_field(&copy, "clientCode"), str_field(&copy, "baseClientCode")), (Some(CHILD), Some(PARENT)));
}

#[tokio::test]
async fn a_body_base_client_must_be_one_the_new_row_may_stand_on() {
    let e = x();
    e.page("hrPage", VICTIM);
    let steal = obj(&format!(r#"{{"name":"hrPage","appCode":"{APP}","clientCode":"{ATTACK}","baseClientCode":"{VICTIM}"}}"#));
    let err = e.pages.create(&caller(ATTACK, ATTACK), steal).await.unwrap_err();
    assert_eq!(err.status(), StatusCode::FORBIDDEN);
    assert_eq!(e.mem.all("page").len(), 1);
    // Its own managing client, or the app owner, is fine.
    e.page("parentPage", PARENT);
    let ok = obj(&format!(r#"{{"name":"parentPage","appCode":"{APP}","clientCode":"{CHILD}","baseClientCode":"{PARENT}"}}"#));
    assert!(e.pages.create(&caller(CHILD, CHILD), ok).await.is_ok());
    let ok = obj(&format!(r#"{{"name":"x","appCode":"{APP}","clientCode":"{ATTACK}","baseClientCode":"{SYSTEM}"}}"#));
    assert!(e.pages.create(&caller(ATTACK, ATTACK), ok).await.is_ok());
}

// ── F13 / A2: EXPLICIT apps ──────────────────────────────────────────────

#[tokio::test]
async fn only_the_owners_of_an_explicit_app_write_its_base_copy() {
    let e = x();
    e.dir.set(|a| {
        a.app = Some(ExplicitApp {
            app_access_type: Some("EXPLICIT".into()),
            client_code: Some(SYSTEM.into()),
            explicit_owner_client_code: Some(PARENT.into()),
        });
    });
    let base = e.page("home", SYSTEM);
    let edit = |ca: &ContextAuthentication| {
        let e = &e;
        let ca = ca.clone();
        let base = base.clone();
        async move {
            let mut p = e.pages.read(&ca, &base).await?;
            p.insert("message".into(), JValue::from("changed"));
            e.pages.update(&ca, p).await
        }
    };
    // Another edit row holder reads the base copy but cannot write it.
    assert!(e.pages.read(&caller(ATTACK, ATTACK), &base).await.is_ok());
    assert_eq!(edit(&caller(ATTACK, ATTACK)).await.unwrap_err().status(), StatusCode::FORBIDDEN);
    // The explicit owner and the owner can.
    assert!(edit(&caller(PARENT, PARENT)).await.is_ok());
    assert!(edit(&system()).await.is_ok());
}

#[tokio::test]
async fn a_transport_lands_on_the_owners_base_copy_only_for_its_owners() {
    use overridable::write::transport::TransportService;
    use overridable::write::AnyService;
    let e = x();
    // Security answers [owner, true] for an EXPLICIT app the caller can write.
    e.dir.set(|a| {
        a.base_client = Some((PARENT.into(), true));
        a.app = Some(ExplicitApp { app_access_type: Some("EXPLICIT".into()), client_code: Some(PARENT.into()), explicit_owner_client_code: Some(CHILD.into()) });
    });
    let t = TransportService::new(e.cx.clone(), vec![Arc::new(e.pages.clone()) as Arc<dyn AnyService>], "ui", "umodl");
    let ob = OnBehalfOf { forwarded_host: "localhost".into(), forwarded_port: "8080".into(), client_code: ATTACK.into(), app_code: APP.into(), access_token: None };
    let as_ = |client: &str| {
        let mut a = all_for("Page");
        a.extend(all_for("Transport"));
        let mut ca = auth_for(client, &a);
        ca.url_client_code = Some(client.to_string());
        ca
    };
    let body = |code: &str, name: &str, client: &str| {
        format!(r#"{{"name":"t{code}","appCode":"{APP}","clientCode":"{client}","uniqueTransportCode":"{code}","objects":[{{"objectType":"Page","data":{{"name":"{name}","appCode":"{APP}"}}}}]}}"#)
    };
    // An edit row holder that is neither owner: its own override, standing on the owner.
    t.create_and_apply(&as_(ATTACK), &ob, "t.json", body("A1", "fromAttack", ATTACK).as_bytes(), false, Some(APP), true).await.unwrap();
    let page = e.mem.all("page").into_iter().find(|d| d.get_str("name") == Ok("fromAttack")).unwrap();
    assert_eq!((page.get_str("clientCode").unwrap(), page.get_str("baseClientCode").unwrap()), (ATTACK, PARENT));
    // The explicit owner writes the owner's base copy.
    t.create_and_apply(&as_(CHILD), &ob, "t.json", body("C1", "fromChild", CHILD).as_bytes(), false, Some(APP), true).await.unwrap();
    let page = e.mem.all("page").into_iter().find(|d| d.get_str("name") == Ok("fromChild")).unwrap();
    assert_eq!(page.get_str("clientCode").unwrap(), PARENT);
}
