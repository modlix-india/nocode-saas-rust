//! One live automation per value of a trigger's setting (LZT-3074), checked when an automation
//! is written live: publishing a draft and resuming a paused one both take that path
//! ([`crate::editor::kinds`]'s `before_update`).
//!
//! A trigger's block opts in with `oneLivePer` (the name of one of its `params`, LeadZump's
//! `productId`) and words the refusal with `oneLiveMessage` ([`super::catalog`]). Live means
//! published (a never-published copy is not read on the live surface) and not paused; a template
//! never runs. The automations compared are the client's own on the same trigger, each read as
//! the client sees it live. A trigger without `oneLivePer` is never looked at here.

use axum::http::StatusCode;
use mongodb::bson::doc;
use overridable::backend::Find;
use overridable::pojo::{map_field, str_field};
use overridable::write::Commons;
use overridable::{JMap, JValue};
use platform::error::{AppError, AppResult};
use platform::security::ContextAuthentication;

use super::catalog::{picked, trigger_rules, TriggerRules};
use crate::docs::{AutomationDoc, EventDefinitionDoc, AUTOMATION_COLLECTION};
use crate::editor::storage::Triggers;

/// The refusal when the block has no `oneLiveMessage`.
pub const DEFAULT_MESSAGE: &str = "{value} already has a live automation that starts this way: \"{automation}\". Pause it first, or pick another.";

fn text<'a>(m: &'a JMap, f: &str) -> Option<&'a str> {
    str_field(m, f).map(str::trim).filter(|s| !s.is_empty())
}

/// Whether `doc`, written live, runs: not paused and not a template.
pub fn goes_live(doc: &JMap) -> bool {
    let flag = |f: &str| doc.get(f).and_then(JValue::as_bool).unwrap_or(false);
    !flag("paused") && !flag("isTemplate")
}

/// Among `others` (automations as `client` sees them live), the first of the client's own that
/// runs, starts on `key` and picked `value` for the setting `per`. `doc` itself is never one.
pub fn holder<'a>(doc: &JMap, key: &str, per: &str, value: &str, others: &'a [JMap], client: &str) -> Option<&'a JMap> {
    let (own_name, own_id) = (text(doc, "name"), text(doc, "id"));
    others.iter().find(|o| {
        text(o, "clientCode") == Some(client)
            && goes_live(o)
            && !(own_name.is_some() && text(o, "name") == own_name)
            && !(own_id.is_some() && text(o, "id") == own_id)
            && map_field(o, "trigger").and_then(|t| text(t, "key")) == Some(key)
            && picked(o, per).as_deref() == Some(value)
    })
}

/// The refusal: the block's words (or [`DEFAULT_MESSAGE`]) with `{value}` and `{automation}`.
pub fn refusal(rules: &TriggerRules, value_label: &str, other: &JMap) -> String {
    let name = other_title(other);
    rules.one_live_message.as_deref().unwrap_or(DEFAULT_MESSAGE).replace("{value}", value_label).replace("{automation}", name)
}

/// The label an options function's answer gives `value`: the first list in its values holding an
/// entry whose value (else `id`) is `value`, named by its `label` (else `name`), as the editor's
/// pickers read an answer (`automationApi.optionsFromResponse`). LeadZump's `autoOptProducts`
/// answers `{"options": [{"label": "CityVille", "value": "420"}]}`, every value a string.
pub fn label_of(output: &serde_json::Value, value: &str) -> Option<String> {
    let lists: Vec<&Vec<serde_json::Value>> = match output {
        serde_json::Value::Array(a) => vec![a],
        serde_json::Value::Object(m) => m.values().filter_map(serde_json::Value::as_array).collect(),
        _ => vec![],
    };
    let words = |v: &serde_json::Value| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
    lists.into_iter().flatten().find_map(|o| {
        let v = o.get("value").filter(|v| !v.is_null()).or_else(|| o.get("id"))?;
        (words(v).trim() == value).then(|| o.get("label").or_else(|| o.get("name")).and_then(serde_json::Value::as_str).map(str::to_string)).flatten()
    })
}

/// The picked value's words: its label from the setting's options function, run as the caller
/// (the editor layer gives automation writes the caller's request context: without it the
/// function runs anonymous and is refused). It is asked for exactly this value, `{values: [v]}`,
/// as the editor's pickers ask for a saved value's name, so an inactive product is named too; a
/// function that does not know `values` answers its usual list. `None` when there is none or it
/// cannot say (the words then name the value itself).
async fn value_label(triggers: Option<&dyn Triggers>, rules: &TriggerRules, per: &str, value: &str, app: &str, client: &str) -> Option<String> {
    let (ns, name) = rules.param(per)?.options.clone()?;
    let mut args = kirun::Map::new();
    args.insert("values".to_string(), serde_json::json!([value]));
    match triggers?.call(&ns, &name, app, client, args).await {
        Ok(Some(out)) => {
            let label = label_of(&out, value);
            if label.is_none() {
                tracing::info!("The choices of {ns}.{name} do not name {value} for a one-live message");
            }
            label
        }
        Ok(None) => None,
        Err(e) => {
            tracing::info!("The choices of {ns}.{name} could not be read for a one-live message: {e}");
            None
        }
    }
}

/// Another live automation of the client (`other`) holding the `oneLivePer` value `doc` picked.
struct Held {
    rules: TriggerRules,
    value: String,
    app: String,
    client: String,
    other: JMap,
}

/// The [`Held`] for `doc`: `None` when its trigger declares no `oneLivePer`, `doc` picked nothing
/// for it, or no other live automation holds the value. Whether `doc` itself runs is not looked at.
async fn held(cx: &Commons, ca: &ContextAuthentication, doc: &JMap) -> AppResult<Option<Held>> {
    let Some(key) = map_field(doc, "trigger").and_then(|t| text(t, "key")) else { return Ok(None) };
    let Some(app) = text(doc, "appCode") else { return Ok(None) };
    let client = text(doc, "clientCode").unwrap_or(ca.client_code()).to_string();
    let Some(def) = cx.store.read(&EventDefinitionDoc, key, app, &client, &client, false).await.map_err(AppError::Internal)? else {
        return Ok(None);
    };
    let Some(rules) = trigger_rules(&def.entity) else { return Ok(None) };
    let Some(per) = rules.one_live_per.clone() else { return Ok(None) };
    let Some(value) = picked(doc, &per) else { return Ok(None) };
    let rows = cx.backend().find(AUTOMATION_COLLECTION, Find::new(doc! {"appCode": app, "trigger.key": key})).await.map_err(AppError::Internal)?;
    let names: std::collections::BTreeSet<String> = rows.iter().filter_map(|d| d.get_str("name").ok().map(str::to_string)).collect();
    let mut others = Vec::new();
    for name in names.iter().filter(|n| Some(n.as_str()) != text(doc, "name")) {
        if let Some(r) = cx.store.read(&AutomationDoc, name, app, &client, &client, false).await.map_err(AppError::Internal)? {
            others.push(r.entity.clone());
        }
    }
    let Some(other) = holder(doc, key, &per, &value, &others, &client).cloned() else { return Ok(None) };
    Ok(Some(Held { rules, value, app: app.to_string(), client, other }))
}

impl Held {
    async fn label(&self, triggers: Option<&dyn Triggers>) -> String {
        let per = self.rules.one_live_per.as_deref().unwrap_or_default();
        value_label(triggers, &self.rules, per, &self.value, &self.app, &self.client).await.unwrap_or_else(|| self.value.clone())
    }
}

/// The editor check's note for a paused automation whose value another live one holds
/// (LZT-3074): publishing it is allowed, and it stays paused. The other automation's title and
/// the note's words; `None` for a running or template automation, or when nothing holds it.
pub async fn paused_note(cx: &Commons, triggers: Option<&dyn Triggers>, ca: &ContextAuthentication, doc: &JMap) -> AppResult<Option<(String, String)>> {
    let flag = |f: &str| doc.get(f).and_then(JValue::as_bool).unwrap_or(false);
    if !flag("paused") || flag("isTemplate") {
        return Ok(None);
    }
    let Some(h) = held(cx, ca, doc).await? else { return Ok(None) };
    let label = h.label(triggers).await;
    let title = other_title(&h.other).to_string();
    Ok(Some((title.clone(), paused_words(&label, &title))))
}

/// The paused note's words.
pub fn paused_words(value_label: &str, other: &str) -> String {
    format!("{value_label} already has a live automation that starts this way: \"{other}\". This one stays paused while that one is live.")
}

fn other_title(other: &JMap) -> &str {
    text(other, "title").or_else(|| text(other, "name")).unwrap_or_default()
}

/// Refuses writing `doc` live when another live automation of the client already holds its
/// trigger's `oneLivePer` value.
pub async fn ensure(cx: &Commons, triggers: Option<&dyn Triggers>, ca: &ContextAuthentication, doc: &JMap) -> AppResult<()> {
    if !goes_live(doc) {
        return Ok(());
    }
    let Some(h) = held(cx, ca, doc).await? else { return Ok(()) };
    let label = h.label(triggers).await;
    Err(AppError::new(StatusCode::CONFLICT, refusal(&h.rules, &label, &h.other)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> JMap {
        match overridable::json::parse(text.as_bytes()).expect("json") {
            JValue::Object(m) => m,
            _ => panic!("not an object"),
        }
    }

    fn auto(name: &str, product: &str, extra: &str) -> JMap {
        doc(&format!(r#"{{"name":"{name}","title":"T {name}","clientCode":"FIN","trigger":{{"key":"LZ_WA_AD_CHAT","params":{{"productId":"{product}"}}}}{extra}}}"#))
    }

    #[test]
    fn only_a_live_own_automation_on_the_same_trigger_and_value_holds_it() {
        let me = auto("mine", "p1", "");
        let others = vec![
            auto("paused", "p1", r#","paused":true"#),
            auto("template", "p1", r#","isTemplate":true"#),
            auto("other", "p2", ""),
            doc(r#"{"name":"elsewhere","clientCode":"FIN","trigger":{"key":"LZ_DEAL_CREATED","params":{"productId":"p1"}}}"#),
            doc(r#"{"name":"theirs","clientCode":"FIN2","trigger":{"key":"LZ_WA_AD_CHAT","params":{"productId":"p1"}}}"#),
            auto("mine", "p1", ""),
        ];
        assert!(holder(&me, "LZ_WA_AD_CHAT", "productId", "p1", &others, "FIN").is_none(), "paused, templates, other values, triggers, clients and itself do not count");
        let mut more = others.clone();
        more.push(auto("live", "p1", r#","paused":false"#));
        assert_eq!(holder(&me, "LZ_WA_AD_CHAT", "productId", "p1", &more, "FIN").and_then(|o| text(o, "name")), Some("live"));
        assert!(goes_live(&me));
        assert!(!goes_live(&auto("x", "p1", r#","paused":true"#)));
    }

    #[test]
    fn the_refusal_names_the_value_and_the_other_automation() {
        let rules = TriggerRules {
            one_live_per: Some("productId".into()),
            one_live_message: Some("{value} already has a live qualification automation: \"{automation}\". Pause it first, or pick another product.".into()),
            ..Default::default()
        };
        assert_eq!(
            refusal(&rules, "Disha Whitehill", &auto("a1", "p1", "")),
            "Disha Whitehill already has a live qualification automation: \"T a1\". Pause it first, or pick another product."
        );
        let plain = TriggerRules { one_live_per: Some("productId".into()), ..Default::default() };
        assert_eq!(refusal(&plain, "p1", &doc(r#"{"name":"a2"}"#)), "p1 already has a live automation that starts this way: \"a2\". Pause it first, or pick another.");
    }

    #[test]
    fn a_label_from_an_options_answer() {
        let out = serde_json::json!({"options": [{"label": "Skyline", "value": "p1"}, {"label": "Number", "value": 7}]});
        assert_eq!(label_of(&out, "p1").as_deref(), Some("Skyline"));
        assert_eq!(label_of(&out, "7").as_deref(), Some("Number"));
        assert_eq!(label_of(&out, "p9"), None);
        assert_eq!(label_of(&serde_json::json!([{"label": "A", "value": "a"}]), "a").as_deref(), Some("A"));
        assert_eq!(label_of(&serde_json::json!({}), "a"), None);
    }

    #[test]
    fn a_label_from_the_products_answer() {
        // LeadZumpV2.autoOptProducts as core-exec answers it for FIN2 (its output event's values):
        // a number id and a ULID id, both as strings.
        let out = serde_json::json!({"options": [
            {"label": "CityVille", "value": "420"},
            {"label": "LZ1900 No User Test", "value": "01M912GET9ERQBA45XZZJMRHMV"},
            {"label": "Old tower (inactive)", "value": "418"}
        ]});
        assert_eq!(label_of(&out, "420").as_deref(), Some("CityVille"));
        assert_eq!(label_of(&out, "01M912GET9ERQBA45XZZJMRHMV").as_deref(), Some("LZ1900 No User Test"));
        assert_eq!(label_of(&out, "418").as_deref(), Some("Old tower (inactive)"));
        assert_eq!(label_of(&serde_json::json!({"options": []}), "420"), None, "an anonymous run answers no choices");
        // The other shapes the editor's pickers read: name for the label, id for the value.
        assert_eq!(label_of(&serde_json::json!({"list": [{"name": "Skyline", "id": 7}]}), "7").as_deref(), Some("Skyline"));
    }

    /// An options function that answers as `autoOptProducts` does for a signed-in caller, or
    /// fails as it does for an anonymous one; it keeps the arguments it was called with.
    struct Products {
        refuse: bool,
        asked: std::sync::Mutex<Vec<kirun::Map<serde_json::Value>>>,
    }

    #[async_trait::async_trait]
    impl Triggers for Products {
        async fn run(&self, _: &str, _: &str, _: &str, _: &str, _: kirun::Map<serde_json::Value>) -> AppResult<()> {
            Ok(())
        }
        async fn call(&self, ns: &str, name: &str, _: &str, _: &str, args: kirun::Map<serde_json::Value>) -> AppResult<Option<serde_json::Value>> {
            assert_eq!((ns, name), ("LeadZumpV2", "autoOptProducts"));
            self.asked.lock().unwrap().push(args);
            if self.refuse {
                return Err(AppError::new(StatusCode::FORBIDDEN, "You can't run the function LeadZumpV2.autoOptProducts"));
            }
            Ok(Some(serde_json::json!({"options": [{"label": "Valmark CityVille", "value": "420"}]})))
        }
    }

    fn product_rules() -> TriggerRules {
        let def = doc(r#"{"automation":{"params":[{"name":"productId","label":"Product","type":"STRING","required":true,
            "options":{"namespace":"LeadZumpV2","name":"autoOptProducts"},"match":"productId"}],"oneLivePer":"productId"}}"#);
        trigger_rules(&def).expect("rules")
    }

    #[tokio::test]
    async fn the_value_is_named_by_its_options_function_asked_for_that_value() {
        let rules = product_rules();
        let ok = Products { refuse: false, asked: Default::default() };
        assert_eq!(value_label(Some(&ok), &rules, "productId", "420", "leadzumptwo", "FIN2").await.as_deref(), Some("Valmark CityVille"));
        assert_eq!(ok.asked.lock().unwrap()[0].get("values"), Some(&serde_json::json!(["420"])));
        // Refused (an anonymous run), the words fall back to the value.
        let refused = Products { refuse: true, asked: Default::default() };
        assert_eq!(value_label(Some(&refused), &rules, "productId", "420", "leadzumptwo", "FIN2").await, None);
        assert_eq!(value_label(None, &rules, "productId", "420", "leadzumptwo", "FIN2").await, None);
    }

    #[test]
    fn a_paused_automation_held_by_another_is_told_why_it_stays_paused() {
        assert_eq!(
            paused_words("Valmark CityVille", "QA 3074 first"),
            "Valmark CityVille already has a live automation that starts this way: \"QA 3074 first\". This one stays paused while that one is live."
        );
        assert_eq!(other_title(&auto("a1", "p1", "")), "T a1");
        assert_eq!(other_title(&doc(r#"{"name":"a2"}"#)), "a2");
    }
}
