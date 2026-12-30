//! Configurations (Rust only, LZT-2828): named settings of an app, as an overridable core
//! object next to Storage and Function.
//!
//! ```json
//! { "name": "phoneRules", "appCode": "leadzumptwo", "clientCode": "SYSTEM",
//!   "description": "Who sees customer phone numbers and how they are hidden",
//!   "type": "privacyRules",
//!   "value": { "rules": { "customerPhone": { "mask": "middle", "chars": 6,
//!                                             "unmaskAuth": "Authorities.ROLE_CustomerPhone",
//!                                             "unmaskFunction": "App.phoneUnmask" } } } }
//! ```
//!
//! An app holds several, each named. The `type` is one of [`TYPES`] and says how the `value` is
//! checked ([`problems`]). A company's copy (an override) changes the value only; its value is
//! merged onto the app's key by key (`crate::docs::ConfigurationDoc`).
//!
//! The first type is `privacyRules`: a storage's privacy field may name a `rule` instead of (or
//! besides) giving its own mask. The rule is looked up in every `privacyRules` configuration of
//! the app as the reading client resolves it (its company's override winning), the field's own
//! settings winning over the rule's ([`apply_privacy_rules`]). A rule that no longer exists
//! masks the field fully for everyone (fail closed) and is logged.

use std::collections::BTreeSet;

use anyhow::Result;
use appdata::model::{MaskKind, PrivacyField, PrivacyFields};
use indexmap::IndexMap;
use mongodb::bson::doc;
use overridable::backend::Find;
use overridable::{JMap, JValue, Store};

use crate::docs::{ConfigurationDoc, CONFIGURATION_COLLECTION};

/// The `privacyRules` type: `{ "rules": { "<ruleName>": { mask, chars?, unmaskAuth?,
/// unmaskFunction? } } }`.
pub const PRIVACY_RULES: &str = "privacyRules";

/// The `analyticsFeatures` type: `{ "features": [ { key, name, area, actions?, pages? } ] }`.
/// Which page actions and pages make up each feature of the app, in the words people use for
/// it. AppBuilder's Analytics reads it and sends it with the `featureUsage` question; nothing
/// runs on it, and the app's visitors never get it.
pub const ANALYTICS_FEATURES: &str = "analyticsFeatures";

/// The types a configuration may have: a closed list, an unknown one is refused on save.
pub const TYPES: &[&str] = &[PRIVACY_RULES, ANALYTICS_FEATURES];

/// The cache the resolved privacy rules of an app are kept in, per client and surface:
/// `ConfigurationRules_<app>`, evicted on every configuration save of the app.
pub fn rules_cache_name(app: &str) -> String {
    format!("ConfigurationRules_{app}")
}

fn text<'a>(m: &'a JMap, k: &str) -> Option<&'a str> {
    match m.get(k) {
        Some(JValue::Str(s)) if !s.trim().is_empty() => Some(s.trim()),
        _ => None,
    }
}

/// Whether `name` may name a configuration or a rule: letters, digits, `_` and `-`.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// What is wrong with a configuration of `type_` holding `value`; empty when it holds.
pub fn problems(type_: Option<&str>, value: Option<&JValue>) -> Vec<String> {
    match type_.map(str::trim).filter(|t| !t.is_empty()) {
        None => vec![format!("type is missing; it must be one of {}", TYPES.join(", "))],
        Some(PRIVACY_RULES) => privacy_rules_problems(value),
        Some(ANALYTICS_FEATURES) => analytics_features_problems(value),
        Some(t) => vec![format!("{t} is not a configuration type; it must be one of {}", TYPES.join(", "))],
    }
}

/// A `privacyRules` value: an object holding `rules`, each rule named by letters, digits, `_`
/// or `-` and holding a `mask` and optionally `chars`, `unmaskAuth` and `unmaskFunction`,
/// checked as a privacy field's settings are.
pub fn privacy_rules_problems(value: Option<&JValue>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(JValue::Object(v)) = value else {
        return vec!["value must be an object holding rules".into()];
    };
    for k in v.keys().filter(|k| k.as_str() != "rules") {
        out.push(format!("value holds {k}; a privacyRules value holds only rules"));
    }
    let rules = match v.get("rules") {
        None | Some(JValue::Null) => return out,
        Some(JValue::Object(r)) => r,
        Some(_) => {
            out.push("rules must be an object of named rules".into());
            return out;
        }
    };
    for (name, rule) in rules {
        if !name_ok(name) {
            out.push(format!("{name:?} is not a rule name (letters, digits, _ and - only)"));
        }
        let Some(r) = rule.as_object() else {
            out.push(format!("{name}: a rule must be an object"));
            continue;
        };
        for k in r.keys().filter(|k| !["mask", "chars", "unmaskAuth", "unmaskFunction"].contains(&k.as_str())) {
            out.push(format!("{name}: {k} is not a rule setting (mask, chars, unmaskAuth, unmaskFunction)"));
        }
        if text(r, "mask").is_none() {
            out.push(format!("{name}: mask must be full, first, last or middle"));
            continue;
        }
        out.extend(crate::editor::storage::privacy_setting_problems(name, r));
    }
    out
}

/// An `analyticsFeatures` value: an object holding `features`, a list where each has a `key` of
/// its own, a `name` and an `area`, and names at least one action (`page.function`, or the start
/// of some with a `*` at the end) or page. An action may be in one feature only, as it is
/// counted once.
pub fn analytics_features_problems(value: Option<&JValue>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(JValue::Object(v)) = value else {
        return vec!["value must be an object holding features".into()];
    };
    for k in v.keys().filter(|k| k.as_str() != "features") {
        out.push(format!("value holds {k}; an analyticsFeatures value holds only features"));
    }
    let features = match v.get("features") {
        None | Some(JValue::Null) => return out,
        Some(JValue::Array(a)) => a,
        Some(_) => {
            out.push("features must be a list".into());
            return out;
        }
    };
    let mut keys = BTreeSet::new();
    let mut taken: IndexMap<&str, &str> = IndexMap::new();
    for (i, f) in features.iter().enumerate() {
        let Some(f) = f.as_object() else {
            out.push(format!("feature {}: must be an object", i + 1));
            continue;
        };
        let Some(key) = text(f, "key").filter(|k| name_ok(k)) else {
            out.push(format!("feature {}: key must be letters, digits, _ and - only", i + 1));
            continue;
        };
        if !keys.insert(key) {
            out.push(format!("{key}: the key is used twice"));
        }
        for k in f.keys().filter(|k| !["key", "name", "area", "actions", "pages"].contains(&k.as_str())) {
            out.push(format!("{key}: {k} is not a feature setting (key, name, area, actions, pages)"));
        }
        for k in ["name", "area"] {
            if text(f, k).is_none() {
                out.push(format!("{key}: {k} is missing"));
            }
        }
        let mut members = 0;
        for k in ["actions", "pages"] {
            match f.get(k) {
                None | Some(JValue::Null) => {}
                Some(JValue::Array(a)) => {
                    for one in a {
                        members += 1;
                        let one = one.as_str().unwrap_or_default();
                        let known = if k == "pages" { name_ok(one) } else { action_ok(one) };
                        if !known {
                            out.push(format!("{key}: {one:?} is not {}", if k == "pages" { "a page name" } else { "an action (page.function)" }));
                        } else if k == "actions" {
                            if let Some(other) = taken.insert(one, key) {
                                out.push(format!("{key}: {one} is already in {other}"));
                            }
                        }
                    }
                }
                Some(_) => out.push(format!("{key}: {k} must be a list")),
            }
        }
        if members == 0 {
            out.push(format!("{key}: name at least one action or page"));
        }
    }
    out
}

/// `page.function`, or `page.*` and `page.func*` for all that start so.
fn action_ok(action: &str) -> bool {
    let Some((page, function)) = action.split_once('.') else { return false };
    let function = function.strip_suffix('*').map_or(function, |start| if start.is_empty() { "x" } else { start });
    name_ok(page) && !function.is_empty() && !function.contains('*')
}

/// The rules of a `privacyRules` value, as privacy field settings (`field` is the rule's name).
pub fn rules_of(value: Option<&JValue>) -> IndexMap<String, PrivacyField> {
    let mut out = IndexMap::new();
    let Some(rules) = value.and_then(JValue::as_object).and_then(|v| v.get("rules")).and_then(JValue::as_object) else { return out };
    for (name, rule) in rules {
        let Some(r) = rule.as_object() else { continue };
        let chars = match r.get("chars") {
            Some(JValue::Int(n)) => Some(*n),
            Some(JValue::Float(x)) if x.fract() == 0.0 => Some(*x as i64),
            _ => None,
        };
        out.insert(
            name.clone(),
            PrivacyField {
                field: name.clone(),
                mask: text(r, "mask").and_then(MaskKind::from_name),
                chars,
                unmask_auth: text(r, "unmaskAuth").map(str::to_string),
                unmask_function: text(r, "unmaskFunction").map(str::to_string),
                rule: None,
            },
        );
    }
    out
}

/// The privacy rules an app's client sees: every rule of the app's `privacyRules`
/// configurations, each with the configuration it is in.
#[derive(Debug, Clone, Default)]
pub struct PrivacyRules {
    pub rules: IndexMap<String, (PrivacyField, String)>,
}

impl PrivacyRules {
    pub fn get(&self, name: &str) -> Option<&PrivacyField> {
        self.rules.get(name).map(|(r, _)| r)
    }

    /// Rules from the configurations given (resolved documents), in name order: a rule named in
    /// two configurations is the first's (a save refuses that).
    pub fn of(configurations: &[JMap]) -> PrivacyRules {
        let mut rules: IndexMap<String, (PrivacyField, String)> = IndexMap::new();
        for c in configurations.iter().filter(|c| text(c, "type") == Some(PRIVACY_RULES)) {
            let from = text(c, "name").unwrap_or_default().to_string();
            for (name, rule) in rules_of(c.get("value")) {
                rules.entry(name).or_insert_with(|| (rule, from.clone()));
            }
        }
        PrivacyRules { rules }
    }
}

/// Every configuration of `app` as `client` resolves it on the surface (through its chain,
/// its company's override merged on; a copy the client cannot see is never read), in name
/// order. The documents' names are read from every copy of the app; each is then read through
/// the definition cache.
pub async fn app_configurations(store: &Store, app: &str, url_client: &str, client: &str, draft: bool) -> Result<Vec<JMap>> {
    if app.trim().is_empty() {
        return Ok(Vec::new());
    }
    let rows = store.backend().find(CONFIGURATION_COLLECTION, Find::new(doc! {"appCode": app}).projection(doc! {"name": 1})).await?;
    let names: BTreeSet<String> = rows.iter().filter_map(|d| d.get_str("name").ok().map(str::to_string)).collect();
    let mut out = Vec::new();
    for name in names {
        if let Some(r) = store.read(&ConfigurationDoc, &name, app, url_client, client, draft).await? {
            out.push(r.entity.clone());
        }
    }
    Ok(out)
}

/// The privacy rules of `app` as `client` resolves them on the surface.
pub async fn privacy_rules(store: &Store, app: &str, url_client: &str, client: &str, draft: bool) -> Result<PrivacyRules> {
    Ok(PrivacyRules::of(&app_configurations(store, app, url_client, client, draft).await?))
}

/// The privacy fields that name a rule, given the rule's settings where the field leaves them
/// out. A rule that is not there masks the field fully for everyone (no `unmaskAuth`, no
/// `unmaskFunction`), and is logged. `None` for `rules` is rules that could not be read: every
/// field naming one is masked fully.
pub fn apply_privacy_rules(fields: &mut PrivacyFields, rules: Option<&PrivacyRules>, app: &str, storage: &str) {
    for f in fields.fields.iter_mut() {
        let Some(name) = f.rule.clone() else { continue };
        match rules.and_then(|r| r.get(&name)) {
            Some(r) => {
                f.mask = f.mask.or(r.mask);
                f.chars = f.chars.or(r.chars);
                if f.unmask_auth.is_none() {
                    f.unmask_auth = r.unmask_auth.clone();
                }
                if f.unmask_function.is_none() {
                    f.unmask_function = r.unmask_function.clone();
                }
            }
            None => {
                tracing::warn!(app, storage, field = f.field.as_str(), rule = name.as_str(), "privacy field names a rule that is not in the app's privacyRules configurations: masked fully");
                f.mask = Some(MaskKind::Full);
                f.chars = None;
                f.unmask_auth = None;
                f.unmask_function = None;
            }
        }
    }
}

/// Whether any privacy field names a rule.
pub fn names_rules(fields: &PrivacyFields) -> bool {
    fields.fields.iter().any(|f| f.rule.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use overridable::json::parse;

    fn obj(s: &str) -> JMap {
        match parse(s.as_bytes()).unwrap() {
            JValue::Object(m) => m,
            _ => panic!(),
        }
    }

    fn val(s: &str) -> JValue {
        parse(s.as_bytes()).unwrap()
    }

    #[test]
    fn the_types_are_a_closed_list() {
        assert_eq!(problems(None, None), vec!["type is missing; it must be one of privacyRules, analyticsFeatures".to_string()]);
        assert_eq!(problems(Some("colours"), Some(&val("{}"))), vec!["colours is not a configuration type; it must be one of privacyRules, analyticsFeatures".to_string()]);
        assert!(problems(Some("privacyRules"), Some(&val(r#"{"rules":{}}"#))).is_empty());
        assert!(problems(Some("privacyRules"), Some(&val(r#"{}"#))).is_empty());
    }

    #[test]
    fn analytics_features_are_checked() {
        let ok = r#"{"features":[
            {"key":"receipt","name":"Record a payment","area":"Money","actions":["caseView.saveRecord","caseView.txReceipt*"]},
            {"key":"updates","name":"Updates","area":"Customers","pages":["updates"],"actions":["updates.*"]}]}"#;
        assert_eq!(problems(Some("analyticsFeatures"), Some(&val(ok))), Vec::<String>::new());
        assert!(problems(Some("analyticsFeatures"), Some(&val("{}"))).is_empty());
        let p = |s: &str| analytics_features_problems(Some(&val(s)));
        assert_eq!(p("[]"), vec!["value must be an object holding features".to_string()]);
        assert_eq!(p(r#"{"features":{}}"#), vec!["features must be a list".to_string()]);
        assert_eq!(p(r#"{"rules":{}}"#).len(), 1);
        let one = |f: &str| p(&format!(r#"{{"features":[{f}]}}"#));
        assert_eq!(one(r#"{"key":"a b","name":"A","area":"X","pages":["p"]}"#), vec!["feature 1: key must be letters, digits, _ and - only".to_string()]);
        assert_eq!(one(r#"{"key":"a","area":"X","pages":["p"]}"#), vec!["a: name is missing".to_string()]);
        assert_eq!(one(r#"{"key":"a","name":"A","area":"X"}"#), vec!["a: name at least one action or page".to_string()]);
        assert_eq!(one(r#"{"key":"a","name":"A","area":"X","pages":["p"],"hide":true}"#).len(), 1);
        for bad in ["save", "*", "p.", ".save", "p.a*b", "*.save"] {
            assert_eq!(one(&format!(r#"{{"key":"a","name":"A","area":"X","actions":["{bad}"]}}"#)).len(), 1, "{bad}");
        }
        assert_eq!(
            p(r#"{"features":[{"key":"a","name":"A","area":"X","actions":["p.s"]},{"key":"a","name":"B","area":"X","actions":["p.s"]}]}"#),
            vec!["a: the key is used twice".to_string(), "a: p.s is already in a".to_string()]
        );
    }

    #[test]
    fn privacy_rules_are_checked_as_privacy_fields() {
        let ok = val(r#"{"rules":{"customerPhone":{"mask":"middle","chars":6,"unmaskAuth":"Authorities.ROLE_X","unmaskFunction":"App.phoneUnmask"},"email":{"mask":"FIRST"}}}"#);
        assert!(privacy_rules_problems(Some(&ok)).is_empty());
        let p = |s: &str| privacy_rules_problems(Some(&val(s)));
        assert_eq!(p("[]"), vec!["value must be an object holding rules".to_string()]);
        assert_eq!(privacy_rules_problems(None).len(), 1);
        assert_eq!(p(r#"{"rules":[]}"#), vec!["rules must be an object of named rules".to_string()]);
        assert_eq!(p(r#"{"rules":{},"extra":1}"#), vec!["value holds extra; a privacyRules value holds only rules".to_string()]);
        assert_eq!(p(r#"{"rules":{"a b":{"mask":"full"}}}"#), vec!["\"a b\" is not a rule name (letters, digits, _ and - only)".to_string()]);
        assert_eq!(p(r#"{"rules":{"r":"full"}}"#), vec!["r: a rule must be an object".to_string()]);
        assert_eq!(p(r#"{"rules":{"r":{"chars":2}}}"#), vec!["r: mask must be full, first, last or middle".to_string()]);
        assert_eq!(p(r#"{"rules":{"r":{"mask":"half"}}}"#), vec!["r: mask must be full, first, last or middle".to_string()]);
        assert_eq!(p(r#"{"rules":{"r":{"mask":"full","chars":0}}}"#), vec!["r: chars must be a whole number, 1 or more".to_string()]);
        assert_eq!(p(r#"{"rules":{"r":{"mask":"full","unmaskAuth":"Authorities.A and ("}}}"#).len(), 1);
        assert_eq!(p(r#"{"rules":{"r":{"mask":"full","unmaskFunction":"nodot"}}}"#), vec!["r: unmaskFunction must be Namespace.name".to_string()]);
        assert_eq!(p(r#"{"rules":{"r":{"mask":"full","field":"x","rule":"y"}}}"#).len(), 2);
    }

    #[test]
    fn rules_resolve_onto_fields_and_a_missing_one_fails_closed() {
        let configs = vec![
            obj(r#"{"name":"a","type":"privacyRules","value":{"rules":{"phone":{"mask":"middle","chars":6,"unmaskAuth":"Authorities.P","unmaskFunction":"A.f"}}}}"#),
            obj(r#"{"name":"b","type":"privacyRules","value":{"rules":{"phone":{"mask":"full"},"email":{"mask":"first","chars":3.0}}}}"#),
            obj(r#"{"name":"c","type":"other","value":{"rules":{"x":{"mask":"full"}}}}"#),
        ];
        let rules = PrivacyRules::of(&configs);
        assert_eq!(rules.rules.keys().collect::<Vec<_>>(), ["phone", "email"]);
        assert_eq!(rules.rules["phone"].1, "a", "the first configuration by name wins");
        assert_eq!(rules.get("email").unwrap().chars, Some(3));

        let field = |f: &str, rule: Option<&str>, mask: Option<MaskKind>| PrivacyField { field: f.into(), rule: rule.map(str::to_string), mask, ..Default::default() };
        let mut fields = PrivacyFields {
            fields: vec![
                field("phoneNumber", Some("phone"), None),
                field("altPhone", Some("phone"), Some(MaskKind::Last)),
                field("mail", Some("email"), None),
                field("gone", Some("removed"), Some(MaskKind::First)),
                field("own", None, Some(MaskKind::First)),
            ],
            real_value_functions: vec![],
        };
        fields.fields[3].unmask_auth = Some("Authorities.Z".into());
        assert!(names_rules(&fields));
        apply_privacy_rules(&mut fields, Some(&rules), "app", "deals");
        let f = &fields.fields;
        assert_eq!((f[0].mask, f[0].chars, f[0].unmask_auth.as_deref(), f[0].unmask_function.as_deref()), (Some(MaskKind::Middle), Some(6), Some("Authorities.P"), Some("A.f")));
        assert_eq!((f[1].mask, f[1].chars), (Some(MaskKind::Last), Some(6)), "the field's own mask wins");
        assert_eq!((f[2].mask, f[2].chars, f[2].unmask_auth.as_deref()), (Some(MaskKind::First), Some(3), None));
        assert_eq!((f[3].mask, f[3].unmask_auth.as_deref()), (Some(MaskKind::Full), None), "a missing rule masks fully, the field's own unmask gone");
        assert_eq!(f[4].mask, Some(MaskKind::First));

        // Rules that could not be read: every field naming one is masked fully.
        let mut fields = PrivacyFields { fields: vec![field("phoneNumber", Some("phone"), Some(MaskKind::Last))], real_value_functions: vec![] };
        apply_privacy_rules(&mut fields, None, "app", "deals");
        assert_eq!(fields.fields[0].mask, Some(MaskKind::Full));
    }

    #[test]
    fn names() {
        assert!(name_ok("customer_Phone-2") && !name_ok("") && !name_ok("a.b") && !name_ok("a b"));
        assert_eq!(rules_cache_name("lz"), "ConfigurationRules_lz");
    }
}
