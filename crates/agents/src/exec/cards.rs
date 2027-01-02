//! What a card says about a change: the words of the agent's definition and the real arguments,
//! never the script's own description of them.

use std::collections::HashMap;

use serde_json::{json, Map, Value};

use crate::definition::FunctionUse;

/// The longest value shown.
const SHOWN: usize = 400;

/// The value at `path` (`noteRequest.content`).
pub fn at<'a>(args: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    let mut parts = path.split('.');
    let mut here = args.get(parts.next()?)?;
    for p in parts {
        here = here.get(p)?;
    }
    Some(here)
}

fn text(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "Yes" } else { "No" }.to_string(),
        other => other.to_string(),
    };
    if s.chars().count() > SHOWN {
        return format!("{}... ({} characters)", s.chars().take(SHOWN).collect::<String>(), s.chars().count());
    }
    s
}

/// The arguments a person is shown. An argument the definition does not name is shown too, by its
/// own name: a card never hides part of a change.
/// `about`: the argument the card already names as its record. `names`: the looked up name of an argument that holds an id, by the argument's path.
pub fn details(f: &FunctionUse, args: &Map<String, Value>, about: Option<&str>, names: &HashMap<String, String>) -> Vec<Value> {
    let mut out: Vec<Value> = f
        .show
        .iter()
        .filter_map(|s| {
            let v = at(args, &s.arg).filter(|v| !v.is_null())?;
            if s.time && v.is_number() {
                return Some(json!({"label": s.label, "value": text(v), "time": true}));
            }
            let shown = match names.get(&s.arg) {
                Some(name) => name.clone(),
                None if !s.look.is_empty() => format!("{} (no such id)", text(v)),
                None => text(v),
            };
            Some(json!({"label": s.label, "value": shown}))
        })
        .collect();
    let named: Vec<&str> = f.show.iter().map(|s| s.arg.as_str()).chain(about).collect();
    for (path, v) in leaves(args) {
        if !named.iter().any(|n| path == *n || path.starts_with(&format!("{n}."))) {
            out.push(json!({"label": path, "value": text(v)}));
        }
    }
    out
}

fn leaves(args: &Map<String, Value>) -> Vec<(String, &Value)> {
    fn walk<'a>(at: String, v: &'a Value, out: &mut Vec<(String, &'a Value)>) {
        match v {
            Value::Object(o) if !o.is_empty() => o.iter().for_each(|(k, v)| walk(format!("{at}.{k}"), v, out)),
            Value::Null => {}
            _ => out.push((at, v)),
        }
    }
    let mut out = vec![];
    for (k, v) in args {
        walk(k.clone(), v, &mut out);
    }
    out
}

/// The `name` of the first object anywhere in `found` whose `id` is `id`.
pub fn named(found: &Value, id: &Value) -> Option<String> {
    match found {
        Value::Object(o) => {
            if o.get("id").is_some_and(|i| text(i) == text(id)) {
                if let Some(n) = o.get("name").and_then(Value::as_str) {
                    return Some(n.to_string());
                }
            }
            o.values().find_map(|v| named(v, id))
        }
        Value::Array(a) => a.iter().find_map(|v| named(v, id)),
        _ => None,
    }
}

/// The record's name out of its fields, such as "Asha Rao, 36".
pub fn name(found: &Value, fields: &[String]) -> Option<String> {
    let names: Vec<String> = match found {
        Value::Object(o) => fields.iter().filter_map(|f| at(o, f)).filter(|v| !v.is_null()).map(text).filter(|s| !s.is_empty()).collect(),
        _ => vec![],
    };
    Some(if names.is_empty() { "a record that could not be found".into() } else { names.join(", ") })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::definition::Shown;

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn a_card_hides_nothing() {
        let f = FunctionUse {
            show: vec![Shown { label: "Note".into(), arg: "noteRequest.content".into(), ..Default::default() }],
            ..Default::default()
        };
        let d = details(&f, &args(json!({"noteRequest": {"content": "Called", "ticketId": "36", "shareWith": "all"}, "x": null})), Some("noteRequest.ticketId"), &HashMap::new());
        assert_eq!(d, vec![json!({"label": "Note", "value": "Called"}), json!({"label": "noteRequest.shareWith", "value": "all"})]);
    }

    #[test]
    fn an_id_is_shown_by_its_name_and_a_time_is_marked() {
        let look = crate::definition::Look { call: "Crm.stages".into(), ..Default::default() };
        let f = FunctionUse {
            show: vec![
                Shown { label: "Stage".into(), arg: "stageId".into(), look: vec![look.clone()], ..Default::default() },
                Shown { label: "Status".into(), arg: "statusId".into(), look: vec![look], ..Default::default() },
                Shown { label: "Due".into(), arg: "due".into(), time: true, ..Default::default() },
            ],
            ..Default::default()
        };
        let tree = json!([{"parent": {"id": "31", "name": "Fresh"}, "child": [{"id": 32, "name": "Open"}]}]);
        assert_eq!(named(&tree, &json!("32")).unwrap(), "Open");
        assert!(named(&tree, &json!("99")).is_none());
        let names = HashMap::from([("stageId".to_string(), "Fresh".to_string())]);
        let d = details(&f, &args(json!({"stageId": "31", "statusId": "99", "due": 1798800000})), None, &names);
        assert_eq!(d[0], json!({"label": "Stage", "value": "Fresh"}));
        assert_eq!(d[1], json!({"label": "Status", "value": "99 (no such id)"}));
        assert_eq!(d[2], json!({"label": "Due", "value": "1798800000", "time": true}));
    }

    #[test]
    fn a_record_that_is_not_there_is_said_so() {
        assert_eq!(name(&json!({"name": "Asha Rao", "dealNumber": 36}), &["name".into(), "dealNumber".into()]).unwrap(), "Asha Rao, 36");
        assert!(name(&json!({}), &["name".into()]).unwrap().contains("could not be found"));
    }
}
