//! The values and conditions of an automation, read against a run's context.
//!
//! The context is `{ trigger, steps, event, run }`: the trigger event's data, each step's
//! output by step key, the event a wait or an exit is looking at, and the run's own id and test
//! flag. A path is dotted (`trigger.dealId`, `steps.welcome.messageId`, `trigger.items.0.id`).
//!
//! A value is text with `{{path}}` in it. Text that is one `{{path}}` and nothing else gives the
//! value as it is (a number stays a number, an object an object); otherwise each `{{path}}` is
//! replaced by its text, and a missing one by nothing. These are not KIRun expressions: an
//! automation is drawn by people who are not developers, and a path is all the editor offers.
//!
//! A condition is `{ operator: AND | OR, conditions: [...], negate }` of leaves
//! `{ field, operator, value, toValue, negate }`, the grammar CXZump's `cxCondEval` reads.

use serde_json::{Map, Value};

/// The value at `path`, `None` when any part is missing.
pub fn lookup<'a>(ctx: &'a Value, path: &str) -> Option<&'a Value> {
    let mut at = ctx;
    for part in path.trim().split('.').filter(|p| !p.is_empty()) {
        at = match at {
            Value::Object(m) => m.get(part)?,
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(at)
}

/// A value as text: a string as it is, null as nothing, anything else as JSON.
pub fn text_of(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The path of text that is exactly one `{{path}}`.
fn whole_path(s: &str) -> Option<&str> {
    let inner = s.trim().strip_prefix("{{")?.strip_suffix("}}")?;
    (!inner.contains("{{") && !inner.contains("}}")).then(|| inner.trim())
}

/// `v` with every `{{path}}` in its texts filled from `ctx`, at any depth.
pub fn render(v: &Value, ctx: &Value) -> Value {
    match v {
        Value::String(s) => {
            if let Some(p) = whole_path(s) {
                return lookup(ctx, p).cloned().unwrap_or(Value::Null);
            }
            if !s.contains("{{") {
                return v.clone();
            }
            let mut out = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(open) = rest.find("{{") {
                let Some(close) = rest[open..].find("}}") else { break };
                out.push_str(&rest[..open]);
                let path = &rest[open + 2..open + close];
                out.push_str(&lookup(ctx, path.trim()).map(text_of).unwrap_or_default());
                rest = &rest[open + close + 2..];
            }
            out.push_str(rest);
            Value::String(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| render(x, ctx)).collect()),
        Value::Object(m) => Value::Object(m.iter().map(|(k, x)| (k.clone(), render(x, ctx))).collect()),
        other => other.clone(),
    }
}

/// Every value of a params map rendered.
pub fn render_map(params: &Map<String, Value>, ctx: &Value) -> Map<String, Value> {
    params.iter().map(|(k, v)| (k.clone(), render(v, ctx))).collect()
}

fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn is_blank(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        _ => false,
    }
}

fn truth(v: Option<&Value>) -> Option<bool> {
    match v? {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// Text that does not read as a number.
fn is_text(v: &Value) -> bool {
    matches!(v, Value::String(_)) && number(v).is_none()
}

fn is_date_only(v: &Value) -> bool {
    matches!(v, Value::String(s) if chrono::NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").is_ok())
}

const DAY_MS: i64 = 86_400_000;

/// Two values as points in time, when at least one is non-numeric text and both read as
/// [`instant`]s (LZT-2783): the editor saves a date as epoch seconds, while time fields ("Read at",
/// "Deal expires on") arrive as ISO text, a date-time without a zone being UTC. When either side is
/// a date alone, both are taken as their UTC day, so "is 2026-12-09" holds all day and "after
/// 2026-12-09" starts on the 10th. Two numbers are never times here; they compare as numbers.
fn times(a: &Value, b: &Value) -> Option<(i64, i64)> {
    if !is_text(a) && !is_text(b) {
        return None;
    }
    let (x, y) = (instant(a)?, instant(b)?);
    Some(if is_date_only(a) || is_date_only(b) { (x.div_euclid(DAY_MS), y.div_euclid(DAY_MS)) } else { (x, y) })
}

/// Ordering of two values: as numbers when both are, as times when one is a date text and both
/// read as times, else as texts.
fn compare(a: &Value, b: &Value) -> std::cmp::Ordering {
    match (number(a), number(b)) {
        (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
        _ => match times(a, b) {
            Some((x, y)) => x.cmp(&y),
            None => text_of(a).cmp(&text_of(b)),
        },
    }
}

fn equal(a: &Value, b: &Value) -> bool {
    match (number(a), number(b)) {
        (Some(x), Some(y)) => x == y,
        _ => match (times(a, b), truth(Some(a)), truth(Some(b))) {
            (Some((x, y)), _, _) => x == y,
            (None, Some(x), Some(y)) => x == y,
            _ => text_of(a) == text_of(b),
        },
    }
}

fn members(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        Value::String(s) => s.split(',').map(|p| Value::String(p.trim().to_string())).collect(),
        Value::Null => vec![],
        other => vec![other.clone()],
    }
}

/// A text pattern where `%` stands for any text (LZT-2783). Without a `%` the pattern is not a pattern:
/// "contains" keeps meaning contains and "is like" keeps meaning equal ignoring case.
fn wildcard(have: &str, pattern: &str) -> bool {
    let have = have.trim().to_lowercase();
    let parts: Vec<String> = pattern.trim().to_lowercase().split('%').map(str::to_string).collect();
    let (first, last) = (&parts[0], &parts[parts.len() - 1]);
    if !have.starts_with(first.as_str()) {
        return false;
    }
    let mut at = first.len();
    for part in &parts[1..parts.len() - 1] {
        match have[at..].find(part.as_str()) {
            Some(i) => at += i + part.len(),
            None => return false,
        }
    }
    have.len() >= at + last.len() && have[at..].ends_with(last.as_str())
}

fn leaf(c: &Map<String, Value>, ctx: &Value) -> bool {
    let field = c.get("field").and_then(Value::as_str).unwrap_or("");
    let actual = lookup(ctx, field);
    let value = c.get("value").map(|v| render(v, ctx)).unwrap_or(Value::Null);
    let op = c.get("operator").and_then(Value::as_str).unwrap_or("EQUALS").to_ascii_uppercase();
    let have = || actual.cloned().unwrap_or(Value::Null);
    let r = match op.as_str() {
        "EQUALS" => equal(&have(), &value),
        "NOT_EQUALS" => !equal(&have(), &value),
        "STRING_LOOSE_EQUAL" if text_of(&value).contains('%') => wildcard(&text_of(&have()), &text_of(&value)),
        "STRING_LOOSE_EQUAL" => text_of(&have()).trim().eq_ignore_ascii_case(text_of(&value).trim()),
        "GREATER_THAN" => !is_blank(actual) && compare(&have(), &value).is_gt(),
        "GREATER_THAN_EQUAL" => !is_blank(actual) && compare(&have(), &value).is_ge(),
        "LESS_THAN" => !is_blank(actual) && compare(&have(), &value).is_lt(),
        "LESS_THAN_EQUAL" => !is_blank(actual) && compare(&have(), &value).is_le(),
        "BETWEEN" => {
            let to = c.get("toValue").map(|v| render(v, ctx)).unwrap_or(Value::Null);
            !is_blank(actual) && compare(&have(), &value).is_ge() && compare(&have(), &to).is_le()
        }
        "IN" => members(&value).iter().any(|m| equal(&have(), m)),
        "LIKE" | "CONTAINS" if text_of(&value).contains('%') => wildcard(&text_of(&have()), &text_of(&value)),
        "LIKE" | "CONTAINS" => text_of(&have()).to_lowercase().contains(&text_of(&value).to_lowercase()),
        "IS_TRUE" => truth(actual) == Some(true),
        "IS_FALSE" => truth(actual) == Some(false),
        "IS_NULL" | "IS_EMPTY" => is_blank(actual),
        "IS_NOT_NULL" | "IS_NOT_EMPTY" => !is_blank(actual),
        _ => false,
    };
    r != c.get("negate").and_then(Value::as_bool).unwrap_or(false)
}

/// Whether `condition` holds. A missing condition, or a group with nothing in it, holds.
pub fn holds(condition: Option<&Value>, ctx: &Value) -> bool {
    let Some(Value::Object(c)) = condition else { return true };
    let negate = c.get("negate").and_then(Value::as_bool).unwrap_or(false);
    let Some(list) = c.get("conditions") else { return leaf(c, ctx) };
    let parts: Vec<&Value> = match list {
        Value::Array(a) => a.iter().collect(),
        _ => vec![],
    };
    let or = c.get("operator").and_then(Value::as_str).is_some_and(|o| o.eq_ignore_ascii_case("OR"));
    let r = if parts.is_empty() {
        true
    } else if or {
        parts.iter().any(|p| holds(Some(p), ctx))
    } else {
        parts.iter().all(|p| holds(Some(p), ctx))
    };
    r != negate
}

/// Most failing conditions an explanation lists.
const EXPLAIN_CAP: usize = 5;

/// What a value is, in words, for a person testing an automation.
fn shown(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a.iter().map(text_of).collect::<Vec<_>>().join(", "),
        Some(other) => other.to_string(),
    }
}

fn label_of(field: &str, labels: &dyn Fn(&str) -> Option<String>) -> String {
    if let Some(l) = labels(field).filter(|l| !l.trim().is_empty()) {
        return l;
    }
    let key = field.strip_prefix("trigger.").unwrap_or(field);
    if key.is_empty() { "The record".into() } else { key.to_string() }
}

/// The labels and the value names an explanation uses: `label(field)` is what a person calls the
/// field, `name(field, value)` what they call one of its values (a stage's name for its id).
pub struct Words<'a> {
    pub label: &'a dyn Fn(&str) -> Option<String>,
    pub name: &'a dyn Fn(&str, &str) -> Option<String>,
}

/// [`shown`] with each value as `words` names it (the value itself when it has no name). The
/// members of an IN list, and of an array, are named one by one.
fn shown_named(v: Option<&Value>, field: &str, list: bool, words: &Words) -> String {
    let named = |t: String| {
        if t.trim().is_empty() {
            return t;
        }
        (words.name)(field, t.trim()).filter(|n| !n.trim().is_empty()).unwrap_or(t)
    };
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::Array(a)) => a.iter().map(text_of).map(named).collect::<Vec<_>>().join(", "),
        Some(s @ Value::String(_)) if list => members(s).iter().map(text_of).map(named).collect::<Vec<_>>().join(", "),
        Some(other) => named(text_of(other)),
    }
}

fn leaf_failure(c: &Map<String, Value>, ctx: &Value, words: &Words) -> Value {
    let field = c.get("field").and_then(Value::as_str).unwrap_or("");
    let label = label_of(field, words.label);
    let actual_v = lookup(ctx, field);
    let expected_v = c.get("value").map(|v| render(v, ctx));
    let op = c.get("operator").and_then(Value::as_str).unwrap_or("EQUALS").to_ascii_uppercase();
    let negate = c.get("negate").and_then(Value::as_bool).unwrap_or(false);
    // The raw values decide the id-or-name hint below; a person reads the named ones (LZT-2903).
    let (raw_actual, raw_expected) = (shown(actual_v), shown(expected_v.as_ref()));
    let actual = shown_named(actual_v, field, false, words);
    let mut expected = shown_named(expected_v.as_ref(), field, op == "IN", words);
    if op == "BETWEEN" {
        expected = format!("{} to {}", expected, shown(c.get("toValue").map(|v| render(v, ctx)).as_ref()));
    }
    let wants = match (op.as_str(), negate) {
        ("EQUALS", false) | ("NOT_EQUALS", true) => format!("{label} = \"{expected}\""),
        ("NOT_EQUALS", false) | ("EQUALS", true) => format!("{label} not = \"{expected}\""),
        ("STRING_LOOSE_EQUAL", false) => format!("{label} = \"{expected}\" (ignoring case)"),
        ("IN", false) => format!("{label} to be one of [{expected}]"),
        ("IN", true) => format!("{label} not to be one of [{expected}]"),
        ("LIKE" | "CONTAINS", false) => format!("{label} to contain \"{expected}\""),
        ("LIKE" | "CONTAINS", true) => format!("{label} not to contain \"{expected}\""),
        ("GREATER_THAN", false) => format!("{label} > {expected}"),
        ("GREATER_THAN_EQUAL", false) => format!("{label} >= {expected}"),
        ("LESS_THAN", false) => format!("{label} < {expected}"),
        ("LESS_THAN_EQUAL", false) => format!("{label} <= {expected}"),
        ("BETWEEN", false) => format!("{label} between {expected}"),
        ("IS_EMPTY" | "IS_NULL", false) | ("IS_NOT_EMPTY" | "IS_NOT_NULL", true) => format!("{label} to be empty"),
        ("IS_NOT_EMPTY" | "IS_NOT_NULL", false) | ("IS_EMPTY" | "IS_NULL", true) => format!("{label} to be filled"),
        ("IS_TRUE", false) | ("IS_FALSE", true) => format!("{label} to be true"),
        ("IS_FALSE", false) | ("IS_TRUE", true) => format!("{label} to be false"),
        (o, _) => format!("{label} {} {o} \"{expected}\"", if negate { "NOT" } else { "" }),
    };
    let is = if actual.is_empty() { format!("{label} is empty") } else { format!("{label} is \"{actual}\"") };
    let mut sentence = format!("{is}, but the filter wants {wants}.");
    // A name where the filter holds an id: the usual way a test and a real event disagree.
    let numeric = |t: &str| !t.is_empty() && t.trim().parse::<f64>().is_ok();
    if matches!(op.as_str(), "EQUALS" | "IN") && !negate && numeric(&raw_expected.replace(',', "")) && !raw_actual.is_empty() && !numeric(&raw_actual) {
        sentence.push_str(" The filter compares an id here and the test sent a name.");
    }
    serde_json::json!({
        "field": field, "label": label, "operator": if negate { format!("NOT {op}") } else { op },
        "expected": expected, "actual": actual, "detail": sentence,
    })
}

fn collect_failures(condition: &Value, ctx: &Value, words: &Words, out: &mut Vec<Value>) {
    if holds(Some(condition), ctx) {
        return;
    }
    let Value::Object(c) = condition else { return };
    let negate = c.get("negate").and_then(Value::as_bool).unwrap_or(false);
    match c.get("conditions") {
        None => out.push(leaf_failure(c, ctx, words)),
        Some(Value::Array(parts)) => {
            if negate {
                out.push(serde_json::json!({
                    "field": "", "label": "", "operator": "NOT", "expected": "", "actual": "",
                    "detail": "A group of conditions that must NOT all hold does hold for this record.",
                }));
                return;
            }
            for p in parts {
                collect_failures(p, ctx, words, out);
            }
        }
        Some(_) => {}
    }
}

/// Why `condition` does not hold, in plain words: `{ failed: [{ field, label, operator,
/// expected, actual }], detail }`. `None` when it holds. For an AND group every failing
/// condition is listed (at most five); for an OR group, every option, since none matched.
/// It reads the same rules `holds` does and never decides anything. Values are shown as they are.
pub fn explain_filter(condition: Option<&Value>, ctx: &Value, labels: &dyn Fn(&str) -> Option<String>) -> Option<Value> {
    explain_filter_in(condition, ctx, &Words { label: labels, name: &|_, _| None })
}

/// [`explain_filter`] in `words`: a value with a name (a stage's id, say) is shown by its name.
pub fn explain_filter_in(condition: Option<&Value>, ctx: &Value, words: &Words) -> Option<Value> {
    let cond = condition?;
    if holds(Some(cond), ctx) {
        return None;
    }
    let mut all = Vec::new();
    collect_failures(cond, ctx, words, &mut all);
    let total = all.len();
    let or = matches!(cond, Value::Object(c) if c.get("conditions").is_some()
        && c.get("operator").and_then(Value::as_str).is_some_and(|o| o.eq_ignore_ascii_case("OR"))
        && !c.get("negate").and_then(Value::as_bool).unwrap_or(false));
    all.truncate(EXPLAIN_CAP);
    let mut lines: Vec<String> = all.iter().filter_map(|f| f.get("detail").and_then(Value::as_str).map(str::to_string)).collect();
    if total > EXPLAIN_CAP {
        lines.push(format!("And {} more.", total - EXPLAIN_CAP));
    }
    let detail = if or && total > 1 {
        format!("None of the filter's options matched. {}", lines.join(" "))
    } else {
        lines.join(" ")
    };
    let failed: Vec<Value> = all
        .into_iter()
        .map(|mut f| {
            if let Value::Object(m) = &mut f {
                m.remove("detail");
            }
            f
        })
        .collect();
    Some(serde_json::json!({ "failed": failed, "detail": detail }))
}

/// A point in time as epoch milliseconds: a number (milliseconds, or seconds when it is small
/// enough to be), or an ISO-8601 date-time or date (a date is its midnight in UTC).
pub fn instant(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => {
            let x = n.as_f64()?;
            Some(if x.abs() < 100_000_000_000.0 { (x * 1000.0) as i64 } else { x as i64 })
        }
        Value::String(s) => {
            let s = s.trim();
            if let Ok(t) = chrono::DateTime::parse_from_rfc3339(s) {
                return Some(t.timestamp_millis());
            }
            if let Ok(t) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f") {
                return Some(t.and_utc().timestamp_millis());
            }
            if let Ok(d) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
                return Some(d.and_hms_opt(0, 0, 0)?.and_utc().timestamp_millis());
            }
            s.parse::<f64>().ok().and_then(|x| instant(&serde_json::json!(x)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ctx() -> Value {
        json!({
            "trigger": {"dealId": 42, "name": "Asha", "stage": "New", "tags": ["hot", "web"], "amount": "1500"},
            "steps": {"welcome": {"messageId": "wamid.1"}, "hold": {"happened": true, "event": {"status": "read"}}},
            "run": {"test": false}
        })
    }

    #[test]
    fn paths_and_texts() {
        let c = ctx();
        assert_eq!(lookup(&c, "trigger.tags.1"), Some(&json!("web")));
        assert_eq!(lookup(&c, "trigger.nothing"), None);
        assert_eq!(render(&json!("{{trigger.dealId}}"), &c), json!(42));
        assert_eq!(render(&json!(" {{ trigger.dealId }} "), &c), json!(42));
        assert_eq!(render(&json!("Hi {{trigger.name}}, deal {{trigger.dealId}}{{trigger.missing}}!"), &c), json!("Hi Asha, deal 42!"));
        assert_eq!(render(&json!({"to": ["{{trigger.name}}"], "n": 3}), &c), json!({"to": ["Asha"], "n": 3}));
        assert_eq!(render(&json!("{{trigger.missing}}"), &c), Value::Null);
        assert_eq!(render(&json!("open {{ never closed"), &c), json!("open {{ never closed"));
    }

    #[test]
    fn conditions() {
        let c = ctx();
        let h = |v: Value| holds(Some(&v), &c);
        assert!(holds(None, &c));
        assert!(h(json!({"operator": "AND", "conditions": []})));
        assert!(h(json!({"field": "steps.hold.event.status", "operator": "EQUALS", "value": "read"})));
        assert!(h(json!({"field": "trigger.amount", "operator": "GREATER_THAN", "value": 999})));
        assert!(!h(json!({"field": "trigger.amount", "operator": "GREATER_THAN", "value": "15000"})));
        assert!(h(json!({"field": "trigger.dealId", "operator": "EQUALS", "value": "42"})));
        assert!(h(json!({"field": "trigger.stage", "operator": "IN", "value": "Won, New"})));
        assert!(h(json!({"field": "trigger.amount", "operator": "BETWEEN", "value": 1000, "toValue": 2000})));
        assert!(h(json!({"field": "trigger.name", "operator": "LIKE", "value": "ASH"})));
        // LZT-2783: `%` makes "contains" and "is like" a pattern; without it they behave as before.
        let name = lookup(&c, "trigger.name").map(text_of).unwrap_or_default().to_lowercase();
        let (head, tail) = (&name[..2], &name[name.len() - 2..]);
        assert!(h(json!({"field": "trigger.name", "operator": "LIKE", "value": format!("{head}%{tail}")})));
        assert!(h(json!({"field": "trigger.name", "operator": "STRING_LOOSE_EQUAL", "value": format!("{head}%")})));
        assert!(h(json!({"field": "trigger.name", "operator": "STRING_LOOSE_EQUAL", "value": "%"})));
        assert!(!h(json!({"field": "trigger.name", "operator": "STRING_LOOSE_EQUAL", "value": format!("%{head}x%")})));
        assert!(!h(json!({"field": "trigger.name", "operator": "LIKE", "value": format!("zz%{tail}")})));
        assert!(h(json!({"field": "trigger.name", "operator": "STRING_LOOSE_EQUAL", "value": name.to_uppercase()})));
        assert!(h(json!({"field": "steps.hold.happened", "operator": "IS_TRUE"})));
        assert!(h(json!({"field": "trigger.missing", "operator": "IS_NULL"})));
        assert!(!h(json!({"field": "trigger.missing", "operator": "LESS_THAN", "value": 5})), "a missing value is never less");
        assert!(h(json!({"field": "trigger.name", "operator": "EQUALS", "value": "{{trigger.name}}"})));
        assert!(h(json!({"operator": "OR", "conditions": [
            {"field": "trigger.stage", "operator": "EQUALS", "value": "Won"},
            {"field": "trigger.stage", "operator": "EQUALS", "value": "Won", "negate": true}
        ]})));
        assert!(!h(json!({"operator": "AND", "negate": true, "conditions": [{"field": "trigger.dealId", "operator": "IS_NOT_NULL"}]})));
        assert!(!h(json!({"field": "trigger.dealId", "operator": "NO_SUCH"})));

        // LZT-2783: a time field is ISO text (no zone = UTC), the editor's value is epoch seconds.
        let t = json!({"trigger": {"readAt": "2026-12-09T12:10:00", "expiresOn": "2026-12-09", "n": 1_796_818_200_i64, "amount": "1500", "name": "Asha"}});
        let ht = |v: Value| holds(Some(&v), &t);
        let noon: i64 = 1_796_818_200; // 2026-12-09T12:10:00Z
        let day: i64 = 1_796_774_400; // 2026-12-09T00:00:00Z
        let leaf = |f: &str, op: &str, v: Value| json!({"field": f, "operator": op, "value": v});
        // after, before
        assert!(ht(leaf("trigger.readAt", "GREATER_THAN", json!(noon - 60))));
        assert!(!ht(leaf("trigger.readAt", "GREATER_THAN", json!(noon + 60))));
        assert!(ht(leaf("trigger.readAt", "LESS_THAN", json!(noon + 60))), "text order would say \"2026...\" > \"1796...\"");
        assert!(ht(leaf("trigger.readAt", "LESS_THAN", json!((noon + 60).to_string()))), "epoch seconds as numeric text");
        assert!(!ht(leaf("trigger.readAt", "LESS_THAN", json!(noon - 60))));
        assert!(ht(leaf("trigger.readAt", "GREATER_THAN_EQUAL", json!(noon))));
        assert!(ht(leaf("trigger.readAt", "LESS_THAN_EQUAL", json!(noon))));
        // between
        assert!(ht(json!({"field": "trigger.readAt", "operator": "BETWEEN", "value": noon - 3600, "toValue": noon + 3600})));
        assert!(ht(json!({"field": "trigger.readAt", "operator": "BETWEEN", "value": (noon - 3600).to_string(), "toValue": (noon + 3600).to_string()})));
        assert!(!ht(json!({"field": "trigger.readAt", "operator": "BETWEEN", "value": noon + 60, "toValue": noon + 3600})));
        // is, is not, one of; epoch milliseconds too
        assert!(ht(leaf("trigger.readAt", "EQUALS", json!(noon))));
        assert!(ht(leaf("trigger.readAt", "EQUALS", json!(noon * 1000))));
        assert!(!ht(leaf("trigger.readAt", "EQUALS", json!(noon + 1))));
        assert!(ht(leaf("trigger.readAt", "NOT_EQUALS", json!(noon + 1))));
        assert!(ht(leaf("trigger.readAt", "IN", json!(format!("1, {noon}")))));
        assert!(ht(leaf("trigger.readAt", "EQUALS", json!("2026-12-09T17:40:00+05:30"))));
        // a date alone compares by UTC day, on either side
        assert!(ht(leaf("trigger.expiresOn", "EQUALS", json!(noon))));
        assert!(ht(leaf("trigger.expiresOn", "EQUALS", json!(day))));
        assert!(!ht(leaf("trigger.expiresOn", "EQUALS", json!(day - 1))));
        assert!(ht(leaf("trigger.expiresOn", "GREATER_THAN", json!(day - 1))));
        assert!(!ht(leaf("trigger.expiresOn", "GREATER_THAN", json!(noon))), "after the 9th starts on the 10th");
        assert!(ht(leaf("trigger.expiresOn", "LESS_THAN", json!(day + 86_400))));
        assert!(ht(json!({"field": "trigger.expiresOn", "operator": "BETWEEN", "value": day - 8 * 86_400, "toValue": noon})));
        assert!(ht(leaf("trigger.readAt", "EQUALS", json!("2026-12-09"))));
        assert!(ht(leaf("trigger.readAt", "GREATER_THAN", json!("2026-12-08"))));
        assert!(!ht(leaf("trigger.readAt", "LESS_THAN", json!("2026-12-09"))));
        // numbers stay numbers, texts stay texts
        assert!(ht(leaf("trigger.n", "EQUALS", json!(noon.to_string()))));
        assert!(!ht(leaf("trigger.n", "EQUALS", json!(noon * 1000))), "two numbers are never read as times");
        assert!(ht(leaf("trigger.amount", "GREATER_THAN", json!(999))));
        assert!(ht(leaf("trigger.amount", "EQUALS", json!(1500))));
        assert!(ht(leaf("trigger.amount", "LESS_THAN", json!("2000"))));
        assert!(ht(leaf("trigger.name", "GREATER_THAN", json!("Aaron"))));
        assert!(ht(leaf("trigger.name", "LESS_THAN", json!("Bob"))));
        assert!(!ht(leaf("trigger.name", "EQUALS", json!("asha"))));
        assert!(!ht(leaf("trigger.name", "LESS_THAN", json!(5))));
    }


    #[test]
    fn explains_a_filter_that_does_not_hold() {
        let c = json!({"trigger": {"stage": "Fresh", "stageNum": 66, "status": "", "product": "P1"}});
        let none = |_: &str| None;
        let lab = |f: &str| (f == "trigger.stage").then(|| "Stage".to_string());
        let eq = |f: &str, v: Value| json!({"field": f, "operator": "EQUALS", "value": v});

        assert!(explain_filter(Some(&json!({"operator": "AND", "conditions": [eq("trigger.stage", json!("Fresh"))]})), &c, &none).is_none());
        assert!(explain_filter(None, &c, &none).is_none());

        // AND with one failing condition: the name where an id is wanted
        let f = json!({"operator": "AND", "conditions": [eq("trigger.stage", json!("66")), eq("trigger.product", json!("P1"))]});
        let e = explain_filter(Some(&f), &c, &lab).unwrap();
        assert_eq!(e["failed"].as_array().unwrap().len(), 1);
        assert_eq!(e["failed"][0]["label"], "Stage");
        assert_eq!(e["failed"][0]["expected"], "66");
        assert_eq!(e["failed"][0]["actual"], "Fresh");
        assert!(e["detail"].as_str().unwrap().starts_with("Stage is \"Fresh\", but the filter wants Stage = \"66\"."));
        assert!(e["detail"].as_str().unwrap().contains("an id"));

        // AND with several failing; the field key stands in for a missing label
        let f = json!({"operator": "AND", "conditions": [eq("trigger.stage", json!("66")), eq("trigger.product", json!("P2")), eq("trigger.stageNum", json!(66))]});
        let e = explain_filter(Some(&f), &c, &none).unwrap();
        assert_eq!(e["failed"].as_array().unwrap().len(), 2);
        assert_eq!(e["failed"][1]["label"], "product");

        // OR, none matched
        let f = json!({"operator": "OR", "conditions": [eq("trigger.stage", json!("66")), eq("trigger.stage", json!("67"))]});
        let e = explain_filter(Some(&f), &c, &lab).unwrap();
        assert_eq!(e["failed"].as_array().unwrap().len(), 2);
        assert!(e["detail"].as_str().unwrap().starts_with("None of the filter's options matched."));

        // empty and missing actuals
        let e = explain_filter(Some(&eq("trigger.status", json!("3"))), &c, &none).unwrap();
        assert_eq!(e["failed"][0]["actual"], "");
        assert!(e["detail"].as_str().unwrap().starts_with("status is empty, but"));
        let e = explain_filter(Some(&eq("trigger.nothing", json!("3"))), &c, &none).unwrap();
        assert_eq!(e["failed"][0]["actual"], "");

        // '66' and 66 are equal in `holds` (both read as numbers)
        assert!(holds(Some(&eq("trigger.stageNum", json!("66"))), &c));
        assert!(explain_filter(Some(&eq("trigger.stageNum", json!("66"))), &c, &none).is_none());
        let e = explain_filter(Some(&eq("trigger.stageNum", json!("67"))), &c, &none).unwrap();
        assert_eq!(e["failed"][0]["actual"], "66");
        assert!(!e["detail"].as_str().unwrap().contains("an id"));

        // IN
        let f = json!({"field": "trigger.stage", "operator": "IN", "value": "66, 67"});
        let e = explain_filter(Some(&f), &c, &lab).unwrap();
        assert_eq!(e["failed"][0]["operator"], "IN");
        assert!(e["detail"].as_str().unwrap().contains("one of [66, 67]"));

        // capped at five
        let many: Vec<Value> = (0..8).map(|i| eq(&format!("trigger.f{i}"), json!("x"))).collect();
        let e = explain_filter(Some(&json!({"operator": "AND", "conditions": many})), &c, &none).unwrap();
        assert_eq!(e["failed"].as_array().unwrap().len(), 5);
        assert!(e["detail"].as_str().unwrap().ends_with("And 3 more."));
    }

    #[test]
    fn names_values_where_it_can() {
        // LZT-2903: the test form and the filter both hold ids; the tester reads names.
        let c = json!({"trigger": {"stage": "3154", "status": "", "tags": ["7", "9"]}});
        let label = |f: &str| match f {
            "trigger.stage" => Some("Stage".to_string()),
            "trigger.productId" => Some("Product".to_string()),
            _ => None,
        };
        let name = |f: &str, v: &str| match (f, v) {
            ("trigger.stage", "3154") => Some("Fresh".to_string()),
            ("trigger.stage", "3168") => Some("Visit".to_string()),
            ("trigger.productId", "427") => Some("Subha Belgravia".to_string()),
            ("trigger.tags", "7") => Some("Hot".to_string()),
            _ => None,
        };
        let words = Words { label: &label, name: &name };
        let eq = |f: &str, v: Value| json!({"field": f, "operator": "EQUALS", "value": v});

        let f = json!({"operator": "AND", "conditions": [eq("trigger.productId", json!("427")), eq("trigger.stage", json!("3168"))]});
        let e = explain_filter_in(Some(&f), &c, &words).unwrap();
        assert_eq!(
            e["detail"],
            "Product is empty, but the filter wants Product = \"Subha Belgravia\". Stage is \"Fresh\", but the filter wants Stage = \"Visit\"."
        );
        assert_eq!(e["failed"][1]["expected"], "Visit");
        assert_eq!(e["failed"][1]["actual"], "Fresh");

        // a value without a name stays as it is; IN lists and arrays are named member by member
        let e = explain_filter_in(Some(&eq("trigger.stage", json!("4000"))), &c, &words).unwrap();
        assert!(e["detail"].as_str().unwrap().ends_with("Stage = \"4000\"."));
        let e = explain_filter_in(Some(&json!({"field": "trigger.stage", "operator": "IN", "value": "3168, 4000"})), &c, &words).unwrap();
        assert!(e["detail"].as_str().unwrap().contains("one of [Visit, 4000]"));
        let e = explain_filter_in(Some(&json!({"field": "trigger.tags", "operator": "CONTAINS", "value": "x"})), &c, &words).unwrap();
        assert_eq!(e["failed"][0]["actual"], "Hot, 9");

        // the id-or-name hint reads the raw values, not the names
        let e = explain_filter_in(Some(&eq("trigger.stage", json!("3168"))), &c, &words).unwrap();
        assert!(!e["detail"].as_str().unwrap().contains("an id"));
    }

    #[test]
    fn instants() {
        assert_eq!(instant(&json!(1_700_000_000)), Some(1_700_000_000_000));
        assert_eq!(instant(&json!(1_700_000_000_123_i64)), Some(1_700_000_000_123));
        assert_eq!(instant(&json!("2026-11-21T10:00:00Z")), Some(1_795_255_200_000));
        assert_eq!(instant(&json!("2026-11-21T15:30:00+05:30")), Some(1_795_255_200_000));
        assert_eq!(instant(&json!("2026-11-21")), Some(1_795_219_200_000));
        assert_eq!(instant(&json!("2026-12-09T12:10:00")), Some(1_796_818_200_000), "no zone is UTC");
        assert_eq!(instant(&json!("1796818200")), Some(1_796_818_200_000));
        assert_eq!(instant(&json!("someday")), None);
        assert_eq!(instant(&Value::Null), None);
    }
}
