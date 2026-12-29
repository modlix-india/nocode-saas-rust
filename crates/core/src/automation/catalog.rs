//! What an automation can start on and what it can do, in an app: the catalog the editor and
//! the AI agent draw from.
//!
//! An app declares, and writes no engine code:
//!
//! - a **trigger** with an `automation` block on an EventDefinition. The trigger's key is the
//!   event's name. A storage event (`Storage.<name>.Create`, ...) needs an EventDefinition of
//!   that name to be raised at all, so a storage trigger is declared the same way.
//! - an **action** with an `automation` block on a server function. The action's key is the
//!   function's `namespace.name`. Any server function can be one.
//!
//! The block (every part optional):
//!
//! ```text
//! title, sentence, description, category
//! trigger only: subject ("deal"), subjectPath ("dealId"), fields [ { name, label, type, options } ],
//!               params [ { name, label, type, required, options, match } ], oneLivePer, oneLiveMessage, runEvent,
//!               finishAfter, stopWhen [ { event, outcome, words, by, filter } ], holds { flag, match, messaging, drop,
//!               fresh, waiting, safety }
//! action only:  params [ { name, label, type, required, options, variables, keys, keysFrom } ],
//!               outputs [ { name, label, type } ], idempotent, ask
//! ```
//!
//! A trigger's `params` (LZT-3074) are settings the automation keeps in `trigger.params`, picked
//! like an action's params. A param with `match` (a path in the event's data, `productId`) narrows
//! the trigger: a run starts only when the event's value there is the one picked, and never when a
//! `required` param is not picked. `oneLivePer` names a param of which only one live (published, not
//! paused) automation on this trigger may hold each value; publishing or resuming another is refused
//! with `oneLiveMessage` (`{value}` is the picked value's label, `{automation}` the other one's name).
//! `runEvent` is an event the engine raises when a run of an automation on this trigger starts and
//! when it ends ([`crate::automation::engine`]). An app whose blocks say none of these runs as before.
//!
//! The ad chat's trigger says more (each only for a block that declares it): `finishAfter` (LZT-3078),
//! how long a run may wait for answers before it ends as "No answer" (an automation's own
//! `trigger.finishAfter` wins); `stopWhen` (LZT-3081), events that stop every run of the trigger with
//! an outcome ("Taken over by {userName}"); `holds` (LZT-3080, [`HoldRule`]), other automations that
//! message the same person wait while its run goes on.
//!
//! An action with an `ask` block (LZT-3075) is one an "Ask a question" step (`ASK`) runs:
//! `{ event, question, row, label, text, at, asked, answered, rows, rowsFrom }` names the reply
//! event and where it carries the question's id, the button's index and words, the typed text and
//! its time; the output field naming the question (`asked`); the event raised on each answer
//! (`answered`); and the options function (`rows`, called with `{<rowsFrom>: value}`) that gives the
//! question's rows. The editor copies the block (without `rows`, `rowsFrom`) into the step's `reply`.
//! A param's `keys` (with `keysFrom`) names the options function whose values are the keys of an
//! OBJECT param, one box each (a WhatsApp template's variables, LZT-3079).
//!
//! An action without `params` takes its function's parameters, labelled by name. `options`
//! names a server function (`{namespace, name}`) the editor calls itself for a picker's choices.
//!
//! Built-in actions ([`built_in`]) are the engine's own, so a site app with no functions of its
//! own can still send an email or a notification, or call a webhook. Their keys start with
//! `core:`. A built-in param may carry `choices` (`[{label, value}]`), a fixed list the editor
//! offers as it is (the app's notifications, say).

use overridable::pojo::{map_field, str_field};
use overridable::{JMap, JValue};

/// The prefix of a built-in action's key; a function's `namespace.name` never has a colon.
pub const BUILT_IN_PREFIX: &str = "core:";
pub const SEND_EMAIL: &str = "core:sendEmail";
pub const POST_WEBHOOK: &str = "core:postWebhook";
pub const RAISE_EVENT: &str = "core:raiseEvent";
pub const SEND_NOTIFICATION: &str = "core:sendNotification";
/// Starts another of the client's automations on the same record (LZT-2908). The engine runs
/// it itself ([`crate::automation::engine`]), since it starts a run.
pub const START_AUTOMATION: &str = "core:startAutomation";
/// Its one param: the automation's name.
pub const START_TARGET: &str = "automation";

/// The block's field on an EventDefinition and on a function.
pub const BLOCK: &str = "automation";
/// A storage trigger's subject: the entry's id, as core raises the storage event.
pub const STORAGE_SUBJECT_PATH: &str = "dataObject._id";

fn s(v: &str) -> JValue {
    JValue::Str(v.to_string())
}

fn obj(pairs: &[(&str, JValue)]) -> JValue {
    JValue::Object(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

fn param(name: &str, label: &str, ty: &str, required: bool) -> JValue {
    obj(&[("name", s(name)), ("label", s(label)), ("type", s(ty)), ("required", JValue::Bool(required)), ("variables", JValue::Bool(true))])
}

/// `param` with a fixed list to pick from, and no variables.
fn choice_param(name: &str, label: &str, ty: &str, required: bool, choices: Vec<JValue>) -> JValue {
    let mut p = param(name, label, ty, required);
    if let JValue::Object(m) = &mut p {
        m.insert("variables".into(), JValue::Bool(false));
        m.insert("choices".into(), JValue::Array(choices));
    }
    p
}

/// The app's notifications as choices: `{label, value}`, the value being the name.
pub fn notification_choices(notifications: &[JMap]) -> Vec<JValue> {
    let mut out: Vec<(String, JValue)> = notifications
        .iter()
        .filter_map(|n| {
            let name = text(n, "name")?;
            let label = text(n, "title").or_else(|| text(n, "description")).unwrap_or(name);
            Some((label.to_lowercase(), obj(&[("label", s(label)), ("value", s(name))])))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.1 == b.1);
    out.into_iter().map(|(_, v)| v).collect()
}

/// The engine's own actions. `notifications` are the app's, offered by "Send a notification".
pub fn built_in(notifications: &[JMap]) -> Vec<JValue> {
    let action = |key: &str, title: &str, sentence: &str, params: Vec<JValue>, outputs: Vec<JValue>| {
        obj(&[
            ("key", s(key)),
            ("title", s(title)),
            ("sentence", s(sentence)),
            ("builtIn", JValue::Bool(true)),
            ("category", s("General")),
            ("params", JValue::Array(params)),
            ("outputs", JValue::Array(outputs)),
            ("idempotent", JValue::Bool(false)),
        ])
    };
    vec![
        action(
            SEND_EMAIL,
            "Send an email",
            "send the email {template} to {to}",
            vec![
                param("to", "To", "STRING", true),
                param("template", "Email template", "TEMPLATE", true),
                param("connectionName", "Send with", "CONNECTION", false),
                param("data", "Values for the template", "OBJECT", false),
            ],
            vec![obj(&[("name", s("sent")), ("label", s("Sent")), ("type", s("BOOLEAN"))])],
        ),
        action(
            POST_WEBHOOK,
            "Post to a webhook",
            "post the details to {url}",
            vec![param("url", "Address", "URL", true), param("body", "What to send", "OBJECT", false)],
            vec![
                obj(&[("name", s("status")), ("label", s("Answer code")), ("type", s("INTEGER"))]),
                obj(&[("name", s("body")), ("label", s("Answer")), ("type", s("OBJECT"))]),
            ],
        ),
        action(
            RAISE_EVENT,
            "Raise an event",
            "raise the event {eventName}",
            vec![param("eventName", "Event", "EVENT", true), param("data", "Details", "OBJECT", false)],
            vec![],
        ),
        action(
            SEND_NOTIFICATION,
            "Send a notification",
            "send the notification {notification}",
            vec![
                choice_param("notification", "Notification", "NOTIFICATION", true, notification_choices(notifications)),
                param("to", "To these people (user ids)", "USER", false),
                param("everyone", "Or everyone in the business", "BOOLEAN", false),
                param("onlyWith", "Only those who hold (authority)", "AUTHORITY", false),
                param("data", "Values for the message", "OBJECT", false),
                param("connectionName", "Send with (empty: the app's notification connection)", "CONNECTION", false),
            ],
            vec![
                obj(&[("name", s("sent")), ("label", s("Sent")), ("type", s("BOOLEAN"))]),
                obj(&[("name", s("count")), ("label", s("Sent to")), ("type", s("INTEGER"))]),
            ],
        ),
        action(
            START_AUTOMATION,
            "Start another automation",
            "start the automation {automation}",
            vec![choice_param(START_TARGET, "Automation", "AUTOMATION", true, vec![])],
            vec![
                obj(&[("name", s("started")), ("label", s("Started")), ("type", s("BOOLEAN"))]),
                obj(&[("name", s("runId")), ("label", s("Its run")), ("type", s("STRING"))]),
                obj(&[("name", s("reason")), ("label", s("Why not started")), ("type", s("STRING"))]),
            ],
        ),
    ]
}

/// The client's own automations as the choices of "Start another automation": `{label, value}`,
/// the value being the name, sorted by label. Templates and the automations the client only
/// inherits are left out (they never run for it).
pub fn automation_choices(automations: &[JMap], client: &str) -> Vec<JValue> {
    let mut out: Vec<(String, JValue)> = automations
        .iter()
        .filter(|a| text(a, "clientCode") == Some(client))
        .filter(|a| !a.get("isTemplate").and_then(JValue::as_bool).unwrap_or(false))
        .filter_map(|a| {
            let name = text(a, "name")?;
            let label = text(a, "title").unwrap_or(name);
            Some((label.to_lowercase(), obj(&[("label", s(label)), ("value", s(name))])))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.1 == b.1);
    out.into_iter().map(|(_, v)| v).collect()
}

/// Fills the choices of "Start another automation" in a catalog.
pub fn set_automation_choices(catalog: &mut JValue, choices: Vec<JValue>) {
    let Some(JValue::Array(actions)) = catalog.as_object_mut().and_then(|c| c.get_mut("actions")) else { return };
    let Some(JValue::Object(start)) = actions.iter_mut().find(|a| a.as_object().and_then(|m| str_field(m, "key")) == Some(START_AUTOMATION)) else {
        return;
    };
    let Some(JValue::Array(params)) = start.get_mut("params") else { return };
    for p in params.iter_mut() {
        if let JValue::Object(m) = p {
            if str_field(m, "name") == Some(START_TARGET) {
                m.insert("choices".into(), JValue::Array(choices.clone()));
            }
        }
    }
}

/// The block, when the document has one that is an object.
pub fn block(doc: &JMap) -> Option<&JMap> {
    map_field(doc, BLOCK)
}

fn text<'a>(m: &'a JMap, field: &str) -> Option<&'a str> {
    str_field(m, field).map(str::trim).filter(|t| !t.is_empty())
}

fn copy(out: &mut JMap, from: &JMap, fields: &[&str]) {
    for f in fields {
        if let Some(v) = from.get(*f).filter(|v| !v.is_null()) {
            out.insert(f.to_string(), v.clone());
        }
    }
}

fn heading(out: &mut JMap, doc: &JMap, b: &JMap, key: &str) {
    let title = text(b, "title").or_else(|| text(doc, "title")).unwrap_or(key).to_string();
    let sentence = text(b, "sentence").map(str::to_string).unwrap_or_else(|| title.to_lowercase());
    out.insert("title".into(), JValue::Str(title));
    out.insert("sentence".into(), JValue::Str(sentence));
    if let Some(d) = text(b, "description").or_else(|| text(doc, "description")) {
        out.insert("description".into(), s(d));
    }
}

/// An EventDefinition as a trigger, when it carries the block.
pub fn trigger(def: &JMap) -> Option<JValue> {
    let b = block(def)?;
    let key = text(def, "name")?;
    let mut out = JMap::new();
    out.insert("key".into(), s(key));
    heading(&mut out, def, b, key);
    copy(&mut out, b, &["category", "subject", "subjectPath"]);
    out.insert("fields".into(), b.get("fields").filter(|v| matches!(v, JValue::Array(_))).cloned().unwrap_or(JValue::Array(vec![])));
    // Only a trigger that declares settings lists them, so every other trigger reads as before.
    if let Some(JValue::Array(p)) = b.get("params") {
        out.insert("params".into(), JValue::Array(p.clone()));
    }
    copy(&mut out, b, &["oneLivePer", "finishAfter"]);
    // The words a stop and a hold show (LZT-3081, LZT-3080), for the editor.
    if let Some(JValue::Array(l)) = b.get("stopWhen") {
        out.insert("stopWhen".into(), JValue::Array(l.clone()));
    }
    if let Some(w) = map_field(b, "holds").and_then(|h| text(h, "waiting")) {
        out.insert("holdsWaiting".into(), s(w));
    }
    Some(JValue::Object(out))
}

/// One setting a trigger declares in its block's `params` (LZT-3074).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TriggerParam {
    pub name: String,
    pub label: String,
    pub required: bool,
    /// The path in the event's data the picked value must equal, when the setting narrows the trigger.
    pub matches: Option<String>,
    /// The function a picker asks for the choices (`{namespace, name}`), as `namespace.name`.
    pub options: Option<(String, String)>,
    /// LZT-3082: the setting picks one of the automation's own question stages: "all", or "counting"
    /// (only a stage that counts as a qualification stage). The check refuses one no longer there.
    pub stages: Option<String>,
    /// LZT-3082: the check's words when a required setting is not picked (else the plain words).
    pub required_message: Option<String>,
    /// LZT-3082: the check's words when the picked stage is gone or no longer counts.
    pub gone_message: Option<String>,
}

/// What a trigger's block says beyond its words (LZT-3074): its settings, the one of them only one
/// live automation may hold each value of, the refusal's words, and the event raised as its runs
/// start and end. Empty for a block that says none of these.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TriggerRules {
    pub params: Vec<TriggerParam>,
    pub one_live_per: Option<String>,
    pub one_live_message: Option<String>,
    pub run_event: Option<String>,
    /// `finishAfter` (LZT-3078): the period a run of this trigger may wait for an answer to its
    /// questions before it ends as "No answer". An automation's own `trigger.finishAfter` wins.
    pub finish_after: Option<String>,
    /// `stopWhen` (LZT-3081): events that stop every run of this trigger, whatever its own "Stop
    /// when" says, and the outcome and words each ends it with.
    pub stops: Vec<TriggerStop>,
    /// `holds` (LZT-3080): while a run of this trigger goes on, other automations that message the
    /// record's person wait for it.
    pub holds: Option<HoldRule>,
}

/// One event of a trigger's `stopWhen` (LZT-3081): `{ event, outcome, words, by, subjectPath, filter }`. `words` may
/// name the event's fields in braces ("Taken over by {userName}"); `by` is the field that names who.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TriggerStop {
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub words: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// Where the event names its record (`dealId`): only a stop about the run's own record ends it.
    /// Without it, the event's own catalog entry says, as for a "Stop when".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_path: Option<String>,
    /// Only an event these conditions hold for stops the run (LZT-3031), as a "Stop when" line's own:
    /// `event.*` is the event, `trigger.*` what started the run (this visit, moved or cancelled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<serde_json::Value>,
}

/// A trigger's `holds` (LZT-3080): `{ flag, match, messaging, drop, fresh, waiting, safety }`.
///
/// An event about a record whose data carries `flag` (true) is held when a live automation on this
/// trigger would start for it (its settings `match` the event, as a run's start asks): then any
/// other automation with a step whose action is in `messaging` waits until this trigger's run on
/// the record ends. One that starts on a trigger in `drop` (a reply, a message status) does not
/// start at all. A held one starts once when the run ends, with the latest data it was triggered
/// with, read fresh by `fresh` (a function given the record's id at the trigger's subject path),
/// if its "Only when" still holds. `waiting` is what its run shows meanwhile. `safety` (a period,
/// default ten minutes) lets the held ones go when no run of this trigger started on the record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HoldRule {
    pub flag: String,
    pub matches: Option<String>,
    pub messaging: Vec<String>,
    pub drop: Vec<String>,
    pub fresh: Option<(String, String)>,
    pub waiting: Option<String>,
    pub safety: Option<String>,
}

impl TriggerRules {
    pub fn is_empty(&self) -> bool {
        self.params.is_empty() && self.one_live_per.is_none() && self.run_event.is_none() && self.finish_after.is_none() && self.stops.is_empty() && self.holds.is_none()
    }

    pub fn param(&self, name: &str) -> Option<&TriggerParam> {
        self.params.iter().find(|p| p.name == name)
    }
}

/// The rules an EventDefinition's block declares; `None` when it has no block or the block says
/// none of them.
pub fn trigger_rules(def: &JMap) -> Option<TriggerRules> {
    let b = block(def)?;
    let params = match b.get("params") {
        Some(JValue::Array(list)) => list
            .iter()
            .filter_map(JValue::as_object)
            .filter_map(|p| {
                let name = text(p, "name")?.to_string();
                let label = text(p, "label").unwrap_or(&name).to_string();
                let options = map_field(p, "options").and_then(|o| Some((text(o, "namespace")?.to_string(), text(o, "name")?.to_string())));
                Some(TriggerParam {
                    label,
                    required: p.get("required").and_then(JValue::as_bool).unwrap_or(false),
                    matches: text(p, "match").map(str::to_string),
                    options,
                    stages: text(p, "stages").map(str::to_string),
                    required_message: text(p, "requiredMessage").map(str::to_string),
                    gone_message: text(p, "goneMessage").map(str::to_string),
                    name,
                })
            })
            .collect(),
        _ => vec![],
    };
    let stops = match b.get("stopWhen") {
        Some(JValue::Array(list)) => list
            .iter()
            .filter_map(JValue::as_object)
            .filter_map(|x| {
                Some(TriggerStop {
                    event: text(x, "event")?.to_string(),
                    outcome: text(x, "outcome").map(str::to_string),
                    words: text(x, "words").map(str::to_string),
                    by: text(x, "by").map(str::to_string),
                    subject_path: text(x, "subjectPath").map(str::to_string),
                    filter: x.get("filter").filter(|f| f.as_object().is_some()).map(|f| serde_json::to_value(f).unwrap_or_default()),
                })
            })
            .collect(),
        _ => vec![],
    };
    let list = |h: &JMap, k: &str| match h.get(k) {
        Some(JValue::Array(a)) => a.iter().filter_map(JValue::as_str).map(str::trim).filter(|t| !t.is_empty()).map(str::to_string).collect(),
        _ => vec![],
    };
    let holds = map_field(b, "holds").and_then(|h| {
        Some(HoldRule {
            flag: text(h, "flag")?.to_string(),
            matches: text(h, "match").map(str::to_string),
            messaging: list(h, "messaging"),
            drop: list(h, "drop"),
            fresh: map_field(h, "fresh").and_then(|o| Some((text(o, "namespace")?.to_string(), text(o, "name")?.to_string()))),
            waiting: text(h, "waiting").map(str::to_string),
            safety: text(h, "safety").map(str::to_string),
        })
    });
    let rules = TriggerRules {
        params,
        one_live_per: text(b, "oneLivePer").map(str::to_string),
        one_live_message: text(b, "oneLiveMessage").map(str::to_string),
        run_event: text(b, "runEvent").map(str::to_string),
        finish_after: text(b, "finishAfter").map(str::to_string),
        stops,
        holds,
    };
    (!rules.is_empty()).then_some(rules)
}

/// The value an automation picked for its trigger's setting `name` (`trigger.params.<name>`), as
/// text, `None` when it is not picked.
pub fn picked(automation: &JMap, name: &str) -> Option<String> {
    let v = map_field(automation, "trigger").and_then(|t| map_field(t, "params")).and_then(|p| p.get(name))?;
    let t = match v {
        JValue::Null => return None,
        JValue::Str(s) => s.trim().to_string(),
        other => other.java_to_string(),
    };
    (!t.is_empty()).then_some(t)
}

/// The `subjectPath` an EventDefinition's block declares, as [`trigger`] lists it.
pub fn subject_path(def: &JMap) -> Option<String> {
    block(def).and_then(|b| text(b, "subjectPath")).map(str::to_string)
}

/// The parameters a function's definition declares, as action params.
fn params_of_definition(func: &JMap) -> Vec<JValue> {
    let Some(params) = map_field(func, "definition").and_then(|d| map_field(d, "parameters")) else { return vec![] };
    params
        .iter()
        .map(|(name, p)| {
            let ty = p
                .as_object()
                .and_then(|p| map_field(p, "schema"))
                .and_then(|sc| sc.get("type"))
                .map(|t| match t {
                    JValue::Array(a) => a.first().map(JValue::java_to_string).unwrap_or_default(),
                    other => other.java_to_string(),
                })
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "ANY".into());
            param(name, name, &ty, false)
        })
        .collect()
}

/// A server function as an action, when it carries the block.
pub fn action(func: &JMap) -> Option<JValue> {
    let b = block(func)?;
    let key = text(func, "name")?;
    let mut out = JMap::new();
    out.insert("key".into(), s(key));
    heading(&mut out, func, b, key);
    out.insert("builtIn".into(), JValue::Bool(false));
    copy(&mut out, b, &["category"]);
    let params = match b.get("params") {
        Some(JValue::Array(p)) => JValue::Array(p.clone()),
        _ => JValue::Array(params_of_definition(func)),
    };
    out.insert("params".into(), params);
    out.insert("outputs".into(), b.get("outputs").filter(|v| matches!(v, JValue::Array(_))).cloned().unwrap_or(JValue::Array(vec![])));
    out.insert("idempotent".into(), JValue::Bool(b.get("idempotent").and_then(JValue::as_bool).unwrap_or(false)));
    // Only an action that asks a question lists the block, so every other one reads as before.
    if let Some(ask @ JValue::Object(_)) = b.get("ask") {
        out.insert("ask".into(), ask.clone());
    }
    Some(JValue::Object(out))
}

/// Any server function as a step, for a builder (who can write functions anyway): the
/// declared action when the function carries the block, else the function itself with its
/// own parameters, `"offered": false` (tenants' editors never list it, and only a builder may
/// save a step that runs it, see [`crate::automation::guard`]).
pub fn function_step(func: &JMap) -> Option<JValue> {
    if let Some(JValue::Object(mut a)) = action(func) {
        a.insert("offered".into(), JValue::Bool(true));
        return Some(JValue::Object(a));
    }
    let key = text(func, "name")?;
    let short = key.rsplit_once('.').map(|(_, n)| n).unwrap_or(key);
    let mut out = JMap::new();
    out.insert("key".into(), s(key));
    out.insert("title".into(), s(key));
    out.insert("sentence".into(), JValue::Str(format!("run the function {short}")));
    if let Some(d) = map_field(func, "definition").and_then(|d| text(d, "description")).or_else(|| text(func, "description")) {
        out.insert("description".into(), s(d));
    }
    out.insert("builtIn".into(), JValue::Bool(false));
    out.insert("offered".into(), JValue::Bool(false));
    out.insert("category".into(), s("App functions (builders only)"));
    out.insert("params".into(), JValue::Array(params_of_definition(func)));
    out.insert("outputs".into(), JValue::Array(vec![]));
    out.insert("idempotent".into(), JValue::Bool(false));
    Some(JValue::Object(out))
}

/// Adds every function of `functions` the catalog does not list yet ([`function_step`]),
/// after the declared actions, by key.
pub fn add_function_steps(catalog: &mut JValue, functions: &[JMap]) {
    let Some(JValue::Array(actions)) = catalog.as_object_mut().and_then(|c| c.get_mut("actions")) else { return };
    let listed: std::collections::BTreeSet<String> =
        actions.iter().filter_map(|a| a.as_object().and_then(|m| str_field(m, "key")).map(str::to_string)).collect();
    let mut more: Vec<(String, JValue)> = functions
        .iter()
        .filter_map(function_step)
        .filter_map(|a| a.as_object().and_then(|m| str_field(m, "key")).map(|k| (k.to_string(), a.clone())))
        .filter(|(k, _)| !listed.contains(k))
        .collect();
    more.sort_by(|a, b| a.0.cmp(&b.0));
    more.dedup_by(|a, b| a.0 == b.0);
    actions.extend(more.into_iter().map(|(_, a)| a));
}

/// A storage as the trigger "a new entry is added": key `Storage.<name>.Create`, the entry's
/// fields under `dataObject`, as core raises the storage event. Saving an automation on it
/// switches the storage's events on ([`crate::automation::storage_trigger`]).
pub fn storage_trigger(storage: &JMap) -> Option<JValue> {
    let name = text(storage, "name")?;
    let b = block(storage);
    let label = b.and_then(|b| text(b, "title")).or_else(|| text(storage, "title")).unwrap_or(name).to_string();
    let empty = JMap::new();
    let props = map_field(storage, "schema").and_then(|sc| map_field(sc, "properties")).unwrap_or(&empty);
    let fields: Vec<JValue> = props
        .iter()
        .map(|(f, p)| {
            let ty = p.as_object().and_then(|p| p.get("type")).map(JValue::java_to_string).unwrap_or_else(|| "STRING".into());
            obj(&[("name", JValue::Str(format!("dataObject.{f}"))), ("label", s(f)), ("type", JValue::Str(ty.trim_matches(['[', ']', '"']).to_string()))])
        })
        .collect();
    let mut out = JMap::new();
    out.insert("key".into(), JValue::Str(format!("Storage.{name}.Create")));
    out.insert("title".into(), JValue::Str(format!("New entry in {label}")));
    out.insert("sentence".into(), JValue::Str(format!("a new entry is added to {label}")));
    out.insert("category".into(), s("Forms and data"));
    out.insert("subject".into(), s("entry"));
    out.insert("subjectPath".into(), s(STORAGE_SUBJECT_PATH));
    out.insert("storage".into(), s(name));
    out.insert("fields".into(), JValue::Array(fields));
    Some(JValue::Object(out))
}

/// `{ appCode, triggers, actions }`, each list sorted by title. The built-in actions come first.
/// A storage trigger an event definition already declares is not listed twice.
pub fn catalog(app: &str, event_definitions: &[JMap], functions: &[JMap], storages: &[JMap], notifications: &[JMap]) -> JValue {
    let by_title = |mut l: Vec<JValue>| {
        l.sort_by_key(|v| v.as_object().and_then(|m| str_field(m, "title")).unwrap_or("").to_lowercase());
        l
    };
    let mut declared: Vec<JValue> = event_definitions.iter().filter_map(trigger).collect();
    let keys: Vec<String> = declared.iter().filter_map(|t| t.as_object().and_then(|m| str_field(m, "key")).map(str::to_string)).collect();
    declared.extend(
        storages
            .iter()
            .filter_map(storage_trigger)
            .filter(|t| t.as_object().and_then(|m| str_field(m, "key")).is_some_and(|k| !keys.iter().any(|d| d == k))),
    );
    let triggers = by_title(declared);
    let mut actions = built_in(notifications);
    actions.extend(by_title(functions.iter().filter_map(action).collect()));
    obj(&[("appCode", s(app)), ("triggers", JValue::Array(triggers)), ("actions", JValue::Array(actions))])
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

    fn get<'a>(v: &'a JValue, k: &str) -> &'a JValue {
        &v.as_object().expect("object")[k]
    }

    #[test]
    fn a_trigger_from_an_event_definition() {
        let t = trigger(&doc(
            r#"{"name":"LZ_DEAL_CREATED","title":"Deal created","automation":{"sentence":"a deal is created","subject":"deal","subjectPath":"dealId",
                "fields":[{"name":"productId","label":"Product","type":"STRING","options":{"namespace":"LeadZumpV2","name":"productOptions"}}]}}"#,
        ))
        .unwrap();
        assert_eq!(get(&t, "key").as_str(), Some("LZ_DEAL_CREATED"));
        assert_eq!(get(&t, "title").as_str(), Some("Deal created"));
        assert_eq!(get(&t, "sentence").as_str(), Some("a deal is created"));
        assert_eq!(get(&t, "subjectPath").as_str(), Some("dealId"));
        assert!(matches!(get(&t, "fields"), JValue::Array(f) if f.len() == 1));
        // The engine's fallback for an automation without its own path reads the same field.
        assert_eq!(subject_path(&doc(r#"{"name":"E","automation":{"subjectPath":" dealId "}}"#)).as_deref(), Some("dealId"));
        assert_eq!(subject_path(&doc(r#"{"name":"E","automation":{"subjectPath":""}}"#)), None);
        assert_eq!(subject_path(&doc(r#"{"name":"E"}"#)), None);

        // No block, no trigger; a bare block takes its words from the definition.
        assert!(trigger(&doc(r#"{"name":"X"}"#)).is_none());
        assert!(trigger(&doc(r#"{"name":"X","automation":null}"#)).is_none());
        let bare = trigger(&doc(r#"{"name":"Storage.contactForm.Create","automation":{}}"#)).unwrap();
        assert_eq!(get(&bare, "title").as_str(), Some("Storage.contactForm.Create"));
        assert!(matches!(get(&bare, "fields"), JValue::Array(f) if f.is_empty()));
    }

    #[test]
    fn a_trigger_with_settings() {
        let def = doc(
            r#"{"name":"LZ_WA_AD_CHAT","automation":{"title":"A lead from a WhatsApp ad starts a chat","subject":"deal","subjectPath":"dealId",
                "params":[{"name":"productId","label":"Product","type":"STRING","required":true,"match":"productId","options":{"namespace":"LeadZumpV2","name":"autoOptProducts"}},
                          {"label":"No name"}],
                "oneLivePer":"productId","oneLiveMessage":"{value} is taken by {automation}.","runEvent":"LZ_QUAL_RUN"}}"#,
        );
        let t = trigger(&def).unwrap();
        assert!(matches!(get(&t, "params"), JValue::Array(p) if p.len() == 2), "listed as declared, for the editor");
        assert_eq!(get(&t, "oneLivePer").as_str(), Some("productId"));
        let r = trigger_rules(&def).unwrap();
        assert_eq!(r.params.len(), 1, "a setting without a name is left out");
        assert_eq!(
            r.params[0],
            TriggerParam {
                name: "productId".into(),
                label: "Product".into(),
                required: true,
                matches: Some("productId".into()),
                options: Some(("LeadZumpV2".into(), "autoOptProducts".into())),
                ..Default::default()
            }
        );
        // LZT-3082: a setting that picks one of the automation's stages, with its own words.
        let st = trigger_rules(&doc(
            r#"{"name":"E","automation":{"params":[{"name":"leadStageId","label":"Stage","required":true,"stages":"counting","requiredMessage":"Pick it.","goneMessage":"Gone."}]}}"#,
        ))
        .unwrap();
        assert_eq!((st.params[0].stages.as_deref(), st.params[0].required_message.as_deref(), st.params[0].gone_message.as_deref()), (Some("counting"), Some("Pick it."), Some("Gone.")));
        assert_eq!(r.one_live_per.as_deref(), Some("productId"));
        assert_eq!(r.one_live_message.as_deref(), Some("{value} is taken by {automation}."));
        assert_eq!(r.run_event.as_deref(), Some("LZ_QUAL_RUN"));

        // A trigger that declares none of it: no rules, and its catalog entry is as before.
        let plain = doc(r#"{"name":"LZ_DEAL_CREATED","automation":{"sentence":"a deal is created","subject":"deal","subjectPath":"dealId","fields":[]}}"#);
        assert!(trigger_rules(&plain).is_none());
        assert!(trigger_rules(&doc(r#"{"name":"X"}"#)).is_none());
        let t = trigger(&plain).unwrap();
        let keys: Vec<&String> = t.as_object().unwrap().keys().collect();
        for absent in ["params", "oneLivePer"] {
            assert!(!keys.iter().any(|k| k.as_str() == absent), "{absent} is not listed for a trigger without it");
        }

        // What an automation picked.
        let a = doc(r#"{"trigger":{"key":"LZ_WA_AD_CHAT","params":{"productId":" p1 ","n":7,"none":null,"blank":""}}}"#);
        assert_eq!(picked(&a, "productId").as_deref(), Some("p1"));
        assert_eq!(picked(&a, "n").as_deref(), Some("7"));
        assert_eq!(picked(&a, "none"), None);
        assert_eq!(picked(&a, "blank"), None);
        assert_eq!(picked(&a, "missing"), None);
        assert_eq!(picked(&doc(r#"{"trigger":{"key":"E"}}"#), "productId"), None);
    }

    #[test]
    fn a_trigger_that_finishes_stops_and_holds() {
        let def = doc(
            r#"{"name":"LZ_WA_AD_CHAT","automation":{"finishAfter":"P1D",
                "stopWhen":[{"event":"LZ_WA_TAKEOVER","outcome":"TAKEN_OVER","words":"Taken over by {userName}","by":"userName","subjectPath":"dealId"},{"outcome":"NO_EVENT"}],
                "holds":{"flag":"waAdLead","match":"productId","messaging":["Ns.send"," ",7],"drop":["WA_REPLY"],
                         "fresh":{"namespace":"Ns","name":"latest"},"waiting":"Waiting for the questions","safety":"PT10M"}}}"#,
        );
        let r = trigger_rules(&def).unwrap();
        assert_eq!(r.finish_after.as_deref(), Some("P1D"));
        assert_eq!(
            r.stops,
            vec![TriggerStop {
                event: "LZ_WA_TAKEOVER".into(),
                outcome: Some("TAKEN_OVER".into()),
                words: Some("Taken over by {userName}".into()),
                by: Some("userName".into()),
                subject_path: Some("dealId".into()),
                filter: None
            }],
            "a stop without an event is left out"
        );
        let h = r.holds.clone().unwrap();
        assert_eq!((h.flag.as_str(), h.matches.as_deref()), ("waAdLead", Some("productId")));
        assert_eq!(h.messaging, vec!["Ns.send"]);
        assert_eq!(h.drop, vec!["WA_REPLY"]);
        assert_eq!(h.fresh, Some(("Ns".into(), "latest".into())));
        assert_eq!((h.waiting.as_deref(), h.safety.as_deref()), (Some("Waiting for the questions"), Some("PT10M")));
        let t = trigger(&def).unwrap();
        assert_eq!(get(&t, "finishAfter").as_str(), Some("P1D"));
        assert_eq!(get(&t, "holdsWaiting").as_str(), Some("Waiting for the questions"));
        // A stop's own conditions (LZT-3031); anything but an object is no condition.
        let r = trigger_rules(&doc(
            r#"{"name":"E","automation":{"stopWhen":[{"event":"MOVED","filter":{"field":"event.id","operator":"EQUALS","value":"{{trigger.id}}"}},{"event":"GONE","filter":"x"}]}}"#,
        ))
        .unwrap();
        assert_eq!(r.stops[0].filter, Some(serde_json::json!({"field": "event.id", "operator": "EQUALS", "value": "{{trigger.id}}"})));
        assert_eq!(r.stops[1].filter, None);
        // A hold without its flag says nothing; each part alone is enough to make rules.
        assert!(trigger_rules(&doc(r#"{"name":"E","automation":{"holds":{"match":"productId"}}}"#)).is_none());
        assert!(trigger_rules(&doc(r#"{"name":"E","automation":{"finishAfter":"PT1H"}}"#)).is_some());
    }

    #[test]
    fn an_action_from_a_function() {
        let declared = action(&doc(
            r#"{"name":"LeadZumpV2.whatsappTemplateSend","automation":{"title":"Send WhatsApp template","sentence":"send the WhatsApp template {template}",
                "params":[{"name":"template","label":"Template","required":true}],"outputs":[{"name":"messageId"}],"idempotent":true}}"#,
        ))
        .unwrap();
        assert_eq!(get(&declared, "key").as_str(), Some("LeadZumpV2.whatsappTemplateSend"));
        assert_eq!(get(&declared, "builtIn").as_bool(), Some(false));
        assert_eq!(get(&declared, "idempotent").as_bool(), Some(true));
        assert!(matches!(get(&declared, "params"), JValue::Array(p) if p.len() == 1));

        // No params listed: the function's own parameters, by name.
        let derived = action(&doc(
            r#"{"name":"Ns.notify","title":"Notify","definition":{"parameters":{"userId":{"schema":{"type":["STRING"]}},"text":{"schema":{"type":"STRING"}},"any":{}}},"automation":{}}"#,
        ))
        .unwrap();
        assert_eq!(get(&derived, "sentence").as_str(), Some("notify"));
        let names: Vec<String> = match get(&derived, "params") {
            JValue::Array(p) => p.iter().map(|x| format!("{}:{}", get(x, "name").as_str().unwrap(), get(x, "type").as_str().unwrap())).collect(),
            _ => panic!(),
        };
        assert_eq!(names, vec!["userId:STRING", "text:STRING", "any:ANY"]);
        assert!(action(&doc(r#"{"name":"Ns.plain","definition":{}}"#)).is_none());
        assert!(!declared.as_object().unwrap().contains_key("ask"), "no ask block, none listed");

        // LZT-3075: an action that asks a question lists its block, and keys of an OBJECT param pass through.
        let asks = action(&doc(
            r#"{"name":"LeadZumpV2.autoWaAsk","automation":{"title":"Ask a question on WhatsApp",
                "params":[{"name":"values","type":"OBJECT","keys":{"namespace":"LeadZumpV2","name":"autoOptTplVars"},"keysFrom":"messageTemplateId"}],
                "ask":{"event":"LZ_WA_REPLY","question":"questionOutboxId","row":"answerRow","asked":"outboxId","rows":{"namespace":"LeadZumpV2","name":"autoOptAskRows"},"rowsFrom":"messageTemplateId"}}}"#,
        ))
        .unwrap();
        assert_eq!(get(get(&asks, "ask"), "event").as_str(), Some("LZ_WA_REPLY"));
        let JValue::Array(p) = get(&asks, "params") else { panic!() };
        assert_eq!(get(&p[0], "keysFrom").as_str(), Some("messageTemplateId"));
    }

    #[test]
    fn the_clients_own_automations_are_the_start_choices() {
        let rows: Vec<JMap> = [
            r#"{"name":"b","title":"Nurture","clientCode":"FIN"}"#,
            r#"{"name":"a","clientCode":"FIN"}"#,
            r#"{"name":"t","title":"A template","clientCode":"FIN","isTemplate":true}"#,
            r#"{"name":"s","title":"Inherited","clientCode":"SYSTEM"}"#,
            r#"{"title":"No name","clientCode":"FIN"}"#,
        ]
        .iter()
        .map(|t| doc(t))
        .collect();
        let choices = automation_choices(&rows, "FIN");
        let pairs: Vec<(String, String)> = choices.iter().map(|c| (get(c, "label").as_str().unwrap().to_string(), get(c, "value").as_str().unwrap().to_string())).collect();
        assert_eq!(pairs, vec![("a".to_string(), "a".to_string()), ("Nurture".to_string(), "b".to_string())]);

        let mut c = catalog("leadzumptwo", &[], &[], &[], &[]);
        set_automation_choices(&mut c, choices);
        let JValue::Array(actions) = get(&c, "actions") else { panic!() };
        let start = actions.iter().find(|a| get(a, "key").as_str() == Some(START_AUTOMATION)).unwrap();
        let JValue::Array(params) = get(start, "params") else { panic!() };
        let JValue::Array(listed) = get(&params[0], "choices") else { panic!() };
        assert_eq!(listed.len(), 2);
    }

    #[test]
    fn a_storage_as_a_trigger() {
        let t = storage_trigger(&doc(
            r#"{"name":"contactForm","title":"Contact form","schema":{"type":"OBJECT","properties":{"email":{"type":"STRING"},"age":{"type":["INTEGER"]}}}}"#,
        ))
        .unwrap();
        assert_eq!(get(&t, "key").as_str(), Some("Storage.contactForm.Create"));
        assert_eq!(get(&t, "sentence").as_str(), Some("a new entry is added to Contact form"));
        let fields: Vec<String> = match get(&t, "fields") {
            JValue::Array(f) => f.iter().map(|x| format!("{}:{}", get(x, "name").as_str().unwrap(), get(x, "type").as_str().unwrap())).collect(),
            _ => panic!(),
        };
        assert_eq!(fields, vec!["dataObject.email:STRING", "dataObject.age:INTEGER"]);
        // An event definition that declares the same storage event wins.
        let c = catalog("site", &[doc(r#"{"name":"Storage.contactForm.Create","automation":{"title":"Contact form sent"}}"#)], &[], &[doc(r#"{"name":"contactForm"}"#)], &[]);
        match get(&c, "triggers") {
            JValue::Array(l) => assert_eq!(l.len(), 1),
            _ => panic!(),
        }
    }

    #[test]
    fn the_catalog_lists_built_ins_first() {
        let c = catalog(
            "leadzumptwo",
            &[doc(r#"{"name":"B","automation":{"title":"b event"}}"#), doc(r#"{"name":"A","automation":{"title":"A event"}}"#), doc(r#"{"name":"C"}"#)],
            &[doc(r#"{"name":"Ns.z","automation":{"title":"Zed"}}"#), doc(r#"{"name":"Ns.a","automation":{"title":"Ay"}}"#)],
            &[],
            &[doc(r#"{"name":"dealAssigned","description":"Deal assigned to you"}"#), doc(r#"{"name":"aRaw"}"#)],
        );
        let keys = |k: &str| match get(&c, k) {
            JValue::Array(l) => l.iter().map(|x| get(x, "key").as_str().unwrap().to_string()).collect::<Vec<_>>(),
            _ => panic!(),
        };
        assert_eq!(keys("triggers"), vec!["A", "B"]);
        assert_eq!(keys("actions"), vec![SEND_EMAIL, POST_WEBHOOK, RAISE_EVENT, SEND_NOTIFICATION, START_AUTOMATION, "Ns.a", "Ns.z"]);
        assert!(keys("actions").iter().all(|k| !k.starts_with(BUILT_IN_PREFIX) || built_in(&[]).iter().any(|b| get(b, "key").as_str() == Some(k))));
        // The notification picker offers the app's notifications, by their words, sorted.
        let JValue::Array(actions) = get(&c, "actions") else { panic!() };
        let notify = actions.iter().find(|a| get(a, "key").as_str() == Some(SEND_NOTIFICATION)).unwrap();
        let JValue::Array(params) = get(notify, "params") else { panic!() };
        let JValue::Array(choices) = get(&params[0], "choices") else { panic!() };
        let picked: Vec<(String, String)> = choices.iter().map(|c| (get(c, "label").as_str().unwrap().into(), get(c, "value").as_str().unwrap().into())).collect();
        assert_eq!(picked, vec![("aRaw".into(), "aRaw".into()), ("Deal assigned to you".into(), "dealAssigned".into())]);
        assert_eq!(get(&params[0], "variables").as_bool(), Some(false));

        // A builder's catalog adds every other function, with its own parameters.
        let mut c = c;
        add_function_steps(&mut c, &[
            doc(r#"{"name":"Ns.a","automation":{"title":"Ay"}}"#),
            doc(r#"{"name":"Mine.notifyTeam","definition":{"description":"Tells the team","parameters":{"dealId":{"schema":{"type":"STRING"}}}}}"#),
        ]);
        let JValue::Array(actions) = get(&c, "actions") else { panic!() };
        let keys: Vec<&str> = actions.iter().map(|a| get(a, "key").as_str().unwrap()).collect();
        assert_eq!(keys.iter().filter(|k| **k == "Ns.a").count(), 1, "a declared action is not listed twice");
        let mine = actions.iter().find(|a| get(a, "key").as_str() == Some("Mine.notifyTeam")).unwrap();
        assert_eq!(get(mine, "offered").as_bool(), Some(false));
        assert_eq!(get(mine, "sentence").as_str(), Some("run the function notifyTeam"));
        assert_eq!(get(mine, "description").as_str(), Some("Tells the team"));
        let JValue::Array(p) = get(mine, "params") else { panic!() };
        assert_eq!(get(&p[0], "name").as_str(), Some("dealId"));
    }
}
