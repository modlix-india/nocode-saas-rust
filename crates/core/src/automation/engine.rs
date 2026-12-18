//! Runs automations: starts a run when its trigger event comes in, walks the steps, and parks
//! the run while it waits. core-events calls it for every event it receives.
//!
//! A KIRun run cannot be suspended, so a wait is not a sleep. The run's position is saved in
//! `automation_run`, a one-off is scheduled for when it should wake ([`WAKE_EVENT`]), and the
//! walk stops. The wake-up, or the event the run waits for, picks the run up where it stopped.
//!
//! **Each step runs at most once per visit, unless the process dies while it runs.** The run
//! carries a version; it is saved, version checked, before an action runs and again after.
//! Two deliveries racing on one run cannot both get past the first save, so the loser stops.
//! A crash between the two saves leaves the step at the head of the queue, and it runs again
//! when the run is next picked up: an action is run at least once, never skipped.
//!
//! **An event that comes before its wait is parked is not lost.** An action often causes the
//! very event the next step waits for (send a message, wait until it is read), and the event can
//! reach core-events before the run is saved as waiting. So the run starts listening for those
//! events before the action runs; one that arrives early is kept in `automation_inbox`, and
//! the wait looks there once it is parked.
//!
//! **A run follows the version of the automation it started with.** The steps are copied into
//! the run when it starts, so publishing a change affects new runs only.
//!
//! **Actions run as the client's event runner** (`Authorities._Event_Runner`), whatever started
//! the run, so an action that works before a two-day wait also works after it. core-events
//! sets that context before calling in; the engine itself never builds one.
//!
//! **A trigger's block may say more** (LZT-3074, [`super::catalog::TriggerRules`]): settings the
//! automation picks in `trigger.params`, which narrow when a run starts, and a `runEvent` the engine
//! raises when a run starts ([`RUN_STARTED`]) and once when it ends ([`RUN_ENDED`]), so the app can
//! keep the run's state on its record. A trigger whose block says none of this runs as before.
//!
//! **An `ASK` asks one question and waits for its answer** (LZT-3075). It runs its action as an
//! `ACTION` does; the action's output names the question (`reply.asked`, the outbox row). The run
//! then listens for the `reply.event` about its record and leaves by the answered row's link. A tap
//! names its question (`reply.question`) and goes to that question, answered or not; typed text
//! answers only the open question, and only when it came after the question was asked (so the
//! message that started the chat is never an answer). A later tap on an answered question replaces
//! its answer and runs only that row's steps, up to the question's `next` step (a fence); the
//! same row tapped again does nothing. The answer is kept as `answers.<stage id>` for later steps
//! (LZT-3079), and each answer raises `reply.answered` so the app can keep it on its record.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::catalog::{TriggerRules, START_AUTOMATION, START_TARGET};
use super::expr::{holds, instant, lookup, render, render_map, text_of};
use super::{
    period_seconds, work_out_time, TimeParts, ACTION, ANY_ROW, ASK, BRANCH_MISSED, BRANCH_NEXT, BRANCH_OTHERWISE, BRANCH_YES, CHECK, END, IF_PASSED_SKIP, JOIN, SPLIT, WAIT,
};
use crate::error::CoreError;

/// The one-off event a parked run is woken by. core-events hands it to the engine instead of
/// looking for an EventAction; it needs no EventDefinition.
pub const WAKE_EVENT: &str = "_AUTOMATION_WAKE";

/// The trigger value a run started by "Start another automation" carries:
/// `{ automation, runId, chain }`, `chain` being every automation that led to it, in order.
pub const STARTED_BY: &str = "startedBy";
/// How many automations may start one another in a row.
pub const MAX_START_CHAIN: usize = 5;

/// The `phase` of a trigger's `runEvent` (LZT-3074): a run of the automation started, or ended.
pub const RUN_STARTED: &str = "STARTED";
pub const RUN_ENDED: &str = "ENDED";

/// How many times a failed action is tried again before its `onFail` applies.
pub const MAX_RETRIES: u32 = 3;
/// The first wait before trying a failed action again; it doubles on each try.
pub const RETRY_BASE_SECONDS: i64 = 60;
/// A test run never waits longer than this.
pub const TEST_WAIT_SECONDS: i64 = 60;
/// What the run log says on a wait that skipped because its time had passed (LZT-3031).
pub const SKIPPED_NOTE: &str = "skipped: the time had passed";
/// How many times a wake-up or an event looks at a run again after losing a save to another
/// delivery.
pub const RESUME_TRIES: usize = 5;
/// Steps one pick-up of a run may walk before it is stopped as a runaway.
pub const STEP_BUDGET: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RunStatus {
    #[default]
    Running,
    Waiting,
    Done,
    Failed,
    Cancelled,
}

impl RunStatus {
    pub fn finished(self) -> bool {
        matches!(self, RunStatus::Done | RunStatus::Failed | RunStatus::Cancelled)
    }
}

/// What a parked step waits for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WaitKind {
    /// A length of time, or until a time.
    Time,
    /// An event, with a time limit when `until` is set.
    Event,
    /// A failed action, to be tried again.
    Retry,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Wait {
    pub kind: WaitKind,
    /// Epoch milliseconds the wake-up is set for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    /// The one-off's key; a wake-up carrying another key is stale and ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timer: Option<String>,
    #[serde(default)]
    pub attempt: u32,
}

/// An event a run is listening for: to go on after a wait (`node`), or to stop (no `node`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Listen {
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<Value>,
    /// Set before the action ahead of the wait runs, so an event that action causes is kept
    /// even when it arrives before the wait is parked (see [`RunStore::inbox_put`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub early: bool,
    /// Where the event names its record (`dealId`), when the event is about the same kind of
    /// record as the run: only an event about the run's own record counts (LZT-2908: a reply
    /// from another deal never stops or moves on this deal's run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_path: Option<String>,
    /// An `ASK`'s listen for its answer (LZT-3075). Kept after the question is answered, so a later
    /// tap on it is heard while the run is open; it never keeps the run alive.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ask: bool,
}

impl Listen {
    /// Whether the event is about the run's record, when the listen asks for that.
    fn same_record(&self, subject: Option<&str>, data: &Value) -> bool {
        match &self.subject_path {
            None => true,
            Some(p) => subject.is_some_and(|s| lookup(data, p).map(text_of).is_some_and(|t| t == s)),
        }
    }
}

/// One line of a run's history, as the run view draws it on the cards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// DONE, FAILED, WAITING, RETRY, TIMED_OUT, HAPPENED, STARTED, STOPPED, CANCELLED, SKIPPED
    /// (a wait whose time had passed, `branch` "missed" and [`SKIPPED_NOTE`] in `error`), ANSWERED
    /// (a question's answer: `branch` the row, `answer` its text).
    pub status: String,
    pub at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// An ANSWERED line's answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
}

/// A question an `ASK` asked (LZT-3075): the id its action's output gave it, and its answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Asked {
    pub question: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub asked_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<Answer>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    /// The row's id: its branch.
    pub row: String,
    pub text: String,
    pub at: i64,
}

/// One run of one automation, as `automation_run` keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub id: String,
    pub app_code: String,
    pub client_code: String,
    pub draft: bool,
    pub automation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The automation as it was when the run started: start, nodes, transitions, exitWhen.
    pub flow: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// What kind of record the subject is (`deal`), from the trigger's catalog entry. A run
    /// without it (started before LZT-2908) hears events about any record, as it always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_kind: Option<String>,
    /// `<automation>|<subject>` for an automation that runs once per subject: unique.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub once_key: Option<String>,
    pub status: RunStatus,
    /// Steps to walk next, in order.
    #[serde(default)]
    pub ready: Vec<String>,
    #[serde(default)]
    pub waits: BTreeMap<String, Wait>,
    #[serde(default)]
    pub listen: Vec<Listen>,
    /// The lanes that have reached each join so far.
    #[serde(default)]
    pub arrivals: BTreeMap<String, u32>,
    /// How many times each failing action has been tried again.
    #[serde(default)]
    pub attempts: BTreeMap<String, u32>,
    /// `{ trigger, steps }`.
    pub context: Value,
    #[serde(default)]
    pub log: Vec<LogEntry>,
    #[serde(default)]
    pub test: bool,
    /// A test run: the user who started it. Messages to people go to them alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_user: Option<u64>,
    /// Checked on every save.
    pub version: i64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The event the run's trigger declares as its `runEvent` (LZT-3074), raised as the run starts
    /// and once as it ends. Kept with the run, so a run ends as it started even after the block changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_event: Option<String>,
    /// Set by the save that ends a run with a `runEvent`, so only one delivery raises the end.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub end_told: bool,
    /// What stopped the run, when a "Stop when" event did: `{ event, data }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_by: Option<Value>,
    /// The questions the run's `ASK` steps asked, by step (LZT-3075).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub asks: BTreeMap<String, Asked>,
    /// Steps a later answer's row stops before: the question's `next` step, once per such row.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fences: Vec<String>,
}

impl Run {
    fn node(&self, key: &str) -> Option<&Map<String, Value>> {
        self.flow.get("nodes")?.get(key)?.as_object()
    }

    fn node_type(&self, key: &str) -> &str {
        self.node(key).and_then(|n| n.get("type")).and_then(Value::as_str).unwrap_or("")
    }

    /// The steps after `key`; for a check, after its branch. Without a branch, every link but a
    /// `missed` one: that is followed only when a wait skips (LZT-3031), never on the way on.
    fn next(&self, key: &str, branch: Option<&str>) -> Vec<String> {
        let Some(Value::Array(ts)) = self.flow.get("transitions") else { return vec![] };
        ts.iter()
            .filter_map(Value::as_object)
            .filter(|t| t.get("from").and_then(Value::as_str) == Some(key))
            .filter(|t| match branch {
                None => t.get("branch").and_then(Value::as_str) != Some(BRANCH_MISSED),
                Some(_) => t.get("branch").and_then(Value::as_str) == branch,
            })
            .filter_map(|t| t.get("to").and_then(Value::as_str).map(str::to_string))
            .collect()
    }

    /// The event-waits reached from `key` without another action or wait in between, with the
    /// event each waits for.
    fn event_waits_after(&self, key: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut todo = self.next(key, None);
        while let Some(k) = todo.pop() {
            if !seen.insert(k.clone()) {
                continue;
            }
            match self.node_type(&k) {
                WAIT => {
                    if let Some(e) = self.node(&k).and_then(|n| n.get("untilEvent")).and_then(|u| u.get("key")).and_then(Value::as_str) {
                        out.push((k.clone(), e.to_string()));
                    }
                }
                CHECK | SPLIT | JOIN => todo.extend(self.next(&k, None)),
                _ => {}
            }
        }
        out
    }

    /// Whether `to` can be reached from `from` (itself included), by any link.
    fn reaches(&self, from: &str, to: &str) -> bool {
        let Some(Value::Array(ts)) = self.flow.get("transitions") else { return from == to };
        let mut seen = std::collections::BTreeSet::new();
        let mut todo = vec![from.to_string()];
        while let Some(k) = todo.pop() {
            if k == to {
                return true;
            }
            if !seen.insert(k.clone()) {
                continue;
            }
            todo.extend(ts.iter().filter(|t| t.get("from").and_then(Value::as_str) == Some(k.as_str())).filter_map(|t| t.get("to").and_then(Value::as_str)).map(str::to_string));
        }
        false
    }

    fn incoming(&self, key: &str) -> u32 {
        let Some(Value::Array(ts)) = self.flow.get("transitions") else { return 0 };
        ts.iter().filter(|t| t.get("to").and_then(Value::as_str) == Some(key)).count() as u32
    }

    /// The context an expression reads, with `event` when one is being looked at.
    fn scope(&self, event: Option<&Value>) -> Value {
        let mut c = self.context.as_object().cloned().unwrap_or_default();
        c.insert("run".into(), json!({ "id": self.id, "test": self.test, "automation": self.automation }));
        if let Some(e) = event {
            c.insert("event".into(), e.clone());
        }
        Value::Object(c)
    }

    fn set_output(&mut self, node: &str, output: Value) {
        if !self.context.is_object() {
            self.context = json!({});
        }
        let ctx = self.context.as_object_mut().expect("just made an object");
        let steps = ctx.entry("steps").or_insert_with(|| json!({}));
        if !steps.is_object() {
            *steps = json!({});
        }
        steps.as_object_mut().expect("just made an object").insert(node.to_string(), output);
    }

    fn timer_key(&self, node: &str, attempt: u32) -> String {
        format!("auto-{}-{node}-{}-{attempt}", self.id, self.log.len())
    }
}

// ---------------------------------------------------------------- the seams

/// The automations that start on an event, as the client sees them on the event's surface:
/// published (or, on the draft surface, drafted), not paused.
#[async_trait]
pub trait Automations: Send + Sync {
    async fn triggered_by(&self, app: &str, client: &str, draft: bool, event: &str) -> Result<Vec<Value>, CoreError>;

    /// The `subjectPath` the trigger `event` declares in the catalog (the EventDefinition's
    /// `automation` block, or a storage event's entry id), for an automation whose own
    /// `entry.subjectPath` is missing: one made by the AI assistant, or saved before the page
    /// filled it in, still records its runs on the deal. `None` when the trigger names none.
    async fn subject_path(&self, _app: &str, _client: &str, _draft: bool, _event: &str) -> Result<Option<String>, CoreError> {
        Ok(None)
    }

    /// What kind of record `event` is about (`deal`): the catalog's `subject`. A run listens for
    /// an event about the same kind of record only when it is about its own record.
    async fn subject_kind(&self, _app: &str, _client: &str, _draft: bool, _event: &str) -> Result<Option<String>, CoreError> {
        Ok(None)
    }

    /// The client's own automation `name` as it runs (published, or drafted on the draft
    /// surface), for "Start another automation". `None` when there is none, or it is a template
    /// or one the client merely inherits.
    async fn named(&self, _app: &str, _client: &str, _draft: bool, _name: &str) -> Result<Option<Value>, CoreError> {
        Ok(None)
    }

    /// What the trigger `event`'s block says beyond its words (LZT-3074): settings that narrow
    /// it, and the event raised as runs start and end. `None` for a block that says none of it.
    async fn trigger_rules(&self, _app: &str, _client: &str, _draft: bool, _event: &str) -> Result<Option<TriggerRules>, CoreError> {
        Ok(None)
    }
}

/// `automation_run`.
#[async_trait]
pub trait RunStore: Send + Sync {
    /// False when a run with the same `once_key` exists already.
    async fn insert(&self, run: &Run) -> Result<bool, CoreError>;
    async fn get(&self, id: &str) -> Result<Option<Run>, CoreError>;
    /// Saves `run` when the stored one is still at `expected`; false when it moved on.
    async fn save(&self, run: &Run, expected: i64) -> Result<bool, CoreError>;
    /// The unfinished runs of the client that listen for `event`.
    async fn listening(&self, app: &str, client: &str, draft: bool, event: &str) -> Result<Vec<Run>, CoreError>;
    /// Keeps an event that came for a step not yet waiting.
    async fn inbox_put(&self, run_id: &str, node: &str, event: &str, data: &Value) -> Result<(), CoreError>;
    /// The events kept for a step, oldest first, and forgets them.
    async fn inbox_take(&self, run_id: &str, node: &str) -> Result<Vec<Value>, CoreError>;
}

/// Runs one action: a built-in (`core:...`) or a server function (`namespace.name`), for the
/// step `node` of `run`. The output is what later steps read as `steps.<key>`.
#[async_trait]
pub trait Actions: Send + Sync {
    async fn run(&self, action: &str, node: &str, params: Map<String, Value>, run: &Run) -> Result<Value, CoreError>;

    /// Raises `event` with `data` for the run's app, client and surface: a trigger's `runEvent`
    /// (LZT-3074).
    async fn raise(&self, _run: &Run, _event: &str, _data: Map<String, Value>) -> Result<(), CoreError> {
        Ok(())
    }
}

/// The one-offs that wake parked runs.
#[async_trait]
pub trait Timers: Send + Sync {
    async fn set(&self, run: &Run, key: &str, at: i64, data: Map<String, Value>) -> Result<(), CoreError>;
    async fn cancel(&self, run: &Run, key: &str) -> Result<(), CoreError>;
}

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub struct Engine {
    pub automations: Arc<dyn Automations>,
    pub runs: Arc<dyn RunStore>,
    pub actions: Arc<dyn Actions>,
    pub timers: Arc<dyn Timers>,
    pub clock: Clock,
}

/// What one event did: the runs it started and the waiting runs it moved on or stopped.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Handled {
    pub started: usize,
    pub resumed: usize,
}

impl Handled {
    pub fn any(&self) -> bool {
        self.started + self.resumed > 0
    }
}

fn new_id() -> String {
    mongodb::bson::oid::ObjectId::new().to_hex()
}

/// The event's data without the scheduler's marker.
fn clean(data: Option<&Map<String, Value>>) -> Value {
    let mut d = data.cloned().unwrap_or_default();
    d.remove(crate::event_scheduler::SCHEDULE_DATA_KEY);
    Value::Object(d)
}

impl Engine {
    fn now(&self) -> i64 {
        (self.clock)()
    }

    /// Everything an event means for the client's automations: waiting runs it moves on or
    /// stops, then the runs it starts. Errors of one run are logged and do not stop the others.
    pub async fn on_event(&self, app: &str, client: &str, draft: bool, event: &str, data: Option<&Map<String, Value>>) -> Result<Handled, CoreError> {
        let data = clean(data);
        let mut handled = Handled::default();
        for run in self.runs.listening(app, client, draft, event).await? {
            match self.heard(run, event, &data).await {
                Ok(true) => handled.resumed += 1,
                Ok(false) => {}
                Err(e) => tracing::warn!("Automation run could not take event {event} in {app} for {client}: {}", e.text()),
            }
        }
        for automation in self.automations.triggered_by(app, client, draft, event).await? {
            match self.start(app, client, draft, &automation, &data, false).await {
                Ok(Some(_)) => handled.started += 1,
                Ok(None) => {}
                Err(e) => tracing::warn!("Automation could not start on event {event} in {app} for {client}: {}", e.text()),
            }
        }
        Ok(handled)
    }

    /// Starts one run of `automation` on `trigger` data. `None` when its trigger filter does
    /// not hold, or it runs once per subject and has run for this one.
    pub async fn start(&self, app: &str, client: &str, draft: bool, automation: &Value, trigger: &Value, test: bool) -> Result<Option<Run>, CoreError> {
        self.start_as(app, client, draft, automation, trigger, test, None, true).await
    }

    /// A test run started by `user`, on the draft surface.
    /// A test run on the live (`draft` false) or the draft data, waits cut short, kept to the tester.
    pub async fn start_test(&self, app: &str, client: &str, draft: bool, automation: &Value, trigger: &Value, user: u64) -> Result<Option<Run>, CoreError> {
        self.start_as(app, client, draft, automation, trigger, true, Some(user), true).await
    }

    /// The catalog's `subjectPath` of `event` when it is about the same kind of record as `run`,
    /// so the run hears it only about its own record. `None` (any record) for a run without a
    /// subject or a kind, an event of another kind, or a listen that asks for any record.
    async fn record_path(&self, run: &Run, event: &str, any_record: bool) -> Option<String> {
        if any_record || run.subject.is_none() {
            return None;
        }
        let kind = run.subject_kind.as_deref()?;
        let (app, client, draft) = (&run.app_code, &run.client_code, run.draft);
        match self.automations.subject_kind(app, client, draft, event).await {
            Ok(Some(k)) if k == kind => {}
            Ok(_) => return None,
            Err(e) => {
                tracing::warn!("Subject of event {event} in {app} for {client} could not be read: {}", e.text());
                return None;
            }
        }
        match self.automations.subject_path(app, client, draft, event).await {
            Ok(p) => p.filter(|p| !p.trim().is_empty()),
            Err(e) => {
                tracing::warn!("Subject path of event {event} in {app} for {client} could not be read: {}", e.text());
                None
            }
        }
    }

    /// "Start another automation" (LZT-2908): the client's automation `name`, on this run's
    /// trigger values, as a run of its own. Its trigger filter is not asked (the step chose to
    /// start it); once per record still holds. An automation never starts itself, nor one
    /// already on the chain of starts that led here, and a chain stops at [`MAX_START_CHAIN`].
    ///
    /// A boxed `Send` future by its signature: the started run walks its own steps, which may
    /// start another in turn, and the compiler cannot see through that cycle otherwise.
    fn start_other<'a>(&'a self, run: &'a Run, params: &'a Map<String, Value>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, CoreError>> + Send + 'a>> {
        Box::pin(self.start_other_inner(run, params))
    }

    async fn start_other_inner(&self, run: &Run, params: &Map<String, Value>) -> Result<Value, CoreError> {
        let refuse = |why: String| CoreError::new(axum::http::StatusCode::UNPROCESSABLE_ENTITY, why);
        let Some(name) = params.get(START_TARGET).map(text_of).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
            return Err(refuse("Choose the automation to start.".into()));
        };
        if name == run.automation {
            return Err(refuse("An automation cannot start itself.".into()));
        }
        let trigger = run.context.get("trigger").cloned().unwrap_or_else(|| json!({}));
        let mut chain: Vec<String> = trigger
            .get(STARTED_BY)
            .and_then(|s| s.get("chain"))
            .and_then(Value::as_array)
            .map(|c| c.iter().map(text_of).collect())
            .unwrap_or_default();
        chain.push(run.automation.clone());
        if chain.iter().any(|c| *c == name) {
            return Err(refuse(format!("Starting \"{name}\" here would go round in a loop: it is one of the automations that led to this one.")));
        }
        if chain.len() > MAX_START_CHAIN {
            return Err(refuse(format!("Too many automations started one another ({}); \"{name}\" was not started.", chain.len())));
        }
        let Some(target) = self.automations.named(&run.app_code, &run.client_code, run.draft, &name).await? else {
            return Err(refuse(format!("There is no automation \"{name}\" to start any more.")));
        };
        if target.get("paused").and_then(Value::as_bool).unwrap_or(false) {
            return Ok(json!({ "started": false, "reason": "PAUSED" }));
        }
        let mut data = match trigger {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        data.insert(STARTED_BY.into(), json!({ "automation": run.automation, "runId": run.id, "chain": chain }));
        let data = Value::Object(data);
        let started = self.start_as(&run.app_code, &run.client_code, run.draft, &target, &data, run.test, run.test_user, false).await?;
        Ok(match started {
            Some(r) => json!({ "started": true, "runId": r.id }),
            None => json!({ "started": false, "reason": "ALREADY_RAN" }),
        })
    }

    /// The catalog's `subjectPath` of the automation's trigger ([`Automations::subject_path`]).
    /// A failed read only costs the run its subject: it is logged and the run starts anyway.
    async fn trigger_subject_path(&self, app: &str, client: &str, draft: bool, automation: &Value) -> Option<String> {
        let key = automation.get("trigger").and_then(|t| t.get("key")).and_then(Value::as_str).filter(|k| !k.trim().is_empty())?;
        match self.automations.subject_path(app, client, draft, key).await {
            Ok(p) => p.filter(|p| !p.trim().is_empty()),
            Err(e) => {
                tracing::warn!("Subject path of trigger {key} in {app} for {client} could not be read: {}", e.text());
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_as(
        &self,
        app: &str,
        client: &str,
        draft: bool,
        automation: &Value,
        trigger: &Value,
        test: bool,
        test_user: Option<u64>,
        check_filter: bool,
    ) -> Result<Option<Run>, CoreError> {
        let name = automation.get("name").and_then(Value::as_str).unwrap_or_default().to_string();
        let filter = automation.get("trigger").and_then(|t| t.get("filter"));
        let ctx = json!({ "trigger": trigger });
        if check_filter && !holds(filter, &ctx) {
            return Ok(None);
        }
        let trigger_key = automation.get("trigger").and_then(|t| t.get("key")).and_then(Value::as_str).filter(|k| !k.trim().is_empty());
        // The trigger's block, read only when there is a trigger. An unreadable one stops the start
        // of an automation that picked settings (a setting that narrows the trigger must never be
        // skipped); any other starts as it always did, without them.
        let rules = match trigger_key {
            Some(k) => match self.automations.trigger_rules(app, client, draft, k).await {
                Ok(r) => r,
                Err(e) if automation.get("trigger").and_then(|t| t.get("params")).is_some_and(|p| !p.is_null()) => return Err(e),
                Err(e) => {
                    tracing::warn!("The block of trigger {k} in {app} for {client} could not be read: {}", e.text());
                    None
                }
            },
            None => None,
        };
        if check_filter && !params_hold(rules.as_ref(), automation, trigger) {
            return Ok(None);
        }
        let entry = automation.get("entry");
        let subject_path = match entry.and_then(|e| e.get("subjectPath")).and_then(Value::as_str).filter(|p| !p.trim().is_empty()) {
            Some(p) => Some(p.to_string()),
            None => self.trigger_subject_path(app, client, draft, automation).await,
        };
        let subject = subject_path.as_deref().and_then(|p| lookup(trigger, p)).map(text_of).filter(|s| !s.is_empty());
        let once = entry.and_then(|e| e.get("oncePerSubject")).and_then(Value::as_bool).unwrap_or(false);
        let now = self.now();
        let mut flow = Map::new();
        for f in ["start", "nodes", "transitions", "exitWhen"] {
            flow.insert(f.into(), automation.get(f).cloned().unwrap_or(Value::Null));
        }
        let subject_kind = match (trigger_key, &subject) {
            (Some(k), Some(_)) => self.automations.subject_kind(app, client, draft, k).await.unwrap_or_else(|e| {
                tracing::warn!("Subject of trigger {k} in {app} for {client} could not be read: {}", e.text());
                None
            }),
            _ => None,
        };
        let mut run = Run {
            id: new_id(),
            app_code: app.into(),
            client_code: client.into(),
            draft,
            automation: name.clone(),
            title: automation.get("title").and_then(Value::as_str).map(str::to_string),
            flow: Value::Object(flow),
            once_key: (once && !test).then(|| subject.clone().map(|s| format!("{name}|{s}"))).flatten(),
            subject,
            subject_kind,
            status: RunStatus::Running,
            ready: automation.get("start").and_then(Value::as_str).map(|s| vec![s.to_string()]).unwrap_or_default(),
            context: json!({ "trigger": trigger, "steps": {} }),
            log: vec![LogEntry { node: None, status: "STARTED".into(), at: now, until: None, branch: None, error: None, answer: None }],
            test,
            test_user: test_user.filter(|_| test),
            version: 0,
            created_at: now,
            updated_at: now,
            run_event: rules.and_then(|r| r.run_event),
            ..Default::default()
        };
        // What stops the run: each event, about this run's own record when it is about the same
        // kind of record (an entry's `anyRecord: true` hears it about any).
        if let Some(Value::Array(l)) = automation.get("exitWhen") {
            for x in l {
                let Some(event) = x.get("key").and_then(Value::as_str).map(str::trim).filter(|k| !k.is_empty()) else { continue };
                let any = x.get("anyRecord").and_then(Value::as_bool).unwrap_or(false);
                let subject_path = self.record_path(&run, event, any).await;
                run.listen.push(Listen { event: event.to_string(), node: None, filter: x.get("filter").cloned(), early: false, subject_path, ask: false });
            }
        }
        if !self.runs.insert(&run).await? {
            return Ok(None);
        }
        self.tell(&run, RUN_STARTED).await;
        self.walk(&mut run).await?;
        Ok(Some(run))
    }

    /// Raises the run's `runEvent` (LZT-3074) for `phase`, unless the run has none or is a test
    /// run (a test must not change the record's state). A failure is logged: the run goes on.
    async fn tell(&self, run: &Run, phase: &str) {
        let Some(event) = run.run_event.as_deref().filter(|_| !run.test) else { return };
        if let Err(e) = self.actions.raise(run, event, run_event_data(run, phase, self.now())).await {
            tracing::warn!("Automation run {}: {event} ({phase}) could not be raised: {}", run.id, e.text());
        }
    }

    /// Stops a run by hand. `None` when it had already finished, or another delivery moved it
    /// on while it was being stopped.
    pub async fn cancel(&self, id: &str, why: &str) -> Result<Option<Run>, CoreError> {
        let Some(mut run) = self.runs.get(id).await? else { return Ok(None) };
        if run.status.finished() {
            return Ok(None);
        }
        let now = self.now();
        self.stop(&mut run, RunStatus::Cancelled, Some(why.to_string()), now).await;
        Ok(self.save(&mut run).await?.then_some(run))
    }

    /// A wake-up one-off: the run goes on from the step that set it, if it still waits there.
    /// The one-off is kept by the run's app, client and surface, so a wake-up from anywhere
    /// else (another client naming this run) is not this run's and is ignored.
    pub async fn wake(&self, app: &str, client: &str, draft: bool, data: Option<&Map<String, Value>>) -> Result<bool, CoreError> {
        let text = |k: &str| data.and_then(|d| d.get(k)).and_then(Value::as_str).map(str::to_string);
        let (Some(id), Some(node), Some(timer)) = (text("runId"), text("node"), text("timer")) else { return Ok(false) };
        for _ in 0..RESUME_TRIES {
            let Some(mut run) = self.runs.get(&id).await? else { return Ok(false) };
            if run.app_code != app || run.client_code != client || run.draft != draft {
                tracing::warn!("A wake-up for run {id} came from {app} / {client}, not the run's own; ignored.");
                return Ok(false);
            }
            let Some(wait) = run.waits.get(&node).cloned() else { return Ok(false) };
            if run.status.finished() || wait.timer.as_deref() != Some(timer.as_str()) {
                return Ok(false);
            }
            let now = self.now();
            run.waits.remove(&node);
            match wait.kind {
                WaitKind::Retry => {
                    // The action itself again, at the head of the queue.
                    run.ready.insert(0, node.clone());
                }
                WaitKind::Time => {
                    let output = match run.node(&node).is_some_and(|n| n.contains_key("untilTime")) {
                        // The time worked out when it parked, not the one a test run cut short.
                        true => {
                            let at = run.context.get("steps").and_then(|s| s.get(&node)).and_then(|o| o.get("at")).cloned();
                            json!({ "waited": true, "at": at.unwrap_or_else(|| json!(wait.until.unwrap_or(now) / 1000)), "skipped": false })
                        }
                        false => json!({ "waited": true }),
                    };
                    run.set_output(&node, output);
                    self.log(&mut run, &node, "DONE", now, None, None);
                    let next = run.next(&node, None);
                    run.ready.extend(next);
                }
                WaitKind::Event => {
                    run.listen.retain(|l| l.node.as_deref() != Some(node.as_str()));
                    run.set_output(&node, json!({ "happened": false, "timedOut": true }));
                    self.log(&mut run, &node, "TIMED_OUT", now, None, None);
                    let next = run.next(&node, None);
                    run.ready.extend(next);
                }
            }
            run.status = RunStatus::Running;
            // The resume is claimed by saving it; a delivery that lost the race looks again.
            if !self.save(&mut run).await? {
                continue;
            }
            self.walk(&mut run).await?;
            return Ok(true);
        }
        Err(CoreError::unknown(format!("Automation run {id} kept moving on; the wake-up will be tried again")))
    }

    /// An event a run listens for came in. True when it moved the run on, stopped it, or was
    /// kept for a step not yet waiting.
    async fn heard(&self, run: Run, event: &str, data: &Value) -> Result<bool, CoreError> {
        if run.status.finished() {
            return Ok(false);
        }
        let id = run.id.clone();
        // A step that listens early and is not parked yet: keep the event for it, then look
        // at the run again, since it may have parked in the meantime. Kept first, read after:
        // a wait parks, then reads the inbox, so one of the two always sees the event.
        let early: Vec<String> = run
            .listen
            .iter()
            .filter(|l| l.event == event && !l.ask)
            .filter_map(|l| l.node.clone())
            .filter(|n| !run.waits.contains_key(n))
            .collect();
        for node in &early {
            self.runs.inbox_put(&id, node, event, data).await?;
        }
        let mut fresh = early.is_empty().then_some(run);
        for _ in 0..RESUME_TRIES {
            let mut run = match fresh.take() {
                Some(r) => r,
                None => match self.runs.get(&id).await? {
                    Some(r) if !r.status.finished() => r,
                    _ => return Ok(true),
                },
            };
            let now = self.now();
            let scope = run.scope(Some(data));
            let subject = run.subject.clone();
            if run.listen.iter().any(|l| l.event == event && l.node.is_none() && l.same_record(subject.as_deref(), data) && holds(l.filter.as_ref(), &scope)) {
                run.stopped_by = Some(json!({ "event": event, "data": data }));
                self.stop(&mut run, RunStatus::Cancelled, Some(format!("Stopped: {event} happened.")), now).await;
                if self.save(&mut run).await? {
                    return Ok(true);
                }
                continue;
            }
            // An answer to one of the run's questions (LZT-3075).
            if let Some(reply) = ask_reply(&run, event, data) {
                let Some(told) = self.answer(&mut run, &reply, now) else { return Ok(false) };
                run.status = RunStatus::Running;
                if !self.save(&mut run).await? {
                    continue;
                }
                self.tell_answer(&run, &reply.node, told).await;
                self.walk(&mut run).await?;
                return Ok(true);
            }
            let parked: Option<String> = run
                .listen
                .iter()
                .filter(|l| l.event == event)
                .filter_map(|l| l.node.clone())
                .find(|n| run.waits.contains_key(n) && self.matches(&run, n, data));
            let Some(node) = parked else { return Ok(!early.is_empty()) };
            self.happened(&mut run, &node, data, now).await?;
            run.status = RunStatus::Running;
            // The resume is claimed by saving it; a delivery that lost the race looks again.
            if !self.save(&mut run).await? {
                continue;
            }
            // Taken: whatever the inbox kept for the step is spent too.
            self.runs.inbox_take(&id, &node).await?;
            self.walk(&mut run).await?;
            return Ok(true);
        }
        Err(CoreError::unknown(format!("Automation run {id} kept moving on while event {event} came in")))
    }

    /// Whether `data` is what the parked step `node` waits for.
    fn matches(&self, run: &Run, node: &str, data: &Value) -> bool {
        let scope = run.scope(Some(data));
        run.listen
            .iter()
            .any(|l| l.node.as_deref() == Some(node) && !l.early && !l.ask && l.same_record(run.subject.as_deref(), data) && holds(l.filter.as_ref(), &scope))
    }

    /// The action of an `ASK` ran (LZT-3075): its output names the question, and the step parks
    /// until it is answered. False when the run was stopped and the walk must end.
    async fn asked(&self, run: &mut Run, node: &str, n: &Map<String, Value>, output: Value, now: i64) -> Result<bool, CoreError> {
        let reply = n.get("reply").and_then(Value::as_object).cloned().unwrap_or_default();
        let field = |k: &str| reply.get(k).map(text_of).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let Some(event) = field("event") else {
            run.set_output(node, output);
            return self.broken(run, node, "it does not say which reply answers it".into(), now).await;
        };
        let question = field("asked").and_then(|f| lookup(&output, &f).map(text_of)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let Some(question) = question else {
            // The action ran but sent nothing to answer (opted out, no number, the message missing).
            let why = ["reason", "message", "error"]
                .iter()
                .find_map(|k| output.get(*k).map(text_of).filter(|t| !t.trim().is_empty()))
                .unwrap_or_else(|| "the message was not sent".into());
            run.set_output(node, output);
            self.log(run, node, "FAILED", now, None, Some(why.clone()));
            if n.get("onFail").and_then(Value::as_str).is_some_and(|f| f.eq_ignore_ascii_case("CONTINUE")) {
                let next = run.next(node, Some(BRANCH_NEXT));
                run.ready.extend(next);
                return Ok(true);
            }
            self.stop(run, RunStatus::Failed, Some(format!("\"{}\" asked nothing: {why}", step_title(n, node))), now).await;
            self.save(run).await?;
            return Ok(false);
        };
        let message_id = output.get("messageId").map(text_of).filter(|t| !t.trim().is_empty());
        run.set_output(node, output);
        let subject_path = self.record_path(run, &event, false).await;
        run.listen.retain(|l| l.node.as_deref() != Some(node));
        run.listen.push(Listen { event, node: Some(node.to_string()), filter: None, early: false, subject_path, ask: true });
        run.asks.insert(node.to_string(), Asked { question, message_id, asked_at: now, answer: None });
        run.waits.insert(node.to_string(), Wait { kind: WaitKind::Event, until: None, timer: None, attempt: 0 });
        self.log(run, node, "WAITING", now, None, None);
        Ok(true)
    }

    /// Takes an answer to a question of the run: the step's output, `answers.<stage>`, the log and
    /// the row's steps. `None` when it changes nothing (the same row again). Otherwise the data of
    /// the `reply.answered` event, to raise once the run is saved.
    fn answer(&self, run: &mut Run, r: &Reply, now: i64) -> Option<Map<String, Value>> {
        let asked = run.asks.get(&r.node)?.clone();
        let open = run.waits.contains_key(&r.node);
        if !open && asked.answer.as_ref().is_some_and(|a| a.row == r.row) {
            return None;
        }
        let n = run.node(&r.node).cloned().unwrap_or_default();
        let changed = asked.answer.is_some();
        if let Some(a) = run.asks.get_mut(&r.node) {
            a.answer = Some(Answer { row: r.row.clone(), text: r.text.clone(), at: now });
        }
        let mut out = run.context.get("steps").and_then(|s| s.get(&r.node)).and_then(Value::as_object).cloned().unwrap_or_default();
        out.insert("answered".into(), json!(true));
        out.insert("row".into(), json!(r.row));
        out.insert("answer".into(), json!(r.text));
        out.insert("answeredAt".into(), json!(now));
        run.set_output(&r.node, Value::Object(out));
        let stage = n.get("stage").cloned().unwrap_or(Value::Null);
        if let Some(id) = stage.get("id").map(text_of).filter(|s| !s.trim().is_empty()) {
            set_answer(&mut run.context, &id, &r.text);
        }
        run.log.push(LogEntry {
            node: Some(r.node.clone()),
            status: "ANSWERED".into(),
            at: now,
            branch: Some(r.row.clone()),
            answer: Some(r.text.clone()),
            ..Default::default()
        });
        let lane = run.next(&r.node, Some(&r.row));
        if open {
            run.waits.remove(&r.node);
        } else if let Some(after) = run.next(&r.node, Some(BRANCH_NEXT)).into_iter().next() {
            // A later answer runs only its row: the walk stops where the rows meet again.
            if lane.iter().any(|l| run.reaches(l, &after)) {
                run.fences.push(after);
            }
        }
        run.ready.extend(lane);
        let mut d = Map::new();
        d.insert("runId".into(), json!(run.id));
        d.insert("automation".into(), json!(run.automation));
        d.insert("title".into(), json!(run.title.as_deref().unwrap_or(&run.automation)));
        d.insert("subject".into(), json!(run.subject));
        d.insert("subjectKind".into(), json!(run.subject_kind));
        d.insert("node".into(), json!(r.node));
        d.insert("stage".into(), stage);
        d.insert("row".into(), json!(r.row));
        d.insert("rowIndex".into(), r.index.clone().unwrap_or(Value::Null));
        d.insert("answer".into(), json!(r.text));
        d.insert("typed".into(), json!(r.typed));
        d.insert("questionId".into(), json!(asked.question));
        d.insert("messageId".into(), json!(asked.message_id));
        d.insert("askedAt".into(), json!(asked.asked_at));
        d.insert("at".into(), json!(now));
        d.insert("changed".into(), json!(changed));
        d.insert("trigger".into(), run.context.get("trigger").cloned().unwrap_or(Value::Null));
        Some(d)
    }

    /// Raises the question's `reply.answered` event (LZ_QUAL_ANSWER), unless it names none or the
    /// run is a test run. A failure is logged: the run goes on.
    async fn tell_answer(&self, run: &Run, node: &str, data: Map<String, Value>) {
        let event = run.node(node).and_then(|n| n.get("reply")).and_then(|r| r.get("answered")).map(text_of).filter(|e| !e.trim().is_empty());
        let Some(event) = event.filter(|_| !run.test) else { return };
        if let Err(e) = self.actions.raise(run, event.trim(), data).await {
            tracing::warn!("Automation run {}: {event} could not be raised: {}", run.id, e.text());
        }
    }

    /// The step's event came: its time limit cancelled, the steps after it ready.
    async fn happened(&self, run: &mut Run, node: &str, data: &Value, now: i64) -> Result<(), CoreError> {
        if let Some(wait) = run.waits.remove(node) {
            if let Some(t) = &wait.timer {
                self.timers.cancel(run, t).await?;
            }
        }
        run.listen.retain(|l| l.node.as_deref() != Some(node));
        run.set_output(node, json!({ "happened": true, "timedOut": false, "event": data }));
        self.log(run, node, "HAPPENED", now, None, None);
        let next = run.next(node, None);
        run.ready.extend(next);
        Ok(())
    }

    fn log(&self, run: &mut Run, node: &str, status: &str, at: i64, until: Option<i64>, error: Option<String>) {
        run.log.push(LogEntry { node: Some(node.to_string()), status: status.to_string(), at, until, branch: None, error, answer: None });
    }

    /// Saves the run, version checked. False when another delivery moved it on first. The save
    /// that ends a run with a `runEvent` marks it told, and only when it wins is the end raised.
    async fn save(&self, run: &mut Run) -> Result<bool, CoreError> {
        let expected = run.version;
        run.version += 1;
        run.updated_at = self.now();
        let ending = run.status.finished() && run.run_event.is_some() && !run.end_told;
        if ending {
            run.end_told = true;
        }
        let saved = self.runs.save(run, expected).await?;
        if !saved {
            if ending {
                run.end_told = false;
            }
            tracing::info!("Automation run {} was moved on by another delivery; this one stops", run.id);
        } else if ending {
            self.tell(run, RUN_ENDED).await;
        }
        Ok(saved)
    }

    /// Ends the run: every wake-up cancelled, nothing left to walk or listen for.
    async fn stop(&self, run: &mut Run, status: RunStatus, error: Option<String>, now: i64) {
        for wait in std::mem::take(&mut run.waits).into_values() {
            if let Some(t) = &wait.timer {
                if let Err(e) = self.timers.cancel(run, t).await {
                    tracing::warn!("Automation run {}: a wake-up could not be cancelled: {}", run.id, e.text());
                }
            }
        }
        run.ready.clear();
        run.listen.clear();
        run.status = status;
        run.finished_at = Some(now);
        run.error = error.clone();
        run.log.push(LogEntry { node: None, status: format!("{status:?}").to_uppercase(), at: now, until: None, branch: None, error, answer: None });
    }

    /// Parks a step: a wake-up at `at`, saved before the one-off exists, so a wake-up never
    /// finds a run that does not know it waits.
    async fn park(&self, run: &mut Run, node: &str, kind: WaitKind, at: i64, attempt: u32) -> Result<bool, CoreError> {
        let timer = run.timer_key(node, attempt);
        run.waits.insert(node.to_string(), Wait { kind, until: Some(at), timer: Some(timer.clone()), attempt });
        if !self.save(run).await? {
            return Ok(false);
        }
        let mut data = Map::new();
        data.insert("runId".into(), json!(run.id));
        data.insert("node".into(), json!(node));
        data.insert("timer".into(), json!(timer));
        self.timers.set(run, &timer, at, data).await?;
        Ok(true)
    }

    /// The length of a wait, cut short in a test run.
    fn wait_ms(&self, run: &Run, seconds: i64) -> i64 {
        let s = if run.test { seconds.min(TEST_WAIT_SECONDS) } else { seconds };
        s * 1000
    }

    /// Walks the run until nothing is ready: every lane ended, or parked on a wait.
    async fn walk(&self, run: &mut Run) -> Result<(), CoreError> {
        let mut budget = STEP_BUDGET;
        while !run.ready.is_empty() {
            if budget == 0 {
                let now = self.now();
                self.stop(run, RunStatus::Failed, Some("The automation ran too many steps at once and was stopped.".into()), now).await;
                self.save(run).await?;
                return Ok(());
            }
            budget -= 1;
            let node = run.ready[0].clone();
            // A later answer's row ends where the rows meet again (LZT-3075).
            if let Some(i) = run.fences.iter().position(|f| *f == node) {
                run.fences.remove(i);
                run.ready.remove(0);
                continue;
            }
            let now = self.now();
            let kind = run.node_type(&node).to_string();
            match kind.as_str() {
                ASK => {
                    // As an action: claimed by a save, so no other delivery asks the same question.
                    if !self.save(run).await? {
                        return Ok(());
                    }
                    run.ready.remove(0);
                    if !self.act(run, &node, now).await? {
                        return Ok(());
                    }
                }
                ACTION => {
                    // Listen for what the waits right after this action wait for, before it
                    // runs: the action may cause the event, and it may come back at once.
                    for (wait, event) in run.event_waits_after(&node) {
                        if !run.listen.iter().any(|l| l.node.as_deref() == Some(wait.as_str())) {
                            run.listen.push(Listen { event, node: Some(wait), filter: None, early: true, subject_path: None, ask: false });
                        }
                    }
                    // The claim: no other delivery can run this step from the same version.
                    if !self.save(run).await? {
                        return Ok(());
                    }
                    run.ready.remove(0);
                    if !self.act(run, &node, now).await? {
                        return Ok(());
                    }
                }
                WAIT => {
                    run.ready.remove(0);
                    if !self.wait(run, &node, now).await? {
                        return Ok(());
                    }
                }
                CHECK => {
                    run.ready.remove(0);
                    let scope = run.scope(None);
                    let yes = holds(run.node(&node).and_then(|n| n.get("condition")), &scope);
                    let branch = if yes { BRANCH_YES } else { BRANCH_OTHERWISE };
                    run.set_output(&node, json!({ "result": yes }));
                    run.log.push(LogEntry { node: Some(node.clone()), status: "DONE".into(), at: now, until: None, branch: Some(branch.into()), error: None, answer: None });
                    let next = run.next(&node, Some(branch));
                    run.ready.extend(next);
                }
                SPLIT => {
                    run.ready.remove(0);
                    self.log(run, &node, "DONE", now, None, None);
                    let next = run.next(&node, None);
                    run.ready.extend(next);
                }
                JOIN => {
                    run.ready.remove(0);
                    let arrived = run.arrivals.entry(node.clone()).or_default();
                    *arrived += 1;
                    if *arrived >= run.incoming(&node).max(1) {
                        run.arrivals.remove(&node);
                        self.log(run, &node, "DONE", now, None, None);
                        let next = run.next(&node, None);
                        run.ready.extend(next);
                    }
                }
                END => {
                    run.ready.remove(0);
                    self.log(run, &node, "DONE", now, None, None);
                }
                _ => {
                    run.ready.remove(0);
                    self.stop(run, RunStatus::Failed, Some(format!("The step \"{node}\" is not one the automation knows.")), now).await;
                    self.save(run).await?;
                    return Ok(());
                }
            }
        }
        let now = self.now();
        if run.waits.is_empty() {
            if !run.status.finished() {
                run.status = RunStatus::Done;
                run.finished_at = Some(now);
                run.listen.clear();
                run.log.push(LogEntry { node: None, status: "DONE".into(), at: now, until: None, branch: None, error: None, answer: None });
            }
        } else {
            run.status = RunStatus::Waiting;
        }
        self.save(run).await?;
        Ok(())
    }

    /// Runs an action step. False when the run was parked or stopped and the walk must end.
    async fn act(&self, run: &mut Run, node: &str, now: i64) -> Result<bool, CoreError> {
        let n = run.node(node).cloned().unwrap_or_default();
        let action = n.get("action").and_then(Value::as_str).unwrap_or_default().to_string();
        let params = match n.get("params") {
            Some(Value::Object(p)) => render_map(p, &run.scope(None)),
            _ => Map::new(),
        };
        let attempt = run.attempts.get(node).copied().unwrap_or(0);
        let ran = if action == START_AUTOMATION { self.start_other(run, &params).await } else { self.actions.run(&action, node, params, run).await };
        let ask = n.get("type").and_then(Value::as_str) == Some(ASK);
        match ran {
            Ok(output) if ask => {
                run.attempts.remove(node);
                self.asked(run, node, &n, output, now).await
            }
            Ok(output) => {
                run.attempts.remove(node);
                run.set_output(node, output);
                self.log(run, node, "DONE", now, None, None);
                let next = run.next(node, None);
                run.ready.extend(next);
                Ok(true)
            }
            Err(e) => {
                let error = e.text();
                // 422: the action answered "no" (an app function's `error` event). Asking
                // again gives the same answer, so it fails at once.
                let refused = e.status() == axum::http::StatusCode::UNPROCESSABLE_ENTITY;
                if attempt < MAX_RETRIES && !refused {
                    let at = now + self.wait_ms(run, RETRY_BASE_SECONDS << attempt);
                    self.log(run, node, "RETRY", now, Some(at), Some(error));
                    run.attempts.insert(node.to_string(), attempt + 1);
                    // This lane is parked; the walk goes on with the others.
                    return self.park(run, node, WaitKind::Retry, at, attempt + 1).await;
                }
                run.attempts.remove(node);
                self.log(run, node, "FAILED", now, None, Some(error.clone()));
                let go_on = n.get("onFail").and_then(Value::as_str).is_some_and(|f| f.eq_ignore_ascii_case("CONTINUE"));
                if go_on {
                    run.set_output(node, json!({ "failed": true, "error": error }));
                    // A question that could not be asked goes on to what follows it, by no row.
                    let next = if ask { run.next(node, Some(BRANCH_NEXT)) } else { run.next(node, None) };
                    run.ready.extend(next);
                    return Ok(true);
                }
                self.stop(run, RunStatus::Failed, Some(format!("\"{}\" did not work: {error}", step_title(&n, node))), now).await;
                self.save(run).await?;
                Ok(false)
            }
        }
    }

    /// Parks a wait step, or passes straight through one whose time has come.
    async fn wait(&self, run: &mut Run, node: &str, now: i64) -> Result<bool, CoreError> {
        let n = run.node(node).cloned().unwrap_or_default();
        let scope = run.scope(None);
        // The time an `untilTime` worked out, before a test run cuts it short: its output.
        let mut worked_out: Option<i64> = None;
        let (kind, at) = if let Some(p) = n.get("for").and_then(Value::as_str) {
            match period_seconds(p) {
                Some(s) => (WaitKind::Time, Some(now + self.wait_ms(run, s as i64))),
                None => return self.broken(run, node, format!("\"{p}\" is not a length of time"), now).await,
            }
        } else if let Some(u) = n.get("until") {
            match instant(&render(u, &scope)) {
                Some(t) if run.test => (WaitKind::Time, Some(t.min(now + self.wait_ms(run, TEST_WAIT_SECONDS)))),
                Some(t) => (WaitKind::Time, Some(t)),
                None => return self.broken(run, node, "the time to wait until is not a time".into(), now).await,
            }
        } else if let Some(u) = n.get("untilTime") {
            match until_time(run, u) {
                Ok(t) => {
                    worked_out = Some(t);
                    (WaitKind::Time, Some(if run.test { t.min(now + self.wait_ms(run, TEST_WAIT_SECONDS)) } else { t }))
                }
                Err(why) => return self.broken(run, node, why, now).await,
            }
        } else if let Some(Value::Object(e)) = n.get("untilEvent") {
            let Some(event) = e.get("key").and_then(Value::as_str) else {
                return self.broken(run, node, "it does not say what to wait for".into(), now).await;
            };
            // The filter is read with the run's context now, so `{{steps...}}` in it are the
            // values of this run, and the event's own fields stay `event.*` paths.
            let filter = e.get("filter").map(|f| render_filter(f, &scope));
            let any = e.get("anyRecord").and_then(Value::as_bool).unwrap_or(false);
            let subject_path = self.record_path(run, event, any).await;
            run.listen.retain(|l| l.node.as_deref() != Some(node));
            run.listen.push(Listen { event: event.to_string(), node: Some(node.to_string()), filter, early: false, subject_path, ask: false });
            let limit = n.get("timeout").and_then(Value::as_str).and_then(period_seconds).map(|s| now + self.wait_ms(run, s as i64));
            self.log(run, node, "WAITING", now, limit, None);
            let parked = match limit {
                Some(at) => self.park(run, node, WaitKind::Event, at, 0).await?,
                None => {
                    run.waits.insert(node.to_string(), Wait { kind: WaitKind::Event, until: None, timer: None, attempt: 0 });
                    self.save(run).await?
                }
            };
            if !parked {
                return Ok(false);
            }
            // Parked and saved: an event that came before now is in the inbox.
            for data in self.runs.inbox_take(&run.id, node).await? {
                if self.matches(run, node, &data) {
                    self.happened(run, node, &data, self.now()).await?;
                    break;
                }
            }
            return Ok(true);
        } else {
            return self.broken(run, node, "it does not say how long to wait".into(), now).await;
        };
        let at = at.expect("every branch above sets a time");
        if at <= now && kind == WaitKind::Time {
            // `ifPassed` "skip": a reminder due before now is not sent late. The `missed` link
            // goes on from here; without one this path ends, as an END would.
            let skip = n.get("ifPassed").and_then(Value::as_str).is_some_and(|p| p.trim().eq_ignore_ascii_case(IF_PASSED_SKIP));
            run.set_output(node, time_output(false, worked_out, skip));
            if skip {
                run.log.push(LogEntry {
                    node: Some(node.to_string()),
                    status: "SKIPPED".into(),
                    at: now,
                    until: Some(at),
                    branch: Some(BRANCH_MISSED.into()),
                    error: Some(SKIPPED_NOTE.into()),
                    answer: None,
                });
                let next = run.next(node, Some(BRANCH_MISSED));
                run.ready.extend(next);
                return Ok(true);
            }
            self.log(run, node, "DONE", now, None, None);
            let next = run.next(node, None);
            run.ready.extend(next);
            return Ok(true);
        }
        if worked_out.is_some() {
            // Kept for the wake-up, which reports the time worked out, not a test run's minute.
            run.set_output(node, time_output(false, worked_out, false));
        }
        self.log(run, node, "WAITING", now, Some(at), None);
        self.park(run, node, kind, at, 0).await
    }

    async fn broken(&self, run: &mut Run, node: &str, why: String, now: i64) -> Result<bool, CoreError> {
        let title = run.node(node).map(|n| step_title(n, node)).unwrap_or_else(|| node.to_string());
        self.log(run, node, "FAILED", now, None, Some(why.clone()));
        self.stop(run, RunStatus::Failed, Some(format!("\"{title}\" cannot wait: {why}.")), now).await;
        self.save(run).await?;
        Ok(false)
    }
}

/// Whether the event's data holds every setting of the trigger that narrows it (LZT-3074): a
/// setting with `match` that the automation picked must be the event's value there, and one that
/// is `required` but not picked starts nothing. Without rules, always.
fn params_hold(rules: Option<&TriggerRules>, automation: &Value, trigger: &Value) -> bool {
    let Some(rules) = rules else { return true };
    let picked = automation.get("trigger").and_then(|t| t.get("params"));
    for p in &rules.params {
        let Some(path) = p.matches.as_deref() else { continue };
        let value = picked.and_then(|v| v.get(&p.name)).filter(|v| !v.is_null()).map(text_of).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        match value {
            None if p.required => return false,
            None => {}
            Some(v) => {
                let theirs = lookup(trigger, path).filter(|x| !x.is_null()).map(text_of).map(|s| s.trim().to_string());
                if theirs.as_deref() != Some(v.as_str()) {
                    return false;
                }
            }
        }
    }
    true
}

/// A reply that answers one of a run's questions (LZT-3075).
#[derive(Debug, Clone, PartialEq)]
struct Reply {
    node: String,
    /// The row's id, its branch.
    row: String,
    /// The answer: the row's text for a tap, what was typed for a typed answer.
    text: String,
    /// The tapped button's index, as the event gave it.
    index: Option<Value>,
    typed: bool,
}

/// A value of the reply event, at the field the question's `reply` names; blank is none.
fn reply_field(reply: &Map<String, Value>, data: &Value, key: &str) -> Option<Value> {
    let path = reply.get(key).map(text_of).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())?;
    lookup(data, &path).filter(|v| !v.is_null() && !text_of(v).trim().is_empty()).cloned()
}

/// The rows of an `ASK`: `(id, index, text, any)`.
fn ask_rows(n: &Map<String, Value>) -> Vec<(String, Option<String>, String, bool)> {
    let Some(Value::Array(rows)) = n.get("rows") else { return vec![] };
    rows.iter()
        .filter_map(|r| {
            let id = r.get("id").map(text_of).filter(|s| !s.trim().is_empty())?;
            let index = r.get("index").filter(|v| !v.is_null()).map(text_of);
            let text = r.get("text").map(text_of).unwrap_or_default();
            let any = r.get("any").and_then(Value::as_bool).unwrap_or(false) || id == ANY_ROW;
            Some((id, index, text, any))
        })
        .collect()
}

fn same_words(a: &str, b: &str) -> bool {
    let a = a.trim();
    !a.is_empty() && a.to_lowercase() == b.trim().to_lowercase()
}

/// Which question of the run `data` answers, and by which row (LZT-3075):
///
/// - a **tap** names its question (`reply.question`): that question, open or answered; the row by
///   the button's index (`reply.row`), else by its words (`reply.label`);
/// - **typed text** answers only the open question (the newest, if several are open), and only
///   when it came (`reply.at`) after the question was asked: the message that started the chat is
///   never an answer. Its row is "Any answer", else the row whose words it is; otherwise it is left
///   alone (typed replies to buttons are LZT-3077).
fn ask_reply(run: &Run, event: &str, data: &Value) -> Option<Reply> {
    let subject = run.subject.as_deref();
    let asks: Vec<(&str, Map<String, Value>, &Asked)> = run
        .listen
        .iter()
        .filter(|l| l.ask && l.event == event && l.same_record(subject, data))
        .filter_map(|l| {
            let node = l.node.as_deref()?;
            Some((node, run.node(node)?.clone(), run.asks.get(node)?))
        })
        .collect();
    let reply_of = |n: &Map<String, Value>| n.get("reply").and_then(Value::as_object).cloned().unwrap_or_default();
    // A tap: the question it names, or none of this run's.
    let mut tapped = false;
    for (node, n, asked) in &asks {
        let reply = reply_of(n);
        let Some(q) = reply_field(&reply, data, "question") else { continue };
        tapped = true;
        if text_of(&q).trim() != asked.question {
            continue;
        }
        let index = reply_field(&reply, data, "row");
        let label = reply_field(&reply, data, "label").map(|v| text_of(&v)).unwrap_or_default();
        let rows = ask_rows(n);
        let row = index
            .as_ref()
            .and_then(|i| rows.iter().find(|r| r.1.as_deref() == Some(text_of(i).trim())))
            .or_else(|| rows.iter().find(|r| !r.3 && same_words(&label, &r.2)))?;
        return Some(Reply { node: node.to_string(), row: row.0.clone(), text: row.2.clone(), index, typed: false });
    }
    if tapped {
        return None;
    }
    let (node, n, _) = asks.iter().filter(|(node, _, _)| run.waits.contains_key(*node)).max_by_key(|(_, _, a)| a.asked_at)?;
    let reply = reply_of(n);
    let at = reply_field(&reply, data, "at").and_then(|v| instant(&v))?;
    if at < run.asks.get(*node)?.asked_at {
        return None;
    }
    let text = reply_field(&reply, data, "text").map(|v| text_of(&v).trim().to_string())?;
    let rows = ask_rows(n);
    let row = rows.iter().find(|r| r.3).or_else(|| rows.iter().find(|r| same_words(&text, &r.2)))?;
    Some(Reply { node: node.to_string(), row: row.0.clone(), text: if row.3 { text } else { row.2.clone() }, index: None, typed: true })
}

/// `answers.<stage>` in the run's context: what later steps read (LZT-3079).
fn set_answer(context: &mut Value, stage: &str, text: &str) {
    if !context.is_object() {
        *context = json!({});
    }
    let ctx = context.as_object_mut().expect("just made an object");
    let answers = ctx.entry("answers").or_insert_with(|| json!({}));
    if !answers.is_object() {
        *answers = json!({});
    }
    answers.as_object_mut().expect("just made an object").insert(stage.to_string(), json!(text));
}

/// A `runEvent`'s data: which run, of which automation, about which record, in what phase and
/// state, with the trigger's values (LZT-3074). Times in epoch milliseconds.
fn run_event_data(run: &Run, phase: &str, now: i64) -> Map<String, Value> {
    let mut d = Map::new();
    d.insert("phase".into(), json!(phase));
    d.insert("runId".into(), json!(run.id));
    d.insert("automation".into(), json!(run.automation));
    d.insert("title".into(), json!(run.title.as_deref().unwrap_or(&run.automation)));
    d.insert("subject".into(), json!(run.subject));
    d.insert("subjectKind".into(), json!(run.subject_kind));
    d.insert("status".into(), serde_json::to_value(run.status).unwrap_or(Value::Null));
    d.insert("startedAt".into(), json!(run.created_at));
    d.insert("endedAt".into(), json!(run.finished_at));
    d.insert("at".into(), json!(now));
    d.insert("error".into(), json!(run.error));
    d.insert("stoppedBy".into(), run.stopped_by.clone().unwrap_or(Value::Null));
    d.insert("trigger".into(), run.context.get("trigger").cloned().unwrap_or(Value::Null));
    d
}

/// A filter's `value`s rendered against the run, its `field`s left as paths.
fn render_filter(f: &Value, scope: &Value) -> Value {
    match f {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| {
                    let v = match k.as_str() {
                        "value" | "toValue" => render(v, scope),
                        "conditions" => match v {
                            Value::Array(a) => Value::Array(a.iter().map(|c| render_filter(c, scope)).collect()),
                            other => other.clone(),
                        },
                        _ => v.clone(),
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// A time wait's output: `{ waited }`, with `skipped` when it skipped; an `untilTime` always says
/// `{ waited, at, skipped }`, `at` in epoch seconds, so a later step can name the time.
fn time_output(waited: bool, worked_out: Option<i64>, skipped: bool) -> Value {
    match worked_out {
        Some(t) => json!({ "waited": waited, "at": t / 1000, "skipped": skipped }),
        None if skipped => json!({ "waited": waited, "skipped": true }),
        None => json!({ "waited": waited }),
    }
}

/// The time an `untilTime` waits for, in epoch milliseconds ([`work_out_time`]). `from` is
/// rendered with the run's values; it is drawn as `{{event.x}}`, and at a wait the event is the
/// one that started the run, so `event` reads the trigger's data (`trigger.x` works as well).
/// The error is worded for the run log, as [`Engine::broken`] shows it.
fn until_time(run: &Run, u: &Value) -> Result<i64, String> {
    let Value::Object(u) = u else { return Err("the date and time to wait for could not be read".into()) };
    let mut scope = run.scope(None);
    if let Value::Object(s) = &mut scope {
        if !s.contains_key("event") {
            s.insert("event".into(), run.context.get("trigger").cloned().unwrap_or(Value::Null));
        }
    }
    let text = |v: Option<&Value>| v.map(text_of).filter(|s| !s.trim().is_empty());
    let Some(from) = u.get("from").filter(|f| text(Some(f)).is_some()) else {
        return Err("it does not say which date and time to wait for".into());
    };
    let from = instant(&render(from, &scope)).ok_or("the date and time to wait for is not a time")?;
    let (offset, at, tz) = (text(u.get("offset")), text(u.get("at")), text(u.get("tz")));
    let quiet = match u.get("quiet") {
        None | Some(Value::Null) => None,
        Some(Value::Object(q)) => match (text(q.get("from")), text(q.get("to"))) {
            (Some(f), Some(t)) => Some((f, t)),
            (None, None) => None,
            _ => return Err("the quiet hours need both a start and an end".into()),
        },
        Some(_) => return Err("the quiet hours could not be read".into()),
    };
    let parts = TimeParts {
        offset: offset.as_deref(),
        at: at.as_deref(),
        tz: tz.as_deref(),
        quiet: quiet.as_ref().map(|(f, t)| (f.as_str(), t.as_str())),
    };
    work_out_time(from, &parts)
}

fn step_title(n: &Map<String, Value>, key: &str) -> String {
    n.get("title").and_then(Value::as_str).map(str::trim).filter(|t| !t.is_empty()).unwrap_or(key).to_string()
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
