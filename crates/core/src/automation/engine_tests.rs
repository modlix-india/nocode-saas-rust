use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicI64, Ordering};

use parking_lot::Mutex;

use super::*;

// ---------------------------------------------------------------- fakes

/// The automations, and the trigger rules the catalog declares by event (LZT-3074; none in most tests).
struct MemAutomations(Vec<Value>, HashMap<String, TriggerRules>);

#[async_trait]
impl Automations for MemAutomations {
    async fn triggered_by(&self, _app: &str, _client: &str, _draft: bool, event: &str) -> Result<Vec<Value>, CoreError> {
        Ok(self.0.iter().filter(|a| a.get("trigger").and_then(|t| t.get("key")).and_then(Value::as_str) == Some(event)).cloned().collect())
    }
    /// The catalog of these tests: only `DEAL_MOVED`, `WA_REPLY`, `AD_CHAT`, `WA_AD_CHAT`,
    /// `WA_STATUS` and the appointment events declare a subject path.
    async fn subject_path(&self, _app: &str, _client: &str, _draft: bool, event: &str) -> Result<Option<String>, CoreError> {
        Ok(matches!(event, "DEAL_MOVED" | "WA_REPLY" | "AD_CHAT" | "WA_AD_CHAT" | "WA_STATUS" | "APPT_BOOKED" | "APPT_CHANGED").then(|| "dealId".to_string()))
    }
    /// Those are about a deal; `TASK_DONE` about a task (LZT-2908).
    async fn subject_kind(&self, _app: &str, _client: &str, _draft: bool, event: &str) -> Result<Option<String>, CoreError> {
        Ok(match event {
            "DEAL_MOVED" | "WA_REPLY" | "AD_CHAT" | "WA_AD_CHAT" | "WA_STATUS" | "APPT_BOOKED" | "APPT_CHANGED" => Some("deal".into()),
            "TASK_DONE" => Some("task".into()),
            _ => None,
        })
    }
    async fn named(&self, _app: &str, _client: &str, _draft: bool, name: &str) -> Result<Option<Value>, CoreError> {
        Ok(self.0.iter().find(|a| a.get("name").and_then(Value::as_str) == Some(name)).cloned())
    }
    async fn trigger_rules(&self, _app: &str, _client: &str, _draft: bool, event: &str) -> Result<Option<TriggerRules>, CoreError> {
        Ok(self.1.get(event).cloned())
    }
    async fn holders(&self, _app: &str, _client: &str, _draft: bool) -> Result<Vec<(String, TriggerRules)>, CoreError> {
        Ok(self.1.iter().filter(|(_, r)| r.holds.is_some()).map(|(k, r)| (k.clone(), r.clone())).collect())
    }
}

#[derive(Default)]
struct MemRuns {
    inbox: Mutex<Vec<(String, String, Value)>>,
    runs: Mutex<HashMap<String, Run>>,
    once: Mutex<HashSet<String>>,
    /// Bumps the stored version once, before the next save, as another delivery would.
    race_next_save: Mutex<bool>,
    holds: Mutex<HashMap<String, Hold>>,
}

#[async_trait]
impl RunStore for MemRuns {
    async fn insert(&self, run: &Run) -> Result<bool, CoreError> {
        if let Some(k) = &run.once_key {
            if !self.once.lock().insert(k.clone()) {
                return Ok(false);
            }
        }
        self.runs.lock().insert(run.id.clone(), run.clone());
        Ok(true)
    }
    async fn get(&self, id: &str) -> Result<Option<Run>, CoreError> {
        Ok(self.runs.lock().get(id).cloned())
    }
    async fn save(&self, run: &Run, expected: i64) -> Result<bool, CoreError> {
        let mut runs = self.runs.lock();
        let stored = runs.get_mut(&run.id).expect("inserted first");
        if std::mem::take(&mut *self.race_next_save.lock()) {
            stored.version += 1;
        }
        if stored.version != expected {
            return Ok(false);
        }
        *stored = run.clone();
        Ok(true)
    }
    async fn listening(&self, _app: &str, _client: &str, _draft: bool, event: &str) -> Result<Vec<Run>, CoreError> {
        Ok(self.runs.lock().values().filter(|r| !r.status.finished() && r.listen.iter().any(|l| l.event == event)).cloned().collect())
    }
    async fn inbox_put(&self, run_id: &str, node: &str, _event: &str, data: &Value) -> Result<(), CoreError> {
        self.inbox.lock().push((run_id.into(), node.into(), data.clone()));
        Ok(())
    }
    async fn inbox_take(&self, run_id: &str, node: &str) -> Result<Vec<Value>, CoreError> {
        let mut inbox = self.inbox.lock();
        let (taken, kept): (Vec<_>, Vec<_>) = inbox.drain(..).partition(|(r, n, _)| r == run_id && n == node);
        *inbox = kept;
        Ok(taken.into_iter().map(|(_, _, d)| d).collect())
    }
    async fn hold_get(&self, _app: &str, _client: &str, _draft: bool, subject: &str) -> Result<Option<Hold>, CoreError> {
        Ok(self.holds.lock().get(subject).cloned())
    }
    async fn hold_insert(&self, hold: &Hold) -> Result<bool, CoreError> {
        let mut holds = self.holds.lock();
        if holds.contains_key(&hold.subject) {
            return Ok(false);
        }
        holds.insert(hold.subject.clone(), hold.clone());
        Ok(true)
    }
    async fn hold_save(&self, hold: &Hold, expected: i64) -> Result<bool, CoreError> {
        let mut holds = self.holds.lock();
        match holds.get(&hold.subject) {
            Some(h) if h.version == expected => {
                holds.insert(hold.subject.clone(), hold.clone());
                Ok(true)
            }
            _ => Ok(false),
        }
    }
    async fn held(&self, _app: &str, _client: &str, _draft: bool, subject: &str) -> Result<Vec<Run>, CoreError> {
        let mut out: Vec<Run> =
            self.runs.lock().values().filter(|r| r.subject.as_deref() == Some(subject) && r.held.is_some() && r.status == RunStatus::Waiting).cloned().collect();
        out.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok(out)
    }
}

#[derive(Default)]
struct Script {
    /// Set for the actions that deliver an event while they run (`Ns.echo`), as a fast queue would.
    engine: std::sync::OnceLock<Arc<Engine>>,
    calls: Mutex<Vec<(String, Map<String, Value>)>>,
    /// Per action, what its next runs answer; an empty queue answers `{ "ok": true }`.
    answers: Mutex<HashMap<String, VecDeque<Result<Value, String>>>>,
    /// The events raised for a trigger's `runEvent` (LZT-3074).
    raised: Mutex<Vec<(String, Map<String, Value>)>>,
    /// How each action's walk came about (LZT-3076), in call order.
    causes: Mutex<Vec<String>>,
    /// Per action, an event delivered while it runs (once), as a reply that comes in the same
    /// scheduler tick would be (LZT-3075).
    during: Mutex<HashMap<String, (String, Value)>>,
    /// Per action, how long each of its runs takes on the test's clock.
    takes: Mutex<HashMap<String, i64>>,
    clock: std::sync::OnceLock<Arc<AtomicI64>>,
}

impl Script {
    fn answer(&self, action: &str, a: Result<Value, &str>) {
        self.answers.lock().entry(action.into()).or_default().push_back(a.map_err(str::to_string));
    }
    fn called(&self) -> Vec<String> {
        self.calls.lock().iter().map(|(a, _)| a.clone()).collect()
    }
}

#[async_trait]
impl Actions for Script {
    async fn run(&self, action: &str, _node: &str, params: Map<String, Value>, run: &Run) -> Result<Value, CoreError> {
        self.calls.lock().push((action.to_string(), params.clone()));
        self.causes.lock().push(format!("{action}:{}", run.cause.as_deref().unwrap_or("-")));
        let during = self.during.lock().remove(action);
        if let Some((event, data)) = during {
            let engine = self.engine.get().expect("set by the test").clone();
            Box::pin(engine.on_event("leadzumptwo", "FIN", false, &event, data.as_object())).await?;
        }
        if action == "Ns.echo" {
            let engine = self.engine.get().expect("set by the test").clone();
            let data = json!({ "n": params.get("n").cloned().unwrap_or(Value::Null) });
            Box::pin(engine.on_event("leadzumptwo", "FIN", false, "ECHO", data.as_object())).await?;
        }
        if let (Some(ms), Some(clock)) = (self.takes.lock().get(action), self.clock.get()) {
            clock.fetch_add(*ms, Ordering::SeqCst);
        }
        match self.answers.lock().get_mut(action).and_then(VecDeque::pop_front) {
            // "limit CODE: ..." stands for a run stopped at a limit of one execution (422, coded).
            Some(Err(e)) if e.starts_with("limit ") => {
                let code = if e.contains("TIME") { crate::exec_limit::TIME_LIMIT_CODE } else { crate::exec_limit::STEP_LIMIT_CODE };
                Err(CoreError::coded(axum::http::StatusCode::UNPROCESSABLE_ENTITY, code, e))
            }
            Some(Ok(v)) => Ok(v),
            // "refused: ..." stands for an app function's `error` event (422, final).
            Some(Err(e)) => match e.strip_prefix("refused: ") {
                Some(r) => Err(CoreError::new(axum::http::StatusCode::UNPROCESSABLE_ENTITY, r)),
                None => Err(CoreError::unknown(e)),
            },
            None => Ok(json!({ "ok": true })),
        }
    }
    async fn raise(&self, _run: &Run, event: &str, data: Map<String, Value>) -> Result<(), CoreError> {
        self.raised.lock().push((event.to_string(), data));
        Ok(())
    }
}

/// Wake-ups by key, as the scheduler keeps its one-offs: the key being delivered (`.1`) is in
/// flight, and setting a one-off with that key again is dropped (the scheduler's upsert skips a
/// claimed row, and the insert hits the unique key), as on the real scheduler (LZT-3075).
#[derive(Default)]
struct MemTimers(Mutex<BTreeMap<String, (i64, Map<String, Value>)>>, Mutex<Option<String>>);

#[async_trait]
impl Timers for MemTimers {
    async fn set(&self, _run: &Run, key: &str, at: i64, data: Map<String, Value>) -> Result<(), CoreError> {
        if self.1.lock().as_deref() == Some(key) {
            return Ok(());
        }
        self.0.lock().insert(key.to_string(), (at, data));
        Ok(())
    }
    async fn cancel(&self, _run: &Run, key: &str) -> Result<(), CoreError> {
        self.0.lock().remove(key);
        Ok(())
    }
}

struct World {
    engine: Arc<Engine>,
    runs: Arc<MemRuns>,
    script: Arc<Script>,
    timers: Arc<MemTimers>,
    now: Arc<AtomicI64>,
}

const T0: i64 = 1_800_000_000_000;
const DAY: i64 = 86_400_000;

fn world(automations: Vec<Value>) -> World {
    world_with(automations, HashMap::new())
}

fn world_with(automations: Vec<Value>, rules: HashMap<String, TriggerRules>) -> World {
    let runs = Arc::new(MemRuns::default());
    let script = Arc::new(Script::default());
    let timers = Arc::new(MemTimers::default());
    let now = Arc::new(AtomicI64::new(T0));
    let n = now.clone();
    let engine = Arc::new(Engine {
        automations: Arc::new(MemAutomations(automations, rules)),
        runs: runs.clone(),
        actions: script.clone(),
        timers: timers.clone(),
        clock: Arc::new(move || n.load(Ordering::SeqCst)),
    });
    let _ = script.engine.set(engine.clone());
    let _ = script.clock.set(now.clone());
    World { engine, runs, script, timers, now }
}

impl World {
    async fn event(&self, name: &str, data: Value) -> Handled {
        self.engine.on_event("leadzumptwo", "FIN", false, name, data.as_object()).await.unwrap()
    }
    fn only_run(&self) -> Run {
        let runs = self.runs.runs.lock();
        assert_eq!(runs.len(), 1, "one run expected");
        runs.values().next().unwrap().clone()
    }
    /// Moves the clock to the earliest wake-up and delivers it.
    async fn fire_next_timer(&self) -> bool {
        let next = self.timers.0.lock().iter().min_by_key(|(_, (at, _))| *at).map(|(k, v)| (k.clone(), v.clone()));
        let Some((key, (at, data))) = next else { return false };
        self.timers.0.lock().remove(&key);
        self.now.store(at, Ordering::SeqCst);
        // In flight while it is delivered, as the scheduler's claim.
        *self.timers.1.lock() = Some(key);
        let woke = self.engine.wake("leadzumptwo", "FIN", false, Some(&data)).await.unwrap();
        *self.timers.1.lock() = None;
        woke
    }
    fn statuses(&self) -> Vec<String> {
        self.only_run().log.iter().map(|l| format!("{}:{}", l.node.clone().unwrap_or_default(), l.status)).collect()
    }
}

/// Deal created: send the welcome, wait up to two days for it to be read, then a task when it
/// was, a reminder when it was not.
fn follow_up() -> Value {
    json!({
        "name": "followUp", "title": "Follow up a new deal",
        "trigger": {"key": "DEAL_CREATED", "filter": {"field": "trigger.source", "operator": "NOT_EQUALS", "value": "IMPORT"}},
        "entry": {"subjectPath": "dealId", "oncePerSubject": true},
        "exitWhen": [{"key": "DEAL_CLOSED", "filter": {"field": "event.dealId", "operator": "EQUALS", "value": "{{trigger.dealId}}"}}],
        "start": "welcome",
        "nodes": {
            "welcome": {"type": "ACTION", "title": "Send welcome", "action": "Lz.waSend", "params": {"template": "welcome", "dealId": "{{trigger.dealId}}", "to": "Hi {{trigger.name}}"}},
            "hold": {"type": "WAIT", "title": "Wait for a read", "untilEvent": {"key": "WA_STATUS", "filter": {"operator": "AND", "conditions": [
                {"field": "event.messageId", "operator": "EQUALS", "value": "{{steps.welcome.messageId}}"},
                {"field": "event.status", "operator": "EQUALS", "value": "read"}]}}, "timeout": "P2D"},
            "read": {"type": "CHECK", "condition": {"field": "steps.hold.happened", "operator": "IS_TRUE"}},
            "task": {"type": "ACTION", "action": "Lz.taskCreate", "params": {"dealId": "{{trigger.dealId}}"}},
            "again": {"type": "ACTION", "action": "Lz.waSend", "params": {"template": "reminder"}},
            "done": {"type": "END"}
        },
        "transitions": [
            {"from": "welcome", "to": "hold"}, {"from": "hold", "to": "read"},
            {"from": "read", "to": "task", "branch": "yes"}, {"from": "read", "to": "again", "branch": "otherwise"},
            {"from": "task", "to": "done"}, {"from": "again", "to": "done"}
        ]
    })
}

// ---------------------------------------------------------------- the flows

#[tokio::test]
async fn read_in_time_takes_the_yes_path() {
    let w = world(vec![follow_up()]);
    w.script.answer("Lz.waSend", Ok(json!({"messageId": "wamid.7"})));
    let h = w.event("DEAL_CREATED", json!({"dealId": 42, "name": "Asha", "source": "WEB", "_schedule": {"kind": "once"}})).await;
    assert_eq!(h, Handled { started: 1, resumed: 0 });

    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Waiting);
    assert_eq!(run.subject.as_deref(), Some("42"));
    assert_eq!(run.waits["hold"].until, Some(T0 + 2 * DAY));
    assert!(run.context["trigger"].get("_schedule").is_none(), "the scheduler's marker is not trigger data");
    let sent = w.script.calls.lock()[0].1.clone();
    assert_eq!(Value::Object(sent), json!({"template": "welcome", "dealId": 42, "to": "Hi Asha"}));
    assert_eq!(w.timers.0.lock().len(), 1);

    // Another message's status, and this message delivered but not read: still waiting.
    assert_eq!(w.event("WA_STATUS", json!({"messageId": "wamid.other", "status": "read"})).await.resumed, 0);
    assert_eq!(w.event("WA_STATUS", json!({"messageId": "wamid.7", "status": "delivered"})).await.resumed, 0);
    assert_eq!(w.event("WA_STATUS", json!({"messageId": "wamid.7", "status": "read"})).await.resumed, 1);

    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert!(w.timers.0.lock().is_empty(), "the time limit is cancelled once the event came");
    assert_eq!(w.script.called(), vec!["Lz.waSend", "Lz.taskCreate"]);
    assert_eq!(run.context["steps"]["hold"]["event"]["status"], json!("read"));
    assert_eq!(
        w.statuses(),
        vec![":STARTED", "welcome:DONE", "hold:WAITING", "hold:HAPPENED", "read:DONE", "task:DONE", "done:DONE", ":DONE"]
    );
    assert_eq!(run.log.iter().find(|l| l.node.as_deref() == Some("read")).unwrap().branch.as_deref(), Some("yes"));
}

#[tokio::test]
async fn not_read_in_two_days_takes_the_otherwise_path() {
    let w = world(vec![follow_up()]);
    w.event("DEAL_CREATED", json!({"dealId": 42})).await;
    assert!(w.fire_next_timer().await);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert!(run.listen.is_empty());
    assert_eq!(w.script.called(), vec!["Lz.waSend", "Lz.waSend"]);
    assert_eq!(w.script.calls.lock()[1].1["template"], json!("reminder"));
    assert!(w.statuses().contains(&"hold:TIMED_OUT".to_string()));
    // A late status for a finished run changes nothing.
    assert_eq!(w.event("WA_STATUS", json!({"status": "read"})).await, Handled::default());
}

#[tokio::test]
async fn filters_once_per_subject_and_exits() {
    let w = world(vec![follow_up()]);
    assert_eq!(w.event("DEAL_CREATED", json!({"dealId": 1, "source": "IMPORT"})).await.started, 0, "the trigger filter holds it back");
    assert_eq!(w.event("DEAL_CREATED", json!({"dealId": 1})).await.started, 1);
    assert_eq!(w.event("DEAL_CREATED", json!({"dealId": 1})).await.started, 0, "once per deal");

    assert_eq!(w.event("DEAL_CLOSED", json!({"dealId": 2})).await.resumed, 0, "another deal closing changes nothing");
    assert_eq!(w.event("DEAL_CLOSED", json!({"dealId": 1})).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Cancelled);
    assert!(run.error.as_deref().unwrap().contains("DEAL_CLOSED"));
    assert!(w.timers.0.lock().is_empty(), "the wake-up is cancelled with the run");
    assert!(!w.fire_next_timer().await);
}

/// LZT-2608: an automation without `entry.subjectPath` (made by the AI assistant, or saved
/// before the page filled it in) takes its trigger's subject path from the catalog, so its runs
/// still show on the deal; its own path, when set, wins; a trigger without one leaves no subject.
#[tokio::test]
async fn a_missing_subject_path_falls_back_to_the_triggers() {
    let auto = |name: &str, key: &str, entry: Value| {
        json!({"name": name, "trigger": {"key": key}, "entry": entry, "start": "a",
            "nodes": {"a": {"type": "ACTION", "action": "Ns.note"}}, "transitions": []})
    };
    let w = world(vec![
        auto("noEntry", "DEAL_MOVED", Value::Null),
        auto("blankPath", "DEAL_MOVED", json!({"subjectPath": " ", "oncePerSubject": true})),
        auto("ownPath", "DEAL_MOVED", json!({"subjectPath": "ownerId"})),
        auto("noCatalogPath", "NOTE_ADDED", Value::Null),
    ]);
    assert_eq!(w.event("DEAL_MOVED", json!({"dealId": 42, "ownerId": 7})).await.started, 3);
    assert_eq!(w.event("NOTE_ADDED", json!({"dealId": 42})).await.started, 1);
    let subjects: BTreeMap<String, Option<String>> = w.runs.runs.lock().values().map(|r| (r.automation.clone(), r.subject.clone())).collect();
    assert_eq!(subjects["noEntry"].as_deref(), Some("42"));
    assert_eq!(subjects["blankPath"].as_deref(), Some("42"));
    assert_eq!(subjects["ownPath"].as_deref(), Some("7"), "the automation's own path wins");
    assert_eq!(subjects["noCatalogPath"], None);
    // Once per subject now has a subject to count by.
    assert_eq!(w.event("DEAL_MOVED", json!({"dealId": 42, "ownerId": 7})).await.started, 2, "blankPath ran for deal 42 already");
}

#[tokio::test]
async fn stale_and_unknown_wake_ups_are_ignored() {
    let w = world(vec![follow_up()]);
    w.event("DEAL_CREATED", json!({"dealId": 5})).await;
    let run = w.only_run();
    let mut data = Map::new();
    data.insert("runId".into(), json!(run.id));
    data.insert("node".into(), json!("hold"));
    data.insert("timer".into(), json!("auto-not-this-one"));
    assert!(!w.engine.wake("leadzumptwo", "FIN", false, Some(&data)).await.unwrap());
    // The right timer, but raised for another client, app or surface: not this run's.
    let real = w.timers.0.lock().values().next().unwrap().1.clone();
    assert!(!w.engine.wake("leadzumptwo", "FIN2", false, Some(&real)).await.unwrap());
    assert!(!w.engine.wake("adzumptwo", "FIN", false, Some(&real)).await.unwrap());
    assert!(!w.engine.wake("leadzumptwo", "FIN", true, Some(&real)).await.unwrap());
    assert_eq!(w.only_run().status, RunStatus::Waiting);
    data.insert("runId".into(), json!("nope"));
    assert!(!w.engine.wake("leadzumptwo", "FIN", false, Some(&data)).await.unwrap());
    assert!(!w.engine.wake("leadzumptwo", "FIN", false, None).await.unwrap());
    assert_eq!(w.only_run().status, RunStatus::Waiting);
    assert!(w.engine.wake("leadzumptwo", "FIN", false, Some(&real)).await.unwrap(), "its own wake-up still works");
}

#[tokio::test]
async fn a_refusal_fails_the_step_at_once() {
    let flow = |on_fail: &str| json!({
        "name": "notify", "trigger": {"key": "E"}, "start": "a",
        "nodes": {"a": {"type": "ACTION", "title": "Email the customer", "action": "Ns.mail", "onFail": on_fail}, "b": {"type": "ACTION", "action": "Ns.after"}},
        "transitions": [{"from": "a", "to": "b"}]
    });
    let w = world(vec![flow("STOP")]);
    w.script.answer("Ns.mail", Err("refused: There is no address to send to."));
    w.event("E", json!({})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Failed, "no retry for an answer that will not change");
    assert_eq!(run.error.as_deref(), Some("\"Email the customer\" did not work: There is no address to send to."));
    assert!(w.timers.0.lock().is_empty());
    assert_eq!(w.script.called(), vec!["Ns.mail"]);

    let w = world(vec![flow("CONTINUE")]);
    w.script.answer("Ns.mail", Err("refused: NO_ADDRESS"));
    w.event("E", json!({})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert_eq!(run.context["steps"]["a"]["failed"], json!(true));
    assert_eq!(w.script.called(), vec!["Ns.mail", "Ns.after"]);
}

#[tokio::test]
async fn a_failing_action_is_tried_again_then_stops_the_run() {
    let flow = json!({
        "name": "notify", "trigger": {"key": "E"}, "start": "a",
        "nodes": {"a": {"type": "ACTION", "title": "Tell the owner", "action": "Ns.flaky"}, "b": {"type": "ACTION", "action": "Ns.after"}},
        "transitions": [{"from": "a", "to": "b"}]
    });
    let w = world(vec![flow.clone()]);
    w.script.answer("Ns.flaky", Err("busy"));
    w.script.answer("Ns.flaky", Err("busy"));
    w.event("E", json!({})).await;
    assert_eq!(w.only_run().waits["a"].until, Some(T0 + 60_000));
    assert!(w.fire_next_timer().await);
    assert_eq!(w.only_run().waits["a"].until, Some(T0 + 60_000 + 120_000), "the wait doubles");
    assert!(w.fire_next_timer().await);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert!(run.attempts.is_empty());
    assert_eq!(w.script.called(), vec!["Ns.flaky", "Ns.flaky", "Ns.flaky", "Ns.after"]);

    let w = world(vec![flow]);
    for _ in 0..=MAX_RETRIES {
        w.script.answer("Ns.flaky", Err("down"));
    }
    w.event("E", json!({})).await;
    while w.fire_next_timer().await {}
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Failed);
    assert_eq!(run.error.as_deref(), Some("\"Tell the owner\" did not work: down"));
    assert_eq!(w.script.called().len(), 1 + MAX_RETRIES as usize);
    assert!(!w.script.called().contains(&"Ns.after".to_string()));
}

/// LZT-3154: 63 sends due at the same second were cut off at 300 s and their runs failed for good.
#[tokio::test]
async fn a_step_out_of_time_is_tried_again_and_one_out_of_steps_is_not() {
    let flow = json!({
        "name": "send", "trigger": {"key": "E"}, "start": "a",
        "nodes": {"a": {"type": "ACTION", "action": "Ns.slow"}, "b": {"type": "ACTION", "action": "Ns.after"}},
        "transitions": [{"from": "a", "to": "b"}]
    });
    let w = world(vec![flow.clone()]);
    w.script.takes.lock().insert("Ns.slow".into(), 300_000);
    w.script.answer("Ns.slow", Err("limit TIME"));
    w.event("E", json!({})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Waiting);
    assert_eq!(run.waits["a"].until, Some(T0 + 300_000 + 60_000), "a minute after it was cut off, not after it began");
    assert!(w.fire_next_timer().await);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert_eq!(w.script.called(), vec!["Ns.slow", "Ns.slow", "Ns.after"]);
    assert_eq!(w.statuses(), vec![":STARTED", "a:RETRY", "a:DONE", "b:DONE", ":DONE"]);

    // It still ends as failed when every try runs out of time.
    let w = world(vec![flow.clone()]);
    for _ in 0..=MAX_RETRIES {
        w.script.answer("Ns.slow", Err("limit TIME"));
    }
    w.event("E", json!({})).await;
    while w.fire_next_timer().await {}
    assert_eq!(w.only_run().status, RunStatus::Failed);
    assert_eq!(w.script.called().len(), 1 + MAX_RETRIES as usize);

    // Too many steps, or the action's own "no": the same again, so no second try.
    for no in ["limit STEPS", "refused: opted out"] {
        let w = world(vec![flow.clone()]);
        w.script.answer("Ns.slow", Err(no));
        w.event("E", json!({})).await;
        assert_eq!(w.only_run().status, RunStatus::Failed, "{no}");
        assert_eq!(w.script.called(), vec!["Ns.slow"], "{no}");
    }
}

/// LZT-3154: a run saved as running at its step, as a worker that dies in the middle leaves it.
fn left_running(w: &World, node: &str) -> i64 {
    let mut runs = w.runs.runs.lock();
    let run = runs.values_mut().next().unwrap();
    run.status = RunStatus::Running;
    run.waits.clear();
    run.ready = vec![node.into()];
    run.updated_at = w.now.load(Ordering::SeqCst);
    run.version
}

async fn resume(w: &World, client: &str, version: i64) -> bool {
    let id = w.only_run().id;
    w.engine.wake("leadzumptwo", client, false, json!({ "runId": id, "resume": version }).as_object()).await.unwrap()
}

#[tokio::test]
async fn a_run_whose_worker_died_goes_on_and_a_step_that_kills_it_every_time_ends_it() {
    let flow = json!({
        "name": "send", "trigger": {"key": "E"}, "start": "w",
        "nodes": {"w": {"type": "WAIT", "for": "PT1H"}, "a": {"type": "ACTION", "title": "Send", "action": "Ns.send"}, "b": {"type": "ACTION", "action": "Ns.after"}},
        "transitions": [{"from": "w", "to": "a"}, {"from": "a", "to": "b"}]
    });
    let w = world(vec![flow.clone()]);
    w.event("E", json!({})).await;
    w.timers.0.lock().clear();
    let v = left_running(&w, "a");
    assert!(!resume(&w, "FIN", v).await, "its worker may still be at it");
    w.now.fetch_add(STUCK_AFTER_MS, Ordering::SeqCst);
    assert!(!resume(&w, "FIN", v - 1).await, "it moved on since it was seen");
    assert!(!resume(&w, "FIN2", v).await, "another client's");
    assert!(w.script.called().is_empty());
    assert!(resume(&w, "FIN", v).await);
    assert!(!resume(&w, "FIN", v).await, "handed out twice, taken once");
    assert_eq!(w.only_run().waits["a"].kind, WaitKind::Retry);
    assert!(w.fire_next_timer().await);
    assert_eq!(w.only_run().status, RunStatus::Done);
    assert_eq!(w.script.called(), vec!["Ns.send", "Ns.after"]);

    let w = world(vec![flow]);
    w.event("E", json!({})).await;
    for _ in 0..=MAX_RETRIES {
        w.timers.0.lock().clear();
        let v = left_running(&w, "a");
        w.now.fetch_add(STUCK_AFTER_MS, Ordering::SeqCst);
        assert!(resume(&w, "FIN", v).await);
    }
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Failed);
    assert_eq!(run.error.as_deref(), Some("\"Send\" did not work: The server stopped in the middle of this step."));
    assert!(w.script.called().is_empty());
}

#[tokio::test]
async fn on_fail_continue_goes_on() {
    let w = world(vec![json!({
        "name": "n", "trigger": {"key": "E"}, "start": "a",
        "nodes": {"a": {"type": "ACTION", "action": "Ns.x", "onFail": "CONTINUE"}, "b": {"type": "ACTION", "action": "Ns.y"}},
        "transitions": [{"from": "a", "to": "b"}]
    })]);
    for _ in 0..=MAX_RETRIES {
        w.script.answer("Ns.x", Err("no"));
    }
    w.event("E", json!({})).await;
    while w.fire_next_timer().await {}
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert_eq!(run.context["steps"]["a"], json!({"failed": true, "error": "no"}));
    assert_eq!(w.script.called().last().unwrap(), "Ns.y");
}

#[tokio::test]
async fn lanes_split_and_join() {
    let w = world(vec![json!({
        "name": "both", "trigger": {"key": "E"}, "start": "s",
        "nodes": {
            "s": {"type": "SPLIT"},
            "mail": {"type": "ACTION", "action": "core:sendEmail"},
            "pause": {"type": "WAIT", "for": "PT1H"},
            "note": {"type": "ACTION", "action": "Ns.note"},
            "j": {"type": "JOIN"},
            "last": {"type": "ACTION", "action": "Ns.last"}
        },
        "transitions": [
            {"from": "s", "to": "mail"}, {"from": "s", "to": "pause"}, {"from": "pause", "to": "note"},
            {"from": "mail", "to": "j"}, {"from": "note", "to": "j"}, {"from": "j", "to": "last"}
        ]
    })]);
    w.event("E", json!({})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Waiting);
    assert_eq!(run.arrivals.get("j"), Some(&1), "one lane is at the join");
    assert_eq!(w.script.called(), vec!["core:sendEmail"]);
    assert!(w.fire_next_timer().await);
    assert_eq!(w.only_run().status, RunStatus::Done);
    assert_eq!(w.script.called(), vec!["core:sendEmail", "Ns.note", "Ns.last"], "the join goes on once, when both lanes are in");
}

#[tokio::test]
async fn a_delivery_that_loses_the_race_runs_nothing() {
    let w = world(vec![follow_up()]);
    *w.runs.race_next_save.lock() = true;
    w.event("DEAL_CREATED", json!({"dealId": 9})).await;
    assert!(w.script.called().is_empty(), "the claim before the action failed, so the action did not run");
}

#[tokio::test]
async fn a_test_run_waits_a_minute_at_most() {
    let w = world(vec![]);
    let run = w.engine.start("leadzumptwo", "FIN", true, &follow_up(), &json!({"dealId": 3}), true).await.unwrap().unwrap();
    assert!(run.test && run.draft);
    assert_eq!(run.once_key, None, "a test run never uses up the deal's one run");
    assert_eq!(run.waits["hold"].until, Some(T0 + TEST_WAIT_SECONDS * 1000));
}

#[tokio::test]
async fn a_test_run_can_use_the_live_data_or_the_draft_copy() {
    let w = world(vec![]);
    let live = w.engine.start_test("leadzumptwo", "FIN", false, &follow_up(), &json!({"dealId": 3}), 142).await.unwrap().unwrap();
    assert!(live.test && !live.draft, "a live test reads and writes the real records");
    assert_eq!(live.test_user, Some(142));
    assert_eq!(live.waits["hold"].until, Some(T0 + TEST_WAIT_SECONDS * 1000), "its waits are still cut short");
    let draft = w.engine.start_test("leadzumptwo", "FIN", true, &follow_up(), &json!({"dealId": 4}), 142).await.unwrap().unwrap();
    assert!(draft.test && draft.draft);
}

#[tokio::test]
async fn waits_until_a_time_and_broken_waits() {
    let at = "2027-01-15T10:00:00Z";
    let w = world(vec![json!({
        "name": "visit", "trigger": {"key": "E"}, "start": "w",
        "nodes": {"w": {"type": "WAIT", "until": "{{trigger.visitAt}}"}, "a": {"type": "ACTION", "action": "Ns.remind"}},
        "transitions": [{"from": "w", "to": "a"}]
    })]);
    w.event("E", json!({"visitAt": at})).await;
    assert_eq!(w.only_run().waits["w"].until, super::super::expr::instant(&json!(at)));

    // A time already past goes straight on.
    let w2 = world(vec![json!({
        "name": "visit", "trigger": {"key": "E"}, "start": "w",
        "nodes": {"w": {"type": "WAIT", "until": "{{trigger.visitAt}}"}, "a": {"type": "ACTION", "action": "Ns.remind"}},
        "transitions": [{"from": "w", "to": "a"}]
    })]);
    w2.event("E", json!({"visitAt": "2020-01-01"})).await;
    assert_eq!(w2.only_run().status, RunStatus::Done);
    assert_eq!(w2.script.called(), vec!["Ns.remind"]);

    // No time at all: the run stops and says why.
    let w3 = world(vec![json!({"name": "v", "title": "x", "trigger": {"key": "E"}, "start": "w", "nodes": {"w": {"type": "WAIT", "title": "Until the visit", "until": "{{trigger.nothing}}"}}})]);
    w3.event("E", json!({})).await;
    let run = w3.only_run();
    assert_eq!(run.status, RunStatus::Failed);
    assert_eq!(run.error.as_deref(), Some("\"Until the visit\" cannot wait: the time to wait until is not a time."));
}

#[tokio::test]
async fn a_runaway_is_stopped() {
    let w = world(vec![json!({
        "name": "spin", "trigger": {"key": "E"}, "start": "c",
        "nodes": {"c": {"type": "CHECK", "condition": {"operator": "AND", "conditions": []}}},
        "transitions": [{"from": "c", "to": "c", "branch": "yes"}]
    })]);
    w.event("E", json!({})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Failed);
    assert!(run.error.unwrap().contains("too many steps"));
}

#[tokio::test]
async fn a_wait_with_no_time_limit_listens_until_the_event() {
    let w = world(vec![json!({
        "name": "reply", "trigger": {"key": "E"}, "start": "w",
        "nodes": {"w": {"type": "WAIT", "untilEvent": {"key": "REPLY"}}, "a": {"type": "ACTION", "action": "Ns.thank"}},
        "transitions": [{"from": "w", "to": "a"}]
    })]);
    w.event("E", json!({})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Waiting);
    assert!(w.timers.0.lock().is_empty());
    assert_eq!(w.event("REPLY", json!({"text": "yes"})).await.resumed, 1);
    assert_eq!(w.only_run().status, RunStatus::Done);
    assert_eq!(w.script.called(), vec!["Ns.thank"]);
}

#[tokio::test]
async fn a_run_stopped_by_hand_cancels_its_wake_up() {
    let w = world(vec![follow_up()]);
    w.event("DEAL_CREATED", json!({"dealId": 8})).await;
    let id = w.only_run().id;
    let run = w.engine.cancel(&id, "Stopped by user 7.").await.unwrap().unwrap();
    assert_eq!(run.status, RunStatus::Cancelled);
    assert!(w.timers.0.lock().is_empty());
    assert_eq!(w.engine.cancel(&id, "again").await.unwrap(), None, "a finished run cannot be stopped again");
}

#[tokio::test]
async fn an_event_the_action_causes_before_the_wait_parks_is_not_lost() {
    let w = world(vec![json!({
        "name": "echo", "trigger": {"key": "E"}, "start": "send",
        "nodes": {
            "send": {"type": "ACTION", "action": "Ns.echo", "params": {"n": "{{trigger.n}}"}},
            "hear": {"type": "WAIT", "timeout": "PT2M",
                     "untilEvent": {"key": "ECHO", "filter": {"field": "event.n", "operator": "EQUALS", "value": "{{trigger.n}}"}}},
            "after": {"type": "ACTION", "action": "Ns.after"}
        },
        "transitions": [{"from": "send", "to": "hear"}, {"from": "hear", "to": "after"}]
    })]);
    w.event("E", json!({"n": 5})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done, "{:?}", w.statuses());
    assert!(w.statuses().contains(&"hear:HAPPENED".to_string()), "{:?}", w.statuses());
    assert_eq!(w.script.called(), vec!["Ns.echo", "Ns.after"]);
    assert!(w.timers.0.lock().is_empty(), "the time limit is cancelled");
    assert!(w.runs.inbox.lock().is_empty(), "the kept event was taken");
    assert!(run.listen.is_empty());

    // An early event that does not match the filter is kept, looked at, and does not resume.
    let w = world(vec![json!({
        "name": "echo", "trigger": {"key": "E"}, "start": "send",
        "nodes": {
            "send": {"type": "ACTION", "action": "Ns.echo", "params": {"n": 1}},
            "hear": {"type": "WAIT", "timeout": "PT2M",
                     "untilEvent": {"key": "ECHO", "filter": {"field": "event.n", "operator": "EQUALS", "value": 2}}}
        },
        "transitions": [{"from": "send", "to": "hear"}]
    })]);
    w.event("E", json!({})).await;
    assert_eq!(w.only_run().status, RunStatus::Waiting);
    assert!(w.runs.inbox.lock().is_empty());
}

#[tokio::test]
async fn an_event_that_loses_a_save_looks_again() {
    let w = world(vec![follow_up()]);
    w.script.answer("Lz.waSend", Ok(json!({"messageId": "wamid.9"})));
    w.event("DEAL_CREATED", json!({"dealId": 77})).await;
    // Another delivery saves first, once: the event's resume must not be lost.
    *w.runs.race_next_save.lock() = true;
    assert_eq!(w.event("WA_STATUS", json!({"messageId": "wamid.9", "status": "read"})).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done, "{:?}", w.statuses());
    assert_eq!(w.script.called(), vec!["Lz.waSend", "Lz.taskCreate"]);

    // The same for a wake-up.
    let w = world(vec![follow_up()]);
    w.event("DEAL_CREATED", json!({"dealId": 78})).await;
    *w.runs.race_next_save.lock() = true;
    assert!(w.fire_next_timer().await);
    assert_eq!(w.only_run().status, RunStatus::Done);
}

// ---------------------------------------------------------------- LZT-2908

/// A deal's automation that waits a day for nothing, stopped by a WhatsApp reply.
fn stop_on_reply(exit: Value) -> Value {
    json!({
        "name": "nurture", "trigger": {"key": "DEAL_MOVED"}, "exitWhen": [exit], "start": "w",
        "nodes": {"w": {"type": "WAIT", "untilEvent": {"key": "NEVER"}, "timeout": "P1D"}, "a": {"type": "ACTION", "action": "Ns.after"}},
        "transitions": [{"from": "w", "to": "a"}]
    })
}

#[tokio::test]
async fn a_reply_stops_only_its_own_deals_run() {
    let w = world(vec![stop_on_reply(json!({"key": "WA_REPLY", "filter": {"field": "event.intent", "operator": "EQUALS", "value": "not_interested"}}))]);
    w.event("DEAL_MOVED", json!({"dealId": 1})).await;
    let run = w.only_run();
    assert_eq!(run.subject_kind.as_deref(), Some("deal"));
    assert_eq!(run.listen[0].subject_path.as_deref(), Some("dealId"));

    assert_eq!(w.event("WA_REPLY", json!({"dealId": 2, "intent": "not_interested"})).await.resumed, 0, "another deal's reply");
    assert_eq!(w.event("WA_REPLY", json!({"dealId": 1, "intent": "call_later"})).await.resumed, 0, "another intent");
    assert_eq!(w.event("WA_REPLY", json!({"dealId": 1, "intent": "not_interested"})).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Cancelled);
    assert!(run.error.as_deref().unwrap().contains("WA_REPLY"));
    assert!(w.script.called().is_empty());
}

#[tokio::test]
async fn any_record_and_other_kinds_hear_every_record() {
    let w = world(vec![stop_on_reply(json!({"key": "WA_REPLY", "anyRecord": true}))]);
    w.event("DEAL_MOVED", json!({"dealId": 1})).await;
    assert_eq!(w.only_run().listen[0].subject_path, None);
    assert_eq!(w.event("WA_REPLY", json!({"dealId": 2})).await.resumed, 1);

    // A task's event is not about the run's deal: its own `dealId` is not compared.
    let w = world(vec![stop_on_reply(json!({"key": "TASK_DONE"}))]);
    w.event("DEAL_MOVED", json!({"dealId": 1})).await;
    assert_eq!(w.only_run().listen[0].subject_path, None);
    assert_eq!(w.event("TASK_DONE", json!({"dealId": 9})).await.resumed, 1);
}

#[tokio::test]
async fn a_wait_for_a_reply_hears_only_its_own_deal() {
    let w = world(vec![json!({
        "name": "ask", "trigger": {"key": "DEAL_MOVED"}, "start": "w",
        "nodes": {"w": {"type": "WAIT", "untilEvent": {"key": "WA_REPLY"}, "timeout": "P1D"}, "a": {"type": "ACTION", "action": "Ns.thank"}},
        "transitions": [{"from": "w", "to": "a"}]
    })]);
    w.event("DEAL_MOVED", json!({"dealId": 1})).await;
    assert_eq!(w.event("WA_REPLY", json!({"dealId": 2, "text": "yes"})).await.resumed, 0);
    assert_eq!(w.only_run().status, RunStatus::Waiting);
    assert_eq!(w.event("WA_REPLY", json!({"dealId": 1, "text": "yes"})).await.resumed, 1);
    assert_eq!(w.only_run().status, RunStatus::Done);
    assert_eq!(w.script.called(), vec!["Ns.thank"]);
}

fn starter(name: &str, key: &str, target: &str) -> Value {
    json!({
        "name": name, "trigger": {"key": key, "filter": {"field": "trigger.never", "operator": "IS_TRUE"}}, "start": "s",
        "nodes": {"s": {"type": "ACTION", "title": "Start next", "action": START_AUTOMATION, "params": {"automation": target}},
                  "n": {"type": "ACTION", "action": "Ns.note", "params": {"by": "{{trigger.startedBy.automation}}"}}},
        "transitions": [{"from": "s", "to": "n"}]
    })
}

fn run_of(w: &World, name: &str) -> Run {
    w.runs.runs.lock().values().find(|r| r.automation == name).cloned().expect("a run of it")
}

#[tokio::test]
async fn start_another_automation_runs_it_on_the_same_deal() {
    let first = json!({
        "name": "first", "trigger": {"key": "DEAL_MOVED"}, "start": "s",
        "nodes": {"s": {"type": "ACTION", "action": START_AUTOMATION, "params": {"automation": "second"}}}, "transitions": []
    });
    let second = json!({
        "name": "second", "trigger": {"key": "DEAL_MOVED", "filter": {"field": "trigger.never", "operator": "IS_TRUE"}},
        "entry": {"oncePerSubject": true}, "start": "n",
        "nodes": {"n": {"type": "ACTION", "action": "Ns.note", "params": {"by": "{{trigger.startedBy.automation}}", "deal": "{{trigger.dealId}}"}}},
        "transitions": []
    });
    let w = world(vec![first, second]);
    assert_eq!(w.event("DEAL_MOVED", json!({"dealId": 7})).await.started, 1, "second's own filter holds it back from the event");
    let a = run_of(&w, "first");
    let b = run_of(&w, "second");
    assert_eq!(a.status, RunStatus::Done);
    assert_eq!(a.context["steps"]["s"]["started"], json!(true));
    assert_eq!(a.context["steps"]["s"]["runId"], json!(b.id));
    assert_eq!(b.status, RunStatus::Done, "the started one ignores its trigger filter");
    assert_eq!(b.subject.as_deref(), Some("7"));
    assert_eq!(b.context["trigger"]["startedBy"]["chain"], json!(["first"]));
    assert_eq!(Value::Object(w.script.calls.lock()[0].1.clone()), json!({"by": "first", "deal": 7}));

    // Once per deal still holds for the started one.
    w.event("DEAL_MOVED", json!({"dealId": 7})).await;
    let firsts: Vec<Run> = w.runs.runs.lock().values().filter(|r| r.automation == "first").cloned().collect();
    assert!(firsts.iter().any(|r| r.context["steps"]["s"] == json!({"started": false, "reason": "ALREADY_RAN"})));
}

#[tokio::test]
async fn start_another_automation_never_loops() {
    // Itself.
    let mut own = starter("me", "DEAL_MOVED", "me");
    own["trigger"] = json!({"key": "DEAL_MOVED"});
    let w = world(vec![own]);
    w.event("DEAL_MOVED", json!({"dealId": 1})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Failed);
    assert!(run.error.as_deref().unwrap().contains("cannot start itself"));

    // a starts b, b starts a: b's step is refused.
    let mut a = starter("a", "DEAL_MOVED", "b");
    a["trigger"] = json!({"key": "DEAL_MOVED"});
    let w = world(vec![a, starter("b", "X", "a")]);
    w.event("DEAL_MOVED", json!({"dealId": 1})).await;
    assert_eq!(w.runs.runs.lock().len(), 2);
    let b = run_of(&w, "b");
    assert_eq!(b.status, RunStatus::Failed);
    assert!(b.error.as_deref().unwrap().contains("loop"), "{:?}", b.error);

    // A long chain stops at MAX_START_CHAIN.
    let names: Vec<String> = (0..=MAX_START_CHAIN + 1).map(|i| format!("c{i}")).collect();
    let mut chain: Vec<Value> = names.windows(2).map(|p| starter(&p[0], "X", &p[1])).collect();
    chain[0]["trigger"] = json!({"key": "DEAL_MOVED"});
    let w = world(chain);
    w.event("DEAL_MOVED", json!({"dealId": 1})).await;
    let runs = w.runs.runs.lock().len();
    assert_eq!(runs, MAX_START_CHAIN + 1);
    let last = run_of(&w, &names[MAX_START_CHAIN]);
    assert!(last.error.as_deref().unwrap().contains("Too many"), "{:?}", last.error);

    // A missing or paused target.
    let mut gone = starter("g", "DEAL_MOVED", "nowhere");
    gone["trigger"] = json!({"key": "DEAL_MOVED"});
    let mut paused = starter("p", "X", "z");
    paused["paused"] = json!(true);
    let mut to_paused = starter("t", "DEAL_MOVED", "p");
    to_paused["trigger"] = json!({"key": "DEAL_MOVED"});
    let w = world(vec![gone, paused, to_paused]);
    w.event("DEAL_MOVED", json!({"dealId": 1})).await;
    assert!(run_of(&w, "g").error.as_deref().unwrap().contains("no automation \"nowhere\""));
    assert_eq!(run_of(&w, "t").context["steps"]["s"], json!({"started": false, "reason": "PAUSED"}));
}

// ---------------------------------------------------------------- WAIT untilTime (LZT-3031)

/// Booked: wait until a time worked out from the appointment, then remind; `missed` (when drawn)
/// goes to a note instead.
fn reminder(until_time: Value, if_passed: Option<&str>, missed: bool) -> Value {
    let mut wait = json!({"type": "WAIT", "title": "Day before", "untilTime": until_time});
    if let Some(p) = if_passed {
        wait["ifPassed"] = json!(p);
    }
    let mut links = vec![json!({"from": "w", "to": "a"})];
    if missed {
        links.push(json!({"from": "w", "to": "late", "branch": "missed"}));
    }
    json!({
        "name": "remind", "trigger": {"key": "BOOKED"}, "start": "w",
        "nodes": {"w": wait, "a": {"type": "ACTION", "action": "Ns.remind"}, "late": {"type": "ACTION", "action": "Ns.late"}},
        "transitions": links
    })
}

fn ms(rfc3339: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(rfc3339).unwrap().timestamp_millis()
}

#[tokio::test]
async fn until_time_waits_an_offset_before_or_after() {
    // T0 is 2027-01-15 08:00 UTC; the visit three days later.
    let visit = T0 + 3 * DAY;
    let w = world(vec![reminder(json!({"from": "{{event.visitAt}}", "offset": "-PT24H"}), None, true)]);
    w.event("BOOKED", json!({"visitAt": visit})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Waiting);
    assert_eq!(run.waits["w"].until, Some(visit - DAY));
    assert_eq!(run.context["steps"]["w"], json!({"waited": false, "at": (visit - DAY) / 1000, "skipped": false}));
    assert!(w.fire_next_timer().await);
    assert_eq!(w.script.called(), vec!["Ns.remind"], "the normal path, never the missed one");
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert_eq!(run.context["steps"]["w"], json!({"waited": true, "at": (visit - DAY) / 1000, "skipped": false}));

    // After, and `trigger.x` reads the same value as `event.x`.
    let w = world(vec![reminder(json!({"from": "{{trigger.visitAt}}", "offset": "PT2H"}), None, false)]);
    w.event("BOOKED", json!({"visitAt": "2027-01-18T08:00:00Z"})).await;
    assert_eq!(w.only_run().waits["w"].until, Some(visit + 2 * 3_600_000));
}

#[tokio::test]
async fn until_time_sets_the_clock_in_the_zone() {
    let visit = json!({"visitAt": "2027-01-20T05:00:00Z"}); // 10:30 in Kolkata
    let at = |tz: Option<&str>| {
        let mut u = json!({"from": "{{event.visitAt}}", "offset": "-P1D", "at": "18:00"});
        if let Some(z) = tz {
            u["tz"] = json!(z);
        }
        reminder(u, None, false)
    };
    let w = world(vec![at(None)]);
    w.event("BOOKED", visit.clone()).await;
    assert_eq!(w.only_run().waits["w"].until, Some(ms("2027-01-19T18:00:00+05:30")), "Asia/Kolkata when the step names no zone");
    let w = world(vec![at(Some("Europe/London"))]);
    w.event("BOOKED", visit).await;
    assert_eq!(w.only_run().waits["w"].until, Some(ms("2027-01-19T18:00:00Z")));
}

#[tokio::test]
async fn until_time_moves_out_of_quiet_hours() {
    // An hour before a 22:30 visit is 21:30, inside 21:00 to 08:00: the next morning at 08:00.
    let w = world(vec![reminder(json!({"from": "{{event.visitAt}}", "offset": "-PT1H", "quiet": {"from": "21:00", "to": "08:00"}}), None, false)]);
    w.event("BOOKED", json!({"visitAt": "2027-01-20T22:30:00+05:30"})).await;
    assert_eq!(w.only_run().waits["w"].until, Some(ms("2027-01-21T08:00:00+05:30")));
    // Two hours before is 20:30, outside: kept.
    let w = world(vec![reminder(json!({"from": "{{event.visitAt}}", "offset": "-PT2H", "quiet": {"from": "21:00", "to": "08:00"}}), None, false)]);
    w.event("BOOKED", json!({"visitAt": "2027-01-20T22:30:00+05:30"})).await;
    assert_eq!(w.only_run().waits["w"].until, Some(ms("2027-01-20T20:30:00+05:30")));
}

#[tokio::test]
async fn a_passed_time_skips_by_the_missed_path() {
    // Booked an hour ahead: "24 hours before" has passed.
    let w = world(vec![reminder(json!({"from": "{{event.visitAt}}", "offset": "-PT24H"}), Some("skip"), true)]);
    w.event("BOOKED", json!({"visitAt": T0 + 3_600_000})).await;
    assert_eq!(w.script.called(), vec!["Ns.late"], "the reminder is never sent late");
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert_eq!(run.context["steps"]["w"], json!({"waited": false, "at": (T0 + 3_600_000 - DAY) / 1000, "skipped": true}));
    let skipped = run.log.iter().find(|l| l.status == "SKIPPED").expect("logged");
    assert_eq!((skipped.node.as_deref(), skipped.branch.as_deref()), (Some("w"), Some(BRANCH_MISSED)));
    assert_eq!(skipped.error.as_deref(), Some(SKIPPED_NOTE));
    assert_eq!(skipped.until, Some(T0 + 3_600_000 - DAY));
}

#[tokio::test]
async fn a_skip_without_a_missed_path_ends_that_path() {
    let w = world(vec![reminder(json!({"from": "{{event.visitAt}}", "offset": "-PT24H"}), Some("skip"), false)]);
    w.event("BOOKED", json!({"visitAt": T0 + 3_600_000})).await;
    assert!(w.script.called().is_empty());
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done, "as an END would");
    assert_eq!(run.error, None);
    assert_eq!(w.statuses(), vec![":STARTED", "w:SKIPPED", ":DONE"]);
    assert_eq!(run.log[1].error.as_deref(), Some("skipped: the time had passed"));
}

#[tokio::test]
async fn a_passed_time_goes_on_now_by_default() {
    for if_passed in [None, Some("now")] {
        let w = world(vec![reminder(json!({"from": "{{event.visitAt}}", "offset": "-PT24H"}), if_passed, true)]);
        w.event("BOOKED", json!({"visitAt": T0 + 3_600_000})).await;
        assert_eq!(w.script.called(), vec!["Ns.remind"], "{if_passed:?}: on at once, not by the missed path");
        assert_eq!(w.only_run().context["steps"]["w"]["skipped"], json!(false));
        assert_eq!(w.statuses(), vec![":STARTED", "w:DONE", "a:DONE", ":DONE"]);
    }
    // A time that is exactly now has come: it goes on, or skips.
    let w = world(vec![reminder(json!({"from": "{{event.visitAt}}"}), Some("skip"), true)]);
    w.event("BOOKED", json!({"visitAt": T0})).await;
    assert_eq!(w.script.called(), vec!["Ns.late"]);
}

#[tokio::test]
async fn a_wait_until_can_skip_too() {
    let w = world(vec![json!({
        "name": "visit", "trigger": {"key": "E"}, "start": "w",
        "nodes": {"w": {"type": "WAIT", "until": "{{trigger.visitAt}}", "ifPassed": "skip"}, "a": {"type": "ACTION", "action": "Ns.remind"}, "late": {"type": "ACTION", "action": "Ns.late"}},
        "transitions": [{"from": "w", "to": "a"}, {"from": "w", "to": "late", "branch": "missed"}]
    })]);
    w.event("E", json!({"visitAt": "2020-01-01"})).await;
    assert_eq!(w.script.called(), vec!["Ns.late"]);
    assert_eq!(w.only_run().context["steps"]["w"], json!({"waited": false, "skipped": true}));
}

#[tokio::test]
async fn a_broken_until_time_stops_the_run() {
    let fails = |u: Value, data: Value| async move {
        let w = world(vec![reminder(u, None, false)]);
        w.event("BOOKED", data).await;
        let run = w.only_run();
        assert_eq!(run.status, RunStatus::Failed);
        assert!(w.script.called().is_empty());
        run.error.unwrap()
    };
    assert_eq!(
        fails(json!({"from": "{{event.nothing}}"}), json!({})).await,
        "\"Day before\" cannot wait: the date and time to wait for is not a time."
    );
    assert_eq!(fails(json!({"from": "{{event.visitAt}}"}), json!({"visitAt": "next week"})).await, "\"Day before\" cannot wait: the date and time to wait for is not a time.");
    assert_eq!(fails(json!({"offset": "-PT1H"}), json!({})).await, "\"Day before\" cannot wait: it does not say which date and time to wait for.");
    assert_eq!(fails(json!({"from": " "}), json!({})).await, "\"Day before\" cannot wait: it does not say which date and time to wait for.");
    assert_eq!(fails(json!("tomorrow"), json!({})).await, "\"Day before\" cannot wait: the date and time to wait for could not be read.");
    assert_eq!(
        fails(json!({"from": "{{event.at}}", "tz": "Mars/Base"}), json!({"at": T0 + DAY})).await,
        "\"Day before\" cannot wait: \"Mars/Base\" is not a time zone."
    );
    assert_eq!(
        fails(json!({"from": "{{event.at}}", "quiet": {"from": "21:00"}}), json!({"at": T0 + DAY})).await,
        "\"Day before\" cannot wait: the quiet hours need both a start and an end."
    );
}

#[tokio::test]
async fn a_test_run_cuts_an_until_time_short() {
    let w = world(vec![]);
    let flow = reminder(json!({"from": "{{event.visitAt}}", "offset": "-PT24H"}), Some("skip"), true);
    let visit = T0 + 3 * DAY;
    let run = w.engine.start_test("leadzumptwo", "FIN", false, &flow, &json!({"visitAt": visit}), 142).await.unwrap().unwrap();
    assert_eq!(run.waits["w"].until, Some(T0 + TEST_WAIT_SECONDS * 1000));
    assert!(w.fire_next_timer().await);
    assert_eq!(w.script.called(), vec!["Ns.remind"]);
    let run = w.only_run();
    assert_eq!(run.context["steps"]["w"], json!({"waited": true, "at": (visit - DAY) / 1000, "skipped": false}), "the time worked out, not the minute");
    // A passed time still skips in a test run.
    let w = world(vec![]);
    w.engine.start_test("leadzumptwo", "FIN", false, &flow, &json!({"visitAt": T0 + 3_600_000}), 142).await.unwrap().unwrap();
    assert_eq!(w.script.called(), vec!["Ns.late"]);
}

#[tokio::test]
async fn other_steps_never_follow_a_missed_link() {
    // A missed link drawn from an action (the check refuses it) is not a way on.
    let w = world(vec![json!({
        "name": "x", "trigger": {"key": "E"}, "start": "a",
        "nodes": {"a": {"type": "ACTION", "action": "Ns.one"}, "b": {"type": "ACTION", "action": "Ns.two"}, "c": {"type": "ACTION", "action": "Ns.three"}},
        "transitions": [{"from": "a", "to": "b"}, {"from": "a", "to": "c", "branch": "missed"}]
    })]);
    w.event("E", json!({})).await;
    assert_eq!(w.script.called(), vec!["Ns.one", "Ns.two"]);
}

// ---------------------------------------------------------------- trigger settings (LZT-3074)

/// LeadZump's "A lead from a WhatsApp ad starts a chat": a required Product that must be the
/// deal's, one live per product, and a run event.
fn ad_chat_rules() -> HashMap<String, TriggerRules> {
    let product = super::super::catalog::TriggerParam {
        name: "productId".into(),
        label: "Product".into(),
        required: true,
        matches: Some("productId".into()),
        options: Some(("LeadZumpV2".into(), "autoOptProducts".into())),
        ..Default::default()
    };
    let rules = TriggerRules { params: vec![product], one_live_per: Some("productId".into()), one_live_message: None, run_event: Some("QUAL_RUN".into()), ..Default::default() };
    HashMap::from([("WA_AD_CHAT".to_string(), rules)])
}

fn qualify(product: Option<&str>, nodes: Value, transitions: Value) -> Value {
    let mut trigger = json!({"key": "WA_AD_CHAT"});
    if let Some(p) = product {
        trigger["params"] = json!({"productId": p});
    }
    json!({
        "name": format!("qualify{}", product.unwrap_or("None")), "title": "Ask the lead", "trigger": trigger,
        "entry": {"subjectPath": "dealId"},
        "exitWhen": [{"key": "TAKEN_OVER"}],
        "start": "ask", "nodes": nodes, "transitions": transitions
    })
}

fn ask_then_wait() -> (Value, Value) {
    (
        json!({"ask": {"type": "ACTION", "action": "Lz.ask"}, "hold": {"type": "WAIT", "untilEvent": {"key": "WA_REPLY"}, "timeout": "P1D"}}),
        json!([{"from": "ask", "to": "hold"}]),
    )
}

fn phases(w: &World) -> Vec<String> {
    w.script.raised.lock().iter().map(|(e, d)| format!("{e}:{}:{}", d["phase"].as_str().unwrap(), d["status"].as_str().unwrap())).collect()
}

#[tokio::test]
async fn a_trigger_setting_narrows_when_a_run_starts() {
    let (nodes, links) = (json!({"ask": {"type": "ACTION", "action": "Lz.ask"}}), json!([]));
    let w = world_with(vec![qualify(Some("p1"), nodes.clone(), links.clone()), qualify(None, nodes, links)], ad_chat_rules());
    // Another product's deal, a deal with no product: nothing starts (the one without a product never does).
    assert_eq!(w.event("WA_AD_CHAT", json!({"dealId": "d1", "productId": "p2"})).await.started, 0);
    assert_eq!(w.event("WA_AD_CHAT", json!({"dealId": "d1"})).await.started, 0);
    // The picked product's deal: only the automation that picked it.
    assert_eq!(w.event("WA_AD_CHAT", json!({"dealId": "d2", "productId": "p1"})).await.started, 1);
    assert_eq!(w.only_run().automation, "qualifyp1");
    // A number and its text are the same value.
    let w = world_with(vec![qualify(Some("7"), json!({"ask": {"type": "ACTION", "action": "Lz.ask"}}), json!([]))], ad_chat_rules());
    assert_eq!(w.event("WA_AD_CHAT", json!({"dealId": "d3", "productId": 7})).await.started, 1);
}

#[tokio::test]
async fn a_setting_that_is_not_required_narrows_only_when_picked() {
    let mut rules = ad_chat_rules();
    rules.get_mut("WA_AD_CHAT").unwrap().params[0].required = false;
    let w = world_with(vec![qualify(None, json!({"ask": {"type": "ACTION", "action": "Lz.ask"}}), json!([]))], rules);
    assert_eq!(w.event("WA_AD_CHAT", json!({"dealId": "d1", "productId": "p2"})).await.started, 1);
}

#[tokio::test]
async fn without_the_block_a_trigger_runs_as_before() {
    // The same document on a trigger whose block declares nothing: its params are not read, and no run event is raised.
    let (nodes, links) = ask_then_wait();
    let mut a = qualify(Some("p1"), nodes, links);
    a["trigger"]["key"] = json!("DEAL_CREATED");
    let w = world_with(vec![a], ad_chat_rules());
    assert_eq!(w.event("DEAL_CREATED", json!({"dealId": "d1", "productId": "p2"})).await.started, 1);
    w.event("TAKEN_OVER", json!({"dealId": "d1"})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Cancelled);
    assert!(run.run_event.is_none() && !run.end_told);
    assert!(w.script.raised.lock().is_empty());
    // A start by another automation never asks the settings either (the step chose it).
    let w = world_with(vec![], ad_chat_rules());
    let run = w.engine.start("leadzumptwo", "FIN", false, &qualify(Some("p1"), json!({"e": {"type": "END"}}), json!([])), &json!({"productId": "p9"}), false).await.unwrap();
    assert!(run.is_none(), "start() is an event's start: the setting holds");
}

#[tokio::test]
async fn the_run_event_tells_the_start_and_once_the_end() {
    // Done at once.
    let w = world_with(vec![qualify(Some("p1"), json!({"ask": {"type": "ACTION", "action": "Lz.ask"}}), json!([]))], ad_chat_rules());
    w.event("WA_AD_CHAT", json!({"dealId": "d1", "productId": "p1"})).await;
    assert_eq!(phases(&w), vec!["QUAL_RUN:STARTED:RUNNING", "QUAL_RUN:ENDED:DONE"]);
    let (_, end) = w.script.raised.lock()[1].clone();
    let run = w.only_run();
    assert_eq!(end["runId"], json!(run.id));
    assert_eq!(end["subject"], json!("d1"));
    assert_eq!(end["automation"], json!("qualifyp1"));
    assert_eq!(end["title"], json!("Ask the lead"));
    assert_eq!(end["trigger"]["productId"], json!("p1"));
    assert_eq!(end["startedAt"], json!(T0));
    assert_eq!(end["endedAt"], json!(T0));
    assert!(run.end_told);

    // Waiting, then stopped by a "Stop when" event: cancelled, with what stopped it.
    let (nodes, links) = ask_then_wait();
    let w = world_with(vec![qualify(Some("p1"), nodes, links)], ad_chat_rules());
    w.event("WA_AD_CHAT", json!({"dealId": "d1", "productId": "p1"})).await;
    assert_eq!(phases(&w), vec!["QUAL_RUN:STARTED:RUNNING"], "a waiting run has not ended");
    w.event("TAKEN_OVER", json!({"dealId": "d1", "userName": "Asha"})).await;
    assert_eq!(phases(&w), vec!["QUAL_RUN:STARTED:RUNNING", "QUAL_RUN:ENDED:CANCELLED"]);
    let end = w.script.raised.lock()[1].1.clone();
    assert_eq!(end["stoppedBy"], json!({"event": "TAKEN_OVER", "data": {"dealId": "d1", "userName": "Asha"}}));
    // Nothing more once ended: a stop by hand finds it finished.
    assert!(w.engine.cancel(&w.only_run().id, "Stopped by hand.").await.unwrap().is_none());
    assert_eq!(w.script.raised.lock().len(), 2);

    // Stopped by hand while waiting.
    let (nodes, links) = ask_then_wait();
    let w = world_with(vec![qualify(Some("p1"), nodes, links)], ad_chat_rules());
    w.event("WA_AD_CHAT", json!({"dealId": "d1", "productId": "p1"})).await;
    w.engine.cancel(&w.only_run().id, "Stopped by hand.").await.unwrap().unwrap();
    assert_eq!(phases(&w), vec!["QUAL_RUN:STARTED:RUNNING", "QUAL_RUN:ENDED:CANCELLED"]);
    assert_eq!(w.script.raised.lock()[1].1["error"], json!("Stopped by hand."));

    // Timed out and done.
    let (nodes, links) = ask_then_wait();
    let w = world_with(vec![qualify(Some("p1"), nodes, links)], ad_chat_rules());
    w.event("WA_AD_CHAT", json!({"dealId": "d1", "productId": "p1"})).await;
    assert!(w.fire_next_timer().await);
    assert_eq!(phases(&w), vec!["QUAL_RUN:STARTED:RUNNING", "QUAL_RUN:ENDED:DONE"]);

    // A step that fails ends it as failed.
    let w = world_with(vec![qualify(Some("p1"), json!({"ask": {"type": "ACTION", "action": "Lz.ask"}}), json!([]))], ad_chat_rules());
    w.script.answer("Lz.ask", Err("refused: The lead has no WhatsApp."));
    w.event("WA_AD_CHAT", json!({"dealId": "d1", "productId": "p1"})).await;
    assert_eq!(phases(&w), vec!["QUAL_RUN:STARTED:RUNNING", "QUAL_RUN:ENDED:FAILED"]);
}

#[tokio::test]
async fn the_end_is_told_only_by_the_delivery_whose_save_wins() {
    let (nodes, links) = ask_then_wait();
    let w = world_with(vec![qualify(Some("p1"), nodes, links)], ad_chat_rules());
    w.event("WA_AD_CHAT", json!({"dealId": "d1", "productId": "p1"})).await;
    // Another delivery moves the run on just before this one's stop is saved: this one raises nothing.
    *w.runs.race_next_save.lock() = true;
    let stale = w.only_run();
    assert!(w.engine.cancel(&stale.id, "Stopped by hand.").await.unwrap().is_none());
    assert_eq!(phases(&w), vec!["QUAL_RUN:STARTED:RUNNING"]);
}

#[tokio::test]
async fn a_test_run_tells_nothing() {
    let w = world_with(vec![], ad_chat_rules());
    let flow = qualify(Some("p1"), json!({"ask": {"type": "ACTION", "action": "Lz.ask"}}), json!([]));
    let run = w.engine.start_test("leadzumptwo", "FIN", false, &flow, &json!({"dealId": "d1", "productId": "p1"}), 142).await.unwrap().unwrap();
    assert_eq!(run.status, RunStatus::Done);
    assert!(w.script.raised.lock().is_empty(), "a test must not change the record's state");
    // And a test on another product's deal does not start, as a real one would not.
    assert!(w.engine.start_test("leadzumptwo", "FIN", false, &flow, &json!({"dealId": "d1", "productId": "p2"}), 142).await.unwrap().is_none());
}

// ---------------------------------------------------------------- questions (LZT-3075, LZT-3079)

fn reply_spec() -> Value {
    json!({"event": "WA_REPLY", "question": "questionOutboxId", "row": "answerRow", "label": "buttonText", "text": "text",
           "at": "receivedAt", "asked": "outboxId", "answered": "QUAL_ANSWER"})
}

/// Budget (three buttons: a low budget gets a note, a high one goes straight on, "just looking"
/// finishes), then the visit day (typed), then a thank you that names the day.
fn two_questions() -> Value {
    json!({
        "name": "qualify", "title": "Qualify the lead", "trigger": {"key": "AD_CHAT"}, "entry": {"subjectPath": "dealId"},
        "start": "q1",
        "nodes": {
            "q1": {"type": "ASK", "title": "Budget", "action": "Lz.ask", "params": {"dealId": "{{trigger.dealId}}", "messageTemplateId": "m1"},
                   "reply": reply_spec(),
                   "rows": [{"id": "b0", "index": 0, "text": "Under 1 Cr"}, {"id": "b1", "index": 1, "text": "1 Cr plus"}, {"id": "b2", "index": 2, "text": "Just looking"}],
                   "stage": {"id": "stg_budget", "name": "Budget", "counts": true}},
            "low": {"type": "ACTION", "action": "Lz.note", "params": {"text": "Low budget: {{answers.stg_budget}}"}},
            "bye": {"type": "ACTION", "action": "Lz.send", "params": {"text": "bye"}},
            "byeEnd": {"type": "END"},
            "q2": {"type": "ASK", "title": "Visit day", "action": "Lz.ask", "params": {"messageTemplateId": "m2"}, "reply": reply_spec(),
                   "rows": [{"id": "any", "text": "Any answer", "any": true}], "stage": {"id": "stg_day", "name": "Visit day", "counts": false}},
            "thanks": {"type": "ACTION", "action": "Lz.send", "params": {"text": "You picked {{answers.stg_day}}"}},
            "end": {"type": "END"}
        },
        "transitions": [
            {"from": "q1", "to": "low", "branch": "b0"}, {"from": "low", "to": "q2"},
            {"from": "q1", "to": "q2", "branch": "b1"},
            {"from": "q1", "to": "bye", "branch": "b2"}, {"from": "bye", "to": "byeEnd"},
            {"from": "q1", "to": "q2", "branch": "next"},
            {"from": "q2", "to": "thanks", "branch": "any"}, {"from": "q2", "to": "thanks", "branch": "next"},
            {"from": "thanks", "to": "end"}
        ]
    })
}

fn tap(deal: i64, question: &str, row: Value, label: &str) -> Value {
    json!({"dealId": deal, "questionOutboxId": question, "answerRow": row, "buttonText": label, "text": label, "receivedAt": T0 + 1000})
}

fn answers_raised(w: &World) -> Vec<String> {
    w.script
        .raised
        .lock()
        .iter()
        .filter(|(e, _)| e == "QUAL_ANSWER")
        .map(|(_, d)| format!("{}:{}:{}:{}", d["stage"]["name"].as_str().unwrap(), d["row"].as_str().unwrap(), d["answer"].as_str().unwrap(), d["changed"]))
        .collect()
}

#[tokio::test]
async fn a_question_waits_for_its_answer_and_leaves_by_its_row() {
    let w = world(vec![two_questions()]);
    w.script.answer("Lz.ask", Ok(json!({"queued": true, "outboxId": "o1", "messageId": "wamid.q1", "question": "Your budget?"})));
    w.script.answer("Lz.ask", Ok(json!({"queued": true, "outboxId": "o2", "messageId": "wamid.q2", "question": "Which day?"})));
    assert_eq!(w.event("AD_CHAT", json!({"dealId": 42, "firstText": "Hi"})).await.started, 1);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Waiting);
    assert!(run.waits.contains_key("q1"));
    assert_eq!(run.asks["q1"].question, "o1");
    assert_eq!(run.asks["q1"].message_id.as_deref(), Some("wamid.q1"));
    assert_eq!(run.context["steps"]["q1"]["question"], json!("Your budget?"));
    assert_eq!(w.script.calls.lock()[0].1["dealId"], json!(42));

    // The ad chat's first Hi (it came before the question), typed words no row has (LZT-3077), and
    // another deal's tap are not answers.
    let hi = json!({"dealId": 42, "questionOutboxId": "", "answerRow": "", "text": "Hi", "receivedAt": T0 - 5000});
    assert_eq!(w.event("WA_REPLY", hi).await.resumed, 0);
    let no_time = json!({"dealId": 42, "text": "Under 1 Cr"});
    assert_eq!(w.event("WA_REPLY", no_time).await.resumed, 0, "typed text without its time is never taken");
    let maybe = json!({"dealId": 42, "text": "maybe", "receivedAt": T0 + 1000});
    assert_eq!(w.event("WA_REPLY", maybe).await.resumed, 0);
    assert_eq!(w.event("WA_REPLY", tap(43, "o1", json!(0), "Under 1 Cr")).await.resumed, 0);
    assert_eq!(w.event("WA_REPLY", tap(42, "o9", json!(0), "Under 1 Cr")).await.resumed, 0, "a tap on another question");
    assert!(w.only_run().waits.contains_key("q1"));

    // The tap: the low budget row, then the second question.
    w.now.store(T0 + 60_000, Ordering::SeqCst);
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!("0"), "Under 1 Cr")).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(w.script.called(), vec!["Lz.ask", "Lz.note", "Lz.ask"]);
    assert_eq!(w.script.calls.lock()[1].1["text"], json!("Low budget: Under 1 Cr"));
    assert_eq!(run.context["answers"]["stg_budget"], json!("Under 1 Cr"));
    assert_eq!(run.context["steps"]["q1"]["answer"], json!("Under 1 Cr"));
    assert_eq!(run.context["steps"]["q1"]["row"], json!("b0"));
    assert_eq!(run.context["steps"]["q1"]["question"], json!("Your budget?"), "the action's output is kept");
    assert!(!run.waits.contains_key("q1") && run.waits.contains_key("q2"));
    let answered = run.log.iter().find(|l| l.status == "ANSWERED").unwrap();
    assert_eq!((answered.branch.as_deref(), answered.answer.as_deref()), (Some("b0"), Some("Under 1 Cr")));
    assert_eq!(answers_raised(&w), vec!["Budget:b0:Under 1 Cr:false"]);
    let told = w.script.raised.lock()[0].1.clone();
    assert_eq!(told["subject"], json!("42"));
    assert_eq!(told["questionId"], json!("o1"));
    assert_eq!(told["rowIndex"], json!("0"));
    assert_eq!(told["askedAt"], json!(T0));
    assert_eq!(told["at"], json!(T0 + 60_000));
    assert_eq!(told["typed"], json!(false));
    assert_eq!(told["stage"]["counts"], json!(true));

    // The same button again sends nothing.
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!(0), "Under 1 Cr")).await.resumed, 0);
    assert_eq!(w.script.called().len(), 3);
    assert_eq!(answers_raised(&w).len(), 1);

    // A later tap on the first question's "Finish here" row: only its steps, and the chat goes on.
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!(2), "Just looking")).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(w.script.called(), vec!["Lz.ask", "Lz.note", "Lz.ask", "Lz.send"]);
    assert_eq!(run.status, RunStatus::Waiting, "the open question stays open");
    assert!(run.waits.contains_key("q2"));
    assert_eq!(run.context["answers"]["stg_budget"], json!("Just looking"));
    assert_eq!(answers_raised(&w), vec!["Budget:b0:Under 1 Cr:false", "Budget:b2:Just looking:true"]);

    // Back to the low budget by its words (no index): its note again, and it stops before the open question.
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!(""), " under 1 cr ")).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(w.script.called(), vec!["Lz.ask", "Lz.note", "Lz.ask", "Lz.send", "Lz.note"], "the second question is not asked again");
    assert!(run.fences.is_empty(), "the fence is spent");
    assert_eq!(run.status, RunStatus::Waiting);

    // Typed text answers the open question, and the next message reads it.
    w.now.store(T0 + 120_000, Ordering::SeqCst);
    let early = json!({"dealId": 42, "text": "Sunday", "receivedAt": T0 + 30_000});
    assert_eq!(w.event("WA_REPLY", early).await.resumed, 0, "sent before the second question was asked");
    let day = json!({"dealId": 42, "questionOutboxId": "", "answerRow": "", "text": " Saturday ", "receivedAt": T0 + 120_000});
    assert_eq!(w.event("WA_REPLY", day).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert_eq!(w.script.calls.lock().last().unwrap().1["text"], json!("You picked Saturday"));
    assert_eq!(run.context["answers"]["stg_day"], json!("Saturday"));
    assert!(run.listen.is_empty());
    let last = w.script.raised.lock().last().unwrap().1.clone();
    assert_eq!((last["row"].clone(), last["typed"].clone(), last["stage"]["counts"].clone()), (json!("any"), json!(true), json!(false)));
    // The run has ended: a tap now is not heard.
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!(1), "1 Cr plus")).await.resumed, 0);
}

#[tokio::test]
async fn an_answered_question_does_not_keep_the_run_open() {
    // Finish here on the first answer: done, though the question still listened.
    let w = world(vec![two_questions()]);
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("AD_CHAT", json!({"dealId": 42})).await;
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!(2), "Just looking")).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert_eq!(w.script.called(), vec!["Lz.ask", "Lz.send"]);
    assert_eq!(
        w.statuses(),
        vec![":STARTED", "q1:WAITING", "q1:ANSWERED", "bye:DONE", "byeEnd:DONE", ":DONE"]
    );
}

#[tokio::test]
async fn a_question_that_could_not_be_asked() {
    // Nothing sent (the lead opted out): the run fails with why.
    let w = world(vec![two_questions()]);
    w.script.answer("Lz.ask", Ok(json!({"queued": false, "reason": "OPTED_OUT"})));
    w.event("AD_CHAT", json!({"dealId": 42})).await;
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Failed);
    assert_eq!(run.error.as_deref(), Some("\"Budget\" asked nothing: OPTED_OUT"));
    assert!(run.asks.is_empty());

    // With "If it fails: go on", it goes on by what follows the question, no row.
    let mut a = two_questions();
    a["nodes"]["q1"]["onFail"] = json!("CONTINUE");
    let w = world(vec![a]);
    w.script.answer("Lz.ask", Ok(json!({"queued": false, "reason": "OPTED_OUT"})));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o2"})));
    w.event("AD_CHAT", json!({"dealId": 42})).await;
    let run = w.only_run();
    assert_eq!(w.script.called(), vec!["Lz.ask", "Lz.ask"]);
    assert!(run.waits.contains_key("q2"));

    // An action that fails is retried as any action's.
    let w = world(vec![two_questions()]);
    w.script.answer("Lz.ask", Err("timeout"));
    w.event("AD_CHAT", json!({"dealId": 42})).await;
    assert_eq!(w.only_run().waits["q1"].kind, WaitKind::Retry);
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    assert!(w.fire_next_timer().await);
    let run = w.only_run();
    assert_eq!(run.waits["q1"].kind, WaitKind::Event);
    assert_eq!(run.asks["q1"].question, "o1");
}

#[tokio::test]
async fn a_test_run_keeps_its_answers_to_itself() {
    let w = world(vec![]);
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    let run = w.engine.start_test("leadzumptwo", "FIN", false, &two_questions(), &json!({"dealId": 42}), 142).await.unwrap().unwrap();
    assert!(run.waits.contains_key("q1"));
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!(1), "1 Cr plus")).await.resumed, 1);
    assert_eq!(w.only_run().context["answers"]["stg_budget"], json!("1 Cr plus"));
    assert!(w.script.raised.lock().is_empty(), "a test raises no answer");
}

// ---------------------------------------------------------------- the ad chat (LZT-3076 to LZT-3081)

const MIN: i64 = 60_000;
const HOUR: i64 = 3_600_000;

/// The ad chat's trigger: a product, a run event, a finish time, a takeover stop and a hold.
fn chat_rules(finish: Option<&str>) -> HashMap<String, TriggerRules> {
    let mut rules = ad_chat_rules();
    let r = rules.get_mut("WA_AD_CHAT").unwrap();
    r.finish_after = finish.map(str::to_string);
    r.stops = vec![super::super::catalog::TriggerStop {
        event: "TAKEOVER".into(),
        outcome: Some("TAKEN_OVER".into()),
        words: Some("Taken over by {userName}".into()),
        by: Some("userName".into()),
        subject_path: Some("dealId".into()),
        filter: None,
    }];
    r.holds = Some(HoldRule {
        flag: "waAdLead".into(),
        matches: Some("productId".into()),
        messaging: vec!["Lz.send".into(), "Lz.ask".into()],
        drop: vec!["WA_REPLY".into()],
        fresh: Some(("Lz".into(), "latest".into())),
        waiting: Some("Waiting for the questions".into()),
        safety: Some("PT10M".into()),
    });
    rules
}

fn chat_reply() -> Value {
    let mut r = reply_spec();
    r["remind"] = json!("Lz.remind");
    r["remindAfter"] = json!("PT30M");
    r["failed"] = json!("sendFailed");
    r["status"] = json!({"event": "WA_STATUS", "message": "outboxId", "field": "status", "failed": ["failed"]});
    r["onFailed"] = json!("Lz.notDelivered");
    r["notAnswer"] = json!("Lz.nudge");
    r
}

/// One question with two buttons and "Other answer", then a thank you.
fn chat(product: &str) -> Value {
    json!({
        "name": format!("chat{product}"), "title": "Qualify", "trigger": {"key": "WA_AD_CHAT", "params": {"productId": product}},
        "entry": {"subjectPath": "dealId"}, "start": "q1",
        "nodes": {
            "q1": {"type": "ASK", "title": "Visit day", "action": "Lz.ask", "params": {"dealId": "{{trigger.dealId}}", "messageTemplateId": "m1"},
                   "reply": chat_reply(),
                   "rows": [{"id": "b0", "index": 0, "text": "Saturday"}, {"id": "b1", "index": 1, "text": "Sunday"}, {"id": "other", "text": "Other answer", "other": true}],
                   "stage": {"id": "stg_day", "name": "Visit day", "counts": true}},
            "thanks": {"type": "ACTION", "action": "Lz.thanks", "params": {"text": "{{answers.stg_day}}"}},
            "end": {"type": "END"}
        },
        "transitions": [
            {"from": "q1", "to": "thanks", "branch": "b0"}, {"from": "q1", "to": "thanks", "branch": "b1"}, {"from": "q1", "to": "thanks", "branch": "other"},
            {"from": "q1", "to": "thanks", "branch": "next"}, {"from": "thanks", "to": "end"}
        ]
    })
}

fn ad_lead(deal: i64) -> Value {
    json!({"dealId": deal, "productId": "p1", "waAdLead": true})
}

fn typed(deal: i64, text: &str, row: Option<&str>, at: i64) -> Value {
    let mut d = json!({"dealId": deal, "text": text, "receivedAt": at});
    if let Some(r) = row {
        d["answerRow"] = json!(r);
    }
    d
}

fn runs_of(w: &World, name: &str) -> Vec<Run> {
    let mut v: Vec<Run> = w.runs.runs.lock().values().filter(|r| r.automation == name).cloned().collect();
    v.sort_by_key(|r| r.created_at);
    v
}

fn timers_at(w: &World) -> Vec<i64> {
    let mut v: Vec<i64> = w.timers.0.lock().values().map(|(at, _)| *at).collect();
    v.sort();
    v
}

#[tokio::test]
async fn an_unanswered_question_reminds_once_and_stays_open() {
    let w = world_with(vec![chat("p1")], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1", "messageId": "wamid.1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    assert_eq!(timers_at(&w), vec![T0 + 30 * MIN], "the reminder is set for 30 minutes after the question");

    // The lead writes at minute 20 (not an answer the app could read): the reminder counts from there.
    w.now.store(T0 + 20 * MIN, Ordering::SeqCst);
    w.event("WA_REPLY", typed(42, "hmm", None, T0 + 20 * MIN)).await;
    assert_eq!(w.only_run().heard_at, Some(T0 + 20 * MIN));
    assert!(w.fire_next_timer().await, "early: set again");
    assert!(!w.script.called().contains(&"Lz.remind".to_string()));
    assert_eq!(timers_at(&w), vec![T0 + 50 * MIN]);

    // Due: the reminder runs once, with the question's stage, and the question stays open.
    assert!(w.fire_next_timer().await);
    let calls = w.script.calls.lock().clone();
    let (_, remind) = calls.iter().find(|(a, _)| a == "Lz.remind").unwrap().clone();
    assert_eq!(remind["stage"]["name"], json!("Visit day"));
    assert_eq!(remind["dealId"], json!(42));
    assert_eq!(remind["question"], json!("o1"));
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Waiting);
    assert!(run.waits.contains_key("q1") && run.asks["q1"].reminded);
    assert!(run.log.iter().any(|l| l.status == "REMINDED"));
    assert!(timers_at(&w).is_empty(), "once per question");

    // A later answer carries the chat on from that question.
    w.now.store(T0 + 2 * HOUR, Ordering::SeqCst);
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!(1), "Sunday")).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Done);
    assert_eq!(w.script.calls.lock().last().unwrap().1["text"], json!("Sunday"));
    assert_eq!(w.script.called().iter().filter(|a| *a == "Lz.remind").count(), 1);
}

#[tokio::test]
async fn an_answer_in_time_cancels_the_reminder() {
    let w = world_with(vec![chat("p1")], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    w.event("WA_REPLY", tap(42, "o1", json!(0), "Saturday")).await;
    assert_eq!(w.only_run().status, RunStatus::Done);
    assert!(timers_at(&w).is_empty());
    assert!(!w.script.called().contains(&"Lz.remind".to_string()));
}

#[tokio::test]
async fn a_chat_without_an_answer_finishes_as_no_answer() {
    let w = world_with(vec![chat("p1")], chat_rules(Some("P1D")));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    assert_eq!(timers_at(&w), vec![T0 + 30 * MIN, T0 + DAY]);
    assert!(w.fire_next_timer().await, "the reminder");
    // The lead writes at hour 20: the finish moves to hour 44.
    w.now.store(T0 + 20 * HOUR, Ordering::SeqCst);
    w.event("WA_REPLY", typed(42, "?", None, T0 + 20 * HOUR)).await;
    assert!(w.fire_next_timer().await, "early: set again");
    assert_eq!(w.only_run().status, RunStatus::Waiting);
    assert_eq!(timers_at(&w), vec![T0 + 44 * HOUR]);
    assert!(w.fire_next_timer().await);
    let run = w.only_run();
    assert_eq!((run.status, run.outcome.as_deref(), run.error.as_deref()), (RunStatus::Done, Some(OUTCOME_NO_ANSWER), Some(NO_ANSWER_WORDS)));
    assert!(run.listen.is_empty() && run.waits.is_empty());
    let end = w.script.raised.lock().iter().find(|(_, d)| d["phase"] == json!("ENDED")).unwrap().1.clone();
    assert_eq!(end["outcome"], json!("NO_ANSWER"));
    // A reply after the end is a normal message: nothing restarts.
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!(0), "Saturday")).await.resumed, 0);
    assert!(!w.script.called().contains(&"Lz.thanks".to_string()));

    // The automation's own finish time wins over the block's.
    let mut a = chat("p1");
    a["trigger"]["finishAfter"] = json!("PT2H");
    let w = world_with(vec![a], chat_rules(Some("P1D")));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    assert_eq!(timers_at(&w), vec![T0 + 30 * MIN, T0 + 2 * HOUR]);
    // A test run cuts both to a minute.
    let w = world_with(vec![], chat_rules(Some("P1D")));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.engine.start_test("leadzumptwo", "FIN", false, &chat("p1"), &ad_lead(42), 142).await.unwrap().unwrap();
    assert_eq!(timers_at(&w), vec![T0 + MIN, T0 + MIN]);
}

/// LZT-3075 (dev, 20 and 21 Dec): the person wrote while a question was open, so its reminder, due
/// 30 minutes after the question, found itself early and set itself again for 30 minutes after the
/// message. It was set again under the key of the wake-up being delivered, which the scheduler drops,
/// so the run waited for ever. The same for the chat's finish time.
#[tokio::test]
async fn a_wake_up_set_again_while_it_fires_still_comes() {
    let w = world_with(vec![chat("p1")], chat_rules(Some("PT2H")));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    let first: Vec<String> = w.timers.0.lock().keys().cloned().collect();
    // A message that is not an answer at minute 13 (a tap on another message's button).
    w.now.store(T0 + 13 * MIN, Ordering::SeqCst);
    w.event("WA_REPLY", json!({"dealId": 42, "questionOutboxId": "o9", "answerRow": 0, "buttonText": "Yes", "receivedAt": T0 + 13 * MIN})).await;
    assert_eq!(w.only_run().heard_at, Some(T0 + 13 * MIN));
    // Minute 30: early, set again for minute 43 under a key of its own.
    assert!(w.fire_next_timer().await);
    assert_eq!(timers_at(&w), vec![T0 + 43 * MIN, T0 + 2 * HOUR]);
    assert!(w.timers.0.lock().keys().all(|k| !first.contains(k) || k.contains("_finish")), "a new key for the reminder");
    assert_eq!(w.only_run().waits["q1"].until, Some(T0 + 43 * MIN));
    // Minute 43: the reminder runs.
    assert!(w.fire_next_timer().await);
    assert!(w.script.called().contains(&"Lz.remind".to_string()));
    assert!(w.only_run().log.iter().any(|l| l.status == "REMINDED"));
    // Hour 2: the finish time is early (the message at minute 13 moved it to 2h13m) and comes again.
    assert!(w.fire_next_timer().await);
    assert_eq!(w.only_run().status, RunStatus::Waiting);
    assert_eq!(timers_at(&w), vec![T0 + 2 * HOUR + 13 * MIN]);
    assert!(w.fire_next_timer().await);
    let run = w.only_run();
    assert_eq!((run.status, run.outcome.as_deref()), (RunStatus::Done, Some(OUTCOME_NO_ANSWER)));
}

/// LZT-3075 (local, 21 Dec, the real scheduler): the reminder's wake-up and the lead's reply came in
/// the same tick. The reply's save came while the reminder's action ran, so the REMINDED line written
/// after it was lost (and a reply whose save lost a race lost its time).
#[tokio::test]
async fn a_reply_while_the_reminder_runs_keeps_both() {
    let w = world_with(vec![chat("p1")], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    w.script.during.lock().insert("Lz.remind".into(), ("WA_REPLY".into(), typed(42, "hmm", None, T0 + 29 * MIN)));
    assert!(w.fire_next_timer().await);
    let run = w.only_run();
    assert!(run.asks["q1"].reminded);
    assert_eq!(run.heard_at, Some(T0 + 29 * MIN), "the reply's time is kept");
    assert_eq!(run.log.iter().filter(|l| l.status == "REMINDED").count(), 1, "{:?}", run.log);
    assert_eq!(run.status, RunStatus::Waiting);
    assert!(timers_at(&w).is_empty(), "once per question");

    // A reminder whose action fails keeps its error on the line, also when a reply saved in between.
    let w = world_with(vec![chat("p1")], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.script.answer("Lz.remind", Err("no owner"));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    w.script.during.lock().insert("Lz.remind".into(), ("WA_REPLY".into(), typed(42, "hmm", None, T0 + 29 * MIN)));
    assert!(w.fire_next_timer().await);
    let run = w.only_run();
    let line = run.log.iter().find(|l| l.status == "REMINDED").expect("REMINDED");
    assert!(line.error.as_deref().is_some_and(|e| e.contains("no owner")), "{line:?}");
    assert_eq!(run.heard_at, Some(T0 + 29 * MIN));
}

#[tokio::test]
async fn a_question_not_delivered_ends_the_chat() {
    // Refused at once.
    let w = world_with(vec![chat("p1")], chat_rules(Some("P1D")));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1", "sendFailed": true, "reason": "131026: not a WhatsApp number"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    let run = w.only_run();
    assert_eq!((run.status, run.outcome.as_deref()), (RunStatus::Failed, Some(OUTCOME_SEND_FAILED)));
    assert_eq!(run.error.as_deref(), Some("\"Visit day\" was not delivered: 131026: not a WhatsApp number"));
    let calls = w.script.calls.lock().clone();
    let (_, failed) = calls.iter().find(|(a, _)| a == "Lz.notDelivered").unwrap().clone();
    assert_eq!(failed["reason"], json!("131026: not a WhatsApp number"));
    assert_eq!(failed["dealId"], json!(42));
    assert!(timers_at(&w).is_empty());

    // A failed status later; sent or delivered is not a failure, nor another deal's or another message's.
    let w = world_with(vec![chat("p1")], chat_rules(Some("P1D")));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1", "messageId": "wamid.1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    for quiet in [
        json!({"dealId": 42, "outboxId": "o1", "status": "sent"}),
        json!({"dealId": 42, "outboxId": "o1", "status": "delivered"}),
        json!({"dealId": 43, "outboxId": "o1", "status": "failed"}),
        json!({"dealId": 42, "outboxId": "o9", "status": "failed"}),
    ] {
        w.event("WA_STATUS", quiet).await;
        assert_eq!(w.only_run().status, RunStatus::Waiting);
    }
    w.event("WA_STATUS", json!({"dealId": 42, "outboxId": "o1", "status": "failed", "failureReason": "Re-engagement message"})).await;
    let run = w.only_run();
    assert_eq!((run.status, run.outcome.as_deref()), (RunStatus::Failed, Some(OUTCOME_SEND_FAILED)));
    assert_eq!(w.script.called().iter().filter(|a| *a == "Lz.notDelivered").count(), 1);
    assert!(timers_at(&w).is_empty(), "the reminder and the finish are cancelled");
    let end = w.script.raised.lock().iter().find(|(_, d)| d["phase"] == json!("ENDED")).unwrap().1.clone();
    assert_eq!((end["status"].clone(), end["outcome"].clone()), (json!("FAILED"), json!("SEND_FAILED")));
}

#[tokio::test]
async fn a_trigger_stop_ends_every_run_with_its_outcome() {
    let w = world_with(vec![chat("p1")], chat_rules(Some("P1D")));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    // The automation has no "Stop when" of its own: the trigger's stop is heard anyway, only for its deal.
    assert_eq!(w.event("TAKEOVER", json!({"dealId": 43, "userName": "Ravi"})).await.resumed, 0);
    assert_eq!(w.event("TAKEOVER", json!({"dealId": 42, "userId": 7, "userName": "Asha Rao"})).await.resumed, 1);
    let run = w.only_run();
    assert_eq!(run.status, RunStatus::Cancelled);
    assert_eq!((run.outcome.as_deref(), run.by.as_deref(), run.error.as_deref()), (Some("TAKEN_OVER"), Some("Asha Rao"), Some("Taken over by Asha Rao")));
    assert!(timers_at(&w).is_empty());
    let end = w.script.raised.lock().iter().find(|(_, d)| d["phase"] == json!("ENDED")).unwrap().1.clone();
    assert_eq!((end["outcome"].clone(), end["by"].clone()), (json!("TAKEN_OVER"), json!("Asha Rao")));
    // No more questions: a later tap is a normal reply.
    assert_eq!(w.event("WA_REPLY", tap(42, "o1", json!(0), "Saturday")).await.resumed, 0);
    // Words with a field the event lacks read on without it.
    assert_eq!(fill_words("Taken over by {userName}", &json!({})), "Taken over by");
    assert_eq!(fill_words("{a} and {b.c}", &json!({"a": 1, "b": {"c": "x"}})), "1 and x");
}

#[tokio::test]
async fn a_reply_that_is_not_an_answer_asks_again_each_time() {
    // LZT-3077 (owner, 22 Dec): every reply that is not an answer gets the question again, not only the first.
    let w = world_with(vec![chat("p1")], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.script.answer("Lz.nudge", Ok(json!({"outboxId": "o1b"})));
    w.script.answer("Lz.nudge", Ok(json!({"outboxId": "o1c"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    // "is it near the metro?" (the app read it as no answer): the question again, and it stays open.
    assert_eq!(w.event("WA_REPLY", typed(42, "is it near the metro?", Some("none"), T0 + 1000)).await.resumed, 1);
    let run = w.only_run();
    assert!(run.waits.contains_key("q1"));
    assert_eq!(run.asks["q1"].copies, vec!["o1b"]);
    assert_eq!(run.asks["q1"].not_answers, 1);
    assert_eq!(run.log.last().unwrap().answer.as_deref(), Some("is it near the metro?"));
    // A voice note: counted, and the question again (a second copy).
    assert_eq!(w.event("WA_REPLY", json!({"dealId": 42, "type": "audio", "answerRow": "none", "receivedAt": T0 + 2000})).await.resumed, 1);
    assert_eq!(w.script.called().iter().filter(|a| *a == "Lz.nudge").count(), 2);
    let run = w.only_run();
    assert_eq!(run.asks["q1"].not_answers, 2);
    assert_eq!(run.asks["q1"].copies, vec!["o1b", "o1c"]);
    assert!(run.waits.contains_key("q1"));
    // The action is told how many replies were not an answer, so an app can cap the repeats.
    let told: Vec<Value> =
        w.script.calls.lock().iter().filter(|(a, _)| a == "Lz.nudge").map(|(_, p)| p.get("notAnswers").cloned().unwrap_or(Value::Null)).collect();
    assert_eq!(told, vec![json!(1), json!(2)]);
    // A tap on the older copy still answers the question.
    assert_eq!(w.event("WA_REPLY", tap(42, "o1b", json!(1), "Sunday")).await.resumed, 1);
    assert_eq!(w.only_run().status, RunStatus::Done);
    assert_eq!(w.only_run().context["answers"]["stg_day"], json!("Sunday"));
}

#[tokio::test]
async fn typed_text_the_app_read_as_a_button_or_another_answer() {
    // "sunday works", read as the second button: counts as that button.
    let w = world_with(vec![chat("p1")], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    assert_eq!(w.event("WA_REPLY", typed(42, "sunday works", Some("1"), T0 + 1000)).await.resumed, 1);
    let run = w.only_run();
    assert_eq!((run.context["steps"]["q1"]["row"].clone(), run.context["answers"]["stg_day"].clone()), (json!("b1"), json!("Sunday")));
    let told = w.script.raised.lock().iter().find(|(e, _)| e == "QUAL_ANSWER").unwrap().1.clone();
    assert_eq!((told["typed"].clone(), told["rowIndex"].clone()), (json!(true), json!("1")));

    // "only next month": the Other answer row, with the text as typed.
    let w = world_with(vec![chat("p1")], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    assert_eq!(w.event("WA_REPLY", typed(42, " only next month ", Some("other"), T0 + 1000)).await.resumed, 1);
    let run = w.only_run();
    assert_eq!((run.context["steps"]["q1"]["row"].clone(), run.context["answers"]["stg_day"].clone()), (json!("other"), json!("only next month")));

    // A typed question: any text is an answer, a picture is not.
    let w = world(vec![two_questions()]);
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o2"})));
    w.event("AD_CHAT", json!({"dealId": 42})).await;
    w.event("WA_REPLY", tap(42, "o1", json!(1), "1 Cr plus")).await;
    assert_eq!(w.event("WA_REPLY", json!({"dealId": 42, "type": "image", "answerRow": "none", "receivedAt": T0 + 2000})).await.resumed, 1);
    assert!(w.only_run().waits.contains_key("q2"));
    assert_eq!(w.event("WA_REPLY", typed(42, "Saturday", Some("any"), T0 + 3000)).await.resumed, 1);
    assert_eq!(w.only_run().status, RunStatus::Done);
    // "other" on a question without that row is no answer either (no nudge action here: just counted).
    let mut a = chat("p1");
    a["nodes"]["q1"]["rows"] = json!([{"id": "b0", "index": 0, "text": "Saturday"}]);
    let w = world_with(vec![a], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    w.event("WA_REPLY", typed(42, "next month", Some("other"), T0 + 1000)).await;
    assert_eq!(w.only_run().asks["q1"].not_answers, 1);
}

#[tokio::test]
async fn each_step_is_told_how_its_walk_came_about() {
    let w = world_with(vec![chat("p1")], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    w.event("WA_REPLY", tap(42, "o1", json!(0), "Saturday")).await;
    assert_eq!(w.script.causes.lock().clone(), vec!["Lz.ask:start", "Lz.thanks:event"]);
    assert_eq!(w.only_run().trigger_key.as_deref(), Some("WA_AD_CHAT"));
    // After a timed wait, and on a retry.
    let w = world(vec![follow_up()]);
    w.script.answer("Lz.waSend", Err("timeout"));
    w.event("DEAL_CREATED", json!({"dealId": 42, "source": "WEB"})).await;
    assert!(w.fire_next_timer().await);
    assert!(w.fire_next_timer().await, "the read never came: timed out");
    assert_eq!(w.script.causes.lock().clone(), vec!["Lz.waSend:start", "Lz.waSend:retry", "Lz.waSend:wake"]);
}

// ---------------------------------------------------------------- holds (LZT-3080)

fn other(name: &str, key: &str, action: &str, filter: Option<Value>) -> Value {
    let mut trigger = json!({"key": key});
    if let Some(f) = filter {
        trigger["filter"] = f;
    }
    json!({"name": name, "title": name, "trigger": trigger, "entry": {"subjectPath": "dealId"}, "start": "s",
           "nodes": {"s": {"type": "ACTION", "action": action, "params": {"stage": "{{trigger.stage}}"}}}, "transitions": []})
}

fn hold_world() -> World {
    world_with(
        vec![
            chat("p1"),
            other("welcome", "DEAL_CREATED", "Lz.send", None),
            other("replyBot", "WA_REPLY", "Lz.send", None),
            other("assign", "DEAL_CREATED", "Lz.assign", None),
            other("stageMsg", "DEAL_MOVED", "Lz.send", Some(json!({"field": "trigger.stage", "operator": "NOT_EQUALS", "value": "Lost"}))),
        ],
        chat_rules(Some("P1D")),
    )
}

#[tokio::test]
async fn held_automations_wait_for_the_chat_and_start_once() {
    let w = hold_world();
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    // Deal created for an ad lead of a product with a live chat: the welcome is held, the assignment runs.
    w.event("DEAL_CREATED", json!({"dealId": 42, "productId": "p1", "waAdLead": true, "stage": "New"})).await;
    let welcome = runs_of(&w, "welcome");
    assert_eq!((welcome.len(), welcome[0].status, welcome[0].held.as_deref()), (1, RunStatus::Waiting, Some("Waiting for the questions")));
    assert_eq!(runs_of(&w, "assign")[0].status, RunStatus::Done);
    assert_eq!(w.script.called(), vec!["Lz.assign"]);
    // The chat starts and asks; a reply automation never starts while it runs.
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    assert_eq!(w.event("WA_REPLY", json!({"dealId": 42, "productId": "p1", "waAdLead": true, "text": "hi", "receivedAt": T0})).await.started, 0);
    assert!(runs_of(&w, "replyBot").is_empty());
    // Two stage moves during the chat: one held run, with the latest.
    w.event("DEAL_MOVED", json!({"dealId": 42, "productId": "p1", "waAdLead": true, "stage": "Contactable"})).await;
    w.event("DEAL_MOVED", json!({"dealId": 42, "productId": "p1", "waAdLead": true, "stage": "Visit"})).await;
    let moved = runs_of(&w, "stageMsg");
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].context["trigger"]["stage"], json!("Visit"));
    assert_eq!(w.script.called(), vec!["Lz.assign", "Lz.ask"]);
    // The chat ends: the held ones start once, with the deal read fresh.
    w.script.answer("Lz.latest", Ok(json!({"found": true, "stage": "Visit", "assignedUserId": 9})));
    w.script.answer("Lz.latest", Ok(json!({"found": true, "stage": "Visit"})));
    w.event("WA_REPLY", tap(42, "o1", json!(0), "Saturday")).await;
    assert_eq!(runs_of(&w, "chatp1")[0].status, RunStatus::Done);
    assert!(runs_of(&w, "replyBot").is_empty(), "the reply that ended the chat was the chat's");
    let welcome = runs_of(&w, "welcome")[0].clone();
    assert_eq!((welcome.status, welcome.held.clone()), (RunStatus::Done, None));
    assert_eq!(welcome.context["trigger"]["assignedUserId"], json!(9), "read fresh");
    assert!(welcome.log.iter().any(|l| l.status == "RELEASED"));
    let calls = w.script.calls.lock().clone();
    let latest = calls.iter().find(|(a, _)| a == "Lz.latest").unwrap().1.clone();
    assert_eq!(latest["dealId"], json!("42"));
    assert_eq!(w.script.called().iter().filter(|a| *a == "Lz.send").count(), 2, "the welcome and one stage message");
    assert_eq!(calls.iter().filter(|(a, _)| a == "Lz.send").map(|(_, p)| p["stage"].clone()).collect::<Vec<_>>(), vec![json!("Visit"), json!("Visit")]);
    // After the end, the deal runs as any other.
    w.event("DEAL_MOVED", json!({"dealId": 42, "productId": "p1", "waAdLead": true, "stage": "Booking"})).await;
    assert_eq!(runs_of(&w, "stageMsg").len(), 2);
    assert_eq!(runs_of(&w, "stageMsg")[1].status, RunStatus::Done);
}

#[tokio::test]
async fn only_ad_leads_of_a_product_with_a_live_chat_are_held() {
    let w = hold_world();
    // A form lead, and an ad lead of a product with no live chat: everything starts.
    w.event("DEAL_CREATED", json!({"dealId": 50, "productId": "p1", "stage": "New"})).await;
    w.event("DEAL_CREATED", json!({"dealId": 51, "productId": "p2", "waAdLead": true, "stage": "New"})).await;
    assert_eq!(w.script.called().iter().filter(|a| *a == "Lz.send").count(), 2);
    assert!(w.runs.runs.lock().values().all(|r| r.held.is_none()));
    // A paused chat is not live.
    let mut paused = chat("p1");
    paused["paused"] = json!(true);
    let mut rules = chat_rules(None);
    rules.get_mut("WA_AD_CHAT").unwrap().holds.as_mut().unwrap().safety = None;
    let w = world_with(vec![other("welcome", "DEAL_CREATED", "Lz.send", None)], rules);
    w.event("DEAL_CREATED", json!({"dealId": 52, "productId": "p1", "waAdLead": true})).await;
    assert_eq!(w.script.called(), vec!["Lz.send"]);
}

#[tokio::test]
async fn a_held_record_holds_events_without_the_flag_too() {
    let w = hold_world();
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    // The lead's first message, raised as a reply without the flag and written before the question:
    // not the chat's, yet the reply automation must not start while the chat runs.
    assert_eq!(w.event("WA_REPLY", json!({"dealId": 42, "productId": "p1", "text": "Hi", "receivedAt": T0 - 1000})).await.started, 0);
    assert!(runs_of(&w, "replyBot").is_empty());
    // Another trigger without the flag waits as a held run.
    w.event("DEAL_MOVED", json!({"dealId": 42, "productId": "p1", "stage": "Visit"})).await;
    let moved = runs_of(&w, "stageMsg");
    assert_eq!((moved.len(), moved[0].status, moved[0].held.as_deref()), (1, RunStatus::Waiting, Some("Waiting for the questions")));
    assert_eq!(w.script.called(), vec!["Lz.ask"]);
    // A record nobody holds still runs as before without the flag.
    w.event("WA_REPLY", json!({"dealId": 50, "productId": "p1", "text": "Hi", "receivedAt": T0})).await;
    assert_eq!(runs_of(&w, "replyBot").iter().map(|r| r.status).collect::<Vec<_>>(), vec![RunStatus::Done]);
}

#[tokio::test]
async fn a_hold_no_chat_took_lets_go_after_its_safety_time() {
    let w = hold_world();
    w.event("DEAL_CREATED", json!({"dealId": 42, "productId": "p1", "waAdLead": true, "stage": "New"})).await;
    assert_eq!(timers_at(&w), vec![T0 + 10 * MIN]);
    assert!(w.fire_next_timer().await);
    assert_eq!(runs_of(&w, "welcome")[0].status, RunStatus::Done);
    assert!(w.runs.holds.lock()["42"].released);
    // A chat that starts later holds nothing any more.
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    w.event("DEAL_MOVED", json!({"dealId": 42, "productId": "p1", "waAdLead": true, "stage": "Visit"})).await;
    assert_eq!(runs_of(&w, "stageMsg")[0].status, RunStatus::Done);
}

#[tokio::test]
async fn a_held_run_whose_conditions_no_longer_hold_ends_quietly() {
    let w = hold_world();
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    assert!(w.runs.holds.lock()["42"].run_id.is_some(), "the chat's start decides the hold");
    w.event("DEAL_MOVED", json!({"dealId": 42, "productId": "p1", "waAdLead": true, "stage": "Visit"})).await;
    // Taken over, and the deal is Lost by then.
    w.script.answer("Lz.latest", Ok(json!({"found": true, "stage": "Lost"})));
    w.event("TAKEOVER", json!({"dealId": 42, "userName": "Asha"})).await;
    let moved = runs_of(&w, "stageMsg")[0].clone();
    assert_eq!((moved.status, moved.error.as_deref()), (RunStatus::Cancelled, Some(NOT_STARTED_WORDS)));
    assert!(!w.script.called().contains(&"Lz.send".to_string()));
}

#[tokio::test]
async fn answers_and_run_events_carry_the_picked_settings() {
    // LZT-3082: the qualification automation's settings (the lead stage) travel with each answer.
    let mut a = chat("p1");
    a["trigger"]["params"]["leadStageId"] = json!("stg_day");
    let w = world_with(vec![a], chat_rules(None));
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("WA_AD_CHAT", ad_lead(42)).await;
    w.event("WA_REPLY", tap(42, "o1", json!(0), "Saturday")).await;
    let raised = w.script.raised.lock().clone();
    let answer = raised.iter().find(|(e, _)| e == "QUAL_ANSWER").unwrap().1.clone();
    assert_eq!(answer["params"], json!({"productId": "p1", "leadStageId": "stg_day"}));
    assert_eq!(answer["stage"]["id"], json!("stg_day"));
    assert!(raised.iter().filter(|(e, _)| e == "QUAL_RUN").all(|(_, d)| d["params"]["leadStageId"] == json!("stg_day")));
    // An old stored run without them sends null.
    let w = world(vec![two_questions()]);
    w.script.answer("Lz.ask", Ok(json!({"outboxId": "o1"})));
    w.event("AD_CHAT", json!({"dealId": 42})).await;
    let mut run = w.only_run();
    run.flow.as_object_mut().unwrap().remove("params");
    w.runs.runs.lock().insert(run.id.clone(), run);
    w.event("WA_REPLY", tap(42, "o1", json!(0), "Under 1 Cr")).await;
    assert!(w.script.raised.lock()[0].1["params"].is_null());
}

// ---------------------------------------------------------------- appointments (LZT-3031)

/// LeadZump's "An appointment is booked or moved": the run of an appointment stops when that
/// appointment moves or is cancelled.
fn appt_rules() -> HashMap<String, TriggerRules> {
    let same = json!({"field": "event.appointmentId", "operator": "EQUALS", "value": "{{trigger.appointmentId}}"});
    let stop = |event: &str, outcome: &str, words: &str, when: Value| super::super::catalog::TriggerStop {
        event: event.into(),
        outcome: Some(outcome.into()),
        words: Some(words.into()),
        subject_path: Some("dealId".into()),
        filter: Some(json!({"operator": "AND", "conditions": [same.clone(), when]})),
        ..Default::default()
    };
    let rules = TriggerRules {
        stops: vec![
            stop("APPT_BOOKED", "APPT_MOVED", "The appointment moved to {startDate}", json!({"field": "event.moved", "operator": "IS_TRUE"})),
            stop("APPT_CHANGED", "APPT_CANCELLED", "The appointment was cancelled", json!({"field": "event.appointmentStatus", "operator": "EQUALS", "value": "CANCELLED"})),
        ],
        ..Default::default()
    };
    HashMap::from([("APPT_BOOKED".to_string(), rules)])
}

/// Two hours before the visit, a reminder; skipped when that time has passed.
fn visit_reminder() -> Value {
    json!({
        "name": "remind", "trigger": {"key": "APPT_BOOKED"}, "start": "w",
        "nodes": {"w": {"type": "WAIT", "untilTime": {"from": "{{trigger.startAt}}", "offset": "-PT2H"}, "ifPassed": "skip"},
                  "a": {"type": "ACTION", "action": "Lz.send", "params": {"at": "{{trigger.startAt}}"}}},
        "transitions": [{"from": "w", "to": "a"}]
    })
}

fn visit(id: &str, hours: i64, moved: bool) -> Value {
    json!({"dealId": "d1", "appointmentId": id, "startAt": T0 + hours * HOUR, "startDate": "5 Jan", "moved": moved, "appointmentStatus": "SCHEDULED"})
}

#[tokio::test]
async fn a_moved_visit_reminds_only_for_its_new_time() {
    let w = world_with(vec![visit_reminder()], appt_rules());
    assert_eq!(w.event("APPT_BOOKED", visit("v1", 10, false)).await, Handled { started: 1, resumed: 0 });
    // A second visit of the same deal, booked and later moved, leaves the first one's run alone.
    assert_eq!(w.event("APPT_BOOKED", visit("v2", 20, false)).await, Handled { started: 1, resumed: 0 });
    // The move stops the first visit's run and the same event starts one for the new time.
    assert_eq!(w.event("APPT_BOOKED", visit("v1", 30, true)).await, Handled { started: 1, resumed: 1 });
    // The change event of the same move stops nothing: the visit is not cancelled.
    assert_eq!(w.event("APPT_CHANGED", visit("v1", 30, true)).await, Handled::default());

    let runs: Vec<Run> = w.runs.runs.lock().values().cloned().collect();
    let of = |id: &str, s: RunStatus| runs.iter().filter(|r| r.status == s && r.context["trigger"]["appointmentId"] == json!(id)).count();
    assert_eq!((of("v1", RunStatus::Cancelled), of("v1", RunStatus::Waiting), of("v2", RunStatus::Waiting)), (1, 1, 1));
    let old = runs.iter().find(|r| r.status == RunStatus::Cancelled).unwrap();
    assert_eq!(old.outcome.as_deref(), Some("APPT_MOVED"));
    assert_eq!(old.error.as_deref(), Some("The appointment moved to 5 Jan"));

    while w.fire_next_timer().await {}
    assert_eq!(w.script.called(), vec!["Lz.send", "Lz.send"], "one reminder for each visit, none for the old time");
}

#[tokio::test]
async fn a_cancelled_visit_stops_its_reminder() {
    let w = world_with(vec![visit_reminder()], appt_rules());
    w.event("APPT_BOOKED", visit("v1", 10, false)).await;
    let change = |id: &str, status: &str| {
        let mut v = visit(id, 10, false);
        v["appointmentStatus"] = json!(status);
        v
    };
    assert_eq!(w.event("APPT_CHANGED", change("v1", "CONFIRMED")).await.resumed, 0, "a confirmed visit is still on");
    assert_eq!(w.event("APPT_CHANGED", change("v2", "CANCELLED")).await.resumed, 0, "another visit of the deal");
    assert_eq!(w.event("APPT_CHANGED", change("v1", "CANCELLED")).await.resumed, 1);
    let run = w.only_run();
    assert_eq!((run.status, run.outcome.as_deref()), (RunStatus::Cancelled, Some("APPT_CANCELLED")));
    while w.fire_next_timer().await {}
    assert!(w.script.called().is_empty());
}
