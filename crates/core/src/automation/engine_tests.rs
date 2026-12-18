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
    /// The catalog of these tests: only `DEAL_MOVED`, `WA_REPLY` and `AD_CHAT` declare a subject path.
    async fn subject_path(&self, _app: &str, _client: &str, _draft: bool, event: &str) -> Result<Option<String>, CoreError> {
        Ok(matches!(event, "DEAL_MOVED" | "WA_REPLY" | "AD_CHAT").then(|| "dealId".to_string()))
    }
    /// `DEAL_MOVED`, `WA_REPLY` and `AD_CHAT` are about a deal; `TASK_DONE` about a task (LZT-2908).
    async fn subject_kind(&self, _app: &str, _client: &str, _draft: bool, event: &str) -> Result<Option<String>, CoreError> {
        Ok(match event {
            "DEAL_MOVED" | "WA_REPLY" | "AD_CHAT" => Some("deal".into()),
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
}

#[derive(Default)]
struct MemRuns {
    inbox: Mutex<Vec<(String, String, Value)>>,
    runs: Mutex<HashMap<String, Run>>,
    once: Mutex<HashSet<String>>,
    /// Bumps the stored version once, before the next save, as another delivery would.
    race_next_save: Mutex<bool>,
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
    async fn run(&self, action: &str, _node: &str, params: Map<String, Value>, _run: &Run) -> Result<Value, CoreError> {
        self.calls.lock().push((action.to_string(), params.clone()));
        if action == "Ns.echo" {
            let engine = self.engine.get().expect("set by the test").clone();
            let data = json!({ "n": params.get("n").cloned().unwrap_or(Value::Null) });
            Box::pin(engine.on_event("leadzumptwo", "FIN", false, "ECHO", data.as_object())).await?;
        }
        match self.answers.lock().get_mut(action).and_then(VecDeque::pop_front) {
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

#[derive(Default)]
struct MemTimers(Mutex<BTreeMap<String, (i64, Map<String, Value>)>>);

#[async_trait]
impl Timers for MemTimers {
    async fn set(&self, _run: &Run, key: &str, at: i64, data: Map<String, Value>) -> Result<(), CoreError> {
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
        self.engine.wake("leadzumptwo", "FIN", false, Some(&data)).await.unwrap()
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
    };
    let rules = TriggerRules { params: vec![product], one_live_per: Some("productId".into()), one_live_message: None, run_event: Some("QUAL_RUN".into()) };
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
