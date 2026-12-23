//! Whether an automation can run as drawn: what the editor lists under "Fix these" and what
//! publishing refuses on. A draft may be saved with errors; it may not go live with them.
//!
//! The messages are for the person who drew the flow, so they name a step by its title and
//! say what to do, never a field path.

use std::collections::{BTreeMap, BTreeSet};

use overridable::pojo::{map_field, str_field};
use overridable::{JMap, JValue};

use super::catalog::{picked, TriggerRules, START_AUTOMATION, START_TARGET};
use super::{
    clock_time, offset_seconds, period_is_zero, period_seconds, time_zone, ACTION, ASK, BRANCH_MISSED, BRANCH_NEXT, BRANCH_OTHERWISE, BRANCH_YES, CHECK, END,
    IF_PASSED_NOW, IF_PASSED_SKIP, JOIN, NODE_TYPES, SPLIT, WAIT,
};

/// One thing wrong, or worth a second look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Stable, for the editor to key its own wording or highlight on.
    pub code: &'static str,
    /// The step it is about, when it is about one.
    pub node: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub errors: Vec<Finding>,
    pub warnings: Vec<Finding>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// `{ ok, errors: [{code, node, message}], warnings: [...] }`.
    pub fn to_json(&self) -> JValue {
        let list = |l: &[Finding]| {
            JValue::Array(
                l.iter()
                    .map(|f| {
                        let mut m = JMap::new();
                        m.insert("code".into(), JValue::Str(f.code.into()));
                        m.insert("node".into(), f.node.clone().map(JValue::Str).unwrap_or(JValue::Null));
                        m.insert("message".into(), JValue::Str(f.message.clone()));
                        JValue::Object(m)
                    })
                    .collect(),
            )
        };
        let mut m = JMap::new();
        m.insert("ok".into(), JValue::Bool(self.ok()));
        m.insert("errors".into(), list(&self.errors));
        m.insert("warnings".into(), list(&self.warnings));
        JValue::Object(m)
    }

    fn error(&mut self, code: &'static str, node: Option<&str>, message: String) {
        self.errors.push(Finding { code, node: node.map(str::to_string), message });
    }

    fn warning(&mut self, code: &'static str, node: Option<&str>, message: String) {
        self.warnings.push(Finding { code, node: node.map(str::to_string), message });
    }
}

fn filled(v: Option<&JValue>) -> bool {
    match v {
        None | Some(JValue::Null) => false,
        Some(JValue::Str(s)) => !s.trim().is_empty(),
        Some(JValue::Object(m)) => !m.is_empty(),
        Some(_) => true,
    }
}

struct Edge<'a> {
    to: &'a str,
    branch: Option<&'a str>,
}

/// The flow as the checks walk it: each node's type and title, and its ways out.
struct Graph<'a> {
    kinds: BTreeMap<&'a str, &'a str>,
    titles: BTreeMap<&'a str, String>,
    out: BTreeMap<&'a str, Vec<Edge<'a>>>,
    incoming: BTreeMap<&'a str, usize>,
}

impl<'a> Graph<'a> {
    fn title(&self, key: &str) -> String {
        self.titles.get(key).cloned().unwrap_or_else(|| key.to_string())
    }

    fn next(&self, key: &str) -> impl Iterator<Item = &'a str> + '_ {
        self.out.get(key).into_iter().flatten().map(|e| e.to)
    }

    /// Every node reachable from `from` (itself included), not walking through `stop` kinds.
    fn reach(&self, from: &'a str, stop: &[&str]) -> BTreeSet<&'a str> {
        let mut seen = BTreeSet::new();
        let mut todo = vec![from];
        while let Some(k) = todo.pop() {
            if !seen.insert(k) {
                continue;
            }
            if k != from && self.kinds.get(k).is_some_and(|t| stop.contains(t)) {
                continue;
            }
            todo.extend(self.next(k));
        }
        seen
    }
}

/// Checks the whole document.
pub fn check(doc: &JMap) -> Report {
    let mut r = Report::default();

    if !filled(map_field(doc, "trigger").and_then(|t| t.get("key"))) {
        r.error("TRIGGER_MISSING", None, "Choose what starts this automation.".into());
    }

    let empty = JMap::new();
    let nodes = map_field(doc, "nodes").unwrap_or(&empty);
    if nodes.is_empty() {
        r.error("NO_STEPS", None, "Add at least one step.".into());
        return r;
    }

    let mut g = Graph { kinds: BTreeMap::new(), titles: BTreeMap::new(), out: BTreeMap::new(), incoming: BTreeMap::new() };
    for (key, node) in nodes {
        let Some(n) = node.as_object() else {
            r.error("STEP_UNREADABLE", Some(key), format!("The step \"{key}\" could not be read. Remove it and add it again."));
            continue;
        };
        let title = str_field(n, "title").map(str::trim).filter(|t| !t.is_empty()).unwrap_or(key).to_string();
        match str_field(n, "type") {
            Some(t) if NODE_TYPES.contains(&t) => {
                g.kinds.insert(key.as_str(), NODE_TYPES.iter().find(|k| **k == t).copied().unwrap_or(END));
            }
            _ => {
                r.error("STEP_TYPE", Some(key), format!("The step \"{title}\" has no kind. Remove it and add it again."));
                continue;
            }
        }
        g.titles.insert(key.as_str(), title);
    }

    transitions(doc, &mut g, &mut r);
    let own_name = str_field(doc, "name").map(str::trim).filter(|s| !s.is_empty());
    for (key, node) in nodes {
        if let (Some(n), Some(kind)) = (node.as_object(), g.kinds.get(key.as_str())) {
            node_rules(key, kind, n, &g, &mut r);
            start_rules(key, n, own_name, &g, &mut r);
        }
    }
    exit_rules(doc, &mut r);
    stage_rules(nodes, &g, &mut r);

    match str_field(doc, "start") {
        Some(s) if g.kinds.contains_key(s) => {
            let reached = g.reach(s, &[]);
            for key in g.kinds.keys().filter(|k| !reached.contains(**k)) {
                r.error("STEP_UNREACHABLE", Some(key), format!("The step \"{}\" is not connected to the flow, so it would never run.", g.title(key)));
            }
        }
        _ => r.error("START_MISSING", None, "Choose the first step.".into()),
    }

    loops(&g, &mut r);
    lanes(&g, &mut r);
    r
}

/// [`check`], and the settings the trigger's block declares (LZT-3074): each required one has to
/// be picked. `rules` are the trigger's ([`super::catalog::trigger_rules`]); without them this is
/// [`check`] alone.
pub fn check_with(doc: &JMap, rules: Option<&TriggerRules>) -> Report {
    let mut r = check(doc);
    if let Some(rules) = rules {
        for p in rules.params.iter().filter(|p| p.required) {
            if picked(doc, &p.name).is_none() {
                let words = p.required_message.clone().unwrap_or_else(|| format!("Choose the {} in \"What starts this\".", p.label.to_lowercase()));
                r.error("TRIGGER_PARAM_MISSING", None, words);
            }
        }
        // LZT-3082: a setting that picks one of the automation's question stages names one still there
        // (and, for "counting", one that counts as a qualification stage).
        for p in rules.params.iter().filter(|p| p.stages.is_some()) {
            let Some(id) = picked(doc, &p.name) else { continue };
            let counting = p.stages.as_deref() == Some("counting");
            let there = map_field(doc, "nodes").is_some_and(|nodes| {
                nodes.values().filter_map(JValue::as_object).filter(|n| str_field(n, "type") == Some(ASK)).filter_map(|n| map_field(n, "stage")).any(|st| {
                    str_field(st, "id").map(str::trim) == Some(id.as_str()) && (!counting || st.get("counts").and_then(JValue::as_bool) != Some(false))
                })
            });
            if !there {
                let words = p.gone_message.clone().unwrap_or_else(|| "The stage chosen in \"What starts this\" is no longer in this automation.".to_string());
                r.error("TRIGGER_STAGE_GONE", None, words);
            }
        }
        // "Finish after ... without an answer" (LZT-3078), when the trigger has it and the automation sets it.
        if rules.finish_after.is_some() {
            let own = map_field(doc, "trigger").and_then(|t| str_field(t, "finishAfter")).map(str::trim).filter(|t| !t.is_empty());
            if let Some(t) = own.filter(|t| period_seconds(t).is_none()) {
                let why = if period_is_zero(t) { "is no time. Set at least 1 minute" } else { "is not a length of time" };
                r.error("FINISH_AFTER", None, format!("\"Finish after\" in \"What starts this\" {why}."));
            }
        }
    }
    r
}

/// Reads `transitions` into the graph, refusing the ones that point nowhere.
fn transitions<'a>(doc: &'a JMap, g: &mut Graph<'a>, r: &mut Report) {
    let list = match doc.get("transitions") {
        Some(JValue::Array(a)) => a.as_slice(),
        None | Some(JValue::Null) => &[],
        Some(_) => {
            r.error("LINKS_UNREADABLE", None, "The links between the steps could not be read.".into());
            &[]
        }
    };
    for t in list {
        let (Some(from), Some(to)) = (t.as_object().and_then(|m| str_field(m, "from")), t.as_object().and_then(|m| str_field(m, "to"))) else {
            r.error("LINK_UNREADABLE", None, "A link between two steps could not be read.".into());
            continue;
        };
        let (Some((&from, _)), Some((&to, _))) = (g.kinds.get_key_value(from), g.kinds.get_key_value(to)) else {
            r.error("LINK_DANGLING", None, format!("A link goes from \"{from}\" to \"{to}\", and one of them is not a step any more."));
            continue;
        };
        let branch = t.as_object().and_then(|m| str_field(m, "branch")).filter(|b| !b.is_empty());
        g.out.entry(from).or_default().push(Edge { to, branch });
        *g.incoming.entry(to).or_default() += 1;
    }
}

/// What each kind of step needs, and how many ways out it may have.
fn node_rules(key: &str, kind: &str, n: &JMap, g: &Graph, r: &mut Report) {
    let title = g.title(key);
    let out = g.out.get(key).map(Vec::as_slice).unwrap_or(&[]);
    match kind {
        ACTION => {
            if !filled(n.get("action")) {
                r.error("ACTION_MISSING", Some(key), format!("Choose what the step \"{title}\" does."));
            }
        }
        WAIT => {
            // An `untilTime` counts once it is there at all, so an empty one says what it misses.
            let set: Vec<&str> = ["for", "until", "untilTime", "untilEvent"]
                .into_iter()
                .filter(|f| filled(n.get(*f)) || (*f == "untilTime" && !matches!(n.get(*f), None | Some(JValue::Null))))
                .collect();
            match set.as_slice() {
                [] => r.error("WAIT_EMPTY", Some(key), format!("Say how long \"{title}\" waits.")),
                [one] => {
                    if *one == "for" {
                        let period = str_field(n, "for");
                        if period.is_some_and(period_is_zero) {
                            r.error("WAIT_ZERO", Some(key), format!("\"{title}\" waits no time. Wait at least 1 minute, or remove the step."));
                        } else if period.and_then(period_seconds).is_none() {
                            r.error("WAIT_PERIOD", Some(key), format!("The waiting time of \"{title}\" is not a length of time."));
                        }
                    }
                    if *one == "untilTime" {
                        until_time_rules(key, &title, n.get("untilTime"), r);
                    }
                    if *one == "untilEvent" {
                        if !filled(map_field(n, "untilEvent").and_then(|e| e.get("key"))) {
                            r.error("WAIT_EVENT", Some(key), format!("Choose what \"{title}\" waits for."));
                        }
                        match n.get("timeout") {
                            None | Some(JValue::Null) => r.warning(
                                "WAIT_NO_LIMIT",
                                Some(key),
                                format!("\"{title}\" has no time limit. If what it waits for never happens, it waits for ever."),
                            ),
                            Some(JValue::Str(t)) if period_seconds(t).is_some() => {}
                            Some(JValue::Str(t)) if period_is_zero(t) => r.error(
                                "WAIT_LIMIT_ZERO",
                                Some(key),
                                format!("The time limit of \"{title}\" is no time. Set at least 1 minute."),
                            ),
                            Some(_) => r.error("WAIT_LIMIT", Some(key), format!("The time limit of \"{title}\" is not a length of time.")),
                        }
                    }
                }
                _ => r.error("WAIT_AMBIGUOUS", Some(key), format!("\"{title}\" waits in more than one way. Keep one.")),
            }
            match str_field(n, "ifPassed").map(str::trim) {
                None | Some("") | Some(IF_PASSED_NOW) => {}
                Some(IF_PASSED_SKIP) => {
                    if !set.iter().any(|f| matches!(*f, "until" | "untilTime")) {
                        r.error(
                            "WAIT_SKIP_KIND",
                            Some(key),
                            format!("Only a wait until a date and time can skip when that time has passed. Set \"{title}\" to wait until a date and time, or turn skipping off."),
                        );
                    }
                    if out.iter().filter(|e| e.branch == Some(BRANCH_MISSED)).count() > 1 {
                        r.error("MISSED_TWICE", Some(key), format!("\"{title}\" has two \"missed\" paths. Keep one."));
                    }
                }
                Some(_) => r.error("WAIT_IF_PASSED", Some(key), format!("Choose what \"{title}\" does if the time has passed: skip, or go on now.")),
            }
        }
        CHECK => {
            if !filled(n.get("condition")) {
                r.error("CHECK_EMPTY", Some(key), format!("Say what \"{title}\" checks."));
            }
            for b in [BRANCH_YES, BRANCH_OTHERWISE] {
                if out.iter().filter(|e| e.branch == Some(b)).count() > 1 {
                    r.error("CHECK_BRANCH_TWICE", Some(key), format!("\"{title}\" has two \"{b}\" paths. Keep one."));
                }
            }
            // A `missed` path is reported once, below, as a path only a skipping wait can have.
            if out.iter().any(|e| !matches!(e.branch, Some(BRANCH_YES) | Some(BRANCH_OTHERWISE) | Some(BRANCH_MISSED))) {
                r.error("CHECK_BRANCH", Some(key), format!("A path out of \"{title}\" is neither its \"yes\" nor its \"otherwise\"."));
            }
            if out.is_empty() {
                r.warning("CHECK_LEADS_NOWHERE", Some(key), format!("Nothing follows \"{title}\", so checking changes nothing."));
            }
        }
        SPLIT => {
            if out.len() < 2 {
                r.error("SPLIT_LANES", Some(key), format!("\"{title}\" needs at least two things to do at the same time."));
            }
        }
        JOIN => {
            if g.incoming.get(key).copied().unwrap_or(0) < 2 {
                r.warning("JOIN_ONE_LANE", Some(key), format!("\"{title}\" brings only one path together."));
            }
        }
        ASK => ask_rules(key, &title, n, out, g, r),
        END => {
            if !out.is_empty() {
                r.error("END_CONTINUES", Some(key), format!("\"{title}\" ends the automation, so nothing can follow it."));
            }
        }
        _ => {}
    }
    let skips = kind == WAIT && str_field(n, "ifPassed").map(str::trim) == Some(IF_PASSED_SKIP);
    if !skips && out.iter().any(|e| e.branch == Some(BRANCH_MISSED)) {
        r.error(
            "MISSED_PATH",
            Some(key),
            format!("\"{title}\" has a \"missed\" path, but only a wait that skips when its time has passed can have one. Remove that path, or set the wait to skip."),
        );
    }
    // A skipping wait's `missed` path is its second way out, not a second step at the same time.
    if matches!(kind, ACTION | WAIT | JOIN) && out.iter().filter(|e| e.branch != Some(BRANCH_MISSED)).count() > 1 {
        r.error("TOO_MANY_PATHS", Some(key), format!("\"{title}\" leads to more than one step. To do things at the same time, add \"At the same time\"."));
    }
}

/// An `ASK` (LZT-3075): what it sends, which reply answers it, its rows and one way out per row,
/// and its stage (LZT-3079).
fn ask_rules(key: &str, title: &str, n: &JMap, out: &[Edge], g: &Graph, r: &mut Report) {
    if !filled(n.get("action")) {
        r.error("ASK_ACTION", Some(key), format!("Choose how \"{title}\" asks its question."));
    }
    if !filled(map_field(n, "reply").and_then(|x| x.get("event"))) {
        r.error("ASK_REPLY", Some(key), format!("\"{title}\" does not say which reply answers it. Choose its message again."));
    }
    let rows: Vec<&str> = match n.get("rows") {
        Some(JValue::Array(a)) => a.iter().filter_map(|x| x.as_object().and_then(|m| str_field(m, "id"))).filter(|id| !id.trim().is_empty()).collect(),
        _ => vec![],
    };
    if rows.is_empty() {
        r.error("ASK_ROWS", Some(key), format!("Choose the message \"{title}\" asks, so it has answers to wait for."));
    }
    for row in &rows {
        if out.iter().filter(|e| e.branch == Some(*row)).count() > 1 {
            r.error("ASK_BRANCH", Some(key), format!("An answer of \"{title}\" leads two ways. Keep one."));
        }
    }
    if out.iter().filter(|e| e.branch == Some(BRANCH_NEXT)).count() > 1 {
        r.error("ASK_BRANCH", Some(key), format!("\"{title}\" has two next steps. Keep one."));
    }
    if out.iter().any(|e| !e.branch.is_some_and(|b| b == BRANCH_NEXT || rows.contains(&b))) {
        r.error("ASK_BRANCH", Some(key), format!("A path out of \"{title}\" is not one of its answers. Choose the message again, or remove that path."));
    }
    // "No answer after" (LZT-3078): a length of time when set.
    match n.get("remindAfter") {
        None | Some(JValue::Null) => {}
        Some(JValue::Str(t)) if t.trim().is_empty() || period_seconds(t).is_some() => {}
        Some(JValue::Str(t)) if period_is_zero(t) => r.error("ASK_REMIND", Some(key), format!("\"No answer after\" of \"{title}\" is no time. Set at least 1 minute.")),
        Some(_) => r.error("ASK_REMIND", Some(key), format!("\"No answer after\" of \"{title}\" is not a length of time.")),
    }
    let stage = map_field(n, "stage");
    if !filled(stage.and_then(|s| s.get("id"))) || !filled(stage.and_then(|s| s.get("name"))) {
        r.error("STAGE_MISSING", Some(key), format!("Give \"{title}\" a stage name."));
    }
    // Every answer finishes here, so what follows the question never runs.
    if let Some(after) = out.iter().find(|e| e.branch == Some(BRANCH_NEXT)).map(|e| e.to) {
        let rows_out: Vec<&str> = out.iter().filter(|e| e.branch.is_some_and(|b| b != BRANCH_NEXT)).map(|e| e.to).collect();
        if !rows_out.is_empty() && !rows_out.iter().any(|to| g.reach(to, &[]).contains(after)) {
            r.warning("ASK_ALL_FINISH", Some(key), format!("Every answer of \"{title}\" finishes here, so the steps after it never run."));
        }
    }
}

/// Two questions may share a stage (LZT-3079), but a stage has one name.
fn stage_rules(nodes: &JMap, g: &Graph, r: &mut Report) {
    let mut names: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (key, node) in nodes {
        let Some(n) = node.as_object().filter(|n| str_field(n, "type") == Some(ASK)) else { continue };
        let Some(stage) = map_field(n, "stage") else { continue };
        let (Some(id), Some(name)) = (str_field(stage, "id").map(str::trim).filter(|s| !s.is_empty()), str_field(stage, "name").map(str::trim).filter(|s| !s.is_empty())) else {
            continue;
        };
        match names.get(id) {
            Some((first, other)) if !other.eq_ignore_ascii_case(name) => r.error(
                "STAGE_NAME_TWICE",
                Some(key),
                format!("\"{}\" and \"{}\" share a stage under two names, \"{other}\" and \"{name}\". Rename the stage so both use one name.", g.title(first), g.title(key)),
            ),
            Some(_) => {}
            None => {
                names.insert(id.to_string(), (key.clone(), name.to_string()));
            }
        }
    }
}

/// A wait until a time worked out from the run (LZT-3031): the date and time it starts from, and
/// an offset, clock time, quiet hours and time zone that can be read.
fn until_time_rules(key: &str, title: &str, u: Option<&JValue>, r: &mut Report) {
    let Some(JValue::Object(u)) = u else {
        r.error("WAIT_TIME_UNREADABLE", Some(key), format!("The date and time \"{title}\" waits for could not be read. Set it again."));
        return;
    };
    let text = |k: &str| str_field(u, k).map(str::trim).filter(|s| !s.is_empty());
    if !filled(u.get("from")) {
        r.error("WAIT_TIME_FROM", Some(key), format!("Pick the date and time to wait for in \"{title}\"."));
    }
    let given = |k: &str| !matches!(u.get(k), None | Some(JValue::Null)) && !matches!(u.get(k), Some(JValue::Str(s)) if s.trim().is_empty());
    if given("offset") && text("offset").and_then(offset_seconds).is_none() {
        r.error("WAIT_TIME_OFFSET", Some(key), format!("The time before or after in \"{title}\" is not a length of time. Choose minutes, hours or days."));
    }
    if given("at") && text("at").and_then(clock_time).is_none() {
        r.error("WAIT_TIME_AT", Some(key), format!("The time of day in \"{title}\" is not a time like 18:00. Set it again."));
    }
    if given("tz") && (text("tz").is_none() || time_zone(text("tz")).is_none()) {
        r.error("WAIT_TIME_ZONE", Some(key), format!("\"{title}\" names a time zone that does not exist. Choose one from the list."));
    }
    match u.get("quiet") {
        None | Some(JValue::Null) => {}
        Some(JValue::Object(q)) => {
            let clock = |k: &str| str_field(q, k).and_then(clock_time);
            match (clock("from"), clock("to")) {
                (Some(f), Some(t)) if f == t => {
                    r.error("WAIT_TIME_QUIET", Some(key), format!("The quiet hours in \"{title}\" start and end at the same time. Set when they end."))
                }
                (Some(_), Some(_)) => {}
                _ => r.error(
                    "WAIT_TIME_QUIET",
                    Some(key),
                    format!("The quiet hours in \"{title}\" need a start and an end, like 21:00 and 08:00."),
                ),
            }
        }
        Some(_) => r.error("WAIT_TIME_QUIET", Some(key), format!("The quiet hours in \"{title}\" could not be read. Set them again.")),
    }
}

/// "Start another automation" (LZT-2908) needs the automation to start, and never itself. The
/// engine refuses a loop through other automations when it runs.
fn start_rules(key: &str, n: &JMap, own_name: Option<&str>, g: &Graph, r: &mut Report) {
    if str_field(n, "action") != Some(START_AUTOMATION) {
        return;
    }
    let title = g.title(key);
    let target = map_field(n, "params").and_then(|p| str_field(p, START_TARGET)).map(str::trim).filter(|s| !s.is_empty());
    match target {
        None => r.error("START_TARGET", Some(key), format!("Choose the automation \"{title}\" starts.")),
        Some(t) if Some(t) == own_name => r.error("START_ITSELF", Some(key), format!("\"{title}\" starts this same automation. Choose another one.")),
        Some(_) => {}
    }
}

/// `exitWhen`: each entry names the event that stops a run.
fn exit_rules(doc: &JMap, r: &mut Report) {
    match doc.get("exitWhen") {
        None | Some(JValue::Null) => {}
        Some(JValue::Array(list)) => {
            for e in list {
                if !filled(e.as_object().and_then(|m| m.get("key"))) {
                    r.error("EXIT_EVENT", None, "Choose what stops this automation, or remove that line.".into());
                }
            }
        }
        Some(_) => r.error("EXIT_UNREADABLE", None, "What stops this automation could not be read. Set it again.".into()),
    }
}

/// A loop is allowed only when it passes through a wait: one without would run for ever, at
/// once. Found by walking the flow with the waits taken out.
fn loops(g: &Graph, r: &mut Report) {
    // 0 unseen, 1 on the walk, 2 done.
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut reported: BTreeSet<&str> = BTreeSet::new();
    for start in g.kinds.keys().copied() {
        if matches!(g.kinds[start], WAIT | ASK) || state.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        // (node, index of the next way out to try)
        let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
        state.insert(start, 1);
        while let Some((k, i)) = stack.last().copied() {
            let ways: Vec<&str> = g.next(k).filter(|n| !matches!(g.kinds[*n], WAIT | ASK)).collect();
            if i >= ways.len() {
                state.insert(k, 2);
                stack.pop();
                continue;
            }
            stack.last_mut().expect("just read").1 += 1;
            let n = ways[i];
            match state.get(n).copied().unwrap_or(0) {
                0 => {
                    state.insert(n, 1);
                    stack.push((n, 0));
                }
                1 if reported.insert(n) => {
                    r.error(
                        "LOOP_WITHOUT_WAIT",
                        Some(n),
                        format!("The flow comes back to \"{}\" without waiting, so it would repeat without end. Add a wait inside the loop.", g.title(n)),
                    );
                }
                _ => {}
            }
        }
    }
}

/// Every lane a split starts has to arrive at one same join, or the lanes never come together.
fn lanes(g: &Graph, r: &mut Report) {
    for (key, _) in g.kinds.iter().filter(|(_, t)| **t == SPLIT) {
        let lanes: Vec<&str> = g.next(key).collect();
        if lanes.len() < 2 {
            continue;
        }
        let mut common: Option<BTreeSet<&str>> = None;
        let mut any_join = false;
        for lane in &lanes {
            let joins: BTreeSet<&str> = g.reach(lane, &[JOIN]).into_iter().filter(|k| g.kinds[*k] == JOIN).collect();
            any_join |= !joins.is_empty();
            common = Some(match common {
                None => joins,
                Some(c) => c.intersection(&joins).copied().collect(),
            });
        }
        // Lanes that all simply end are fine: nothing has to wait for them.
        if any_join && common.is_none_or(|c| c.is_empty()) {
            r.error(
                "SPLIT_NOT_JOINED",
                Some(key),
                format!("The paths out of \"{}\" do not all come back together at the same place.", g.title(key)),
            );
        }
    }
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

    fn codes(l: &[Finding]) -> Vec<&'static str> {
        l.iter().map(|f| f.code).collect()
    }

    /// Deal created, send, wait two days or until read, check, two endings.
    const FOLLOW_UP: &str = r#"{
        "trigger": {"key": "LZ_DEAL_CREATED"},
        "start": "welcome",
        "nodes": {
            "welcome": {"type": "ACTION", "title": "Send welcome", "action": "LeadZumpV2.whatsappTemplateSend", "params": {"template": "welcome"}},
            "hold": {"type": "WAIT", "title": "Wait for a read", "untilEvent": {"key": "LZ_WA_STATUS"}, "timeout": "P2D"},
            "read": {"type": "CHECK", "title": "Was it read", "condition": {"operator": "AND", "conditions": [{"field": "hold.status", "operator": "EQUALS", "value": "read"}]}},
            "task": {"type": "ACTION", "title": "Create task", "action": "LeadZumpV2.taskCreate"},
            "again": {"type": "ACTION", "title": "Send reminder", "action": "LeadZumpV2.whatsappTemplateSend"},
            "done": {"type": "END"}
        },
        "transitions": [
            {"from": "welcome", "to": "hold"},
            {"from": "hold", "to": "read"},
            {"from": "read", "to": "task", "branch": "yes"},
            {"from": "read", "to": "again", "branch": "otherwise"},
            {"from": "task", "to": "done"},
            {"from": "again", "to": "done"}
        ]
    }"#;

    #[test]
    fn a_sound_flow_passes() {
        let r = check(&doc(FOLLOW_UP));
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let j = r.to_json();
        assert_eq!(j.as_object().unwrap()["ok"].as_bool(), Some(true));
    }

    #[test]
    fn nothing_drawn_yet() {
        let r = check(&doc("{}"));
        assert_eq!(codes(&r.errors), vec!["TRIGGER_MISSING", "NO_STEPS"]);
        let r = check(&doc(r#"{"trigger":{"key":" "},"nodes":{"a":{"type":"END"}}}"#));
        assert_eq!(codes(&r.errors), vec!["TRIGGER_MISSING", "START_MISSING"]);
        let r = check(&doc(r#"{"trigger":{"key":"E"},"start":"gone","nodes":{"a":{"type":"END"}}}"#));
        assert_eq!(codes(&r.errors), vec!["START_MISSING"]);
    }

    #[test]
    fn steps_that_cannot_run() {
        let r = check(&doc(
            r#"{"trigger":{"key":"E"},"start":"a","nodes":{
                "a":{"type":"ACTION"},
                "b":{"type":"NOPE","title":"Odd"},
                "c":7,
                "d":{"type":"CHECK","title":"Ask"},
                "e":{"type":"ACTION","action":"x","title":"Lost"}
            },"transitions":[{"from":"a","to":"d"},{"from":"d","to":"a","branch":"maybe"},{"from":"a","to":"zz"},{"to":"a"}]}"#,
        ));
        let c = codes(&r.errors);
        for want in ["STEP_TYPE", "STEP_UNREADABLE", "ACTION_MISSING", "CHECK_EMPTY", "CHECK_BRANCH", "LINK_DANGLING", "LINK_UNREADABLE", "STEP_UNREACHABLE", "LOOP_WITHOUT_WAIT"] {
            assert!(c.contains(&want), "{want} missing from {c:?}");
        }
        let lost = r.errors.iter().find(|f| f.code == "STEP_UNREACHABLE").unwrap();
        assert_eq!(lost.node.as_deref(), Some("e"));
        assert!(lost.message.contains("\"Lost\""), "{}", lost.message);
    }

    #[test]
    fn start_another_automation_and_exit_when() {
        let d = |params: &str, exit: &str| {
            let t = format!(
                r#"{{"name":"me","trigger":{{"key":"E"}},"start":"s","exitWhen":{exit},
                    "nodes":{{"s":{{"type":"ACTION","title":"Hand over","action":"core:startAutomation","params":{params}}}}}}}"#
            );
            codes(&check(&doc(&t)).errors)
        };
        assert_eq!(d(r#"{"automation":"other"}"#, "null"), Vec::<&str>::new());
        assert_eq!(d(r#"{"automation":" "}"#, "null"), vec!["START_TARGET"]);
        assert_eq!(d("{}", "null"), vec!["START_TARGET"]);
        assert_eq!(d(r#"{"automation":"me"}"#, "null"), vec!["START_ITSELF"]);
        assert_eq!(d(r#"{"automation":"other"}"#, r#"[{"key":"LZ_WA_REPLY","filter":{"field":"event.intent","operator":"EQUALS","value":"stop"}}]"#), Vec::<&str>::new());
        assert_eq!(d(r#"{"automation":"other"}"#, r#"[{"key":""}, {"filter":{}}]"#), vec!["EXIT_EVENT", "EXIT_EVENT"]);
        assert_eq!(d(r#"{"automation":"other"}"#, r#""LZ_WA_REPLY""#), vec!["EXIT_UNREADABLE"]);
    }

    #[test]
    fn waits() {
        let w = |body: &str| {
            let d = format!(r#"{{"trigger":{{"key":"E"}},"start":"w","nodes":{{"w":{{"type":"WAIT",{body}}}}}}}"#);
            let r = check(&doc(&d));
            (codes(&r.errors), codes(&r.warnings))
        };
        assert_eq!(w(r#""for":"P2D""#), (vec![], vec![]));
        assert_eq!(w(r#""until":"{{deal.visitAt}}""#), (vec![], vec![]));
        assert_eq!(w(r#""title":"x""#), (vec!["WAIT_EMPTY"], vec![]));
        assert_eq!(w(r#""for":"two days""#), (vec!["WAIT_PERIOD"], vec![]));
        assert_eq!(w(r#""for":"P0D""#), (vec!["WAIT_ZERO"], vec![]));
        assert_eq!(w(r#""for":"PT0M""#), (vec!["WAIT_ZERO"], vec![]));
        assert_eq!(w(r#""for":"P1D","until":"x""#), (vec!["WAIT_AMBIGUOUS"], vec![]));
        assert_eq!(w(r#""untilEvent":{"key":"E"}"#), (vec![], vec!["WAIT_NO_LIMIT"]));
        assert_eq!(w(r#""untilEvent":{"key":"E"},"timeout":"soon""#), (vec!["WAIT_LIMIT"], vec![]));
        assert_eq!(w(r#""untilEvent":{"key":"E"},"timeout":"P0D""#), (vec!["WAIT_LIMIT_ZERO"], vec![]));
        assert_eq!(w(r#""untilEvent":{"filter":{"a":1}},"timeout":"PT1H""#), (vec!["WAIT_EVENT"], vec![]));
    }

    #[test]
    fn waits_until_a_worked_out_time() {
        let w = |body: &str| {
            let d = format!(r#"{{"trigger":{{"key":"E"}},"start":"w","nodes":{{"w":{{"type":"WAIT","title":"Day before",{body}}}}}}}"#);
            let r = check(&doc(&d));
            (codes(&r.errors), r.errors.into_iter().map(|f| f.message).collect::<Vec<_>>())
        };
        let ok = |body: &str| assert_eq!(w(body).0, Vec::<&str>::new(), "{body}");
        ok(r#""untilTime":{"from":"{{event.visitAt}}"}"#);
        ok(r#""untilTime":{"from":"{{event.visitAt}}","offset":"-PT24H","at":"18:00","tz":"Asia/Kolkata","quiet":{"from":"21:00","to":"08:00"}},"ifPassed":"skip""#);
        ok(r#""untilTime":{"from":"{{event.visitAt}}","offset":"PT2H","at":"","tz":null,"quiet":null},"ifPassed":"now""#);
        ok(r#""until":"{{trigger.visitAt}}","ifPassed":"skip""#);

        let (c, m) = w(r#""untilTime":{}"#);
        assert_eq!(c, vec!["WAIT_TIME_FROM"]);
        assert_eq!(m, vec!["Pick the date and time to wait for in \"Day before\"."]);
        assert_eq!(w(r#""untilTime":{"offset":"-PT1H"}"#).0, vec!["WAIT_TIME_FROM"]);
        assert_eq!(w(r#""untilTime":"tomorrow""#).0, vec!["WAIT_TIME_UNREADABLE"]);
        let (c, m) = w(r#""untilTime":{"from":"{{event.a}}","offset":"a day before"}"#);
        assert_eq!(c, vec!["WAIT_TIME_OFFSET"]);
        assert!(m[0].contains("\"Day before\""), "{}", m[0]);
        assert_eq!(w(r#""untilTime":{"from":"{{event.a}}","at":"6 PM"}"#).0, vec!["WAIT_TIME_AT"]);
        assert_eq!(w(r#""untilTime":{"from":"{{event.a}}","tz":"Mars/Base"}"#).0, vec!["WAIT_TIME_ZONE"]);
        assert_eq!(w(r#""untilTime":{"from":"{{event.a}}","quiet":{"from":"21:00"}}"#).0, vec!["WAIT_TIME_QUIET"]);
        assert_eq!(w(r#""untilTime":{"from":"{{event.a}}","quiet":{"from":"9 PM","to":"08:00"}}"#).0, vec!["WAIT_TIME_QUIET"]);
        assert_eq!(w(r#""untilTime":{"from":"{{event.a}}","quiet":{"from":"08:00","to":"08:00"}}"#).0, vec!["WAIT_TIME_QUIET"]);
        assert_eq!(w(r#""untilTime":{"from":"{{event.a}}","quiet":"night"}"#).0, vec!["WAIT_TIME_QUIET"]);
        // With another kind of wait.
        assert_eq!(w(r#""untilTime":{"from":"{{event.a}}"},"for":"P1D""#).0, vec!["WAIT_AMBIGUOUS"]);
        assert_eq!(w(r#""untilTime":{},"untilEvent":{"key":"E"}"#).0, vec!["WAIT_AMBIGUOUS"]);
        // `ifPassed`.
        assert_eq!(w(r#""untilTime":{"from":"{{event.a}}"},"ifPassed":"later""#).0, vec!["WAIT_IF_PASSED"]);
        assert_eq!(w(r#""for":"P1D","ifPassed":"skip""#).0, vec!["WAIT_SKIP_KIND"]);
    }

    #[test]
    fn only_a_skipping_wait_has_a_missed_path() {
        let flow = |if_passed: &str, extra: &str| {
            format!(
                r#"{{"trigger":{{"key":"E"}},"start":"w","nodes":{{
                    "w":{{"type":"WAIT","title":"Day before","untilTime":{{"from":"{{{{event.a}}}}"}}{if_passed}}},
                    "a":{{"type":"ACTION","action":"x","title":"Remind"}},
                    "n":{{"type":"ACTION","action":"y","title":"Note"}}
                }},"transitions":[{{"from":"w","to":"a"}},{{"from":"w","to":"n","branch":"missed"}}{extra}]}}"#
            )
        };
        let r = check(&doc(&flow(r#","ifPassed":"skip""#, "")));
        assert!(r.ok(), "the missed path is not a second step at the same time: {:?}", r.errors);
        let r = check(&doc(&flow("", "")));
        assert_eq!(codes(&r.errors), vec!["MISSED_PATH"]);
        assert!(r.errors[0].message.starts_with("\"Day before\" has a \"missed\" path"), "{}", r.errors[0].message);
        assert_eq!(codes(&check(&doc(&flow(r#","ifPassed":"now""#, ""))).errors), vec!["MISSED_PATH"]);
        // Two missed paths; a missed path from an action.
        let r = check(&doc(&flow(r#","ifPassed":"skip""#, r#",{"from":"w","to":"a","branch":"missed"}"#)));
        assert_eq!(codes(&r.errors), vec!["MISSED_TWICE"]);
        let r = check(&doc(&flow(r#","ifPassed":"skip""#, r#",{"from":"a","to":"n","branch":"missed"}"#)));
        assert_eq!(codes(&r.errors), vec!["MISSED_PATH"]);
        assert_eq!(r.errors[0].node.as_deref(), Some("a"));
        // A missed path from a check is not one of its branches; said once.
        let r = check(&doc(
            r#"{"trigger":{"key":"E"},"start":"c","nodes":{"c":{"type":"CHECK","title":"Ask","condition":{"operator":"AND"}},"a":{"type":"END"}},
                "transitions":[{"from":"c","to":"a","branch":"missed"}]}"#,
        ));
        assert_eq!(codes(&r.errors), vec!["MISSED_PATH"]);
    }

    #[test]
    fn a_required_trigger_setting_has_to_be_picked() {
        let rules = super::super::catalog::trigger_rules(&doc(
            r#"{"name":"LZ_WA_AD_CHAT","automation":{"params":[{"name":"productId","label":"Product","required":true,"match":"productId"},{"name":"note","label":"Note"}]}}"#,
        ))
        .unwrap();
        let flow = |params: &str| doc(&format!(r#"{{"trigger":{{"key":"LZ_WA_AD_CHAT"{params}}},"start":"e","nodes":{{"e":{{"type":"END"}}}}}}"#));
        let r = check_with(&flow(""), Some(&rules));
        assert_eq!(codes(&r.errors), vec!["TRIGGER_PARAM_MISSING"]);
        assert_eq!(r.errors[0].message, "Choose the product in \"What starts this\".");
        assert_eq!(codes(&check_with(&flow(r#","params":{"productId":" "}"#), Some(&rules)).errors), vec!["TRIGGER_PARAM_MISSING"]);
        assert!(check_with(&flow(r#","params":{"productId":"p1"}"#), Some(&rules)).ok());
        assert!(check_with(&flow(r#","params":{"productId":7}"#), Some(&rules)).ok());
        // Without the trigger's rules (any other app, or a trigger that declares none) it is the plain check.
        assert_eq!(check_with(&flow(""), None), check(&flow("")));
        assert_eq!(check_with(&doc(FOLLOW_UP), None), check(&doc(FOLLOW_UP)));

        // LZT-3082: a stage setting, with the trigger's own words.
        let stage_rules = super::super::catalog::trigger_rules(&doc(
            r#"{"name":"LZ_WA_AD_CHAT","automation":{"params":[{"name":"leadStageId","label":"Lead stage","required":true,"stages":"counting",
                "requiredMessage":"Choose the stage that sends the lead event.","goneMessage":"That stage is gone."}]}}"#,
        ))
        .unwrap();
        let staged = |pick: &str, counts: &str| {
            doc(&format!(
                r#"{{"trigger":{{"key":"LZ_WA_AD_CHAT"{pick}}},"start":"q","nodes":{{"q":{{"type":"ASK","title":"Day","action":"Lz.ask","reply":{{"event":"R"}},
                    "rows":[{{"id":"any","text":"Any answer","any":true}}],"stage":{{"id":"stg_day","name":"Visit day"{counts}}}}},"e":{{"type":"END"}}}},
                    "transitions":[{{"from":"q","to":"e","branch":"any"}}]}}"#
            ))
        };
        let missing = check_with(&staged("", ""), Some(&stage_rules));
        assert_eq!(codes(&missing.errors), vec!["TRIGGER_PARAM_MISSING"]);
        assert_eq!(missing.errors[0].message, "Choose the stage that sends the lead event.");
        assert!(check_with(&staged(r#","params":{"leadStageId":"stg_day"}"#, ""), Some(&stage_rules)).ok());
        let gone = check_with(&staged(r#","params":{"leadStageId":"stg_budget"}"#, ""), Some(&stage_rules));
        assert_eq!(codes(&gone.errors), vec!["TRIGGER_STAGE_GONE"]);
        assert_eq!(gone.errors[0].message, "That stage is gone.");
        assert_eq!(codes(&check_with(&staged(r#","params":{"leadStageId":"stg_day"}"#, r#","counts":false"#), Some(&stage_rules)).errors), vec!["TRIGGER_STAGE_GONE"]);

        // LZT-3078: the automation's own "Finish after" is a length of time, when the trigger has one.
        let mut rules = rules;
        rules.finish_after = Some("P1D".into());
        let finish = |after: &str| check_with(&flow(&format!(r#","params":{{"productId":"p1"}},"finishAfter":{after}"#)), Some(&rules));
        assert!(finish("\"PT12H\"").ok());
        assert!(finish("\"\"").ok());
        assert_eq!(codes(&finish("\"a day\"").errors), vec!["FINISH_AFTER"]);
        assert_eq!(finish("\"P0D\"").errors[0].message, "\"Finish after\" in \"What starts this\" is no time. Set at least 1 minute.");
    }

    #[test]
    fn a_loop_needs_a_wait() {
        let looped = |wait: &str| {
            format!(
                r#"{{"trigger":{{"key":"E"}},"start":"a","nodes":{{
                    "a":{{"type":"ACTION","action":"x","title":"Remind"}},
                    "w":{{"type":"{wait}","for":"P1D","action":"x"}},
                    "c":{{"type":"CHECK","condition":{{"operator":"AND"}}}}
                }},"transitions":[{{"from":"a","to":"w"}},{{"from":"w","to":"c"}},{{"from":"c","to":"a","branch":"otherwise"}}]}}"#
            )
        };
        assert!(check(&doc(&looped("WAIT"))).ok());
        let r = check(&doc(&looped("ACTION")));
        assert_eq!(codes(&r.errors), vec!["LOOP_WITHOUT_WAIT"]);
    }

    #[test]
    fn lanes_come_back_together() {
        let split = |extra_nodes: &str, links: &str| {
            format!(
                r#"{{"trigger":{{"key":"E"}},"start":"s","nodes":{{
                    "s":{{"type":"SPLIT","title":"Both"}},
                    "a":{{"type":"ACTION","action":"x"}},
                    "b":{{"type":"ACTION","action":"y"}}{extra_nodes}
                }},"transitions":[{{"from":"s","to":"a"}},{{"from":"s","to":"b"}}{links}]}}"#
            )
        };
        // Both lanes simply end.
        assert!(check(&doc(&split("", ""))).ok());
        // Both arrive at one join.
        let joined = split(r#","j":{"type":"JOIN"},"z":{"type":"END"}"#, r#",{"from":"a","to":"j"},{"from":"b","to":"j"},{"from":"j","to":"z"}"#);
        let r = check(&doc(&joined));
        assert!(r.ok() && r.warnings.is_empty(), "{r:?}");
        // One lane joins, the other never arrives.
        let half = split(r#","j":{"type":"JOIN"}"#, r#",{"from":"a","to":"j"}"#);
        let r = check(&doc(&half));
        assert_eq!(codes(&r.errors), vec!["SPLIT_NOT_JOINED"]);
        assert_eq!(codes(&r.warnings), vec!["JOIN_ONE_LANE"]);
        // A split with one lane, an action with two ways out, an end that goes on.
        let r = check(&doc(
            r#"{"trigger":{"key":"E"},"start":"s","nodes":{"s":{"type":"SPLIT"},"a":{"type":"ACTION","action":"x"},"e":{"type":"END"},"f":{"type":"END"}},
                "transitions":[{"from":"s","to":"a"},{"from":"a","to":"e"},{"from":"a","to":"f"},{"from":"e","to":"f"}]}"#,
        ));
        assert_eq!(codes(&r.errors), vec!["SPLIT_LANES", "TOO_MANY_PATHS", "END_CONTINUES"]);
    }

    /// Two questions: Budget (a low budget gets a note, "just looking" finishes) and the visit day,
    /// which loops back to itself after a wait-free path through the question (fine: it waits).
    const QUESTIONS: &str = r#"{"trigger":{"key":"AD_CHAT"},"start":"q1","nodes":{
        "q1":{"type":"ASK","title":"Budget","action":"Lz.ask","reply":{"event":"WA_REPLY"},
              "rows":[{"id":"b0","text":"Low"},{"id":"b1","text":"Just looking"}],"stage":{"id":"stg_a","name":"Budget"}},
        "low":{"type":"ACTION","action":"Lz.note"},
        "bye":{"type":"END"},
        "q2":{"type":"ASK","title":"Day","action":"Lz.ask","reply":{"event":"WA_REPLY"},
              "rows":[{"id":"any","text":"Any answer","any":true}],"stage":{"id":"stg_b","name":"Visit day"}},
        "again":{"type":"ACTION","action":"Lz.note"}
    },"transitions":[
        {"from":"q1","to":"low","branch":"b0"},{"from":"low","to":"q2"},{"from":"q1","to":"bye","branch":"b1"},
        {"from":"q1","to":"q2","branch":"next"},
        {"from":"q2","to":"again","branch":"any"},{"from":"again","to":"q2"}
    ]}"#;

    #[test]
    fn questions() {
        let r = check(&doc(QUESTIONS));
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);

        // Nothing chosen yet: no message, no reply, no rows, no stage.
        let r = check(&doc(r#"{"trigger":{"key":"E"},"start":"q","nodes":{"q":{"type":"ASK","title":"Budget"}}}"#));
        assert_eq!(codes(&r.errors), vec!["ASK_ACTION", "ASK_REPLY", "ASK_ROWS", "STAGE_MISSING"]);
        // LZT-3078: "No answer after" is a length of time.
        for (after, bad) in [("\"PT30M\"", false), ("\"\"", false), ("null", false), ("\"PT0M\"", true), ("\"half an hour\"", true), ("30", true)] {
            let text = format!(r#"{{"trigger":{{"key":"E"}},"start":"q","nodes":{{"q":{{"type":"ASK","title":"Budget","remindAfter":{after}}}}}}}"#);
            assert_eq!(codes(&check(&doc(&text)).errors).contains(&"ASK_REMIND"), bad, "{after}");
        }
        assert!(r.errors[3].message.contains("Give \"Budget\" a stage name"), "{}", r.errors[3].message);

        // A path that is no answer, two ways for one answer, two next steps.
        let mut bad = doc(QUESTIONS);
        if let Some(JValue::Array(ts)) = bad.get_mut("transitions") {
            for t in [r#"{"from":"q1","to":"low","branch":"maybe"}"#, r#"{"from":"q1","to":"q2","branch":"b0"}"#, r#"{"from":"q1","to":"low","branch":"next"}"#] {
                ts.push(overridable::json::parse(t.as_bytes()).unwrap());
            }
        }
        let r = check(&bad);
        assert_eq!(codes(&r.errors), vec!["ASK_BRANCH", "ASK_BRANCH", "ASK_BRANCH"]);

        // Every answer finishes: what follows never runs.
        let all_finish = QUESTIONS.replace(r#"{"from":"q1","to":"low","branch":"b0"}"#, r#"{"from":"q1","to":"bye","branch":"b0"}"#);
        let r = check(&doc(&all_finish));
        assert!(codes(&r.warnings).contains(&"ASK_ALL_FINISH"), "{:?}", r.warnings);

        // One stage, two names.
        let twice = QUESTIONS.replace(r#""id":"stg_b","name":"Visit day""#, r#""id":"stg_a","name":"Visit day""#);
        let r = check(&doc(&twice));
        assert_eq!(codes(&r.errors), vec!["STAGE_NAME_TWICE"]);
        // The same stage under the same name is fine: two questions count as one stage.
        let shared = QUESTIONS.replace(r#""id":"stg_b","name":"Visit day""#, r#""id":"stg_a","name":"budget""#);
        assert!(check(&doc(&shared)).ok());
    }
}
