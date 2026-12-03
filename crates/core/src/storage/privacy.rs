//! Privacy fields on a storage (Rust only, LZT-2828).
//!
//! A storage definition may list `privacyFields`: fields whose values are shown masked to the
//! people who may not see them, and the server functions that must use the real values:
//!
//! ```json
//! "privacyFields": {
//!   "fields": [ { "field": "phoneNumber", "mask": "middle", "chars": 6,
//!                 "unmaskAuth": "Authorities.ROLE_CustomerPhone", "unmaskFunction": "App.phoneUnmask" } ],
//!   "realValueFunctions": [ "App.sendWhatsApp" ]
//! }
//! ```
//!
//! Who sees the real value, per read, per row, per field ([`sight`]):
//!
//! 1. an event or automation run (no browser in the loop);
//! 2. a read inside one of `realValueFunctions` (they must not return it: [`watch`] masks it
//!    again if they do);
//! 3. a signed-in caller holding the field's `unmaskAuth`;
//! 4. the rows the field's `unmaskFunction` answers for this user. It is called once per read
//!    (fields naming the same function share the call) with `{storageName, fields, userId,
//!    rows}` and answers the ids of the rows to show in full. Its answer is kept 60 seconds per
//!    user, storage and function in the `cmn` cache `privacyUnmask_<app>_<client>`
//!    (`CoreServices.Privacy.EvictUnmask` drops it everywhere). A function that fails, is
//!    missing or answers no list keeps the field masked on every row (fail closed), for 10
//!    seconds;
//! 5. nobody else. A caller who is not signed in is masked (but for rules 1 and 2).
//!
//! The masks keep the length (`*` per hidden character): `full`, `first` / `last` (`chars` from
//! the start or the end, half when not given), `middle` (`chars` in between, the ends kept
//! evenly). A number is answered masked as text; null and empty values stay as they are.
//!
//! Writes ([`guard_write`]): an incoming value that is the masked form of the stored value is
//! put back to the stored value, so a page saving a whole row never writes the stars over the
//! real value.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use appdata::model::{AggregateFunction, AggregateQuery, MaskKind, PrivacyField, PrivacyFields, Storage};
use appdata::value::{Document, Value};
use indexmap::IndexMap;
use parking_lot::Mutex;
use platform::cache::{CacheService, LocalCaches};

use super::service::TriggerRunner;
use crate::context;

/// The character a hidden character is written as.
pub const MASK_CHAR: char = '*';
/// The cache the unmask functions' answers are kept in: `privacyUnmask_<app>_<client>`.
pub const UNMASK_CACHE: &str = "privacyUnmask";
/// How long an unmask function's answer is kept.
pub const ANSWER_TTL: Duration = Duration::from_secs(60);
/// How long a failed unmask function (every row masked) is kept.
pub const FAILED_TTL: Duration = Duration::from_secs(10);
/// A real value shorter than this is replaced in a run's answer only where it is the whole value.
const MIN_TEXT_MATCH: usize = 4;

// ---------------------------------------------------------------------------------------- paths

/// One step of a field path: a field name, and whether it is a list whose every element the
/// rest of the path is applied to (`contacts[]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seg {
    pub name: String,
    pub each: bool,
}

/// `phoneNumber`, `address.phone`, `contacts[].phone`, `phones[]`.
pub fn parse_path(path: &str) -> Result<Vec<Seg>, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("the field is empty".into());
    }
    let mut out = Vec::new();
    for part in path.split('.') {
        let (name, each) = match part.strip_suffix("[]") {
            Some(n) => (n, true),
            None => (part, false),
        };
        let name = name.trim();
        if name.is_empty() || name.contains('[') || name.contains(']') {
            return Err(format!("{path} is not a field path (use a.b for a field inside an object, a[].b for each element of a list)"));
        }
        out.push(Seg { name: name.to_string(), each });
    }
    Ok(out)
}

/// The path written without the list marks (`contacts.phone`), as an aggregate names a field.
pub fn plain_path(path: &str) -> String {
    path.trim().replace("[]", "")
}

/// Every value `path` reaches in `v`, in order. A list met where the path expects an object is
/// walked element by element, so a path written without `[]` still reaches every element.
fn walk_mut(v: &mut Value, path: &[Seg], f: &mut dyn FnMut(&mut Value)) {
    match v {
        Value::Array(a) if !path.is_empty() => {
            for x in a.iter_mut() {
                walk_mut(x, path, f);
            }
        }
        Value::Object(o) => walk_doc_mut(o, path, f),
        _ => {}
    }
}

fn walk_doc_mut(o: &mut Document, path: &[Seg], f: &mut dyn FnMut(&mut Value)) {
    let Some((seg, rest)) = path.split_first() else { return };
    let Some(v) = o.get_mut(&seg.name) else { return };
    match (seg.each, rest.is_empty(), v) {
        (true, true, Value::Array(a)) => {
            for x in a.iter_mut() {
                f(x);
            }
        }
        (_, true, v) => f(v),
        (_, false, v) => walk_mut(v, rest, f),
    }
}

/// [`walk_doc_mut`] for reading: the values reached, cloned, in the same order.
fn values_at(o: &Document, path: &[Seg]) -> Vec<Value> {
    let mut out = Vec::new();
    collect_doc(o, path, &mut out);
    out
}

fn collect(v: &Value, path: &[Seg], out: &mut Vec<Value>) {
    match v {
        Value::Array(a) if !path.is_empty() => a.iter().for_each(|x| collect(x, path, out)),
        Value::Object(o) => collect_doc(o, path, out),
        _ => {}
    }
}

fn collect_doc(o: &Document, path: &[Seg], out: &mut Vec<Value>) {
    let Some((seg, rest)) = path.split_first() else { return };
    let Some(v) = o.get(&seg.name) else { return };
    match (seg.each, rest.is_empty(), v) {
        (true, true, Value::Array(a)) => out.extend(a.iter().cloned()),
        (_, true, v) => out.push(v.clone()),
        (_, false, v) => collect(v, rest, out),
    }
}

// ---------------------------------------------------------------------------------------- masks

/// How many characters a mask hides of `n`: `chars` (at most `n`), else half.
fn hidden(n: usize, chars: Option<i64>) -> usize {
    match chars {
        Some(c) if c >= 1 => (c as usize).min(n),
        _ => n / 2,
    }
}

/// `s` masked, the same length: `+919800012345` is `+919******345` by `middle` with 6.
pub fn mask_text(s: &str, kind: MaskKind, chars: Option<i64>) -> String {
    let cs: Vec<char> = s.chars().collect();
    let n = cs.len();
    let (from, to) = match kind {
        MaskKind::Full => (0, n),
        MaskKind::First => (0, hidden(n, chars)),
        MaskKind::Last => (n - hidden(n, chars), n),
        MaskKind::Middle => {
            let h = hidden(n, chars);
            let keep = n - h;
            let start = keep.div_ceil(2);
            (start, start + h)
        }
    };
    cs.iter().enumerate().map(|(i, c)| if i >= from && i < to { MASK_CHAR } else { *c }).collect()
}

/// The field's mask: its own, else `full` (a field naming no mask, or one that does not resolve,
/// is hidden in full).
fn kind_of(f: &PrivacyField) -> MaskKind {
    f.mask.unwrap_or(MaskKind::Full)
}

/// `v` masked in place: text and numbers by the mask, every element of a list and every value of
/// an object the same way; null, booleans and empty text stay. True when anything changed.
pub fn mask_value(v: &mut Value, kind: MaskKind, chars: Option<i64>) -> bool {
    match v {
        Value::Null | Value::Bool(_) => false,
        Value::String(s) if s.is_empty() => false,
        Value::String(s) => {
            let m = mask_text(s, kind, chars);
            let changed = m != *s;
            *s = m;
            changed
        }
        Value::Array(a) => a.iter_mut().fold(false, |c, x| mask_value(x, kind, chars) | c),
        Value::Object(o) => o.values_mut().fold(false, |c, x| mask_value(x, kind, chars) | c),
        other => {
            let text = other.java_string();
            *other = Value::String(mask_text(&text, kind, chars));
            true
        }
    }
}

/// The masked form of `v` by the field's mask.
pub fn masked_form(v: &Value, f: &PrivacyField) -> Value {
    let mut m = v.clone();
    mask_value(&mut m, kind_of(f), f.chars);
    m
}

// ---------------------------------------------------------------------------------- who sees it

/// What a field shows on a read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sight {
    /// The stored value.
    Real,
    /// The stored value, only because a `realValueFunctions` run reads it: remembered, so the
    /// run's answer cannot carry it to the browser ([`watch`]).
    RealInRun,
    /// The masked value.
    Masked,
    /// Asked of the field's unmask function, row by row.
    Ask(String),
}

/// The caller as the rules see it.
#[derive(Debug, Clone, Default)]
pub struct Caller {
    /// Rule 1: an event's tasks or an automation (the events consumer's scope, or the event
    /// runner's authority).
    pub event_run: bool,
    /// Rule 2: one of the storage's `realValueFunctions` is running (or one it runs inside).
    pub real_value_run: bool,
    pub signed_in: bool,
    pub authorities: Vec<String>,
}

tokio::task_local! {
    /// Set while an unmask function runs: its own reads are real (it answers only row ids) and
    /// do not ask unmask functions again.
    static IN_UNMASK_CHECK: ();
    /// The values a `realValueFunctions` run read in full, for [`watch`].
    static REVEALED: Arc<Mutex<Revealed>>;
}

fn in_unmask_check() -> bool {
    IN_UNMASK_CHECK.try_with(|_| ()).is_ok()
}

impl Caller {
    /// The request's caller, for a storage with these privacy fields.
    pub fn now(p: &PrivacyFields) -> Caller {
        let auth = context::authentication();
        let authorities = auth.authorities().to_vec();
        let event_run = context::event_action().is_some()
            || in_unmask_check()
            || authorities.iter().any(|a| a == crate::events::EVENT_RUNNER_AUTHORITY);
        let running = if p.real_value_functions.is_empty() { Vec::new() } else { context::running_functions() };
        let real_value_run = running.iter().any(|f| p.real_value_functions.iter().any(|r| r == f));
        Caller { event_run, real_value_run, signed_in: auth.is_authenticated(), authorities }
    }

    fn holds(&self, expression: Option<&str>) -> bool {
        let Some(e) = expression.filter(|e| !e.trim().is_empty()) else { return false };
        match crate::authorities::has_authority(Some(e), &self.authorities) {
            Ok(b) => b,
            Err(err) => {
                tracing::warn!(expression = e, error = %err, "privacy field: unmaskAuth does not parse, masking");
                false
            }
        }
    }
}

/// Rules 1 to 5 for one field, without calling anything.
pub fn sight(f: &PrivacyField, c: &Caller) -> Sight {
    if c.event_run {
        return Sight::Real;
    }
    let holds = c.signed_in && c.holds(f.unmask_auth.as_deref());
    if c.real_value_run {
        return if holds { Sight::Real } else { Sight::RealInRun };
    }
    if !c.signed_in {
        return Sight::Masked;
    }
    if holds {
        return Sight::Real;
    }
    match f.unmask_function.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(name) => Sight::Ask(name.to_string()),
        None => Sight::Masked,
    }
}

// ------------------------------------------------------------------------- unmask functions' answers

/// One unmask function's answer for one user and storage: the rows asked so far and the ones it
/// said to show.
#[derive(Debug, Clone)]
pub struct Answer {
    checked: HashSet<String>,
    shown: HashSet<String>,
    failed: bool,
    decided: Instant,
    ttl: Duration,
}

impl Answer {
    fn fresh(&self) -> bool {
        self.decided.elapsed() < self.ttl
    }
}

/// The unmask functions' answers, in the `cmn` cache family (evictions on the eviction channel
/// reach them). Without a cache service every read asks.
#[derive(Clone, Default)]
pub struct UnmaskAnswers {
    kept: Option<Arc<LocalCaches<String, Arc<Answer>>>>,
}

impl UnmaskAnswers {
    pub fn new(cache: &CacheService) -> Self {
        Self { kept: Some(cache.family()) }
    }

    pub fn cache_name(app: &str, client: &str) -> String {
        format!("{UNMASK_CACHE}_{app}_{client}")
    }

    async fn get(&self, name: &str, key: &str) -> Option<Arc<Answer>> {
        self.kept.as_ref()?.get(name, &key.to_string()).await.filter(|a| a.fresh())
    }

    async fn put(&self, name: &str, key: String, a: Answer) {
        if let Some(k) = &self.kept {
            k.insert(name, key, Arc::new(a)).await;
        }
    }
}

/// Drops the kept answers of `app` and `client` here and on every instance.
pub async fn evict(cache: &CacheService, app: &str, client: &str) {
    cache.evict_all_everywhere(&UnmaskAnswers::cache_name(app, client)).await;
}

/// The ids an unmask function answered: the `output` event's result, `ids` in it or its one
/// value, a list of text or numbers. `None` for any other answer.
pub fn ids_from(events: &serde_json::Value) -> Option<HashSet<String>> {
    let result = events.as_array()?.iter().find(|e| e.get("name").and_then(serde_json::Value::as_str) == Some("output"))?.get("result")?;
    let obj = result.as_object()?;
    let list = match obj.get("ids") {
        Some(l) => l,
        None if obj.len() == 1 => obj.values().next()?,
        None => return None,
    };
    list.as_array()?
        .iter()
        .map(|v| match v {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .collect()
}

// --------------------------------------------------------------------------------- the safety net

/// The values a `realValueFunctions` run read in full, with their masked forms.
#[derive(Debug, Default, Clone)]
pub struct Revealed {
    /// Real text to masked text, longest real first once [`Revealed::scrub`] sorts them.
    pairs: Vec<(String, String)>,
}

impl Revealed {
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    fn add(&mut self, real: String, masked: String) {
        if !real.is_empty() && real != masked && !self.pairs.iter().any(|(r, _)| *r == real) {
            self.pairs.push((real, masked));
        }
    }

    /// Every remembered value in `v` replaced by its masked form: a text equal to it, a number
    /// written the same, and (for values of four characters or more) a text that contains it.
    pub fn scrub(&self, v: &mut serde_json::Value) {
        if self.pairs.is_empty() {
            return;
        }
        let mut pairs = self.pairs.clone();
        pairs.sort_by_key(|(r, _)| std::cmp::Reverse(r.chars().count()));
        scrub_json(v, &pairs);
    }
}

fn scrub_json(v: &mut serde_json::Value, pairs: &[(String, String)]) {
    match v {
        serde_json::Value::String(s) => {
            if let Some((_, m)) = pairs.iter().find(|(r, _)| r == s) {
                *s = m.clone();
                return;
            }
            for (r, m) in pairs.iter().filter(|(r, _)| r.chars().count() >= MIN_TEXT_MATCH) {
                if s.contains(r.as_str()) {
                    *s = s.replace(r.as_str(), m);
                }
            }
        }
        serde_json::Value::Number(n) => {
            let text = n.to_string();
            if let Some((_, m)) = pairs.iter().find(|(r, _)| *r == text) {
                *v = serde_json::Value::String(m.clone());
            }
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(|x| scrub_json(x, pairs)),
        serde_json::Value::Object(o) => o.values_mut().for_each(|x| scrub_json(x, pairs)),
        _ => {}
    }
}

/// Runs `fut` (an execute route's run) remembering the private values it read in full only
/// because a `realValueFunctions` run read them.
pub async fn watch<F: Future>(fut: F) -> (F::Output, Revealed) {
    let seen = Arc::new(Mutex::new(Revealed::default()));
    let out = REVEALED.scope(seen.clone(), fut).await;
    let revealed = seen.lock().clone();
    (out, revealed)
}

/// Remembers the leaves of `real` with their masked forms, inside a [`watch`].
fn remember(real: &Value, f: &PrivacyField) {
    let _ = REVEALED.try_with(|seen| {
        let mut seen = seen.lock();
        let mut leaves = Vec::new();
        leaves_of(real, &mut leaves);
        for leaf in leaves {
            let text = leaf.java_string();
            let masked = mask_text(&text, kind_of(f), f.chars);
            seen.add(text, masked);
        }
    });
}

fn leaves_of<'a>(v: &'a Value, out: &mut Vec<&'a Value>) {
    match v {
        Value::Null | Value::Bool(_) => {}
        Value::String(s) if s.is_empty() => {}
        Value::Array(a) => a.iter().for_each(|x| leaves_of(x, out)),
        Value::Object(o) => o.values().for_each(|x| leaves_of(x, out)),
        other => out.push(other),
    }
}

// ------------------------------------------------------------------------------------- reading

/// Where a row's private fields are: the row itself (`_id`), or a version row's snapshot
/// (`object`, the row's id in `objectId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowView {
    Plain,
    Version,
}

impl RowView {
    fn id(self, row: &Document) -> Option<String> {
        let key = match self {
            RowView::Plain => "_id",
            RowView::Version => "objectId",
        };
        row.get(key).filter(|v| !v.is_null()).map(Value::java_string).filter(|s| !s.is_empty())
    }

    fn target(self, row: &mut Document) -> Option<&mut Document> {
        match self {
            RowView::Plain => Some(row),
            RowView::Version => match row.get_mut("object") {
                Some(Value::Object(o)) => Some(o),
                _ => None,
            },
        }
    }
}

/// One field and what it shows on this read.
struct Decided<'a> {
    field: &'a PrivacyField,
    path: Vec<Seg>,
    sight: Sight,
}

fn decided<'a>(p: &'a PrivacyFields, c: &Caller) -> Vec<Decided<'a>> {
    p.fields
        .iter()
        .filter_map(|f| match parse_path(&f.field) {
            Ok(path) => Some(Decided { field: f, path, sight: sight(f, c) }),
            Err(e) => {
                tracing::warn!(field = f.field.as_str(), error = e.as_str(), "privacy field: path does not parse, skipped");
                None
            }
        })
        .collect()
}

/// Masks rows for the request's caller: the storage service's view of the privacy fields.
pub struct Masker<'a> {
    pub runner: Option<&'a dyn TriggerRunner>,
    pub answers: &'a UnmaskAnswers,
    pub app: &'a str,
    pub client: &'a str,
    /// A signed-in caller reading another client's ungated storage (the storage service's
    /// `Reach::OpenRead`): masked as a visitor is (rule 5), whatever it holds in its own client.
    pub as_visitor: bool,
}

impl Masker<'_> {
    /// The request's caller as the rules see it for this read.
    fn caller(&self, p: &PrivacyFields) -> Caller {
        let mut c = Caller::now(p);
        if self.as_visitor {
            c.signed_in = false;
        }
        c
    }

    /// `rows` of `storage` as the caller may see them.
    pub async fn mask_rows(&self, storage: &Storage, rows: &mut [Document], view: RowView) {
        let Some(p) = storage.privacy() else { return };
        if rows.is_empty() {
            return;
        }
        let caller = self.caller(p);
        if caller.event_run {
            return;
        }
        let fields = decided(p, &caller);
        if fields.iter().all(|d| d.sight == Sight::Real) {
            return;
        }
        let mut asks: IndexMap<String, Vec<String>> = IndexMap::new();
        for d in &fields {
            if let Sight::Ask(name) = &d.sight {
                asks.entry(name.clone()).or_default().push(d.field.field.clone());
            }
        }
        let mut shown: HashMap<String, HashSet<String>> = HashMap::new();
        for (function, paths) in &asks {
            let ids = self.shown_rows(storage, function, paths, rows, view).await;
            shown.insert(function.clone(), ids);
        }
        for row in rows.iter_mut() {
            let id = view.id(row);
            let Some(target) = view.target(row) else { continue };
            for d in &fields {
                let hide = match &d.sight {
                    Sight::Real => false,
                    Sight::RealInRun => {
                        for v in values_at(target, &d.path) {
                            remember(&v, d.field);
                        }
                        false
                    }
                    Sight::Masked => true,
                    Sight::Ask(function) => !id.as_ref().is_some_and(|i| shown.get(function).is_some_and(|s| s.contains(i))),
                };
                if hide {
                    let (kind, chars) = (kind_of(d.field), d.field.chars);
                    walk_doc_mut(target, &d.path, &mut |v| {
                        mask_value(v, kind, chars);
                    });
                }
            }
        }
    }

    /// The ids of `rows` the unmask function shows in full to this user: kept, or asked now
    /// for the rows not asked yet. Empty when it fails (fail closed).
    async fn shown_rows(&self, storage: &Storage, function: &str, paths: &[String], rows: &mut [Document], view: RowView) -> HashSet<String> {
        let user = context::authentication().user_id();
        let name = UnmaskAnswers::cache_name(self.app, self.client);
        let key = format!("{user}:{}:{function}", storage.name);
        let kept = self.answers.get(&name, &key).await;
        if kept.as_ref().is_some_and(|k| k.failed) {
            return HashSet::new();
        }
        let mut asked: Vec<serde_json::Value> = Vec::new();
        let mut asked_ids: HashSet<String> = HashSet::new();
        for row in rows.iter_mut() {
            let Some(id) = view.id(row) else { continue };
            if kept.as_ref().is_some_and(|k| k.checked.contains(&id)) || asked_ids.contains(&id) {
                continue;
            }
            let Some(target) = view.target(row) else { continue };
            let mut doc = target.clone();
            if view == RowView::Version {
                doc.insert("_id".into(), Value::String(id.clone()));
            }
            match super::values::gson_object(&doc) {
                Ok(o) => asked.push(serde_json::Value::Object(o)),
                Err(e) => tracing::warn!(error = %e.text(), "privacy field: a row could not be sent to the unmask function"),
            }
            asked_ids.insert(id);
        }
        if asked_ids.is_empty() {
            return kept.map(|k| k.shown.clone()).unwrap_or_default();
        }
        let answer = self.ask(storage, function, paths, user, asked).await;
        let (mut checked, mut shown, decided) = match &kept {
            Some(k) => (k.checked.clone(), k.shown.clone(), k.decided),
            None => (HashSet::new(), HashSet::new(), Instant::now()),
        };
        match answer {
            Ok(ids) => {
                shown.extend(ids.into_iter().filter(|i| asked_ids.contains(i)));
                checked.extend(asked_ids);
                self.answers.put(&name, key, Answer { checked, shown: shown.clone(), failed: false, decided, ttl: ANSWER_TTL }).await;
                shown
            }
            Err(why) => {
                tracing::warn!(app = self.app, client = self.client, storage = storage.name.as_str(), function, reason = why.as_str(), "privacy unmask function failed: masking");
                let failed = Answer { checked: HashSet::new(), shown: HashSet::new(), failed: true, decided: Instant::now(), ttl: FAILED_TTL };
                self.answers.put(&name, key, failed).await;
                HashSet::new()
            }
        }
    }

    /// Runs the unmask function as the caller.
    async fn ask(&self, storage: &Storage, function: &str, paths: &[String], user: u64, rows: Vec<serde_json::Value>) -> Result<HashSet<String>, String> {
        let Some(runner) = self.runner else { return Err("no function runner".into()) };
        let (namespace, name) = match function.rfind('.') {
            Some(i) if i > 0 && i + 1 < function.len() => (&function[..i], &function[i + 1..]),
            _ => return Err(format!("{function} is not Namespace.name")),
        };
        let mut args = kirun::Map::new();
        args.insert("storageName".into(), serde_json::Value::String(storage.name.clone()));
        args.insert("fields".into(), serde_json::Value::Array(paths.iter().cloned().map(serde_json::Value::String).collect()));
        args.insert("userId".into(), serde_json::Value::from(user));
        args.insert("rows".into(), serde_json::Value::Array(rows));
        let answer = IN_UNMASK_CHECK.scope((), runner.call(namespace, name, self.app, self.client, args)).await;
        match answer {
            Ok(Some(events)) => ids_from(&events).ok_or_else(|| "the answer is not a list of row ids".to_string()),
            Ok(None) => Err("the function is not found".into()),
            Err(e) => Err(e.text()),
        }
    }

    /// An aggregate's group keys and its MIN / MAX of private fields, masked for the caller.
    /// `joins` and `subs` are the storages of the query's joins and sub queries, by alias.
    /// There are no row ids here, so an unmask function cannot show a value: it stays masked.
    pub fn mask_aggregate(&self, base: &Storage, joins: &[(String, Storage)], subs: &[(String, Storage)], q: &AggregateQuery, rows: &mut [Document]) {
        let owner_of = |field: &str| -> Option<(&Storage, String)> {
            if let Some((head, rest)) = field.split_once('.') {
                if let Some((_, s)) = joins.iter().find(|(a, _)| a == head) {
                    return Some((s, rest.to_string()));
                }
            }
            Some((base, field.to_string()))
        };
        // (where the value is in a row, the field's settings, what it shows)
        let mut targets: Vec<(Vec<String>, PrivacyField, Sight)> = Vec::new();
        let mut add = |storage: &Storage, path: &str, at: Vec<String>| {
            let Some(p) = storage.privacy() else { return };
            let Some(f) = p.fields.iter().find(|f| plain_path(&f.field) == path) else { return };
            let s = match sight(f, &self.caller(p)) {
                Sight::Ask(_) => Sight::Masked,
                other => other,
            };
            if s != Sight::Real {
                targets.push((at, f.clone(), s));
            }
        };
        let picks = |a: &appdata::model::Aggregation| matches!(a.function, Some(AggregateFunction::Max | AggregateFunction::Min));
        for g in q.group_by.iter().flatten() {
            let (Some(field), Some(alias)) = (g.field.as_deref(), g.resolved_alias()) else { continue };
            if let Some((s, path)) = owner_of(field) {
                add(s, &path, vec![alias]);
            }
        }
        for a in q.aggregations.iter().flatten().filter(|a| picks(a)) {
            let (Some(field), Some(alias)) = (a.field.as_deref(), a.resolved_alias()) else { continue };
            if let Some((s, path)) = owner_of(field) {
                add(s, &path, vec![alias]);
            }
        }
        for sq in q.sub_queries.iter().flatten() {
            let Some(alias) = sq.resolved_alias() else { continue };
            let Some((_, s)) = subs.iter().find(|(a, _)| *a == alias) else { continue };
            for a in sq.aggregations.iter().flatten().filter(|a| picks(a)) {
                let (Some(field), Some(out)) = (a.field.as_deref(), a.resolved_alias()) else { continue };
                add(s, field, vec![alias.clone(), out]);
            }
        }
        for row in rows.iter_mut() {
            for (at, f, s) in &targets {
                let path: Vec<Seg> = at.iter().map(|n| Seg { name: n.clone(), each: false }).collect();
                let (kind, chars) = (kind_of(f), f.chars);
                walk_doc_mut(row, &path, &mut |v| {
                    if *s == Sight::RealInRun {
                        remember(v, f);
                    } else {
                        mask_value(v, kind, chars);
                    }
                });
            }
        }
    }
}

// ------------------------------------------------------------------------------------- writing

/// Whether `incoming` may hold a masked value of a private field: a value at one of the paths
/// carries the mask character. Only then is the stored row read for [`guard_write`].
pub fn may_hold_masked(storage: &Storage, incoming: &Document) -> bool {
    let Some(p) = storage.privacy() else { return false };
    p.fields.iter().filter_map(|f| parse_path(&f.field).ok()).any(|path| {
        let mut leaves = Vec::new();
        for v in values_at(incoming, &path) {
            let mut l = Vec::new();
            leaves_of(&v, &mut l);
            leaves.extend(l.into_iter().map(Value::java_string));
        }
        leaves.iter().any(|t| t.contains(MASK_CHAR))
    })
}

/// Each incoming value at a private field that is the masked form of the stored value is put
/// back to the stored value (left as stored). In a list the element at the same place is tried
/// first, then the others. Answers how many values were put back.
pub fn guard_write(storage: &Storage, stored: &Document, incoming: &mut Document) -> usize {
    let Some(p) = storage.privacy() else { return 0 };
    let mut restored = 0;
    for f in &p.fields {
        let Ok(path) = parse_path(&f.field) else { continue };
        let real = values_at(stored, &path);
        if real.is_empty() {
            continue;
        }
        let masked: Vec<Value> = real.iter().map(|v| masked_form(v, f)).collect();
        let mut k = 0;
        walk_doc_mut(incoming, &path, &mut |v| {
            let at = (k < masked.len() && masked[k] == *v).then_some(k).or_else(|| masked.iter().position(|m| m == v));
            if let Some(j) = at {
                if *v != real[j] {
                    *v = real[j].clone();
                    restored += 1;
                }
            }
            k += 1;
        });
    }
    restored
}

#[cfg(test)]
#[path = "privacy_tests.rs"]
mod tests;
