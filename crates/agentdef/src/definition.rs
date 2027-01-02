//! What an app says about one of its agents: core's `Agent` object (drafts, versions, transport),
//! whose fields are [`Agent`]'s beside the ones every object has.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Agent {
    /// The app it works in; only a person signed in to that app may use it.
    pub app: String,
    pub name: String,
    pub title: String,
    pub greeting: String,
    pub starters: Vec<String>,
    /// Its job, tone and limits, in plain words.
    pub instructions: String,
    /// Who may use it: an authority, or blank for anybody signed in at one of `levels`.
    pub authority: String,
    /// Client levels admitted (`CLIENT`, `SYSTEM`, `CUSTOMER`, ...). Never blank.
    pub levels: Vec<String>,
    /// Tools of the chat loop itself it also has (nocode-ai `agents/configured/standard.py`).
    pub tools: Vec<String>,
    pub functions: Vec<FunctionUse>,
    pub storages: Vec<StorageUse>,
    /// Stored connections of the app (`core` REST connections) it may call other companies' APIs with.
    pub connections: Vec<ConnectionUse>,
    /// Internet sites its scripts may open.
    pub sites: Vec<Site>,
    /// Any public site, not only `sites`. A builder's choice per agent: a script could then send what it
    /// read to any address.
    pub open_internet: bool,
    /// Approved command line programs (`clis.toml`).
    pub clis: Vec<CliUse>,
    /// It may search the web, and read the pages a search found or the person named.
    pub search: bool,
    /// It has `/files`: this chat's folder, the person's own, and the team's (read only).
    pub files: bool,
    /// It keeps short notes about the person, which they can see and delete. Needs `files`.
    pub memory: bool,
    /// A person may have it do something at set times while they are away. It then runs as them.
    pub schedules: bool,
    /// Kinds of app it may build, of [`BUILDS`]: it then reads and drafts their pages, looks and functions with the
    /// platform's own APIs, as the person (`crates/agents` `exec/build.rs`). Saves are always drafts; creating, deleting
    /// and publishing ask first.
    pub builds: Vec<String>,
    /// Fields it only ever sees the last 4 characters of, whatever a function or storage answers: `pan`, `accountNumber`.
    pub masked: Vec<String>,
    pub skills: Vec<Skill>,
    /// What a builder asks it after a change, to see that it still answers well.
    pub questions: Vec<Question>,
}

/// A test question, and what a good answer holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Question {
    pub ask: String,
    pub expect: String,
}

/// A connection, and which of its requests only read.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ConnectionUse {
    /// The connection's name in the app. Its address, keys and sign-in stay with the platform.
    pub name: String,
    /// What people call it ("Google Ads"): on cards.
    pub title: String,
    pub about: String,
    /// The requests it may make, as [`Rule`]s. Empty: every path.
    pub only: Vec<Rule>,
    /// Requests other than GET that only read, so they run without asking.
    pub reads: Vec<Rule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Site {
    /// `api.example.com`, or `*.example.com` for every name under it.
    pub host: String,
    pub about: String,
    pub reads: Vec<Rule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct CliUse {
    /// Its name in `clis.toml`.
    pub name: String,
    /// The connection that signs it in. The program itself only ever holds a stand-in key.
    pub connection: String,
    /// Plain settings, as environment variables. Never a key.
    pub env: BTreeMap<String, String>,
}

/// A guide the agent opens when it needs it, with ready scripts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Skill {
    pub name: String,
    /// When to open it. The agent always sees this line, and the rest only on opening it.
    pub about: String,
    pub text: String,
    /// File name to Python, put beside the guide for the script to import or read.
    pub scripts: BTreeMap<String, String>,
}

/// `POST /customers/*/googleAds:search`: a method (`*` for any) and a path. `*` stands for anything
/// inside one part of the path, `**` for anything at all. A third word `query` takes a GraphQL
/// request only when it reads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Rule {
    method: String,
    path: String,
    graphql_reads: bool,
}

impl TryFrom<String> for Rule {
    type Error = String;

    fn try_from(s: String) -> std::result::Result<Self, String> {
        let words: Vec<&str> = s.split_whitespace().collect();
        let (method, path, third) = match words[..] {
            [m, p] => (m, p, None),
            [m, p, t] => (m, p, Some(t)),
            _ => return Err(format!("{s:?}: write a request as METHOD /path")),
        };
        if !path.starts_with('/') || !method.chars().all(|c| c.is_ascii_uppercase() || c == '*') || third.is_some_and(|t| t != "query") {
            return Err(format!("{s:?}: write a request as METHOD /path"));
        }
        Ok(Self { method: method.into(), path: path.into(), graphql_reads: third.is_some() })
    }
}

impl From<Rule> for String {
    fn from(r: Rule) -> String {
        format!("{} {}{}", r.method, r.path, if r.graphql_reads { " query" } else { "" })
    }
}

impl Rule {
    /// `path` without its query. `body` is what the request sends.
    pub fn covers(&self, method: &str, path: &str, body: &serde_json::Value) -> bool {
        (self.method == "*" || self.method == method) && glob(self.path.as_bytes(), path.as_bytes()) && (!self.graphql_reads || reads_graphql(body))
    }
}

fn glob(pattern: &[u8], text: &[u8]) -> bool {
    match pattern {
        [] => text.is_empty(),
        [b'*', b'*', rest @ ..] => (0..=text.len()).any(|i| glob(rest, &text[i..])),
        [b'*', rest @ ..] => {
            let part = text.iter().position(|c| *c == b'/').unwrap_or(text.len());
            (0..=part).any(|i| glob(rest, &text[i..]))
        }
        [c, rest @ ..] => text.first() == Some(c) && glob(rest, &text[1..]),
    }
}

/// A GraphQL request that holds no mutation. Said of the whole text, so a mutation hidden behind a
/// query in one document is seen, at the price of asking about a query that has the word in a string.
fn reads_graphql(body: &serde_json::Value) -> bool {
    let text = body.get("query").and_then(serde_json::Value::as_str).unwrap_or("").to_ascii_lowercase();
    !text.trim().is_empty() && !text.contains("mutation") && !text.contains("subscription")
}

impl Site {
    pub fn covers(&self, host: &str) -> bool {
        let (mine, host) = (self.host.to_ascii_lowercase(), host.trim_end_matches('.').to_ascii_lowercase());
        match mine.strip_prefix("*.") {
            Some(under) => host.strip_suffix(under).is_some_and(|h| h.len() > 1 && h.ends_with('.')),
            None => host == mine,
        }
    }
}

/// A server function the agent may run, as the person.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct FunctionUse {
    /// `Namespace.name`.
    pub name: String,
    /// True: it only reads, so it runs without asking. Left out: it changes something and asks.
    pub reads: bool,
    /// What it is for, what it takes and what it gives back, for the model.
    pub about: String,
    /// The fields its `query` argument may filter and sort on. Another one is refused: an app's function
    /// may drop a filter it does not know and answer with every row, which reads like a right answer.
    pub filters: Vec<String>,
    /// The keys an object argument may hold (`filter = ["productIds"]`), for the same reason. The arguments
    /// themselves are always checked, against the function's own description.
    pub keys: BTreeMap<String, Vec<String>>,
    /// The card's words for a change ("Add a note").
    pub title: String,
    /// Arguments shown on the card, each by a label a person understands.
    pub show: Vec<Shown>,
    /// The record a change is about, read fresh so the card names it. Several when it can be one kind
    /// or another (a note on a deal or on a lead): the first whose argument is given.
    pub record: Vec<Record>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Shown {
    pub label: String,
    /// The argument, as a path (`noteRequest.content`).
    pub arg: String,
    /// It holds epoch seconds: shown as a date and time in the person's own zone.
    pub time: bool,
    /// It holds an id: where its name is found. The first answer that knows it is used.
    pub look: Vec<Look>,
}

/// Turns an id on a card into the name people know: runs a listed reading function and takes the
/// `name` of the object in its answer that has this `id`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Look {
    pub call: String,
    /// The function's arguments, each a field of the change's record.
    pub args: BTreeMap<String, String>,
    /// More arguments, as they are.
    pub fixed: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Record {
    /// The argument that holds its id or code.
    pub arg: String,
    /// The listed reading function that finds it, and the argument it takes.
    pub call: String,
    pub with: String,
    /// The fields of the answer that name it, as paths.
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct StorageUse {
    pub name: String,
    pub about: String,
}

/// Namespaces no agent may list. `CoreServices` functions skip every authority check and reach
/// stored connections; `System` and friends are steps, not functions of the app.
const PLATFORM_NAMESPACES: &[&str] = &["CoreServices", "System", "UIEngine"];

/// The kinds of app an agent can be let build: an app's `appType`.
pub const BUILDS: &[&str] = &["SITE", "APP"];

pub fn plain(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

impl Agent {
    pub fn function(&self, name: &str) -> Option<&FunctionUse> {
        self.functions.iter().find(|f| f.name == name)
    }

    pub fn connection(&self, name: &str) -> Option<&ConnectionUse> {
        self.connections.iter().find(|c| c.name == name)
    }

    pub fn site(&self, host: &str) -> Option<&Site> {
        self.sites.iter().find(|s| s.covers(host))
    }

    /// Whether its scripts get a way to open sites at all.
    pub fn uses_internet(&self) -> bool {
        self.open_internet || !self.sites.is_empty() || !self.clis.is_empty()
    }

    pub fn storage(&self, name: &str) -> Option<&StorageUse> {
        self.storages.iter().find(|s| s.name == name)
    }

    /// Refuses a definition that would not be enforced as it reads.
    pub fn check(&self) -> Result<()> {
        if !plain(&self.app) || !plain(&self.name) {
            bail!("an agent needs an app and a name");
        }
        if self.levels.is_empty() {
            bail!("say which client levels may use the agent (levels)");
        }
        let mut seen = BTreeSet::new();
        for f in &self.functions {
            let parts: Vec<&str> = f.name.split('.').collect();
            if parts.len() < 2 || !parts.iter().all(|p| plain(p)) {
                bail!("{}: write a function as Namespace.name", f.name);
            }
            if PLATFORM_NAMESPACES.iter().any(|n| parts[0].eq_ignore_ascii_case(n)) {
                bail!("{}: a platform function cannot be listed, wrap it in a function of the app", f.name);
            }
            if !seen.insert(f.name.as_str()) {
                bail!("{} is listed twice", f.name);
            }
            if !f.reads && f.title.trim().is_empty() {
                bail!("{}: a function that changes something needs a title for its card", f.name);
            }
            for look in f.show.iter().flat_map(|s| &s.look) {
                if !self.function(&look.call).is_some_and(|c| c.reads) {
                    bail!("{}: names are looked up with {}, which is not a listed reading function", f.name, look.call);
                }
            }
            for r in &f.record {
                if !self.function(&r.call).is_some_and(|c| c.reads) {
                    bail!("{}: its record is read with {}, which is not a listed reading function", f.name, r.call);
                }
            }
        }
        for s in &self.storages {
            if !plain(&s.name) {
                bail!("{}: not a storage name", s.name);
            }
        }
        for c in &self.connections {
            if !plain(&c.name) || c.title.trim().is_empty() {
                bail!("{:?}: a connection needs its name and a title for its cards", c.name);
            }
        }
        for s in &self.sites {
            let name = s.host.strip_prefix("*.").unwrap_or(&s.host);
            let parts: Vec<&str> = name.split('.').collect();
            if parts.len() < 2 || !parts.iter().all(|p| plain(p)) || parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit())) {
                bail!("{:?}: write a site as api.example.com or *.example.com", s.host);
            }
        }
        for c in &self.clis {
            let Some(known) = crate::clis::find(&c.name) else {
                bail!("{}: not an approved program; approved are {}", c.name, crate::clis::names().join(", "));
            };
            if !c.connection.is_empty() && self.connection(&c.connection).is_none() {
                bail!("{}: it signs in with the connection {}, which is not listed", c.name, c.connection);
            }
            if known.key.is_empty() && !c.connection.is_empty() {
                bail!("{}: this program does not sign in", c.name);
            }
            if let Some(k) = c.env.keys().find(|k| !known.settings.contains(k)) {
                bail!("{}: {k} is not one of its settings", c.name);
            }
        }
        if let Some(b) = self.builds.iter().find(|b| !BUILDS.contains(&b.as_str())) {
            bail!("builds holds {b:?}: it is {}", BUILDS.join(" or "));
        }
        if let Some(m) = self.masked.iter().find(|m| m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
            bail!("masked holds {m:?}: give the names of fields, such as pan");
        }
        if self.memory && !self.files {
            bail!("memory is kept in files: turn files on too");
        }
        let mut skills = BTreeSet::new();
        for s in &self.skills {
            if !plain(&s.name) || s.about.trim().is_empty() || !skills.insert(&s.name) {
                bail!("{:?}: a skill needs a name of its own and a line saying when to use it", s.name);
            }
            if let Some(f) = s.scripts.keys().find(|f| !f.strip_suffix(".py").is_some_and(plain)) {
                bail!("{}: {f:?} is not a script name such as report.py", s.name);
            }
        }
        Ok(())
    }
}

/// The object's fields that are an agent's, besides its app and name.
pub const FIELDS: &[&str] = &[
    "title", "greeting", "starters", "instructions", "authority", "levels", "tools", "functions", "storages", "connections", "sites", "openInternet",
    "clis", "search", "files", "memory", "schedules", "builds", "masked", "skills", "questions",
];

/// The fields a company's copy may change: what the agent says, never what it may do.
pub const WORDING: &[&str] = &["title", "greeting", "starters", "instructions"];

/// An agent out of core's document. A field that is null is one that is not set.
pub fn from_doc(doc: &serde_json::Value) -> Result<Agent> {
    fn without_nulls(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(o) => o.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), without_nulls(v))).collect(),
            serde_json::Value::Array(a) => a.iter().filter(|v| !v.is_null()).map(without_nulls).collect(),
            other => other.clone(),
        }
    }
    let Some(o) = doc.as_object() else { bail!("not an agent") };
    let mut own: serde_json::Map<String, serde_json::Value> =
        o.iter().filter(|(k, v)| FIELDS.contains(&k.as_str()) && !v.is_null()).map(|(k, v)| (k.clone(), without_nulls(v))).collect();
    for (to, from) in [("app", "appCode"), ("name", "name")] {
        own.insert(to.into(), o.get(from).cloned().unwrap_or_default());
    }
    let agent: Agent = serde_json::from_value(own.into()).context("the agent's fields")?;
    agent.check()?;
    Ok(agent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(functions: &str) -> Result<Agent> {
        let a: Agent = toml::from_str(&format!("app = 'crm'\nname = 'helper'\nlevels = ['CLIENT']\n{functions}"))?;
        a.check()?;
        Ok(a)
    }

    #[test]
    fn a_function_changes_unless_it_says_it_reads() {
        let a = agent("[[functions]]\nname = 'Crm.noteAdd'\ntitle = 'Add a note'").unwrap();
        assert!(!a.function("Crm.noteAdd").unwrap().reads);
    }

    #[test]
    fn what_cannot_be_enforced_is_refused() {
        for (bad, why) in [
            ("[[functions]]\nname = 'CoreServices.REST.GetRequest'\nreads = true", "platform function"),
            ("[[functions]]\nname = 'coreservices.Storage.Delete'\nreads = true", "platform function"),
            ("[[functions]]\nname = 'noteAdd'\nreads = true", "Namespace.name"),
            ("[[functions]]\nname = 'Crm../x'\nreads = true", "Namespace.name"),
            ("[[functions]]\nname = 'Crm.noteAdd'", "title"),
            ("[[functions]]\nname = 'Crm.a'\nreads = true\n[[functions]]\nname = 'Crm.a'\nreads = true", "twice"),
            ("[[functions]]\nname = 'Crm.a'\nreed = true", "unknown field"),
            ("[[connections]]\nname = 'GOOGLE_API'", "title"),
            ("[[sites]]\nhost = '*'", "write a site"),
            ("[[sites]]\nhost = '*.com'", "write a site"),
            ("[[sites]]\nhost = '10.0.0.5'", "write a site"),
            ("[[sites]]\nhost = 'https://a.com'", "write a site"),
            ("[[clis]]\nname = 'rm'", "not an approved program"),
            ("[[clis]]\nname = 'gh'\nconnection = 'GITHUB'", "not listed"),
            ("[[clis]]\nname = 'gh'\nenv = { LD_PRELOAD = 'x' }", "not one of its settings"),
            ("memory = true", "turn files on"),
            ("builds = ['WEBSITE']", "SITE or APP"),
            ("[[skills]]\nname = 'a'\nabout = 'b'\nscripts = { '../x.py' = '' }", "not a script name"),
            (
                "[[functions]]\nname = 'Crm.a'\ntitle = 'A'\nrecord = [{ arg = 'id', call = 'Crm.b', with = 'id' }]",
                "not a listed reading function",
            ),
        ] {
            let e = format!("{:#}", agent(bad).unwrap_err());
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn a_rule_covers_what_it_says() {
        let rule = |s: &str| Rule::try_from(s.to_string()).unwrap();
        let none = serde_json::Value::Null;
        let search = rule("POST /customers/*/googleAds:search");
        assert!(search.covers("POST", "/customers/123/googleAds:search", &none));
        assert!(!search.covers("POST", "/customers/123/googleAds:mutate", &none));
        assert!(!search.covers("POST", "/customers/1/2/googleAds:search", &none));
        assert!(!search.covers("DELETE", "/customers/123/googleAds:search", &none));
        assert!(rule("* /a/**").covers("PUT", "/a/b/c", &none));
        let graph = rule("POST /graphql query");
        assert!(graph.covers("POST", "/graphql", &serde_json::json!({"query": "query { me }"})));
        assert!(!graph.covers("POST", "/graphql", &serde_json::json!({"query": "query a { me } mutation b { x }"})));
        assert!(!graph.covers("POST", "/graphql", &none));
        assert!(Rule::try_from("POST customers".to_string()).is_err());
    }

    #[test]
    fn a_site_is_a_whole_name() {
        let site = |h: &str| Site { host: h.into(), ..Default::default() };
        assert!(site("example.com").covers("EXAMPLE.com."));
        for no in ["www.example.com", "example.com.evil.com", "evilexample.com"] {
            assert!(!site("example.com").covers(no), "{no}");
        }
        assert!(site("*.example.com").covers("a.b.example.com"));
        for no in ["example.com", "evilexample.com", ".example.com"] {
            assert!(!site("*.example.com").covers(no), "{no}");
        }
    }

    #[test]
    fn a_document_is_read_without_what_every_object_has() {
        let doc = serde_json::json!({
            "id": "1", "version": 3, "appCode": "crm", "clientCode": "SYSTEM", "name": "helper", "title": null, "levels": ["CLIENT"], "description": "x",
            "functions": [{"name": "Crm.a", "reads": true, "about": null}], "search": true, "storages": null, "openInternet": null,
        });
        let a = from_doc(&doc).unwrap();
        assert!(a.search && a.functions[0].reads && a.app == "crm" && a.title.is_empty());
        assert!(from_doc(&serde_json::json!({"appCode": "crm", "name": "a", "levels": ["CLIENT"], "functions": [{"nme": "x"}]})).is_err());
        let known = serde_json::to_value(Agent::default()).unwrap();
        for f in known.as_object().unwrap().keys().filter(|k| !["app", "name"].contains(&k.as_str())) {
            assert!(FIELDS.contains(&f.as_str()), "{f}");
        }
    }
}
