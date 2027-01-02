//! The door to the platform's own APIs, for an agent that builds apps (`builds` in its definition): the
//! requests the builder screens make, as the person.
//!
//! Only the routes read here pass, and only for apps of a kind the agent may build. A save is always a draft:
//! the platform saves live when `draft` is missing, so it is set here and not left to the script. What has no
//! draft (creating, deleting, publishing) asks the person first.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::definition::{plain, Agent};
use crate::protocol::AnswerError;

type Checked<T> = Result<T, AnswerError>;

/// What is kept as a draft, and what people call it.
const KINDS: &[(&str, &str, &str)] = &[
    ("ui", "applications", "settings"),
    ("ui", "pages", "page"),
    ("ui", "themes", "theme"),
    ("ui", "styles", "style"),
    ("ui", "functions", "page function"),
    ("ui", "uripaths", "web address"),
    ("core", "functions", "function"),
    ("core", "storages", "storage"),
    ("core", "schemas", "schema"),
    ("core", "templates", "template"),
    ("core", "notifications", "notification"),
];

/// Files a page shows. They are public the moment they are kept, so nothing a script could hide data in.
const PICTURES: &[(&str, &str)] = &[
    ("png", "image/png"), ("jpg", "image/jpeg"), ("jpeg", "image/jpeg"), ("webp", "image/webp"), ("gif", "image/gif"), ("avif", "image/avif"),
    ("ico", "image/x-icon"), ("woff2", "font/woff2"), ("woff", "font/woff"), ("mp4", "video/mp4"), ("webm", "video/webm"),
];
const MAX_FILE: usize = 15 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Ui,
    Core,
    Security,
    Files,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Act {
    Read,
    /// Kept as a draft, which only the people who build the app see.
    Draft,
    /// No draft: the words of its card.
    Ask(String),
}

/// Which app a request is about: it must be of a kind the agent may build.
#[derive(Debug, Clone, PartialEq)]
pub enum About {
    App(String),
    /// An object named by its id. The app is the one it is kept under, whatever the script says.
    Object { collection: String, id: String },
    /// The list of apps, or a new one: the kind is in the request or its answer.
    Apps,
}

#[derive(Debug)]
pub struct Build {
    pub service: Service,
    pub method: &'static str,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub body: Value,
    pub file: Option<Upload>,
    pub act: Act,
    pub about: About,
}

#[derive(Debug)]
pub struct Upload {
    pub name: String,
    pub kind: &'static str,
    pub bytes: Vec<u8>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Asked {
    method: String,
    path: String,
    query: Map<String, Value>,
    body: Value,
    /// Base64: a picture to keep.
    file: Option<String>,
}

fn no<T>(m: impl Into<String>) -> Checked<T> {
    Err(AnswerError::status(m, 403))
}

fn wrong<T>(m: impl Into<String>) -> Checked<T> {
    Err(AnswerError::status(m, 400))
}

/// What a script may ask for, as `modlix.help("api")` says it.
pub fn routes(agent: &Agent) -> Value {
    let kinds: Vec<String> = KINDS.iter().map(|(s, k, _)| format!("/api/{s}/{k}")).collect();
    json!({
        "kinds of app": agent.builds,
        "objects": kinds,
        "read": ["GET <objects>?appCode=", "GET <objects>/<id> (the draft when there is one; draft=false for what visitors see)",
                 "GET /api/security/applications?appCode=", "GET /api/security/clienturls/draft?appCode= (the private address of the draft)",
                 "GET /api/ui/publish/app/<app>/pending and /api/core/publish/app/<app>/pending", "GET /api/files/static/<app>/<folder>"],
        "saves a draft": ["POST <objects> (appCode in the body)", "PUT <objects>/<id> (the whole object, with draftVersion from reading it)",
                          "PATCH /api/ui/pages/<id>/changes", "POST /api/ui/pages/<id>/components", "PATCH or DELETE /api/ui/pages/<id>/components/<key>",
                          "PUT /api/ui/pages/<id>/events/<name>"],
        "keeps a public picture": ["modlix.upload(path, app, folder)"],
        "asks the person first": ["POST /api/security/applications", "DELETE <objects>/<id>", "DELETE <objects>/<id>/draft",
                                  "POST /api/core/publish/app/<app>, then POST /api/ui/publish/app/<app>"],
    })
}

impl Build {
    pub fn read(agent: &Agent, body: &mut Value) -> Checked<Self> {
        if agent.builds.is_empty() {
            return no("This agent does not build apps, so it may not use the platform's APIs.");
        }
        let a: Asked = serde_json::from_value(body.take()).map_err(|_| AnswerError::status("Not a request", 400))?;
        let method = match a.method.to_ascii_uppercase().as_str() {
            "GET" => "GET",
            "POST" => "POST",
            "PUT" => "PUT",
            "PATCH" => "PATCH",
            "DELETE" => "DELETE",
            _ => return wrong("The method is GET, POST, PUT, PATCH or DELETE."),
        };
        let fits = |p: &str| !p.is_empty() && p != "." && p != ".." && p.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c));
        let segs: Vec<&str> = match a.path.strip_prefix("/api/") {
            Some(rest) if rest.split('/').all(fits) => rest.split('/').collect(),
            _ => return wrong("Give a path such as /api/ui/pages, and the rest as query={...}."),
        };
        let mut query: BTreeMap<String, String> = a
            .query
            .iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.clone(), v.as_str().map_or_else(|| v.to_string(), str::to_string)))
            .collect();
        let in_query = |q: &BTreeMap<String, String>| match q.get("appCode").filter(|a| plain(a)) {
            Some(a) => Ok(About::App(a.clone())),
            None => wrong("Say which app: query={\"appCode\": ...}."),
        };
        let app = |a: &str| if plain(a) { Ok(About::App(a.to_string())) } else { wrong("Not an app code.") };
        let refused = || {
            no(format!("This agent may not ask for {method} {}. modlix.help(\"api\") says what it may.", a.path))
        };
        let kind = |svc: &str, k: &str| KINDS.iter().find(|(s, n, _)| *s == svc && *n == k).map(|(s, _, people)| (if *s == "ui" { Service::Ui } else { Service::Core }, *people));
        let mut file = None;

        let (service, act, about) = match (method, segs.as_slice()) {
            ("GET", ["security", "applications"]) => (Service::Security, Act::Read, About::Apps),
            ("GET", ["security", "clienturls", "draft"]) => (Service::Security, Act::Read, in_query(&query)?),
            ("POST", ["security", "applications"]) => {
                let kind = a.body.get("appType").and_then(Value::as_str).unwrap_or("");
                if !agent.builds.iter().any(|b| b == kind) {
                    return no(format!("This agent makes apps of the type {} only: say so in appType.", agent.builds.join(" or ")));
                }
                if let Some(k) = a.body.as_object().and_then(|o| o.keys().find(|k| !["appCode", "appName", "appType", "appAccessType"].contains(&k.as_str()))) {
                    return wrong(format!("A new app takes appCode, appName, appType and appAccessType, not {k}."));
                }
                (Service::Security, Act::Ask(format!("Create the {}", if kind == "SITE" { "website" } else { "app" })), About::Apps)
            }
            (_, [svc @ ("ui" | "core"), "publish", "app", code, rest @ ..]) => {
                let service = if *svc == "ui" { Service::Ui } else { Service::Core };
                match (method, rest) {
                    ("GET", ["pending"]) => (service, Act::Read, app(code)?),
                    ("POST", []) => {
                        let what = if *svc == "ui" { "pages and looks" } else { "functions and data settings" };
                        (service, Act::Ask(format!("Publish the waiting {what}, for every visitor")), app(code)?)
                    }
                    _ => return refused(),
                }
            }
            (_, ["files", "static", code, ..]) => match (method, a.file) {
                ("GET", None) => (Service::Files, Act::Read, app(code)?),
                ("POST", Some(f)) => {
                    file = Some(Upload::read(query.remove("name").unwrap_or_default(), &f)?);
                    query.clear();
                    (Service::Files, Act::Draft, app(code)?)
                }
                _ => return refused(),
            },
            (_, [svc, k, rest @ ..]) => {
                let Some((service, people)) = kind(svc, k) else { return refused() };
                let object = |id: &str| {
                    if plain(id) { Ok(About::Object { collection: format!("/api/{svc}/{k}"), id: id.to_string() }) } else { wrong("Not an id.") }
                };
                let pages = *svc == "ui" && *k == "pages";
                match (method, rest) {
                    ("GET", []) => (service, Act::Read, in_query(&query)?),
                    ("GET", [id]) => {
                        // What the script works on is the draft; `draft=false` is what visitors see.
                        if query.get("draft").is_none_or(|d| d != "false") {
                            query.insert("draft".into(), "true".into());
                        } else {
                            query.remove("draft");
                        }
                        (service, Act::Read, object(id)?)
                    }
                    ("POST", []) => (service, Act::Draft, app(a.body.get("appCode").and_then(Value::as_str).unwrap_or(""))?),
                    ("PUT", [id]) => {
                        if !query.contains_key("draftVersion") {
                            return wrong("Read it first, and send the draftVersion you read: without it, this save could undo somebody else's.");
                        }
                        (service, Act::Draft, object(id)?)
                    }
                    ("DELETE", [id]) => (service, Act::Ask(format!("Delete the {people}, for every visitor")), object(id)?),
                    ("DELETE", [id, "draft"]) => (service, Act::Ask(format!("Throw away the unpublished changes of the {people}")), object(id)?),
                    ("PATCH", [id, "changes"]) | ("POST", [id, "components"]) | ("PATCH" | "DELETE", [id, "components", _]) | ("PUT", [id, "events", _]) if pages => {
                        (service, Act::Draft, object(id)?)
                    }
                    _ => return refused(),
                }
            }
            _ => return refused(),
        };
        if act == Act::Draft && service != Service::Files {
            // For another company's copy the builder screens are the place.
            query.retain(|k, _| k == "draftVersion" || k == "message");
            query.insert("draft".into(), "true".into());
        } else if matches!(act, Act::Ask(_)) {
            query.retain(|k, _| k == "message");
        }
        Ok(Self { service, method, path: a.path, query, body: if file.is_some() { Value::Null } else { a.body }, file, act, about })
    }

    /// A list of apps is of the person's own company: our own people's sign-in would list every customer's.
    pub fn of_company(&mut self, client: u64, builds: &[String]) {
        if self.about == About::Apps && self.method == "GET" {
            self.query.insert("clientId".into(), client.to_string());
            if let [one] = builds {
                self.query.insert("appType".into(), one.clone());
            }
        }
    }

    pub fn reads(&self) -> bool {
        !matches!(self.act, Act::Ask(_))
    }

    /// `named`: the app, and the object's name.
    pub fn card(&self, app: &str, name: Option<&str>) -> Value {
        let title = match &self.act {
            Act::Ask(t) => t.as_str(),
            _ => "Save a draft",
        };
        let mut details = vec![];
        if let (About::Apps, Some(o)) = (&self.about, self.body.as_object()) {
            for (k, label) in [("appName", "Name"), ("appCode", "Its code, which cannot be changed later")] {
                if let Some(v) = o.get(k).and_then(Value::as_str) {
                    details.push(json!({ "label": label, "value": v.chars().take(200).collect::<String>() }));
                }
            }
            let who = match o.get("appAccessType").and_then(Value::as_str) {
                Some("ANY") => "Every company on the platform may use it",
                _ => "Your company only may change it",
            };
            details.push(json!({ "label": "Who", "value": who }));
        } else {
            details.push(json!({ "label": "In", "value": app }));
        }
        json!({ "title": title, "about": name, "details": details })
    }
}

impl Upload {
    fn read(name: String, data: &str) -> Checked<Self> {
        let end = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
        let fits = name.len() <= 120 && !name.starts_with('.') && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c));
        let Some((_, kind)) = PICTURES.iter().find(|(e, _)| *e == end).filter(|_| fits) else {
            let may: Vec<&str> = PICTURES.iter().map(|(e, _)| *e).collect();
            return no(format!("{name:?}: only pictures, fonts and videos can be made public, named with letters, digits, - and _ ({}).", may.join(", ")));
        };
        let Ok(bytes) = B64.decode(data) else { return wrong("Not base64") };
        if bytes.is_empty() || bytes.len() > MAX_FILE {
            return wrong(format!("{name}: a file may hold 1 byte to {} MB.", MAX_FILE >> 20));
        }
        Ok(Self { name, kind, bytes })
    }

    /// The form the files service takes: `(content type, body)`. One that is already there is never replaced.
    pub fn form(&self) -> (String, Vec<u8>) {
        let mark = format!("modlix-{}", hex::encode(rand::random::<[u8; 16]>()));
        let mut body = format!(
            "--{mark}\r\nContent-Disposition: form-data; name=\"override\"\r\n\r\nfalse\r\n--{mark}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\nContent-Type: {}\r\n\r\n",
            self.name, self.kind
        )
        .into_bytes();
        body.extend_from_slice(&self.bytes);
        body.extend_from_slice(format!("\r\n--{mark}--\r\n").as_bytes());
        (format!("multipart/form-data; boundary={mark}"), body)
    }
}

/// The apps of an answer the agent may build; a list of everything else is not its business.
pub fn only_kinds(answer: &mut Value, builds: &[String]) {
    if let Some(rows) = answer.get_mut("content").and_then(Value::as_array_mut) {
        rows.retain(|r| r.get("appType").and_then(Value::as_str).is_some_and(|t| builds.iter().any(|b| b == t)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(builds: &[&str]) -> Agent {
        Agent { builds: builds.iter().map(|b| b.to_string()).collect(), ..Default::default() }
    }

    fn ask(method: &str, path: &str, query: Value, body: Value) -> Checked<Build> {
        Build::read(&agent(&["SITE"]), &mut json!({ "method": method, "path": path, "query": query, "body": body }))
    }

    #[test]
    fn a_save_is_a_draft_whatever_the_script_says() {
        for (m, p, q, b) in [
            ("PUT", "/api/ui/pages/abc", json!({"draftVersion": 3, "draft": "false", "clientCode": "FIN", "standalone": true}), json!({})),
            ("POST", "/api/ui/pages", json!({"draft": false}), json!({"appCode": "site"})),
            ("PATCH", "/api/ui/pages/abc/changes", json!({}), json!({})),
            ("PUT", "/api/core/functions/abc", json!({"draftVersion": 0}), json!({})),
        ] {
            let r = ask(m, p, q, b).unwrap();
            assert_eq!((r.act.clone(), r.query.get("draft").map(String::as_str)), (Act::Draft, Some("true")), "{m} {p}");
            assert!(r.query.keys().all(|k| ["draft", "draftVersion", "message"].contains(&k.as_str())), "{:?}", r.query);
        }
        assert!(ask("PUT", "/api/ui/pages/abc", json!({}), json!({})).unwrap_err().message.contains("draftVersion"));
    }

    #[test]
    fn a_read_is_of_the_draft_unless_asked() {
        assert_eq!(ask("GET", "/api/ui/pages/abc", json!({}), Value::Null).unwrap().query["draft"], "true");
        assert!(!ask("GET", "/api/ui/pages/abc", json!({"draft": "false"}), Value::Null).unwrap().query.contains_key("draft"));
    }

    #[test]
    fn what_has_no_draft_asks() {
        for (m, p) in [
            ("DELETE", "/api/ui/pages/abc"), ("DELETE", "/api/ui/pages/abc/draft"), ("POST", "/api/ui/publish/app/site"), ("POST", "/api/core/publish/app/site"),
        ] {
            let r = ask(m, p, json!({"clientCode": "FIN"}), Value::Null).unwrap();
            assert!(!r.reads() && r.query.is_empty(), "{m} {p}");
        }
        let new = |t: &str| ask("POST", "/api/security/applications", json!({}), json!({"appCode": "x", "appType": t}));
        assert!(!new("SITE").unwrap().reads());
        assert!(new("APP").is_err());
        assert!(ask("POST", "/api/security/applications", json!({}), json!({"appCode": "x", "appType": "SITE", "clientId": 7})).is_err());
    }

    #[test]
    fn nothing_else_passes() {
        for (m, p) in [
            ("GET", "/api/security/users"), ("POST", "/api/security/clienturls/draft"), ("GET", "/api/core/connections"), ("GET", "/api/core/agents"),
            ("GET", "/api/core/data/leads"), ("POST", "/api/ui/pages/abc/publish"), ("POST", "/api/ui/pages/abc/fork"), ("DELETE", "/api/ui/purge/app/site"),
            ("GET", "/api/ui/pages/../../security/users"), ("GET", "/api/ui/pages/%2e%2e"), ("GET", "/api/ui/pages/abc?draft=true"), ("GET", "/api/ui//pages"),
            ("GET", "/api/files/secured/site"), ("DELETE", "/api/files/static/site/a.png"), ("POST", "/api/files/static/site"), ("PATCH", "/api/core/functions/abc/changes"),
            ("GET", "http://x/api/ui/pages"), ("POST", "/api/multi/application"),
        ] {
            assert!(ask(m, p, json!({"appCode": "site"}), json!({"appCode": "site"})).is_err(), "{m} {p}");
        }
        assert!(Build::read(&agent(&[]), &mut json!({"method": "GET", "path": "/api/ui/pages", "query": {"appCode": "site"}})).is_err());
        assert!(ask("GET", "/api/ui/pages", json!({}), Value::Null).unwrap_err().message.contains("which app"));
    }

    #[test]
    fn only_pictures_become_public() {
        let up = |name: &str| {
            let mut b = json!({"method": "POST", "path": "/api/files/static/site/home", "query": {"name": name, "override": "true"}, "file": B64.encode("x")});
            Build::read(&agent(&["SITE"]), &mut b)
        };
        let r = up("hero.PNG").unwrap();
        assert!(r.query.is_empty());
        let (kind, body) = r.file.unwrap().form();
        let body = String::from_utf8(body).unwrap();
        assert!(kind.starts_with("multipart/form-data; boundary=modlix-") && body.contains("name=\"override\"\r\n\r\nfalse") && body.contains("filename=\"hero.PNG\""));
        for bad in ["leads.csv", "a.svg", "a.html", "../a.png", "a\".png", ".png", "", "a b.png"] {
            assert!(up(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_list_shows_only_what_it_may_build() {
        let mut v = json!({"content": [{"appCode": "a", "appType": "SITE"}, {"appCode": "b", "appType": "APP"}, {"appCode": "c"}]});
        only_kinds(&mut v, &["SITE".into()]);
        assert_eq!(v, json!({"content": [{"appCode": "a", "appType": "SITE"}]}));
    }
}
