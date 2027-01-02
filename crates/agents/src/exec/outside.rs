//! The doors out of the platform: stored connections, internet sites, web search and the pages it
//! finds. The gatekeeper opens them; here is what one request is, whether it is allowed, and
//! whether it only reads.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use regex::Regex;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::clis::{self, Cli};
use crate::definition::{Agent, ConnectionUse, Rule};
use crate::protocol::{AnswerError, Fetch};

type Checked<T> = Result<T, AnswerError>;

fn no<T>(message: impl Into<String>) -> Checked<T> {
    Err(AnswerError::status(message, 403))
}

fn wrong<T>(message: impl Into<String>) -> Checked<T> {
    Err(AnswerError::status(message, 400))
}

/// A request to another company's API through a stored connection. The key is added by core.
pub struct Api<'a> {
    pub of: &'a ConnectionUse,
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
    pub reads: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiBody {
    connection: String,
    method: String,
    path: String,
    query: Map<String, Value>,
    headers: BTreeMap<String, String>,
    body: Value,
}

/// Headers a script may not set: who is asking, where to, and a method hidden behind another.
fn guarded(header: &str) -> bool {
    let h = header.to_ascii_lowercase();
    h.starts_with("proxy-")
        || h.contains("method-override")
        || h == "x-http-method"
        || matches!(h.as_str(), "authorization" | "host" | "cookie" | "content-length" | "transfer-encoding" | "connection")
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

impl<'a> Api<'a> {
    pub fn read(agent: &'a Agent, body: &Value) -> Checked<Self> {
        let b: ApiBody = serde_json::from_value(body.clone()).map_err(|_| AnswerError::status("Not a request", 400))?;
        let Some(of) = agent.connection(&b.connection) else {
            let listed: Vec<&str> = agent.connections.iter().map(|c| c.name.as_str()).collect();
            let may = if listed.is_empty() { "none".to_string() } else { listed.join(", ") };
            return no(format!("This agent may not use the connection {:?}. It may use: {may}.", b.connection));
        };
        let query = b.query.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), text(v))).collect();
        Self::checked(of, &[], b.method, b.path, query, b.headers, b.body)
    }

    /// A request of a command line program, sent through the connection that signs it in.
    pub fn of_cli(of: &'a ConnectionUse, cli: &Cli, f: &Fetch, url: &Url) -> Checked<Self> {
        let query = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
        let headers = f
            .headers
            .iter()
            .filter(|(k, _)| matches!(k.to_ascii_lowercase().as_str(), "accept" | "content-type" | "x-github-api-version"))
            .cloned()
            .collect();
        Self::checked(of, &cli.reads, f.method.clone(), url.path().to_string(), query, headers, sent(f))
    }

    fn checked(
        of: &'a ConnectionUse, more_reads: &[Rule], method: String, path: String, query: BTreeMap<String, String>, headers: BTreeMap<String, String>, body: Value,
    ) -> Checked<Self> {
        let method = method.to_ascii_uppercase();
        if !["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str()) {
            return wrong("The method is GET, POST, PUT, PATCH or DELETE.");
        }
        let low = path.to_ascii_lowercase();
        let odd = |c: char| c.is_control() || c.is_whitespace() || "?#{}\\".contains(c);
        if !path.starts_with('/') || path.starts_with("//") || path.contains(odd) || path.split('/').any(|p| p == "..") || low.contains("%2e") || low.contains("%5c") {
            return wrong("Give a path such as /customers/123 (the connection knows the address), and the rest as query={...}.");
        }
        if let Some(h) = headers.keys().find(|h| guarded(h)) {
            return no(format!("The header {h} is set by the connection, not by a script."));
        }
        // Some APIs (Meta's) take a method in the query that wins over the real one: a GET that deletes.
        if let Some(k) = query.keys().find(|k| matches!(k.to_ascii_lowercase().as_str(), "method" | "_method" | "access_token" | "http_method")) {
            return no(format!("{k} may not be given in the query."));
        }
        if !of.only.is_empty() && !of.only.iter().any(|r| r.covers(&method, &path, &body)) {
            let may: Vec<String> = of.only.iter().cloned().map(String::from).collect();
            return no(format!("This agent may not ask {} for {method} {path}. It may use: {}.", of.title, may.join(", ")));
        }
        let listed = |rules: &[Rule]| !path.contains('%') && rules.iter().any(|r| r.covers(&method, &path, &body));
        let reads = method == "GET" || listed(&of.reads) || listed(more_reads);
        Ok(Self { of, method, path, query, headers, body, reads })
    }

    /// The arguments of core's own request function.
    pub fn args(&self) -> Map<String, Value> {
        let mut args = Map::from_iter([
            ("connectionName".to_string(), json!(self.of.name)),
            ("url".to_string(), json!(self.path)),
            ("methodName".to_string(), json!(self.method)),
            ("queryParams".to_string(), json!(self.query)),
            ("headers".to_string(), json!(self.headers)),
            ("timeout".to_string(), json!(60)),
        ]);
        if self.method != "GET" && !self.body.is_null() {
            args.insert("payload".into(), self.body.clone());
        }
        args
    }

    pub fn card(&self) -> Value {
        let mut details = vec![json!({"label": "Request", "value": format!("{} {}", self.method, self.path)})];
        if !self.query.is_empty() {
            details.push(json!({"label": "With", "value": shown(&json!(self.query))}));
        }
        if !self.body.is_null() {
            details.push(json!({"label": "Sends", "value": shown(&self.body)}));
        }
        json!({ "title": format!("Change something in {}", self.of.title), "about": null, "details": details })
    }
}

fn shown(v: &Value) -> String {
    let s = text(v);
    match s.char_indices().nth(1500) {
        Some((at, _)) => format!("{}... ({} characters in all)", &s[..at], s.chars().count()),
        None => s,
    }
}

/// What a web request sends, as JSON when it is.
fn sent(f: &Fetch) -> Value {
    let bytes = B64.decode(&f.body).unwrap_or_default();
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
}

/// A request to an internet site, from `requests` or a command line program.
pub struct Site {
    pub host: String,
    pub path: String,
    pub fetch: Fetch,
    pub reads: bool,
}

pub enum Web<'a> {
    Site(Site),
    Api(Api<'a>),
}

/// The address, when it is an ordinary one: a name, the usual port, no sign-in in it.
pub fn address(url: &str) -> Checked<(Url, String)> {
    let Ok(u) = Url::parse(url) else { return wrong(format!("{url:?} is not a web address.")) };
    let host = match u.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()) {
        Some(h) if u.domain().is_some() && h.contains('.') => h,
        _ => return no("Only sites with a name can be opened."),
    };
    if !matches!(u.scheme(), "http" | "https") || u.port().is_some() || !u.username().is_empty() || u.password().is_some() {
        return no("Only plain http and https addresses can be opened.");
    }
    Ok((u, host))
}

impl<'a> Web<'a> {
    pub fn read(agent: &'a Agent, body: Value) -> Checked<Self> {
        let mut fetch: Fetch = serde_json::from_value(body).map_err(|_| AnswerError::status("Not a web request", 400))?;
        fetch.method = fetch.method.to_ascii_uppercase();
        let (url, host) = address(&fetch.url)?;
        let program = agent.clis.iter().find_map(|c| clis::find(&c.name).filter(|k| k.host == host).map(|k| (c, k)));
        let site = agent.site(&host);
        if program.is_none() && site.is_none() && !agent.open_internet {
            let listed: Vec<&str> = agent.sites.iter().map(|s| s.host.as_str()).collect();
            let may = if listed.is_empty() { "no sites".to_string() } else { listed.join(", ") };
            return no(format!("This agent may not open {host}. It may open: {may}."));
        }
        if let Some((mine, known)) = program {
            if let Some(of) = agent.connection(&mine.connection) {
                return Api::of_cli(of, known, &fetch, &url).map(Web::Api);
            }
        }
        // A program without a connection would send the stand-in, and the site would refuse it.
        fetch.headers.retain(|(k, v)| !v.contains(clis::STAND_IN) && !k.to_ascii_lowercase().starts_with("proxy-"));
        let body = sent(&fetch);
        let rules = site.map(|s| s.reads.as_slice()).unwrap_or_default().iter().chain(program.iter().flat_map(|(_, k)| &k.reads));
        let hidden = fetch.headers.iter().any(|(k, _)| k.to_ascii_lowercase().contains("method-override"));
        let reads = !hidden && (matches!(fetch.method.as_str(), "GET" | "HEAD" | "OPTIONS") || rules.into_iter().any(|r| r.covers(&fetch.method, url.path(), &body)));
        Ok(Web::Site(Site { host, path: url.path().to_string(), fetch, reads }))
    }
}

impl Site {
    pub fn card(&self) -> Value {
        let mut details = vec![json!({"label": "Request", "value": format!("{} {}", self.fetch.method, self.fetch.url)})];
        let body = sent(&self.fetch);
        if !body.is_null() {
            details.push(json!({"label": "Sends", "value": shown(&body)}));
        }
        json!({ "title": format!("Send to {}", self.host), "about": null, "details": details })
    }
}

/// Keys other companies put in their answers: Meta's page tokens, and the sign-in it repeats in the
/// address of the next page. A script never sees one.
pub fn without_keys(v: &mut Value) {
    static IN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\b((?:access_token|refresh_token|id_token|client_secret|appsecret_proof|api_?key|key|token)=)[^&\s"']+"#).expect("a fixed pattern")
    });
    const NAMES: &[&str] = &[
        "accesstoken", "refreshtoken", "idtoken", "token", "authtoken", "pagetoken", "pageaccesstoken", "developertoken", "clientsecret", "secret", "appsecret",
        "appsecretproof", "apikey", "privatekey", "password",
    ];
    match v {
        Value::Object(o) => {
            for (k, v) in o.iter_mut() {
                let plain: String = k.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect();
                if NAMES.contains(&plain.as_str()) && (v.is_string() || v.is_number()) {
                    *v = json!("(hidden)");
                } else {
                    without_keys(v);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(without_keys),
        Value::String(s) => {
            if let std::borrow::Cow::Owned(clean) = IN_TEXT.replace_all(s, "${1}(hidden)") {
                *s = clean;
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> Agent {
        let a: Agent = toml::from_str(
            r#"
app = "ads"
name = "a"
levels = ["CLIENT"]
[[connections]]
name = "GOOGLE_API"
title = "Google Ads"
only = ["* /customers/**"]
reads = ["POST /customers/*/googleAds:search"]
[[connections]]
name = "GITHUB"
title = "GitHub"
[[sites]]
host = "api.example.com"
reads = ["POST /search"]
[[clis]]
name = "gh"
connection = "GITHUB"
"#,
        )
        .unwrap();
        a.check().unwrap();
        a
    }

    fn api(v: Value) -> Checked<(bool, Map<String, Value>)> {
        let a = agent();
        let r = Api::read(&a, &v).map(|x| (x.reads, x.args()));
        r
    }

    #[test]
    fn a_connection_reads_only_what_it_says() {
        let go = |method: &str, path: &str| json!({"connection": "GOOGLE_API", "method": method, "path": path, "body": {"query": "x"}});
        assert!(api(go("get", "/customers/1")).unwrap().0);
        assert!(api(go("POST", "/customers/1/googleAds:search")).unwrap().0);
        assert!(!api(go("POST", "/customers/1/googleAds:mutate")).unwrap().0, "a change asks");
        assert!(!api(go("DELETE", "/customers/1")).unwrap().0);
        assert!(!api(go("POST", "/customers/1%2FgoogleAds:mutate%3F/googleAds:search")).unwrap().0, "nothing hides behind %");
        for path in ["/other", "customers/1", "//evil.com/customers/1", "https://evil.com/", "/customers/../x", "/customers/%2e%2e/x", "/customers/1?a=b", "/customers/{x}"] {
            assert!(api(go("GET", path)).is_err(), "{path}");
        }
        assert!(api(json!({"connection": "META", "method": "GET", "path": "/me"})).unwrap_err().message.contains("GOOGLE_API, GITHUB"));
    }

    #[test]
    fn a_read_cannot_hide_a_change_or_bring_its_own_key() {
        let with = |query: Value, headers: Value| api(json!({"connection": "GITHUB", "method": "GET", "path": "/me", "query": query, "headers": headers}));
        assert!(with(json!({"fields": "id", "limit": 5}), json!({"login-customer-id": "1"})).is_ok());
        for q in ["method", "METHOD", "_method", "access_token"] {
            assert!(with(json!({q: "delete"}), json!({})).is_err(), "{q}");
        }
        for h in ["Authorization", "X-HTTP-Method-Override", "Host", "Cookie", "Proxy-Authorization"] {
            assert!(with(json!({}), json!({h: "x"})).is_err(), "{h}");
        }
    }

    fn web(method: &str, url: &str, body: &str) -> Checked<String> {
        let a = agent();
        let f = Fetch { method: method.into(), url: url.into(), headers: vec![("Authorization".into(), format!("token {}", clis::STAND_IN))], body: B64.encode(body) };
        let r = Web::read(&a, json!(f)).map(|w| match w {
            Web::Site(s) => {
                assert!(s.fetch.headers.is_empty(), "the stand-in never leaves");
                format!("site {} {}", s.host, s.reads)
            }
            Web::Api(x) => {
                assert!(x.headers.is_empty());
                format!("api {} {}", x.of.name, x.reads)
            }
        });
        r
    }

    #[test]
    fn only_listed_sites_and_programs_sign_in_by_connection() {
        assert_eq!(web("GET", "https://api.example.com/a", "").unwrap(), "site api.example.com true");
        assert_eq!(web("POST", "https://api.example.com/search", "{}").unwrap(), "site api.example.com true");
        assert_eq!(web("POST", "https://api.example.com/save", "{}").unwrap(), "site api.example.com false");
        assert_eq!(web("GET", "https://api.github.com/user", "").unwrap(), "api GITHUB true");
        assert_eq!(web("POST", "https://api.github.com/graphql", r#"{"query":"query { me }"}"#).unwrap(), "api GITHUB true");
        assert_eq!(web("POST", "https://api.github.com/graphql", r#"{"query":"mutation { x }"}"#).unwrap(), "api GITHUB false");
        for url in [
            "https://evil.com/", "https://api.example.com.evil.com/", "https://api.example.com:8443/", "https://u:p@api.example.com/", "http://10.0.0.5/",
            "http://169.254.169.254/", "http://localhost/", "https://api.example.com@evil.com/", "ftp://api.example.com/", "https://2130706433/",
        ] {
            assert!(web("GET", url, "").is_err(), "{url}");
        }
    }

    #[test]
    fn keys_in_an_answer_are_hidden() {
        let mut v = json!({"data": [{"name": "Page", "access_token": "EAAB", "id": "1"}], "nextPageToken": "keep",
            "paging": {"next": "https://graph.facebook.com/v26.0/me?access_token=EAAB&limit=5&after=abc"}});
        without_keys(&mut v);
        assert!(!v.to_string().contains("EAAB"));
        assert_eq!(v["nextPageToken"], "keep");
        assert!(v["paging"]["next"].as_str().unwrap().ends_with("access_token=(hidden)&limit=5&after=abc"));
    }
}
