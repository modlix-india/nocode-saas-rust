//! Calls to core, as the person: their own sign-in, app and host, nothing added.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use dashmap::DashMap;
use platform::security::{CallerContext, ContextAuthentication};
use platform::upstream::Upstream;
use serde_json::{json, Map, Value};

use super::build::{Build, Service};
use crate::protocol::AnswerError;

pub const DRAFT: &str = "x-draft";

#[derive(Clone)]
pub struct Person {
    caller: CallerContext,
    pub user_id: u64,
    pub client_code: String,
    pub client_id: u64,
    /// The app's draft surface, as the gateway marks a request to a draft address.
    draft: bool,
}

impl Person {
    pub fn new(caller: CallerContext, auth: &ContextAuthentication, draft: bool) -> Self {
        Self { user_id: auth.user.id, client_code: auth.client_code().to_string(), client_id: auth.user.client_id, caller, draft }
    }

    fn sign(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let scheme = if self.caller.is_basic { "Basic" } else { "Bearer" };
        let rb = if self.draft { rb.header(DRAFT, "true") } else { rb };
        rb.header("Authorization", format!("{scheme} {}", self.caller.token))
            .header("X-Forwarded-Host", &self.caller.forwarded_host)
            .header("X-Forwarded-Port", &self.caller.forwarded_port)
            .header("clientCode", self.caller.client_code.as_deref().unwrap_or(&self.client_code))
            .header("appCode", self.caller.app_code.as_deref().unwrap_or(""))
    }
}

#[derive(Clone)]
pub struct PlatformCalls {
    http: reqwest::Client,
    core: Upstream,
    builder: Builder,
    inputs: Arc<DashMap<String, KnownInputs>>,
}

/// The units behind the builder screens.
#[derive(Clone)]
pub struct Builder {
    pub ui: Upstream,
    pub core: Upstream,
    pub security: Upstream,
    pub files: Upstream,
}

impl Builder {
    fn of(&self, s: Service) -> &Upstream {
        match s {
            Service::Ui => &self.ui,
            Service::Core => &self.core,
            Service::Security => &self.security,
            Service::Files => &self.files,
        }
    }
}

/// A function's argument names, and when they were read.
type KnownInputs = (Instant, Arc<Vec<String>>);

/// A server that is gone is given up on soon, and the next one asked (`Upstream::send`): the system's own wait is over a minute.
const CONNECT: Duration = Duration::from_secs(3);

/// How long a function's argument names are kept.
const INPUTS_KEPT: Duration = Duration::from_secs(300);

fn unreachable_core(e: anyhow::Error) -> AnswerError {
    tracing::warn!(error = %e, "core did not answer");
    AnswerError::status("The platform did not answer. Nothing says whether it was done: read before trying again.", 504)
}

impl PlatformCalls {
    pub fn new(core: Upstream, builder: Builder, timeout: Duration) -> Result<Self> {
        Ok(Self { http: reqwest::Client::builder().timeout(timeout).connect_timeout(CONNECT).build()?, core, builder, inputs: Arc::default() })
    }

    /// A checked request to the platform's own APIs: its answer, and the version of the draft it is about.
    pub async fn build(&self, person: &Person, b: &Build) -> Result<(Value, Option<i64>), AnswerError> {
        let method = reqwest::Method::from_bytes(b.method.as_bytes()).map_err(|_| AnswerError::new("Not a method"))?;
        let form = b.file.as_ref().map(|f| f.form());
        let resp = self
            .builder
            .of(b.service)
            .send(&b.path, |base| {
                let rb = person.sign(self.http.request(method.clone(), format!("{base}{}", b.path)).query(&b.query));
                match (&form, &b.body) {
                    (Some((kind, body)), _) => rb.header("content-type", kind).body(body.clone()),
                    (None, Value::Null) if b.method == "GET" || b.method == "DELETE" => rb,
                    (None, body) => rb.json(body),
                }
            })
            .await
            .map_err(unreachable_core)?;
        let version = resp.headers().get("x-draft-version").and_then(|v| v.to_str().ok()?.parse().ok());
        Ok((self.json(resp).await?, version))
    }

    async fn built_read(&self, person: &Person, s: Service, path: &str, draft: bool) -> Result<Value, AnswerError> {
        let query: &[(&str, &str)] = if draft { &[("draft", "true")] } else { &[] };
        let resp = self.builder.of(s).send(path, |base| person.sign(self.http.get(format!("{base}{path}")).query(query))).await.map_err(unreachable_core)?;
        self.json(resp).await
    }

    /// The app an object is kept under, and its name.
    pub async fn built_object(&self, person: &Person, s: Service, path: &str) -> Result<(String, Option<String>), AnswerError> {
        let found = self.built_read(person, s, path, true).await?;
        let text = |k: &str| found.get(k).and_then(Value::as_str).map(str::to_string);
        text("appCode").map(|a| (a, text("name"))).ok_or_else(|| AnswerError::status("There is no such object, or this person may not see it.", 404))
    }

    /// The `appType` of an app this person may see; blank when it has none.
    pub async fn app_type(&self, person: &Person, app: &str) -> Result<String, AnswerError> {
        let found = self.built_read(person, Service::Security, &format!("/api/security/applications/appCode/{app}"), false).await?;
        Ok(found.get("appType").and_then(Value::as_str).unwrap_or("").to_string())
    }

    async fn json(&self, resp: reqwest::Response) -> Result<Value, AnswerError> {
        let status = resp.status().as_u16();
        let body = resp.bytes().await.map_err(|e| unreachable_core(e.into()))?;
        let value: Value = if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap_or(Value::Null) };
        if (200..300).contains(&status) {
            return Ok(value);
        }
        let said = value.get("message").and_then(Value::as_str).filter(|m| !m.is_empty());
        Err(AnswerError::status(
            match (status, said) {
                (401, _) => "The person's sign-in has ended.".to_string(),
                (_, Some(m)) => m.chars().take(1000).collect(),
                (403, None) => "This person is not allowed to do that.".to_string(),
                _ => format!("The platform answered {status}."),
            },
            status,
        ))
    }

    /// The app's agent, as this person's company has it. `None`: there is none.
    pub async fn agent(&self, person: &Person, name: &str, draft: bool) -> Result<Option<Value>, AnswerError> {
        let path = format!("/api/core/internal/agents/{name}");
        let person = Person { draft: person.draft || draft, ..person.clone() };
        let resp = self.core.send(&path, |base| person.sign(self.http.get(format!("{base}{path}")))).await.map_err(unreachable_core)?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        self.json(resp).await.map(Some)
    }

    /// Runs `Namespace.name`. Its answer is a list of events: an `error` event is a refusal though
    /// the HTTP status is 200.
    pub async fn function(&self, person: &Person, name: &str, args: &Map<String, Value>) -> Result<Value, AnswerError> {
        let (namespace, short) = name.rsplit_once('.').ok_or_else(|| AnswerError::new("Not a function name"))?;
        let path = format!("/api/core/function/execute/{namespace}/{short}");
        let resp = self
            .core
            .send(&path, |base| person.sign(self.http.post(format!("{base}{path}")).json(args)))
            .await
            .map_err(unreachable_core)?;
        events_value(self.json(resp).await?)
    }

    /// A request through one of the app's stored connections, as `{status, headers, data}`. Another
    /// company's refusal is an answer too: the script reads what it said.
    pub async fn connection(&self, person: &Person, args: &Map<String, Value>) -> Result<Value, AnswerError> {
        let path = "/api/core/function/execute/CoreServices.REST/CallRequest";
        let resp = self
            .core
            .send(path, |base| person.sign(self.http.post(format!("{base}{path}")).json(args)))
            .await
            .map_err(unreachable_core)?;
        connection_value(self.json(resp).await?)
    }

    /// One page of a storage.
    pub async fn query(&self, person: &Person, storage: &str, query: &Value) -> Result<Value, AnswerError> {
        let path = format!("/api/core/data/{storage}/query");
        let resp = self
            .core
            .send(&path, |base| person.sign(self.http.post(format!("{base}{path}")).json(query)))
            .await
            .map_err(unreachable_core)?;
        self.json(resp).await
    }

    /// The names of a function's arguments, kept a few minutes. Empty when they cannot be told.
    pub async fn inputs(&self, person: &Person, name: &str) -> Arc<Vec<String>> {
        let key = format!(
            "{}|{}|{name}",
            person.caller.app_code.as_deref().unwrap_or(""),
            person.caller.client_code.as_deref().unwrap_or(&person.client_code)
        );
        if let Some(found) = self.inputs.get(&key).filter(|e| e.0.elapsed() < INPUTS_KEPT) {
            return found.1.clone();
        }
        match self.signature(person, name).await {
            Ok(s) => {
                let names = s.get("inputs").and_then(Value::as_object).map(|o| o.keys().cloned().collect()).unwrap_or_default();
                let names = Arc::new(names);
                self.inputs.insert(key, (Instant::now(), Arc::clone(&names)));
                names
            }
            Err(e) => {
                tracing::warn!(function = name, error = ?e, "arguments not checked: the function's description could not be read");
                Arc::default()
            }
        }
    }

    /// A function's own description: inputs, and what its `output` event holds.
    pub async fn signature(&self, person: &Person, name: &str) -> Result<Value, AnswerError> {
        let (namespace, short) = name.rsplit_once('.').ok_or_else(|| AnswerError::new("Not a function name"))?;
        let path = "/api/core/functions/repositoryFind";
        let app = person.caller.app_code.as_deref().unwrap_or("");
        let client = person.caller.client_code.as_deref().unwrap_or(&person.client_code);
        let query = [("appCode", app), ("clientCode", client), ("namespace", namespace), ("name", short)];
        let resp = self
            .core
            .send(path, |base| person.sign(self.http.get(format!("{base}{path}")).query(&query)))
            .await
            .map_err(unreachable_core)?;
        let def = self.json(resp).await?;
        let inputs: Map<String, Value> = def
            .get("parameters")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(k, p)| (k.clone(), p.get("schema").map(brief).unwrap_or(Value::Null)))
            .collect();
        let output = def.pointer("/events/output/parameters").and_then(Value::as_object);
        let output: Map<String, Value> = output.into_iter().flatten().map(|(k, s)| (k.clone(), brief(s))).collect();
        Ok(json!({ "inputs": inputs, "output": output }))
    }
}

/// A schema cut to what a caller needs: type, default, choices, and the same of what is inside.
fn brief(schema: &Value) -> Value {
    let Some(o) = schema.as_object() else { return Value::Null };
    let mut out = Map::new();
    for key in ["type", "description", "defaultValue", "enums", "ref"] {
        if let Some(v) = o.get(key).filter(|v| !v.is_null()) {
            out.insert(key.to_string(), v.clone());
        }
    }
    if let Some(p) = o.get("properties").and_then(Value::as_object) {
        out.insert("properties".into(), Value::Object(p.iter().map(|(k, s)| (k.clone(), brief(s))).collect()));
    }
    Value::Object(out)
}

/// What a function gave back, or why it refused.
fn events_value(events: Value) -> Result<Value, AnswerError> {
    let Some(list) = events.as_array() else {
        return Err(AnswerError::new("The function answered something unexpected."));
    };
    let named = |n: &str| list.iter().find(|e| e.get("name").and_then(Value::as_str) == Some(n));
    if let Some(e) = named("error") {
        return Err(refusal(e.get("result").unwrap_or(&Value::Null)));
    }
    let Some(o) = named("output") else {
        return Err(AnswerError::new("The function finished without an output."));
    };
    let result = o.get("result").cloned().unwrap_or(Value::Null);
    Ok(match result {
        Value::Object(mut m) if m.contains_key("result") => m.remove("result").unwrap_or(Value::Null),
        other => other,
    })
}

fn connection_value(events: Value) -> Result<Value, AnswerError> {
    let list = events.as_array().cloned().unwrap_or_default();
    let answered = list.iter().find_map(|e| {
        let r = e.get("result").filter(|r| r.get("statusCode").is_some_and(Value::is_number))?;
        let status = r["statusCode"].as_f64()? as u64;
        Some(json!({ "status": status, "headers": plain_headers(&r["headers"]), "data": r.get("data").cloned().unwrap_or(Value::Null) }))
    });
    answered.ok_or_else(|| match events_value(events) {
        Err(e) => e,
        Ok(_) => AnswerError::new("The connection gave no answer."),
    })
}

/// The few headers of an answer worth passing on; the rest may hold cookies and ids.
fn plain_headers(h: &Value) -> Value {
    const KEPT: &[&str] = &["content-type", "link", "retry-after", "etag", "x-ratelimit-remaining", "x-ratelimit-reset", "x-business-use-case-usage", "x-app-usage"];
    let one = |v: &Value| v.as_str().map(str::to_string).or_else(|| Some(v.as_array()?.first()?.as_str()?.to_string()));
    let kept = h.as_object().into_iter().flatten().filter_map(|(k, v)| {
        let k = k.to_ascii_lowercase();
        KEPT.contains(&k.as_str()).then(|| Some((k, json!(one(v)?))))?
    });
    Value::Object(kept.collect())
}

/// The words of an `error` event: `{status, reason, message}`, or the same one level down.
fn refusal(result: &Value) -> AnswerError {
    let inner = ["data", "result"].iter().find_map(|k| result.get(*k).filter(|v| v.is_object())).unwrap_or(result);
    let text = |k: &str| inner.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
    let status = inner.get("status").and_then(|s| s.as_u64().or_else(|| s.as_str()?.parse().ok())).map(|s| s as u16);
    let message = match (text("message"), text("reason")) {
        (Some(m), Some(r)) if !m.contains(r) => format!("{m} ({r})"),
        (Some(m), _) => m.to_string(),
        (None, Some(r)) => r.to_string(),
        (None, None) => inner.as_str().map(str::to_string).unwrap_or_else(|| inner.to_string()),
    };
    AnswerError { message, status }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_event_is_a_refusal_though_the_call_was_200() {
        let e = events_value(json!([{"name": "error", "result": {"result": {"status": "404", "reason": "NO_DEAL", "message": "No such deal"}}}]));
        assert_eq!(e.unwrap_err(), AnswerError::status("No such deal (NO_DEAL)", 404));
    }

    #[test]
    fn the_output_loses_its_wrapper() {
        assert_eq!(events_value(json!([{"name": "output", "result": {"result": {"content": [1]}}}])).unwrap(), json!({"content": [1]}));
        assert_eq!(events_value(json!([{"name": "output", "result": {"a": 1, "b": 2}}])).unwrap(), json!({"a": 1, "b": 2}));
        assert!(events_value(json!([])).is_err());
        assert!(events_value(json!({"message": "x"})).is_err());
    }

    #[test]
    fn a_schema_is_cut_to_what_a_caller_needs() {
        let s = json!({"type": ["OBJECT"], "namespace": "_", "version": 1, "properties": {"id": {"type": ["STRING"], "version": 1}}});
        assert_eq!(brief(&s), json!({"type": ["OBJECT"], "properties": {"id": {"type": ["STRING"]}}}));
    }
}
