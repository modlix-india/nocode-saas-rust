//! `CoreServices.Configuration.*` (Rust only, LZT-2828).
//!
//! - `Get(name)`: the `value` of the calling app's configuration `name` as the calling client
//!   resolves it (its company's override merged onto the app's), on the request's surface;
//!   `found` false and a null `value` when there is none. The app is the running definition's
//!   (else the url's), the client the url's (a signed-in tenant's own on a shared host, as any
//!   definition read). It reads only the calling app's configurations and needs no authority:
//!   an app's functions read their own settings ([`crate::configuration`]). Only inside a
//!   running definition: called straight from the execute route it is refused (403), so an
//!   anonymous caller cannot read an app's settings by naming them.

use std::sync::Arc;

use async_trait::async_trait;
use kirun::json::schema::Schema;
use kirun::model::{Event, FunctionOutput, Parameter};
use kirun::model::FunctionSignature;
use kirun::{Map, Value};
use overridable::JMap;

use super::support::{output_map, required_argument, server_function_only};
use super::{arg_string, Core, CoreFunction};
use crate::context;
use crate::error::CoreError;
use crate::storage::defs::StorageDefs;

const NAMESPACE: &str = "CoreServices.Configuration";

/// Where `Get` reads a configuration: [`StorageDefs::configuration`].
#[async_trait]
pub trait ConfigurationSource: Send + Sync {
    async fn configuration(&self, name: &str, app_code: &str, client_code: &str) -> Result<Option<JMap>, CoreError>;
}

#[async_trait]
impl ConfigurationSource for StorageDefs {
    async fn configuration(&self, name: &str, app_code: &str, client_code: &str) -> Result<Option<JMap>, CoreError> {
        StorageDefs::configuration(self, name, app_code, client_code).await
    }
}

pub fn all(defs: &Arc<StorageDefs>) -> Vec<Arc<dyn kirun::function::Function>> {
    vec![Arc::new(Core(Get::new(defs.clone())))]
}

pub struct Get {
    signature: FunctionSignature,
    source: Arc<dyn ConfigurationSource>,
}

impl Get {
    pub const FULL_NAME: &'static str = "CoreServices.Configuration.Get";

    pub fn new(source: Arc<dyn ConfigurationSource>) -> Self {
        let outputs: Map<Schema> = [("value", Schema::of_any("value")), ("found", Schema::of_boolean("found"))]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        Self {
            signature: FunctionSignature::new("Get")
                .set_namespace(NAMESPACE)
                .set_parameters([Parameter::of_entry("name", Schema::of_string("name"), false)].into_iter().collect())
                .set_events(Map::from([Event::output_event_map_entry(outputs)])),
            source,
        }
    }
}

/// The calling app and client: the running definition's app, else the url's; the url's client.
fn caller_codes() -> (String, String) {
    let auth = context::authentication();
    let app = context::owner_app_code().filter(|a| !a.trim().is_empty()).or_else(|| auth.url_app_code().map(str::to_string)).unwrap_or_default();
    let client = auth.url_client_code().or(auth.client_code()).unwrap_or_default().to_string();
    (app, client)
}

#[async_trait]
impl CoreFunction for Get {
    fn signature(&self) -> &FunctionSignature {
        &self.signature
    }

    async fn internal_execute(&self, args: &Map<Value>) -> Result<FunctionOutput, CoreError> {
        if !context::in_kirun() {
            return Err(server_function_only(Self::FULL_NAME));
        }
        let name = arg_string(args, "name")?.trim().to_string();
        if name.is_empty() {
            return Err(required_argument("name"));
        }
        let (app, client) = caller_codes();
        if app.trim().is_empty() || client.trim().is_empty() {
            return Ok(output_map([("value", Value::Null), ("found", Value::Bool(false))]));
        }
        let found = self.source.configuration(&name, &app, &client).await?;
        Ok(match found {
            Some(c) => {
                let value = c.get("value").map(|v| crate::storage::defs::jvalue(v).to_json()).unwrap_or(Value::Null);
                output_map([("value", value), ("found", Value::Bool(true))])
            }
            None => output_map([("value", Value::Null), ("found", Value::Bool(false))]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{RequestContext, RunScope};

    struct Fake;

    #[async_trait]
    impl ConfigurationSource for Fake {
        async fn configuration(&self, name: &str, app: &str, client: &str) -> Result<Option<JMap>, CoreError> {
            Ok(match (name, app, client) {
                ("phoneRules", "lz", "FIN") => match overridable::json::parse(br#"{"name":"phoneRules","value":{"rules":{"phone":{"mask":"full","chars":4}}}}"#).unwrap() {
                    overridable::JValue::Object(m) => Some(m),
                    _ => None,
                },
                _ => None,
            })
        }
    }

    fn ctx(app: &str, client: &str) -> Arc<RequestContext> {
        let mut auth = crate::auth::Authentication::default();
        auth.ca.url_app_code = Some(app.into());
        auth.ca.url_client_code = Some(client.into());
        Arc::new(RequestContext { auth: Arc::new(auth), ..Default::default() })
    }

    fn result(out: FunctionOutput) -> Map<Value> {
        let mut out = out;
        out.next().unwrap().get_result().clone()
    }

    /// Runs `f` inside a definition of `owner` (none: the url's app) on a request for `app`, `client`.
    async fn in_run<F: std::future::Future>(app: &str, client: &str, owner: Option<&str>, f: F) -> F::Output {
        let scope = RunScope { owner_app_code: owner.map(str::to_string), ..Default::default() };
        context::with_request(ctx(app, client), context::with_run(scope, f)).await
    }

    #[tokio::test]
    async fn get_reads_the_calling_apps_configuration() {
        let f = Get::new(Arc::new(Fake));
        assert_eq!(f.signature().get_full_name(), Get::FULL_NAME);
        let args = |n: &str| Map::from([("name".to_string(), Value::String(n.into()))]);
        let r = result(in_run("lz", "FIN", None, f.internal_execute(&args("phoneRules"))).await.unwrap());
        assert_eq!(r["found"], Value::Bool(true));
        assert_eq!(r["value"], serde_json::json!({"rules": {"phone": {"mask": "full", "chars": 4}}}));
        let r = result(in_run("lz", "FIN", None, f.internal_execute(&args("nope"))).await.unwrap());
        assert_eq!((r["found"].clone(), r["value"].clone()), (Value::Bool(false), Value::Null));
        // Another app's caller reads its own app's, never this one's.
        let r = result(in_run("other", "FIN", None, f.internal_execute(&args("phoneRules"))).await.unwrap());
        assert_eq!(r["found"], Value::Bool(false));
        // The running definition's app wins over the url's.
        let r = result(in_run("other", "FIN", Some("lz"), f.internal_execute(&args("phoneRules"))).await.unwrap());
        assert_eq!(r["found"], Value::Bool(true));
        // A run outside a request has no app to read.
        let r = result(context::with_run(RunScope::default(), f.internal_execute(&args("phoneRules"))).await.unwrap());
        assert_eq!(r["found"], Value::Bool(false));
        assert!(in_run("lz", "FIN", None, f.internal_execute(&args(" "))).await.is_err());
    }

    #[tokio::test]
    async fn get_outside_a_running_definition_is_refused() {
        let f = Get::new(Arc::new(Fake));
        let args = Map::from([("name".to_string(), Value::String("phoneRules".into()))]);
        // Straight from the execute route (a request, no run), as an anonymous caller: 403.
        let err = context::with_request(ctx("lz", "FIN"), f.internal_execute(&args)).await.unwrap_err();
        assert_eq!(err.status(), axum::http::StatusCode::FORBIDDEN);
        assert!(err.text().contains(Get::FULL_NAME), "{}", err.text());
        // Nor outside any request.
        assert_eq!(f.internal_execute(&args).await.unwrap_err().status(), axum::http::StatusCode::FORBIDDEN);
    }
}
