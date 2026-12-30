//! The core functions over `crates/connections` and the publishers: `CoreServices.REST.*`
//! (`CallRequest` and its five method-fixed forms), `CoreServices.Email.SendEmail`,
//! `CoreServices.AI.Chat`, `CoreServices.Notification.SendNotification` and
//! `CoreServices.Event.CreateEvent`, and the Rust-only
//! `CoreServices.Notification.SendDataNotification`.
//!
//! Each reads its arguments as the Java class does, then hands the work to the library with
//! the caller from the request context. Like the Java classes, all but the REST ones ask
//! `ContextView.get(DefinitionFunction.CONTEXT_KEY)`, which fails outside a definition.

use std::sync::Arc;

use async_trait::async_trait;
use connections::ai::{chat_function, ChatOutcome};
use connections::email::{attachment_sources, send_email_function, AttachmentFiles, Attachments, Copies, EmailContext};
use connections::error::ConnResult;
use connections::mq::{jackson_authentication, EventMessage};
use connections::notification::{DataNotificationRequest, NotificationRequest};
use connections::rest::call::{self, CallArgs};
use kirun::function::Function;
use kirun::model::{EventResult, FunctionOutput, FunctionSignature};
use kirun::{Map as KMap, Value};
use serde_json::{json, Map};

use super::support::{empty_result, output_map, require_context_key, Java, JavaFunction};
use super::{arg_string, java_sig, Core, CoreFunction};
use crate::clients::SecurityCalls;
use crate::context;
use crate::error::CoreError;
use crate::files_calls::FilesCalls;
use crate::integrations::{caller, conn_error, core_error, Integrations};
use crate::storage::defs::Catalog;

/// `makeRESTFunctions`, `makeEmailFunctions` and `makeCreateEventFunction`'s functions, and the
/// notification and AI ones, each list in Java's order.
pub fn rest(integrations: &Arc<Integrations>) -> Vec<Arc<dyn Function>> {
    [
        ("CoreServices.REST.GetRequest", "GET"),
        ("CoreServices.REST.PostRequest", "POST"),
        ("CoreServices.REST.PutRequest", "PUT"),
        ("CoreServices.REST.PatchRequest", "PATCH"),
        ("CoreServices.REST.DeleteRequest", "DELETE"),
        ("CoreServices.REST.CallRequest", ""),
    ]
    .into_iter()
    .map(|(full, method)| Java::function(CallRequest { full, method, integrations: integrations.clone() }))
    .collect()
}

pub fn email(integrations: &Arc<Integrations>, files: &Arc<FilesCalls>) -> Vec<Arc<dyn Function>> {
    vec![Java::function(SendEmail { integrations: integrations.clone(), files: files.clone() })]
}

pub fn create_event(integrations: &Arc<Integrations>, defs: &Arc<dyn Catalog>) -> Vec<Arc<dyn Function>> {
    vec![Java::function(CreateEvent { integrations: integrations.clone(), defs: defs.clone() })]
}

pub fn notification(integrations: &Arc<Integrations>) -> Vec<Arc<dyn Function>> {
    vec![Java::function(SendNotification(integrations.clone())), Arc::new(Core(SendDataNotification::new(integrations.clone())))]
}

pub fn ai(integrations: &Arc<Integrations>) -> Vec<Arc<dyn Function>> {
    vec![Java::function(Chat(integrations.clone()))]
}

fn object(args: &KMap<Value>, name: &str) -> Result<Map<String, Value>, CoreError> {
    match args.get(name) {
        Some(Value::Object(o)) => Ok(o.clone()),
        Some(other) => Err(CoreError::unknown(format!("Not a JSON Object: {}", crate::gson::element_to_string(other)))),
        None => Err(CoreError::unknown(format!(
            "Cannot invoke \"com.google.gson.JsonElement.getAsJsonObject()\" because the return value of \"java.util.Map.get(Object)\" is null ({name})"
        ))),
    }
}

/// `getAsInt()` / `getAsBoolean()` of a validated argument.
fn int(args: &KMap<Value>, name: &str) -> Result<i32, CoreError> {
    match args.get(name) {
        Some(Value::Number(n)) => Ok(n.as_i64().map(|i| i as i32).or_else(|| n.as_f64().map(|f| f as i32)).unwrap_or(0)),
        Some(Value::String(s)) => s.trim().parse().map_err(|_| CoreError::unknown(format!("For input string: \"{s}\""))),
        _ => Err(CoreError::unknown(format!("{name} is not a number"))),
    }
}

fn boolean(args: &KMap<Value>, name: &str) -> bool {
    match args.get(name) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

// --- CoreServices.REST -------------------------------------------------------------------------

/// PLAT-604: the execute route is open, so outside a definition a `CoreServices.REST.*` call
/// would let an anonymous caller use the host client's stored connection credentials. Inside a
/// definition the definition decides; a direct call needs a signed-in caller (the page editor's
/// section list calls `GetRequest` directly while signed in).
fn require_signed_in_outside_definition(full: &str) -> Result<(), CoreError> {
    if context::in_kirun() || context::request().is_some_and(|r| r.auth.is_authenticated()) {
        return Ok(());
    }
    Err(super::support::forbidden("COMMON.SIGN_IN_REQUIRED", format!("{full} needs a signed-in caller outside a server function"))
        .param("function", full.to_string()))
}

/// XCLIENT-AUDIT F1 (2026-11-28): which client's stored connection (credentials, API keys,
/// OAuth tokens) a `CoreServices.REST.*`, `Email.SendEmail` or `AI.Chat` step may use. The
/// codes are resolved as the connections library resolves them (`appCode` else the url's app,
/// `clientCode` else the caller's own client); then the acting client must be that client or
/// manage it, and must be allowed to use the app:
/// - inside a stored definition the acting client is the client owning the definition's
///   resolved copy (an app's server function acts for the app's tenants because the app's
///   owner manages them; a function a client wrote in its own app acts only for it and below);
///   the app is usable when it is the definition's own app, else when the acting client may
///   read it;
/// - outside one (a direct execution, signed in) the acting client is the token's client; the
///   app is usable when the token was issued for it, else when that client may read it.
///
/// Java let any caller name any client here, and the connection's stored credentials went out
/// for it.
pub(crate) async fn check_connection_client(security: &SecurityCalls, full: &str, app_arg: &str, client_arg: &str) -> Result<(), CoreError> {
    check_acting_client(security, full, app_arg, client_arg, "CORE.CONNECTION_CLIENT_FORBIDDEN", "use the connections of").await
}

/// [`check_connection_client`]'s rule, refusing with `code` and "<full> may not <doing> client
/// <client> in app <app>: <why>". Shared by every function that acts as another client of an
/// app: the connection functions and `CoreServices.Event.CreateEvent` (PLAT-556).
async fn check_acting_client(
    security: &SecurityCalls,
    full: &str,
    app_arg: &str,
    client_arg: &str,
    code: &'static str,
    doing: &str,
) -> Result<(), CoreError> {
    let Some(r) = context::request() else { return Ok(()) };
    let auth = &r.auth;
    let blank = |s: &str| s.trim().is_empty();
    let app = if blank(app_arg) { auth.url_app_code().unwrap_or_default().to_string() } else { app_arg.to_string() };
    let own = auth.client_code().unwrap_or_default().to_string();
    let client = if blank(client_arg) { own.clone() } else { client_arg.to_string() };
    if blank(&client) || blank(&app) {
        // Nothing resolves: the library answers "Connection Not found".
        return Ok(());
    }
    let in_definition = context::in_kirun();
    let acting = if in_definition { context::owner_client_code().unwrap_or_else(|| own.clone()) } else { own.clone() };
    let refuse = |why: &str| {
        super::support::forbidden(code, format!("{full} may not {doing} client {client} in app {app}: {why}"))
        .param("function", full.to_string())
        .param("client", client.clone())
        .param("app", app.clone())
    };
    let related = client == acting
        || acting == "SYSTEM"
        || security.does_client_manage_client_code(&acting, &client).await?.unwrap_or(false);
    if !related {
        return Err(refuse("the client is not the caller's own or one it manages"));
    }
    let usable = acting == "SYSTEM"
        || if in_definition { context::owner_app_code().is_some_and(|o| o == app) } else { auth.verified_app_code() == Some(app.as_str()) };
    if usable || security.has_read_access(&app, &acting).await?.unwrap_or(false) {
        return Ok(());
    }
    Err(refuse("the caller's client has no access to the app"))
}

pub struct CallRequest {
    full: &'static str,
    /// Empty for `CallRequest`, which takes the method as an argument.
    method: &'static str,
    integrations: Arc<Integrations>,
}

#[async_trait]
impl JavaFunction for CallRequest {
    fn full_name(&self) -> &'static str {
        self.full
    }

    async fn run(&self, args: &KMap<Value>) -> Result<FunctionOutput, CoreError> {
        let app_code = arg_string(args, "appCode")?;
        // Rust only: a file `FileToBase64` set aside for this call (`forUpload`) goes in here.
        let mut payload = args.get("payload").cloned();
        let client_code = arg_string(args, "clientCode")?;
        let url = arg_string(args, "url")?;
        let method = if self.method.is_empty() { arg_string(args, "methodName")? } else { self.method.to_string() };
        let connection_name = arg_string(args, "connectionName")?;
        let timeout = int(args, "timeout")?;
        let download = boolean(args, "downloadAsAFile");
        let headers = object(args, "headers")?;
        let path_params = object(args, "pathParams")?;
        let query_params = object(args, "queryParams")?;
        let ignore = boolean(args, "ignoreConnectionHeaders");
        let file = |n: &str| if download { arg_string(args, n) } else { Ok(String::new()) };
        let call_args = CallArgs {
            connection_name,
            url,
            app_code,
            client_code,
            headers,
            query_params,
            path_params,
            ignore_connection_headers: ignore,
            timeout,
            method,
            payload: None,
            download_as_a_file: download,
            file_name: file("fileName")?,
            file_location: file("fileLocation")?,
            file_client_code: file("fileClientCode")?,
            file_type: file("fileType")?,
            file_override: download && boolean(args, "fileOverride"),
        };
        require_signed_in_outside_definition(self.full)?;
        check_connection_client(&self.integrations.checks.security, self.full, &call_args.app_code, &call_args.client_code).await?;
        let downloads = self.integrations.downloads.as_deref().map(|d| d as &dyn call::DownloadSink);
        if let (Some(p), Some(req)) = (payload.as_mut(), context::request()) {
            req.set_aside.fill(p);
        }
        let events = call::call_with_payload(&self.integrations.connections, &caller(), &call_args, payload, downloads).await.map_err(core_error)?;
        match events {
            Some(events) => Ok(FunctionOutput::new(
                events.into_iter().map(|e| EventResult::of(e.name, e.result.into_iter().collect())).collect(),
            )),
            None => Err(empty_result(self.full)),
        }
    }
}

// --- CoreServices.Email.SendEmail ----------------------------------------------------------------

/// `attachments` is Rust only: stored files (read through the files service as the caller's
/// client, as `FileToBase64` reads them) or inline content. So are `cc` and `bcc`: addresses
/// separated by `,` or `;`, or an array of them, refused (400) when one is not an address.
pub struct SendEmail {
    integrations: Arc<Integrations>,
    files: Arc<FilesCalls>,
}

/// Stored attachments read as `FileToBase64` reads a file: for the caller's client (else the
/// URL's), which the files service checks manages the file's client.
struct FileAttachments<'a> {
    files: &'a FilesCalls,
    client_code: Option<String>,
}

#[async_trait]
impl AttachmentFiles for FileAttachments<'_> {
    async fn read_base64(&self, url: &str, secured: bool) -> ConnResult<Option<String>> {
        let kind = if secured { "secured" } else { "static" };
        self.files.read_file_as_base64(kind, self.client_code.as_deref(), url, Some(true)).await.map_err(conn_error)
    }
}

#[async_trait]
impl JavaFunction for SendEmail {
    fn full_name(&self) -> &'static str {
        "CoreServices.Email.SendEmail"
    }

    async fn run(&self, args: &KMap<Value>) -> Result<FunctionOutput, CoreError> {
        let app_code = arg_string(args, "appCode")?;
        let client_code = arg_string(args, "clientCode")?;
        let connection_name = arg_string(args, "connectionName")?;
        let template_name = arg_string(args, "templateName")?;
        let data = object(args, "templateData")?;
        let sources = attachment_sources(args.get("attachments")).map_err(core_error)?;
        let copies = Copies::from_args(args.get("cc"), args.get("bcc")).map_err(core_error)?;
        require_context_key()?;
        check_connection_client(&self.integrations.checks.security, self.full_name(), &app_code, &client_code).await?;
        let i = &self.integrations;
        let ctx = EmailContext {
            connections: i.connection_docs.as_ref(),
            templates: i.templates.as_ref(),
            http: &i.connections.provider_http,
            sendgrid_url: &i.connections.config.sendgrid_url,
            block_private_targets: i.connections.config.block_private_targets,
        };
        let reader = context::request().map(|req| FileAttachments {
            files: &self.files,
            client_code: req.auth.client_code().or(req.auth.url_client_code()).map(str::to_string),
        });
        let attachments = Attachments { sources, files: reader.as_ref().map(|r| r as &dyn AttachmentFiles) };
        let address = args.get("address");
        let sent = send_email_function(&ctx, &caller(), &app_code, &client_code, Some(&connection_name), &template_name, address, &data, &attachments, &copies)
            .await
            .map_err(core_error)?;
        match sent {
            Some(b) => Ok(output_map([("sent", Value::Bool(b))])),
            None => Err(empty_result(self.full_name())),
        }
    }
}

// --- CoreServices.AI.Chat --------------------------------------------------------------------------

pub struct Chat(Arc<Integrations>);

#[async_trait]
impl JavaFunction for Chat {
    fn full_name(&self) -> &'static str {
        "CoreServices.AI.Chat"
    }

    async fn run(&self, args: &KMap<Value>) -> Result<FunctionOutput, CoreError> {
        let app_code = arg_string(args, "appCode")?;
        let client_code = arg_string(args, "clientCode")?;
        let connection_name = arg_string(args, "connectionName")?;
        let prompt = arg_string(args, "prompt")?;
        require_context_key()?;
        check_connection_client(&self.0.checks.security, self.full_name(), &app_code, &client_code).await?;
        let c = &self.0.connections;
        let outcome = chat_function(
            self.0.connection_docs.as_ref(),
            &c.provider_http,
            &c.config.openai_base_url,
            &caller(),
            &app_code,
            &client_code,
            &connection_name,
            &prompt,
        )
        .await;
        match outcome {
            ChatOutcome::Response(v) => Ok(output_map([("response", v)])),
            ChatOutcome::Failed(message) => {
                let mut error = KMap::new();
                error.insert("error".to_string(), Value::String(message));
                let mut out = KMap::new();
                out.insert("response".to_string(), Value::String(String::new()));
                Ok(FunctionOutput::new(vec![EventResult::of("error", error), EventResult::output_of(out)]))
            }
            ChatOutcome::NoOutput => Err(empty_result(self.full_name())),
        }
    }
}

// --- CoreServices.Notification.SendNotification --------------------------------------------------

pub struct SendNotification(Arc<Integrations>);

/// `getAsBigInteger()`.
fn big_integer(args: &KMap<Value>, name: &str) -> Result<i128, CoreError> {
    match args.get(name) {
        Some(Value::Number(n)) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
            .ok_or_else(|| CoreError::unknown(format!("For input string: \"{}\"", crate::gson::number_to_java_string(n)))),
        Some(Value::String(s)) => s.trim().parse().map_err(|_| CoreError::unknown(format!("For input string: \"{s}\""))),
        _ => Err(CoreError::unknown(format!("{name} is not a number"))),
    }
}

fn non_empty(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

#[async_trait]
impl JavaFunction for SendNotification {
    fn full_name(&self) -> &'static str {
        "CoreServices.Notification.SendNotification"
    }

    async fn run(&self, args: &KMap<Value>) -> Result<FunctionOutput, CoreError> {
        let app_code = arg_string(args, "appCode")?;
        let client_code = arg_string(args, "clientCode")?;
        let target_id = big_integer(args, "targetId")?;
        let target_code = arg_string(args, "targetCode")?;
        let target_type = arg_string(args, "targetType")?;
        let connection_name = arg_string(args, "connectionName")?;
        let filter_authorization = arg_string(args, "filterAuthorization")?;
        let notification_name = arg_string(args, "notificationName")?;
        let notification_category = arg_string(args, "notificationCategory")?;
        let payload = object(args, "payload")?;
        require_context_key()?;
        let req = NotificationRequest {
            app_code: non_empty(app_code),
            client_code: non_empty(client_code),
            connection_name: Some(connection_name),
            target_id: Some(target_id),
            target_code: non_empty(target_code),
            target_type,
            filter_authorization: non_empty(filter_authorization),
            notification_name: Some(notification_name),
            notification_category: Some(notification_category),
            payload: Some(payload),
        };
        let sent = self.0.mq.send_notification(self.0.checks.as_ref(), &caller(), req).await?;
        Ok(output_map([("sent", Value::Bool(sent.unwrap_or(false)))]))
    }
}

// --- CoreServices.Notification.SendDataNotification ----------------------------------------------

/// A push to the open streams of the target's users (one user, or the users of a client,
/// optionally only those holding `filterAuthorization`) that is never stored: no in-app row, no
/// bell entry. Users who are not online miss it. Rust only; the target and access rules are
/// `SendNotification`'s, and the notification service delivers it as an SSE event named
/// `eventName` with `{event, data, id, sentAt}`.
pub struct SendDataNotification {
    integrations: Arc<Integrations>,
    signature: FunctionSignature,
}

/// `SendDataNotification`'s signature, written as `repositoryFind` answers it.
pub fn data_notification_signature() -> FunctionSignature {
    let text = |name: &str, default: Value| {
        json!({"schema": {"namespace": "_", "name": name, "version": 1, "type": "STRING", "defaultValue": default},
               "parameterName": name, "variableArgument": false, "type": "EXPRESSION"})
    };
    let mut target_type = text("targetType", json!("User Id"));
    target_type["schema"]["enums"] = json!(["User Id", "Client Id", "Client Code"]);
    let mut event_name = text("eventName", Value::Null);
    event_name["schema"].as_object_mut().map(|m| m.remove("defaultValue"));
    let v = json!({
        "namespace": "CoreServices.Notification",
        "name": "SendDataNotification",
        "parameters": {
            "appCode": text("appCode", json!("")),
            "clientCode": text("clientCode", json!("")),
            "targetType": target_type,
            "targetId": {"schema": {"namespace": "_", "name": "targetId", "version": 1, "type": ["FLOAT", "DOUBLE", "LONG", "INTEGER"], "defaultValue": 0},
                         "parameterName": "targetId", "variableArgument": false, "type": "EXPRESSION"},
            "targetCode": text("targetCode", json!("")),
            "filterAuthorization": text("filterAuthorization", json!("")),
            "eventName": event_name,
            "data": {"schema": {"namespace": "_", "name": "data", "version": 1,
                                "type": ["INTEGER", "LONG", "FLOAT", "DOUBLE", "STRING", "BOOLEAN", "ARRAY", "OBJECT", "NULL"]},
                     "parameterName": "data", "variableArgument": false, "type": "EXPRESSION"},
            "ttlSeconds": {"schema": {"namespace": "_", "name": "ttlSeconds", "version": 1, "type": "INTEGER", "defaultValue": 60,
                                      "minimum": 1, "maximum": 3600},
                           "parameterName": "ttlSeconds", "variableArgument": false, "type": "EXPRESSION"}
        },
        "events": {"output": {"name": "output", "parameters": {"sent": {"namespace": "_", "name": "sent", "version": 1, "type": "BOOLEAN"}}}}
    });
    java_sig::from_json(&v).expect("SendDataNotification's signature")
}

impl SendDataNotification {
    pub fn new(integrations: Arc<Integrations>) -> Self {
        Self { integrations, signature: data_notification_signature() }
    }
}

#[async_trait]
impl CoreFunction for SendDataNotification {
    fn signature(&self) -> &FunctionSignature {
        &self.signature
    }

    async fn internal_execute(&self, args: &KMap<Value>) -> Result<FunctionOutput, CoreError> {
        let app_code = arg_string(args, "appCode")?;
        let client_code = arg_string(args, "clientCode")?;
        let target_id = big_integer(args, "targetId")?;
        let target_code = arg_string(args, "targetCode")?;
        let target_type = arg_string(args, "targetType")?;
        let filter_authorization = arg_string(args, "filterAuthorization")?;
        let event_name = arg_string(args, "eventName")?;
        let data = args.get("data").cloned().unwrap_or(Value::Null);
        let ttl_seconds = i64::from(int(args, "ttlSeconds")?);
        require_context_key()?;
        let req = DataNotificationRequest {
            app_code: non_empty(app_code),
            client_code: non_empty(client_code),
            target_id: Some(target_id),
            target_code: non_empty(target_code),
            target_type,
            filter_authorization: non_empty(filter_authorization),
            event_name,
            data,
            ttl_seconds,
        };
        let i = &self.integrations;
        let sent = i.mq.send_data_notification(i.checks.as_ref(), &caller(), req).await?;
        Ok(output_map([("sent", Value::Bool(sent.unwrap_or(false)))]))
    }
}

// --- CoreServices.Event.CreateEvent ----------------------------------------------------------------

pub struct CreateEvent {
    integrations: Arc<Integrations>,
    defs: Arc<dyn Catalog>,
}

#[async_trait]
impl JavaFunction for CreateEvent {
    fn full_name(&self) -> &'static str {
        "CoreServices.Event.CreateEvent"
    }

    /// PLAT-556: core-events runs the named client's EventAction for the event (its mail
    /// connection, its server functions, with the data given here), so the app and client go
    /// through the same acting-client rule as a connection: the definition's owner (else the
    /// token's client) must be the client or manage it, and may use the app. Java let any
    /// server function raise any app's event for any client.
    ///
    /// A blank `appCode` / `clientCode` is the caller's app / client, for the definition lookup
    /// and in the event published (Java published them blank, so core-events found no action).
    async fn run(&self, args: &KMap<Value>) -> Result<FunctionOutput, CoreError> {
        let app_code = arg_string(args, "appCode")?;
        let client_code = arg_string(args, "clientCode")?;
        let event_name = arg_string(args, "eventName")?;
        let data = object(args, "eventData")?;
        require_context_key()?;
        let not_sent = || Ok(output_map([("created", Value::Bool(false))]));
        let c = caller();
        if !c.present {
            return not_sent();
        }
        check_acting_client(
            &self.integrations.checks.security,
            self.full_name(),
            &app_code,
            &client_code,
            "CORE.EVENT_CLIENT_FORBIDDEN",
            "raise events for",
        )
        .await?;
        let in_app = if app_code.trim().is_empty() { c.url_app_code.clone() } else { Some(app_code) };
        let in_client = if client_code.trim().is_empty() { c.client_code.clone() } else { Some(client_code) };
        let definition = self
            .defs
            .event_definition(&event_name, in_app.as_deref().unwrap_or(""), in_client.as_deref().unwrap_or(""))
            .await?;
        if definition.is_none() {
            return not_sent();
        }
        let event = EventMessage {
            event_name: Some(event_name),
            client_code: in_client,
            app_code: in_app,
            data: Some(data),
            authentication: Some(jackson_authentication(&c)),
            ..Default::default()
        };
        let sent = self.integrations.mq.create_event(&c, event).await?;
        Ok(output_map([("created", Value::Bool(sent))]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(v: Value) -> KMap<Value> {
        v.as_object().unwrap().clone().into_iter().collect()
    }

    #[test]
    fn arguments_read_as_gson_reads_them() {
        let a = args(json!({"o": {"x": 1}, "s": "h", "n": 7, "f": 2.9, "t": " 12 ", "bad": "x", "arr": [1], "yes": "True", "big": 18446744073709551615_u64}));
        assert_eq!(object(&a, "o").unwrap(), json!({"x": 1}).as_object().unwrap().clone());
        assert!(object(&a, "s").unwrap_err().to_string().contains("Not a JSON Object: \"h\""));
        assert!(object(&a, "none").unwrap_err().to_string().contains("is null (none)"));
        assert_eq!((int(&a, "n").unwrap(), int(&a, "f").unwrap(), int(&a, "t").unwrap()), (7, 2, 12));
        assert!(int(&a, "bad").unwrap_err().to_string().contains("For input string: \"x\""));
        assert!(int(&a, "arr").unwrap_err().to_string().contains("arr is not a number"));
        assert!(boolean(&a, "yes") && !boolean(&a, "n") && !boolean(&a, "none"));
        assert_eq!(big_integer(&a, "big").unwrap(), 18446744073709551615_i128);
        assert_eq!(big_integer(&a, "t").unwrap(), 12);
        assert!(big_integer(&a, "f").unwrap_err().to_string().contains("For input string: \"2.9\""));
        assert!(big_integer(&a, "bad").is_err() && big_integer(&a, "arr").is_err());
    }
}
