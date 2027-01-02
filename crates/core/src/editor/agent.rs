//! The Agent kind's own rules on the write path (Rust only; the definition is `crates/agentdef`).
//!
//! Who may write is who may change the app, as for a configuration
//! ([`super::configuration::access_for`]): an agent is part of the app, and runs as the person
//! talking to it, so it gives nobody a right they do not have. A company's copy changes the
//! wording only ([`WORDING`]); what the agent may do stays the app's.

use std::collections::BTreeSet;

use agentdef::definition::{self, FIELDS, WORDING};
use axum::http::StatusCode;
use overridable::pojo::{map_field, str_field};
use overridable::write::{Commons, OverridableService};
use overridable::{DocType, JMap, JValue};
use platform::error::{AppError, AppResult};
use platform::security::ContextAuthentication;
use serde_json::{json, Value};

use crate::editor::configuration::app_copy;
use crate::editor::kinds::{CoreKind, AGENT_OVERRIDE_ONLY, INVALID_AGENT};

fn invalid(cx: &Commons, problem: &str) -> AppError {
    cx.error(StatusCode::BAD_REQUEST, INVALID_AGENT, &[problem])
}

fn plain(m: &JMap) -> Value {
    crate::editor::storage::gson_of(m)
}

/// The whole definition, as agents-exec will read it.
fn check_own(cx: &Commons, e: &JMap) -> AppResult<()> {
    definition::from_doc(&plain(e)).map(|_| ()).map_err(|err| invalid(cx, &format!("{err:#}")))
}

/// A company's copy: nothing but the wording may differ from the app's.
fn check_override(cx: &Commons, e: &mut JMap, base: &JMap) -> AppResult<()> {
    let empty = |v: Option<&JValue>| v.is_none_or(JValue::is_null);
    for f in FIELDS.iter().filter(|f| !WORDING.contains(f)) {
        if !empty(e.get(*f)) && e.get(*f) != base.get(*f) {
            return Err(invalid(cx, &format!("a company may change its {} only, not its {f}", WORDING.join(", "))));
        }
        e.insert(f.to_string(), base.get(*f).cloned().unwrap_or(JValue::Null));
    }
    Ok(())
}

pub async fn before_create(cx: &Commons, dt: &dyn DocType, ca: &ContextAuthentication, e: &mut JMap) -> AppResult<()> {
    if str_field(e, "name").is_none() {
        return Err(cx.error(StatusCode::BAD_REQUEST, overridable::write::messages::NAME_MISSING, &[]));
    }
    let app = str_field(e, "appCode").unwrap_or("").to_string();
    // The create names the caller's client when the body names none, after this hook.
    let client = str_field(e, "clientCode").filter(|c| !c.trim().is_empty()).unwrap_or(ca.client_code()).to_string();
    if app_copy(cx, &app, &client).await? {
        return check_own(cx, e);
    }
    match cx.store.merged_sources(dt, e).await.map_err(AppError::Internal)? {
        Some(base) => check_override(cx, e, &base),
        None => Err(cx.error(StatusCode::FORBIDDEN, AGENT_OVERRIDE_ONLY, &[])),
    }
}

pub async fn before_update(cx: &Commons, dt: &dyn DocType, e: &mut JMap) -> AppResult<()> {
    let Some(id) = str_field(e, "id").map(str::to_string) else { return Ok(()) };
    let Some(stored) = cx.store.find_by_id(dt, &id).await.map_err(AppError::Internal)? else { return Ok(()) };
    if let Some(base) = cx.store.merged_sources(dt, &stored).await.map_err(AppError::Internal)? {
        return check_override(cx, e, &base);
    }
    let mut own = e.clone();
    for f in ["appCode", "name"] {
        own.insert(f.into(), stored.get(f).cloned().unwrap_or_default());
    }
    check_own(cx, &own)
}

/// Platform functions that only read. Any other `CoreServices` function counts as changing
/// something: a new one is then asked about rather than trusted.
const READS: &[&str] = &[
    "Billing.Allowed", "Configuration.Get", "Connection.VerifySignature", "Crypto.DecryptField", "Crypto.EncryptField", "Crypto.SignatureValidator",
    "Crypto.Signer", "Event.GetScheduleState", "File.DocxInspect", "File.DocxPrepare", "File.FileToBase64", "File.PdfStamp", "File.TemplateToDocx",
    "File.TemplateToPdf", "Hash.HashData", "Message.ListWhatsappNumbers", "REST.GetRequest", "Report.Pdf", "Report.Run", "Report.Validate",
    "Report.ViewTypes", "Security.IsBeingManagedByCode", "Security.IsBeingManagedById", "Security.QueryClientActivities", "Security.QueryUsers",
    "SecurityContext.GetAuthentication", "SecurityContext.GetUser", "SecurityContext.HasAuthority", "Storage.Aggregate", "Storage.GetFields",
    "Storage.GetVersionDetails", "Storage.Read", "Storage.ReadPage",
];

fn platform_call_reads(short: &str) -> bool {
    READS.contains(&short) || short.starts_with("Security.Get")
}

/// The functions a definition's steps run, as `Namespace.name`.
fn steps_of(f: &JMap) -> Vec<String> {
    let steps = map_field(f, "definition").and_then(|d| map_field(d, "steps"));
    let named = |s: &JValue| {
        let s = s.as_object()?;
        Some(format!("{}.{}", str_field(s, "namespace")?, str_field(s, "name")?))
    };
    steps.into_iter().flat_map(|m| m.values().filter_map(named)).collect()
}

/// Reads definitions for the check.
pub struct Look<'a> {
    pub ca: &'a ContextAuthentication,
    pub app: &'a str,
    pub client: &'a str,
    pub functions: &'a OverridableService<CoreKind>,
    pub storages: &'a OverridableService<CoreKind>,
    pub connections: &'a OverridableService<CoreKind>,
}

impl Look<'_> {
    /// As the builder has it: the draft when there is one.
    async fn read(&self, svc: &OverridableService<CoreKind>, name: &str) -> AppResult<Option<JMap>> {
        Ok(svc.read_resolved(self.ca, name, self.app, self.client, true).await?.map(|r| r.entity.clone()))
    }

    /// What `name` runs that changes something, and through which function: `None` when nothing was found.
    async fn change_in(&self, name: &str, def: &JMap) -> AppResult<Option<String>> {
        let mut seen = BTreeSet::from([name.to_string()]);
        let mut left: Vec<(String, JMap)> = vec![(name.to_string(), def.clone())];
        while let Some((at, def)) = left.pop() {
            for step in steps_of(&def) {
                if let Some(short) = step.strip_prefix("CoreServices.") {
                    if !platform_call_reads(short) {
                        let through = if at == name { String::new() } else { format!(", through {at}") };
                        return Ok(Some(format!("{step}{through}")));
                    }
                } else if !step.starts_with("System.") && seen.len() < 60 && seen.insert(step.clone()) {
                    if let Some(next) = self.read(self.functions, &step).await? {
                        left.push((step, next));
                    }
                }
            }
        }
        Ok(None)
    }
}

fn blank(m: &JMap, f: &str) -> bool {
    str_field(m, f).is_none_or(|s| s.trim().is_empty())
}

/// What a builder should know before saving: `errors` are wrong, `warnings` are for them to judge.
pub async fn check(look: &Look<'_>, doc: &JMap) -> AppResult<Value> {
    let (mut errors, mut warnings): (Vec<String>, Vec<String>) = (vec![], vec![]);
    let agent = match definition::from_doc(&plain(doc)) {
        Ok(a) => a,
        Err(e) => return Ok(json!({ "errors": [format!("{e:#}")], "warnings": [] })),
    };
    if agent.authority.trim().is_empty() {
        warnings.push(format!("Anybody signed in at {} can use this agent: it asks for no authority.", agent.levels.join(" or ")));
    }
    let mut open = vec![];
    for f in &agent.functions {
        let Some(def) = look.read(look.functions, &f.name).await? else {
            errors.push(format!("There is no function {} in this app.", f.name));
            continue;
        };
        if blank(&def, "executeAuth") {
            open.push(f.name.as_str());
        }
        if f.reads {
            if let Some(what) = look.change_in(&f.name, &def).await? {
                warnings.push(format!("{} is marked as only reading, but it runs {what}. Unmark it, unless that change is harmless: it would happen without asking.", f.name));
            }
        }
    }
    if !open.is_empty() {
        warnings.push(format!("Anybody signed in can run these, unless the function itself checks who asks: {}.", open.join(", ")));
    }
    for s in &agent.storages {
        match look.read(look.storages, &s.name).await? {
            None => errors.push(format!("There is no storage {} in this app.", s.name)),
            Some(def) if def.get("onlyThruKIRun").is_some_and(|v| v == &JValue::Bool(true)) => {
                errors.push(format!("{} can only be read by functions: list a function that reads it.", s.name))
            }
            Some(def) if blank(&def, "readAuth") => warnings.push(format!("{} asks for no authority to read, so anybody signed in sees every row.", s.name)),
            Some(_) => {}
        }
    }
    for c in &agent.connections {
        match look.read(look.connections, &c.name).await? {
            None => errors.push(format!("There is no connection {} in this app.", c.name)),
            Some(def) if str_field(&def, "connectionType") != Some("REST_API") => errors.push(format!("{} is not a REST connection.", c.name)),
            Some(def) if def.get("onlyThruKIRun").is_some_and(|v| v == &JValue::Bool(true)) => {
                errors.push(format!("{} can only be used by functions: list a function that uses it.", c.name))
            }
            Some(_) => {}
        }
    }
    if agent.open_internet {
        warnings.push("It may open any site, so a page that misleads it could make it send out what it read.".into());
    }
    Ok(json!({ "errors": errors, "warnings": warnings }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_platform_function_not_known_to_read_counts_as_a_change() {
        for yes in ["Storage.ReadPage", "Security.GetUser", "REST.GetRequest"] {
            assert!(platform_call_reads(yes), "{yes}");
        }
        for no in ["Storage.Update", "Storage.NextSequence", "REST.PostRequest", "REST.CallRequest", "Email.SendEmail", "Something.New", "Event.CreateEvent", "AI.Chat"] {
            assert!(!platform_call_reads(no), "{no}");
        }
    }
}
