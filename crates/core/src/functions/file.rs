//! `CoreServices.File`: `FileToBase64` (a stored file as base64, from the files service) and
//! `TemplateToPdf` (`TemplateConversionService` and `PdfConversionService`: a template rendered
//! with the data given, as a PDF written to the files service).
//!
//! The template is read and rendered as the email path does it (`AbstractTemplateService`: the
//! language, then every part of that language's set through FreeMarker, both from the
//! `connections` crate); the HTML `body` part becomes the PDF in [`crate::pdf`], which stands in
//! for openhtmltopdf (see there for what it draws). Rust only: `fileData.sha256` is the SHA-256
//! of the PDF bytes written.
//!
//! Rust only: `FileToBase64`'s `remuxVideo` (optional, false) hands an MP4 back made playable on
//! phones by the pdf-render sidecar ([`crate::pdf_render::remux_video`] with `transcode`): a
//! fragmented MP4 (screen and browser recordings) rewritten as a plain one, as WhatsApp cannot read
//! the fragmented form (Meta 131053), and a picture or sound phones cannot play re-encoded. And
//! `forUpload` (optional, false) answers a ticket for the file in place of the file, for a
//! `CoreServices.REST` call of the same run to send ([`crate::context::SetAside`]).

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::StatusCode;
use connections::email::{self, EmailTemplate};
use connections::error::ConnError;
use connections::java::{hash_map_order_deep, is_blank};
use kirun::model::FunctionOutput;
use kirun::{Map, Value};
use overridable::{JMap, JValue};

use super::support::{empty_result, event_output, gson_tree, require_context_key, Java, JavaFunction};
use super::{arg_string, output};
use crate::context;
use crate::error::CoreError;
use crate::files_calls::FilesCalls;
use crate::repos::core_functions::Deps;
use crate::storage::defs::StorageDefs;

pub const NAMESPACE: &str = "CoreServices.File";

/// core's `messages_en`: `file_format_invalid`, `template_details_missing`.
pub use crate::catalogue::keys::{FILE_FORMAT_INVALID, TEMPLATE_DETAILS_MISSING};

/// `context.getArguments().get(name).getAsBoolean()`.
fn arg_bool(args: &Map<Value>, name: &str) -> Result<bool, CoreError> {
    match args.get(name) {
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::String(s)) => Ok(s.eq_ignore_ascii_case("true")),
        Some(Value::Number(_)) => Ok(false),
        Some(Value::Null) => Err(CoreError::unknown("JsonNull")),
        Some(Value::Object(_)) => Err(CoreError::unknown("JsonObject")),
        Some(Value::Array(_)) => Err(CoreError::unknown("JsonArray")),
        None => Err(CoreError::unknown(
            "Cannot invoke \"com.google.gson.JsonElement.getAsBoolean()\" because the return value of \"java.util.Map.get(Object)\" is null",
        )),
    }
}

/// An error of the template rendering, as the Java services raise it.
fn conn_error(e: ConnError) -> CoreError {
    crate::integrations::core_error(e)
}

// -------------------------------------------------------------------------------------------
// FileToBase64

const FILE_TO_BASE64: &str = "CoreServices.File.FileToBase64";

/// A stored file as base64 (a data URL with `metadataRequired`), read for the caller's client.
/// Output `result`; the `error` event when the path is blank or the files service answers
/// nothing. Rust only: `remuxVideo` (see the module text; never a reason to fail) and `forUpload`.
pub struct FileToBase64 {
    pub files: Arc<FilesCalls>,
}

#[async_trait]
impl JavaFunction for FileToBase64 {
    fn full_name(&self) -> &'static str {
        FILE_TO_BASE64
    }

    async fn run(&self, args: &Map<Value>) -> Result<FunctionOutput, CoreError> {
        let path = arg_string(args, "filePath")?;
        let file_type = arg_string(args, "fileType")?;
        let metadata_required = arg_bool(args, "metadataRequired")?;
        if is_blank(&path) {
            return Ok(event_output("error", [("error", Value::String("Please provide the valid file path.".into()))]));
        }
        let Some(req) = context::request() else { return Err(empty_result(FILE_TO_BASE64)) };
        // `CommonsUtil.nonNullValue(ca.getClientCode(), ca.getUrlClientCode())`.
        let client = req.auth.client_code().or(req.auth.url_client_code());
        match self.files.read_file_as_base64(&file_type, client, &path, Some(metadata_required)).await? {
            Some(base64) => {
                let file = if arg_true(args, "remuxVideo") { remuxed_mp4(&path, base64).await } else { base64 };
                let result = if arg_true(args, "forUpload") { req.set_aside.put(file) } else { file };
                Ok(output("result", Value::String(result)))
            }
            None => Ok(event_output("error", [("result", Value::String("File cannot be converted to base64".into()))])),
        }
    }
}

/// A flag that is `true` (or `"true"`); anything else, or absent, is false.
fn arg_true(args: &Map<Value>, name: &str) -> bool {
    match args.get(name) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// `FileToBase64`'s answer (`data` base64, or a `data:<type>;name:<name>;base64,` URL) for the file at
/// `path`, made playable on phones by the sidecar (`transcode`): a fragmented MP4 rewritten as a plain
/// one, a picture or sound phones cannot play re-encoded to H.264 / AAC. Meta takes such a video when
/// the message is sent and the phone then says "something is wrong with the video file" (LZT-2853), so
/// every MP4 is looked at, not only the fragmented ones. Anything else comes back as it is: not an
/// MP4 (`video/mp4`, else a `.mp4` / `.m4v` path), nothing to change, no sidecar, or the sidecar
/// failing (logged): the caller then sends the file as it was stored.
pub(crate) async fn remuxed_mp4(path: &str, data: String) -> String {
    phone_safe_mp4(path, data, &SENT_VIDEOS, |bytes| crate::pdf_render::remux_video(bytes, true)).await
}

/// The last videos looked at: the SHA-256 of the stored bytes and what is sent for them (`None`: the
/// file as stored). A campaign sends one template's header video to every lead, so it is converted
/// once, not once per message. The lock is held while the sidecar works, so a burst of sends of a
/// new video waits for the one conversion instead of starting one each.
pub(crate) struct SentVideos(tokio::sync::Mutex<std::collections::VecDeque<([u8; 32], Option<Arc<String>>)>>);

/// At most this many videos, and this much converted base64, are kept.
const SENT_VIDEOS_MAX: usize = 8;
const SENT_VIDEOS_MAX_BYTES: usize = 96 * 1024 * 1024;

static SENT_VIDEOS: SentVideos = SentVideos::new();

impl SentVideos {
    pub(crate) const fn new() -> Self {
        Self(tokio::sync::Mutex::const_new(std::collections::VecDeque::new()))
    }
}

async fn phone_safe_mp4<F, Fut>(path: &str, data: String, cache: &SentVideos, remux: F) -> String
where
    F: FnOnce(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<crate::pdf_render::Remuxed, String>>,
{
    use base64::Engine as _;
    use crate::pdf_render::Remuxed;
    use sha2::{Digest, Sha256};

    let (head, encoded) = match data.find(";base64,") {
        Some(i) if data.starts_with("data:") => data.split_at(i + ";base64,".len()),
        _ => ("", data.as_str()),
    };
    let mp4 = if head.is_empty() {
        let p = path.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
        p.ends_with(".mp4") || p.ends_with(".m4v")
    } else {
        head.to_ascii_lowercase().starts_with("data:video/mp4;")
    };
    if !mp4 {
        return data;
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let Ok(bytes) = b64.decode(encoded) else { return data };
    if bytes.len() < 8 || &bytes[4..8] != b"ftyp" {
        return data;
    }
    let key: [u8; 32] = Sha256::digest(&bytes).into();
    let mut sent = cache.0.lock().await;
    if let Some((_, known)) = sent.iter().find(|(k, _)| *k == key) {
        return match known {
            Some(converted) => format!("{head}{converted}"),
            None => data,
        };
    }
    let fragmented = crate::pdf_render::is_fragmented_mp4(&bytes);
    let converted = match remux(bytes).await {
        Ok(Remuxed::Yes(_, result)) if result.get("changed") == Some(&serde_json::Value::Bool(false)) => None,
        Ok(Remuxed::Yes(out, result)) => {
            tracing::info!(file = %path, %result, "an MP4 made playable on phones");
            Some(Arc::new(b64.encode(out)))
        }
        Ok(Remuxed::NotConfigured) => {
            if fragmented {
                tracing::warn!(file = %path, "a fragmented MP4 is sent as it is: no pdf-render sidecar here");
            }
            return data;
        }
        Err(e) => {
            tracing::warn!(file = %path, error = %e, "an MP4 is sent as it is");
            return data;
        }
    };
    sent.push_back((key, converted.clone()));
    let size = |s: &std::collections::VecDeque<([u8; 32], Option<Arc<String>>)>| s.iter().filter_map(|(_, c)| c.as_ref()).map(|c| c.len()).sum::<usize>();
    while sent.len() > SENT_VIDEOS_MAX || (sent.len() > 1 && size(&sent) > SENT_VIDEOS_MAX_BYTES) {
        sent.pop_front();
    }
    drop(sent);
    match converted {
        Some(c) => format!("{head}{c}"),
        None => data,
    }
}

// -------------------------------------------------------------------------------------------
// TemplateToPdf

const TEMPLATE_TO_PDF: &str = "CoreServices.File.TemplateToPdf";

/// `TemplateService.read(name, appCode, clientCode)`: the resolved template document.
#[async_trait]
pub trait TemplateSource: Send + Sync {
    async fn template(&self, name: &str, app_code: &str, client_code: &str) -> Result<Option<JMap>, CoreError>;
}

#[async_trait]
impl TemplateSource for StorageDefs {
    async fn template(&self, name: &str, app_code: &str, client_code: &str) -> Result<Option<JMap>, CoreError> {
        StorageDefs::template(self, name, app_code, client_code).await
    }
}

/// `SecurityContextUtil.resolveAppAndClientCode`: both given, or the blank ones from the caller
/// (the URL's app, the caller's client). `None` without a security context; a code the caller
/// does not have either is `Tuples.of`'s null check.
fn resolve_app_and_client(app_code: &str, client_code: &str) -> Result<Option<(String, String)>, CoreError> {
    if !is_blank(app_code) && !is_blank(client_code) {
        return Ok(Some((app_code.to_string(), client_code.to_string())));
    }
    let Some(req) = context::request() else { return Ok(None) };
    let app = if is_blank(app_code) { req.auth.url_app_code().map(str::to_string) } else { Some(app_code.to_string()) };
    let client = if is_blank(client_code) { req.auth.client_code().map(str::to_string) } else { Some(client_code.to_string()) };
    match (app, client) {
        (None, _) => Err(CoreError::unknown("t1")),
        (_, None) => Err(CoreError::unknown("t2")),
        (Some(a), Some(c)) => Ok(Some((a, c))),
    }
}

/// `Path.of(location).getFileName().toString()`: the last name of the path; a root alone has
/// none, and Java then fails on the null.
fn last_name(location: &str) -> Result<String, CoreError> {
    if location.contains('\0') {
        return Err(CoreError::unknown(format!("Nul character not allowed: {location}")));
    }
    match location.split('/').rfind(|s| !s.is_empty()) {
        Some(name) => Ok(name.to_string()),
        None => Err(CoreError::unknown(
            "Cannot invoke \"java.nio.file.Path.toString()\" because the return value of \"java.nio.file.Path.getFileName()\" is null",
        )),
    }
}

/// `TemplateToPdf.extractFileName`.
fn extract_file_name(location: &str, template_name: &str, client_code: &str) -> Result<String, CoreError> {
    if is_blank(location) {
        return Ok(format!("{template_name}_{client_code}"));
    }
    let name = last_name(location)?;
    Ok(if name.is_empty() { format!("{template_name}_{client_code}") } else { name })
}

/// What a template renders to (see `TemplateToPdf::source`).
enum Source {
    Word(String),
    Html(String),
}

/// A template rendered with the data given and written to the files service as a PDF. Output
/// `fileData`: the files service's details of the file.
pub struct TemplateToPdf {
    pub templates: Arc<dyn TemplateSource>,
    pub files: Arc<FilesCalls>,
    /// For the seal's client ([`super::support::seal_client`]); `None` in tests.
    pub security: Option<Arc<crate::clients::SecurityCalls>>,
}

impl TemplateToPdf {
    /// `TemplateConversionService.convert`: the template's bytes in `output_format`; only
    /// `pdf` has a converter. `None` is Java's empty.
    pub async fn convert(
        &self,
        template_name: &str,
        app_code: &str,
        client_code: &str,
        output_format: &str,
        data: &serde_json::Map<String, Value>,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let Some((app, client)) = resolve_app_and_client(app_code, client_code)? else { return Ok(None) };
        if output_format != "pdf" {
            return Err(CoreError::msg(StatusCode::NOT_FOUND, FILE_FORMAT_INVALID, &[output_format]));
        }
        match self.source(template_name, &app, &client, data).await? {
            // Rust only: a Word template (templateType docx) is its .docx filled by the sidecar.
            Source::Word(file) => {
                let pdf = crate::pdf_render::render_docx(file, data).await.map_err(CoreError::unknown)?;
                Ok(Some(pdf))
            }
            Source::Html(html) => {
                let pdf = crate::pdf_render::render(html).await.map_err(CoreError::unknown)?;
                Ok(Some(pdf))
            }
        }
    }

    /// What a template renders to before any conversion: a Word template's file, or the HTML of its body.
    async fn source(&self, template_name: &str, app: &str, client: &str, data: &serde_json::Map<String, Value>) -> Result<Source, CoreError> {
        let Some(doc) = self.templates.template(template_name, app, client).await? else {
            return Err(CoreError::msg(StatusCode::NOT_FOUND, TEMPLATE_DETAILS_MISSING, &[template_name]));
        };
        let json = serde_json::to_value(JValue::Object(doc)).map_err(|e| CoreError::unknown(e.to_string()))?;
        if let Some(file) = crate::pdf_render::docx_file(&json) {
            let file = file.map_err(|why| CoreError::coded(StatusCode::BAD_REQUEST, "CORE.TEMPLATE_DOCX_FILE_INVALID", why))?;
            return Ok(Source::Word(file));
        }
        let template = EmailTemplate::from_json(json).map_err(conn_error)?;
        // AbstractTemplateConversionService.convertTemplate: the language, the parts, the format.
        let language = email::language(&template, data).map_err(conn_error)?;
        let parts = email::processed_parts(language.as_deref(), &template, data).map_err(conn_error)?;
        match parts.get("body").and_then(Value::as_str) {
            Some(body) if !is_blank(body) => Ok(Source::Html(body.to_string())),
            // PdfConversionService sends the message key itself.
            _ => Err(CoreError::coded(StatusCode::INTERNAL_SERVER_ERROR, "CORE.TEMPLATE_BODY_MISSING", "template_details_missing")),
        }
    }

    /// Rust only (CXZ-1959): the template as an editable Word file. A Word template is its .docx filled with the
    /// data; any other is its rendered HTML turned into Word by the sidecar. `None` without a security context, as
    /// [`Self::convert`].
    pub async fn convert_docx(
        &self,
        template_name: &str,
        app_code: &str,
        client_code: &str,
        data: &serde_json::Map<String, Value>,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let Some((app, client)) = resolve_app_and_client(app_code, client_code)? else { return Ok(None) };
        let bytes = match self.source(template_name, &app, &client, data).await? {
            Source::Word(file) => crate::pdf_render::fill_docx(file, data).await,
            Source::Html(html) => crate::pdf_render::html_to_docx(html).await,
        };
        bytes.map(Some).map_err(CoreError::unknown)
    }

    /// `makeFileInFiles`: the PDF written under the location, named `fileName`, else the
    /// location's last name, else `<template>_<client>`, else `file`.
    #[allow(clippy::too_many_arguments)]
    async fn make_file_in_files(
        &self,
        client_code: &str,
        template_name: &str,
        file_name: &str,
        file_location: &str,
        file_type: &str,
        overwrite: bool,
        bytes: Vec<u8>,
    ) -> Result<Option<serde_json::Map<String, Value>>, CoreError> {
        let mut name = file_name.to_string();
        if is_blank(&name) {
            name = extract_file_name(file_location, template_name, client_code)?;
        }
        if is_blank(&name) {
            name = "file".into();
        }
        self.files.create(file_type, client_code, overwrite, file_location, &name, bytes).await
    }
}

/// The SHA-256 of `bytes`, 64 lower-case hex digits.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// `getAsJsonObject()` read by `JsonUtil.toMap` (`HashMap`s all the way down).
fn data_of(args: &Map<Value>, name: &str) -> Result<serde_json::Map<String, Value>, CoreError> {
    match args.get(name) {
        Some(Value::Object(o)) => Ok(hash_map_order_deep(Value::Object(o.clone())).as_object().cloned().unwrap_or_default()),
        Some(other) => Err(CoreError::unknown(format!("Not a JSON Object: {other}"))),
        None => Err(CoreError::unknown(
            "Cannot invoke \"com.google.gson.JsonElement.getAsJsonObject()\" because the return value of \"java.util.Map.get(Object)\" is null",
        )),
    }
}

#[async_trait]
impl JavaFunction for TemplateToPdf {
    fn full_name(&self) -> &'static str {
        TEMPLATE_TO_PDF
    }

    async fn run(&self, args: &Map<Value>) -> Result<FunctionOutput, CoreError> {
        let app_code = arg_string(args, "appCode")?;
        let client_code = arg_string(args, "clientCode")?;
        let template_name = arg_string(args, "templateName")?;
        let data = data_of(args, "templateData")?;
        let file_name = arg_string(args, "fileName")?;
        let file_location = arg_string(args, "fileLocation")?;
        let file_type = arg_string(args, "fileType")?;
        let overwrite = arg_bool(args, "fileOverride")?;
        require_context_key()?;

        let Some((app, client)) = resolve_app_and_client(&app_code, &client_code)? else {
            return Err(empty_result(TEMPLATE_TO_PDF));
        };
        let Some(mut bytes) = self.convert(&template_name, &app, &client, "pdf", &data).await? else {
            return Err(empty_result(TEMPLATE_TO_PDF));
        };
        // Rust only: `seal` (optional, false) asks for the platform's seal over the finished PDF
        // (pdf_render::seal). Never a reason to fail: without a certificate on this environment, or
        // when sealing fails (logged), the PDF is stored as it is and `fileData.sealed` says so.
        let mut seal_info: Option<(bool, Value)> = None;
        if matches!(args.get("seal"), Some(Value::Bool(true))) || matches!(args.get("seal"), Some(Value::String(s)) if s.eq_ignore_ascii_case("true")) {
            // Whose certificate: the client of the request's host (the business whose app this is: staff,
            // its buyers and link signers all call on its host) when the caller is related to it,
            // never a client the caller merely named in the header (XCLIENT-AUDIT F7).
            let seal_client = super::support::seal_client(self.security.as_deref(), &client).await;
            seal_info = Some(match crate::pdf_render::seal_for(bytes.clone(), &app, &seal_client).await {
                Ok(crate::pdf_render::Sealed::Yes(sealed, result)) => {
                    bytes = sealed;
                    (true, Value::from(result))
                }
                Ok(crate::pdf_render::Sealed::NotConfigured) => (false, Value::String("no seal certificate on this environment".into())),
                Err(e) => {
                    tracing::warn!(error = %e, template = %template_name, "the PDF is stored without the seal");
                    (false, Value::String(e))
                }
            });
        }
        let sha256 = sha256_hex(&bytes);
        let Some(mut details) =
            self.make_file_in_files(&client, &template_name, &file_name, &file_location, &file_type, overwrite, bytes).await?
        else {
            return Err(empty_result(TEMPLATE_TO_PDF));
        };
        // Rust only: the fingerprint of the exact bytes stored, so a signed form can name the
        // unsigned one it was made from (whichever renderer drew it).
        details.insert("sha256".into(), Value::String(sha256));
        if let Some((sealed, info)) = seal_info {
            details.insert("sealed".into(), Value::Bool(sealed));
            details.insert(if sealed { "seal" } else { "sealNote" }.into(), info);
        }
        Ok(output("fileData", gson_tree(Value::Object(details))))
    }
}

// -------------------------------------------------------------------------------------------
// TemplateToDocx (Rust only, CXZ-1959)

const TEMPLATE_TO_DOCX: &str = "CoreServices.File.TemplateToDocx";

/// `CoreServices.File.TemplateToDocx`: `TemplateToPdf`'s arguments (no `seal`), the file written as an editable Word
/// document instead (give `fileName` a `.docx` ending). The same template lookup and rendering; the Word file is made
/// by the pdf-render sidecar, so layout is close to the PDF but not identical (see deploy/pdf-render/docx_html.py).
/// Output `fileData`, as `TemplateToPdf`'s.
pub struct TemplateToDocx {
    pub templates: Arc<dyn TemplateSource>,
    pub files: Arc<FilesCalls>,
}

#[async_trait]
impl JavaFunction for TemplateToDocx {
    fn full_name(&self) -> &'static str {
        TEMPLATE_TO_DOCX
    }

    async fn run(&self, args: &Map<Value>) -> Result<FunctionOutput, CoreError> {
        let app_code = arg_string(args, "appCode")?;
        let client_code = arg_string(args, "clientCode")?;
        let template_name = arg_string(args, "templateName")?;
        let data = data_of(args, "templateData")?;
        let file_name = arg_string(args, "fileName")?;
        let file_location = arg_string(args, "fileLocation")?;
        let file_type = arg_string(args, "fileType")?;
        let overwrite = arg_bool(args, "fileOverride")?;
        require_context_key()?;

        let inner = TemplateToPdf { templates: self.templates.clone(), files: self.files.clone(), security: None };
        let Some((app, client)) = resolve_app_and_client(&app_code, &client_code)? else {
            return Err(empty_result(TEMPLATE_TO_DOCX));
        };
        let Some(bytes) = inner.convert_docx(&template_name, &app, &client, &data).await? else {
            return Err(empty_result(TEMPLATE_TO_DOCX));
        };
        let sha256 = sha256_hex(&bytes);
        let Some(mut details) = inner.make_file_in_files(&client, &template_name, &file_name, &file_location, &file_type, overwrite, bytes).await? else {
            return Err(empty_result(TEMPLATE_TO_DOCX));
        };
        details.insert("sha256".into(), Value::String(sha256));
        Ok(output("fileData", gson_tree(Value::Object(details))))
    }
}

/// `makeFileFunctions`: FileToBase64, then TemplateToPdf; then the Rust-only CreateSecuredKey and
/// SaveSecuredFile.
pub fn all(deps: &Deps) -> Vec<Arc<dyn kirun::function::Function>> {
    vec![
        Java::function(FileToBase64 { files: deps.files.clone() }),
        Java::function(TemplateToPdf { templates: deps.defs.clone(), files: deps.files.clone(), security: Some(deps.security.clone()) }),
        // Rust only (CXZ-1959): the same template as an editable Word file.
        Java::function(TemplateToDocx { templates: deps.defs.clone(), files: deps.files.clone() }),
    ]
    .into_iter()
    // Rust only (HRMS): a secured file of the caller's client opened or written by a server function.
    .chain(super::secured_file::all(&deps.files))
    .collect()
}

#[cfg(test)]
mod tests {
    //! No Java tests cover these functions or the conversion services; these follow the Java
    //! code path by path, over a fake files service and templates held in memory.

    use std::collections::HashMap;

    use kirun::repository::{KIRunFunctionRepository, KIRunSchemaRepository};
    use kirun::runtime::FunctionExecutionParameters;
    use parking_lot::Mutex;
    use platform::upstream::Upstream;
    use serde_json::json;

    use super::*;
    use crate::files_calls::tests::{fake, Uploads};
    use crate::functions::CoreFunction;
    use crate::pdf::tests::{assert_valid, pdf_text};
    use crate::testing::{auth, request, user};

    #[derive(Default)]
    struct Templates {
        docs: HashMap<String, JMap>,
        lookups: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl TemplateSource for Templates {
        async fn template(&self, name: &str, app_code: &str, client_code: &str) -> Result<Option<JMap>, CoreError> {
            self.lookups.lock().push(format!("{name} {app_code} {client_code}"));
            Ok(self.docs.get(name).cloned())
        }
    }

    fn doc(v: serde_json::Value) -> JMap {
        match serde_json::from_value::<JValue>(v).unwrap() {
            JValue::Object(m) => m,
            _ => panic!("an object"),
        }
    }

    struct Fixture {
        templates: Arc<Templates>,
        uploads: Uploads,
        files: Arc<FilesCalls>,
    }

    async fn fixture() -> Fixture {
        let (base, uploads) = fake().await;
        let mut t = Templates::default();
        t.docs.insert(
            "invoice".into(),
            doc(json!({"name": "invoice", "appCode": "appbuilder", "templateParts": {
                "en": {"subject": "Invoice", "body": "<h1>Invoice ${number}</h1><p>Dear ${name}, &amp; thanks.</p>"},
                "fr": {"body": "<p>Bonjour ${name}</p>"}
            }, "languageExpression": "${lang!''}", "defaultLanguage": "en"})),
        );
        t.docs.insert("blank".into(), doc(json!({"templateParts": {"en": {"body": "  ", "subject": "s"}}})));
        t.docs.insert("bodiless".into(), doc(json!({"templateParts": {"en": {"subject": "s"}}})));
        t.docs.insert("partless".into(), doc(json!({"templateParts": {}})));
        t.docs.insert("broken".into(), doc(json!({"templateParts": {"en": {"body": "<#macro x></#macro>"}}})));
        t.docs.insert("odd".into(), doc(json!({"templateParts": "not a map"})));
        Fixture { templates: Arc::new(t), uploads, files: Arc::new(FilesCalls::new(Upstream::fixed(&[&base])).unwrap()) }
    }

    impl Fixture {
        fn to_pdf(&self) -> Java<TemplateToPdf> {
            Java::new(TemplateToPdf { templates: self.templates.clone(), files: self.files.clone(), security: None })
        }

        fn to_base64(&self) -> Java<FileToBase64> {
            Java::new(FileToBase64 { files: self.files.clone() })
        }
    }

    fn args(v: serde_json::Value) -> Map<Value> {
        v.as_object().unwrap().clone().into_iter().collect()
    }

    /// TemplateToPdf's arguments with the signature's defaults, `over` replacing some.
    fn pdf_args(over: serde_json::Value) -> Map<Value> {
        let mut a = args(json!({"appCode": "", "clientCode": "", "templateName": "invoice", "templateData": {"number": 42, "name": "Ann"},
                                "fileName": "", "fileLocation": "/", "fileType": "secured", "fileOverride": false}));
        a.extend(args(over));
        a
    }

    async fn in_run<F: JavaFunction>(f: &Java<F>, a: &Map<Value>) -> Result<FunctionOutput, CoreError> {
        context::with_request(request(user(&[]), false, None), context::with_run(context::RunScope::default(), f.internal_execute(a))).await
    }

    fn event(o: Result<FunctionOutput, CoreError>) -> (String, Map<Value>) {
        let e = o.unwrap().next().unwrap();
        (e.get_name().to_string(), e.get_result().clone())
    }

    #[tokio::test]
    async fn file_to_base64() {
        let f = fixture().await;
        let b = f.to_base64();
        let a = |path: &str, meta: bool| args(json!({"filePath": path, "fileType": "static", "metadataRequired": meta}));

        let (name, r) = event(b.internal_execute(&a(" ", false)).await);
        assert_eq!((name.as_str(), r), ("error", args(json!({"error": "Please provide the valid file path."}))));

        let ctx = || request(user(&[]), false, None);
        let (name, r) = event(context::with_request(ctx(), b.internal_execute(&a("a/b.png", true))).await);
        assert_eq!((name.as_str(), r), ("output", args(json!({"result": "data:a/b.png;client=SYSTEM;meta=true"}))));
        let (name, r) = event(context::with_request(ctx(), b.internal_execute(&a("missing", false))).await);
        assert_eq!((name.as_str(), r), ("error", args(json!({"result": "File cannot be converted to base64"}))));
        let e = context::with_request(ctx(), b.internal_execute(&a("broken", false))).await.err().unwrap();
        assert_eq!((e.status(), e.text()), (StatusCode::INTERNAL_SERVER_ERROR, "cannot convert".to_string()));

        // The caller's client, else the URL's, else none at all.
        let url_only = request(auth(json!({}), Some("URLC"), None), false, None);
        let (_, r) = event(context::with_request(url_only, b.internal_execute(&a("x", false))).await);
        assert_eq!(r["result"], json!("data:x;client=URLC;meta=false"));
        let nobody = request(auth(json!({}), None, None), false, None);
        let (_, r) = event(context::with_request(nobody, b.internal_execute(&a("x", false))).await);
        assert_eq!(r["result"], json!("data:x;client=-;meta=false"));

        // Without a security context Java's chain is empty.
        assert_eq!(b.internal_execute(&a("x", false)).await.err().unwrap().text(), "Function with id CoreServices.File.FileToBase64 not found");
        assert!(b.internal_execute(&args(json!({"filePath": "x", "fileType": "static"}))).await.is_err());

        // remuxVideo: not an MP4, so the answer is as it was
        let remux = args(json!({"filePath": "a/b.png", "fileType": "static", "metadataRequired": true, "remuxVideo": true}));
        let (_, r) = event(context::with_request(ctx(), b.internal_execute(&remux)).await);
        assert_eq!(r["result"], json!("data:a/b.png;client=SYSTEM;meta=true"));

        // forUpload: a ticket, which the same request's upload turns back into the file
        let aside = args(json!({"filePath": "a/b.png", "fileType": "static", "metadataRequired": true, "forUpload": true}));
        let req = ctx();
        let (name, r) = event(context::with_request(req.clone(), b.internal_execute(&aside)).await);
        assert_eq!(name, "output");
        assert!(r["result"].as_str().unwrap().starts_with("upload-file:"), "{r:?}");
        let mut payload = json!({"file": r["result"]});
        req.set_aside.fill(&mut payload);
        assert_eq!(payload["file"], "data:a/b.png;client=SYSTEM;meta=true");
    }

    #[tokio::test]
    async fn remux_video_keeps_what_it_cannot_or_need_not_change() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let (fragmented, plain) = crate::pdf_render::tests::mp4s();
        let url = |bytes: &[u8]| format!("data:video/mp4;name:v.mp4;base64,{}", b64.encode(bytes));
        // no sidecar in this process: every MP4 is sent as stored
        assert_eq!(remuxed_mp4("w/v.mp4", url(&plain)).await, url(&plain));
        assert_eq!(remuxed_mp4("w/v.mp4", b64.encode(&plain)).await, b64.encode(&plain));
        // not video/mp4 (or not a .mp4 path without metadata): never looked at
        let png = format!("data:image/png;name:a.png;base64,{}", b64.encode(&fragmented));
        assert_eq!(remuxed_mp4("w/a.png", png.clone()).await, png);
        assert_eq!(remuxed_mp4("w/a.mov", b64.encode(&fragmented)).await, b64.encode(&fragmented));
        // fragmented, but no sidecar in this process: sent as stored
        assert_eq!(remuxed_mp4("w/v.mp4", url(&fragmented)).await, url(&fragmented));
        // not base64 at all
        assert_eq!(remuxed_mp4("w/v.mp4", "data:video/mp4;name:v.mp4;base64,%%%".into()).await, "data:video/mp4;name:v.mp4;base64,%%%");
    }

    #[tokio::test]
    async fn every_mp4_is_made_phone_safe_once() {
        use crate::pdf_render::Remuxed;
        use base64::Engine as _;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let b64 = base64::engine::general_purpose::STANDARD;
        let (fragmented, plain) = crate::pdf_render::tests::mp4s();
        let url = |bytes: &[u8]| format!("data:video/mp4;name:v.mp4;base64,{}", b64.encode(bytes));
        let cache = SentVideos::new();
        let calls = AtomicUsize::new(0);
        // the sidecar: a plain MP4 needs nothing; anything else comes back as "converted"
        let sidecar = |bytes: Vec<u8>| {
            calls.fetch_add(1, Ordering::SeqCst);
            let plain = plain.clone();
            async move {
                if bytes == plain {
                    Ok(Remuxed::Yes(bytes, serde_json::json!({"changed": false})))
                } else if bytes.ends_with(b"bad") {
                    Err("400: media: no video stream".to_string())
                } else {
                    Ok(Remuxed::Yes(b"converted".to_vec(), serde_json::json!({"changed": true, "transcoded": true})))
                }
            }
        };
        // a plain (not fragmented) MP4 is looked at too: here it needs nothing, and is sent as stored
        assert_eq!(phone_safe_mp4("w/v.mp4", url(&plain), &cache, sidecar).await, url(&plain));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // one the sidecar converts is sent converted, under the same data URL head
        let converted = format!("data:video/mp4;name:v.mp4;base64,{}", b64.encode(b"converted"));
        assert_eq!(phone_safe_mp4("w/v.mp4", url(&fragmented), &cache, sidecar).await, converted);
        assert_eq!(phone_safe_mp4("w/v.mp4", b64.encode(&fragmented), &cache, sidecar).await, b64.encode(b"converted"), "bare base64");
        // the same bytes again (a campaign): from the cache, the sidecar is not asked again
        assert_eq!(phone_safe_mp4("w/v.mp4", url(&plain), &cache, sidecar).await, url(&plain));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // a failure is sent as stored and not remembered
        let bad = [fragmented.clone(), b"bad".to_vec()].concat();
        assert_eq!(phone_safe_mp4("w/v.mp4", url(&bad), &cache, sidecar).await, url(&bad));
        assert_eq!(phone_safe_mp4("w/v.mp4", url(&bad), &cache, sidecar).await, url(&bad));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        // not an MP4 inside (no ftyp): never sent to the sidecar
        assert_eq!(phone_safe_mp4("w/v.mp4", url(b"%PDF-1.7"), &cache, sidecar).await, url(b"%PDF-1.7"));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        // at most SENT_VIDEOS_MAX videos are kept
        for i in 0..SENT_VIDEOS_MAX + 2 {
            let other = [fragmented.clone(), vec![i as u8]].concat();
            phone_safe_mp4("w/v.mp4", url(&other), &cache, sidecar).await;
        }
        assert_eq!(cache.0.lock().await.len(), SENT_VIDEOS_MAX);
    }

    #[tokio::test]
    async fn template_to_pdf_writes_the_rendered_template() {
        let f = fixture().await;
        let r = event(in_run(&f.to_pdf(), &pdf_args(json!({"fileName": "inv.pdf", "fileLocation": "/docs", "fileOverride": true}))).await);
        assert_eq!(r.0, "output");
        let detail = &r.1["fileData"];
        assert_eq!(detail["filePath"], json!("/docs/inv.pdf"));
        assert!(detail.get("lastModified").is_none(), "Gson leaves nulls out");
        // The blank codes are the caller's: the URL's app and the caller's client.
        assert_eq!(*f.templates.lookups.lock(), ["invoice appbuilder SYSTEM"]);
        let up = f.uploads.lock()[0].clone();
        assert_eq!(up.path, "/api/files/internal/secured");
        assert_eq!(up.query, "clientCode=SYSTEM&override=true&filePath=%2Fdocs&fileName=inv.pdf");
        assert_eq!(up.content_type, None);
        assert_eq!(detail["size"], json!(up.bytes.len()));
        // The fingerprint is of the very bytes the files service got.
        assert_eq!(detail["sha256"], json!(sha256_hex(&up.bytes)));
        assert_eq!(detail["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(assert_valid(&up.bytes), 1);
        assert_eq!(pdf_text(&up.bytes), ["Invoice 42\nDear Ann, & thanks."]);

        // The language expression picks the set; explicit codes are used as they are.
        let a = pdf_args(json!({"appCode": "app2", "clientCode": "C9", "templateData": {"lang": "fr", "name": "Zoe"}, "fileName": "x"}));
        in_run(&f.to_pdf(), &a).await.unwrap();
        assert_eq!(f.templates.lookups.lock()[1], "invoice app2 C9");
        let up = f.uploads.lock()[1].clone();
        assert_eq!(up.query, "clientCode=C9&override=false&filePath=%2F&fileName=x");
        assert_eq!(pdf_text(&up.bytes), ["Bonjour Zoe"]);
    }

    #[tokio::test]
    async fn file_names() {
        let f = fixture().await;
        let name_of = |i: usize| f.uploads.lock()[i].query.split("fileName=").nth(1).unwrap().to_string();
        in_run(&f.to_pdf(), &pdf_args(json!({"fileLocation": "/reports/out/"}))).await.unwrap();
        assert_eq!(name_of(0), "out");
        in_run(&f.to_pdf(), &pdf_args(json!({"fileLocation": " "}))).await.unwrap();
        assert_eq!(name_of(1), "invoice_SYSTEM");
        // The default location is a root, which has no file name: Java fails on the null.
        let e = in_run(&f.to_pdf(), &pdf_args(json!({}))).await.err().unwrap();
        assert_eq!(e.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(e.text().contains("getFileName()"), "{}", e.text());
        let e = in_run(&f.to_pdf(), &pdf_args(json!({"fileLocation": "a\u{0}b"}))).await.err().unwrap();
        assert_eq!(e.text(), "Nul character not allowed: a\u{0}b");
        assert_eq!(f.uploads.lock().len(), 2);
        // A blank last name is no name at all.
        in_run(&f.to_pdf(), &pdf_args(json!({"fileLocation": "/ /"}))).await.unwrap();
        assert_eq!(name_of(2), "file");
        assert_eq!(extract_file_name("", "t", "C").unwrap(), "t_C");
        assert_eq!(extract_file_name("/a//b", "t", "C").unwrap(), "b");
    }

    #[tokio::test]
    async fn template_failures() {
        let f = fixture().await;
        let fails = |over: serde_json::Value| {
            let pdf = f.to_pdf();
            async move { in_run(&pdf, &pdf_args(over)).await.err().unwrap() }
        };
        let e = fails(json!({"templateName": "nope", "fileName": "x"})).await;
        assert_eq!((e.status(), e.text()), (StatusCode::NOT_FOUND, "Template details missing : nope".to_string()));
        let e = fails(json!({"templateName": "partless", "fileName": "x"})).await;
        assert_eq!((e.status(), e.text()), (StatusCode::INTERNAL_SERVER_ERROR, "Unable to send the email: No template parts found".to_string()));
        for name in ["blank", "bodiless"] {
            let e = fails(json!({"templateName": name, "fileName": "x"})).await;
            assert_eq!((e.status(), e.text()), (StatusCode::INTERNAL_SERVER_ERROR, "template_details_missing".to_string()));
        }
        let e = fails(json!({"templateName": "broken", "fileName": "x"})).await;
        assert!(matches!(e, CoreError::Unknown { .. }), "{e:?}");
        let e = fails(json!({"templateName": "odd", "fileName": "x"})).await;
        assert!(e.text().starts_with("Unable to read the template"), "{}", e.text());
        // The files service refusing, or answering nothing.
        let e = fails(json!({"fileName": "refused"})).await;
        assert_eq!((e.status(), e.text()), (StatusCode::FORBIDDEN, "no write".to_string()));
        let e = fails(json!({"fileName": "empty"})).await;
        assert_eq!(e.text(), "Function with id CoreServices.File.TemplateToPdf not found");
        assert!(f.uploads.lock().len() == 2);
        // Bad arguments, as Gson reads them.
        assert_eq!(fails(json!({"templateData": [1]})).await.text(), "Not a JSON Object: [1]");
        let mut a = pdf_args(json!({}));
        a.shift_remove("templateData");
        assert!(in_run(&f.to_pdf(), &a).await.err().unwrap().text().contains("getAsJsonObject()"));
    }

    #[tokio::test]
    async fn template_to_docx_looks_the_template_up_as_to_pdf_does() {
        let f = fixture().await;
        let t = TemplateToPdf { templates: f.templates.clone(), files: f.files.clone(), security: None };
        let none = serde_json::Map::new();
        // No security context: blank codes resolve to nothing.
        assert_eq!(t.convert_docx("invoice", "", "", &none).await.unwrap(), None);
        // A template that is not there is the same 404 as for a PDF.
        let e = t.convert_docx("nope", "a", "c", &none).await.err().unwrap();
        assert_eq!((e.status(), e.text()), (StatusCode::NOT_FOUND, "Template details missing : nope".to_string()));
        // A template without a body fails as it does for a PDF.
        let e = t.convert_docx("blank", "a", "c", &none).await.err().unwrap();
        assert_eq!((e.status(), e.text()), (StatusCode::INTERNAL_SERVER_ERROR, "template_details_missing".to_string()));
        // The function is registered next to TemplateToPdf with its own signature.
        let docx = Java::new(TemplateToDocx { templates: f.templates.clone(), files: f.files.clone() });
        let sig = docx.signature();
        assert_eq!(sig.get_full_name(), "CoreServices.File.TemplateToDocx");
        assert!(sig.get_parameters().contains_key("templateName") && !sig.get_parameters().contains_key("seal"));
    }

    #[tokio::test]
    async fn only_inside_a_definition_and_a_security_context() {
        let f = fixture().await;
        let pdf = f.to_pdf();
        let a = pdf_args(json!({"fileName": "x"}));
        let e = context::with_request(request(user(&[]), false, None), pdf.internal_execute(&a)).await.err().unwrap();
        assert_eq!(e.text(), "Context does not contain key: KIRun Runtime");
        // No security context: blank codes resolve to nothing; given ones need none.
        let e = context::with_run(context::RunScope::default(), pdf.internal_execute(&a)).await.err().unwrap();
        assert_eq!(e.status(), StatusCode::NOT_FOUND);
        let given = pdf_args(json!({"fileName": "x", "appCode": "a", "clientCode": "c"}));
        context::with_run(context::RunScope::default(), pdf.internal_execute(&given)).await.unwrap();
        // A caller without a URL app or a client: `Tuples.of` refuses the null.
        let no_app = request(auth(json!({"clientCode": "C"}), Some("C"), None), false, None);
        let run = |ctx| context::with_request(ctx, context::with_run(context::RunScope::default(), pdf.internal_execute(&a)));
        assert_eq!(run(no_app).await.err().unwrap().text(), "t1");
        let no_client = request(auth(json!({}), None, Some("app")), false, None);
        assert_eq!(run(no_client).await.err().unwrap().text(), "t2");
    }

    #[tokio::test]
    async fn only_pdf_converts() {
        let f = fixture().await;
        let t = TemplateToPdf { templates: f.templates.clone(), files: f.files.clone(), security: None };
        let e = t.convert("invoice", "a", "c", "docx", &serde_json::Map::new()).await.unwrap_err();
        assert_eq!((e.status(), e.text()), (StatusCode::NOT_FOUND, "The given file format docx is invalid.".to_string()));
        assert_eq!(t.convert("invoice", "", "", "pdf", &serde_json::Map::new()).await.unwrap(), None);
    }

    #[test]
    fn sha256_is_lower_case_hex() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn arguments_and_errors_as_java_reads_them() {
        let a = args(json!({"t": true, "s": "TRUE", "n": 1, "z": null, "o": {}, "l": []}));
        assert!(arg_bool(&a, "t").unwrap());
        assert!(arg_bool(&a, "s").unwrap());
        assert!(!arg_bool(&a, "n").unwrap());
        assert_eq!(arg_bool(&a, "z").unwrap_err().text(), "JsonNull");
        assert_eq!(arg_bool(&a, "o").unwrap_err().text(), "JsonObject");
        assert_eq!(arg_bool(&a, "l").unwrap_err().text(), "JsonArray");
        assert!(arg_bool(&a, "missing").unwrap_err().text().contains("getAsBoolean()"));
        let e = conn_error(ConnError::Feign { status: 409, message: "taken".into(), body: None });
        assert_eq!((e.status(), e.text()), (StatusCode::CONFLICT, "taken".to_string()));
        assert_eq!(conn_error(ConnError::new(StatusCode::BAD_REQUEST, "b")).status(), StatusCode::BAD_REQUEST);
        // The data is read into HashMaps, as JsonUtil.toMap reads it.
        let d = data_of(&args(json!({"d": {"zeta": 1, "alpha": {"b": 1, "a": 2}}})), "d").unwrap();
        assert_eq!(d, *json!({"zeta": 1, "alpha": {"a": 2, "b": 1}}).as_object().unwrap());
    }

    /// Through the KIRun wrapper with Java's signatures, and over the real definitions reader
    /// (offline here, so the template read fails).
    #[tokio::test]
    async fn as_kirun_functions() {
        let f = fixture().await;
        let storage = crate::testing::offline_storage_service().await;
        let mut deps = crate::testing::offline_deps("http://127.0.0.1:1", storage).await;
        deps.files = f.files.clone();
        let all = all(&deps);
        let names: Vec<String> = all.iter().map(|x| x.get_signature().get_full_name()).collect();
        assert_eq!(
            names,
            ["CoreServices.File.FileToBase64", "CoreServices.File.TemplateToPdf", "CoreServices.File.TemplateToDocx", "CoreServices.File.CreateSecuredKey", "CoreServices.File.SaveSecuredFile", "CoreServices.File.MoveFolder"]
        );
        let fep = |a: Map<Value>| {
            FunctionExecutionParameters::new(Arc::new(KIRunFunctionRepository::new()), Arc::new(KIRunSchemaRepository::new())).set_arguments(a)
        };
        context::with_request(request(user(&[]), false, None), async {
            // The defaults: a static file, no metadata.
            let mut out = all[0].execute(&mut fep(args(json!({"filePath": "p"})))).await.unwrap();
            assert_eq!(out.next().unwrap().get_result()["result"], json!("data:p;client=SYSTEM;meta=false"));
            // An unknown file type is refused by the signature's enum.
            assert!(all[0].execute(&mut fep(args(json!({"filePath": "p", "fileType": "other"})))).await.is_err());
            let r = context::with_run(context::RunScope::default(), all[1].execute(&mut fep(args(json!({"templateName": "t", "fileName": "x"}))))).await;
            assert!(r.is_err());
        })
        .await;
        assert!(TemplateSource::template(deps.defs.as_ref(), "t", "a", "c").await.is_err());
    }
}
