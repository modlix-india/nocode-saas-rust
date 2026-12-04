//! Where HTML becomes a PDF for `CoreServices.File.TemplateToPdf` and the template PDF preview.
//!
//! With `[pdf] upstream` set (the pdf-render sidecar, `deploy/pdf-render`: WeasyPrint, CSS with
//! `<style>` blocks and `@page`, tables, borders, colours, fonts, images from the files
//! service), the HTML is posted to `<base>/render` and its PDF returned. Without it, or when the
//! sidecar fails and `[pdf] fallback_on_error` is on, [`crate::pdf`]'s text renderer makes the PDF,
//! as before (DIFFERENCES D31). It is off by default (Kiran, 2026-10-22): a sidecar failure fails the
//! call, so nobody is handed a plain-text cost sheet without knowing why.
//!
//! A Word template (`templateType` `docx`, [`docx_file`]) is not HTML: its `.docx` (in the
//! template's `resources.docx.path`) and the data are posted to the sidecar's `/docx/render`,
//! which fills it and converts it with LibreOffice. There is no text fallback for those.
//!
//! [`seal`]: a finished PDF posted to the sidecar's `/pdf/seal`, which seals it with the platform's
//! document signing certificate (PAdES, plus an RFC 3161 timestamp when one is set). Optional: the
//! certificate lives only in the sidecar's environment (`PDF_SEAL_P12`); without it the sidecar
//! answers 501 and the PDF is kept as it is.
//!
//! [`remux_video`]: a fragmented MP4 (screen and browser recordings, [`is_fragmented_mp4`]) posted to
//! the sidecar's `/media/remux`, which rewrites it as a plain MP4 with its streams copied (ffmpeg
//! `-c copy -movflags +faststart`): WhatsApp reads only the `moov` sample tables, and a fragmented
//! file lists no samples there (Meta 131053 "No video stream found"). With `transcode` the sidecar
//! also re-encodes what Meta accepts but phones cannot play (not H.264 Main/High 8 bit 4:2:0 up to
//! 1080p, sound not AAC stereo), and hands a file that needs nothing back unchanged.

use std::sync::OnceLock;
use std::time::Duration;

use anyhow::Result;
use base64::Engine as _;
use platform::config::UpstreamConfig;
use platform::registry::Registry;
use platform::upstream::Upstream;
use serde::{Deserialize, Serialize};

/// `[pdf]` of the core units.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PdfConfig {
    /// The pdf-render sidecar (`http://pdf-render:8120`). Empty: the text renderer.
    pub upstream: UpstreamConfig,
    /// How long one render may take.
    pub timeout_seconds: u64,
    /// When the sidecar fails, make the text renderer's PDF (logged) instead of failing the call.
    pub fallback_on_error: bool,
}

impl Default for PdfConfig {
    fn default() -> Self {
        Self { upstream: UpstreamConfig::default(), timeout_seconds: 60, fallback_on_error: false }
    }
}

pub struct PdfRenderer {
    sidecar: Option<(Upstream, reqwest::Client)>,
    fallback_on_error: bool,
}

static RENDERER: OnceLock<PdfRenderer> = OnceLock::new();

/// Sets the process's renderer from `[pdf]` (once, at startup; later calls keep the first).
pub fn install(cfg: &PdfConfig, registry: Option<&Registry>) -> Result<()> {
    let r = PdfRenderer::from_config(cfg, registry)?;
    match &r.sidecar {
        Some(_) => tracing::info!(upstream = ?cfg.upstream.entries(), "pdf: the pdf-render sidecar"),
        None => tracing::info!("pdf: the text renderer ([pdf] upstream is not set)"),
    }
    let _ = RENDERER.set(r);
    Ok(())
}

/// `html` as a PDF with the installed renderer (the text renderer when none was installed).
pub async fn render(html: String) -> Result<Vec<u8>, String> {
    match RENDERER.get() {
        Some(r) => r.render(html).await,
        None => text(html).await,
    }
}

/// The `templateType` of a Word template.
pub const DOCX_TYPE: &str = "docx";

const SECURED_FILES: &str = "api/files/secured/file/";

/// The Word file of a template: `None` when the template is not a Word template; else its
/// `resources.docx.path` as a secured files URL (`/api/files/secured/file/<client>/...`), or why it
/// cannot be used. The file must be in the secured files of the template's own client
/// (`clientCode`): the sidecar reads files without asking who is calling, so a template must not
/// be able to name another organisation's file.
pub fn docx_file(template: &serde_json::Value) -> Option<Result<String, String>> {
    if template.get("templateType").and_then(serde_json::Value::as_str) != Some(DOCX_TYPE) {
        return None;
    }
    let path = template.pointer("/resources/docx/path").and_then(serde_json::Value::as_str).unwrap_or("");
    let owner = template.get("clientCode").and_then(serde_json::Value::as_str).unwrap_or("");
    Some(secured_file_of(path, owner))
}

/// `path` as a secured files URL of `owner`'s files (`/api/files/secured/file/<owner>/...`), or why
/// it is not one: the sidecar reads files without asking who is calling, so every file it is
/// handed must be checked to be the client's own.
pub fn secured_file_of(path: &str, owner: &str) -> Result<String, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("the file path is missing".into());
    }
    let Some(rest) = path.trim_start_matches('/').strip_prefix(SECURED_FILES) else {
        return Err(format!("{path} is not a secured files URL"));
    };
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let segments: Vec<&str> = rest.split('/').collect();
    if segments.len() < 2 || segments.iter().any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains('\\')) {
        return Err(format!("{path} is not a file path"));
    }
    if owner.is_empty() || segments[0] != owner {
        return Err(format!("{path} is not in the files of {}", if owner.is_empty() { "the template's client" } else { owner }));
    }
    Ok(format!("/{SECURED_FILES}{rest}"))
}

/// A Word template's file (from [`docx_file`]) filled with `data`, as a PDF, by the sidecar.
pub async fn render_docx(file: String, data: &serde_json::Map<String, serde_json::Value>) -> Result<Vec<u8>, String> {
    match RENDERER.get() {
        Some(r) => r.render_docx(file, data).await,
        None => Err(NO_DOCX_RENDERER.into()),
    }
}

/// A Word template's file (from [`docx_file`]) filled with `data`, answered as the .docx itself (not converted to a PDF),
/// by the sidecar (`/docx/fill`).
pub async fn fill_docx(file: String, data: &serde_json::Map<String, serde_json::Value>) -> Result<Vec<u8>, String> {
    match RENDERER.get() {
        Some(r) => r.fill_docx(file, data).await,
        None => Err(NO_DOCX_RENDERER.into()),
    }
}

/// `html` (a rendered template) as an editable Word file, by the sidecar (`/docx/from-html`). No text fallback: a
/// Word file of plain text is no stand-in for the document.
pub async fn html_to_docx(html: String) -> Result<Vec<u8>, String> {
    match RENDERER.get() {
        Some(r) => r.html_to_docx(html).await,
        None => Err(NO_DOCX_RENDERER.into()),
    }
}

/// What [`seal`] did.
#[derive(Debug, Clone, PartialEq)]
pub enum Sealed {
    /// The sealed PDF and what the sidecar reported (`{sealed, signer, timestamped}`).
    Yes(Vec<u8>, serde_json::Value),
    /// No seal on this environment: no sidecar, or the sidecar has no certificate (501).
    NotConfigured,
}

/// `pdf` sealed with the platform's certificate by the sidecar (see the module text).
pub async fn seal(pdf: Vec<u8>) -> Result<Sealed, String> {
    match RENDERER.get() {
        Some(r) => r.seal(pdf).await,
        None => Ok(Sealed::NotConfigured),
    }
}

/// What a sidecar edit route answered (`/docx/inspect`, `/docx/prepare`, `/pdf/stamp`): the body,
/// and the JSON in its `X-Result` header (what was done; `null` when there is none).
pub struct EditAnswer {
    pub body: Vec<u8>,
    pub result: serde_json::Value,
}

/// Why an edit route did not answer: `Refused` is the sidecar's 400 (the request is wrong: a
/// blank that is not where the mapping says, a bad field, not a Word file), `Failed` anything else.
#[derive(Debug)]
pub enum EditError {
    Refused(String),
    Failed(String),
}

/// `body` posted as JSON to the sidecar's `path` (one of the edit routes).
pub async fn edit(path: &'static str, body: &serde_json::Value) -> Result<EditAnswer, EditError> {
    match RENDERER.get() {
        Some(r) => r.edit(path, body).await,
        None => Err(EditError::Failed(NO_DOCX_RENDERER.into())),
    }
}

/// [`seal`] with the request's client's own certificate for the app when it has one
/// ([`crate::seal_certs`]), else the platform's.
pub async fn seal_for(pdf: Vec<u8>, app_code: &str, client_code: &str) -> Result<Sealed, String> {
    let Some(r) = RENDERER.get() else { return Ok(Sealed::NotConfigured) };
    let tsa = crate::seal_certs::tsa_url();
    let owned = match crate::seal_certs::for_client(app_code, client_code).await {
        Some((p12, password, _subject)) => Some(("client", p12, password)),
        None => crate::seal_certs::platform().map(|(p12, password)| ("platform", p12, password)),
    };
    if let Some((owner, p12, password)) = owned {
        return r.seal_with(pdf, &p12, &password, &tsa).await.map(|s| match s {
            Sealed::Yes(b, mut info) => {
                if let Some(o) = info.as_object_mut() {
                    o.insert("owner".into(), owner.into());
                }
                Sealed::Yes(b, info)
            }
            other => other,
        });
    }
    // no certificate in [seal]: the sidecar's own (PDF_SEAL_P12), if it has one
    r.seal(pdf).await.map(|s| match s {
        Sealed::Yes(b, mut info) => {
            if let Some(o) = info.as_object_mut() {
                o.insert("owner".into(), "platform".into());
            }
            Sealed::Yes(b, info)
        }
        other => other,
    })
}

/// Why a certificate call to the sidecar did not answer.
#[derive(Debug, Clone, PartialEq)]
pub enum CertError {
    /// No sidecar, or (issue) no platform CA on this environment.
    NotConfigured,
    /// The sidecar refused the input (400): the message is for the person.
    Refused(String),
    Failed(String),
}

/// `/seal/inspect`: what an uploaded `.p12` holds (subject, issuer, notBefore, notAfter, fingerprint, ...),
/// refused when it cannot seal (no key, wrong password, cannot sign, expired).
pub async fn inspect_cert(p12: &[u8], password: &str) -> Result<serde_json::Value, CertError> {
    let Some(r) = RENDERER.get() else { return Err(CertError::NotConfigured) };
    let body = serde_json::json!({"p12": base64::engine::general_purpose::STANDARD.encode(p12), "password": password});
    r.cert_call("/seal/inspect", body).await
}

/// `/seal/issue`: a new certificate from the platform's private CA: `(p12, password, info)`.
pub async fn issue_cert(common_name: &str, organization: &str) -> Result<(Vec<u8>, String, serde_json::Value), CertError> {
    let Some(r) = RENDERER.get() else { return Err(CertError::NotConfigured) };
    let mut body = serde_json::json!({"commonName": common_name, "organization": organization});
    if let Some((ca, password)) = crate::seal_certs::ca() {
        body["caP12"] = base64::engine::general_purpose::STANDARD.encode(ca).into();
        body["caPassword"] = password.into();
    }
    let out = r.cert_call("/seal/issue", body).await?;
    let p12 = out
        .get("p12")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        .ok_or_else(|| CertError::Failed("no p12 in the answer".into()))?;
    let password = out.get("password").and_then(serde_json::Value::as_str).unwrap_or("").to_string();
    Ok((p12, password, out.get("info").cloned().unwrap_or_default()))
}

/// What [`remux_video`] did.
#[derive(Debug, Clone, PartialEq)]
pub enum Remuxed {
    /// The plain MP4 and what the sidecar reported (`{fragmented, video, audio, frames, ...}`).
    Yes(Vec<u8>, serde_json::Value),
    /// No sidecar on this environment.
    NotConfigured,
}

/// `video` rewritten by the sidecar as a plain MP4, its streams copied; with `transcode`, also made
/// playable on phones (see the module text).
pub async fn remux_video(video: Vec<u8>, transcode: bool) -> Result<Remuxed, String> {
    match RENDERER.get() {
        Some(r) => r.remux_video(video, transcode).await,
        None => Ok(Remuxed::NotConfigured),
    }
}

/// How long one `/media/remux` may take: re-encoding a minute of 1080p video takes far longer than
/// a render, so it does not share `[pdf] timeout_seconds` (the sidecar gives ffmpeg 120 s per run).
const REMUX_TIMEOUT: Duration = Duration::from_secs(240);

/// True for a fragmented MP4 (ISO BMFF): a `moof` box at the top level, or an `mvex` box in the
/// `moov`. Such a file keeps its frames in fragments and lists none in the `moov` sample tables.
pub fn is_fragmented_mp4(bytes: &[u8]) -> bool {
    if bytes.len() < 8 || &bytes[4..8] != b"ftyp" {
        return false;
    }
    mp4_boxes(bytes, 0, bytes.len()).any(|(kind, body, end)| match &kind {
        b"moof" => true,
        b"moov" => mp4_boxes(bytes, body, end).any(|(k, _, _)| &k == b"mvex"),
        _ => false,
    })
}

/// The boxes between `start` and `end`: (type, start of the payload, end of the box). Stops at
/// the first box whose size does not fit.
fn mp4_boxes(bytes: &[u8], start: usize, end: usize) -> impl Iterator<Item = ([u8; 4], usize, usize)> + '_ {
    let mut i = start;
    std::iter::from_fn(move || {
        let head = bytes.get(i..i.checked_add(8)?.min(end))?;
        if head.len() < 8 {
            return None;
        }
        let mut size = u32::from_be_bytes(head[0..4].try_into().ok()?) as u64;
        let kind: [u8; 4] = head[4..8].try_into().ok()?;
        let mut header = 8u64;
        if size == 1 {
            let large = bytes.get(i + 8..i + 16).filter(|_| i + 16 <= end)?;
            size = u64::from_be_bytes(large.try_into().ok()?);
            header = 16;
        } else if size == 0 {
            size = (end - i) as u64;
        }
        if size < header || (i as u64).checked_add(size)? > end as u64 {
            return None;
        }
        let item = (kind, i + header as usize, i + size as usize);
        i += size as usize;
        Some(item)
    })
}

const NO_DOCX_RENDERER: &str = "Word templates need the pdf-render service: [pdf] upstream is not set";

async fn text(html: String) -> Result<Vec<u8>, String> {
    tokio::task::spawn_blocking(move || crate::pdf::html_to_pdf(&html)).await.map_err(|e| e.to_string())
}

impl PdfRenderer {
    pub fn from_config(cfg: &PdfConfig, registry: Option<&Registry>) -> Result<Self> {
        let sidecar = if cfg.upstream.entries().is_empty() {
            None
        } else {
            let http = reqwest::Client::builder().timeout(Duration::from_secs(cfg.timeout_seconds.max(1))).build()?;
            Some((Upstream::from_config(&cfg.upstream, registry)?, http))
        };
        Ok(Self { sidecar, fallback_on_error: cfg.fallback_on_error })
    }

    pub async fn render(&self, html: String) -> Result<Vec<u8>, String> {
        // A blank body has nothing to lay out (the sidecar refuses it): the text renderer's
        // empty page, as before.
        let Some((upstream, http)) = self.sidecar.as_ref().filter(|_| !html.trim().is_empty()) else {
            return text(html).await;
        };
        let sent = upstream
            .send("/render", |base| {
                http.post(format!("{base}/render"))
                    .header(reqwest::header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .body(html.clone())
            })
            .await;
        let failure = match sent {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(b) if b.starts_with(b"%PDF") => return Ok(b.to_vec()),
                Ok(_) => "the answer is not a PDF".to_string(),
                Err(e) => e.to_string(),
            },
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                format!("{status}: {}", body.chars().take(200).collect::<String>())
            }
            Err(e) => e.to_string(),
        };
        if self.fallback_on_error {
            tracing::warn!(error = %failure, "pdf-render failed, using the text renderer");
            text(html).await
        } else {
            Err(format!("pdf-render failed: {failure}"))
        }
    }

    /// `/pdf/seal`: the PDF as the body; 200 is the sealed PDF with what was done in `X-Result`,
    /// 501 is no certificate on this environment.
    pub async fn seal(&self, pdf: Vec<u8>) -> Result<Sealed, String> {
        let Some((upstream, http)) = self.sidecar.as_ref() else { return Ok(Sealed::NotConfigured) };
        let sent = upstream
            .send("/pdf/seal", |base| {
                http.post(format!("{base}/pdf/seal")).header(reqwest::header::CONTENT_TYPE, "application/pdf").body(pdf.clone())
            })
            .await;
        let failure = match sent {
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_IMPLEMENTED => return Ok(Sealed::NotConfigured),
            Ok(resp) if resp.status().is_success() => {
                let result = resp
                    .headers()
                    .get("x-result")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| serde_json::from_str(v).ok())
                    .unwrap_or_else(|| serde_json::json!({"sealed": true}));
                match resp.bytes().await {
                    Ok(b) if b.starts_with(b"%PDF") => return Ok(Sealed::Yes(b.to_vec(), result)),
                    Ok(_) => "the answer is not a PDF".to_string(),
                    Err(e) => e.to_string(),
                }
            }
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                format!("{status}: {}", text.chars().take(200).collect::<String>())
            }
            Err(e) => e.to_string(),
        };
        Err(format!("pdf-render could not seal the PDF: {failure}"))
    }

    /// `/pdf/seal` with a JSON body: sealed with the given client certificate.
    pub async fn seal_with(&self, pdf: Vec<u8>, p12: &[u8], password: &str, tsa_url: &str) -> Result<Sealed, String> {
        let Some((upstream, http)) = self.sidecar.as_ref() else { return Ok(Sealed::NotConfigured) };
        let b64 = base64::engine::general_purpose::STANDARD;
        let body = serde_json::json!({"pdf": b64.encode(&pdf), "p12": b64.encode(p12), "password": password, "tsaUrl": tsa_url});
        let sent = upstream.send("/pdf/seal", |base| http.post(format!("{base}/pdf/seal")).json(&body)).await;
        let failure = match sent {
            Ok(resp) if resp.status().is_success() => {
                let result = resp
                    .headers()
                    .get("x-result")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| serde_json::from_str(v).ok())
                    .unwrap_or_else(|| serde_json::json!({"sealed": true}));
                match resp.bytes().await {
                    Ok(b) if b.starts_with(b"%PDF") => return Ok(Sealed::Yes(b.to_vec(), result)),
                    Ok(_) => "the answer is not a PDF".to_string(),
                    Err(e) => e.to_string(),
                }
            }
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                format!("{status}: {}", text.chars().take(200).collect::<String>())
            }
            Err(e) => e.to_string(),
        };
        Err(format!("pdf-render could not seal the PDF with the client's certificate: {failure}"))
    }

    /// `/media/remux` (`?transcode=1` with `transcode`): the video as the body; 200 is the plain MP4
    /// with what was done in `X-Result` (`"changed": false`: the very bytes sent, nothing to do).
    pub async fn remux_video(&self, video: Vec<u8>, transcode: bool) -> Result<Remuxed, String> {
        let Some((upstream, http)) = self.sidecar.as_ref() else { return Ok(Remuxed::NotConfigured) };
        let route = if transcode { "/media/remux?transcode=1" } else { "/media/remux" };
        let sent = upstream
            .send("/media/remux", |base| {
                http.post(format!("{base}{route}"))
                    .timeout(REMUX_TIMEOUT)
                    .header(reqwest::header::CONTENT_TYPE, "video/mp4")
                    .body(video.clone())
            })
            .await;
        let failure = match sent {
            Ok(resp) if resp.status().is_success() => {
                let result = resp
                    .headers()
                    .get("x-result")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| serde_json::from_str(v).ok())
                    .unwrap_or_else(|| serde_json::json!({}));
                match resp.bytes().await {
                    Ok(b) if b.len() >= 8 && &b[4..8] == b"ftyp" && !is_fragmented_mp4(&b) => return Ok(Remuxed::Yes(b.to_vec(), result)),
                    Ok(_) => "the answer is not a plain MP4".to_string(),
                    Err(e) => e.to_string(),
                }
            }
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                format!("{status}: {}", text.chars().take(300).collect::<String>())
            }
            Err(e) => e.to_string(),
        };
        Err(format!("pdf-render could not remux the video: {failure}"))
    }

    /// A JSON call to the sidecar's certificate routes.
    async fn cert_call(&self, path: &str, body: serde_json::Value) -> Result<serde_json::Value, CertError> {
        let Some((upstream, http)) = self.sidecar.as_ref() else { return Err(CertError::NotConfigured) };
        let sent = upstream.send(path, |base| http.post(format!("{base}{path}")).json(&body)).await;
        match sent {
            Ok(resp) if resp.status().is_success() => resp.json().await.map_err(|e| CertError::Failed(e.to_string())),
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_IMPLEMENTED => Err(CertError::NotConfigured),
            Ok(resp) if resp.status() == reqwest::StatusCode::BAD_REQUEST => {
                let text = resp.text().await.unwrap_or_default();
                Err(CertError::Refused(text.trim_start_matches("seal: ").chars().take(300).collect()))
            }
            Ok(resp) => {
                let status = resp.status();
                Err(CertError::Failed(format!("{status}: {}", resp.text().await.unwrap_or_default().chars().take(200).collect::<String>())))
            }
            Err(e) => Err(CertError::Failed(e.to_string())),
        }
    }

    /// `/docx/render`: the Word file and the data as JSON.    /// `/docx/render`: the Word file and the data as JSON. No text fallback: a plain-text page is
    /// no stand-in for a builder's agreement.
    pub async fn render_docx(&self, file: String, data: &serde_json::Map<String, serde_json::Value>) -> Result<Vec<u8>, String> {
        let Some((upstream, http)) = self.sidecar.as_ref() else { return Err(NO_DOCX_RENDERER.into()) };
        let body = serde_json::json!({"file": file, "data": data});
        let sent = upstream.send("/docx/render", |base| http.post(format!("{base}/docx/render")).json(&body)).await;
        let failure = match sent {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(b) if b.starts_with(b"%PDF") => return Ok(b.to_vec()),
                Ok(_) => "the answer is not a PDF".to_string(),
                Err(e) => e.to_string(),
            },
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                format!("{status}: {}", text.chars().take(300).collect::<String>())
            }
            Err(e) => e.to_string(),
        };
        Err(format!("pdf-render failed on the Word template: {failure}"))
    }

    /// `/docx/fill`: the Word template and the data as JSON; the filled .docx comes back (a zip, `PK`).
    pub async fn fill_docx(&self, file: String, data: &serde_json::Map<String, serde_json::Value>) -> Result<Vec<u8>, String> {
        let Some((upstream, http)) = self.sidecar.as_ref() else { return Err(NO_DOCX_RENDERER.into()) };
        let body = serde_json::json!({"file": file, "data": data});
        let sent = upstream.send("/docx/fill", |base| http.post(format!("{base}/docx/fill")).json(&body)).await;
        Self::docx_answer(sent, "fill the Word template").await
    }

    /// `/docx/from-html`: the rendered HTML as the body (UTF-8); the Word file comes back.
    pub async fn html_to_docx(&self, html: String) -> Result<Vec<u8>, String> {
        let Some((upstream, http)) = self.sidecar.as_ref().filter(|_| !html.trim().is_empty()) else {
            return Err(NO_DOCX_RENDERER.into());
        };
        let sent = upstream
            .send("/docx/from-html", |base| {
                http.post(format!("{base}/docx/from-html")).header(reqwest::header::CONTENT_TYPE, "text/html; charset=utf-8").body(html.clone())
            })
            .await;
        Self::docx_answer(sent, "make the Word file").await
    }

    async fn docx_answer(sent: Result<reqwest::Response, impl std::fmt::Display>, what: &str) -> Result<Vec<u8>, String> {
        let failure = match sent {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(b) if b.starts_with(b"PK") => return Ok(b.to_vec()),
                Ok(_) => "the answer is not a Word file".to_string(),
                Err(e) => e.to_string(),
            },
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                format!("{status}: {}", text.chars().take(300).collect::<String>())
            }
            Err(e) => e.to_string(),
        };
        Err(format!("pdf-render failed to {what}: {failure}"))
    }

    /// See [`edit`].
    pub async fn edit(&self, path: &'static str, body: &serde_json::Value) -> Result<EditAnswer, EditError> {
        let Some((upstream, http)) = self.sidecar.as_ref() else { return Err(EditError::Failed(NO_DOCX_RENDERER.into())) };
        let sent = upstream.send(path, |base| http.post(format!("{base}{path}")).json(body)).await;
        let resp = sent.map_err(|e| EditError::Failed(format!("pdf-render {path}: {e}")))?;
        let status = resp.status();
        let result = resp
            .headers()
            .get("x-result")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| serde_json::from_str(v).ok())
            .unwrap_or(serde_json::Value::Null);
        let bytes = resp.bytes().await.map_err(|e| EditError::Failed(format!("pdf-render {path}: {e}")))?;
        if status.is_success() {
            return Ok(EditAnswer { body: bytes.to_vec(), result });
        }
        let text: String = String::from_utf8_lossy(&bytes).chars().take(400).collect();
        if status == reqwest::StatusCode::BAD_REQUEST {
            Err(EditError::Refused(text))
        } else {
            Err(EditError::Failed(format!("pdf-render {path}: {status}: {text}")))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;

    use super::*;

    const SIDECAR_PDF: &[u8] = b"%PDF-1.7 from the sidecar";

    /// A fake sidecar answering `status` with `body`, recording what it was sent.
    async fn sidecar(status: StatusCode, body: &'static [u8]) -> (String, Arc<Mutex<Vec<(String, String)>>>) {
        let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
        let s2 = seen.clone();
        let app = Router::new().route(
            "/render",
            post(move |h: HeaderMap, b: String| {
                let s = s2.clone();
                async move {
                    s.lock().unwrap().push((h["content-type"].to_str().unwrap().to_string(), b));
                    (status, body)
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (base, seen)
    }

    fn renderer(upstream: &str, fallback_on_error: bool) -> PdfRenderer {
        let cfg = PdfConfig { upstream: UpstreamConfig::One(upstream.into()), timeout_seconds: 5, fallback_on_error };
        PdfRenderer::from_config(&cfg, None).unwrap()
    }

    fn is_text_renderer_pdf(pdf: &[u8]) -> bool {
        pdf.starts_with(b"%PDF-1.4") && pdf != SIDECAR_PDF
    }

    #[tokio::test]
    async fn the_sidecar_renders_when_configured() {
        let (base, seen) = sidecar(StatusCode::OK, SIDECAR_PDF).await;
        let html = "<style>td { border: 1px solid }</style><table><tr><td>\u{20B9} 10</td></tr></table>";
        assert_eq!(renderer(&base, true).render(html.into()).await.unwrap(), SIDECAR_PDF);
        assert_eq!(seen.lock().unwrap()[0], ("text/html; charset=utf-8".to_string(), html.to_string()), "the HTML as is");
        // A blank body never reaches it.
        assert!(is_text_renderer_pdf(&renderer(&base, true).render("  ".into()).await.unwrap()));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn no_upstream_is_the_text_renderer() {
        let r = PdfRenderer::from_config(&PdfConfig::default(), None).unwrap();
        assert!(r.sidecar.is_none());
        assert!(is_text_renderer_pdf(&r.render("<p>Hello</p>".into()).await.unwrap()));
        // Nothing installed in this process: the same.
        assert!(is_text_renderer_pdf(&render("<p>Hello</p>".into()).await.unwrap()));
    }

    #[tokio::test]
    async fn a_failing_sidecar_falls_back_or_fails_as_configured() {
        let (refusing, _) = sidecar(StatusCode::INTERNAL_SERVER_ERROR, b"render failed: ValueError").await;
        let (not_pdf, _) = sidecar(StatusCode::OK, b"<html>oops</html>").await;
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        for base in [&refusing, &not_pdf, &closed] {
            assert!(is_text_renderer_pdf(&renderer(base, true).render("<p>x</p>".into()).await.unwrap()), "{base}");
            let e = renderer(base, false).render("<p>x</p>".into()).await.unwrap_err();
            assert!(e.starts_with("pdf-render failed: "), "{e}");
        }
        let e = renderer(&refusing, false).render("<p>x</p>".into()).await.unwrap_err();
        assert!(e.contains("500") && e.contains("ValueError"), "{e}");
    }

    /// One local run against a real sidecar (`docker run -p 127.0.0.1:8120:8120 pdf-render`).
    #[tokio::test]
    #[ignore = "needs a running pdf-render: PDF_RENDER_URL, PDF_RENDER_HTML (a file), PDF_RENDER_OUT"]
    async fn renders_through_a_running_sidecar() {
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let html = std::fs::read_to_string(var("PDF_RENDER_HTML")).unwrap();
        let pdf = renderer(&var("PDF_RENDER_URL"), false).render(html).await.unwrap();
        assert!(pdf.starts_with(b"%PDF") && !pdf.starts_with(b"%PDF-1.4"), "made by the sidecar, not the text renderer");
        std::fs::write(var("PDF_RENDER_OUT"), pdf).unwrap();
    }

    /// One local run of a real video through a real sidecar's `/media/remux`.
    #[tokio::test]
    #[ignore = "needs a running pdf-render with ffmpeg: PDF_RENDER_URL, REMUX_IN (an MP4), REMUX_OUT"]
    async fn remuxes_through_a_running_sidecar() {
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let video = std::fs::read(var("REMUX_IN")).unwrap();
        let Remuxed::Yes(plain, result) = renderer(&var("PDF_RENDER_URL"), false).remux_video(video, true).await.unwrap() else {
            panic!("no sidecar")
        };
        assert!(!is_fragmented_mp4(&plain));
        assert!(result["frames"].as_u64().unwrap_or(0) > 0, "{result}");
        std::fs::write(var("REMUX_OUT"), plain).unwrap();
    }

    #[test]
    fn a_word_template_names_a_file_of_its_own_client() {
        use serde_json::json;
        let t = |path: serde_json::Value, client: &str| json!({"templateType": "docx", "clientCode": client, "resources": {"docx": {"path": path}}});
        assert!(docx_file(&json!({"templateType": "pdf", "resources": {"docx": {"path": "x"}}})).is_none(), "not a Word template");
        assert!(docx_file(&json!({"templateParts": {}})).is_none());
        let ok = docx_file(&t(json!("/api/files/secured/file/ANTER/cxzump/_templates/al.docx"), "ANTER")).unwrap();
        assert_eq!(ok.unwrap(), "/api/files/secured/file/ANTER/cxzump/_templates/al.docx");
        let ok = docx_file(&t(json!("api/files/secured/file/ANTER/a.docx?x=1"), "ANTER")).unwrap();
        assert_eq!(ok.unwrap(), "/api/files/secured/file/ANTER/a.docx", "no leading slash, query dropped");
        for (path, client) in [
            (json!(null), "ANTER"),
            (json!("  "), "ANTER"),
            (json!("/api/files/secured/file/ANTER/a\\b.docx"), "ANTER"),
            (json!("/api/files/static/file/ANTER/a.docx"), "ANTER"),
            (json!("https://evil/x.docx"), "ANTER"),
            (json!("/api/files/secured/file/OTHER/a.docx"), "ANTER"),
            (json!("/api/files/secured/file/ANTER/../OTHER/a.docx"), "ANTER"),
            (json!("/api/files/secured/file/ANTER//a.docx"), "ANTER"),
            (json!("/api/files/secured/file/ANTER"), "ANTER"),
            (json!("/api/files/secured/file/ANTER/a.docx"), ""),
        ] {
            assert!(docx_file(&t(path.clone(), client)).unwrap().is_err(), "{path} for {client}");
        }
    }

    #[tokio::test]
    async fn a_word_template_goes_to_the_sidecar_as_json() {
        let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::default();
        let s2 = seen.clone();
        let app = Router::new().route(
            "/docx/render",
            post(move |b: axum::Json<serde_json::Value>| {
                let s = s2.clone();
                async move {
                    let fail = b.0["data"]["fail"] == true;
                    s.lock().unwrap().push(b.0);
                    if fail { (StatusCode::BAD_REQUEST, &b"docx: template: bad tag"[..]) } else { (StatusCode::OK, SIDECAR_PDF) }
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let data = serde_json::json!({"al": {"unit": {"number": "B-1504"}}});
        let pdf = renderer(&base, true).render_docx("/api/files/secured/file/A/x.docx".into(), data.as_object().unwrap()).await.unwrap();
        assert_eq!(pdf, SIDECAR_PDF);
        assert_eq!(seen.lock().unwrap()[0], serde_json::json!({"file": "/api/files/secured/file/A/x.docx", "data": data}));
        // A refusal is an error even with fallback_on_error: no text page for a Word template.
        let bad = serde_json::json!({"fail": true});
        let e = renderer(&base, true).render_docx("/f".into(), bad.as_object().unwrap()).await.unwrap_err();
        assert!(e.contains("400") && e.contains("bad tag"), "{e}");
        let none = PdfRenderer::from_config(&PdfConfig::default(), None).unwrap();
        assert!(none.render_docx("/f".into(), data.as_object().unwrap()).await.unwrap_err().contains("[pdf] upstream"));
    }

    #[tokio::test]
    async fn a_pdf_is_sealed_by_the_sidecar_or_kept_when_no_seal_is_set() {
        let app = Router::new().route(
            "/pdf/seal",
            post(|h: HeaderMap, b: axum::body::Bytes| async move {
                assert_eq!(h["content-type"], "application/pdf");
                match &b[..] {
                    b"%PDF none" => (StatusCode::NOT_IMPLEMENTED, HeaderMap::new(), b"seal: no certificate".to_vec()),
                    b"%PDF bad" => (StatusCode::INTERNAL_SERVER_ERROR, HeaderMap::new(), b"seal failed: KeyError".to_vec()),
                    _ => {
                        let mut out = HeaderMap::new();
                        out.insert("x-result", r#"{"sealed":true,"signer":"Test Seal","timestamped":false}"#.parse().unwrap());
                        (StatusCode::OK, out, [&b[..], b" sealed"].concat())
                    }
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let r = renderer(&base, true);
        let done = r.seal(b"%PDF form".to_vec()).await.unwrap();
        assert_eq!(done, Sealed::Yes(b"%PDF form sealed".to_vec(), serde_json::json!({"sealed": true, "signer": "Test Seal", "timestamped": false})));
        assert_eq!(r.seal(b"%PDF none".to_vec()).await.unwrap(), Sealed::NotConfigured, "501: no certificate here");
        let e = r.seal(b"%PDF bad".to_vec()).await.unwrap_err();
        assert!(e.contains("500") && e.contains("KeyError"), "{e}");
        let none = PdfRenderer::from_config(&PdfConfig::default(), None).unwrap();
        assert_eq!(none.seal(b"%PDF x".to_vec()).await.unwrap(), Sealed::NotConfigured, "no sidecar");
        assert_eq!(seal(b"%PDF x".to_vec()).await.unwrap(), Sealed::NotConfigured, "nothing installed");
    }

    /// An MP4 box: size, type, payload.
    pub(crate) fn mp4_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        [&((payload.len() + 8) as u32).to_be_bytes()[..], kind, payload].concat()
    }

    /// A fragmented MP4 (a moov with mvex, then moof + mdat) and a plain one (moov, mdat).
    pub(crate) fn mp4s() -> (Vec<u8>, Vec<u8>) {
        let ftyp = mp4_box(b"ftyp", b"isomiso2");
        let fragmented = [
            ftyp.clone(),
            mp4_box(b"moov", &[mp4_box(b"mvhd", &[0; 20]), mp4_box(b"trak", &[0; 8]), mp4_box(b"mvex", &[0; 8])].concat()),
            mp4_box(b"moof", &[0; 16]),
            mp4_box(b"mdat", &[1; 32]),
        ]
        .concat();
        let plain = [ftyp, mp4_box(b"moov", &[mp4_box(b"mvhd", &[0; 20]), mp4_box(b"trak", &[0; 8])].concat()), mp4_box(b"mdat", &[1; 32])].concat();
        (fragmented, plain)
    }

    #[test]
    fn fragmented_mp4_is_told_from_a_plain_one() {
        let (fragmented, plain) = mp4s();
        assert!(is_fragmented_mp4(&fragmented));
        assert!(!is_fragmented_mp4(&plain));
        // a moof alone (no mvex) is enough, and so is an mvex alone
        let moof_only = [mp4_box(b"ftyp", b"isom"), mp4_box(b"moov", &mp4_box(b"trak", &[])), mp4_box(b"moof", &[])].concat();
        assert!(is_fragmented_mp4(&moof_only));
        assert!(!is_fragmented_mp4(b"%PDF-1.7 not a video"));
        assert!(!is_fragmented_mp4(&fragmented[..30]), "cut short: no complete moov");
        // a box claiming more than the file holds stops the walk without a panic
        let broken = [mp4_box(b"ftyp", b"isom"), vec![0xff, 0xff, 0xff, 0xff], b"moov".to_vec()].concat();
        assert!(!is_fragmented_mp4(&broken));
        let large = [mp4_box(b"ftyp", b"isom"), [&1u32.to_be_bytes()[..], b"moof", &24u64.to_be_bytes()[..], &[0u8; 8]].concat()].concat();
        assert!(is_fragmented_mp4(&large), "64-bit box size");
    }

    #[tokio::test]
    async fn the_sidecar_remuxes_a_video() {
        let (fragmented, plain) = mp4s();
        let answer = plain.clone();
        let app = Router::new().route(
            "/media/remux",
            post(move |h: HeaderMap, q: axum::extract::RawQuery, b: axum::body::Bytes| {
                let answer = answer.clone();
                async move {
                    assert_eq!(h["content-type"], "video/mp4");
                    let mut out = HeaderMap::new();
                    match &b[..] {
                        b"text" => (StatusCode::BAD_REQUEST, out, b"media: no video stream in the file".to_vec()),
                        b"same" => (StatusCode::OK, out, b.to_vec()),
                        _ => {
                            let result = serde_json::json!({"fragmented": true, "frames": 50, "query": q.0});
                            out.insert("x-result", result.to_string().parse().unwrap());
                            (StatusCode::OK, out, answer)
                        }
                    }
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let r = renderer(&base, false);
        let done = serde_json::json!({"fragmented": true, "frames": 50, "query": null});
        assert_eq!(r.remux_video(fragmented.clone(), false).await.unwrap(), Remuxed::Yes(plain.clone(), done));
        let done = serde_json::json!({"fragmented": true, "frames": 50, "query": "transcode=1"});
        assert_eq!(r.remux_video(fragmented, true).await.unwrap(), Remuxed::Yes(plain, done), "transcode asks for it");
        let e = r.remux_video(b"text".to_vec(), true).await.unwrap_err();
        assert!(e.contains("400") && e.contains("no video stream"), "{e}");
        assert!(r.remux_video(b"same".to_vec(), true).await.unwrap_err().contains("not a plain MP4"));
        let none = PdfRenderer::from_config(&PdfConfig::default(), None).unwrap();
        assert_eq!(none.remux_video(b"x".to_vec(), true).await.unwrap(), Remuxed::NotConfigured, "no sidecar");
        assert_eq!(remux_video(b"x".to_vec(), true).await.unwrap(), Remuxed::NotConfigured, "nothing installed");
    }

    #[test]
    fn config_defaults_and_shape() {
        let c: PdfConfig = serde_json::from_value(serde_json::json!({"upstream": "http://pdf-render:8120"})).unwrap();
        assert_eq!(c.upstream.entries(), ["http://pdf-render:8120"]);
        assert_eq!((c.timeout_seconds, c.fallback_on_error), (60, false));
        assert!(PdfConfig::default().upstream.entries().is_empty());
    }
}
