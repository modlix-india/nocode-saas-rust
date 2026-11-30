//! `AbstractResourceFileController` and its two subclasses: listing, delete, folders, uploads,
//! zip import and export, the job listings, `copyToClientPage` and `createKey`.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::Response;
use platform::error::{AppError, AppResult};
use serde_json::Value;

use super::{opt_i64, required, Ctx};
use crate::access::{blocked_prefixes, can_read_secured, has_read_access, has_write_access, protected_prefixes, sub_client_list_access};
use crate::errors::{forbidden_path, missing, status, OrApp, UNABLE_TO_READ_UP_FILE};
use crate::fs::{Fs, TempDir};
use crate::fsdao::FileType;
use crate::jackson::{self, json};
use crate::keys::{create_access_key, short_uuid, ChronoUnit};
use crate::model::DetailOut;
use crate::paths::{has_dot_segment, java_url_decode, resolve_with_client_code, resolve_without, uri_part, Kind};
use crate::protected::{first_segment, is_root, name_is_protected, prefix_of};
use crate::spring::{known_total, page_json, safe_bool, Pageable};
use crate::upload::{read_form, read_json};

fn resolved(cx: &Ctx, part: &str) -> (String, String) {
    resolve_without(&cx.uri, part).unwrap_or_default()
}

fn ok_or_empty(d: Option<Value>) -> Response {
    match d {
        Some(v) => json(&v),
        // `ResponseEntity.ok(null)`: a 200 with no body.
        None => {
            let mut r = jackson::text("");
            r.headers_mut().remove(axum::http::header::CONTENT_TYPE);
            r
        }
    }
}

/// A decoded path that could step out of its folder once the object store or a proxy
/// normalizes it (`MINE/../VICTIM/file`): `.` or `..` segments, or a backslash.
pub(crate) fn steps_out(rp: &str) -> bool {
    has_dot_segment(rp) || rp.contains('\\')
}

async fn require_write(cx: &Ctx, kind: Kind, rp: &str, cc: &str) -> AppResult<()> {
    // Every write (delete, folder, upload, import, copy) goes through here: refuse a path with
    // dot segments before anything is written or deleted (XCLIENT-AUDIT M5).
    if steps_out(rp) {
        return Err(forbidden_path(kind, rp));
    }
    if has_write_access(&cx.st, cx.ca(), rp, cc, kind).await.app()? {
        Ok(())
    } else {
        Err(forbidden_path(kind, rp))
    }
}

/// A write at the root whose file name reaches into a protected folder (`name=hrms/x.pdf`, or
/// a file named `hrms` over the folder): the protected folder's own rules must allow it too.
/// Nothing to check when the folder written into is itself the protected one (already checked)
/// or when the target is not protected.
pub(crate) async fn require_write_target(cx: &Ctx, kind: Kind, rp: &str, target: &str, cc: &str) -> AppResult<()> {
    if kind != Kind::Secured {
        return Ok(());
    }
    let prefixes = protected_prefixes(&cx.st);
    if prefix_of(prefixes, rp).is_some() || prefix_of(prefixes, target).is_none() {
        return Ok(());
    }
    require_write(cx, kind, target.trim_start_matches('/'), cc).await
}

/// `GET /**`: a page of a folder's entries.
pub async fn list(cx: &Ctx, kind: Kind) -> AppResult<Response> {
    let (rp, _) = resolved(cx, uri_part(kind));
    let cc = cx.client_code();
    let mut types = Vec::new();
    for v in cx.params.all("fileType") {
        for t in v.split(',').filter(|t| !t.trim().is_empty()) {
            types.push(FileType::parse(t).ok_or_else(|| {
                crate::errors::param_invalid("fileType", format!("Invalid value '{t}' for parameter 'fileType'"))
            })?);
        }
    }
    let page = Pageable::from_params(&cx.params);

    let allowed = has_read_access(&cx.st, cx.ca(), &rp, &cc, kind).await.app()?
        || (kind == Kind::Static && sub_client_list_access(&cx.st, cx.ca(), &rp, &cc).await.app()?);
    if !allowed {
        return Err(forbidden_path(kind, &rp));
    }

    let mut data = Fs::new(&cx.st, kind).list(&cc, &rp, &types, cx.params.get("filter"), &page).await.app()?;
    // The root listing hides a protected folder from a caller without a rule under it. The
    // rules are read only when the page holds such an entry.
    if kind == Kind::Secured
        && is_root(&rp)
        && data.content.iter().any(|d| name_is_protected(protected_prefixes(&cx.st), &d.name).is_some())
    {
        let hidden = blocked_prefixes(&cx.st, cx.ca(), &cc, kind, false).await.app()?;
        if !hidden.is_empty() {
            let before = data.content.len();
            data.content.retain(|d| name_is_protected(&hidden, &d.name).is_none());
            data.total = (data.total - (before - data.content.len()) as i64).max(0);
        }
    }
    let content: Vec<Value> = data
        .content
        .iter()
        .map(|d| DetailOut::listed(d).with_list_paths(kind, &rp, &cc).json())
        .collect();
    let total = known_total(content.len(), &page).unwrap_or(data.total);
    Ok(json(&page_json(content, &page, total)))
}

/// `DELETE /**`: the file or folder (with everything under it, in the tree).
pub async fn delete(cx: &Ctx, kind: Kind) -> AppResult<Response> {
    let (rp, _) = resolved(cx, uri_part(kind));
    let cc = cx.client_code();
    require_write(cx, kind, &rp, &cc).await?;
    let fs = Fs::new(&cx.st, kind);
    let deleted = fs.delete(&format!("{cc}/{rp}")).await.app()?;
    fs.evict(&cc).await;
    Ok(json(&Value::Bool(deleted)))
}

/// `POST /directory/**`. Checks write access, which Java does not.
pub async fn directory(cx: &Ctx, kind: Kind) -> AppResult<Response> {
    let (rp, _) = resolved(cx, "directory");
    let cc = cx.client_code();
    require_write(cx, kind, &rp, &cc).await?;
    let fs = Fs::new(&cx.st, kind);
    let fd = fs.create_folder(&cc, &rp).await.app()?;
    fs.evict(&cc).await;
    Ok(ok_or_empty(fd.map(|d| DetailOut::of(&d).json())))
}

/// `FileExtensionUtil.getFileNameWithExtension`: the requested name keeps the uploaded file's
/// extension.
pub fn name_with_extension(actual: &str, name: &str) -> String {
    if name.trim().is_empty() {
        return String::new();
    }
    let ext = |n: &str| match n.rfind('.') {
        Some(i) if i + 1 < n.len() => n[i + 1..].to_string(),
        _ => String::new(),
    };
    let (actual_ext, given_ext) = (ext(actual), ext(name));
    if given_ext.trim().is_empty() || given_ext != actual_ext {
        format!("{name}.{actual_ext}")
    } else {
        name.to_string()
    }
}

/// `POST /**`: all `file` parts under the path (SZ-600: was first only, as in Java).
/// Returns a single object when one file is uploaded, an array when several are.
pub async fn upload(cx: &mut Ctx, kind: Kind, req: Request) -> AppResult<Response> {
    let mut form = read_form(req, cx.st.work_dir()).await?;
    cx.params.extend(form.texts.clone());
    let cc = cx.client_code();
    let given = form.text("override").map(|o| safe_bool(Some(o)));
    // Static overwrites unless told not to; secured does not unless told to.
    let overwrite = match kind {
        Kind::Static => given.unwrap_or(true),
        Kind::Secured => given.unwrap_or(false),
    };
    let name = form.text("name").map(str::to_string);
    let (rp, raw) = resolved(cx, uri_part(kind));
    require_write(cx, kind, &rp, &cc).await?;

    let mut results: Vec<Value> = Vec::new();
    while let Some(part) = form.take_file("file") {
        let original = part.file_name.clone().unwrap_or_default();
        let file_name = match &name {
            None => original.clone(),
            Some(n) => name_with_extension(&original, n),
        };
        if steps_out(&file_name) {
            return Err(forbidden_path(kind, &format!("{rp}/{file_name}")));
        }
        require_write_target(cx, kind, &rp, &format!("{rp}/{file_name}"), &cc).await?;
        let fd = Fs::new(&cx.st, kind)
            .create_from_file(&cc, &rp, Some(&file_name), &part.file.path, part.size, overwrite, "inline", None)
            .await
            .app()?;
        if let Some(d) = fd {
            results.push(DetailOut::of(&d).with_creation_paths(kind, &raw, &cc).json());
        }
    }
    if results.is_empty() {
        return Err(missing("file"));
    }
    // Single file: return an object (backward compatible). Multiple: return an array.
    if results.len() == 1 {
        Ok(ok_or_empty(results.into_iter().next()))
    } else {
        Ok(json(&Value::Array(results)))
    }
}

/// `POST /import/**`: the zip's folders and files under the path, in the background; the
/// response is the job id. Checks write access, which Java does not.
pub async fn import(cx: &mut Ctx, kind: Kind, req: Request) -> AppResult<Response> {
    let dir = TempDir::new(&cx.st, "import").map_err(AppError::Internal)?;
    let mut form = read_form(req, &dir.path).await?;
    cx.params.extend(form.texts.clone());
    let overwrite = form.text("override").is_none_or(|o| safe_bool(Some(o)));
    let cc = cx.client_code();
    let (rp, _) = resolved(cx, &format!("{}/import", uri_part(kind)));

    let part = form.take_file("file").ok_or_else(|| status(StatusCode::BAD_REQUEST, UNABLE_TO_READ_UP_FILE, &[]))?;
    if !part.file_name.as_deref().unwrap_or("").to_lowercase().ends_with(".zip") {
        return Err(status(StatusCode::BAD_REQUEST, UNABLE_TO_READ_UP_FILE, &[]));
    }
    require_write(cx, kind, &rp, &cc).await?;
    // Into the root: entries under a protected folder the caller may not write are skipped.
    let skip = if is_root(&rp) { blocked_prefixes(&cx.st, cx.ca(), &cc, kind, true).await.app()? } else { Vec::new() };

    let zip = dir.path.join("upload.zip");
    tokio::fs::rename(&part.file.path, &zip).await.map_err(anyhow::Error::from)?;
    let id = crate::jobs::create_row(&cx.st, true, kind, &cc, &rp, None, cx.user_id()).await.app()?;
    crate::jobs::start_import(cx.st.clone(), id, kind, cc, rp, zip, dir, overwrite, skip);
    Ok(json(&Value::from(id)))
}

/// `GET /export/**`: the folder as a zip at `_downloads/<id>.zip`, made in the background.
pub async fn export(cx: &Ctx, kind: Kind) -> AppResult<Response> {
    let (rp, _) = resolved(cx, "export");
    let ca = cx.ca();
    let cc = cx.params.get("clientCode").map(str::to_string).unwrap_or_else(|| ca.client_code().to_string());
    if !has_read_access(&cx.st, ca, &rp, &cc, kind).await.app()? {
        return Err(forbidden_path(kind, &rp));
    }
    // A root export leaves out the protected folders the caller may not read.
    let skip = if is_root(&rp) { blocked_prefixes(&cx.st, ca, &cc, kind, false).await.app()? } else { Vec::new() };
    let cdn = format!("{}_downloads/{}.zip", export_folder(cx, kind, &rp, &cc, &skip).await?, short_uuid());
    let id = crate::jobs::create_row(&cx.st, false, kind, &cc, &rp, Some(&cdn), cx.user_id()).await.app()?;
    crate::jobs::start_export(cx.st.clone(), id, kind, cc, rp, cdn, skip);
    Ok(json(&Value::from(id)))
}

/// Where an export's zip goes: `_downloads/` at the root, as Java does, unless the zip holds a
/// protected folder's files. Then it goes to `<that folder>/_downloads/`, so only callers with
/// a rule under that folder can read it (a root `_downloads/` is open to the open root rule).
async fn export_folder(cx: &Ctx, kind: Kind, rp: &str, cc: &str, skip: &[String]) -> AppResult<String> {
    if kind != Kind::Secured {
        return Ok(String::new());
    }
    let prefixes = protected_prefixes(&cx.st);
    if prefix_of(prefixes, rp).is_some() {
        return Ok(format!("{}/", first_segment(rp)));
    }
    if !is_root(rp) {
        return Ok(String::new());
    }
    for p in prefixes {
        let folder = p.trim().trim_matches('/');
        if folder.is_empty() || skip.contains(p) {
            continue;
        }
        if cx.st.dao().get_id(kind, cc, folder).await.app()?.is_some() {
            return Ok(format!("{folder}/"));
        }
    }
    Ok(String::new())
}

/// `GET /exports`, `GET /imports`: the caller's own jobs.
pub async fn jobs(cx: &Ctx, kind: Kind, imports: bool) -> AppResult<Response> {
    let ca = cx.ca();
    let cc = cx.params.get("clientCode").map(str::to_string).unwrap_or_else(|| ca.client_code().to_string());
    let page = Pageable::from_params(&cx.params);
    Ok(json(&crate::jobs::list(&cx.st, imports, kind, &cc, ca.user.id, &page).await.app()?))
}

/// `POST /static/copyToClientPage`: AI generated images (`SYSTEM/aiGen/<x>/<name>`) copied into
/// the client's `sitezump/<pageName>`. Checks write access there, which Java does not.
pub async fn copy_to_client_page(cx: &Ctx, req: Request) -> AppResult<Response> {
    let page_name = required(&cx.params, "pageName")?.to_string();
    let body = read_json(req.into_body()).await?;
    let Value::Array(items) = body else {
        return Err(crate::errors::literal("FILES.FILE_URLS_REQUIRED", StatusCode::BAD_REQUEST, "A list of file URLs is required").into());
    };
    let cc = cx.client_code();
    let dest = format!("sitezump/{page_name}");
    require_write(cx, Kind::Static, &dest, &cc).await?;

    let fs = Fs::new(&cx.st, Kind::Static);
    let mut out = Vec::new();
    for item in items {
        let url = match &item {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let url_path = url.replace("/api/files/static/file/SYSTEM/aiGen/", "");
        let Some(last) = url_path.rfind('/') else { continue };
        let (url_cc, name) = (&url_path[..last], &url_path[last + 1..]);
        let name = java_url_decode(name);
        let copied = fs.copy_file("SYSTEM", &format!("aiGen/{url_cc}"), &cc, &dest, &name).await.app()?;
        if let Some(d) = copied {
            out.push(DetailOut::of(&d).with_creation_paths(Kind::Static, &dest, &cc).json());
        }
    }
    fs.evict(&cc).await;
    Ok(json(&Value::Array(out)))
}

/// `GET /secured/createKey/**`: a download key for a secured file the caller may read.
///
/// The key holds the DECODED path, the one `GET /secured/file/**` reads and checks, so the key
/// opens exactly the file that URL opens (`Money+Apartment.pdf` is the file `Money Apartment.pdf`,
/// `a%2Bb.pdf` the file `a+b.pdf`). Java stored and checked the path as it came, still encoded,
/// and the key then looked for a file of that encoded name: a 404 for any name with a space or
/// an encoded character (CXZ-1138).
pub async fn create_key(cx: &Ctx) -> AppResult<Response> {
    // Only the route's own `/createKey`: a folder of that name further on is part of the path.
    let path = cx.uri.replacen("/createKey", "", 1);
    let rp = resolve_with_client_code(&path, Kind::Secured).map(|(rp, _)| rp).unwrap_or_default();
    if rp.is_empty() || has_dot_segment(&rp) || !can_read_secured(&cx.st, cx.ca(), &rp).await.app()? {
        return Err(forbidden_path(Kind::Secured, &rp));
    }
    let time = opt_i64(&cx.params, "timeSpan")?;
    let unit = match cx.params.get("timeUnit").filter(|s| !s.trim().is_empty()) {
        None => None,
        Some(u) => Some(ChronoUnit::parse(u).ok_or_else(|| {
            crate::errors::param_invalid("timeUnit", format!("Invalid value '{u}' for parameter 'timeUnit'"))
        })?),
    };
    let limit = match opt_i64(&cx.params, "accessLimit")? {
        None => None,
        Some(l) if l >= 0 => Some(l as u64),
        Some(l) => return Err(crate::errors::param_invalid("accessLimit", format!("Invalid value '{l}' for parameter 'accessLimit'"))),
    };
    let key = create_access_key(&cx.st, time, unit, limit, &rp, Some(cx.ca().user.id)).await?;
    Ok(jackson::text(format!("{}{key}", cx.st.config().secured_keys.key_uri)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_paths_with_dot_segments_are_refused() {
        assert!(steps_out("../VICTIM/file.pdf"));
        assert!(steps_out("a/../../VICTIM/x"));
        assert!(steps_out("a/./b"));
        assert!(steps_out(".."));
        assert!(steps_out("a\\..\\b"));
        assert!(!steps_out("folder/file.v2.pdf"));
        assert!(!steps_out("..hidden/x..y/.env"));
        assert!(!steps_out(""));
    }

    #[test]
    fn names_keep_the_uploaded_extension() {
        assert_eq!(name_with_extension("a.png", "logo"), "logo.png");
        assert_eq!(name_with_extension("a.png", "logo.png"), "logo.png");
        assert_eq!(name_with_extension("a.png", "logo.jpg"), "logo.jpg.png");
        assert_eq!(name_with_extension("noext", "x"), "x.");
        assert_eq!(name_with_extension("a.png", " "), "");
    }
}
