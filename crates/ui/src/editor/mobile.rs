//! The mobile apps of an application (`MobileAppService` and the `ApplicationService` methods
//! the application controller's mobile routes call): the build requests the mobile build
//! machines pick up, each with an Android keystore made on its first save and, for iOS on the
//! platform's account, a bundle id and provisioning profile from App Store Connect.

use std::sync::Arc;

use axum::http::StatusCode;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{doc, Bson, Document};
use overridable::backend::{Backend, Directory, Find};
use overridable::pojo::{convert_json, decode_bson, map_field, str_field, to_jackson, CloneRule as C, Field, Kind as K, Pojo};
use overridable::write::messages::{self as msg, Messages};
use overridable::write::persist::{to_document, Clock};
use overridable::{JMap, JValue};
use platform::error::{AppError, AppResult};
use platform::security::ContextAuthentication;

use crate::editor::apple::Apple;
use crate::editor::firebase::{android_package, Firebase, ANDROID_KEYS};
use crate::editor::jks;
use crate::editor::kinds::{INTERNAL_ONLY, MOBILE_APP_BAD_REQUEST, MOBILE_APP_UNABLE_TO_GEN_KEYSTORE};

pub const COLLECTION: &str = "mobileApp";
pub const MOBILE_APP_CREATE: &str = "Authorities.ROLE_MobileApp_CREATE";

/// `MobileApp`, its `AbstractUpdatableDTO` fields first.
pub const MOBILE_APP: Pojo = Pojo {
    name: "MobileApp",
    parts: &[
        &[
            Field::new("id", K::Str, C::Copy),
            Field::new("createdAt", K::DateTime, C::Copy),
            Field::new("createdBy", K::Str, C::Copy),
            Field::new("updatedAt", K::DateTime, C::Copy),
            Field::new("updatedBy", K::Str, C::Copy),
        ],
        &[
            Field::new("appCode", K::Str, C::Copy),
            Field::new("clientCode", K::Str, C::Copy),
            Field::new("status", K::Str, C::Copy),
            Field::new("errorMessage", K::Str, C::Copy),
            Field::new("details", K::Object, C::Copy),
            Field::new("androidAppURL", K::Str, C::Copy),
            Field::new("iosAppURL", K::Str, C::Copy),
            Field::new("androidKeystore", K::Str, C::Copy),
            Field::new("androidStorePass", K::Str, C::Copy),
            Field::new("androidKeyPass", K::Str, C::Copy),
            Field::new("androidAlias", K::Str, C::Copy),
            Field::new("iosCertificate", K::Str, C::Copy),
            Field::new("iosCertificatePassword", K::Str, C::Copy),
            Field::new("iosProvisioningProfile", K::Str, C::Copy),
            Field::new("iosTeamId", K::Str, C::Copy),
            Field::new("iosBundleId", K::Str, C::Copy),
            // Rust only: push. The Android app's Firebase values (the platform's project, or the
            // tenant's own), and whether the iOS profile was made with Push Notifications on.
            Field::new("firebaseAndroid", K::MapString, C::Copy),
            Field::new("iosPushReady", K::BoxBool, C::Copy),
            // Rust only: each platform's own result, so one platform failing keeps the other's
            // build, and the platforms the next build is for (a save may ask for one) (LZT-3038).
            Field::new("androidStatus", K::Str, C::Copy),
            Field::new("iosStatus", K::Str, C::Copy),
            Field::new("androidError", K::Str, C::Copy),
            Field::new("iosError", K::Str, C::Copy),
            Field::new("buildAndroid", K::BoxBool, C::Copy),
            Field::new("buildIos", K::BoxBool, C::Copy),
            // Rust only (LZT-3043): the build a save queued, when it was queued, when a builder
            // took it and when that builder last said it is alive. A report naming another build
            // is from an older run and changes nothing.
            Field::new("buildId", K::Str, C::Copy),
            Field::new("queuedAt", K::DateTime, C::Copy),
            Field::new("claimedAt", K::DateTime, C::Copy),
            Field::new("heartbeatAt", K::DateTime, C::Copy),
        ],
    ],
};

/// `MobileApp.AppDetails`.
pub const APP_DETAILS: Pojo = Pojo {
    name: "AppDetails",
    parts: &[&[
        Field::new("name", K::Str, C::Copy),
        Field::new("description", K::Str, C::Copy),
        Field::new("startURL", K::Str, C::Copy),
        Field::new("android", K::PrimBool, C::Copy),
        Field::new("ios", K::PrimBool, C::Copy),
        Field::new("iosPublishMode", K::Str, C::Copy),
        Field::new("icon", K::Str, C::Copy),
        Field::new("splashScreen", K::Object, C::Copy),
        Field::new("version", K::PrimInt(0), C::Copy),
        // Rust only: the app registers for push notifications.
        Field::new("pushNotifications", K::BoxBool, C::Copy),
        // Rust only: whose developer accounts the app is on, for both stores and for push
        // (`iosPublishMode` is kept equal to it for the build machine and older readers).
        Field::new("publishMode", K::Str, C::Copy),
    ]],
};

/// `MobileApp.SplashScreenDetails`.
pub const SPLASH_SCREEN: Pojo = Pojo {
    name: "SplashScreenDetails",
    parts: &[&[
        Field::new("image", K::Str, C::Copy),
        Field::new("color", K::Str, C::Copy),
        Field::new("backgroundImage", K::Str, C::Copy),
        Field::new("fullScreen", K::PrimBool, C::Copy),
        Field::new("gravity", K::Str, C::Copy),
        Field::new("color_dark", K::Str, C::Copy),
        Field::new("background_image_dark", K::Str, C::Copy),
        Field::new("image_dark", K::Str, C::Copy),
    ]],
};

/// `MobileAppStatusUpdateRequest`.
pub const STATUS_UPDATE: Pojo = Pojo {
    name: "MobileAppStatusUpdateRequest",
    parts: &[&[
        Field::new("status", K::Str, C::Copy),
        Field::new("errorMessage", K::Str, C::Copy),
        Field::new("androidAppURL", K::Str, C::Copy),
        Field::new("iosAppURL", K::Str, C::Copy),
        // Rust only (LZT-3038): a builder that reports each platform.
        Field::new("androidStatus", K::Str, C::Copy),
        Field::new("iosStatus", K::Str, C::Copy),
        Field::new("androidError", K::Str, C::Copy),
        Field::new("iosError", K::Str, C::Copy),
        // Rust only (LZT-3043): the build this report is about, and a heartbeat (alive, no news).
        Field::new("buildId", K::Str, C::Copy),
        Field::new("heartbeat", K::BoxBool, C::Copy),
    ]],
};

/// The two platforms: the details flag, and the record's build flag, status, error and link.
const PLATFORMS: [(&str, &str, &str, &str, &str); 2] = [
    ("android", "buildAndroid", "androidStatus", "androidError", "androidAppURL"),
    ("ios", "buildIos", "iosStatus", "iosError", "iosAppURL"),
];

const STATUSES: [&str; 5] = ["PENDING", "IN_PROGRESS", "SUCCESS", "FAILED", "CANCELLED"];

/// A queued build no builder took within this long has failed (LZT-3043).
pub const PENDING_TIMEOUT_SECS: i64 = 30 * 60;
/// A taken build with no report or heartbeat within this long has failed (LZT-3043).
pub const RUNNING_TIMEOUT_SECS: i64 = 20 * 60;
pub const PENDING_TIMEOUT_MESSAGE: &str = "Timed out waiting for the builder. Start it again.";
pub const RUNNING_TIMEOUT_MESSAGE: &str = "The build stopped responding. Start it again.";
pub const CANCELLED_MESSAGE: &str = "Cancelled.";
/// How many times a write that lost a race reads the record again before it gives up.
const ATTEMPTS: usize = 5;
const PUBLISH_MODES: [&str; 2] = ["TENANT_ACCOUNT", "PLATFORM_ACCOUNT"];

fn bad_body() -> AppError {
    overridable::write::controller::spring_refusal(StatusCode::BAD_REQUEST, "Failed to read HTTP message")
}

/// An enum field as Jackson reads it: one of the constants or null.
fn check_enum(m: &JMap, field: &str, allowed: &[&str]) -> AppResult<()> {
    match m.get(field) {
        None | Some(JValue::Null) => Ok(()),
        Some(JValue::Str(s)) if allowed.contains(&s.as_str()) => Ok(()),
        _ => Err(bad_body()),
    }
}

/// The app's `publishMode`, or for an app saved before it existed its `iosPublishMode`; neither
/// means Modlix's accounts for both stores (Kiran, 2026-11-02).
fn publish_mode(details: &JMap) -> &str {
    str_field(details, "publishMode").or_else(|| str_field(details, "iosPublishMode")).unwrap_or("PLATFORM_ACCOUNT")
}

/// The details as the class reads them (unknown keys dropped, defaults for the primitives).
fn details_of(v: Option<&JValue>) -> AppResult<Option<JMap>> {
    match v {
        None | Some(JValue::Null) => Ok(None),
        Some(JValue::Object(d)) => {
            let mut details = convert_json(&APP_DETAILS, d);
            check_enum(&details, "iosPublishMode", &PUBLISH_MODES)?;
            check_enum(&details, "publishMode", &PUBLISH_MODES)?;
            let mode = JValue::Str(publish_mode(&details).to_string());
            details.insert("publishMode".into(), mode.clone());
            details.insert("iosPublishMode".into(), mode);
            details.insert(
                "splashScreen".into(),
                match d.get("splashScreen") {
                    Some(JValue::Object(s)) => JValue::Object(convert_json(&SPLASH_SCREEN, s)),
                    None | Some(JValue::Null) => JValue::Null,
                    _ => return Err(bad_body()),
                },
            );
            Ok(Some(details))
        }
        _ => Err(bad_body()),
    }
}

/// A request body (`@RequestBody MobileApp`).
pub fn read_body(body: &[u8]) -> AppResult<JMap> {
    let Ok(JValue::Object(m)) = overridable::json::parse(body) else { return Err(bad_body()) };
    let mut app = convert_json(&MOBILE_APP, &m);
    check_enum(&app, "status", &STATUSES)?;
    check_enum(&app, "androidStatus", &STATUSES)?;
    check_enum(&app, "iosStatus", &STATUSES)?;
    let details = details_of(m.get("details"))?;
    app.insert("details".into(), details.map(JValue::Object).unwrap_or_default());
    Ok(app)
}

/// A stored mobile app as the class reads it.
pub fn decode(d: &mongodb::bson::Document) -> JMap {
    let mut app = decode_bson(&MOBILE_APP, d);
    if let Some(JValue::Object(details)) = app.get("details").cloned() {
        let mut dd = convert_json(&APP_DETAILS, &details);
        let mode = JValue::Str(publish_mode(&dd).to_string());
        dd.insert("publishMode".into(), mode.clone());
        dd.insert("iosPublishMode".into(), mode);
        if let Some(JValue::Object(s)) = details.get("splashScreen") {
            dd.insert("splashScreen".into(), JValue::Object(convert_json(&SPLASH_SCREEN, s)));
        }
        app.insert("details".into(), JValue::Object(dd));
    }
    app
}

fn nested_jackson(pojo: &Pojo, m: &JMap) -> JMap {
    let mut out = to_jackson(pojo, m);
    if let Some(JValue::Object(s)) = out.get("splashScreen").cloned() {
        out.insert("splashScreen".into(), JValue::Object(to_jackson(&SPLASH_SCREEN, &s)));
    }
    out
}

/// The app as the ui's `ObjectMapper` writes it.
pub fn to_json(app: &JMap) -> JValue {
    let mut out = to_jackson(&MOBILE_APP, app);
    if let Some(JValue::Object(d)) = out.get("details").cloned() {
        out.insert("details".into(), JValue::Object(nested_jackson(&APP_DETAILS, &d)));
    }
    JValue::Object(out)
}

/// The signing secrets of a mobile app: write only. Only the SYSTEM builders (`next`) read them
/// back; every reply to a tenant shows [`SECRET_MASK`] in their place (XCLIENT-AUDIT C1).
pub const SECRET_FIELDS: [&str; 4] = ["androidKeystore", "androidStorePass", "androidKeyPass", "iosCertificatePassword"];
/// What a reply shows for a stored secret, and what a save sends back to keep it.
pub const SECRET_MASK: &str = "********";

/// The app as a reply to a tenant: [`to_json`] with the signing secrets masked.
pub fn to_reply(app: &JMap) -> JValue {
    let mut m = app.clone();
    for f in SECRET_FIELDS {
        if str_field(&m, f).is_some_and(|s| !s.is_empty()) {
            m.insert(f.into(), JValue::Str(SECRET_MASK.into()));
        }
    }
    to_json(&m)
}

/// A nested class as Spring Data stores it: its fields in order, nulls left out.
fn stored_nested(pojo: &Pojo, m: &JMap) -> JMap {
    let mut out = JMap::new();
    for f in pojo.fields() {
        match m.get(f.name) {
            None | Some(JValue::Null) => {}
            Some(JValue::Object(s)) if f.name == "splashScreen" => {
                out.insert(f.name.into(), JValue::Object(stored_nested(&SPLASH_SCREEN, s)));
            }
            Some(v) => {
                out.insert(f.name.into(), v.clone());
            }
        }
    }
    out
}

/// A save queues a build (LZT-3038). It is for the platforms the body asks for with
/// `buildAndroid` / `buildIos` (a page regenerating only the failed one), else for every
/// platform the app has. Those go PENDING with no old error; a platform not in this build keeps
/// its stored status, error and link, so a good Android build stays when only iOS is redone.
/// Links are the stored ones (a body cannot set them); a new build replaces one when it reports.
pub fn plan_build(app: &mut JMap, existing: Option<&JMap>) {
    let details = map_field(app, "details").cloned().unwrap_or_default();
    let asked = PLATFORMS.iter().any(|p| matches!(app.get(p.1), Some(JValue::Bool(_))));
    for (flag, build, status, error, url) in PLATFORMS {
        let has = details.get(flag) == Some(&JValue::Bool(true));
        let wanted = has && (!asked || app.get(build) == Some(&JValue::Bool(true)));
        for f in [status, error, url] {
            app.insert(f.into(), existing.and_then(|e| e.get(f)).cloned().unwrap_or_default());
        }
        if wanted {
            app.insert(status.into(), JValue::Str("PENDING".into()));
            app.insert(error.into(), JValue::Null);
        } else if !has {
            app.insert(status.into(), JValue::Null);
            app.insert(error.into(), JValue::Null);
        }
        app.insert(build.into(), JValue::Bool(wanted));
    }
}

/// A builder's report on the stored app (LZT-3038). A link is replaced only by a new one. A
/// builder that reports each platform sets its status and error; an older one that reports
/// only the whole build is read per platform of this build: a link means built, otherwise the
/// whole build's FAILED (with its message) or IN_PROGRESS.
pub fn apply_report(app: &mut JMap, req: &JMap) {
    let whole = str_field(req, "status").unwrap_or("");
    let failed = str_field(app, "status") == Some("FAILED");
    let details = map_field(app, "details").cloned().unwrap_or_default();
    for (flag, build, status, error, url) in PLATFORMS {
        let new_url = str_field(req, url).filter(|u| !u.trim().is_empty()).map(str::to_string);
        if let Some(u) = &new_url {
            app.insert(url.into(), JValue::Str(u.clone()));
        }
        if let Some(st) = str_field(req, status).map(str::to_string) {
            let err = if st == "FAILED" { req.get(error).cloned().unwrap_or_default() } else { JValue::Null };
            app.insert(status.into(), JValue::Str(st));
            app.insert(error.into(), err);
            continue;
        }
        let in_build = match app.get(build) {
            Some(JValue::Bool(b)) => *b,
            _ => details.get(flag) == Some(&JValue::Bool(true)),
        };
        if !in_build {
            continue;
        }
        let (st, err) = if new_url.is_some() {
            ("SUCCESS", JValue::Null)
        } else if failed {
            ("FAILED", app.get("errorMessage").cloned().unwrap_or_default())
        } else if whole == "IN_PROGRESS" || whole == "PENDING" {
            (whole, JValue::Null)
        } else {
            continue;
        };
        app.insert(status.into(), JValue::Str(st.into()));
        app.insert(error.into(), err);
    }
}

/// `LocalDateTime.now()` (the JVM's zone, not UTC) as the response shows it.
fn local_now(clock: &Clock) -> JValue {
    JValue::Int(clock.secs() + overridable::pojo::java_zone_offset_seconds() as i64)
}

/// Now, in the seconds the record's dates read as (see [`local_now`]).
fn now_secs() -> i64 {
    Clock::now().secs() + overridable::pojo::java_zone_offset_seconds() as i64
}

/// Queued or building: a save waits for it, a cancel stops it (LZT-3043).
pub fn is_running(app: &JMap) -> bool {
    matches!(str_field(app, "status"), Some("PENDING" | "IN_PROGRESS"))
}

/// Why a queued or taken build is over by the clock at `now`, or `None` while it is in time
/// (LZT-3043). Queued: since `queuedAt` (else `updatedAt`). Taken: since the last sign of life,
/// `heartbeatAt` (else `claimedAt`, else `updatedAt`). A record with none of them is over.
pub fn timed_out(app: &JMap, now: i64) -> Option<&'static str> {
    let since = |fields: &[&str]| fields.iter().find_map(|f| app.get(*f).and_then(JValue::as_i64));
    let (at, limit, message) = match str_field(app, "status") {
        Some("PENDING") => (since(&["queuedAt", "updatedAt"]), PENDING_TIMEOUT_SECS, PENDING_TIMEOUT_MESSAGE),
        Some("IN_PROGRESS") => (since(&["heartbeatAt", "claimedAt", "updatedAt"]), RUNNING_TIMEOUT_SECS, RUNNING_TIMEOUT_MESSAGE),
        _ => return None,
    };
    at.is_none_or(|t| now - t > limit).then_some(message)
}

/// Ends a queued or running build as `status` (FAILED or CANCELLED) with `message`: the whole
/// record, and each platform still queued or building.
pub fn end_build(app: &mut JMap, status: &str, message: &str, now: i64) {
    app.insert("status".into(), JValue::Str(status.into()));
    app.insert("errorMessage".into(), JValue::Str(message.into()));
    app.insert("updatedAt".into(), JValue::Int(now));
    for (_, _, st, error, _) in PLATFORMS {
        if matches!(str_field(app, st), Some("PENDING" | "IN_PROGRESS")) {
            app.insert(st.into(), JValue::Str(status.into()));
            app.insert(error.into(), JValue::Str(message.into()));
        }
    }
}

/// The state a record was read in: a write guarded by it lands only when no other write (a
/// save, a builder, a cancel, a timeout) changed the record's build or status meanwhile. The
/// platforms' statuses are in it too: a platform that joins a running build changes only its own
/// (LZT-3152), and a heartbeat read before that must not write it away.
fn read_state(app: &JMap) -> Document {
    let v = |f: &str| str_field(app, f).map(|s| Bson::String(s.to_string())).unwrap_or(Bson::Null);
    doc! {"status": v("status"), "buildId": v("buildId"), "androidStatus": v("androidStatus"), "iosStatus": v("iosStatus")}
}

/// The build flags of the platforms that wait for the taken build to end (LZT-3152): PENDING
/// while a builder works on a build they are not part of.
fn waiting_platforms(app: &JMap) -> Vec<&'static str> {
    if str_field(app, "status") != Some("IN_PROGRESS") {
        return Vec::new();
    }
    PLATFORMS.iter().filter(|p| app.get(p.1) == Some(&JValue::Bool(false)) && str_field(app, p.2) == Some("PENDING")).map(|p| p.1).collect()
}

/// Queues the build of the platforms that waited (`waiting`, from [`waiting_platforms`]) once the
/// build before it ended (LZT-3152). The other platform keeps how it ended: its status, error and
/// link.
fn queue_waiting(app: &mut JMap, waiting: &[&str], now: i64) {
    for (_, build, status, error, _) in PLATFORMS {
        let queued = waiting.contains(&build);
        app.insert(build.into(), JValue::Bool(queued));
        if queued {
            app.insert(status.into(), JValue::Str("PENDING".into()));
            app.insert(error.into(), JValue::Null);
        }
    }
    app.insert("status".into(), JValue::Str("PENDING".into()));
    app.insert("errorMessage".into(), JValue::Null);
    app.insert("buildId".into(), JValue::Str(new_build_id()));
    app.insert("queuedAt".into(), JValue::Int(now));
    app.insert("claimedAt".into(), JValue::Null);
    app.insert("heartbeatAt".into(), JValue::Null);
    app.insert("updatedAt".into(), JValue::Int(now));
}

/// The running build `existing` with the platform `asked` names added, or `None` when the save
/// must be refused (LZT-3152). Only a save that asks for platforms (`buildAndroid` / `buildIos`)
/// the app has and that are not queued or building already, with the settings the running build
/// has, may join. No builder has it yet: the platform goes into the same build, under a new
/// `buildId`, so a builder taking the old copy right now loses. A builder has it: the platform
/// waits, and is queued when that build ends.
fn join_build(existing: &JMap, asked: &JMap, now: i64) -> Option<JMap> {
    let set = |m: &JMap| -> JMap {
        let d = map_field(m, "details").cloned().unwrap_or_default();
        d.into_iter().filter(|(k, v)| k != "version" && !v.is_null()).collect()
    };
    let details = set(existing);
    if set(asked) != details {
        return None;
    }
    let taken = str_field(existing, "status") == Some("IN_PROGRESS");
    let mut app = existing.clone();
    let mut joined = false;
    for (flag, build, status, error, _) in PLATFORMS {
        if asked.get(build) != Some(&JValue::Bool(true)) {
            continue;
        }
        let busy = match str_field(existing, status) {
            Some(st) => matches!(st, "PENDING" | "IN_PROGRESS"),
            // A build queued before platforms had their own status is for all of them.
            None => existing.get(build) != Some(&JValue::Bool(false)),
        };
        if busy || details.get(flag) != Some(&JValue::Bool(true)) {
            return None;
        }
        app.insert(status.into(), JValue::Str("PENDING".into()));
        app.insert(error.into(), JValue::Null);
        app.insert(build.into(), JValue::Bool(!taken));
        joined = true;
    }
    if !joined {
        return None;
    }
    if !taken {
        app.insert("buildId".into(), JValue::Str(new_build_id()));
        app.insert("queuedAt".into(), JValue::Int(now));
    }
    Some(app)
}

/// A new build's id: a random (version 4) UUID.
pub fn new_build_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// The id a new record of an app and client gets: the same for both of a double click's saves,
/// so the second insert is refused as a duplicate and only one record is made (LZT-3043).
pub fn pair_id(app_code: &str, client_code: &str) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(format!("mobileApp\u{0}{app_code}\u{0}{client_code}").as_bytes());
    let mut b = [0u8; 12];
    b.copy_from_slice(&h[..12]);
    ObjectId::from_bytes(b).to_hex()
}

/// What a builder hears about a report it should drop: `{"<key>": true}`.
fn flag(key: &str) -> JValue {
    let mut m = JMap::new();
    m.insert(key.into(), JValue::Bool(true));
    JValue::Object(m)
}

/// `MobileAppService` and the access rules `ApplicationService` puts around it.
pub struct MobileApps {
    pub backend: Arc<dyn Backend>,
    pub directory: Arc<dyn Directory>,
    pub messages: Arc<Messages>,
    pub apple: Apple,
    /// The platform's Firebase project, for Android push.
    pub firebase: Firebase,
    /// `security.appCodeSuffix`, for the default start URL.
    pub app_code_suffix: String,
    /// The RSA key size of a new keystore (2048; tests use less).
    pub key_bits: usize,
}

impl MobileApps {
    fn err(&self, status: StatusCode, id: &str, params: &[&str]) -> AppError {
        self.messages.error(status, id, params)
    }

    fn forbidden(&self) -> AppError {
        crate::catalogue::error_as("UI.APP_PERMISSION_REQUIRED", StatusCode::FORBIDDEN, msg::FORBIDDEN_PERMISSION, &["Authorities.Application_CREATE"])
    }

    /// A save while a build is queued or running (LZT-3043).
    fn build_running(&self) -> AppError {
        crate::catalogue::literal("UI.MOBILE_APP_BUILD_RUNNING", StatusCode::CONFLICT, "A build is running. Cancel it or wait for it to finish.").into()
    }

    /// A cancel with no build queued or running (LZT-3043).
    fn nothing_building(&self) -> AppError {
        crate::catalogue::literal("UI.MOBILE_APP_NOTHING_BUILDING", StatusCode::CONFLICT, "Nothing is building.").into()
    }

    async fn find_by_id(&self, id: &str) -> AppResult<Option<JMap>> {
        let d = self.backend.find_one(COLLECTION, overridable::Store::id_filter(id), None).await?;
        Ok(d.as_ref().map(decode))
    }

    /// The stored record of an app and client, the newest if an older double click left two.
    async fn find_by_pair(&self, app_code: &str, client_code: &str) -> AppResult<Option<JMap>> {
        let d = self.backend.find_one(COLLECTION, doc! {"appCode": app_code, "clientCode": client_code}, Some(doc! {"updatedAt": -1})).await?;
        Ok(d.as_ref().map(decode))
    }

    /// A new record is inserted under [`pair_id`]: a second insert of the same app and client
    /// (a double click) is refused as a build already running. A stored record is written only
    /// while it is still in `guard`'s state (see [`Self::write_if`]); otherwise refused the same.
    async fn save(&self, app: &mut JMap, guard: Option<Document>) -> AppResult<()> {
        match str_field(app, "id").map(str::to_string) {
            Some(_) => {
                if !self.write_if(app, guard.unwrap_or_default()).await? {
                    return Err(self.build_running());
                }
            }
            None => {
                let id = pair_id(str_field(app, "appCode").unwrap_or(""), str_field(app, "clientCode").unwrap_or(""));
                let mut stored = app.clone();
                if let Some(JValue::Object(d)) = app.get("details") {
                    stored.insert("details".into(), JValue::Object(stored_nested(&APP_DETAILS, d)));
                }
                stored.insert("id".into(), JValue::Str(id.clone()));
                let d = to_document(&MOBILE_APP, &stored, None, &[]);
                match self.backend.insert(COLLECTION, d).await {
                    Ok(_) => {}
                    Err(e) if overridable::backend::is_duplicate_key(&e) => return Err(self.build_running()),
                    Err(e) => return Err(e.into()),
                }
                app.insert("id".into(), JValue::Str(id));
            }
        }
        Ok(())
    }

    /// Writes the stored record `app` (every field but its creation, a field the app does not
    /// have cleared) only while it is in `guard`'s state (`{status, buildId}` of the copy the
    /// write was made from). `false` when it was not written: another write came first, or
    /// (Mongo counts only changed documents) the write changed nothing.
    async fn write_if(&self, app: &JMap, guard: Document) -> AppResult<bool> {
        let Some(id) = str_field(app, "id") else { return Ok(false) };
        let mut stored = app.clone();
        if let Some(JValue::Object(d)) = app.get("details") {
            stored.insert("details".into(), JValue::Object(stored_nested(&APP_DETAILS, d)));
        }
        let mut set = to_document(&MOBILE_APP, &stored, None, &[]);
        set.remove("_id");
        for f in MOBILE_APP.fields() {
            if matches!(f.name, "id" | "createdAt" | "createdBy") {
                set.remove(f.name);
            } else if !set.contains_key(f.name) {
                set.insert(f.name, Bson::Null);
            }
        }
        let mut filter = overridable::Store::id_filter(id);
        filter.extend(guard);
        Ok(self.backend.update_many(COLLECTION, filter, set).await? > 0)
    }

    /// The record as it stands at `now`: a queued or taken build past its time is failed, and
    /// that is stored (LZT-3043). Lazy: every read for the page, a save, a cancel and `next`
    /// run it, so no job is needed.
    async fn expire(&self, app: JMap, now: i64) -> AppResult<JMap> {
        let Some(message) = timed_out(&app, now) else { return Ok(app) };
        let waiting = waiting_platforms(&app);
        let mut ended = app.clone();
        end_build(&mut ended, "FAILED", message, now);
        if !waiting.is_empty() {
            queue_waiting(&mut ended, &waiting, now);
        }
        if self.write_if(&ended, read_state(&app)).await? {
            return Ok(ended);
        }
        // Another write came first: what it left.
        Ok(match str_field(&app, "id") {
            Some(id) => self.find_by_id(id).await?.unwrap_or(app),
            None => app,
        })
    }

    /// `listMobileApps`: the caller's own client's apps (Java's `nonNullValue` picks the
    /// caller's client even when another was asked for, once that one is managed).
    pub async fn list(&self, ca: &ContextAuthentication, app: &str, client: Option<&str>) -> AppResult<JValue> {
        if let Some(c) = client {
            if !self.directory.does_client_manage_client_code(ca.client_code(), c).await? {
                return Err(self.forbidden());
            }
        }
        let cc = ca.client_code.as_deref().or(client).unwrap_or("");
        let docs = self.backend.find(COLLECTION, Find::new(doc! {"appCode": app, "clientCode": cc})).await?;
        let now = now_secs();
        let mut out = Vec::with_capacity(docs.len());
        for d in &docs {
            out.push(to_reply(&self.expire(decode(d), now).await?));
        }
        Ok(JValue::Array(out))
    }

    /// `updateMobileApp` and `MobileAppService.update`.
    /// `None` for an unknown id (Java's empty Mono: a 200 without a body).
    pub async fn update(&self, ca: &ContextAuthentication, mut app: JMap) -> AppResult<Option<JValue>> {
        if let Some(c) = str_field(&app, "clientCode") {
            if !self.directory.does_client_manage_client_code(ca.client_code(), c).await? {
                return Err(self.forbidden());
            }
        }
        if app.get("clientCode").is_none_or(JValue::is_null) {
            app.insert("clientCode".into(), ca.client_code.clone().map(JValue::Str).unwrap_or_default());
        }
        // An edit by id: the stored record must be this client's app of this path app (the
        // client is the caller's or one it manages, checked above). Without it any holder of
        // the authority took over another tenant's record and its signing keys (XCLIENT-AUDIT C1).
        // Without an id, the app and client's stored record if there is one: one record per
        // app and client, so a page that lost the id cannot queue a second build (LZT-3043).
        let existing = match str_field(&app, "id").map(str::to_string) {
            None => {
                let (a, c) = (str_field(&app, "appCode").unwrap_or("").to_string(), str_field(&app, "clientCode").unwrap_or("").to_string());
                let found = self.find_by_pair(&a, &c).await?;
                if let Some(id) = found.as_ref().and_then(|e| str_field(e, "id")) {
                    app.insert("id".into(), JValue::Str(id.to_string()));
                }
                found
            }
            Some(id) => {
                let Some(existing) = self.find_by_id(&id).await? else { return Ok(None) };
                if str_field(&existing, "clientCode") != str_field(&app, "clientCode") || str_field(&existing, "appCode") != str_field(&app, "appCode") {
                    return Err(self.forbidden());
                }
                Some(existing)
            }
        };
        if let Some(existing) = &existing {
            // A masked secret sent back means "keep the stored one".
            for f in SECRET_FIELDS {
                if str_field(&app, f) == Some(SECRET_MASK) {
                    app.insert(f.into(), existing.get(f).cloned().unwrap_or_default());
                }
            }
        }
        // A build still queued or running is not replaced: the save would reset it, and the old
        // run's late report would overwrite the new one (LZT-3043). One past its time has failed.
        let now = now_secs();
        let existing = match existing {
            Some(e) => Some(self.expire(e, now).await?),
            None => None,
        };
        // One that asks for the platform that is not being built joins it (LZT-3152).
        if let Some(running) = existing.as_ref().filter(|e| is_running(e)) {
            return self.join(ca, running.clone(), &app).await.map(Some);
        }
        app.insert("status".into(), JValue::Str("PENDING".into()));
        // A new build starts clean: the last run's error, sent back with the record, made a
        // queued build read as failed (LZT-3032).
        app.insert("errorMessage".into(), JValue::Null);
        plan_build(&mut app, existing.as_ref());
        // The build this save queues (LZT-3043): only reports naming it count.
        app.insert("buildId".into(), JValue::Str(new_build_id()));
        app.insert("queuedAt".into(), JValue::Int(now));
        app.insert("claimedAt".into(), JValue::Null);
        app.insert("heartbeatAt".into(), JValue::Null);
        let clock = Clock::now();
        let user = JValue::Str(ca.user.id.to_string());
        let is_new = app.get("id").is_none_or(JValue::is_null);
        if is_new {
            app.insert("createdAt".into(), local_now(&clock));
            app.insert("createdBy".into(), user.clone());
            app.insert("updatedAt".into(), local_now(&clock));
        } else {
            app.insert("updatedAt".into(), local_now(&clock));
        }
        let Some(mut details) = map_field(&app, "details").cloned() else {
            return Err(self.err(StatusCode::BAD_REQUEST, MOBILE_APP_BAD_REQUEST, &[]));
        };
        if str_field(&details, "startURL").is_none_or(|s| s.trim().is_empty()) {
            let env = self.app_code_suffix.replace('.', "");
            let prefix = if env.trim().is_empty() { String::new() } else { format!("{}.", env.trim()) };
            let url = format!(
                "https://{prefix}modlix.com/{}/{}/page/",
                str_field(&app, "appCode").unwrap_or("null"),
                str_field(&app, "clientCode").unwrap_or("null")
            );
            details.insert("startURL".into(), JValue::Str(url));
        }
        app.insert("details".into(), JValue::Object(details));
        app.insert("updatedBy".into(), user);
        Ok(self.store(app, existing).await?.map(|a| to_reply(&a)))
    }

    /// Adds the platform `asked` names to the queued or running build (see [`join_build`]), or
    /// refuses it as [`Self::build_running`]. Nothing else of the save is kept.
    async fn join(&self, ca: &ContextAuthentication, mut read: JMap, asked: &JMap) -> AppResult<JValue> {
        for _ in 0..ATTEMPTS {
            let Some(mut app) = join_build(&read, asked, now_secs()).filter(|_| is_running(&read)) else { break };
            app.insert("updatedBy".into(), JValue::Str(ca.user.id.to_string()));
            if self.write_if(&app, read_state(&read)).await? {
                return Ok(to_reply(&app));
            }
            // A builder took or reported on it meanwhile: again from what stands now.
            let Some(again) = self.find_by_id(str_field(&read, "id").unwrap_or("")).await? else { break };
            read = again;
        }
        Err(self.build_running())
    }

    fn keystore(&self, app: &mut JMap) -> AppResult<()> {
        match jks::create_keystore_with(self.key_bits) {
            Ok(b) => {
                app.insert("androidKeystore".into(), JValue::Str(b.jks_base64));
                app.insert("androidStorePass".into(), JValue::Str(b.store_pass));
                app.insert("androidKeyPass".into(), JValue::Str(b.key_pass));
                app.insert("androidAlias".into(), JValue::Str(b.alias));
                Ok(())
            }
            Err(e) => {
                tracing::error!(error = %e, "Failed to generate Android keystore");
                Err(self.err(StatusCode::BAD_REQUEST, MOBILE_APP_UNABLE_TO_GEN_KEYSTORE, &[]))
            }
        }
    }

    fn details<'a>(app: &'a JMap) -> Option<&'a JMap> {
        map_field(app, "details")
    }

    /// On Modlix's developer accounts: Modlix signs and publishes it, and its push goes through
    /// Modlix's Firebase project and Apple key. Any other app uses only its client's own.
    fn platform_account(app: &JMap) -> bool {
        Self::details(app).map_or("PLATFORM_ACCOUNT", publish_mode) == "PLATFORM_ACCOUNT"
    }

    fn platform_ios(app: &JMap) -> bool {
        Self::platform_account(app) && Self::details(app).is_some_and(|d| d.get("ios") == Some(&JValue::Bool(true)))
    }

    fn app_name(app: &JMap) -> String {
        Self::details(app).and_then(|d| str_field(d, "name")).unwrap_or("null").to_string()
    }

    fn set_details_version(app: &mut JMap, existing: &JMap) -> AppResult<()> {
        let old = Self::details(existing)
            .and_then(|d| d.get("version"))
            .and_then(JValue::as_i64)
            .ok_or_else(|| AppError::Internal(anyhow::anyhow!("NullPointerException: existing details")))?;
        if let Some(JValue::Object(d)) = app.get_mut("details") {
            d.insert("version".into(), JValue::Int(old + 1));
        }
        Ok(())
    }

    fn ios_failure(e: anyhow::Error, what: &str) -> AppError {
        AppError::Internal(anyhow::anyhow!("{what}: {e}"))
    }

    /// Push could not be set up (the platform's Firebase project or Apple refused): a plain
    /// refusal saying nothing was generated, with the provider's answer kept for support in
    /// `debugMessage`. It ran before the save, so the stored app is unchanged (LZT-3033).
    fn push_failure(e: anyhow::Error, what: &str) -> AppError {
        crate::catalogue::literal("UI.MOBILE_APP_PUSH_SETUP_FAILED", StatusCode::BAD_REQUEST, format!("{what}: {e}")).into()
    }

    /// `MobileAppService.update`: a keystore for a new app (or one without), the iOS
    /// configuration when it is due, then the save.
    /// `existing` is the stored record of the app's id, already checked by [`Self::update`].
    async fn store(&self, mut app: JMap, existing: Option<JMap>) -> AppResult<Option<JMap>> {
        let client = str_field(&app, "clientCode").unwrap_or("null").to_string();
        let Some(existing) = existing else {
            self.keystore(&mut app)?;
            if Self::platform_ios(&app) && self.apple.configured_for_bundle_id() {
                let (bundle, team, profile) = self
                    .apple
                    .setup_ios(&client, &Self::app_name(&app))
                    .await
                    .map_err(|e| Self::ios_failure(e, "Failed to setup iOS configuration for mobile app"))?;
                app.insert("iosBundleId".into(), JValue::Str(bundle));
                app.insert("iosTeamId".into(), JValue::Str(team));
                if !profile.trim().is_empty() {
                    app.insert("iosProvisioningProfile".into(), JValue::Str(profile));
                }
            }
            self.prepare_push(&mut app, None, &client).await?;
            self.save(&mut app, None).await?;
            return Ok(Some(app));
        };
        // Written only while the record is as the save read it (LZT-3043).
        let guard = read_state(&existing);
        if existing.get("androidKeystore").is_none_or(JValue::is_null) {
            self.keystore(&mut app)?;
        } else {
            for f in ["androidKeystore", "androidStorePass", "androidKeyPass", "androidAlias"] {
                app.insert(f.into(), existing.get(f).cloned().unwrap_or_default());
            }
        }
        let has = |m: &JMap, f: &str| str_field(m, f).is_some_and(|s| !s.trim().is_empty());
        let platform = Self::platform_ios(&app);
        let configured = self.apple.configured_for_bundle_id();
        if platform && !has(&existing, "iosBundleId") && configured {
            Self::set_details_version(&mut app, &existing)?;
            let (bundle, team, profile) = self
                .apple
                .setup_ios(&client, &Self::app_name(&app))
                .await
                .map_err(|e| Self::ios_failure(e, "Failed to setup iOS configuration for mobile app"))?;
            app.insert("iosBundleId".into(), JValue::Str(bundle));
            app.insert("iosTeamId".into(), JValue::Str(team));
            if !profile.trim().is_empty() {
                app.insert("iosProvisioningProfile".into(), JValue::Str(profile));
            }
            self.prepare_push(&mut app, Some(&existing), &client).await?;
            self.save(&mut app, Some(guard)).await?;
            return Ok(Some(app));
        }
        if platform && has(&existing, "iosBundleId") && !has(&existing, "iosProvisioningProfile") && configured {
            Self::set_details_version(&mut app, &existing)?;
            let name = Self::app_name(&app);
            let made = async {
                let (apple_id, profile_name) = self.apple.app_bundle(&client, &name, str_field(&existing, "iosBundleId")).await?;
                let profile = self.apple.provisioning_profile(&apple_id, &profile_name).await?;
                if profile.trim().is_empty() && !self.apple.cfg.apple_certificate_id.trim().is_empty() {
                    anyhow::bail!("Failed to create or retrieve provisioning profile. Certificate ID is configured but no profile could be obtained.");
                }
                Ok(profile)
            }
            .await
            .map_err(|e| Self::ios_failure(e, "Failed to create provisioning profile for mobile app"))?;
            app.insert("iosBundleId".into(), existing.get("iosBundleId").cloned().unwrap_or_default());
            let team = if has(&existing, "iosTeamId") { existing["iosTeamId"].clone() } else { JValue::Str(self.apple.cfg.apple_team_id.clone()) };
            app.insert("iosTeamId".into(), team);
            if !made.trim().is_empty() {
                app.insert("iosProvisioningProfile".into(), JValue::Str(made));
            }
            self.prepare_push(&mut app, Some(&existing), &client).await?;
            self.save(&mut app, Some(guard)).await?;
            return Ok(Some(app));
        }
        if Self::platform_account(&app) {
            for f in ["iosBundleId", "iosTeamId", "iosProvisioningProfile"] {
                if has(&existing, f) {
                    app.insert(f.into(), existing[f].clone());
                }
            }
        }
        // The stored profile holds the certificate it was made with; the distribution
        // certificate is renewed every year, and a build with the old one fails with a
        // certificate mismatch. Every save asks Apple for the profile that builds with the
        // configured certificate (made again when there is none). Apple not answering keeps
        // the stored profile: the save itself never fails for it.
        if platform && configured && has(&existing, "iosBundleId") && !self.apple.cfg.apple_certificate_id.trim().is_empty() {
            let name = Self::app_name(&app);
            // A stored profile of another bundle (an app renamed before LZT-3043's fix): push was
            // turned on for that bundle too, so it is set up again for the app's own.
            let made_for = str_field(&existing, "iosProvisioningProfile").and_then(crate::editor::apple::profile_bundle);
            if made_for.is_some() && made_for.as_deref() != str_field(&existing, "iosBundleId") {
                app.insert("iosPushReady".into(), JValue::Bool(false));
            }
            let current = async {
                let (apple_id, profile_name) = self.apple.app_bundle(&client, &name, str_field(&existing, "iosBundleId")).await?;
                self.apple.provisioning_profile(&apple_id, &profile_name).await
            }
            .await;
            match current {
                Ok(p) if !p.trim().is_empty() => {
                    app.insert("iosProvisioningProfile".into(), JValue::Str(p));
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %format!("{e:#}"), client, app = name, "iOS profile check failed, the stored profile is kept"),
            }
        }
        Self::set_details_version(&mut app, &existing)?;
        self.prepare_push(&mut app, Some(&existing), &client).await?;
        self.save(&mut app, Some(guard)).await?;
        Ok(Some(app))
    }

    /// Push for an app that has `pushNotifications` (Rust only), before it is saved. The keys
    /// follow the developer accounts the app is on, never mixed:
    /// - Android on the platform's account: the platform's Firebase values, registering the
    ///   package there the first time (or when the values are some other project's), unless the
    ///   platform has no Firebase project configured.
    /// - Android on the client's account: the client's own Firebase values, which must be
    ///   complete and must not be the platform's project.
    /// - iOS on the platform's account: Push Notifications turned on for the bundle and the
    ///   App Store profile made again (a profile made before carries no `aps-environment`), once:
    ///   `iosPushReady` remembers it. A client's account needs its own profile with push.
    async fn prepare_push(&self, app: &mut JMap, existing: Option<&JMap>, client: &str) -> AppResult<()> {
        // Kept from the stored app when the request leaves them out.
        if let Some(old) = existing {
            for f in ["firebaseAndroid", "iosPushReady"] {
                if app.get(f).is_none_or(JValue::is_null) {
                    if let Some(v) = old.get(f).filter(|v| !v.is_null()) {
                        app.insert(f.into(), v.clone());
                    }
                }
            }
        }
        let wants = |m: &JMap, k: &str| Self::details(m).is_some_and(|d| d.get(k) == Some(&JValue::Bool(true)));
        if !wants(app, "pushNotifications") {
            return Ok(());
        }
        let name = Self::app_name(app);
        let firebase = map_field(app, "firebaseAndroid");
        let complete = firebase.is_some_and(|m| ANDROID_KEYS.iter().all(|k| str_field(m, k).is_some_and(|v| !v.trim().is_empty())));
        let platform_project = self.firebase.project_id();
        let on_platform_project = complete && firebase.and_then(|m| str_field(m, "projectId")) == platform_project.as_deref();
        if wants(app, "android") && Self::platform_account(app) {
            if !on_platform_project && self.firebase.configured() {
                let values = self
                    .firebase
                    .android_config(&android_package(client, &name), &format!("{name} - {client}"))
                    .await
                    .map_err(|e| Self::push_failure(e, "Failed to register the mobile app with Firebase"))?;
                let m: JMap = values.into_iter().map(|(k, v)| (k, JValue::Str(v.as_str().unwrap_or("").to_string()))).collect();
                app.insert("firebaseAndroid".into(), JValue::Object(m));
            }
        } else if wants(app, "android") && (!complete || on_platform_project) {
            return Err(crate::catalogue::literal(
                "UI.MOBILE_APP_PUSH_NEEDS_OWN_FIREBASE",
                StatusCode::BAD_REQUEST,
                "Android push on the client's own developer account needs the client's own Firebase values",
            )
            .into());
        }
        let ready = app.get("iosPushReady") == Some(&JValue::Bool(true));
        if Self::platform_ios(app) && !ready && self.apple.configured_for_bundle_id() {
            let made = async {
                let (apple_id, profile_name) = self.apple.app_bundle(client, &name, str_field(app, "iosBundleId")).await?;
                self.apple.enable_push(&apple_id).await?;
                self.apple.replace_profile(&apple_id, &profile_name).await
            }
            .await
            .map_err(|e| Self::push_failure(e, "Failed to turn on push notifications for the iOS app"))?;
            if !made.trim().is_empty() {
                app.insert("iosProvisioningProfile".into(), JValue::Str(made));
            }
            app.insert("iosPushReady".into(), JValue::Bool(true));
        }
        Ok(())
    }

    /// `deleteMobileApp`: the record must be of the path's app, its client the caller's or one
    /// the caller manages, and that client needs write access to the app. (Java asked whether
    /// the caller manages the client and went on whatever it heard: XCLIENT-AUDIT C2.)
    pub async fn delete(&self, ca: &ContextAuthentication, path_app: &str, id: &str) -> AppResult<bool> {
        let refused = || self.err(StatusCode::FORBIDDEN, msg::UNABLE_TO_DELETE, &["Mobile Application", id]);
        let Some(app) = self.find_by_id(id).await? else { return Err(refused()) };
        let (a, c) = (str_field(&app, "appCode").unwrap_or(""), str_field(&app, "clientCode").unwrap_or(""));
        if a != path_app || c.is_empty() {
            return Err(refused());
        }
        let mine = ca.client_code();
        if mine.is_empty() || (c != mine && !self.directory.does_client_manage_client_code(mine, c).await?) {
            return Err(refused());
        }
        if !self.directory.has_write_access(a, c).await? {
            return Err(refused());
        }
        self.backend.delete_one(COLLECTION, overridable::Store::id_filter(id)).await?;
        Ok(true)
    }

    /// `findNextAppToGenerate`: the oldest pending request, for the SYSTEM client's builders.
    /// Taking it is atomic (LZT-3043): it is written IN_PROGRESS with `claimedAt` and
    /// `heartbeatAt` only while it is still PENDING with the same build, so two builders asking
    /// at once never get the same build; the loser takes the next one. Builds past their time
    /// are failed first. The record is answered as written, `buildId` included (one queued
    /// before builds had ids gets one now).
    pub async fn next(&self, ca: &ContextAuthentication) -> AppResult<Option<JValue>> {
        if !ca.is_system_client() {
            return Err(self.err(StatusCode::FORBIDDEN, INTERNAL_ONLY, &[]));
        }
        let now = now_secs();
        let open = self.backend.find(COLLECTION, Find::new(doc! {"status": {"$in": ["PENDING", "IN_PROGRESS"]}})).await?;
        for d in &open {
            self.expire(decode(d), now).await?;
        }
        for _ in 0..ATTEMPTS {
            let Some(d) = self.backend.find_one(COLLECTION, doc! {"status": "PENDING"}, Some(doc! {"updatedAt": 1})).await? else {
                return Ok(None);
            };
            let read = decode(&d);
            let mut app = read.clone();
            app.insert("status".into(), JValue::Str("IN_PROGRESS".into()));
            app.insert("errorMessage".into(), JValue::Null);
            app.insert("claimedAt".into(), JValue::Int(now));
            app.insert("heartbeatAt".into(), JValue::Int(now));
            if str_field(&app, "buildId").is_none_or(str::is_empty) {
                app.insert("buildId".into(), JValue::Str(new_build_id()));
            }
            let mut started = JMap::new();
            started.insert("status".into(), JValue::Str("IN_PROGRESS".into()));
            apply_report(&mut app, &started);
            if self.write_if(&app, read_state(&read)).await? {
                return Ok(Some(to_json(&app)));
            }
        }
        Ok(None)
    }

    /// `updateStatus`: a builder's report. `None` for an unknown id (an empty 200).
    ///
    /// LZT-3043: the record CANCELLED answers `{"cancelled": true}` and a report naming another
    /// `buildId` (an older run's) `{"stale": true}`, both changing nothing. A report without
    /// `buildId` (an older builder) counts unless the build was cancelled. `{"buildId",
    /// "heartbeat": true}` only says the builder is alive. Every report that counts sets
    /// `heartbeatAt`, and answers `true`.
    pub async fn update_status(&self, ca: &ContextAuthentication, id: &str, body: &[u8]) -> AppResult<Option<JValue>> {
        let Ok(JValue::Object(m)) = overridable::json::parse(body) else { return Err(bad_body()) };
        let req = convert_json(&STATUS_UPDATE, &m);
        check_enum(&req, "status", &STATUSES)?;
        check_enum(&req, "androidStatus", &STATUSES)?;
        check_enum(&req, "iosStatus", &STATUSES)?;
        if !ca.is_system_client() {
            return Err(self.err(StatusCode::FORBIDDEN, INTERNAL_ONLY, &[]));
        }
        let build = str_field(&req, "buildId").filter(|b| !b.trim().is_empty()).map(str::to_string);
        let heartbeat = req.get("heartbeat") == Some(&JValue::Bool(true));
        let dropped = |app: &JMap| {
            if str_field(app, "status") == Some("CANCELLED") {
                Some(flag("cancelled"))
            } else if build.as_deref().is_some_and(|b| str_field(app, "buildId") != Some(b)) {
                Some(flag("stale"))
            } else {
                None
            }
        };
        for _ in 0..ATTEMPTS {
            let Some(read) = self.find_by_id(id).await? else { return Ok(None) };
            if let Some(answer) = dropped(&read) {
                return Ok(Some(answer));
            }
            let now = now_secs();
            let mut app = read.clone();
            app.insert("heartbeatAt".into(), JValue::Int(now));
            if !heartbeat {
                app.insert("updatedAt".into(), JValue::Int(now));
                if str_field(&req, "errorMessage").is_some_and(|e| !e.trim().is_empty()) {
                    app.insert("status".into(), JValue::Str("FAILED".into()));
                    app.insert("errorMessage".into(), req["errorMessage"].clone());
                } else {
                    app.insert("status".into(), req.get("status").cloned().unwrap_or_default());
                    // Only a FAILED report keeps an error: a build that starts or succeeds drops
                    // the previous run's message (LZT-3032).
                    if str_field(&req, "status") != Some("FAILED") {
                        app.insert("errorMessage".into(), JValue::Null);
                    }
                }
                let waiting = waiting_platforms(&read);
                apply_report(&mut app, &req);
                if !waiting.is_empty() && !is_running(&app) {
                    queue_waiting(&mut app, &waiting, now);
                }
            }
            if self.write_if(&app, read_state(&read)).await? {
                return Ok(Some(JValue::Bool(true)));
            }
        }
        // Every try lost a race or changed nothing: say what stands now.
        let Some(now) = self.find_by_id(id).await? else { return Ok(None) };
        Ok(Some(dropped(&now).unwrap_or(JValue::Bool(true))))
    }

    /// Cancels the app's queued or running build (LZT-3043): CANCELLED with `errorMessage`
    /// "Cancelled.", so a builder that reports on it hears `{"cancelled": true}`. The record
    /// must be of the path's app and of the caller's client or one it manages (as a save);
    /// one with no build queued or running is refused with a 409. Answers the record as a save
    /// does.
    pub async fn cancel(&self, ca: &ContextAuthentication, path_app: &str, id: &str) -> AppResult<JValue> {
        let Some(mut read) = self.find_by_id(id).await? else { return Err(self.forbidden()) };
        let (a, c) = (str_field(&read, "appCode").unwrap_or("").to_string(), str_field(&read, "clientCode").unwrap_or("").to_string());
        let mine = ca.client_code();
        if a != path_app || c.is_empty() || mine.is_empty() || (c != mine && !self.directory.does_client_manage_client_code(mine, &c).await?) {
            return Err(self.forbidden());
        }
        for _ in 0..ATTEMPTS {
            let now = now_secs();
            let current = self.expire(read, now).await?;
            if !is_running(&current) {
                return Err(self.nothing_building());
            }
            let mut cancelled = current.clone();
            end_build(&mut cancelled, "CANCELLED", CANCELLED_MESSAGE, now);
            cancelled.insert("updatedBy".into(), JValue::Str(ca.user.id.to_string()));
            if self.write_if(&cancelled, read_state(&current)).await? {
                return Ok(to_reply(&cancelled));
            }
            let Some(again) = self.find_by_id(id).await? else { return Err(self.forbidden()) };
            read = again;
        }
        Err(self.build_running())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_as_jackson_reads_them() {
        let b = read_body(br#"{"appCode":"x","status":"SUCCESS","extra":1,"details":{"name":"N","ios":true,"iosPublishMode":"PLATFORM_ACCOUNT","splashScreen":{"color":"red","x":1}}}"#).unwrap();
        assert_eq!(b["appCode"], JValue::from("x"));
        assert!(!b.contains_key("extra"));
        let d = b["details"].as_object().unwrap();
        assert_eq!(d["android"], JValue::Bool(false));
        assert_eq!(d["version"], JValue::Int(0));
        assert_eq!(d["splashScreen"].as_object().unwrap()["fullScreen"], JValue::Bool(false));
        assert!(read_body(br#"{"status":"NOPE"}"#).is_err());
        assert!(read_body(br#"{"details":{"iosPublishMode":"X"}}"#).is_err());
        assert!(read_body(br#"{"details":{"publishMode":"X"}}"#).is_err());
        // One mode for both stores: `publishMode` wins and `iosPublishMode` follows it.
        let mode = |b: &[u8]| {
            let d = read_body(b).unwrap()["details"].as_object().unwrap().clone();
            (str_field(&d, "publishMode").map(str::to_string), str_field(&d, "iosPublishMode").map(str::to_string))
        };
        let p = || Some("PLATFORM_ACCOUNT".to_string());
        assert_eq!(mode(br#"{"details":{"publishMode":"PLATFORM_ACCOUNT","iosPublishMode":"TENANT_ACCOUNT"}}"#), (p(), p()));
        assert_eq!(mode(br#"{"details":{"iosPublishMode":"PLATFORM_ACCOUNT"}}"#), (p(), p()));
        // Neither: Modlix's accounts for both stores.
        assert_eq!(mode(br#"{"details":{"name":"N"}}"#), (p(), p()));
        assert!(read_body(br#"{"details":3}"#).is_err());
        assert!(read_body(br#"{"details":{"splashScreen":3}}"#).is_err());
        assert!(read_body(b"[]").is_err());
        let json = to_json(&b);
        let o = json.as_object().unwrap();
        assert_eq!(o.keys().cloned().collect::<Vec<_>>(), vec!["appCode", "status", "details"]);
        let details = o["details"].as_object().unwrap();
        assert_eq!(details.keys().cloned().collect::<Vec<_>>(), vec!["name", "android", "ios", "iosPublishMode", "splashScreen", "version", "publishMode"]);
        assert_eq!(details["splashScreen"].as_object().unwrap().keys().cloned().collect::<Vec<_>>(), vec!["color", "fullScreen"]);
        let stored = stored_nested(&APP_DETAILS, details);
        assert!(!stored.contains_key("description"));
        assert_eq!(stored["splashScreen"].as_object().unwrap().len(), 2);
    }

    // ── XCLIENT-AUDIT C1, C2 ───────────────────────────────────────────

    use overridable::backend::memory::{FakeDirectory, MemBackend};

    fn service(dir: Arc<FakeDirectory>) -> (MobileApps, Arc<MemBackend>) {
        let backend = Arc::new(MemBackend::new());
        let cfg = crate::editor::config::EditorSection::default();
        let http = reqwest::Client::new();
        let m = MobileApps {
            backend: backend.clone(),
            directory: dir,
            messages: Arc::new(crate::editor::kinds::ui_messages()),
            apple: Apple::new(cfg.clone(), http.clone()),
            firebase: Firebase::new(&cfg, http),
            app_code_suffix: String::new(),
            key_bits: 512,
        };
        (m, backend)
    }

    fn caller(client: &str) -> ContextAuthentication {
        let mut ca = ContextAuthentication { authenticated: true, client_code: Some(client.into()), ..Default::default() };
        ca.user.id = 7;
        ca.user.string_authorities = vec![MOBILE_APP_CREATE.into()];
        ca
    }

    /// A stored app of `client` in `app` with a keystore; answers its id.
    fn victim(backend: &MemBackend, app: &str, client: &str) -> String {
        let id = backend.put_raw(
            COLLECTION,
            doc! {"appCode": app, "clientCode": client, "status": "SUCCESS", "androidKeystore": "VICTIMJKS",
            "androidStorePass": "vsp", "androidKeyPass": "vkp", "androidAlias": "va",
            "iosCertificatePassword": "vcp", "details": {"name": "V", "version": 3}},
        );
        overridable::write::transport::id_string(&id)
    }

    fn body(v: &str) -> JMap {
        read_body(v.as_bytes()).unwrap()
    }

    fn isolated() -> Arc<FakeDirectory> {
        let d = Arc::new(FakeDirectory::new());
        d.isolate_tenants();
        d
    }

    #[tokio::test]
    async fn update_by_a_foreign_id_is_refused_and_leaks_nothing() {
        let (m, backend) = service(isolated());
        let id = victim(&backend, "shop", "VICTIM");
        // Same app, caller's own client (the default), the victim's id.
        let mut b = body(&format!(r#"{{"id":"{id}","details":{{"name":"X"}}}}"#));
        b.insert("appCode".into(), JValue::from("shop"));
        let e = m.update(&caller("ATTACK"), b).await.unwrap_err();
        assert_eq!(e.status(), StatusCode::FORBIDDEN);
        let stored = backend.all(COLLECTION);
        assert_eq!(stored[0].get_str("clientCode").unwrap(), "VICTIM", "the record is not re-homed");
        assert_eq!(stored[0].get_str("androidKeystore").unwrap(), "VICTIMJKS");
        // Naming the victim's client in the body is refused by the manages check.
        let mut b = body(&format!(r#"{{"id":"{id}","clientCode":"VICTIM","details":{{"name":"X"}}}}"#));
        b.insert("appCode".into(), JValue::from("shop"));
        assert_eq!(m.update(&caller("ATTACK"), b).await.unwrap_err().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn update_by_id_under_another_path_app_is_refused() {
        let (m, backend) = service(isolated());
        let id = victim(&backend, "shop", "OWNER");
        let mut b = body(&format!(r#"{{"id":"{id}","details":{{"name":"X"}}}}"#));
        b.insert("appCode".into(), JValue::from("other"));
        assert_eq!(m.update(&caller("OWNER"), b).await.unwrap_err().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn owner_updates_its_own_app_and_never_sees_the_secrets() {
        let (m, backend) = service(isolated());
        let id = victim(&backend, "shop", "OWNER");
        // The form sends back what the list showed: masks.
        let mut b = body(&format!(
            r#"{{"id":"{id}","androidKeystore":"{SECRET_MASK}","iosCertificatePassword":"{SECRET_MASK}","details":{{"name":"Y","version":3}}}}"#
        ));
        b.insert("appCode".into(), JValue::from("shop"));
        let reply = m.update(&caller("OWNER"), b).await.unwrap().unwrap();
        let r = reply.as_object().unwrap();
        for f in SECRET_FIELDS {
            assert_eq!(r[f], JValue::from(SECRET_MASK), "{f} is masked in the reply");
        }
        let stored = &backend.all(COLLECTION)[0];
        assert_eq!(stored.get_str("androidKeystore").unwrap(), "VICTIMJKS", "the keystore is kept");
        assert_eq!(stored.get_str("iosCertificatePassword").unwrap(), "vcp", "a masked password keeps the stored one");
        assert_eq!(stored.get_str("status").unwrap(), "PENDING");
        // The list masks too; the SYSTEM builders' `next` still gets the real values.
        let list = m.list(&caller("OWNER"), "shop", None).await.unwrap();
        let JValue::Array(list) = list else { panic!("a list") };
        assert_eq!(list[0].as_object().unwrap()["androidStorePass"], JValue::from(SECRET_MASK));
        let mut sys = caller("SYSTEM");
        sys.client_type_code = Some("SYS".into());
        let next = m.next(&sys).await.unwrap().unwrap();
        assert_eq!(next.as_object().unwrap()["androidKeystore"], JValue::from("VICTIMJKS"));
    }

    #[tokio::test]
    async fn a_manager_updates_its_customers_app() {
        let dir = isolated();
        dir.set(|a| {
            a.managed.insert(("PARENT".into(), "CHILD".into()));
        });
        let (m, backend) = service(dir);
        let id = victim(&backend, "shop", "CHILD");
        let mut b = body(&format!(r#"{{"id":"{id}","clientCode":"CHILD","details":{{"name":"Y","version":3}}}}"#));
        b.insert("appCode".into(), JValue::from("shop"));
        assert!(m.update(&caller("PARENT"), b).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_new_app_gets_a_keystore_but_the_reply_masks_it() {
        let (m, backend) = service(isolated());
        let mut b = body(r#"{"details":{"name":"N"}}"#);
        b.insert("appCode".into(), JValue::from("shop"));
        let reply = m.update(&caller("OWNER"), b).await.unwrap().unwrap();
        assert_eq!(reply.as_object().unwrap()["androidKeystore"], JValue::from(SECRET_MASK));
        let stored = &backend.all(COLLECTION)[0];
        assert_ne!(stored.get_str("androidKeystore").unwrap(), SECRET_MASK);
        assert_eq!(stored.get_str("clientCode").unwrap(), "OWNER");
    }

    #[tokio::test]
    async fn delete_of_a_foreign_record_is_refused() {
        let (m, backend) = service(isolated());
        let id = victim(&backend, "shop", "VICTIM");
        // The victim's own write access used to be the only check.
        assert_eq!(m.delete(&caller("ATTACK"), "shop", &id).await.unwrap_err().status(), StatusCode::FORBIDDEN);
        assert_eq!(backend.all(COLLECTION).len(), 1);
    }

    #[tokio::test]
    async fn delete_under_another_path_app_or_without_write_is_refused() {
        let dir = isolated();
        let (m, backend) = service(dir.clone());
        let id = victim(&backend, "shop", "OWNER");
        assert_eq!(m.delete(&caller("OWNER"), "other", &id).await.unwrap_err().status(), StatusCode::FORBIDDEN);
        dir.set(|a| {
            a.write_by.insert(("shop".into(), "OWNER".into()), false);
        });
        assert_eq!(m.delete(&caller("OWNER"), "shop", &id).await.unwrap_err().status(), StatusCode::FORBIDDEN);
        assert_eq!(backend.all(COLLECTION).len(), 1);
    }

    #[tokio::test]
    async fn owner_and_manager_delete() {
        let dir = isolated();
        dir.set(|a| {
            a.managed.insert(("PARENT".into(), "CHILD".into()));
        });
        let (m, backend) = service(dir);
        let own = victim(&backend, "shop", "OWNER");
        assert!(m.delete(&caller("OWNER"), "shop", &own).await.unwrap());
        let child = victim(&backend, "shop", "CHILD");
        assert!(m.delete(&caller("PARENT"), "shop", &child).await.unwrap());
        assert!(backend.all(COLLECTION).is_empty());
    }

    /// LZT-3032: the last run's error must not ride on a new build. A re-save queues the app
    /// clean (the form sends the old message back), a builder's IN_PROGRESS drops it, and
    /// only a FAILED report keeps one.
    #[tokio::test]
    async fn a_new_build_drops_the_last_runs_error() {
        let (m, backend) = service(isolated());
        let id = victim(&backend, "shop", "OWNER");
        let mut sys = caller("SYSTEM");
        sys.client_type_code = Some("SYS".into());
        let failed = br#"{"status":"FAILED","errorMessage":"iOS build failed: xcodebuild archive failed"}"#;
        assert_eq!(m.update_status(&sys, &id, failed).await.unwrap(), Some(JValue::Bool(true)));
        let stored = &backend.all(COLLECTION)[0];
        assert_eq!(stored.get_str("status").unwrap(), "FAILED");
        assert!(stored.get_str("errorMessage").is_ok(), "a failure keeps its message");

        let mut b = body(&format!(
            r#"{{"id":"{id}","errorMessage":"iOS build failed: xcodebuild archive failed","details":{{"name":"Y","version":4}}}}"#
        ));
        b.insert("appCode".into(), JValue::from("shop"));
        m.update(&caller("OWNER"), b).await.unwrap().unwrap();
        let stored = &backend.all(COLLECTION)[0];
        assert_eq!(stored.get_str("status").unwrap(), "PENDING");
        assert!(stored.get_str("errorMessage").is_err(), "a queued build carries no old error");

        assert_eq!(m.update_status(&sys, &id, failed).await.unwrap(), Some(JValue::Bool(true)));
        assert_eq!(m.update_status(&sys, &id, br#"{"status":"IN_PROGRESS"}"#).await.unwrap(), Some(JValue::Bool(true)));
        let stored = &backend.all(COLLECTION)[0];
        assert_eq!(stored.get_str("status").unwrap(), "IN_PROGRESS");
        assert!(stored.get_str("errorMessage").is_err(), "a started build carries no old error");
    }

    fn app_of(json: &str) -> JMap {
        match overridable::json::parse(json.as_bytes()) {
            Ok(JValue::Object(m)) => m,
            _ => panic!("bad test json"),
        }
    }

    fn st<'a>(m: &'a JMap, f: &str) -> Option<&'a str> {
        str_field(m, f)
    }

    #[test]
    fn a_save_builds_every_platform_the_app_has_unless_it_asks_for_some() {
        let existing = app_of(r#"{"status":"FAILED","androidStatus":"SUCCESS","androidAppURL":"a1","iosStatus":"FAILED","iosError":"archive failed","iosAppURL":""}"#);
        // The page sends the record back with stale links and statuses: the stored ones count.
        let mut all = app_of(r#"{"androidAppURL":"forged","androidStatus":"FAILED","details":{"android":true,"ios":true}}"#);
        plan_build(&mut all, Some(&existing));
        assert_eq!((st(&all, "androidStatus"), st(&all, "iosStatus")), (Some("PENDING"), Some("PENDING")));
        assert_eq!(all.get("iosError"), Some(&JValue::Null));
        assert_eq!(st(&all, "androidAppURL"), Some("a1"), "the stored link stays until a new build reports one");
        assert_eq!((all.get("buildAndroid"), all.get("buildIos")), (Some(&JValue::Bool(true)), Some(&JValue::Bool(true))));

        let mut ios_only = app_of(r#"{"buildIos":true,"details":{"android":true,"ios":true}}"#);
        plan_build(&mut ios_only, Some(&existing));
        assert_eq!((st(&ios_only, "androidStatus"), st(&ios_only, "iosStatus")), (Some("SUCCESS"), Some("PENDING")));
        assert_eq!(st(&ios_only, "androidAppURL"), Some("a1"));
        assert_eq!((ios_only.get("buildAndroid"), ios_only.get("buildIos")), (Some(&JValue::Bool(false)), Some(&JValue::Bool(true))));

        // A platform the app does not have is never built and carries no status.
        let mut no_ios = app_of(r#"{"buildIos":true,"buildAndroid":true,"details":{"android":true,"ios":false}}"#);
        plan_build(&mut no_ios, Some(&existing));
        assert_eq!((st(&no_ios, "iosStatus"), no_ios.get("buildIos")), (None, Some(&JValue::Bool(false))));

        let mut new = app_of(r#"{"details":{"android":true}}"#);
        plan_build(&mut new, None);
        assert_eq!((st(&new, "androidStatus"), st(&new, "iosStatus")), (Some("PENDING"), None));
    }

    #[test]
    fn reports_keep_a_built_platform_when_the_other_fails() {
        // A builder that reports each platform.
        let mut app = app_of(r#"{"status":"FAILED","buildAndroid":true,"buildIos":true,"androidAppURL":"old","details":{"android":true,"ios":true}}"#);
        apply_report(&mut app, &app_of(r#"{"status":"FAILED","androidStatus":"SUCCESS","androidAppURL":"a2","iosStatus":"FAILED","iosError":"archive failed","iosAppURL":""}"#));
        assert_eq!((st(&app, "androidStatus"), st(&app, "androidAppURL")), (Some("SUCCESS"), Some("a2")));
        assert_eq!((st(&app, "iosStatus"), st(&app, "iosError")), (Some("FAILED"), Some("archive failed")));

        // Only iOS rebuilt, and it works: Android's build is untouched.
        app.insert("buildAndroid".into(), JValue::Bool(false));
        app.insert("status".into(), JValue::Str("SUCCESS".into()));
        apply_report(&mut app, &app_of(r#"{"status":"SUCCESS","iosStatus":"SUCCESS","iosAppURL":"i1"}"#));
        assert_eq!((st(&app, "androidStatus"), st(&app, "androidAppURL")), (Some("SUCCESS"), Some("a2")));
        assert_eq!((st(&app, "iosStatus"), st(&app, "iosAppURL"), app.get("iosError")), (Some("SUCCESS"), Some("i1"), Some(&JValue::Null)));
    }

    #[test]
    fn an_older_builders_whole_report_is_read_per_platform() {
        let mut app = app_of(r#"{"status":"IN_PROGRESS","details":{"android":true,"ios":true}}"#);
        apply_report(&mut app, &app_of(r#"{"status":"IN_PROGRESS"}"#));
        assert_eq!((st(&app, "androidStatus"), st(&app, "iosStatus")), (Some("IN_PROGRESS"), Some("IN_PROGRESS")));
        // update_status sets the whole status and message first, then the platforms are read.
        app.insert("status".into(), JValue::Str("FAILED".into()));
        app.insert("errorMessage".into(), JValue::Str("iOS build failed: x. The Android app was built.".into()));
        apply_report(&mut app, &app_of(r#"{"status":"FAILED","androidAppURL":"a1"}"#));
        assert_eq!((st(&app, "androidStatus"), st(&app, "androidAppURL")), (Some("SUCCESS"), Some("a1")));
        assert_eq!((st(&app, "iosStatus"), st(&app, "iosError")), (Some("FAILED"), Some("iOS build failed: x. The Android app was built.")));
        // A report without a link never clears the stored one.
        apply_report(&mut app, &app_of(r#"{"status":"FAILED","androidAppURL":""}"#));
        assert_eq!(st(&app, "androidAppURL"), Some("a1"));
    }

    // ── LZT-3043: one build at a time, reported by id, timed out, cancelled ──

    fn system() -> ContextAuthentication {
        let mut sys = caller("SYSTEM");
        sys.client_type_code = Some("SYS".into());
        sys
    }

    /// A stored app of OWNER in `shop` in `status` with build `build`; `dates` are minutes ago.
    fn stored(backend: &MemBackend, status: &str, build: &str, dates: &[(&str, i64)]) -> String {
        let mut d = doc! {"appCode": "shop", "clientCode": "OWNER", "status": status, "buildId": build, "androidStatus": status,
            "androidKeystore": "JKS", "androidStorePass": "sp", "androidKeyPass": "kp", "androidAlias": "a",
            "buildAndroid": true, "details": {"name": "V", "android": true, "version": 3}};
        let now = chrono::Utc::now().timestamp_millis();
        for (f, minutes) in dates {
            d.insert(*f, mongodb::bson::DateTime::from_millis(now - minutes * 60_000));
        }
        overridable::write::transport::id_string(&backend.put_raw(COLLECTION, d))
    }

    fn row(backend: &MemBackend) -> JMap {
        decode(&backend.all(COLLECTION)[0])
    }

    fn resave(id: &str) -> JMap {
        let mut b = body(&format!(r#"{{"id":"{id}","details":{{"name":"Y","android":true,"version":3}}}}"#));
        b.insert("appCode".into(), JValue::from("shop"));
        b
    }

    #[tokio::test]
    async fn a_save_while_a_build_is_queued_or_running_is_refused_and_changes_nothing() {
        for status in ["PENDING", "IN_PROGRESS"] {
            let (m, backend) = service(isolated());
            let id = stored(&backend, status, "b1", &[("queuedAt", 2), ("claimedAt", 1), ("heartbeatAt", 1), ("updatedAt", 1)]);
            let before = backend.all(COLLECTION);
            let e = m.update(&caller("OWNER"), resave(&id)).await.unwrap_err();
            assert_eq!(e.status(), StatusCode::CONFLICT, "{status}");
            assert_eq!(backend.all(COLLECTION), before, "{status}: nothing changed");
            // Without the id too: the app and client's record is found.
            let mut b = body(r#"{"details":{"name":"Y","android":true}}"#);
            b.insert("appCode".into(), JValue::from("shop"));
            assert_eq!(m.update(&caller("OWNER"), b).await.unwrap_err().status(), StatusCode::CONFLICT);
            assert_eq!(backend.all(COLLECTION).len(), 1);
        }
    }

    #[tokio::test]
    async fn a_save_after_a_finished_or_cancelled_build_queues_a_new_one() {
        for status in ["SUCCESS", "FAILED", "CANCELLED"] {
            let (m, backend) = service(isolated());
            let id = stored(&backend, status, "b1", &[("updatedAt", 1), ("heartbeatAt", 1)]);
            m.update(&caller("OWNER"), resave(&id)).await.unwrap().unwrap();
            let r = row(&backend);
            assert_eq!(st(&r, "status"), Some("PENDING"));
            let build = st(&r, "buildId").unwrap();
            assert!(build != "b1" && build.len() == 36, "{build}");
            assert!(r.get("queuedAt").and_then(JValue::as_i64).is_some_and(|t| (now_secs() - t).abs() < 5));
            assert_eq!((r.get("claimedAt"), r.get("heartbeatAt"), r.get("errorMessage")), (Some(&JValue::Null), Some(&JValue::Null), Some(&JValue::Null)));
        }
    }

    #[tokio::test]
    async fn a_double_click_on_a_new_app_makes_one_record() {
        let (m, backend) = service(isolated());
        let new = || {
            let mut b = body(r#"{"details":{"name":"N","android":true}}"#);
            b.insert("appCode".into(), JValue::from("shop"));
            b
        };
        let owner = caller("OWNER");
        let (a, b) = tokio::join!(m.update(&owner, new()), m.update(&owner, new()));
        assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|x| **x).count(), 1);
        assert_eq!(a.err().or(b.err()).unwrap().status(), StatusCode::CONFLICT);
        assert_eq!(backend.all(COLLECTION).len(), 1);
        assert_eq!(pair_id("shop", "OWNER"), pair_id("shop", "OWNER"));
        assert_ne!(pair_id("shop", "OWNER"), pair_id("shop", "OTHER"));
    }

    #[tokio::test]
    async fn a_save_is_allowed_once_the_running_build_timed_out() {
        // Queued 31 minutes ago and never taken.
        let (m, backend) = service(isolated());
        let id = stored(&backend, "PENDING", "b1", &[("queuedAt", 31), ("updatedAt", 31)]);
        m.update(&caller("OWNER"), resave(&id)).await.unwrap().unwrap();
        assert_eq!(st(&row(&backend), "status"), Some("PENDING"));
        assert_ne!(st(&row(&backend), "buildId"), Some("b1"));
        // Taken, last heard of 21 minutes ago.
        let (m, backend) = service(isolated());
        let id = stored(&backend, "IN_PROGRESS", "b1", &[("queuedAt", 40), ("claimedAt", 39), ("heartbeatAt", 21)]);
        m.update(&caller("OWNER"), resave(&id)).await.unwrap().unwrap();
        assert_eq!(st(&row(&backend), "status"), Some("PENDING"));
    }

    #[tokio::test]
    async fn reading_the_apps_fails_builds_past_their_time_and_stores_it() {
        let (m, backend) = service(isolated());
        stored(&backend, "PENDING", "b1", &[("queuedAt", 31), ("updatedAt", 1)]);
        let list = m.list(&caller("OWNER"), "shop", None).await.unwrap();
        let JValue::Array(list) = list else { panic!("a list") };
        let r = list[0].as_object().unwrap();
        assert_eq!((st(r, "status"), st(r, "errorMessage")), (Some("FAILED"), Some(PENDING_TIMEOUT_MESSAGE)));
        let stored_row = row(&backend);
        assert_eq!((st(&stored_row, "status"), st(&stored_row, "androidStatus")), (Some("FAILED"), Some("FAILED")));
        assert_eq!(st(&stored_row, "androidError"), Some(PENDING_TIMEOUT_MESSAGE));

        // A queue without queuedAt (saved before it existed) counts from updatedAt.
        let (m, backend) = service(isolated());
        stored(&backend, "PENDING", "b1", &[("updatedAt", 29)]);
        m.list(&caller("OWNER"), "shop", None).await.unwrap();
        assert_eq!(st(&row(&backend), "status"), Some("PENDING"), "in time");

        // Running: the heartbeat counts, else the claim, else the last update.
        for (dates, failed) in [
            (vec![("claimedAt", 25), ("heartbeatAt", 19)], false),
            (vec![("claimedAt", 25), ("heartbeatAt", 21)], true),
            (vec![("claimedAt", 21), ("updatedAt", 1)], true),
            (vec![("updatedAt", 19)], false),
        ] {
            let (m, backend) = service(isolated());
            stored(&backend, "IN_PROGRESS", "b1", &dates);
            m.list(&caller("OWNER"), "shop", None).await.unwrap();
            let r = row(&backend);
            if failed {
                assert_eq!((st(&r, "status"), st(&r, "errorMessage")), (Some("FAILED"), Some(RUNNING_TIMEOUT_MESSAGE)), "{dates:?}");
            } else {
                assert_eq!(st(&r, "status"), Some("IN_PROGRESS"), "{dates:?}");
            }
        }
    }

    #[test]
    fn the_time_limits() {
        let at = |status: &str, f: &str, t: i64| app_of(&format!(r#"{{"status":"{status}","{f}":{t}}}"#));
        assert_eq!(timed_out(&at("PENDING", "queuedAt", 0), PENDING_TIMEOUT_SECS), None);
        assert_eq!(timed_out(&at("PENDING", "queuedAt", 0), PENDING_TIMEOUT_SECS + 1), Some(PENDING_TIMEOUT_MESSAGE));
        assert_eq!(timed_out(&at("IN_PROGRESS", "heartbeatAt", 0), RUNNING_TIMEOUT_SECS + 1), Some(RUNNING_TIMEOUT_MESSAGE));
        assert_eq!(timed_out(&at("SUCCESS", "updatedAt", 0), i64::MAX / 2), None);
    }

    #[tokio::test]
    async fn next_takes_a_build_once_and_answers_its_id() {
        let (m, backend) = service(isolated());
        let id = stored(&backend, "PENDING", "b1", &[("queuedAt", 1), ("updatedAt", 1)]);
        let sys = system();
        let (a, b) = tokio::join!(m.next(&sys), m.next(&sys));
        let taken: Vec<JValue> = [a.unwrap(), b.unwrap()].into_iter().flatten().collect();
        assert_eq!(taken.len(), 1, "two builders asking at once: one gets it");
        let t = taken[0].as_object().unwrap();
        assert_eq!((st(t, "id"), st(t, "status"), st(t, "buildId")), (Some(id.as_str()), Some("IN_PROGRESS"), Some("b1")));
        assert!(t.get("claimedAt").is_some() && t.get("heartbeatAt").is_some());
        assert_eq!(st(t, "androidKeystore"), Some("JKS"), "the builders get the real keystore");
        let r = row(&backend);
        assert_eq!((st(&r, "status"), st(&r, "androidStatus")), (Some("IN_PROGRESS"), Some("IN_PROGRESS")));
        assert!(m.next(&system()).await.unwrap().is_none());

        // The take is guarded: a write from the PENDING copy no longer lands.
        let mut late = r.clone();
        late.insert("status".into(), JValue::from("IN_PROGRESS"));
        let pending = app_of(r#"{"status":"PENDING","buildId":"b1"}"#);
        assert!(!m.write_if(&late, read_state(&pending)).await.unwrap());

        // A stale queue is failed, not handed out; one queued before ids gets one.
        let (m, backend) = service(isolated());
        stored(&backend, "PENDING", "b1", &[("queuedAt", 31), ("updatedAt", 31)]);
        assert!(m.next(&system()).await.unwrap().is_none());
        assert_eq!(st(&row(&backend), "status"), Some("FAILED"));
        let (m, backend) = service(isolated());
        backend.put_raw(COLLECTION, doc! {"appCode": "shop", "clientCode": "OWNER", "status": "PENDING", "updatedAt": mongodb::bson::DateTime::now()});
        let t = m.next(&system()).await.unwrap().unwrap();
        assert_eq!(st(t.as_object().unwrap(), "buildId").map(str::len), Some(36));
        assert_eq!(st(&row(&backend), "buildId").map(str::len), Some(36));
    }

    #[tokio::test]
    async fn reports_of_another_build_are_stale_and_change_nothing() {
        let (m, backend) = service(isolated());
        let id = stored(&backend, "IN_PROGRESS", "b2", &[("claimedAt", 1), ("heartbeatAt", 1)]);
        let before = backend.all(COLLECTION);
        let r = m.update_status(&system(), &id, br#"{"buildId":"b1","status":"FAILED","errorMessage":"old run"}"#).await.unwrap();
        assert_eq!(r, Some(flag("stale")));
        assert_eq!(backend.all(COLLECTION), before);
        // Its own build's reports count, and say it is alive.
        let r = m.update_status(&system(), &id, br#"{"buildId":"b2","status":"IN_PROGRESS"}"#).await.unwrap();
        assert_eq!(r, Some(JValue::Bool(true)));
        let r = m.update_status(&system(), &id, br#"{"buildId":"b2","status":"SUCCESS","androidAppURL":"u"}"#).await.unwrap();
        assert_eq!(r, Some(JValue::Bool(true)));
        let after = row(&backend);
        assert_eq!((st(&after, "status"), st(&after, "androidAppURL")), (Some("SUCCESS"), Some("u")));
        assert!(after.get("heartbeatAt").and_then(JValue::as_i64).is_some_and(|t| (now_secs() - t).abs() < 5));
        // An older builder (no id) still counts.
        let r = m.update_status(&system(), &id, br#"{"status":"FAILED","errorMessage":"x"}"#).await.unwrap();
        assert_eq!(r, Some(JValue::Bool(true)));
        assert_eq!(st(&row(&backend), "status"), Some("FAILED"));
    }

    #[tokio::test]
    async fn a_heartbeat_only_says_the_builder_is_alive() {
        let (m, backend) = service(isolated());
        let id = stored(&backend, "IN_PROGRESS", "b1", &[("claimedAt", 19), ("heartbeatAt", 19), ("updatedAt", 19)]);
        let r = m.update_status(&system(), &id, br#"{"buildId":"b1","heartbeat":true}"#).await.unwrap();
        assert_eq!(r, Some(JValue::Bool(true)));
        let after = row(&backend);
        assert_eq!((st(&after, "status"), st(&after, "androidStatus")), (Some("IN_PROGRESS"), Some("IN_PROGRESS")));
        assert!(after.get("heartbeatAt").and_then(JValue::as_i64).is_some_and(|t| (now_secs() - t).abs() < 5));
        assert!(after.get("updatedAt").and_then(JValue::as_i64).is_some_and(|t| now_secs() - t > 18 * 60), "only the heartbeat moves");
        // And keeps it alive past the 20 minutes from the claim.
        m.list(&caller("OWNER"), "shop", None).await.unwrap();
        assert_eq!(st(&row(&backend), "status"), Some("IN_PROGRESS"));
    }

    #[tokio::test]
    async fn cancel_stops_the_build_and_the_builder_hears_it() {
        let (m, backend) = service(isolated());
        let id = stored(&backend, "IN_PROGRESS", "b1", &[("claimedAt", 1), ("heartbeatAt", 1)]);
        // Only the app's own client (or its manager), under the path's app.
        assert_eq!(m.cancel(&caller("ATTACK"), "shop", &id).await.unwrap_err().status(), StatusCode::FORBIDDEN);
        assert_eq!(m.cancel(&caller("OWNER"), "other", &id).await.unwrap_err().status(), StatusCode::FORBIDDEN);
        assert_eq!(m.cancel(&caller("OWNER"), "shop", "000000000000000000000000").await.unwrap_err().status(), StatusCode::FORBIDDEN);
        assert_eq!(st(&row(&backend), "status"), Some("IN_PROGRESS"));

        let r = m.cancel(&caller("OWNER"), "shop", &id).await.unwrap();
        let r = r.as_object().unwrap();
        assert_eq!((st(r, "status"), st(r, "errorMessage")), (Some("CANCELLED"), Some(CANCELLED_MESSAGE)));
        assert_eq!(st(r, "androidKeystore"), Some(SECRET_MASK));
        let stored_row = row(&backend);
        assert_eq!((st(&stored_row, "status"), st(&stored_row, "androidStatus")), (Some("CANCELLED"), Some("CANCELLED")));
        assert_eq!(m.cancel(&caller("OWNER"), "shop", &id).await.unwrap_err().status(), StatusCode::CONFLICT, "nothing is building");

        // Every report on it, with its id, without one, or a heartbeat, hears it and changes nothing.
        let before = backend.all(COLLECTION);
        for report in [&br#"{"buildId":"b1","status":"SUCCESS","androidAppURL":"u"}"#[..], br#"{"status":"SUCCESS"}"#, br#"{"buildId":"b1","heartbeat":true}"#, br#"{"buildId":"b0","status":"SUCCESS"}"#] {
            assert_eq!(m.update_status(&system(), &id, report).await.unwrap(), Some(flag("cancelled")));
        }
        assert_eq!(backend.all(COLLECTION), before);
        assert!(m.next(&system()).await.unwrap().is_none());

        // A queued build is cancelled the same; a finished one is not.
        let (m, backend) = service(isolated());
        let id = stored(&backend, "PENDING", "b1", &[("queuedAt", 1)]);
        m.cancel(&caller("OWNER"), "shop", &id).await.unwrap();
        assert_eq!(st(&row(&backend), "status"), Some("CANCELLED"));
        let (m, backend) = service(isolated());
        let id = stored(&backend, "SUCCESS", "b1", &[("updatedAt", 1)]);
        assert_eq!(m.cancel(&caller("OWNER"), "shop", &id).await.unwrap_err().status(), StatusCode::CONFLICT);
        // One past its time has already failed: nothing to cancel.
        let (m, backend) = service(isolated());
        let id = stored(&backend, "IN_PROGRESS", "b1", &[("heartbeatAt", 25)]);
        assert_eq!(m.cancel(&caller("OWNER"), "shop", &id).await.unwrap_err().status(), StatusCode::CONFLICT);
        assert_eq!(st(&row(&backend), "status"), Some("FAILED"));
    }

    // ── LZT-3152: the other platform joins a queued or running build ──

    /// A stored app with both platforms: iOS in `status`, Android cancelled in the run before.
    fn ios_run(backend: &MemBackend, status: &str, minutes: i64) -> String {
        let at = mongodb::bson::DateTime::from_millis(chrono::Utc::now().timestamp_millis() - minutes * 60_000);
        let d = doc! {"appCode": "shop", "clientCode": "OWNER", "status": status, "buildId": "b1",
            "androidStatus": "CANCELLED", "androidError": CANCELLED_MESSAGE, "iosStatus": status, "buildAndroid": false, "buildIos": true,
            "androidKeystore": "JKS", "queuedAt": at, "claimedAt": at, "heartbeatAt": at, "updatedAt": at,
            "details": {"name": "V", "android": true, "ios": true, "version": 3}};
        overridable::write::transport::id_string(&backend.put_raw(COLLECTION, d))
    }

    fn ask(id: &str, android: bool, ios: bool) -> JMap {
        let mut b = body(&format!(r#"{{"id":"{id}","buildAndroid":{android},"buildIos":{ios},"details":{{"name":"V","android":true,"ios":true,"version":3}}}}"#));
        b.insert("appCode".into(), JValue::from("shop"));
        b
    }

    fn states(m: &JMap) -> [Option<&str>; 3] {
        [st(m, "status"), st(m, "androidStatus"), st(m, "iosStatus")]
    }

    fn flags(m: &JMap) -> [bool; 2] {
        ["buildAndroid", "buildIos"].map(|f| m.get(f) == Some(&JValue::Bool(true)))
    }

    #[tokio::test]
    async fn the_other_platform_joins_a_queued_build() {
        let (m, backend) = service(isolated());
        let id = ios_run(&backend, "PENDING", 2);
        let r = m.update(&caller("OWNER"), ask(&id, true, false)).await.unwrap().unwrap();
        assert_eq!(st(r.as_object().unwrap(), "androidKeystore"), Some(SECRET_MASK));
        let r = row(&backend);
        assert_eq!((states(&r), flags(&r)), ([Some("PENDING"); 3], [true, true]));
        assert_ne!(st(&r, "buildId"), Some("b1"), "a builder holding the old copy loses the take");
        assert_eq!(r.get("androidError"), Some(&JValue::Null));
        assert_eq!(map_field(&r, "details").unwrap().get("version"), Some(&JValue::Int(3)), "the same build, the same version");
        // One builder takes both.
        let t = m.next(&system()).await.unwrap().unwrap();
        assert_eq!(flags(t.as_object().unwrap()), [true, true]);
        assert!(m.next(&system()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn the_other_platform_waits_for_a_taken_build_and_is_built_next() {
        for (report, ios) in [
            (r#"{"buildId":"b1","status":"SUCCESS","iosStatus":"SUCCESS","iosAppURL":"i"}"#, "SUCCESS"),
            (r#"{"buildId":"b1","status":"FAILED","errorMessage":"iOS build failed: x","iosStatus":"FAILED","iosError":"x"}"#, "FAILED"),
            // The builder died and says only that.
            (r#"{"buildId":"b1","status":"FAILED","errorMessage":"x"}"#, "FAILED"),
        ] {
            let (m, backend) = service(isolated());
            let id = ios_run(&backend, "IN_PROGRESS", 1);
            m.update(&caller("OWNER"), ask(&id, true, false)).await.unwrap().unwrap();
            let r = row(&backend);
            assert_eq!((states(&r), flags(&r)), ([Some("IN_PROGRESS"), Some("PENDING"), Some("IN_PROGRESS")], [false, true]));
            assert_eq!(st(&r, "buildId"), Some("b1"), "the running build goes on");
            assert!(m.next(&system()).await.unwrap().is_none(), "one build of an app at a time");
            // Heartbeats and progress leave the waiting one alone.
            for live in [r#"{"buildId":"b1","heartbeat":true}"#, r#"{"buildId":"b1","status":"IN_PROGRESS"}"#] {
                m.update_status(&system(), &id, live.as_bytes()).await.unwrap();
                assert_eq!(states(&row(&backend)), [Some("IN_PROGRESS"), Some("PENDING"), Some("IN_PROGRESS")]);
            }
            assert_eq!(m.update_status(&system(), &id, report.as_bytes()).await.unwrap(), Some(JValue::Bool(true)));
            let r = row(&backend);
            assert_eq!((states(&r), flags(&r)), ([Some("PENDING"), Some("PENDING"), Some(ios)], [true, false]), "{report}");
            assert_eq!(r.get("errorMessage"), Some(&JValue::Null));
            assert_eq!(st(&r, "iosError"), (ios == "FAILED").then_some("x"));
            let t = m.next(&system()).await.unwrap().unwrap();
            let t = t.as_object().unwrap();
            assert_eq!(flags(t), [true, false]);
            // A late word from the first run changes nothing.
            assert_eq!(m.update_status(&system(), &id, report.as_bytes()).await.unwrap(), Some(flag("stale")));
            let done = format!(r#"{{"buildId":"{}","status":"SUCCESS","androidStatus":"SUCCESS","androidAppURL":"a"}}"#, st(t, "buildId").unwrap());
            m.update_status(&system(), &id, done.as_bytes()).await.unwrap();
            assert_eq!(states(&row(&backend)), [Some("SUCCESS"), Some("SUCCESS"), Some(ios)]);
        }
    }

    #[tokio::test]
    async fn a_join_is_refused_for_a_platform_being_built_or_other_settings() {
        for status in ["PENDING", "IN_PROGRESS"] {
            let (m, backend) = service(isolated());
            let id = ios_run(&backend, status, 1);
            let before = backend.all(COLLECTION);
            let mut other = ask(&id, true, false);
            let Some(JValue::Object(d)) = other.get_mut("details") else { panic!("details") };
            d.insert("name".into(), JValue::from("New name"));
            for b in [ask(&id, false, true), ask(&id, true, true), ask(&id, false, false), other] {
                assert_eq!(m.update(&caller("OWNER"), b).await.unwrap_err().status(), StatusCode::CONFLICT, "{status}");
            }
            assert_eq!(m.update(&caller("ATTACK"), ask(&id, true, false)).await.unwrap_err().status(), StatusCode::FORBIDDEN);
            assert_eq!(backend.all(COLLECTION), before, "{status}: nothing changed");
            // A double click joins once.
            let owner = caller("OWNER");
            let (a, b) = tokio::join!(m.update(&owner, ask(&id, true, false)), m.update(&owner, ask(&id, true, false)));
            assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|x| **x).count(), 1);
        }
    }

    #[tokio::test]
    async fn a_waiting_platform_outlives_a_dead_build_and_a_cancel_stops_both() {
        // The builder went silent: its platform fails, the waiting one is queued.
        let (m, backend) = service(isolated());
        let id = ios_run(&backend, "IN_PROGRESS", 19);
        m.update(&caller("OWNER"), ask(&id, true, false)).await.unwrap();
        let read = row(&backend);
        let later = m.expire(read, now_secs() + 120).await.unwrap();
        assert_eq!((states(&later), flags(&later)), ([Some("PENDING"), Some("PENDING"), Some("FAILED")], [true, false]));
        assert_eq!(st(&later, "iosError"), Some(RUNNING_TIMEOUT_MESSAGE));
        assert_eq!(states(&row(&backend)), states(&later));

        let (m, backend) = service(isolated());
        let id = ios_run(&backend, "IN_PROGRESS", 1);
        m.update(&caller("OWNER"), ask(&id, true, false)).await.unwrap();
        m.cancel(&caller("OWNER"), "shop", &id).await.unwrap();
        assert_eq!(states(&row(&backend)), [Some("CANCELLED"); 3]);
        assert_eq!(m.update_status(&system(), &id, br#"{"buildId":"b1","status":"SUCCESS"}"#).await.unwrap(), Some(flag("cancelled")));
        assert!(m.next(&system()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_heartbeat_read_before_a_join_does_not_undo_it() {
        let (m, backend) = service(isolated());
        let id = ios_run(&backend, "IN_PROGRESS", 1);
        let read = row(&backend);
        m.update(&caller("OWNER"), ask(&id, true, false)).await.unwrap();
        let mut beat = read.clone();
        beat.insert("heartbeatAt".into(), JValue::Int(now_secs()));
        assert!(!m.write_if(&beat, read_state(&read)).await.unwrap());
        assert_eq!(st(&row(&backend), "androidStatus"), Some("PENDING"));
    }
}
