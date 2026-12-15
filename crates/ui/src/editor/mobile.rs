//! The mobile apps of an application (`MobileAppService` and the `ApplicationService` methods
//! the application controller's mobile routes call): the build requests the mobile build
//! machines pick up, each with an Android keystore made on its first save and, for iOS on the
//! platform's account, a bundle id and provisioning profile from App Store Connect.

use std::sync::Arc;

use axum::http::StatusCode;
use mongodb::bson::doc;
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
    ]],
};

/// The two platforms: the details flag, and the record's build flag, status, error and link.
const PLATFORMS: [(&str, &str, &str, &str, &str); 2] = [
    ("android", "buildAndroid", "androidStatus", "androidError", "androidAppURL"),
    ("ios", "buildIos", "iosStatus", "iosError", "iosAppURL"),
];

const STATUSES: [&str; 4] = ["PENDING", "IN_PROGRESS", "SUCCESS", "FAILED"];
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

    async fn find_by_id(&self, id: &str) -> AppResult<Option<JMap>> {
        let d = self.backend.find_one(COLLECTION, overridable::Store::id_filter(id), None).await?;
        Ok(d.as_ref().map(decode))
    }

    async fn save(&self, app: &mut JMap) -> AppResult<()> {
        let mut stored = app.clone();
        if let Some(JValue::Object(d)) = app.get("details") {
            stored.insert("details".into(), JValue::Object(stored_nested(&APP_DETAILS, d)));
        }
        match str_field(app, "id").map(str::to_string) {
            Some(id) => {
                let prior = self.backend.find_one(COLLECTION, overridable::Store::id_filter(&id), None).await?;
                let priors: Vec<&mongodb::bson::Document> = prior.iter().collect();
                let d = to_document(&MOBILE_APP, &stored, None, &priors);
                self.backend.replace(COLLECTION, overridable::write::persist::id_bson(&id), d).await?;
            }
            None => {
                let d = to_document(&MOBILE_APP, &stored, None, &[]);
                let id = self.backend.insert(COLLECTION, d).await?;
                app.insert("id".into(), JValue::Str(overridable::write::transport::id_string(&id)));
            }
        }
        Ok(())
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
        Ok(JValue::Array(docs.iter().map(|d| to_reply(&decode(d))).collect()))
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
        let existing = match str_field(&app, "id").map(str::to_string) {
            None => None,
            Some(id) => {
                let Some(existing) = self.find_by_id(&id).await? else { return Ok(None) };
                if str_field(&existing, "clientCode") != str_field(&app, "clientCode") || str_field(&existing, "appCode") != str_field(&app, "appCode") {
                    return Err(self.forbidden());
                }
                // A masked secret sent back means "keep the stored one".
                for f in SECRET_FIELDS {
                    if str_field(&app, f) == Some(SECRET_MASK) {
                        app.insert(f.into(), existing.get(f).cloned().unwrap_or_default());
                    }
                }
                Some(existing)
            }
        };
        app.insert("status".into(), JValue::Str("PENDING".into()));
        // A new build starts clean: the last run's error, sent back with the record, made a
        // queued build read as failed (LZT-3032).
        app.insert("errorMessage".into(), JValue::Null);
        plan_build(&mut app, existing.as_ref());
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
            self.save(&mut app).await?;
            return Ok(Some(app));
        };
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
            self.save(&mut app).await?;
            return Ok(Some(app));
        }
        if platform && has(&existing, "iosBundleId") && !has(&existing, "iosProvisioningProfile") && configured {
            Self::set_details_version(&mut app, &existing)?;
            let name = Self::app_name(&app);
            let made = async {
                let (_, apple_id) = self.apple.get_or_create_bundle_id(&client, &name).await?;
                let profile = self.apple.provisioning_profile(&apple_id, &format!("{name} - {client} - App Store")).await?;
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
            self.save(&mut app).await?;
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
            let current = async {
                let (_, apple_id) = self.apple.get_or_create_bundle_id(&client, &name).await?;
                self.apple.provisioning_profile(&apple_id, &format!("{name} - {client} - App Store")).await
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
        self.save(&mut app).await?;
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
                let (_, apple_id) = self.apple.get_or_create_bundle_id(client, &name).await?;
                self.apple.enable_push(&apple_id).await?;
                self.apple.replace_profile(&apple_id, &format!("{name} - {client} - App Store")).await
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
    pub async fn next(&self, ca: &ContextAuthentication) -> AppResult<Option<JValue>> {
        if !ca.is_system_client() {
            return Err(self.err(StatusCode::FORBIDDEN, INTERNAL_ONLY, &[]));
        }
        let d = self.backend.find_one(COLLECTION, doc! {"status": "PENDING"}, Some(doc! {"updatedAt": 1})).await?;
        Ok(d.as_ref().map(|d| to_json(&decode(d))))
    }

    /// `updateStatus`: a builder's report. `None` for an unknown id (an empty 200).
    pub async fn update_status(&self, ca: &ContextAuthentication, id: &str, body: &[u8]) -> AppResult<Option<bool>> {
        let Ok(JValue::Object(m)) = overridable::json::parse(body) else { return Err(bad_body()) };
        let req = convert_json(&STATUS_UPDATE, &m);
        check_enum(&req, "status", &STATUSES)?;
        check_enum(&req, "androidStatus", &STATUSES)?;
        check_enum(&req, "iosStatus", &STATUSES)?;
        if !ca.is_system_client() {
            return Err(self.err(StatusCode::FORBIDDEN, INTERNAL_ONLY, &[]));
        }
        let Some(mut app) = self.find_by_id(id).await? else { return Ok(None) };
        app.insert("updatedAt".into(), local_now(&Clock::now()));
        if str_field(&req, "errorMessage").is_some_and(|e| !e.trim().is_empty()) {
            app.insert("status".into(), JValue::Str("FAILED".into()));
            app.insert("errorMessage".into(), req["errorMessage"].clone());
        } else {
            app.insert("status".into(), req.get("status").cloned().unwrap_or_default());
            // Only a FAILED report keeps an error: a build that starts or succeeds drops the
            // previous run's message (LZT-3032).
            if str_field(&req, "status") != Some("FAILED") {
                app.insert("errorMessage".into(), JValue::Null);
            }
        }
        apply_report(&mut app, &req);
        self.save(&mut app).await?;
        Ok(Some(true))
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
        assert_eq!(m.update_status(&sys, &id, failed).await.unwrap(), Some(true));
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

        assert_eq!(m.update_status(&sys, &id, failed).await.unwrap(), Some(true));
        assert_eq!(m.update_status(&sys, &id, br#"{"status":"IN_PROGRESS"}"#).await.unwrap(), Some(true));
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
}
