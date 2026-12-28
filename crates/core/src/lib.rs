//! core units over one library. So far core-exec: function execution on the `kirun` crate
//! (`FunctionExecutionController`, `CoreFunctionService`) and the function and schema
//! repositories (`repositoryFind` / `repositoryFilter`), reading definitions from the `core`
//! Mongo database through the overridable store.
//!
//! - [`context`]: the request context every core function sees (task-locals);
//! - [`auth`]: the caller, from security;
//! - [`repos`]: the repositories, layered as the Java services layer them, and
//!   `DefinitionFunction`;
//! - [`functions`]: core's own KIRun functions;
//! - [`exec`] / [`handlers`]: the execution and the routes; [`exec_limit`] how long one
//!   execution may run; [`run_pool`] the threads runs execute on, apart from the health routes;
//! - [`gson`] / [`java_model`]: the JSON the Java code writes;
//! - [`storage`]: `AppDataService` (the storage policy layer over `crates/appdata`'s engines),
//!   the storage definitions it reads, the write validator, rows as files;
//!   [`functions::storage`] the `CoreServices.Storage.*` functions and [`data_routes`] the
//!   `AppDataController`, `InternalAppDataController` and `SpreadSheetController` routes.

pub mod auth;
pub mod authorities;
pub mod automation;
pub mod catalogue;
pub mod catch_policy;
pub mod clients;
pub mod config;
pub mod configuration;
pub mod connection_routes;
pub mod context;
pub mod cron;
pub mod data_routes;
pub mod docs;
pub mod editor;
pub mod error;
pub mod event_routes;
pub mod event_runs;
pub mod debug_runs;
pub mod event_scheduler;
pub mod events;
pub mod events_queue;
pub mod exec;
pub mod exec_limit;
pub mod files_calls;
pub mod functions;
pub mod gson;
pub mod handlers;
pub mod integrations;
pub mod java_model;
pub mod pdf;
pub mod pdf_render;
pub mod field_crypto;
pub mod seal_certs;
pub mod platform_calls;
pub mod ratelimit;
pub mod repos;
/// Rust only (CXZ-1780): the platform report runner, `CoreServices.Report.*`.
pub mod report;
pub mod run_pool;
pub mod scheduler;
#[cfg(test)]
mod platform_smoke;
#[cfg(test)]
mod scheduler_parity;
pub mod security_calls;
pub mod state;
pub mod step_trace;
pub mod storage;
pub mod internal_guard;
pub mod unmapped;

#[cfg(test)]
mod integrations_tests;
#[cfg(test)]
mod local_stack_storage_tests;
#[cfg(test)]
mod local_stack_tests;
#[cfg(test)]
pub(crate) mod testing;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use overridable::Store;
use platform::app::Service;
use platform::cache::CacheService;
use platform::registry::Registry;
use platform::health::Health;
use platform::security::SecurityClient;
use platform::upstream::Upstream;

use crate::auth::AuthClient;
use crate::clients::{EntityProcessor, SecurityCalls};
use crate::config::CoreConfig;
use crate::repos::app::Definitions;
use crate::repos::core_functions::CoreFunctions;
use crate::repos::remote::RemoteRepositories;
use crate::state::{AppState, Builtins, Inner};

/// Everything core-exec runs on, connected.
pub struct Exec {
    pub state: AppState,
    pub mongo: mongodb::Database,
    pub pool: sqlx::MySqlPool,
    pub cache: CacheService,
    pub registry: Option<Registry>,
    pub security_calls: Arc<SecurityCalls>,
}

/// Connects the databases, the caches and the other services, and builds the state.
pub async fn connect(cfg: &CoreConfig) -> Result<Exec> {
    catch_policy::install();
    overridable::pojo::set_java_zone_offset_seconds(cfg.core.zone_offset_seconds()?);

    let mongo = platform::db::mongo_database(&cfg.mongo).await?;
    let pool = platform::db::mysql_pool(&cfg.database).await?;

    let cache = CacheService::configured(&cfg.redis)?;
    let registry = if cfg.registry.register || !cfg.registry.zones.is_empty() {
        Some(Registry::new(&cfg.registry, cfg.server.port)?)
    } else {
        None
    };
    let security_upstream = platform::security::security_upstream(&cfg.security, registry.as_ref())?;
    let security = SecurityClient::from_config(&cfg.security, registry.as_ref())?;
    let store = Store::new(mongo.clone(), security.clone(), &cache);
    // entity-processor retired (2026-10-18): a unit configured without it still starts, and
    // only the calls that need it fail ("upstream has no addresses").
    let retired = |what: &str, c: &platform::config::UpstreamConfig| {
        Upstream::from_config(c, registry.as_ref()).unwrap_or_else(|e| {
            tracing::warn!(upstream = what, error = %e, "not configured: the calls that need it will fail");
            Upstream::fixed(&[])
        })
    };
    let ep = Arc::new(EntityProcessor::new(retired("entity-processor", &cfg.entity_processor.upstream))?);
    let security_calls = Arc::new(SecurityCalls::new(security_upstream.clone())?);
    let files = Arc::new(files_calls::FilesCalls::new(Upstream::from_config(&cfg.files.upstream, registry.as_ref())?)?);
    pdf_render::install(&cfg.pdf, registry.as_ref())?;
    seal_certs::install(pool.clone(), &cfg.seal)?;
    field_crypto::install(&cfg.crypto)?;
    let platform = Arc::new(make_platform_calls(cfg, registry.as_ref(), &security_upstream)?);

    let definitions = Arc::new(
        Definitions::new(
            store,
            security.clone(),
            cache.family_weighed(|v: &Arc<Vec<String>>| platform::cache::strings_bytes(v)),
            Duration::from_secs(cfg.core.function_timeout_seconds),
        )
        .with_parsed_caches(&cache),
    );
    let remote = RemoteRepositories::new(pool.clone(), cache.family(), ep);

    let kirun_schemas = Builtins::kirun_schemas();
    let core_schemas = Builtins::core_schemas();
    let mq = Arc::new(integrations::Mq::from_config(&cfg.mq));
    let defs = storage_defs(&cache, definitions.clone(), core_schemas.clone());
    let events = Arc::new(integrations::MqEvents { mq: mq.clone() });
    storage::service::describe_metrics();
    let appdata = Arc::new(storage_service(cfg, &cache, defs.clone(), security, kirun_schemas.clone(), events));
    let integrations = Arc::new(integrations::Integrations::new(
        cfg,
        Arc::new(integrations::StoreDocs { defs: defs.clone() }),
        security_calls.clone(),
        integrations::token_dao(cfg, pool.clone())?,
        cache.clone(),
        mq,
        Some(files.clone() as Arc<dyn integrations::FileCreate>),
    )?);
    let event_runs = Arc::new(event_runs::EventRunService::new(
        Arc::new(event_runs::MySqlEventRunDao::new(pool.clone())),
        Arc::new(scheduler::EventDefinitionService::new(definitions.store().clone(), cache.clone())),
        security_calls.clone(),
        cfg.core.event_runs.enabled,
    ));
    let debug_runs = Arc::new(debug_runs::FunctionDebugRunService::new(
        Arc::new(debug_runs::MySqlDebugRunDao::new(pool.clone())),
        security_calls.clone(),
    ));
    let deps = repos::core_functions::Deps {
        security: security_calls.clone(),
        storage: appdata.clone(),
        defs,
        mongo: mongo.clone(),
        cache: cache.clone(),
        integrations: integrations.clone(),
        files,
        scheduler: cfg.core.scheduler.clone(),
        platform,
    };
    let builtins = Builtins::with(CoreFunctions::new(&deps), kirun_schemas, core_schemas);

    let state = AppState::new(Inner {
        config: cfg.clone(),
        auth: AuthClient::new(security_upstream)?,
        definitions,
        remote,
        kirun_functions: builtins.kirun_functions,
        kirun_schemas: builtins.kirun_schemas,
        core_functions: builtins.core_functions,
        core_schemas: builtins.core_schemas,
        appdata: appdata.clone(),
        integrations: integrations.clone(),
        event_runs,
        debug_runs,
        ratelimit: platform::ratelimit::RateLimiter::configured(&cfg.ratelimit, &cache),
        automations: Default::default(),
    });
    appdata.attach(&state);
    integrations.attach(&state);
    Ok(Exec { state, mongo, pool, cache, registry, security_calls })
}

/// The services `CoreServices.Platform.*` call. An upstream the configuration cannot make
/// (a `lighthouse:` one without `[registry] zones`) is kept as its error and fails only the jobs
/// that need it, with a warning now, so a unit that never runs them still starts.
fn make_platform_calls(cfg: &CoreConfig, registry: Option<&Registry>, security: &Upstream) -> Result<platform_calls::PlatformCalls> {
    let make = |what: &str, c: &platform::config::UpstreamConfig| {
        Upstream::from_config(c, registry).map_err(|e| {
            tracing::warn!(upstream = what, error = %e, "no upstream for the platform functions");
            e.to_string()
        })
    };
    platform_calls::PlatformCalls::new(platform_calls::Upstreams {
        security: Ok(security.clone()),
        core: make("core", &cfg.core.upstream),
        entity_processor: make("entity-processor", &cfg.entity_processor.upstream),
        files: make("files", &cfg.files.upstream),
        ui: make("ui", &cfg.ui.upstream),
    })
}

/// The definitions the storage layer and the core functions read (storages, connections,
/// event definitions, templates).
pub(crate) fn storage_defs(
    cache: &CacheService,
    definitions: Arc<Definitions>,
    core_schemas: Arc<dyn repos::SchemaSource>,
) -> Arc<storage::defs::StorageDefs> {
    Arc::new(storage::defs::StorageDefs::new(definitions, core_schemas, cache.family(), cache.family()))
}

/// `AppDataService` over the two engines, which call back into it for storages, schemas, row
/// validation and readAuth.
pub(crate) fn storage_service(
    cfg: &CoreConfig,
    cache: &CacheService,
    defs: Arc<storage::defs::StorageDefs>,
    security: SecurityClient,
    kirun_schemas: Arc<dyn repos::SchemaSource>,
    events: Arc<dyn storage::service::EventSink>,
) -> storage::service::AppDataService {
    use appdata::engine::Hooks;
    use appdata::mongo::{MongoAppDataService, MongoEngineConfig};
    use appdata::mysql::{MySqlAppDataService, MySqlEngineConfig};

    let hooks = Hooks {
        validator: Arc::new(storage::validator::KirunWriteValidator { kirun_schemas, defs: defs.clone() }),
        schemas: Some(defs.clone()),
        storages: Some(defs.clone()),
        authority: Some(Arc::new(authorities::KirunAuthorityCheck)),
    };
    let a = &cfg.appdata;
    let retention = a.version_retention();
    let db = &cfg.database;
    let engines = appdata::selection::Engines {
        mongo: Arc::new(MongoAppDataService::new(
            MongoEngineConfig { default_uri: Some(cfg.mongo.uri.clone()), retention, skip_index_management: false },
            hooks.clone(),
            cache,
        )),
        mysql: Arc::new(MySqlAppDataService::new(
            MySqlEngineConfig {
                text_search_stemming: a.text_search_stemming,
                default_url: Some(a.mysql_url.clone().unwrap_or_else(|| {
                    format!("r2dbc:mysql://{}:{}/{}?serverTimezone=UTC", db.host, db.port, db.database)
                })),
                default_username: Some(db.username.clone()),
                default_password: Some(db.password.clone()),
                retention,
                slow_statement_ms: a.slow_statement_ms,
                ..Default::default()
            },
            hooks,
            cache,
        )),
    };
    storage::service::AppDataService::new(
        defs,
        security,
        storage::service::Backends::of(&engines),
        a.builder_app_codes.clone(),
        events,
    )
    .with_anonymous_client_pick(cfg.anonymous.client_pick)
    .with_anonymous_client_pick_allow(&cfg.anonymous.client_pick_allow)
    .with_privacy_cache(cache)
}

/// Starts core-exec and serves until a shutdown signal.
pub async fn run_exec() -> Result<()> {
    const NAME: &str = "core-exec";
    let loaded = platform::config::load_async::<CoreConfig>(NAME).await?;
    let telemetry = platform::telemetry::init(NAME, &loaded.config.telemetry)?;
    loaded.log_source(NAME);
    let cfg = loaded.config;
    tracing::info!(max_execution_seconds = cfg.kirun.seconds(), max_steps = cfg.kirun.max_steps, "function execution limits");
    let exec = connect(&cfg).await?;
    exec.cache.spawn_eviction_listener();
    let _ = exec.state.inner().automations.set(automation_services(&exec, &cfg));

    let runs = run_pool::exec_pool(&cfg)?;

    let health = Health::new(telemetry.metrics.clone());
    run_pool::readiness_checks(&health, &cfg).await?;
    Service { name: NAME.to_string(), server: cfg.server.clone(), telemetry, health, registry: exec.registry, cors: true }
        .run(handlers::router_on(exec.state, runs))
        .await
}

fn mongo_and_mysql_checks(health: &Health, mongo: &mongodb::Database, pool: Option<&sqlx::MySqlPool>) {
    if let Some(pool) = pool {
        let pool = pool.clone();
        health.check("mysql", move || {
            let pool = pool.clone();
            async move {
                sqlx::query("SELECT 1").execute(&pool).await?;
                Ok(())
            }
        });
    }
    let db = mongo.clone();
    health.check("mongo", move || {
        let db = db.clone();
        async move {
            db.run_command(mongodb::bson::doc! {"ping": 1}).await?;
            Ok(())
        }
    });
}

/// Starts core-scheduler: the EventScheduler passes, which publish what is due to the events
/// queue and never run KIRun. Serves only its health routes.
pub async fn run_scheduler() -> Result<()> {
    const NAME: &str = "core-scheduler";
    let loaded = platform::config::load_async::<CoreConfig>(NAME).await?;
    let telemetry = platform::telemetry::init(NAME, &loaded.config.telemetry)?;
    loaded.log_source(NAME);
    let cfg = loaded.config;
    scheduler_needs_broker(&cfg)?;
    overridable::pojo::set_java_zone_offset_seconds(cfg.core.zone_offset_seconds()?);
    let mongo = platform::db::mongo_database(&cfg.mongo).await?;
    let pool = platform::db::mysql_pool(&cfg.database).await?;
    let cache = CacheService::configured(&cfg.redis)?;
    cache.spawn_eviction_listener();
    let registry = if cfg.registry.register || !cfg.registry.zones.is_empty() {
        Some(Registry::new(&cfg.registry, cfg.server.port)?)
    } else {
        None
    };
    let security_upstream = platform::security::security_upstream(&cfg.security, registry.as_ref())?;
    let security = SecurityClient::from_config(&cfg.security, registry.as_ref())?;
    let store = Store::new(mongo.clone(), security, &cache);
    let security_calls = Arc::new(SecurityCalls::new(security_upstream)?);
    let pass = Arc::new(event_scheduler_of(cfg.clone(), store, cache.clone(), security_calls, mongo.clone(), pool.clone()));
    tracing::info!(instance = pass.instance_id(), "core-scheduler instance");
    event_scheduler::describe_metrics();
    tokio::spawn(pass.run_forever());

    let health = Health::new(telemetry.metrics.clone());
    mongo_and_mysql_checks(&health, &mongo, Some(&pool));
    Service { name: NAME.to_string(), server: cfg.server.clone(), telemetry, health, registry, cors: false }
        .run(axum::Router::new())
        .await
}

/// core-scheduler with its sweeps on must have a broker, as core-events must (PLAT-686). With
/// publishing off every tick and one-off would go to `integrations::Dropped`, be counted as
/// raised and left RUNNING, and never reach core-events; refusing to start makes that loud.
/// With `[core.scheduler] enabled = false` the instance raises nothing and may start without one.
pub fn scheduler_needs_broker(cfg: &CoreConfig) -> Result<()> {
    if cfg.core.scheduler.enabled && cfg.mq.amqp_uri().filter(|_| cfg.mq.enabled).is_none() {
        anyhow::bail!(
            "core-scheduler needs a broker while [core.scheduler] is enabled: set [mq] (or MODLIX__MQ__URI), \
             or set [core.scheduler] enabled = false"
        );
    }
    Ok(())
}

/// The EventScheduler core-scheduler runs: definitions read through `store`, raised events
/// published as `[mq]` says, its own outcomes (SKIPPED, a failed raise) in the run log.
pub fn event_scheduler_of(
    cfg: CoreConfig,
    store: Store,
    cache: CacheService,
    security_calls: Arc<SecurityCalls>,
    mongo: mongodb::Database,
    pool: sqlx::MySqlPool,
) -> event_scheduler::EventScheduler {
    let definitions = Arc::new(scheduler::EventDefinitionService::new(store, cache));
    let run_log = Arc::new(event_runs::EventRunService::new(
        Arc::new(event_runs::MySqlEventRunDao::new(pool)),
        definitions.clone(),
        security_calls.clone(),
        cfg.core.event_runs.enabled,
    ));
    let mq = Arc::new(integrations::Mq::from_config(&cfg.mq));
    let settings = cfg.core.scheduler.clone();
    let automation_runs = Arc::new(automation::runtime::MongoRuns::new(mongo.clone()));
    let schedule_store = Arc::new(scheduler::ScheduleStore::new(mongo, settings.clone()));
    let one_offs = Arc::new(scheduler::ScheduledEventService::new(schedule_store.clone(), settings.clone()));
    event_scheduler::EventScheduler::new(definitions, security_calls, mq, schedule_store, one_offs, settings)
        .with_run_log(run_log)
        .with_automation_runs(automation_runs)
}

/// The automation engine over a connected core, its wake-ups on `one_offs`.
fn automation_services_on(exec: &Exec, one_offs: Arc<scheduler::ScheduledEventService>) -> automation::routes::Services {
    let runs = Arc::new(automation::runtime::MongoRuns::new(exec.mongo.clone()));
    let timers = Arc::new(automation::runtime::OneOffTimers(one_offs));
    let engine = Arc::new(automation::engine::Engine {
        automations: Arc::new(automation::runtime::StoreAutomations::new(exec.state.inner().definitions.store().clone(), Some(exec.mongo.clone()))),
        runs: runs.clone(),
        actions: Arc::new(automation::runtime::CoreActions { state: exec.state.clone() }),
        timers: timers.clone(),
        clock: Arc::new(events::now_millis),
    });
    automation::routes::Services { engine, runs, timers, clients: exec.security_calls.clone() }
}

/// [`automation_services_on`] with its own one-off service, for core-exec's run routes.
fn automation_services(exec: &Exec, cfg: &CoreConfig) -> automation::routes::Services {
    let settings = cfg.core.scheduler.clone();
    let schedule_store = Arc::new(scheduler::ScheduleStore::new(exec.mongo.clone(), settings.clone()));
    automation_services_on(exec, Arc::new(scheduler::ScheduledEventService::new(schedule_store, settings)))
}

/// The EventsListener core-events runs, over a connected core.
pub fn events_listener_of(exec: &Exec, cfg: &CoreConfig) -> events::EventsListener {
    let s = exec.state.inner();
    let settings = cfg.core.scheduler.clone();
    let schedule_store = Arc::new(scheduler::ScheduleStore::new(exec.mongo.clone(), settings.clone()));
    let one_offs = Arc::new(scheduler::ScheduledEventService::new(schedule_store.clone(), settings));
    let completion = Arc::new(event_scheduler::RunCompletion::new(schedule_store, one_offs.clone()));
    let engine = automation_services_on(exec, one_offs).engine;
    events::EventsListener::new(Arc::new(events::StoreActions(s.definitions.store().clone())), exec.security_calls.clone())
        .with_executor(events::CALL_CORE_FUNCTION, Arc::new(events::CallCoreFunction { state: exec.state.clone() }))
        .with_executor(events::SEND_EMAIL, Arc::new(events::SendEmailTask { integrations: s.integrations.clone() }))
        .with_completion(completion)
        .with_run_log(s.event_runs.clone())
        .with_automations(engine)
}

/// Starts core-events: consumes the events queues and runs each event's EventAction. Serves
/// only its health routes.
pub async fn run_events() -> Result<()> {
    const NAME: &str = "core-events";
    let loaded = platform::config::load_async::<CoreConfig>(NAME).await?;
    let telemetry = platform::telemetry::init(NAME, &loaded.config.telemetry)?;
    loaded.log_source(NAME);
    let mut cfg = loaded.config;
    // Event tasks (scheduled jobs among them) keep the longer limit unless `[kirun]` sets one.
    cfg.kirun = cfg.kirun.for_events();
    tracing::info!(max_execution_seconds = cfg.kirun.seconds(), max_steps = cfg.kirun.max_steps, "function execution limits");
    let Some(uri) = cfg.mq.amqp_uri().filter(|_| cfg.mq.enabled) else {
        anyhow::bail!("core-events needs a broker: set [mq] (or MODLIX__MQ__URI)");
    };
    let exec = connect(&cfg).await?;
    exec.cache.spawn_eviction_listener();
    let listener = events_listener_of(&exec, &cfg);
    events_queue::describe_metrics();
    // The consumer and every run it starts live on the run pool (kept until the server stops);
    // the server's runtime keeps only the health routes.
    let runs = run_pool::events_pool(&cfg)?;
    let consume = |settings| events_queue::consume_forever(Arc::new(listener), uri, cfg.mq.events_exchange.clone(), settings);
    match &runs {
        Some(pool) => drop(pool.spawn(consume(run_pool::events_settings(&cfg.events, pool.threads())))),
        None => drop(tokio::spawn(consume(cfg.events.clone()))),
    }

    let health = Health::new(telemetry.metrics.clone());
    run_pool::readiness_checks(&health, &cfg).await?;
    Service { name: NAME.to_string(), server: cfg.server.clone(), telemetry, health, registry: exec.registry, cors: false }
        .run(axum::Router::new())
        .await
}

#[cfg(test)]
mod scheduler_broker_tests {
    use super::*;

    fn cfg(scheduler_on: bool, mq_on: bool, uri: Option<&str>) -> CoreConfig {
        let mut cfg = CoreConfig::default();
        cfg.core.scheduler.enabled = scheduler_on;
        cfg.mq.enabled = mq_on;
        cfg.mq.uri = uri.map(str::to_string);
        cfg.mq.host = None;
        cfg
    }

    #[test]
    fn refuses_without_a_broker_while_the_scheduler_is_on() {
        let err = scheduler_needs_broker(&cfg(true, true, None)).unwrap_err().to_string();
        assert!(err.contains("core-scheduler needs a broker"), "{err}");
    }

    #[test]
    fn refuses_with_publishing_off_while_the_scheduler_is_on() {
        assert!(scheduler_needs_broker(&cfg(true, false, Some("amqp://mq:5672/%2F"))).is_err());
    }

    #[test]
    fn a_blank_uri_is_no_broker() {
        assert!(scheduler_needs_broker(&cfg(true, true, Some("  "))).is_err());
    }

    #[test]
    fn starts_with_a_broker() {
        assert!(scheduler_needs_broker(&cfg(true, true, Some("amqp://mq:5672/%2F"))).is_ok());
        let mut by_host = cfg(true, true, None);
        by_host.mq.host = Some("mq".into());
        assert!(scheduler_needs_broker(&by_host).is_ok());
    }

    #[test]
    fn starts_without_a_broker_when_the_scheduler_is_off() {
        assert!(scheduler_needs_broker(&cfg(false, false, None)).is_ok());
    }
}
