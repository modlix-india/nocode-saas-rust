//! `proxy-config [serve|check] [settings file]`.
//!
//! - `serve` (the default): the service.
//! - `check`: prints how the files in nginx's folder differ from what the service would write, and
//!   changes nothing. Exits 1 when they differ.

use anyhow::{bail, Context, Result};
use proxy_config::config::Config;
use proxy_config::server::{router, App};
use proxy_config::sync::Sync;

const SETTINGS: &str = "/etc/proxy-config.toml";

#[tokio::main]
async fn main() -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();

    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "serve".into());
    let settings = args.next().unwrap_or_else(|| SETTINGS.into());
    let sync = Sync::new(Config::load(settings.as_ref())?)?;
    match command.as_str() {
        "serve" => serve(sync).await,
        "check" => {
            let found = sync.differences().await?;
            for line in &found {
                println!("{line}");
            }
            println!("{} differences", found.len());
            std::process::exit(i32::from(!found.is_empty()));
        }
        other => bail!("unknown command {other}: serve or check"),
    }
}

async fn serve(sync: Sync) -> Result<()> {
    let listen = sync.config().listen.clone();
    if let Err(e) = sync.nginx_check().await {
        tracing::error!(error = format!("{e:#}"), "nginx refuses the files that are there now");
    }
    let listener = tokio::net::TcpListener::bind(&listen).await.with_context(|| format!("listening on {listen}"))?;
    tracing::info!(listen, "ready");
    let app = App::new(sync);
    tokio::spawn(app.clone().compare_forever());
    axum::serve(listener, router(app)).with_graceful_shutdown(stopped()).await?;
    Ok(())
}

async fn stopped() {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(t) => t,
        Err(_) => return std::future::pending().await,
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
