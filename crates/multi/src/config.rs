//! multi's configuration: where security, core, ui and files are.

use platform::config::{RegistryConfig, SecurityConfig, ServerConfig, TelemetryConfig, UpstreamConfig};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MultiConfig {
    pub server: ServerConfig,
    pub telemetry: TelemetryConfig,
    pub registry: RegistryConfig,
    /// Caller identity and the security calls (apps, transports).
    pub security: SecurityConfig,
    pub core: ServiceConfig,
    pub ui: ServiceConfig,
    /// files-manage, for the purge only.
    pub files: ServiceConfig,
    /// Where a `transportDefinitionURL` may point.
    pub definition_url: DefinitionUrlConfig,
}

/// `transportDefinitionURL` targets (XCLIENT-AUDIT M2): only http(s) addresses that resolve to
/// public IPs, fetched without redirects, unless `allow_private_hosts` (a local stack whose
/// sites resolve to 127.0.0.1: `MODLIX__DEFINITION_URL__ALLOW_PRIVATE_HOSTS=true`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DefinitionUrlConfig {
    pub allow_private_hosts: bool,
}

impl Default for MultiConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig { port: 8110, ..Default::default() },
            telemetry: TelemetryConfig::default(),
            registry: RegistryConfig::default(),
            security: SecurityConfig::default(),
            core: ServiceConfig::default(),
            ui: ServiceConfig::default(),
            files: ServiceConfig::default(),
            definition_url: DefinitionUrlConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ServiceConfig {
    /// Base URL(s) or `lighthouse:<APP>`.
    pub upstream: UpstreamConfig,
}
