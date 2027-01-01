//! The settings file (`/etc/proxy-config.toml`, readable by root only: it holds the shared secret).
//!
//! ```toml
//! # The private address security-admin reaches this machine on.
//! listen = "10.0.0.10:8120"
//! # The same value as [reverse_proxies] secret of security-admin and security-internal.
//! secret = "..."
//! # The gateway: hosts are proxied to it, and security's host list is read through it.
//! gateway = "10.0.0.20:8080"
//! # The first is nginx's default server. Each also serves its subdomains.
//! default_hosts = ["modlix.com", "sitezump.ai"]
//! ```

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub secret: String,
    pub gateway: String,
    pub default_hosts: Vec<String>,
    pub conf_dir: PathBuf,
    /// The status http answers with to send a visitor to https.
    pub https_redirect: u16,
    /// Apps whose hosts take uploads of up to 2 GB (CXZ-2254).
    pub large_upload_apps: Vec<String>,
    pub test_command: Vec<String>,
    pub reload_command: Vec<String>,
    pub compare_every_seconds: u64,
    /// Cloudflare's published address lists; empty leaves `cloudflare-realip.conf` alone.
    pub cloudflare_ranges: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        let words = |w: &[&str]| w.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        Self {
            listen: String::new(),
            secret: String::new(),
            gateway: String::new(),
            default_hosts: Vec::new(),
            conf_dir: "/etc/nginx/conf.d".into(),
            https_redirect: 308,
            large_upload_apps: words(&["cxzump", "adzumptwo"]),
            test_command: words(&["nginx", "-t"]),
            reload_command: words(&["systemctl", "reload", "nginx"]),
            compare_every_seconds: 600,
            cloudflare_ranges: words(&["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"]),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        // The parser's message quotes the line it stopped at, which may be the secret's.
        let cfg: Self = toml::from_str(&text).map_err(|e| anyhow::anyhow!("{} is not valid: {}", path.display(), e.message()))?;
        cfg.check()?;
        Ok(cfg)
    }

    fn check(&self) -> Result<()> {
        if self.secret.trim().len() < 24 {
            bail!("secret must be at least 24 characters");
        }
        if self.listen.is_empty() || self.gateway.is_empty() || self.default_hosts.is_empty() {
            bail!("listen, gateway and default_hosts are required");
        }
        if self.test_command.is_empty() || self.reload_command.is_empty() {
            bail!("test_command and reload_command cannot be empty");
        }
        if !matches!(self.https_redirect, 301 | 302 | 307 | 308) {
            bail!("https_redirect must be 301, 302, 307 or 308");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "listen = \"127.0.0.1:1\"\nsecret = \"0123456789abcdef01234567\"\ngateway = \"g:8080\"\ndefault_hosts = [\"m.com\"]\n";

    fn parse(text: &str) -> Result<Config> {
        let f = std::env::temp_dir().join(format!("proxy-config-{}-{}.toml", std::process::id(), text.len()));
        std::fs::write(&f, text).unwrap();
        let r = Config::load(&f);
        std::fs::remove_file(&f).unwrap();
        r
    }

    #[test]
    fn defaults_and_refusals() {
        let c = parse(GOOD).unwrap();
        assert_eq!((c.https_redirect, c.compare_every_seconds, c.conf_dir.to_str().unwrap()), (308, 600, "/etc/nginx/conf.d"));
        assert!(parse(&GOOD.replace("0123456789abcdef01234567", "short")).is_err());
        assert!(parse(&GOOD.replace("listen", "listne")).is_err(), "a misspelt key is refused");
        assert!(parse(&format!("{GOOD}https_redirect = 200\n")).is_err());
        assert!(parse(&format!("{GOOD}test_command = []\n")).is_err());
        let broken = parse("secret = \"do-not-show-this-value").err().unwrap().to_string();
        assert!(!broken.contains("do-not-show"), "{broken}");
    }
}
