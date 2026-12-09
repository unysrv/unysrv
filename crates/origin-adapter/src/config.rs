//! Unified configuration schema (`unysrv.toml`) and startup capability audit.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use unysrv_edge_ingress::TunnelConfig;
use serde::{Deserialize, Serialize};
use unysrv_waf_adapter::WafConfig;

/// Top-level `unysrv.toml` configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UnysrvConfig {
    /// Cloudflare Tunnel (`unycfd` / `libcfd`) configuration.
    #[serde(default)]
    pub tunnel: TunnelConfig,
    /// WAF (`prx-waf`) configuration.
    #[serde(default)]
    pub waf: WafConfig,
    /// Embedded PHP (`libphp.so` via `dlopen`) configuration.
    #[serde(default)]
    pub php: PhpConfig,
    /// Optional local plain-HTTP listener (only active with `--features local-listener`).
    #[serde(default)]
    pub local_listener: LocalListenerConfig,
    /// Virtual hosts and route rules.
    #[serde(default)]
    pub vhosts: Vec<VhostConfig>,
}

/// Configuration for optional lazy `libphp.so` loading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhpConfig {
    /// Path to `libphp.so` loaded via `dlopen` only if a route uses `handler = "php-embed"`.
    #[serde(default = "default_php_library_path")]
    pub library_path: PathBuf,
    /// Number of PHP SAPI workers to spawn when active.
    #[serde(default = "default_php_workers")]
    pub workers: usize,
    /// Optional `php-cgi` binary fallback path.
    pub cgi_binary: Option<PathBuf>,
}

fn default_php_library_path() -> PathBuf {
    PathBuf::from("/usr/lib/libphp.so")
}

fn default_php_workers() -> usize {
    4
}

impl Default for PhpConfig {
    fn default() -> Self {
        Self {
            library_path: default_php_library_path(),
            workers: default_php_workers(),
            cgi_binary: None,
        }
    }
}

/// Optional local-only listener (disabled by default; requires `local-listener` feature).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LocalListenerConfig {
    /// Whether to bind a local listener (only honored when `local-listener` feature is enabled).
    #[serde(default)]
    pub enabled: bool,
    /// Bind address (must be loopback, e.g. `127.0.0.1:8080`, or a Unix socket path).
    pub listen: Option<String>,
}

/// Virtual host configuration (`[[vhosts]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VhostConfig {
    pub domain: String,
    pub root: Option<PathBuf>,
    pub waf_profile: Option<String>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
}

/// Route configuration (`[[vhosts.routes]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    pub path: String,
    pub handler: String,
    pub socket: Option<PathBuf>,
    pub wasm_module: Option<PathBuf>,
    pub cache: Option<String>,
    pub waf: Option<bool>,
    #[serde(default)]
    pub websockets: bool,
}

/// Result of auditing `[[vhosts]]` and `[[vhosts.routes]]` for lazy runtime initialization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CapabilityAudit {
    pub needs_waf: bool,
    pub needs_php: bool,
    pub needs_wasm: bool,
    pub needs_cache: bool,
    pub needs_unix_proxy: bool,
}

impl UnysrvConfig {
    /// Loads and parses `unysrv.toml` from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;

        // Populate tunnel hostnames from configured vhosts if not explicitly listed.
        if cfg.tunnel.hostnames.is_empty() {
            cfg.tunnel.hostnames = cfg.vhosts.iter().map(|v| v.domain.clone()).collect();
        }
        Ok(cfg)
    }

    /// Audits configured vhosts/routes so unused subsystems consume zero memory and zero threads.
    pub fn audit_capabilities(&self) -> CapabilityAudit {
        let mut audit = CapabilityAudit::default();

        for vhost in &self.vhosts {
            for route in &vhost.routes {
                if self.waf.enabled && route.waf.unwrap_or(true) {
                    audit.needs_waf = true;
                }
                if route.cache.is_some() {
                    audit.needs_cache = true;
                }
                match route.handler.as_str() {
                    "php-embed" => audit.needs_php = true,
                    "wasm" => audit.needs_wasm = true,
                    "unix-proxy" => audit.needs_unix_proxy = true,
                    _ => {}
                }
            }
        }

        audit
    }

    /// Resolves the matching `(VhostConfig, RouteConfig)` for a `(host, path)` pair.
    ///
    /// Supports exact domain match, `*.example.com` wildcard subdomains, and `"*"` catch-all.
    pub fn match_route(&self, host: &str, path: &str) -> Option<(&VhostConfig, &RouteConfig)> {
        let host_clean = host.split(':').next().unwrap_or("").to_ascii_lowercase();
        let vhost = self.vhosts.iter().find(|v| domain_matches(&v.domain, &host_clean))?;

        let route = vhost
            .routes
            .iter()
            .find(|r| route_matches(&r.path, path))?;

        Some((vhost, route))
    }

    /// Returns `true` if WAF should be bypassed for `(host, path)` (e.g., `waf = false`).
    pub fn should_bypass_waf(&self, host: &str, path: &str) -> bool {
        match self.match_route(host, path) {
            Some((_, route)) => route.waf == Some(false),
            None => false,
        }
    }
}

/// Matches exact hostnames, `*.example.com` wildcard subdomains, or `"*"` catch-all.
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    if pat == "*" {
        return true;
    }
    if let Some(apex) = pat.strip_prefix("*.") {
        let suffix = &pat[1..]; // ".example.com"
        return host.ends_with(suffix) && host != apex;
    }
    pat == host
}

/// Matches exact paths or trailing-wildcard prefixes like `/wp-content/*` or `/*`.
pub fn route_matches(pattern: &str, path: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        path.starts_with(prefix)
    } else {
        path == pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_audit_detects_only_referenced_subsystems() {
        let toml_src = r#"
[waf]
enabled = true

[[vhosts]]
domain = "static.example.com"
root = "/var/www/static"

  [[vhosts.routes]]
  path = "/*"
  handler = "static"
  waf = false
"#;
        let cfg: UnysrvConfig = toml::from_str(toml_src).unwrap();
        let audit = cfg.audit_capabilities();
        assert!(!audit.needs_waf);
        assert!(!audit.needs_php);
        assert!(!audit.needs_wasm);
        assert!(!audit.needs_cache);
    }

    #[test]
    fn capability_audit_enables_php_and_cache_when_referenced() {
        let toml_src = r#"
[waf]
enabled = true

[[vhosts]]
domain = "shop.example.com"
root = "/var/www/wp"

  [[vhosts.routes]]
  path = "/wp-content/*"
  handler = "static"
  waf = false

  [[vhosts.routes]]
  path = "/*"
  handler = "php-embed"
  cache = "wordpress-tags"
"#;
        let cfg: UnysrvConfig = toml::from_str(toml_src).unwrap();
        let audit = cfg.audit_capabilities();
        assert!(audit.needs_waf);
        assert!(audit.needs_php);
        assert!(audit.needs_cache);
        assert!(!audit.needs_wasm);
        assert!(cfg.should_bypass_waf("shop.example.com", "/wp-content/logo.png"));
        assert!(!cfg.should_bypass_waf("shop.example.com", "/index.php"));
    }

    #[test]
    fn wildcard_domain_matching_works_for_quick_tunnels() {
        assert!(domain_matches("*", "random-words.trycloudflare.com"));
        assert!(domain_matches("*.trycloudflare.com", "abc-123.trycloudflare.com"));
        assert!(!domain_matches("*.trycloudflare.com", "trycloudflare.com"));
        assert!(domain_matches("shop.example.com", "shop.example.com"));
    }
}
