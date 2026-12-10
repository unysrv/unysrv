//! Origin application server adapter for `veloserve`.
//!
//! Provides an in-memory `tower::Service` over `veloserve`'s `StaticFileHandler`
//! and `CacheManager`, Unix Domain Socket reverse proxying (`handler = "unix-proxy"`),
//! lazy `dlopen` `libphp.so` loading (`handler = "php-embed"`), and lazy `wasmtime`
//! edge handlers (`handler = "wasm"`).

pub mod config;
pub mod php_lazy;
pub mod unix_proxy;

use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::Result;
use bytes::Bytes;
use unysrv_edge_ingress::{BoxHttpBody, RealClientIp, full_body};
use http::{Request, Response, StatusCode};
use tower::Service;
use veloserve::cache::CacheManager;
use veloserve::config::CacheConfig;
use veloserve::server::StaticFileHandler;

pub use config::{
    CapabilityAudit, LocalListenerConfig, PhpConfig, RouteConfig, UnysrvConfig, VhostConfig,
};
pub use php_lazy::LazyPhpRuntime;

/// Optional lazy `wasmtime` runtime, initialized only if a route uses `handler = "wasm"`.
pub struct LazyWasmRuntime {
    #[cfg(feature = "wasm")]
    _engine: wasmtime::Engine,
}

impl LazyWasmRuntime {
    pub fn init() -> Result<Arc<Self>> {
        #[cfg(not(feature = "wasm"))]
        {
            anyhow::bail!(
                "handler = \"wasm\" configured, but binary was compiled without `wasm` feature"
            );
        }
        #[cfg(feature = "wasm")]
        {
            let engine = wasmtime::Engine::default();
            tracing::info!("initialized lazy wasmtime::Engine");
            Ok(Arc::new(Self { _engine: engine }))
        }
    }
}

/// On-demand initialized origin subsystems.
pub struct OriginRuntime {
    pub config: UnysrvConfig,
    pub audit: CapabilityAudit,
    pub cache: Option<Arc<CacheManager>>,
    pub php: Option<Arc<LazyPhpRuntime>>,
    pub wasm: Option<Arc<LazyWasmRuntime>>,
    static_handler: StaticFileHandler,
}

impl OriginRuntime {
    /// Audits `config` and initializes only the subsystems referenced by active routes.
    pub fn from_config(config: UnysrvConfig) -> Result<Arc<Self>> {
        let audit = config.audit_capabilities();

        let cache = if audit.needs_cache {
            let mut cache_cfg = CacheConfig::default();
            cache_cfg.l2_enabled = false;
            tracing::info!("initialized veloserve CacheManager (on-demand)");
            Some(Arc::new(CacheManager::new(&cache_cfg)))
        } else {
            tracing::debug!("CacheManager not initialized (no route uses cache)");
            None
        };

        let php = if audit.needs_php {
            Some(LazyPhpRuntime::load(&config.php)?)
        } else {
            tracing::debug!("libphp.so not loaded (no route uses handler = \"php-embed\")");
            None
        };

        let wasm = if audit.needs_wasm {
            Some(LazyWasmRuntime::init()?)
        } else {
            tracing::debug!("wasmtime::Engine not initialized (no route uses handler = \"wasm\")");
            None
        };

        Ok(Arc::new(Self {
            config,
            audit,
            cache,
            php,
            wasm,
            static_handler: StaticFileHandler::new(),
        }))
    }

    /// Returns `true` if `libphp.so` is currently `dlopen`ed in memory.
    pub fn is_php_loaded(&self) -> bool {
        self.php.as_ref().is_some_and(|p| p.is_library_loaded())
    }
}

/// In-memory `tower::Service` dispatching requests to `veloserve` static, UDS, PHP, or WASM handlers.
#[derive(Clone)]
pub struct OriginService {
    runtime: Arc<OriginRuntime>,
}

impl OriginService {
    pub fn new(runtime: Arc<OriginRuntime>) -> Self {
        Self { runtime }
    }
}

impl Service<Request<BoxHttpBody>> for OriginService {
    type Response = Response<BoxHttpBody>;
    type Error = anyhow::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<BoxHttpBody>) -> Self::Future {
        let runtime = self.runtime.clone();

        Box::pin(async move {
            let host = req
                .headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .or_else(|| req.uri().host())
                .unwrap_or("")
                .to_string();
            let path = req.uri().path().to_string();

            if path == "/health" || path == "/healthz" {
                let mut resp = Response::new(full_body(Bytes::from_static(b"ok\n")));
                *resp.status_mut() = StatusCode::OK;
                return Ok(resp);
            }

            let Some((vhost, route)) = runtime.config.match_route(&host, &path) else {
                let mut resp = Response::new(full_body(Bytes::from_static(b"404 Not Found\n")));
                *resp.status_mut() = StatusCode::NOT_FOUND;
                return Ok(resp);
            };

            match route.handler.as_str() {
                "static" => {
                    let Some(ref root) = vhost.root else {
                        return status_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "500 Internal Server Error: vhost missing root\n",
                        );
                    };
                    let Some(target) = safe_join(root, &path) else {
                        return status_response(StatusCode::FORBIDDEN, "403 Forbidden\n");
                    };
                    serve_static_file(&runtime.static_handler, &target).await
                }
                "unix-proxy" => {
                    let Some(ref socket) = route.socket else {
                        return status_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "500 Internal Server Error: unix-proxy missing socket\n",
                        );
                    };
                    unix_proxy::forward_unix_socket(socket, req).await
                }
                "php-embed" => {
                    let Some(ref php) = runtime.php else {
                        return status_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "500 Internal Server Error: PHP runtime not initialized\n",
                        );
                    };
                    let root = vhost
                        .root
                        .as_deref()
                        .unwrap_or_else(|| Path::new("/var/www/html"));
                    if let Some(candidate) = safe_join(root, &path)
                        && candidate.is_file()
                        && candidate.extension().is_none_or(|ext| ext != "php")
                    {
                        return serve_static_file(&runtime.static_handler, &candidate).await;
                    }
                    let script = resolve_php_script(root, &path);
                    let remote_addr = req
                        .extensions()
                        .get::<RealClientIp>()
                        .map(|ip| ip.0.to_string())
                        .unwrap_or_else(|| "127.0.0.1".to_string());
                    php.execute(req, root, &script, &remote_addr).await
                }
                "wasm" => {
                    if runtime.wasm.is_none() {
                        return status_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "500 Internal Server Error: WASM runtime not initialized\n",
                        );
                    }
                    status_response(
                        StatusCode::NOT_IMPLEMENTED,
                        "501 Not Implemented: WASM route execution\n",
                    )
                }
                other => status_response(
                    StatusCode::NOT_IMPLEMENTED,
                    format!("501 Not Implemented: unknown handler '{other}'\n"),
                ),
            }
        })
    }
}

async fn serve_static_file(
    handler: &StaticFileHandler,
    target: &Path,
) -> Result<Response<BoxHttpBody>> {
    match handler.serve(target).await {
        Ok(resp) => {
            let (parts, body) = resp.into_parts();
            use http_body_util::BodyExt;
            let bytes = body
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            Ok(Response::from_parts(parts, full_body(bytes)))
        }
        Err(_) => status_response(StatusCode::NOT_FOUND, "404 Not Found\n"),
    }
}

fn status_response(status: StatusCode, msg: impl Into<Bytes>) -> Result<Response<BoxHttpBody>> {
    let mut resp = Response::new(full_body(msg.into()));
    *resp.status_mut() = status;
    Ok(resp)
}

/// Resolves a PHP script under `root`, falling back to `index.php` for clean permalinks.
fn resolve_php_script(root: &Path, url_path: &str) -> PathBuf {
    let trimmed = url_path.trim_start_matches('/');
    let rel = Path::new(trimmed);
    let safe = !rel.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    });
    if safe {
        let candidate = root.join(rel);
        if candidate.is_file() && candidate.extension().is_some_and(|ext| ext == "php") {
            return candidate;
        }
        if candidate.is_dir() {
            let dir_index = candidate.join("index.php");
            if dir_index.is_file() {
                return dir_index;
            }
        }
    }
    root.join("index.php")
}

/// Safely joins a URL path onto `root`, rejecting `..` traversal components.
fn safe_join(root: &Path, url_path: &str) -> Option<PathBuf> {
    let trimmed = url_path.trim_start_matches('/');
    let rel = Path::new(trimmed);
    for comp in rel.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return None;
        }
    }
    let joined = root.join(rel);
    if joined.is_dir() {
        Some(joined.join("index.html"))
    } else {
        Some(joined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_does_not_load_php_when_unused() {
        let toml_src = r#"
[php]
library_path = "/nonexistent/libphp.so"

[[vhosts]]
domain = "app.example.com"

  [[vhosts.routes]]
  path = "/*"
  handler = "unix-proxy"
  socket = "/tmp/test.sock"
"#;
        let cfg: UnysrvConfig = toml::from_str(toml_src).unwrap();
        let rt = OriginRuntime::from_config(cfg).expect("runtime should succeed without libphp.so");
        assert!(!rt.is_php_loaded());
        assert!(rt.cache.is_none());
        assert!(rt.wasm.is_none());
    }
}
