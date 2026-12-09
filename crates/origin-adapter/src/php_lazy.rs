//! Lazy `dlopen` loader for `libphp.so` (zero startup/memory cost when unused).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use edge_ingress::{BoxHttpBody, full_body};
use http::{Request, Response, StatusCode};

use crate::config::PhpConfig;

/// Lazily loaded PHP embed runtime (`libphp.so` via `libloading::Library`).
pub struct LazyPhpRuntime {
    config: PhpConfig,
    #[cfg(feature = "php-embed")]
    _library: Option<libloading::Library>,
}

impl LazyPhpRuntime {
    /// Loads `libphp.so` via `dlopen` ONLY when `handler = "php-embed"` is configured.
    ///
    /// If `library_path` is missing on disk and `cgi_binary` is configured, logs a
    /// warning and keeps the runtime ready for `php-cgi` fallback.
    pub fn load(config: &PhpConfig) -> Result<Arc<Self>> {
        #[cfg(not(feature = "php-embed"))]
        {
            let _ = config;
            Err(anyhow!(
                "handler = \"php-embed\" configured, but binary was compiled without `php-embed` feature"
            ))
        }

        #[cfg(feature = "php-embed")]
        {
            let library = if config.library_path.exists() {
                // SAFETY: Loading a shared library path explicitly configured by the operator.
                let lib = unsafe { libloading::Library::new(&config.library_path) }.with_context(
                    || {
                        format!(
                            "failed to dlopen libphp from {}",
                            config.library_path.display()
                        )
                    },
                )?;
                tracing::info!(
                    path = %config.library_path.display(),
                    workers = config.workers,
                    "dynamically loaded libphp.so via dlopen"
                );
                Some(lib)
            } else if config.cgi_binary.is_some() {
                tracing::warn!(
                    path = %config.library_path.display(),
                    "libphp.so not found; falling back to php-cgi"
                );
                None
            } else {
                return Err(anyhow!(
                    "libphp.so not found at {} and no [php].cgi_binary fallback configured",
                    config.library_path.display()
                ));
            };

            Ok(Arc::new(Self {
                config: config.clone(),
                _library: library,
            }))
        }
    }

    /// Returns `true` if `libphp.so` is currently loaded in memory via `dlopen`.
    pub fn is_library_loaded(&self) -> bool {
        #[cfg(feature = "php-embed")]
        {
            self._library.is_some()
        }
        #[cfg(not(feature = "php-embed"))]
        {
            false
        }
    }

    /// Executes a PHP request against `doc_root` (invokes `php-cgi` fallback if `libphp.so`
    /// is not loaded or SAPI dispatch is delegated).
    pub async fn execute(
        &self,
        _req: Request<BoxHttpBody>,
        doc_root: &Path,
        script_path: &Path,
        remote_addr: &str,
    ) -> Result<Response<BoxHttpBody>> {
        if let Some(ref cgi_bin) = self.config.cgi_binary {
            let output = tokio::process::Command::new(cgi_bin)
                .env("REDIRECT_STATUS", "200")
                .env("SCRIPT_FILENAME", script_path)
                .env("DOCUMENT_ROOT", doc_root)
                .env("REMOTE_ADDR", remote_addr)
                .output()
                .await
                .with_context(|| format!("failed to execute php-cgi at {}", cgi_bin.display()))?;

            let mut resp = Response::new(full_body(Bytes::from(output.stdout)));
            *resp.status_mut() = if output.status.success() {
                StatusCode::OK
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return Ok(resp);
        }

        let mut resp = Response::new(full_body(
            format!(
                "501 Not Implemented: libphp SAPI execution for {} (REMOTE_ADDR={})\n",
                script_path.display(),
                remote_addr
            )
            .into_bytes(),
        ));
        *resp.status_mut() = StatusCode::NOT_IMPLEMENTED;
        Ok(resp)
    }
}
