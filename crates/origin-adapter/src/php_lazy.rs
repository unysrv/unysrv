//! Lazy `dlopen` loader for `libphp.so` with `php-cgi` fallback (zero startup cost when unused).

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::BodyExt;
use tokio::io::AsyncWriteExt;
use unysrv_edge_ingress::{BoxHttpBody, full_body};

use crate::config::PhpConfig;

/// Lazily loaded PHP embed runtime (`libphp.so` via `libloading::Library`) or `php-cgi` fallback.
pub struct LazyPhpRuntime {
    config: PhpConfig,
    #[cfg(feature = "php-embed")]
    _library: Option<libloading::Library>,
}

impl LazyPhpRuntime {
    /// Loads `libphp.so` via `dlopen` ONLY when `handler = "php-embed"` is configured.
    ///
    /// If `library_path` is missing on disk and `cgi_binary` is configured, falls back to
    /// `php-cgi` execution so WordPress/PHP sites still run without `libphp.so`.
    pub fn load(config: &PhpConfig) -> Result<Arc<Self>> {
        #[cfg(not(feature = "php-embed"))]
        {
            if config.cgi_binary.is_some() {
                tracing::info!("php-embed feature disabled; using [php].cgi_binary fallback");
                return Ok(Arc::new(Self {
                    config: config.clone(),
                }));
            }
            Err(anyhow!(
                "handler = \"php-embed\" configured, but binary was compiled without `php-embed` feature and no [php].cgi_binary is set"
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

    /// Executes a PHP request against `doc_root` using `php-cgi` (or returns 501 if only `libphp.so`
    /// is loaded without `cgi_binary` configured).
    pub async fn execute(
        &self,
        req: Request<BoxHttpBody>,
        doc_root: &Path,
        script_path: &Path,
        remote_addr: &str,
    ) -> Result<Response<BoxHttpBody>> {
        if let Some(ref cgi_bin) = self.config.cgi_binary {
            let (parts, body) = req.into_parts();
            let body_bytes = body
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();

            let method = parts.method.as_str().to_string();
            let path = parts.uri.path().to_string();
            let query = parts.uri.query().unwrap_or("").to_string();
            let request_uri = parts
                .uri
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| path.clone());
            let host = parts
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("localhost")
                .to_string();
            let content_type = parts
                .headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let cookie = parts
                .headers
                .get(http::header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            let mut cmd = tokio::process::Command::new(cgi_bin);
            cmd.env("REDIRECT_STATUS", "200")
                .env("GATEWAY_INTERFACE", "CGI/1.1")
                .env("SERVER_PROTOCOL", "HTTP/1.1")
                .env("REQUEST_METHOD", &method)
                .env("REQUEST_URI", &request_uri)
                .env("SCRIPT_NAME", &path)
                .env("SCRIPT_FILENAME", script_path)
                .env("DOCUMENT_ROOT", doc_root)
                .env("QUERY_STRING", &query)
                .env("REMOTE_ADDR", remote_addr)
                .env("HTTP_HOST", &host)
                .env("SERVER_NAME", host.split(':').next().unwrap_or("localhost"))
                .env("SERVER_PORT", "443")
                .env("HTTPS", "on")
                .env("CONTENT_LENGTH", body_bytes.len().to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if !content_type.is_empty() {
                cmd.env("CONTENT_TYPE", &content_type);
            }
            if !cookie.is_empty() {
                cmd.env("HTTP_COOKIE", &cookie);
            }

            let mut child = cmd
                .spawn()
                .with_context(|| format!("failed to spawn php-cgi at {}", cgi_bin.display()))?;

            if !body_bytes.is_empty()
                && let Some(mut stdin) = child.stdin.take()
            {
                stdin.write_all(&body_bytes).await?;
            }

            let output = child.wait_with_output().await?;
            if !output.status.success() && output.stdout.is_empty() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                tracing::error!(stderr = %stderr, "php-cgi exited with failure");
                let mut resp = Response::new(full_body(
                    format!("502 Bad Gateway: php-cgi failed: {stderr}\n").into_bytes(),
                ));
                *resp.status_mut() = StatusCode::BAD_GATEWAY;
                return Ok(resp);
            }

            return Ok(parse_cgi_response(&output.stdout));
        }

        let mut resp = Response::new(full_body(
            format!(
                "501 Not Implemented: configure [php].cgi_binary for {} (REMOTE_ADDR={})\n",
                script_path.display(),
                remote_addr
            )
            .into_bytes(),
        ));
        *resp.status_mut() = StatusCode::NOT_IMPLEMENTED;
        Ok(resp)
    }
}

/// Parses CGI stdout (`Status:` + headers + blank line + body) into an `http::Response`.
pub fn parse_cgi_response(raw: &[u8]) -> Response<BoxHttpBody> {
    let (header_bytes, body_bytes) = if let Some(pos) = find_subslice(raw, b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = find_subslice(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (&[][..], raw)
    };

    let mut status = StatusCode::OK;
    let mut headers = HeaderMap::new();

    if !header_bytes.is_empty() {
        let header_str = String::from_utf8_lossy(header_bytes);
        for line in header_str.lines() {
            let line = line.trim_end_matches('\r');
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("status") {
                if let Some(code_str) = value.split_whitespace().next()
                    && let Ok(code) = code_str.parse::<u16>()
                    && let Ok(parsed) = StatusCode::from_u16(code)
                {
                    status = parsed;
                }
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                headers.append(hn, hv);
            }
        }
    }

    let mut resp = Response::new(full_body(Bytes::copy_from_slice(body_bytes)));
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgi_status_and_headers() {
        let raw = b"Status: 302 Found\r\nLocation: /wp-login.php\r\nContent-Type: text/html; charset=UTF-8\r\n\r\nRedirecting";
        let resp = parse_cgi_response(raw);
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(resp.headers().get("location").unwrap(), "/wp-login.php");
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "text/html; charset=UTF-8"
        );
    }
}
