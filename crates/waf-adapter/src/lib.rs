//! Decoupled WAF `tower::Layer` adapter for `prx-waf` (`waf-engine`).
//!
//! Runs `waf-engine`'s inspection pipeline directly on `http::Request<BoxHttpBody>`
//! without pulling in `gateway`, Pingora, inbound TLS/ACME, HTTP/3, or Moka cache.
//! When the `waf` feature is disabled or `[waf] enabled = false`, this layer is a
//! zero-cost pass-through.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::Result;
use bytes::Bytes;
use unysrv_edge_ingress::{BoxHttpBody, full_body};
use http::{Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tower::{Layer, Service};

#[cfg(feature = "waf")]
use unysrv_edge_ingress::RealClientIp;
#[cfg(feature = "waf")]
use http::header::{CONTENT_TYPE, LOCATION};
#[cfg(feature = "waf")]
use http_body_util::BodyExt;
#[cfg(feature = "waf")]
use std::collections::HashMap;
#[cfg(feature = "waf")]
use std::net::{IpAddr, Ipv4Addr};
#[cfg(feature = "waf")]
use waf_common::{HostConfig, RequestCtx, WafAction};
#[cfg(feature = "waf")]
use waf_engine::engine::BodyWindow;
#[cfg(feature = "waf")]
use waf_engine::{WafEngine, WafEngineConfig};
#[cfg(feature = "waf")]
use waf_storage::Database;

/// Default maximum request body bytes buffered for WAF inspection (64 KiB).
pub const DEFAULT_BODY_INSPECT_LIMIT: usize = 64 * 1024;

/// Configuration for the `waf-adapter` layer.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WafConfig {
    /// Whether WAF inspection is enabled globally.
    #[serde(default)]
    pub enabled: bool,
    /// Optional ruleset identifier (e.g. `"owasp-crs"`).
    pub ruleset: Option<String>,
    /// Optional CrowdSec LAPI / AppSec bouncer URL.
    pub crowdsec_bouncer_url: Option<String>,
    /// Optional PostgreSQL connection URL (only used with `--features postgres`).
    pub database_url: Option<String>,
    /// Maximum body bytes inspected by the WAF engine.
    #[serde(default = "default_body_limit")]
    pub body_inspect_limit: usize,
}

fn default_body_limit() -> usize {
    DEFAULT_BODY_INSPECT_LIMIT
}

/// Request extension that marks a request to bypass WAF inspection (e.g. `waf = false` on static routes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WafBypass(pub bool);

/// Opaque handle to an initialized WAF engine (or `None` when disabled).
#[derive(Clone, Default)]
pub struct WafHandle {
    #[cfg(feature = "waf")]
    engine: Option<Arc<WafEngine>>,
    body_inspect_limit: usize,
}

impl WafHandle {
    /// Creates a disabled (zero-cost) WAF handle.
    pub fn disabled() -> Self {
        Self {
            #[cfg(feature = "waf")]
            engine: None,
            body_inspect_limit: DEFAULT_BODY_INSPECT_LIMIT,
        }
    }

    /// Returns `true` if a live `WafEngine` is initialized.
    pub fn is_active(&self) -> bool {
        #[cfg(feature = "waf")]
        {
            self.engine.is_some()
        }
        #[cfg(not(feature = "waf"))]
        {
            false
        }
    }
}

/// Initializes the WAF engine lazily only if `config.enabled` is `true` and
/// at least one active route requires WAF inspection.
pub async fn init_waf_engine(config: &WafConfig, any_route_needs_waf: bool) -> Result<WafHandle> {
    if !config.enabled || !any_route_needs_waf {
        tracing::debug!(
            waf_enabled = config.enabled,
            any_route_needs_waf,
            "WAF engine not initialized (zero-cost bypass)"
        );
        return Ok(WafHandle::disabled());
    }

    #[cfg(not(feature = "waf"))]
    {
        tracing::warn!("WAF enabled in config, but binary was compiled without `waf` feature");
        Ok(WafHandle::disabled())
    }

    #[cfg(feature = "waf")]
    {
        let db = match (&config.database_url, cfg!(feature = "postgres")) {
            (Some(url), true) => Arc::new(Database::connect(url, 8).await?),
            _ => Arc::new(Database::connect_lazy_for_tests()?),
        };

        let engine = WafEngine::new(db, WafEngineConfig::default());
        tracing::info!(
            ruleset = config.ruleset.as_deref().unwrap_or("default"),
            "WAF engine initialized (in-memory tower::Layer)"
        );
        Ok(WafHandle {
            engine: Some(Arc::new(engine)),
            body_inspect_limit: config.body_inspect_limit,
        })
    }
}

/// `tower::Layer` that wraps an inner HTTP service with `prx-waf` inspection.
#[derive(Clone)]
pub struct WafLayer {
    handle: WafHandle,
}

impl WafLayer {
    /// Creates a new [`WafLayer`] from a [`WafHandle`].
    pub fn new(handle: WafHandle) -> Self {
        Self { handle }
    }
}

impl<S> Layer<S> for WafLayer {
    type Service = WafService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        WafService {
            inner,
            handle: self.handle.clone(),
        }
    }
}

/// `tower::Service` applying `prx-waf` inspection ahead of the origin service.
#[derive(Clone)]
pub struct WafService<S> {
    inner: S,
    handle: WafHandle,
}

impl<S> Service<Request<BoxHttpBody>> for WafService<S>
where
    S: Service<Request<BoxHttpBody>, Response = Response<BoxHttpBody>> + Clone + Send + 'static,
    S::Error: Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<BoxHttpBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<BoxHttpBody>) -> Self::Future {
        let bypass = req.extensions().get::<WafBypass>().is_some_and(|b| b.0);
        if bypass || !self.handle.is_active() {
            return Box::pin(self.inner.call(req));
        }

        #[cfg(not(feature = "waf"))]
        {
            Box::pin(self.inner.call(req))
        }

        #[cfg(feature = "waf")]
        {
            let engine = match self.handle.engine.clone() {
                Some(e) => e,
                None => return Box::pin(self.inner.call(req)),
            };
            let _limit = self.handle.body_inspect_limit;
            let mut inner = self.inner.clone();

            Box::pin(async move {
                let (parts, body) = req.into_parts();
                let body_bytes = match body.collect().await {
                    Ok(collected) => collected.to_bytes(),
                    Err(err) => {
                        tracing::warn!("failed to buffer request body for WAF inspection: {err}");
                        Bytes::new()
                    }
                };

                let client_ip = parts
                    .extensions
                    .get::<RealClientIp>()
                    .map(|ip| ip.0)
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

                let host = parts
                    .headers
                    .get(http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .or_else(|| parts.uri.host())
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_string();

                let mut headers_map = HashMap::with_capacity(parts.headers.len());
                for (k, v) in parts.headers.iter() {
                    if let Ok(val) = v.to_str() {
                        headers_map.insert(k.as_str().to_ascii_lowercase(), val.to_string());
                    }
                }

                let preview_len = body_bytes.len().min(_limit);
                let preview = body_bytes.slice(..preview_len);

                let mut ctx = RequestCtx {
                    req_id: uuid::Uuid::new_v4().to_string(),
                    client_ip,
                    client_port: 0,
                    method: parts.method.as_str().to_string(),
                    host,
                    port: 443,
                    path: parts.uri.path().to_string(),
                    query: parts.uri.query().unwrap_or("").to_string(),
                    headers: headers_map,
                    body_preview: preview,
                    content_length: body_bytes.len() as u64,
                    is_tls: true,
                    host_config: Arc::new(HostConfig::default()),
                    geo: None,
                };

                let mut state = engine.new_content_inspection_state();
                let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
                if let Some(resp) = decision_to_response(&decision.action) {
                    return Ok(resp);
                }

                if !body_bytes.is_empty() {
                    let body_decision = engine
                        .inspect_body_window(
                            &mut ctx,
                            &mut state,
                            BodyWindow { offset: 0 },
                        )
                        .await;
                    if let Some(resp) = decision_to_response(&body_decision.action) {
                        return Ok(resp);
                    }
                }

                let rebuilt = Request::from_parts(parts, full_body(body_bytes));
                inner.call(rebuilt).await
            })
        }
    }
}

#[cfg(feature = "waf")]
fn decision_to_response(action: &WafAction) -> Option<Response<BoxHttpBody>> {
    match action {
        WafAction::Allow | WafAction::LogOnly => None,
        WafAction::Block { status, body } => {
            let status_code = StatusCode::from_u16(*status).unwrap_or(StatusCode::FORBIDDEN);
            let payload = body
                .clone()
                .unwrap_or_else(|| format!("{} Blocked by unysrv WAF\n", status_code.as_u16()));
            let mut resp = Response::new(full_body(payload.into_bytes()));
            *resp.status_mut() = status_code;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            Some(resp)
        }
        WafAction::Redirect { url } => {
            let mut resp = Response::new(full_body(Bytes::new()));
            *resp.status_mut() = StatusCode::FOUND;
            if let Ok(val) = http::HeaderValue::from_str(url) {
                resp.headers_mut().insert(LOCATION, val);
            }
            Some(resp)
        }
    }
}
