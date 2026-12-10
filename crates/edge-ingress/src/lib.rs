//! Edge ingress adapter wrapping `unycfd` / `libcfd` Cloudflare Tunnel streams.
//!
//! Translates incoming `libcfd::origin::http::body::Request` values directly into
//! `http::Request<BoxBody>` for in-memory `tower::Service` dispatch, while
//! extracting and canonicalizing the visitor IP from `CF-Connecting-IP` (with
//! `X-Forwarded-For` fallback) into a [`RealClientIp`] request extension.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use futures_util::TryStreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use libcfd::edge::{EdgeConnector, EdgeOptions, RemoteConfiguration, Transport};
use libcfd::origin::http::body::{Body as CfdBody, Request as CfdRequest, Response as CfdResponse};
use libcfd::origin::{HttpOrigin, HttpResponder, Origin};
use libcfd::tunnel::{NamedTunnel, Tunnel};
use serde::{Deserialize, Serialize};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tokio_util::io::ReaderStream;
use tower::{Service, ServiceExt};

/// Boxed HTTP body used across the `edge-ingress` -> `waf-adapter` -> `origin-adapter` pipeline.
pub type BoxHttpBody = UnsyncBoxBody<Bytes, std::io::Error>;

/// Canonical real visitor IP extracted at the Cloudflare Tunnel ingress boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RealClientIp(pub IpAddr);

/// Whether the client connection arrived over HTTPS (true for Cloudflare Tunnel, false for local HTTP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IsHttps(pub bool);

/// Configuration for the Cloudflare Tunnel (`unycfd` / `libcfd`) edge ingress.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TunnelConfig {
    /// Whether outbound tunnel ingress is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Ephemeral Cloudflare Quick Tunnel (`*.trycloudflare.com`) without credentials.
    #[serde(default)]
    pub quick: bool,
    /// Cloudflare Tunnel token (`--token` / `TUNNEL_TOKEN`).
    pub token: Option<String>,
    /// Path to `cloudflared`-compatible JSON credentials file.
    pub credentials_file: Option<PathBuf>,
    /// Transport protocol (`"auto"`, `"quic"`, or `"h2"`).
    pub protocol: Option<String>,
    /// Optional Cloudflare edge region (e.g. `"us"`).
    pub region: Option<String>,
    /// Optional edge IP version (`"auto"`, `"4"`, `"6"`).
    pub edge_ip_version: Option<String>,
    /// Hostnames served by this node (advertised to Cloudflare Edge).
    #[serde(default)]
    pub hostnames: Vec<String>,
}

fn default_true() -> bool {
    true
}

/// Folds IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into plain `IpAddr::V4`.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Extracts the visitor IP from `CF-Connecting-IP`, falling back to the first
/// valid address in `X-Forwarded-For` for validated tunnel streams.
pub fn extract_real_client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    if let Some(cf_ip) = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return Some(canonicalize_ip(cf_ip));
    }

    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        for part in xff.split(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                return Some(canonicalize_ip(ip));
            }
        }
    }

    None
}

/// Helper to build a [`BoxHttpBody`] from an in-memory [`Bytes`] buffer.
pub fn full_body(bytes: impl Into<Bytes>) -> BoxHttpBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// In-memory `libcfd::origin::HttpOrigin` adapter that feeds tunnel requests
/// directly into a `tower::Service`.
#[derive(Clone)]
pub struct TunnelIngress<S> {
    service: S,
}

impl<S> TunnelIngress<S> {
    /// Creates a new [`TunnelIngress`] wrapping a cloneable `tower::Service`.
    pub fn new(service: S) -> Self {
        Self { service }
    }
}

impl<S> HttpOrigin for TunnelIngress<S>
where
    S: Service<Request<BoxHttpBody>, Response = Response<BoxHttpBody>> + Clone + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
    S::Future: Send + 'static,
{
    fn handle(&self, request: CfdRequest, respond: HttpResponder) {
        let svc = self.service.clone();
        tokio::spawn(async move {
            let real_ip = extract_real_client_ip(&request.headers)
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

            let reader = request.body.compat();
            let stream = ReaderStream::new(reader).map_ok(Frame::data);
            let body: BoxHttpBody = StreamBody::new(stream).boxed_unsync();

            let mut builder = Request::builder()
                .method(request.method)
                .uri(request.uri);

            if let Some(headers) = builder.headers_mut() {
                *headers = request.headers;
            }

            let mut http_req = match builder.body(body) {
                Ok(req) => req,
                Err(err) => {
                    tracing::error!("failed to construct http::Request from tunnel stream: {err}");
                    respond.send(CfdResponse::new(
                        StatusCode::BAD_REQUEST,
                        HeaderMap::new(),
                        CfdBody::from_bytes(b"400 Bad Request\n".to_vec()),
                    ));
                    return;
                }
            };

            http_req.extensions_mut().insert(RealClientIp(real_ip));
            http_req.extensions_mut().insert(IsHttps(true));

            match svc.oneshot(http_req).await {
                Ok(resp) => {
                    let (parts, resp_body) = resp.into_parts();
                    match resp_body.collect().await {
                        Ok(collected) => {
                            let bytes = collected.to_bytes().to_vec();
                            respond.send(CfdResponse::new(
                                parts.status,
                                parts.headers,
                                CfdBody::from_bytes(bytes),
                            ));
                        }
                        Err(err) => {
                            tracing::error!("failed to collect origin response body: {err}");
                            respond.send(CfdResponse::new(
                                StatusCode::BAD_GATEWAY,
                                HeaderMap::new(),
                                CfdBody::from_bytes(b"502 Bad Gateway\n".to_vec()),
                            ));
                        }
                    }
                }
                Err(err) => {
                    tracing::error!("pipeline service error: {err}");
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        HeaderName::from_static("content-type"),
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    );
                    respond.send(CfdResponse::new(
                        StatusCode::BAD_GATEWAY,
                        headers,
                        CfdBody::from_bytes(format!("502 Bad Gateway: {err}\n").into_bytes()),
                    ));
                }
            }
        });
    }
}

/// Builds Cloudflare remote-configuration ingress JSON for the configured hostnames.
fn build_ingress_json(hostnames: &[String]) -> Vec<u8> {
    let mut rules: Vec<serde_json::Value> = hostnames
        .iter()
        .map(|h| {
            serde_json::json!({
                "hostname": h,
                "service": "http://localhost:0"
            })
        })
        .collect();
    rules.push(serde_json::json!({
        "service": "http_status:404"
    }));
    serde_json::json!({ "ingress": rules })
        .to_string()
        .into_bytes()
}

/// Connects to the Cloudflare Edge and runs the tunnel until `shutdown` resolves.
pub async fn run_tunnel<S, F>(config: &TunnelConfig, service: S, shutdown: F) -> Result<()>
where
    S: Service<Request<BoxHttpBody>, Response = Response<BoxHttpBody>> + Clone + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send + Sync + 'static,
    S::Future: Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let tunnel = if config.quick {
        let quick = libcfd::create_quick_tunnel(&Default::default())
            .await
            .map_err(|e| anyhow!("failed to create quick tunnel: {e}"))?;
        tracing::info!(hostname = %quick.hostname, "quick tunnel created");
        println!("Quick tunnel ready: https://{}", quick.hostname);
        Tunnel::quick(quick)
    } else if let Some(ref token) = config.token {
        let named = NamedTunnel::from_token(token)
            .map_err(|e| anyhow!("invalid tunnel token: {e}"))?;
        tracing::info!(
            tunnel_id = %named.tunnel_identifier,
            "loaded named tunnel from token"
        );
        Tunnel::named(named)
    } else if let Some(ref path) = config.credentials_file {
        let named = NamedTunnel::from_credentials_file(path)
            .with_context(|| format!("failed to load tunnel credentials from {}", path.display()))?;
        tracing::info!(
            tunnel_id = %named.tunnel_identifier,
            "loaded named tunnel from credentials file"
        );
        Tunnel::named(named)
    } else {
        return Err(anyhow!(
            "tunnel enabled but neither [tunnel].token nor [tunnel].credentials_file is configured"
        ));
    };

    let transport = match config.protocol.as_deref().unwrap_or("auto") {
        "quic" => Transport::Quic,
        "h2" | "http2" => Transport::H2,
        _ => Transport::Auto,
    };

    let on_remote_cfg = Arc::new(|cfg: RemoteConfiguration| {
        tracing::info!(
            version = cfg.version,
            hostnames = ?cfg.hostnames,
            "Cloudflare edge pushed remote configuration"
        );
    });

    let on_connected = Arc::new(|| {
        tracing::info!("Cloudflare tunnel connection registered with edge");
    });

    let options = EdgeOptions {
        transport,
        region: config.region.clone(),
        edge_ip_version: config.edge_ip_version.clone(),
        configuration_json: build_ingress_json(&config.hostnames),
        on_remote_configuration: Some(on_remote_cfg),
        on_connected: Some(on_connected),
        ..EdgeOptions::default()
    };

    let ingress = TunnelIngress::new(service);
    let origin = Origin::http(ingress);
    let connector = EdgeConnector::new(options);

    connector
        .run(tunnel, origin, shutdown)
        .await
        .map_err(|e| anyhow!("tunnel connector error: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cf_connecting_ip_first() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.42"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.1, 10.0.0.1"));
        assert_eq!(
            extract_real_client_ip(&headers),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)))
        );
    }

    #[test]
    fn falls_back_to_xff_and_canonicalizes_v4_mapped() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("::ffff:198.51.100.7, 10.0.0.2"),
        );
        assert_eq!(
            extract_real_client_ip(&headers),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );
    }
}
