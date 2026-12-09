//! Unix Domain Socket reverse proxy (`handler = "unix-proxy"`).

use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result};
use unysrv_edge_ingress::{BoxHttpBody, RealClientIp, full_body};
use http::header::{HeaderName, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;

/// Forwards an HTTP request to a local application listening on a Unix Domain Socket,
/// propagating `X-Real-IP` and `X-Forwarded-For` from [`RealClientIp`].
pub async fn forward_unix_socket(
    socket_path: &Path,
    mut req: Request<BoxHttpBody>,
) -> Result<Response<BoxHttpBody>> {
    let client_ip = req
        .extensions()
        .get::<RealClientIp>()
        .map(|ip| ip.0);

    if let Some(ip) = client_ip {
        inject_forwarded_ip_headers(req.headers_mut(), ip);
    }

    let stream = UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("failed to connect to unix socket {}", socket_path.display()))?;

    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .context("unix-proxy HTTP/1.1 handshake failed")?;

    tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!("unix-proxy connection closed: {err}");
        }
    });

    let resp = sender
        .send_request(req)
        .await
        .context("unix-proxy upstream request failed")?;

    let (parts, body) = resp.into_parts();
    let collected = body
        .collect()
        .await
        .context("failed to read unix-proxy response body")?;
    let out = Response::from_parts(parts, full_body(collected.to_bytes()));
    if out.status() == StatusCode::SWITCHING_PROTOCOLS {
        tracing::debug!("unix-proxy received 101 Switching Protocols");
    }
    Ok(out)
}

fn inject_forwarded_ip_headers(headers: &mut http::HeaderMap, ip: IpAddr) {
    let ip_str = ip.to_string();
    if let Ok(val) = HeaderValue::from_str(&ip_str) {
        headers.insert(HeaderName::from_static("x-real-ip"), val.clone());
        headers
            .entry(HeaderName::from_static("x-forwarded-for"))
            .or_insert(val);
    }
}
