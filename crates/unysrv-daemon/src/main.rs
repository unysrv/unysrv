//! `unysrv` — Unified, Secure and Optimized Edge-to-App Server.
//!
//! Single-binary in-memory pipeline:
//!   `edge-ingress` (unycfd/libcfd) -> `waf-adapter` (prx-waf) -> `origin-adapter` (veloserve)

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::Result;
use arc_swap::ArcSwap;
use clap::Parser;
use http::{Request, Response};
use tower::{Layer, Service};
use unysrv_edge_ingress::BoxHttpBody;
use unysrv_origin_adapter::{OriginRuntime, OriginService, UnysrvConfig};
use unysrv_waf_adapter::{WafBypass, WafLayer, WafService, init_waf_engine};

#[derive(Parser, Debug)]
#[command(name = "unysrv", version, about = "Unified, Secure and Optimized Edge-to-App Server")]
struct Cli {
    /// Path to unysrv.toml configuration file
    #[arg(short, long, default_value = "/etc/unysrv/unysrv.toml")]
    config: PathBuf,

    /// Validate configuration and print capability audit, then exit
    #[arg(long)]
    check: bool,

    /// Start an ephemeral Cloudflare Quick Tunnel (*.trycloudflare.com)
    #[arg(long)]
    quick: bool,
}

type InnerPipeline = WafService<OriginService>;

#[derive(Clone)]
struct HotReloadPipeline {
    state: Arc<ArcSwap<(Arc<OriginRuntime>, InnerPipeline)>>,
}

impl HotReloadPipeline {
    async fn build_pipeline(config: UnysrvConfig) -> Result<(Arc<OriginRuntime>, InnerPipeline)> {
        let origin_rt = OriginRuntime::from_config(config.clone())?;
        let waf_handle = init_waf_engine(&config.waf, origin_rt.audit.needs_waf).await?;
        let origin_svc = OriginService::new(origin_rt.clone());
        let pipeline = WafLayer::new(waf_handle).layer(origin_svc);
        Ok((origin_rt, pipeline))
    }
}

impl Service<Request<BoxHttpBody>> for HotReloadPipeline {
    type Response = Response<BoxHttpBody>;
    type Error = anyhow::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut req: Request<BoxHttpBody>) -> Self::Future {
        let guard = self.state.load();
        let (ref origin_rt, ref inner) = **guard;

        let host = req
            .headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| req.uri().host())
            .unwrap_or("");
        let path = req.uri().path();
        if origin_rt.config.should_bypass_waf(host, path) {
            req.extensions_mut().insert(WafBypass(true));
        }

        let mut svc = inner.clone();
        Box::pin(async move { svc.call(req).await })
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(feature = "tunnel")]
    {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .compact()
        .init();

    let cli = Cli::parse();
    let mut config = if cli.config.exists() {
        UnysrvConfig::load(&cli.config)?
    } else {
        tracing::warn!(
            path = %cli.config.display(),
            "config file not found; using empty default configuration"
        );
        UnysrvConfig::default()
    };

    if cli.quick {
        config.tunnel.enabled = true;
        config.tunnel.quick = true;
    }

    let audit = config.audit_capabilities();
    tracing::info!(
        needs_waf = audit.needs_waf,
        needs_php = audit.needs_php,
        needs_wasm = audit.needs_wasm,
        needs_cache = audit.needs_cache,
        needs_unix_proxy = audit.needs_unix_proxy,
        "startup capability audit complete"
    );

    if cli.check {
        println!("Configuration OK: {audit:?}");
        return Ok(());
    }

    let initial = HotReloadPipeline::build_pipeline(config.clone()).await?;
    let state = Arc::new(ArcSwap::from_pointee(initial));
    let pipeline = HotReloadPipeline {
        state: state.clone(),
    };

    // Spawn SIGHUP hot-reload task on Unix.
    #[cfg(unix)]
    {
        let reload_path = cli.config.clone();
        let reload_state = state.clone();
        tokio::spawn(async move {
            let Ok(mut sighup) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            else {
                return;
            };
            while sighup.recv().await.is_some() {
                tracing::info!(path = %reload_path.display(), "SIGHUP received; reloading config");
                match UnysrvConfig::load(&reload_path) {
                    Ok(new_cfg) => match HotReloadPipeline::build_pipeline(new_cfg).await {
                        Ok(new_pipe) => {
                            reload_state.store(Arc::new(new_pipe));
                            tracing::info!("hot-reload applied cleanly");
                        }
                        Err(err) => tracing::error!("hot-reload runtime init failed: {err}"),
                    },
                    Err(err) => tracing::error!("hot-reload config parse failed: {err}"),
                }
            }
        });
    }

    let shutdown = async {
        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT received, shutting down"),
            _ = async {
                #[cfg(unix)]
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
                #[cfg(not(unix))]
                std::future::pending::<()>().await;
            } => tracing::info!("SIGTERM received, shutting down"),
        }
    };

    #[cfg(feature = "tunnel")]
    if config.tunnel.enabled {
        tracing::info!("starting unysrv in Cloudflare Tunnel mode (zero open inbound ports)");
        return unysrv_edge_ingress::run_tunnel(&config.tunnel, pipeline, shutdown).await;
    }

    #[cfg(feature = "local-listener")]
    if config.local_listener.enabled {
        let addr_str = config
            .local_listener
            .listen
            .as_deref()
            .unwrap_or("127.0.0.1:8080");
        let addr: std::net::SocketAddr = addr_str.parse()?;
        if !addr.ip().is_loopback() {
            anyhow::bail!(
                "local-listener address must be loopback (e.g. 127.0.0.1:8080), got {addr}"
            );
        }
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tracing::info!(%addr, "local-listener active (loopback only)");

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(v) => v,
                        Err(err) => {
                            tracing::warn!("local-listener accept error: {err}");
                            continue;
                        }
                    };
                    let svc = pipeline.clone();
                    tokio::spawn(async move {
                        use http_body_util::BodyExt;
                        use hyper::server::conn::http1;
                        use hyper::service::service_fn;
                        use hyper_util::rt::TokioIo;
                        use unysrv_edge_ingress::{IsHttps, RealClientIp};

                        let io = TokioIo::new(stream);
                        let hyper_svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                            let mut pipe = svc.clone();
                            async move {
                                let (parts, body) = req.into_parts();
                                let boxed = body
                                    .map_err(|e| std::io::Error::other(e.to_string()))
                                    .boxed_unsync();
                                let mut mapped = Request::from_parts(parts, boxed);
                                mapped.extensions_mut().insert(RealClientIp(peer.ip()));
                                mapped.extensions_mut().insert(IsHttps(false));
                                pipe.call(mapped).await
                            }
                        });
                        if let Err(err) = http1::Builder::new().serve_connection(io, hyper_svc).await {
                            tracing::debug!("local-listener connection closed: {err}");
                        }
                    });
                }
            }
        }
        return Ok(());
    }

    tracing::info!("tunnel disabled and no local-listener active; waiting for shutdown signal");
    shutdown.await;
    Ok(())
}
