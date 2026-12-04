//! Generic v3 onion-service front (ROADMAP Phase 4): launch an onion service and reverse-proxy every
//! incoming stream to a local TCP port, so a plain localhost HTTP service can be reached over Tor without
//! itself depending on arti.
//!
//!   asac-onion-front <nickname> <local_port>
//!
//! e.g. run `asac-board serve 8077 ./board`, then `asac-onion-front board 8077` and the board is reachable at
//! the printed `.onion`. The onion launch mirrors asac-server (same arti features); concurrency is bounded and
//! each proxied connection has a timeout, as there. The onion only forwards bytes to 127.0.0.1:<port>; it does
//! not inspect them. shortcut: no PoW/auth here (asac-server has the `pow` feature) - add if abused.

use arti_client::{TorClient, TorClientConfig};
use futures::StreamExt;
use safelog::DisplayRedacted;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::{config::OnionServiceConfigBuilder, handle_rend_requests, HsNickname};

const MAX_CONCURRENT: usize = 64; // shed beyond this rather than spawn unboundedly (DoS guard, as asac-server)
const PROXY_TIMEOUT: Duration = Duration::from_secs(60);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: {} <nickname> <local_port>", args.first().map(String::as_str).unwrap_or("asac-onion-front"));
        std::process::exit(2);
    }
    let port: u16 = args[2].parse().map_err(|_| anyhow::anyhow!("bad port"))?;

    eprintln!("bootstrapping Tor...");
    let client = TorClient::create_bootstrapped(TorClientConfig::default()).await?;

    let nick = HsNickname::new(args[1].clone()).map_err(|e| anyhow::anyhow!("invalid nickname: {e}"))?;
    let mut cfg = OnionServiceConfigBuilder::default();
    cfg.nickname(nick);
    let (service, requests) = client
        .launch_onion_service(cfg.build()?)?
        .ok_or_else(|| anyhow::anyhow!("onion service disabled in configuration"))?;
    match service.onion_address() {
        Some(a) => eprintln!("serving 127.0.0.1:{port} at http://{}/ (may take a few minutes to become reachable)", a.display_unredacted()),
        None => eprintln!("serving (onion address not yet available)"),
    }

    let mut streams = Box::pin(handle_rend_requests(requests));
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT));
    loop {
        tokio::select! {
            maybe = streams.next() => {
                let Some(req) = maybe else { break };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    eprintln!("at capacity ({MAX_CONCURRENT} in flight); shedding a request");
                    continue;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    match timeout(PROXY_TIMEOUT, proxy(req, port)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => eprintln!("proxy: {e}"),
                        Err(_) => eprintln!("proxy timed out after {}s", PROXY_TIMEOUT.as_secs()),
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => { eprintln!("shutting down (Ctrl-C)..."); break; }
        }
    }
    drop(service);
    Ok(())
}

/// Accept one onion stream and splice it to 127.0.0.1:port in both directions until either side closes.
async fn proxy(req: tor_hsservice::StreamRequest, port: u16) -> anyhow::Result<()> {
    let onion = req.accept(Connected::new_empty()).await?;
    let mut onion = onion.compat(); // arti DataStream (futures IO) -> tokio IO
    let mut local = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    tokio::io::copy_bidirectional(&mut onion, &mut local).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Offline: the onion config builds without any network (mirrors asac-server's config test).
    #[test]
    fn onion_config_builds_offline() {
        let nick = HsNickname::new("board".to_string()).expect("valid nickname");
        let mut cfg = OnionServiceConfigBuilder::default();
        cfg.nickname(nick);
        assert!(cfg.build().is_ok());
    }
}
