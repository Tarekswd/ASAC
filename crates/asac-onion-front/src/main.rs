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
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::{config::OnionServiceConfigBuilder, handle_rend_requests, HsNickname};

const MAX_CONCURRENT: usize = 64; // shed beyond this rather than spawn unboundedly (DoS guard, as asac-server)
const PROXY_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_CONNS_PER_SEC: f64 = 5.0; // global accept-rate ceiling (an onion exposes no per-client id)

/// One token-bucket step: with `tokens` now in a bucket of size `max` refilling at `refill_per_sec`, and
/// `elapsed` seconds since the last step, return (updated tokens, whether a token was available and consumed).
fn bucket_take(tokens: f64, max: f64, refill_per_sec: f64, elapsed: f64) -> (f64, bool) {
    let t = (tokens + elapsed * refill_per_sec).min(max);
    if t >= 1.0 {
        (t - 1.0, true)
    } else {
        (t, false)
    }
}

/// A global connection-rate limiter. NOT per-client: a Tor onion service exposes no stable client identity
/// (that is the anonymity guarantee), so this caps total new connections/sec. Per-client *cost* is the `pow`
/// feature (proof-of-work); restricting *who* may connect is onion client-auth, for a private service.
struct RateLimiter {
    tokens: f64,
    max: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl RateLimiter {
    fn new(conns_per_sec: f64) -> Self {
        let max = (conns_per_sec * 4.0).max(1.0); // allow a short burst of ~4s worth
        Self { tokens: max, max, refill_per_sec: conns_per_sec, last: Instant::now() }
    }

    fn allow(&mut self) -> bool {
        let elapsed = self.last.elapsed().as_secs_f64();
        self.last = Instant::now();
        let (tokens, ok) = bucket_take(self.tokens, self.max, self.refill_per_sec, elapsed);
        self.tokens = tokens;
        ok
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "usage: {} <nickname> <local_port> [conns_per_sec={DEFAULT_CONNS_PER_SEC}]",
            args.first().map(String::as_str).unwrap_or("asac-onion-front")
        );
        std::process::exit(2);
    }
    let port: u16 = args[2].parse().map_err(|_| anyhow::anyhow!("bad port"))?;
    let conns_per_sec: f64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(DEFAULT_CONNS_PER_SEC);

    eprintln!("bootstrapping Tor...");
    let client = TorClient::create_bootstrapped(TorClientConfig::default()).await?;

    let nick = HsNickname::new(args[1].clone()).map_err(|e| anyhow::anyhow!("invalid nickname: {e}"))?;
    let mut cfg = OnionServiceConfigBuilder::default();
    cfg.nickname(nick);
    #[cfg(feature = "pow")]
    cfg.enable_pow(true); // per-client proof-of-work cost under load (see the `pow` cargo feature)
    let (service, requests) = client
        .launch_onion_service(cfg.build()?)?
        .ok_or_else(|| anyhow::anyhow!("onion service disabled in configuration"))?;
    match service.onion_address() {
        Some(a) => eprintln!("serving 127.0.0.1:{port} at http://{}/ (may take a few minutes to become reachable)", a.display_unredacted()),
        None => eprintln!("serving (onion address not yet available)"),
    }

    let mut streams = Box::pin(handle_rend_requests(requests));
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT));
    let mut rate = RateLimiter::new(conns_per_sec);
    loop {
        tokio::select! {
            maybe = streams.next() => {
                let Some(req) = maybe else { break };
                if !rate.allow() {
                    eprintln!("accept-rate limit ({conns_per_sec}/s) exceeded; shedding a request");
                    continue;
                }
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

    #[test]
    fn bucket_drains_then_refills() {
        // full bucket of 2, no refill: two allowed, third denied
        let (t, a1) = bucket_take(2.0, 2.0, 0.0, 0.0);
        let (t, a2) = bucket_take(t, 2.0, 0.0, 0.0);
        let (t, a3) = bucket_take(t, 2.0, 0.0, 0.0);
        assert!(a1 && a2 && !a3 && t < 1.0);
        // after 1s at 5/s the bucket refilled (capped at max), so it allows again
        let (_t, a4) = bucket_take(t, 2.0, 5.0, 1.0);
        assert!(a4);
    }
}
