//! Generic v3 onion-service front (ROADMAP Phase 4): launch an onion service and reverse-proxy every
//! incoming stream to a local TCP port, so a plain localhost HTTP service can be reached over Tor without
//! itself depending on arti.
//!
//!   asac-onion-front <nickname> <local_port> [conns_per_sec] [--auth <clientkeys-dir>]
//!
//! Optional cargo features: `pow` (proof-of-work DoS defense) and `auth` (`--auth <dir>` restricted
//! discovery: only clients whose public keys are in <dir>/*.auth may connect — for a private service).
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

    // Positional args <nickname> <local_port> [conns_per_sec], plus an optional `--auth <dir>` flag
    // (restricted discovery: only clients whose public keys are in <dir>/*.auth can connect).
    let raw: Vec<String> = std::env::args().collect();
    let prog = raw.first().map(String::as_str).unwrap_or("asac-onion-front").to_string();
    if raw.get(1).map(String::as_str) == Some("client-key") {
        let (Some(name), Some(dir)) = (raw.get(2), raw.get(3)) else {
            eprintln!("usage: {prog} client-key <client-name> <clientkeys-dir> [<service>.onion]");
            std::process::exit(2);
        };
        return client_key(name, dir, raw.get(4).map(String::as_str));
    }
    let mut pos: Vec<String> = Vec::new();
    let mut auth_dir: Option<String> = None;
    let mut it = raw.into_iter().skip(1);
    while let Some(a) = it.next() {
        if a == "--auth" {
            auth_dir = it.next();
        } else {
            pos.push(a);
        }
    }
    if pos.len() < 2 {
        eprintln!("usage: {prog} <nickname> <local_port> [conns_per_sec={DEFAULT_CONNS_PER_SEC}] [--auth <clientkeys-dir>]");
        std::process::exit(2);
    }
    let port: u16 = pos[1].parse().map_err(|_| anyhow::anyhow!("bad port"))?;
    let conns_per_sec: f64 = pos.get(2).and_then(|s| s.parse().ok()).unwrap_or(DEFAULT_CONNS_PER_SEC);

    let _ = rustls::crypto::ring::default_provider().install_default();
    eprintln!("bootstrapping Tor...");
    let client = TorClient::create_bootstrapped(TorClientConfig::default()).await?;

    let nick = HsNickname::new(pos[0].clone()).map_err(|e| anyhow::anyhow!("invalid nickname: {e}"))?;
    let mut cfg = OnionServiceConfigBuilder::default();
    cfg.nickname(nick);
    #[cfg(feature = "pow")]
    cfg.enable_pow(true); // per-client proof-of-work cost under load (see the `pow` cargo feature)
    if let Some(dir) = &auth_dir {
        #[cfg(feature = "auth")]
        {
            use tor_config_path::CfgPath;
            use tor_hsservice::config::restricted_discovery::DirectoryKeyProviderBuilder;
            let rd = cfg.restricted_discovery();
            rd.enabled(true);
            let mut dkp = DirectoryKeyProviderBuilder::default();
            // The .auth files hold client PUBLIC keys (not secrets), so trusting the dir's perms is safe here
            // and avoids fs-mistrust rejecting a group/world-readable key dir.
            dkp.path(CfgPath::new_literal(std::path::PathBuf::from(dir))).permissions().dangerously_trust_everyone();
            rd.key_dirs().access().push(dkp);
            eprintln!("restricted discovery ON: only clients with a key in {dir} can connect");
        }
        #[cfg(not(feature = "auth"))]
        {
            // Fail loud: never serve a would-be-private board as a public onion because the feature was off.
            eprintln!("--auth {dir} given but built without the `auth` feature; rebuild with --features auth");
            std::process::exit(2);
        }
    }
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

/// `client-key`: make one restricted-discovery keypair. The PUBLIC half goes to `<dir>/<name>.auth` (what `--auth
/// <dir>` reads); the SECRET half is printed once for the client and never written to the service's directory.
fn client_key(name: &str, dir: &str, onion: Option<&str>) -> anyhow::Result<()> {
    use std::io::Write;
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        anyhow::bail!("client name must be letters, digits, '-' or '_'");
    }
    let mut sk = [0u8; 32];
    getrandom::getrandom(&mut sk).map_err(|e| anyhow::anyhow!("no OS randomness: {e}"))?;
    let (public_line, secret_b32) = auth_key_lines(sk);
    std::fs::create_dir_all(dir)?;
    let path = std::path::Path::new(dir).join(format!("{name}.auth"));
    // create_new: never overwrite an existing client's key (that would silently lock them out).
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    writeln!(f, "{public_line}")?;
    eprintln!("wrote {} (public key; the service reads it with --auth {dir})", path.display());
    eprintln!("give the client this SECRET key over a private channel, then forget it:");
    println!("{secret_b32}");
    if let Some(onion) = onion {
        let host = onion.trim_end_matches('/').trim_start_matches("http://").trim_end_matches(".onion");
        eprintln!("C Tor clients: put this line in <ClientOnionAuthDir>/{name}.auth_private:");
        println!("{host}:descriptor:x25519:{secret_b32}");
    }
    Ok(())
}

/// (`descriptor:x25519:<public>` line for the service, base32 secret for the client) from 32 random bytes.
fn auth_key_lines(mut sk: [u8; 32]) -> (String, String) {
    use tor_llcrypto::pk::curve25519::{PublicKey, StaticSecret};
    // X25519 clamping (RFC 7748). x25519 clamps internally anyway; doing it here makes the exported secret the
    // canonical form other Tor implementations generate.
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    let public = PublicKey::from(&StaticSecret::from(sk));
    let line = tor_hscrypto::pk::HsClientDescEncKey::from(public).to_string();
    (line, data_encoding::BASE32_NOPAD.encode(&sk))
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

    // RFC 7748 section 6.1 X25519 vector (Alice): the .auth line must carry the matching public key, in the
    // format Arti's restricted discovery parses, and the client secret must decode back to the clamped key.
    #[test]
    fn auth_key_matches_rfc7748_and_parses_in_arti() {
        let hex = |s: &str| -> [u8; 32] {
            let v: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
            v.try_into().unwrap()
        };
        let sk = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let pk = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let (line, secret) = auth_key_lines(sk);
        assert_eq!(line, format!("descriptor:x25519:{}", data_encoding::BASE32_NOPAD.encode(&pk)));
        let parsed: tor_hscrypto::pk::HsClientDescEncKey = line.parse().expect("arti parses the .auth line");
        assert_eq!(parsed.as_ref().as_bytes(), &pk);
        let back = data_encoding::BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
        assert_eq!((back[0] & 7, back[31] & 0xc0), (0, 0x40)); // clamped
    }

    #[test]
    fn client_key_refuses_bad_names_and_overwrite() {
        let dir = std::env::temp_dir().join(format!("asac-ck-{}", std::process::id()));
        let d = dir.to_str().unwrap();
        assert!(client_key("../x", d, None).is_err());
        assert!(client_key("alice", d, None).is_ok());
        assert!(client_key("alice", d, None).is_err()); // existing key is never overwritten
        let text = std::fs::read_to_string(dir.join("alice.auth")).unwrap();
        assert!(text.trim().parse::<tor_hscrypto::pk::HsClientDescEncKey>().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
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
