//! P4 in the product: private search over the Nym mixnet under constant cover traffic (STATUS.md item 3).
//!
//!   asac-nym service <upstream host:port> <key dir>
//!     Serves asac-server's own PIR tables over Nym. It downloads `/records` and `/kw/records` from `upstream`
//!     (an `asac-tor-bridge` aimed at the server's onion, or any plain-HTTP copy of those routes), answers every
//!     packet on its reply SURBs, and reloads the tables when `/version` changes (asac-server re-crawls).
//!     Keys live in `key dir`, so the Nym address printed at startup stays the same across restarts.
//!
//!   asac-nym proxy <listen port> <service address>[,<backup address>...] <upstream host:port | -> [rate=2] [cache dir]
//!     The browser's endpoint on 127.0.0.1. Everything it needs goes over Nym on one constant Poisson stream of
//!     `rate` same-size packets/s, real or cover:
//!     - `POST /answer`, `POST /kw/answer`: private PIR fetches; if a service stops replying the proxy moves to
//!       the next address in the list and retries.
//!     - `GET /version`, `/records`, `/kw/records`: served from a copy of the tables downloaded over Nym in
//!       chunks that ride would-be cover ticks (re-checked every 10 minutes). Until that copy is complete these
//!       are relayed to `upstream` (Tor), or answered 503 when `upstream` is `-`.
//!     With `cache dir`, the downloaded tables are kept there and reused at the next start (they are the same
//!     for every user; the secret hint state stays in the page). The version is still re-checked over Nym.
//!     Point the web client's endpoint at http://127.0.0.1:<listen port>.
//!
//!   asac-nym mirror <host:port> <cache dir>
//!     Fill a proxy's table cache from ANY plain-HTTP copy of `/records` and `/kw/records` (a local mirror, a
//!     friend's copy, the Tor bridge). The tables are the same for every user and the corpus version is a hash of
//!     both, so the copy is checked before it is saved; the proxy then re-checks that version over Nym. This skips
//!     the 20-30 minute first download over the mixnet.
//!
//! Callers: only the desktop app's page (`tauri://localhost`, `http(s)://tauri.localhost`) and the origins listed in
//! `ASAC_ALLOWED_ORIGINS` (comma-separated, e.g. `http://127.0.0.1:8100` for a page served locally) may use the
//! proxy from a browser; any other `Origin`, or a `Host` other than this port on 127.0.0.1/localhost (DNS
//! rebinding), gets 403. Without that, any web page could read `/version` (learning the visitor runs ASAC) and
//! time its own requests against the user's queued searches. Non-browser local tools send no `Origin`.
//! Every PIR answer names its corpus version; one that differs from the tables the page built its hints from
//! is never passed on: the proxy tries the next service, and if none matches it drops its copy (`/version`
//! then answers 503 until the new tables arrive) and returns 409, so the page never decodes garbage.
//! Logs: startup, reloads and errors only; never a path, body, or address of a request.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use asac_mix_nym::search::{serve, CoverClient, Sent, Shape, Table, Tables};
use asac_pir::{keyword, wire};
use nym_sdk::mixnet::{MixnetClient, MixnetClientBuilder, Recipient, StoragePaths};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::Notify;

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024; // an index batch: up to MAX_FRAGS fragments of a request (search.rs)
const FETCH_WAIT: Duration = Duration::from_secs(45); // per service; then fail over
const RELOAD_EVERY: Duration = Duration::from_secs(60);
/// Open browser connections served at once; more are dropped (a page cannot exhaust threads).
const MAX_CONNS: usize = 64;
/// Origins of the desktop app's page (Tauri v2: `tauri://localhost`, or `http(s)://tauri.localhost` on Windows).
const APP_ORIGINS: [&str; 3] = ["tauri://localhost", "http://tauri.localhost", "https://tauri.localhost"];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["service", upstream, dir] => run_service(upstream, dir),
        ["mirror", from, dir] => mirror(from, Path::new(dir)),
        ["proxy", port, services, upstream, ref rest @ ..] if rest.len() <= 2 => {
            let rate = rest.first().map_or(Ok(2.0), |r| r.parse::<f64>()).map_err(|e| format!("rate: {e}"));
            let upstream = (upstream != "-").then(|| upstream.to_string());
            let cache = rest.get(1).map(std::path::PathBuf::from);
            rate.and_then(|rate| run_proxy(port, services, upstream, rate, cache))
        }
        _ => Err("usage: asac-nym service <upstream host:port> <key dir>\n       \
                  asac-nym proxy <listen port> <service address>[,<backup>...] <upstream host:port | -> [rate=2] [cache dir]\n       \
                  asac-nym mirror <host:port> <cache dir>"
            .into()),
    };
    if let Err(e) = r {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------------------------------- service

fn run_service(upstream: &str, dir: &str) -> Result<(), String> {
    let (mut version, tables) = load(upstream)?;
    let tables = Arc::new(RwLock::new(tables));
    let rt = Runtime::new().map_err(|e| e.to_string())?;
    let client = rt.block_on(async {
        let paths = StoragePaths::new_from_dir(dir).map_err(|e| e.to_string())?;
        let builder = MixnetClientBuilder::new_with_default_storage(paths).await.map_err(|e| e.to_string())?;
        builder.build().map_err(|e| e.to_string())?.connect_to_mixnet().await.map_err(|e| e.to_string())
    })?;
    println!("asac-nym service at {}", client.nym_address());

    let t = tables.clone();
    let up = upstream.to_string();
    thread::spawn(move || loop {
        thread::sleep(RELOAD_EVERY);
        match http_get(&up, "/version") {
            Ok(v) if v != version => match load(&up) {
                Ok((v, fresh)) => {
                    *t.write().unwrap() = fresh;
                    version = v;
                    eprintln!("tables reloaded (new corpus version)");
                }
                Err(e) => eprintln!("reload failed: {e}"),
            },
            Ok(_) => {}
            Err(e) => eprintln!("version check failed: {e}"),
        }
    });

    let stats: Arc<Sent> = Arc::default();
    rt.block_on(serve(client, tables, stats.clone()));
    Err(format!("mixnet stream ended ({stats})"))
}

/// Download the corpus version and both tables. The version is read first: if a re-crawl lands in between, the
/// next check sees a newer version and loads again.
fn load(upstream: &str) -> Result<(Vec<u8>, Tables), String> {
    let version = http_get(upstream, "/version")?;
    let table = |path| {
        http_get(upstream, path).and_then(|b| wire::decode_records(&b).ok_or(format!("{path}: bad records")))
    };
    let (docs, kw) = (table("/records")?, table("/kw/records")?);
    Ok((version, Tables::from_tables(&docs, &kw)))
}

/// Plain HTTP/1.0 GET of `path` from `host:port`; the body of a 200 response.
fn http_get(upstream: &str, path: &str) -> Result<Vec<u8>, String> {
    let fail = |e: io::Error| format!("GET {path}: {e}");
    let mut s = TcpStream::connect(upstream).map_err(fail)?;
    s.set_read_timeout(Some(Duration::from_secs(300))).map_err(fail)?;
    write!(s, "GET {path} HTTP/1.0\r\nHost: {upstream}\r\nConnection: close\r\n\r\n").map_err(fail)?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).map_err(fail)?;
    let end = find(&buf, b"\r\n\r\n").ok_or(format!("GET {path}: no response head"))?;
    if !buf.starts_with(b"HTTP/1.1 200") && !buf.starts_with(b"HTTP/1.0 200") {
        return Err(format!("GET {path}: {}", String::from_utf8_lossy(&buf[..end.min(64)])));
    }
    Ok(buf[end + 4..].to_vec())
}

// ------------------------------------------------------------------------------------------------------ proxy

/// Tables downloaded over Nym: `(version, wire docs, wire kw)`.
type NymCopy = Arc<RwLock<Option<(String, Vec<u8>, Vec<u8>)>>>;

fn run_proxy(port: &str, services: &str, upstream: Option<String>, rate: f64, cache: Option<PathBuf>) -> Result<(), String> {
    // Started by the desktop app (`ASAC_EXIT_WITH_PARENT=1`, stdin a pipe from it): exit when that pipe closes, so
    // a killed or crashed app never leaves cover traffic running. Opt-in: a service manager may give stdin /dev/null.
    let pipe = std::env::var_os("ASAC_PIPE").is_some();
    if std::env::var_os("ASAC_EXIT_WITH_PARENT").is_some() && !pipe {
        thread::spawn(|| {
            let _ = io::copy(&mut io::stdin(), &mut io::sink());
            eprintln!("parent app gone; exiting");
            std::process::exit(0);
        });
    }
    let services: Vec<Recipient> = services
        .split(',')
        .map(|a| a.trim().parse().map_err(|e| format!("bad service address: {e}")))
        .collect::<Result<_, _>>()?;
    let port: u16 = port.parse().map_err(|e| format!("port: {e}"))?;
    if !(rate > 0.0 && rate.is_finite()) {
        return Err("rate must be > 0".into());
    }
    let rt = Runtime::new().map_err(|e| e.to_string())?;
    let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let cover = Arc::new(rt.block_on(async {
        let client = connect_retry().await?;
        Ok::<_, String>(CoverClient::start(client, services, rate, seed))
    })?);
    // Pipe mode opens no socket at all; startup lines go to stderr so stdout carries only answers.
    let listener = if pipe { None } else { Some(TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("bind: {e}"))?) };
    eprintln!(
        "asac-nym proxy on {}, {rate} packets/s, {} service address(es)",
        if pipe { "the app's pipe (no socket)".to_string() } else { format!("http://127.0.0.1:{port}") },
        cover.service_count()
    );

    let copy: NymCopy = Arc::new(RwLock::new(cache.as_deref().and_then(load_cache)));
    if let Some((_, docs, kw)) = copy.read().unwrap().as_ref() {
        eprintln!("tables loaded from cache");
        shape_from(&cover, docs, kw);
    }
    let wake = Arc::new(Notify::new());
    rt.spawn(keep_tables(cover.clone(), copy.clone(), cache, wake.clone()));
    let allowed: Arc<Vec<String>> = Arc::new(
        APP_ORIGINS
            .iter()
            .map(|o| o.to_string())
            .chain(std::env::var("ASAC_ALLOWED_ORIGINS").unwrap_or_default().split(',').map(|o| o.trim().to_string()))
            .filter(|o| !o.is_empty())
            .collect(),
    );
    let active = Arc::new(AtomicUsize::new(0));
    let (stats, watch) = (cover.sent.clone(), cover.clone());
    thread::spawn(move || for tick in 1u64.. {
        thread::sleep(Duration::from_secs(5));
        if stats.dead.load(std::sync::atomic::Ordering::Relaxed) {
            // Exit rather than serve with no stream: a supervisor (the desktop app, systemd) restarts us.
            eprintln!("cover stream stopped; exiting ({stats})");
            std::process::exit(2);
        }
        if watch.stalled() {
            // Sends still succeed but no reply has come back for a whole probe window: a fresh connection (new
            // gateway) usually fixes it, and the supervisor restarts us.
            eprintln!("no probe replies for a whole window; exiting to reconnect ({stats})");
            std::process::exit(3);
        }
        if tick % 12 == 0 {
            eprintln!("traffic: {stats}"); // counts only
        }
    });

    let Some(listener) = listener else { serve_pipe(cover, rt.handle().clone(), copy, wake) };
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
            active.fetch_sub(1, Ordering::SeqCst);
            continue; // dropped: too many open connections
        }
        let (cover, handle, up, copy) = (cover.clone(), rt.handle().clone(), upstream.clone(), copy.clone());
        let (wake, allowed, active) = (wake.clone(), allowed.clone(), active.clone());
        thread::spawn(move || {
            let ctx = Ctx { cover: &cover, rt: &handle, upstream: up.as_deref(), copy: &copy, wake: &wake, allowed: &allowed };
            if let Err(e) = handle_conn(conn, &ctx) {
                eprintln!("request failed: {}", e.kind()); // the kind only: no path, body, or address
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// Turn on PIR cover traffic (every tick a real or fake request, in a fixed search-shaped cycle) for these tables.
fn shape_from(cover: &CoverClient, docs: &[u8], kw: &[u8]) {
    let n = |b: &[u8]| -> Option<usize> { Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize) };
    if let Some(shape) = n(docs).zip(n(kw)).and_then(|(d, k)| Shape::from_counts(d, k)) {
        cover.set_shape(shape);
    }
}

/// The cached tables, if all three files are there, decode, and hash to the stored version (so a cache filled
/// from any mirror, or damaged on disk, is never served as something it is not). Anything else is no cache.
fn load_cache(dir: &Path) -> Option<(String, Vec<u8>, Vec<u8>)> {
    let read = |f| std::fs::read(dir.join(f)).ok();
    let (v, docs, kw) = (String::from_utf8(read("version")?).ok()?, read("records.bin")?, read("kw.bin")?);
    (version_of(&docs, &kw)? == v).then_some((v, docs, kw))
}

/// The corpus version two encoded tables hash to (`keyword::corpus_version`), or `None` if either does not decode.
fn version_of(docs: &[u8], kw: &[u8]) -> Option<String> {
    Some(keyword::corpus_version(&wire::decode_records(docs)?, &wire::decode_records(kw)?))
}

/// `mirror`: download both tables from `from` over plain HTTP, check they hash to a version, save them as a cache.
fn mirror(from: &str, dir: &Path) -> Result<(), String> {
    let (docs, kw) = (http_get(from, "/records")?, http_get(from, "/kw/records")?);
    let v = version_of(&docs, &kw).ok_or("the mirror's tables do not decode")?;
    save_cache(dir, &(v.clone(), docs, kw)).map_err(|e| format!("save: {e}"))?;
    println!("cached tables for corpus version {v}; the proxy re-checks this version over Nym at start");
    Ok(())
}

fn save_cache(dir: &Path, (v, docs, kw): &(String, Vec<u8>, Vec<u8>)) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    // version last: a crash mid-save leaves an old version that the next check replaces
    std::fs::write(dir.join("records.bin"), docs)?;
    std::fs::write(dir.join("kw.bin"), kw)?;
    std::fs::write(dir.join("version"), v)
}

async fn keep_tables(cover: Arc<CoverClient>, copy: NymCopy, cache: Option<PathBuf>, wake: Arc<Notify>) {
    let mut failures = 0;
    loop {
        let t0 = std::time::Instant::now();
        // The docs table is small (~30 chunks), so downloading it doubles as the version check.
        let got = match cover.download(Table::Docs).await {
            Some((v, _)) if copy.read().unwrap().as_ref().is_some_and(|c| c.0.as_bytes() == v) => Some(None),
            // The tables must hash to the version the service claims (the same check as a mirror's copy).
            Some((v, docs)) => cover
                .download(Table::Keywords)
                .await
                .filter(|(kv, kw)| *kv == v && version_of(&docs, kw).is_some_and(|h| h.as_bytes() == v))
                .map(|(_, kw)| Some((String::from_utf8_lossy(&v).into_owned(), docs, kw))),
            None => None,
        };
        match got {
            Some(Some(fresh)) => {
                eprintln!(
                    "tables downloaded over Nym ({} + {} bytes, {:.0}s)",
                    fresh.1.len(),
                    fresh.2.len(),
                    t0.elapsed().as_secs_f64()
                );
                if let Some(dir) = &cache {
                    if let Err(e) = save_cache(dir, &fresh) {
                        eprintln!("could not save the table cache: {}", e.kind());
                    }
                }
                shape_from(&cover, &fresh.1, &fresh.2);
                *copy.write().unwrap() = Some(fresh);
                failures = 0;
            }
            Some(None) => failures = 0, // unchanged
            None => {
                failures += 1;
                if failures >= 2 {
                    let i = cover.fail_over();
                    eprintln!("table download failed twice; switched to service #{i}");
                    failures = 0;
                }
                continue;
            }
        }
        // Re-check every 10 minutes, or at once when a fetch saw a newer corpus version.
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(600)) => {}
            _ = wake.notified() => {}
        }
    }
}

async fn connect_retry() -> Result<MixnetClient, String> {
    let mut last = String::new();
    for _ in 0..3 {
        match MixnetClient::connect_new().await {
            Ok(c) => return Ok(c),
            Err(e) => last = e.to_string(),
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    Err(format!("could not connect to Nym after 3 attempts: {last}"))
}

struct Ctx<'a> {
    cover: &'a CoverClient,
    rt: &'a Handle,
    upstream: Option<&'a str>,
    copy: &'a NymCopy,
    wake: &'a Notify,
    allowed: &'a [String],
}

/// Who may call: `Ok(Some(origin))` for an allowed browser page (echo it in CORS), `Ok(None)` for a local tool
/// (no `Origin`), `Err` for any other web page or a `Host` that is not 127.0.0.1/localhost (DNS rebinding).
fn caller(req: &Head, allowed: &[String]) -> Result<Option<String>, ()> {
    if let Some(h) = &req.host {
        let name = h.rsplit_once(':').map_or(h.as_str(), |(n, _)| n);
        if name != "127.0.0.1" && name != "localhost" {
            return Err(());
        }
    }
    match &req.origin {
        None => Ok(None),
        Some(o) if allowed.iter().any(|a| a == o) => Ok(Some(o.clone())),
        Some(_) => Err(()),
    }
}

fn handle_conn(mut conn: TcpStream, ctx: &Ctx) -> io::Result<()> {
    let Ctx { upstream, allowed, .. } = *ctx;
    conn.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
        let n = conn.read(&mut chunk)?;
        if n == 0 || buf.len() > MAX_HEAD {
            return Err(io::ErrorKind::InvalidData.into());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let Some(req) = parse_head(&buf[..end]) else { return Err(io::ErrorKind::InvalidData.into()) };
    let Ok(cors) = caller(&req, allowed) else {
        return respond(&mut conn, None, "403 Forbidden", b"");
    };
    let cors = cors.as_deref();

    if req.method == "POST" && req.content_length > MAX_BODY {
        return respond(&mut conn, cors, "413 Payload Too Large", b"");
    }
    let mut body = buf[end..].to_vec();
    while req.method == "POST" && body.len() < req.content_length {
        let n = conn.read(&mut chunk)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(req.content_length);
    match dispatch(ctx, &req.method, &req.path, &body) {
        Some((status, out)) => respond(&mut conn, cors, status, &out),
        None => match upstream {
            Some(up) => relay(conn, &buf, up),
            None => respond(&mut conn, cors, "404 Not Found", b""),
        },
    }
}

/// Answer one request, whatever carried it (HTTP or the desktop app's pipe). `None`: not ours; relay it to the
/// upstream if there is one.
fn dispatch(ctx: &Ctx, method: &str, path: &str, body: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    let Ctx { cover, rt, upstream, copy, wake, .. } = *ctx;
    let table = match path {
        "/answer" => Some(Table::Docs),
        "/kw/answer" => Some(Table::Keywords),
        _ => None,
    };
    match (method, table) {
        ("POST", Some(table)) => {
            if body.len() > MAX_BODY {
                return Some(("413 Payload Too Large", Vec::new()));
            }
            // Try each service once; the same batch to a second service reveals nothing new. An answer computed on
            // a different corpus than the page's hints (the service re-crawled) would decode to garbage: skip it.
            let ours = copy.read().unwrap().as_ref().map(|c| c.0.clone());
            let mut other_version = false;
            for _ in 0..cover.service_count() {
                if let Some((v, answer)) = rt.block_on(cover.fetch(table, body, FETCH_WAIT)) {
                    if ours.as_ref().is_none_or(|o| o.as_bytes() == v) {
                        return Some(("200 OK", answer));
                    }
                    other_version = true;
                }
                let i = cover.fail_over();
                eprintln!("no usable reply from the service; switched to service #{i}");
            }
            if other_version {
                *copy.write().unwrap() = None; // /version now answers 503 (or relays) until the new tables arrive
                wake.notify_one();
                eprintln!("services moved to a new corpus version; downloading the new tables");
                return Some(("409 Conflict", b"corpus changed; tables are updating over Nym".to_vec()));
            }
            Some(("504 Gateway Timeout", b"no reply over the mixnet".to_vec()))
        }
        ("OPTIONS", _) => Some(("204 No Content", Vec::new())),
        ("GET", _) if path == "/health" => Some(("200 OK", cover.health().into_bytes())),
        ("GET", _) if matches!(path, "/version" | "/records" | "/kw/records") => {
            let served = copy.read().unwrap().as_ref().map(|(v, docs, kw)| match path {
                "/version" => v.as_bytes().to_vec(),
                "/records" => docs.clone(),
                _ => kw.clone(),
            });
            match (served, upstream) {
                (Some(body), _) => Some(("200 OK", body)),
                (None, Some(_)) => None, // relay until our Nym copy is complete
                (None, None) => Some(("503 Service Unavailable", b"tables still downloading over Nym".to_vec())),
            }
        }
        _ => None,
    }
}

/// Pipe mode (`ASAC_PIPE=1`, the desktop app): requests come as lines `<id> <METHOD> <path> <hex body>` on stdin and
/// answers go out as `@@ASAC <id> <status code> <hex body>` lines on stdout (other stdout lines are ignored by the
/// app). No socket is opened, so nothing local can be captured on the loopback interface. stdin closing (the app
/// exited or was killed) ends the proxy.
fn serve_pipe(cover: Arc<CoverClient>, rt: Handle, copy: NymCopy, wake: Arc<Notify>) -> ! {
    let out = Arc::new(std::sync::Mutex::new(()));
    for line in io::stdin().lines() {
        let Ok(line) = line else { break };
        let mut f = line.splitn(4, ' ');
        let (Some(id), Some(method), Some(path)) = (f.next(), f.next(), f.next()) else { continue };
        let Some(body) = unhex(f.next().unwrap_or("")) else { continue };
        let (id, method, path) = (id.to_string(), method.to_string(), path.to_string());
        let (cover, rt, copy, wake, out) = (cover.clone(), rt.clone(), copy.clone(), wake.clone(), out.clone());
        thread::spawn(move || {
            let ctx = Ctx { cover: &cover, rt: &rt, upstream: None, copy: &copy, wake: &wake, allowed: &[] };
            let (status, body) = dispatch(&ctx, &method, &path, &body).unwrap_or(("404 Not Found", Vec::new()));
            let code = status.split(' ').next().unwrap_or("500");
            let _g = out.lock().unwrap();
            let mut so = io::stdout().lock();
            let _ = writeln!(so, "@@ASAC {id} {code} {}", hex(&body)).and_then(|_| so.flush());
        });
    }
    eprintln!("parent app gone; exiting");
    std::process::exit(0)
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    b.iter().flat_map(|x| [H[(x >> 4) as usize] as char, H[(x & 15) as usize] as char]).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let d = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
    s.chunks(2).map(|p| Some(d(p[0])? << 4 | d(p[1])?)).collect()
}

/// `cors`: the caller's allowed origin, echoed so only that page can read the reply (never `*`).
fn respond(conn: &mut TcpStream, cors: Option<&str>, status: &str, body: &[u8]) -> io::Result<()> {
    let cors = cors.map_or(String::new(), |o| {
        format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n")
    });
    write!(
        conn,
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{cors}\
         Connection: close\r\n\r\n",
        body.len()
    )?;
    conn.write_all(body)
}

/// Pass the connection through to `upstream` unchanged (bytes already read go first).
fn relay(mut conn: TcpStream, already: &[u8], upstream: &str) -> io::Result<()> {
    conn.set_read_timeout(None)?;
    let mut up = TcpStream::connect(upstream)?;
    up.write_all(already)?;
    let (mut c2, mut u2) = (conn.try_clone()?, up.try_clone()?);
    let t = thread::spawn(move || {
        let _ = io::copy(&mut c2, &mut u2);
        let _ = u2.shutdown(Shutdown::Write);
    });
    io::copy(&mut up, &mut conn)?;
    let _ = conn.shutdown(Shutdown::Both);
    let _ = t.join();
    Ok(())
}

struct Head {
    method: String,
    path: String,
    content_length: usize,
    origin: Option<String>,
    host: Option<String>,
}

/// Request line + Content-Length of an HTTP head (query string dropped from the path).
fn parse_head(head: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let (method, target) = (parts.next()?.to_string(), parts.next()?);
    let path = target.split('?').next()?.to_string();
    let (mut content_length, mut origin, mut host) = (0, None, None);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok()?;
            } else if k.eq_ignore_ascii_case("origin") {
                origin = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("host") {
                host = Some(v.trim().to_ascii_lowercase());
            }
        }
    }
    Some(Head { method, path, content_length, origin, host })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_cache_round_trips_and_rejects_junk() {
        let dir = std::env::temp_dir().join(format!("asac-nym-cache-test-{}", std::process::id()));
        let docs = wire::encode_records(&[b"a".to_vec(), b"bc".to_vec()]);
        let kw = wire::encode_records(&[b"k".to_vec()]);
        let entry = (version_of(&docs, &kw).unwrap(), docs.clone(), kw.clone());
        save_cache(&dir, &entry).unwrap();
        assert_eq!(load_cache(&dir), Some(entry));
        save_cache(&dir, &("0123456789abcdef".to_string(), docs, kw)).unwrap();
        assert_eq!(load_cache(&dir), None, "tables that do not hash to the stored version are refused");
        std::fs::write(dir.join("kw.bin"), b"junk").unwrap();
        assert_eq!(load_cache(&dir), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pipe_body_hex_round_trips() {
        let b: Vec<u8> = (0..=255).collect();
        assert_eq!(unhex(&hex(&b)).unwrap(), b);
        assert!(unhex("abc").is_none() && unhex("zz").is_none());
        assert_eq!(unhex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn parses_request_line_and_length() {
        let h = parse_head(b"POST /kw/answer?x=1 HTTP/1.1\r\nHost: a\r\ncontent-length: 12\r\n\r\n").unwrap();
        assert_eq!((h.method.as_str(), h.path.as_str(), h.content_length), ("POST", "/kw/answer", 12));
        let g = parse_head(b"GET /records HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((g.method.as_str(), g.path.as_str(), g.content_length), ("GET", "/records", 0));
        assert!(parse_head(b"POST /answer HTTP/1.1\r\nContent-Length: nope\r\n\r\n").is_none());
        assert!(parse_head(b"\xff\xfe").is_none());
    }

    #[test]
    fn only_the_app_and_listed_pages_may_call_the_proxy() {
        let allowed: Vec<String> = APP_ORIGINS.iter().map(|o| o.to_string()).chain(["http://127.0.0.1:8100".into()]).collect();
        let who = |head: &str| caller(&parse_head(head.as_bytes()).unwrap(), &allowed);
        assert_eq!(who("GET /version HTTP/1.1\r\nHost: 127.0.0.1:8099\r\n\r\n"), Ok(None), "local tool");
        assert_eq!(
            who("GET /version HTTP/1.1\r\nHost: 127.0.0.1:8099\r\nOrigin: http://tauri.localhost\r\n\r\n"),
            Ok(Some("http://tauri.localhost".into()))
        );
        assert!(who("GET /version HTTP/1.1\r\nHost: localhost:8099\r\nOrigin: http://127.0.0.1:8100\r\n\r\n").is_ok());
        assert!(who("GET /version HTTP/1.1\r\nHost: 127.0.0.1:8099\r\nOrigin: https://ads.example\r\n\r\n").is_err(), "other site");
        assert!(who("GET /version HTTP/1.1\r\nHost: 127.0.0.1:8099\r\nOrigin: null\r\n\r\n").is_err(), "sandboxed frame");
        assert!(who("GET /version HTTP/1.1\r\nHost: evil.example:8099\r\n\r\n").is_err(), "DNS rebinding");
    }
}
