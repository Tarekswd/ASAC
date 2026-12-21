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
//! shortcut: the proxy has no auth; it binds 127.0.0.1 only. shortcut: backup services must serve the same corpus
//! version; a failover during a re-crawl can return answers for the other version (the page then shows garbage
//! for that one search).
//! Logs: startup, reloads and errors only; never a path, body, or address of a request.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use asac_mix_nym::search::{serve, CoverClient, Sent, Table, Tables};
use asac_pir::wire;
use nym_sdk::mixnet::{MixnetClient, MixnetClientBuilder, Recipient, StoragePaths};
use tokio::runtime::{Handle, Runtime};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 4096; // an index batch; a PACKET is 1 KiB, so anything bigger is junk
const FETCH_WAIT: Duration = Duration::from_secs(45); // per service; then fail over
const RELOAD_EVERY: Duration = Duration::from_secs(60);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["service", upstream, dir] => run_service(upstream, dir),
        ["proxy", port, services, upstream, ref rest @ ..] if rest.len() <= 2 => {
            let rate = rest.first().map_or(Ok(2.0), |r| r.parse::<f64>()).map_err(|e| format!("rate: {e}"));
            let upstream = (upstream != "-").then(|| upstream.to_string());
            let cache = rest.get(1).map(std::path::PathBuf::from);
            rate.and_then(|rate| run_proxy(port, services, upstream, rate, cache))
        }
        _ => Err("usage: asac-nym service <upstream host:port> <key dir>\n       \
                  asac-nym proxy <listen port> <service address>[,<backup>...] <upstream host:port | -> [rate=2] [cache dir]"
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
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("bind: {e}"))?;
    println!(
        "asac-nym proxy on http://127.0.0.1:{port}, {rate} packets/s, {} service address(es)",
        cover.service_count()
    );

    let copy: NymCopy = Arc::new(RwLock::new(cache.as_deref().and_then(load_cache)));
    if copy.read().unwrap().is_some() {
        eprintln!("tables loaded from cache");
    }
    rt.spawn(keep_tables(cover.clone(), copy.clone(), cache));
    let stats = cover.sent.clone();
    thread::spawn(move || for tick in 1u64.. {
        thread::sleep(Duration::from_secs(5));
        if stats.dead.load(std::sync::atomic::Ordering::Relaxed) {
            // Exit rather than serve with no stream: a supervisor (the desktop app, systemd) restarts us.
            eprintln!("cover stream stopped; exiting ({stats})");
            std::process::exit(2);
        }
        if tick % 12 == 0 {
            eprintln!("traffic: {stats}"); // counts only
        }
    });

    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        let (cover, handle, up, copy) = (cover.clone(), rt.handle().clone(), upstream.clone(), copy.clone());
        thread::spawn(move || {
            if let Err(e) = handle_conn(conn, &cover, &handle, up.as_deref(), &copy) {
                eprintln!("request failed: {}", e.kind()); // the kind only: no path, body, or address
            }
        });
    }
    Ok(())
}

/// Keep `copy` equal to the service's current tables, downloading both over the mixnet when the version changes.
/// The cached tables, if all three files are there and decode; anything else is treated as no cache.
fn load_cache(dir: &Path) -> Option<(String, Vec<u8>, Vec<u8>)> {
    let read = |f| std::fs::read(dir.join(f)).ok();
    let (v, docs, kw) = (String::from_utf8(read("version")?).ok()?, read("records.bin")?, read("kw.bin")?);
    (wire::decode_records(&docs).is_some() && wire::decode_records(&kw).is_some()).then_some((v, docs, kw))
}

fn save_cache(dir: &Path, (v, docs, kw): &(String, Vec<u8>, Vec<u8>)) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    // version last: a crash mid-save leaves an old version that the next check replaces
    std::fs::write(dir.join("records.bin"), docs)?;
    std::fs::write(dir.join("kw.bin"), kw)?;
    std::fs::write(dir.join("version"), v)
}

async fn keep_tables(cover: Arc<CoverClient>, copy: NymCopy, cache: Option<PathBuf>) {
    let mut failures = 0;
    loop {
        let t0 = std::time::Instant::now();
        // The docs table is small (~30 chunks), so downloading it doubles as the version check.
        let got = match cover.download(Table::Docs).await {
            Some((v, _)) if copy.read().unwrap().as_ref().is_some_and(|c| c.0.as_bytes() == v) => Some(None),
            Some((v, docs)) => cover.download(Table::Keywords).await.filter(|(kv, _)| *kv == v).map(|(_, kw)| {
                Some((String::from_utf8_lossy(&v).into_owned(), docs, kw))
            }),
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
        tokio::time::sleep(Duration::from_secs(600)).await;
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

fn handle_conn(
    mut conn: TcpStream,
    cover: &CoverClient,
    rt: &Handle,
    upstream: Option<&str>,
    copy: &NymCopy,
) -> io::Result<()> {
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

    let table = match req.path.as_str() {
        "/answer" => Some(Table::Docs),
        "/kw/answer" => Some(Table::Keywords),
        _ => None,
    };
    match (req.method.as_str(), table) {
        ("POST", Some(table)) => {
            if req.content_length > MAX_BODY {
                return respond(&mut conn, "413 Payload Too Large", b"");
            }
            let mut body = buf[end..].to_vec();
            while body.len() < req.content_length {
                let n = conn.read(&mut chunk)?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body.truncate(req.content_length);
            // Try each service once; the same batch to a second service reveals nothing new.
            for _ in 0..cover.service_count() {
                if let Some(answer) = rt.block_on(cover.fetch(table, &body, FETCH_WAIT)) {
                    if !answer.is_empty() {
                        return respond(&mut conn, "200 OK", &answer);
                    }
                }
                let i = cover.fail_over();
                eprintln!("no reply from the service; switched to service #{i}");
            }
            respond(&mut conn, "504 Gateway Timeout", b"no reply over the mixnet")
        }
        ("OPTIONS", _) => respond(&mut conn, "204 No Content", b""),
        ("GET", _) if matches!(req.path.as_str(), "/version" | "/records" | "/kw/records") => {
            let served = copy.read().unwrap().as_ref().map(|(v, docs, kw)| match req.path.as_str() {
                "/version" => v.as_bytes().to_vec(),
                "/records" => docs.clone(),
                _ => kw.clone(),
            });
            match (served, upstream) {
                (Some(body), _) => respond(&mut conn, "200 OK", &body),
                (None, Some(up)) => relay(conn, &buf, up),
                (None, None) => respond(&mut conn, "503 Service Unavailable", b"tables still downloading over Nym"),
            }
        }
        _ => match upstream {
            Some(up) => relay(conn, &buf, up),
            None => respond(&mut conn, "404 Not Found", b""),
        },
    }
}

fn respond(conn: &mut TcpStream, status: &str, body: &[u8]) -> io::Result<()> {
    write!(
        conn,
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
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
}

/// Request line + Content-Length of an HTTP head (query string dropped from the path).
fn parse_head(head: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let (method, target) = (parts.next()?.to_string(), parts.next()?);
    let path = target.split('?').next()?.to_string();
    let mut content_length = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok()?;
            }
        }
    }
    Some(Head { method, path, content_length })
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
        let entry = ("0123456789abcdef".to_string(), docs, kw);
        save_cache(&dir, &entry).unwrap();
        assert_eq!(load_cache(&dir), Some(entry));
        std::fs::write(dir.join("kw.bin"), b"junk").unwrap();
        assert_eq!(load_cache(&dir), None);
        std::fs::remove_dir_all(&dir).unwrap();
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
}
