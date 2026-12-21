//! P4 in the product: private search over the Nym mixnet under constant cover traffic (STATUS.md item 3).
//!
//!   asac-nym service <upstream host:port> <key dir>
//!     Serves asac-server's own PIR tables over Nym. It downloads `/records` and `/kw/records` from `upstream`
//!     (an `asac-tor-bridge` aimed at the server's onion, or any plain-HTTP copy of those routes), answers every
//!     packet on its reply SURBs, and reloads the tables when `/version` changes (asac-server re-crawls).
//!     Keys live in `key dir`, so the Nym address printed at startup stays the same across restarts.
//!
//!   asac-nym proxy <listen port> <service nym address> <upstream host:port> [rate=2]
//!     The browser's endpoint on 127.0.0.1. `POST /answer` and `POST /kw/answer` (the only requests that depend
//!     on what you search) ride a constant Poisson stream of `rate` same-size packets/s to the service, real or
//!     cover. Everything else (`/version`, `/records`, `/kw/records`, the page) is relayed to `upstream`.
//!     Point the web client's endpoint at http://127.0.0.1:<listen port>.
//!
//! shortcut: the hint downloads still go over Tor/HTTP, not Nym (they are the same for every user, so they reveal
//! only that someone is using ASAC). shortcut: the proxy has no auth; it binds 127.0.0.1 only.
//! Logs: startup, reloads and errors only; never a path, body, or address of a request.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use asac_mix_nym::search::{serve, CoverClient, Sent, Table, Tables};
use asac_pir::wire;
use nym_sdk::mixnet::{MixnetClient, MixnetClientBuilder, Recipient, StoragePaths};
use tokio::runtime::{Handle, Runtime};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 4096; // an index batch; a PACKET is 1 KiB, so anything bigger is junk
const FETCH_WAIT: Duration = Duration::from_secs(120);
const RELOAD_EVERY: Duration = Duration::from_secs(60);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["service", upstream, dir] => run_service(upstream, dir),
        ["proxy", port, service, upstream, ref rest @ ..] if rest.len() <= 1 => {
            let rate = rest.first().map_or(Ok(2.0), |r| r.parse::<f64>()).map_err(|e| format!("rate: {e}"));
            rate.and_then(|rate| run_proxy(port, service, upstream, rate))
        }
        _ => Err("usage: asac-nym service <upstream host:port> <key dir>\n       \
                  asac-nym proxy <listen port> <service nym address> <upstream host:port> [rate=2]"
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

fn run_proxy(port: &str, service: &str, upstream: &str, rate: f64) -> Result<(), String> {
    let service: Recipient = service.parse().map_err(|e| format!("bad service address: {e}"))?;
    let port: u16 = port.parse().map_err(|e| format!("port: {e}"))?;
    if !(rate > 0.0 && rate.is_finite()) {
        return Err("rate must be > 0".into());
    }
    let rt = Runtime::new().map_err(|e| e.to_string())?;
    let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let cover = Arc::new(rt.block_on(async {
        let client = connect_retry().await?;
        Ok::<_, String>(CoverClient::start(client, service, rate, seed))
    })?);
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("bind: {e}"))?;
    println!("asac-nym proxy on http://127.0.0.1:{port}, {rate} packets/s to the service");

    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        let (cover, handle, up) = (cover.clone(), rt.handle().clone(), upstream.to_string());
        thread::spawn(move || {
            if let Err(e) = handle_conn(conn, &cover, &handle, &up) {
                eprintln!("request failed: {}", e.kind()); // the kind only: no path, body, or address
            }
        });
    }
    Ok(())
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

fn handle_conn(mut conn: TcpStream, cover: &CoverClient, rt: &Handle, upstream: &str) -> io::Result<()> {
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
            match rt.block_on(cover.fetch(table, &body, FETCH_WAIT)) {
                Some(answer) if !answer.is_empty() => respond(&mut conn, "200 OK", &answer),
                _ => respond(&mut conn, "504 Gateway Timeout", b"no reply over the mixnet"),
            }
        }
        ("OPTIONS", _) => respond(&mut conn, "204 No Content", b""),
        _ => relay(conn, &buf, upstream),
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
    fn parses_request_line_and_length() {
        let h = parse_head(b"POST /kw/answer?x=1 HTTP/1.1\r\nHost: a\r\ncontent-length: 12\r\n\r\n").unwrap();
        assert_eq!((h.method.as_str(), h.path.as_str(), h.content_length), ("POST", "/kw/answer", 12));
        let g = parse_head(b"GET /records HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((g.method.as_str(), g.path.as_str(), g.content_length), ("GET", "/records", 0));
        assert!(parse_head(b"POST /answer HTTP/1.1\r\nContent-Length: nope\r\n\r\n").is_none());
        assert!(parse_head(b"\xff\xfe").is_none());
    }
}
