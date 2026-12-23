//! Localhost dev endpoint for the split PIR path (MILESTONES.md M2, pairs with `asac-web`).
//!
//! Two routes, plain HTTP on 127.0.0.1 (no Tor - the real deployment serves these over the onion service;
//! this binary proves the browser<->server split locally):
//!   GET  /records  -> the record set, so the client can `preprocess` its PIANO hints once.
//!   POST /answer    -> body is an index batch; returns XOR over those records (`Server::answer`).
//!   GET  /kw/records, POST /kw/answer -> the same pair over the keyword table (`asac_pir::keyword`), so the
//!                     browser can search by term privately.
//!   GET  /version   -> public tag of the current corpus, so the browser can reuse cached hints.
//!
//! The index batch is UNTRUSTED and validated by `asac_pir::wire::decode_indices` (bounds + size) before
//! `Server::answer`, which would otherwise panic out of range. Wire format: see `asac_pir::wire`.
//!
//! shortcut: fixed demo corpus and a minimal HTTP/1.1 reader that assumes well-formed requests from our own
//! client; the real deployment is asac-server's /pir/* routes over the onion service.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use asac_pir::single_server::{Server, SingleServerDb};
use asac_pir::{keyword, wire};

const MAX_BODY: usize = 1 << 20; // 1 MiB cap on a POST body (untrusted)

/// Parse the request line + Content-Length from a raw HTTP head. Returns (method, path, content_length).
fn parse_head(head: &str) -> Option<(String, String, usize)> {
    let mut lines = head.split("\r\n");
    let mut rl = lines.next()?.split(' ');
    let method = rl.next()?.to_string();
    let path = rl.next()?.to_string();
    let mut clen = 0usize;
    for line in lines {
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            clen = v.trim().parse().unwrap_or(0);
        }
    }
    Some((method, path, clen))
}

/// Read one HTTP request from the stream: head up to CRLFCRLF, then `Content-Length` body bytes.
fn read_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        let read = stream.read(&mut tmp).ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..read]);
        if buf.len() > MAX_BODY + 8192 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let (method, path, clen) = parse_head(&head)?;
    if clen > MAX_BODY {
        return None;
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < clen {
        let read = stream.read(&mut tmp).ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..read]);
    }
    body.truncate(clen);
    Some((method, path, body))
}

fn respond(stream: &mut TcpStream, status: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

/// One PIR-served table: its records and the databases built from them (PIANO and two-server).
struct Table {
    records: Vec<Vec<u8>>,
    db: SingleServerDb,
    two: asac_pir::two_server::TwoServerDb,
}

impl Table {
    fn new(records: Vec<Vec<u8>>) -> Self {
        let db = SingleServerDb::from_records(&records); // panics loudly if not a perfect square
        let two = asac_pir::two_server::TwoServerDb::from_records(&records);
        Self { records, db, two }
    }
}

/// The demo's signed version log: one entry, signed with a fixed dev key ([42; 32]), so the page's log check
/// can be exercised locally. A real server keeps its own key (asac-server).
fn demo_log(version: &str) -> (String, String) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
    let log = asac_pir::versionlog::next_line("", version, 0, &key).unwrap_or_default();
    (log, asac_pir::versionlog::key_hex(&key))
}

fn serve(stream: &mut TcpStream, docs: &Table, kw: &Table, version: &str) {
    let Some((method, path, body)) = read_request(stream) else {
        return;
    };
    match path.as_str() {
        "/version" => return respond(stream, "200 OK", version.as_bytes()),
        "/log" => return respond(stream, "200 OK", demo_log(version).0.as_bytes()),
        "/log/key" => return respond(stream, "200 OK", demo_log(version).1.as_bytes()),
        "/2pir/sizes" => return respond(stream, "200 OK", format!("{} {}", docs.records.len(), kw.records.len()).as_bytes()),
        _ => {}
    }
    let (t, path) = match path.strip_prefix("/kw") {
        Some(rest) => (kw, rest),
        None => (docs, path.as_str()),
    };
    let (records, db) = (&t.records, &t.db);
    match (method.as_str(), path) {
        ("OPTIONS", _) => respond(stream, "204 No Content", b""),
        ("GET", "/records") => respond(stream, "200 OK", &wire::encode_records(records)),
        ("POST", "/answer") => match wire::decode_indices(&body, records.len()) {
            Ok(indices) => respond(stream, "200 OK", &Server::new(db).answer(&indices)),
            Err(why) => respond(stream, "400 Bad Request", why.as_bytes()),
        },
        ("POST", "/2pir/answer") => match wire::decode_select(&body, t.two.len()) {
            Ok(sel) => respond(stream, "200 OK", &asac_pir::two_server::TwoServerServer::new(&t.two).answer(&sel)),
            Err(why) => respond(stream, "400 Bad Request", why.as_bytes()),
        },
        _ => respond(stream, "404 Not Found", b"not found"),
    }
}

/// Fixed demo corpus as "title\turl\ttext" records (the shape asac-server serves): count must be a perfect
/// square (asac-pir requires it). Stand-in for the real index.
fn demo_records() -> Vec<Vec<u8>> {
    [
        "apple pie recipe",
        "onion routing explained",
        "private information retrieval",
        "tor hidden services",
        "loopix cover traffic",
        "sphinx mixnet",
        "bm25 ranking",
        "pagerank authority",
        "wasm client",
        "shadow simulator",
        "nym gateway",
        "arti rust tor",
        "keyword pir",
        "decoy queries",
        "metadata privacy",
        "search engine",
    ]
    .iter()
    .map(|s| {
        format!(
            "{s}\thttps://example.org/{}\tdemo record about {s}",
            s.replace(' ', "-")
        )
        .into_bytes()
    })
    .collect()
}

fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(8099);
    let mut recs = demo_records();
    recs.resize(
        keyword::perfect_square_at_least(recs.len().max(keyword::MIN_DOC_RECORDS)),
        Vec::new(),
    ); // budget floor
    let docs = Table::new(recs);
    let kw = Table::new(keyword::table_from_records(&docs.records));
    let version = keyword::corpus_version(&docs.records, &kw.records);
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind 127.0.0.1");
    eprintln!(
        "asac-pir-httpd on http://127.0.0.1:{port}  (/records /answer /kw/records /kw/answer /version) - {} records, {} keyword buckets",
        docs.records.len(),
        kw.records.len()
    );
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => serve(&mut s, &docs, &kw, &version),
            Err(_) => continue,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asac_pir::single_server::{preprocess, query_begin, query_finish, Params};

    #[test]
    fn parse_head_reads_method_path_clen() {
        let h = "POST /answer HTTP/1.1\r\nHost: x\r\nContent-Length: 12\r\n\r\n";
        assert_eq!(parse_head(h), Some(("POST".into(), "/answer".into(), 12)));
    }

    // End to end through the real PIR split: records from the server, hints preprocessed, a query answered by
    // the same answer() the /answer route calls (indices validated by wire::decode_indices), recovered.
    #[test]
    fn split_roundtrip_against_server_answer() {
        let records = demo_records();
        let db = SingleServerDb::from_records(&records);
        let s = (records.len() as f64).sqrt() as usize;
        let mut state = preprocess(&db, Params::for_sqrt_n(s), 0x5151);
        let server = Server::new(&db);
        let want = 2usize;
        let pending = query_begin(&mut state, want).expect("budget");
        let encoded = wire::encode_indices(pending.indices()); // what the client POSTs to /answer
        let indices = wire::decode_indices(&encoded, records.len()).expect("valid batch");
        let y = server.answer(&indices);
        let got = query_finish(&mut state, pending, &y);
        let mut expect = records[want].clone();
        expect.resize(got.len(), 0);
        assert_eq!(got, expect);
    }
}
