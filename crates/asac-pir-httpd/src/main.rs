//! Localhost dev endpoint for the split PIR path (MILESTONES.md M2, pairs with `asac-web`).
//!
//! Two routes, plain HTTP on 127.0.0.1 (no Tor - the real deployment serves these over the onion service;
//! this binary proves the browser<->server split locally):
//!   GET  /records  -> the record set, so the client can `preprocess` its PIANO hints once.
//!   POST /answer    -> body is an index batch; returns XOR over those records (`Server::answer`).
//!
//! The index batch is UNTRUSTED and validated by `asac_pir::wire::decode_indices` (bounds + size) before
//! `Server::answer`, which would otherwise panic out of range. Wire format: see `asac_pir::wire`.
//!
//! shortcut: fixed demo corpus and a minimal HTTP/1.1 reader that assumes well-formed requests from our own
//! client; the real deployment is asac-server's /pir/* routes over the onion service.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use asac_pir::single_server::{Server, SingleServerDb};
use asac_pir::wire;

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

fn serve(stream: &mut TcpStream, records: &[Vec<u8>], db: &SingleServerDb) {
    let Some((method, path, body)) = read_request(stream) else {
        return;
    };
    match (method.as_str(), path.as_str()) {
        ("OPTIONS", _) => respond(stream, "204 No Content", b""),
        ("GET", "/records") => respond(stream, "200 OK", &wire::encode_records(records)),
        ("POST", "/answer") => match wire::decode_indices(&body, records.len()) {
            Ok(indices) => respond(stream, "200 OK", &Server::new(db).answer(&indices)),
            Err(why) => respond(stream, "400 Bad Request", why.as_bytes()),
        },
        _ => respond(stream, "404 Not Found", b"not found"),
    }
}

/// Fixed demo corpus: count must be a perfect square (asac-pir requires it). Stand-in for the real index.
fn demo_records() -> Vec<Vec<u8>> {
    [
        "apple pie recipe", "onion routing explained", "private information retrieval",
        "tor hidden services", "loopix cover traffic", "sphinx mixnet", "bm25 ranking",
        "pagerank authority", "wasm client", "shadow simulator", "nym gateway", "arti rust tor",
        "keyword pir", "decoy queries", "metadata privacy", "search engine",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect()
}

fn main() {
    let port: u16 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(8099);
    let records = demo_records();
    let db = SingleServerDb::from_records(&records); // panics loudly if the corpus is not a perfect square
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind 127.0.0.1");
    eprintln!("asac-pir-httpd on http://127.0.0.1:{port}  (GET /records, POST /answer) - {} records", records.len());
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => serve(&mut s, &records, &db),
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
