//! Localhost dev endpoint for the split PIR path (MILESTONES.md M2, pairs with `asac-web`).
//!
//! Two routes, plain HTTP on 127.0.0.1 (no Tor - the real deployment serves these over the onion service;
//! this binary proves the browser<->server split locally):
//!   GET  /records  -> the padded record set, so the client can `preprocess` its PIANO hints once.
//!   POST /answer    -> body is an index batch; returns XOR over those records (`Server::answer`).
//!
//! The index batch is UNTRUSTED: `Server::answer` indexes rows directly and would panic out of range, so every
//! index is bounds-checked (< n) and the batch size is capped before answering. Body size is capped too.
//!
//! Wire format (little-endian u32): records = [n][ (len)(bytes) * n ]; indices = [k][ idx * k ]; answer = raw.
//!
//! shortcut: fixed demo corpus and a minimal HTTP/1.1 reader that assumes well-formed requests from our own
//! client; replace the corpus with the real index and move these routes into the onion server for deployment.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use asac_pir::single_server::{Server, SingleServerDb};

const MAX_BODY: usize = 1 << 20; // 1 MiB cap on a POST body (untrusted)
const MAX_INDICES: usize = 1 << 16; // cap on indices per query (a real query sends ~sqrt(n))

/// Encode records as [n:u32][ (len:u32)(bytes) * n ], little-endian.
fn encode_records(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for r in records {
        out.extend_from_slice(&(r.len() as u32).to_le_bytes());
        out.extend_from_slice(r);
    }
    out
}

/// Decode an index batch [k:u32][ idx:u32 * k ] and validate it against a database of `n` records.
/// Rejects a truncated buffer, an empty or over-cap batch, and any index >= n (which would panic the server).
fn decode_indices(body: &[u8], n: usize) -> Result<Vec<usize>, &'static str> {
    if body.len() < 4 {
        return Err("short");
    }
    let k = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if k == 0 || k > MAX_INDICES {
        return Err("count");
    }
    if body.len() != 4 + k * 4 {
        return Err("length");
    }
    let mut idx = Vec::with_capacity(k);
    for c in 0..k {
        let p = 4 + c * 4;
        let v = u32::from_le_bytes([body[p], body[p + 1], body[p + 2], body[p + 3]]) as usize;
        if v >= n {
            return Err("range"); // would index out of bounds in Server::answer
        }
        idx.push(v);
    }
    Ok(idx)
}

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
        ("GET", "/records") => respond(stream, "200 OK", &encode_records(records)),
        ("POST", "/answer") => match decode_indices(&body, records.len()) {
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

    #[test]
    fn decode_indices_validates() {
        let n = 16;
        // valid: k=2, indices 3 and 9
        let mut b = 2u32.to_le_bytes().to_vec();
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&9u32.to_le_bytes());
        assert_eq!(decode_indices(&b, n), Ok(vec![3, 9]));
        // out of range (16 >= n)
        let mut bad = 1u32.to_le_bytes().to_vec();
        bad.extend_from_slice(&16u32.to_le_bytes());
        assert_eq!(decode_indices(&bad, n), Err("range"));
        // truncated / wrong length
        assert_eq!(decode_indices(&2u32.to_le_bytes(), n), Err("length"));
        // empty batch
        assert_eq!(decode_indices(&0u32.to_le_bytes(), n), Err("count"));
    }

    // End to end through the real PIR split: records from the server, hints preprocessed, a query answered by
    // the same answer() the /answer route calls, recovered correctly.
    #[test]
    fn split_roundtrip_against_server_answer() {
        let records = demo_records();
        let db = SingleServerDb::from_records(&records);
        let s = (records.len() as f64).sqrt() as usize;
        let mut state = preprocess(&db, Params::for_sqrt_n(s), 0x5151);
        let server = Server::new(&db);
        let want = 2usize;
        let pending = query_begin(&mut state, want).expect("budget");
        // the index batch is what the client would POST to /answer; validate + answer exactly as the route does
        let encoded = {
            let mut b = (pending.indices().len() as u32).to_le_bytes().to_vec();
            for &i in pending.indices() {
                b.extend_from_slice(&(i as u32).to_le_bytes());
            }
            b
        };
        let indices = decode_indices(&encoded, records.len()).expect("valid batch");
        let y = server.answer(&indices);
        let got = query_finish(&mut state, pending, &y);
        let mut expect = records[want].clone();
        expect.resize(got.len(), 0);
        assert_eq!(got, expect);
    }
}
