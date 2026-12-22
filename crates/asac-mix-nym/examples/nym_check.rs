//! Live check of `asac-nym proxy`: download the tables through it, then run private keyword + document fetches
//! (which go over Nym) and compare each document with the plain `/records` copy.
//! Usage: cargo run --example nym_check -- <proxy host:port> [term=tor] [docs=3]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Instant;

use asac_pir::single_server::{preprocess_streaming_keyed, query_begin, query_finish, Params};
use asac_pir::{keyword, wire};

fn http(addr: &str, method: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).expect("connect proxy");
    write!(s, "{method} {path} HTTP/1.0\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
    s.write_all(body).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n").expect("response head");
    assert!(buf.starts_with(b"HTTP/1.1 200") || buf.starts_with(b"HTTP/1.0 200"), "{method} {path}: {}", String::from_utf8_lossy(&buf[..end]));
    buf[end + 4..].to_vec()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let proxy = args.next().expect("usage: nym_check <proxy host:port> [term] [docs]");
    let term = args.next().unwrap_or_else(|| "tor".into());
    let want: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(3);

    let docs = wire::decode_records(&http(&proxy, "GET", "/records", &[])).expect("docs");
    let kw = wire::decode_records(&http(&proxy, "GET", "/kw/records", &[])).expect("kw");
    println!("tables: {} docs, {} keyword buckets", docs.len(), kw.len());
    let width = |t: &[Vec<u8>]| t.iter().map(Vec::len).max().unwrap_or(1).max(1);
    let s = |n: usize| (n as f64).sqrt() as usize;
    let seed = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let key = |salt: u8| { let mut k = [salt; 32]; k[..16].copy_from_slice(&seed().to_le_bytes()); k };
    let mut kh = preprocess_streaming_keyed(kw.len(), width(&kw), Params::lean(s(kw.len())), key(1), kw.iter().cloned());
    let mut dh = preprocess_streaming_keyed(docs.len(), width(&docs), Params::lean(s(docs.len())), key(2), docs.iter().cloned());

    let t0 = Instant::now();
    let (bucket, fp) = keyword::locate(&term, kw.len());
    let q = query_begin(&mut kh, bucket).expect("kw hint");
    let ans = http(&proxy, "POST", "/kw/answer", &wire::encode_indices(q.indices()));
    let ids = keyword::find(&query_finish(&mut kh, q, &ans), &fp).unwrap_or_default();
    println!("keyword {term:?} over Nym: {} ids in {:.1}s", ids.len(), t0.elapsed().as_secs_f64());
    assert!(!ids.is_empty(), "term not found");

    for &id in ids.iter().take(want) {
        let t = Instant::now();
        let q = query_begin(&mut dh, id as usize).expect("doc hint");
        let ans = http(&proxy, "POST", "/answer", &wire::encode_indices(q.indices()));
        let rec = query_finish(&mut dh, q, &ans);
        let plain = &docs[id as usize];
        let ok = rec.starts_with(plain) && rec[plain.len()..].iter().all(|&b| b == 0);
        let title = String::from_utf8_lossy(plain.split(|&b| b == b'\t').next().unwrap_or_default()).into_owned();
        println!("doc {id} over Nym in {:.1}s, matches plain copy: {ok}  ({title})", t.elapsed().as_secs_f64());
        assert!(ok, "PIR result differs from /records");
    }
    println!("all checks passed in {:.1}s", t0.elapsed().as_secs_f64());
}
