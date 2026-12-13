//! Native PIR client over live Tor. Dials an ASAC onion service with arti (embedded Tor, no `tor` daemon),
//! runs the real split against its `/records` + `/answer` routes, and recovers a record - so the PIR path can
//! be exercised over the real Tor network. The browser uses `asac-web` + `asac-tor-bridge`; this is the
//! native equivalent that needs no SOCKS proxy.
//!
//! Usage: `cargo run -p asac-pir-client -- <onion-host.onion> [index=2] [seed=1]`
//! (`<onion-host>` is the bare base32 `.onion` printed by asac-server, no scheme.)

use anyhow::{anyhow, Result};
use arti_client::{TorClient, TorClientConfig};
use asac_pir::single_server::{preprocess, query_begin, query_finish, Params, SingleServerDb};
use asac_pir::wire;
use futures::io::{AsyncReadExt, AsyncWriteExt};
use tor_rtcompat::Runtime;

#[tokio::main]
async fn main() -> Result<()> {
    // rustls 0.23 requires a process-default CryptoProvider before any TLS; install ring's so arti's TLS works
    // (this standalone binary doesn't inherit one via workspace feature-unification).
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut args = std::env::args().skip(1);
    let onion = args.next().ok_or_else(|| anyhow!("usage: asac-pir-client <onion-host.onion> [index=2] [seed=1]"))?;
    let index: u32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(2);
    let seed: u32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(1);

    eprintln!("bootstrapping Tor (first run is slow)...");
    let tor = TorClient::create_bootstrapped(TorClientConfig::default()).await?;

    // 1. Download the record set and preprocess the PIANO hints.
    let records_body = http_over_tor(&tor, &onion, "GET", "/records", &[]).await?;
    let records = wire::decode_records(&records_body).ok_or_else(|| anyhow!("malformed /records response"))?;
    let n = records.len();
    let s = (n as f64).sqrt() as usize;
    if s < 2 || s * s != n {
        return Err(anyhow!("record count {n} is not a perfect square >= 4"));
    }
    eprintln!("got {n} records; preprocessing...");
    let db = SingleServerDb::from_records(&records);
    let mut state = preprocess(&db, Params::for_sqrt_n(s), seed as u64);

    // 2. Private fetch: begin -> POST only the index batch -> finish. The server never learns the index.
    let pending = query_begin(&mut state, index as usize).ok_or_else(|| anyhow!("hint budget exhausted or bad index"))?;
    let batch = wire::encode_indices(pending.indices());
    let answer = http_over_tor(&tor, &onion, "POST", "/answer", &batch).await?;
    let rec = query_finish(&mut state, pending, &answer);

    println!("record[{index}] = {:?}", String::from_utf8_lossy(&rec).trim_end_matches('\u{0}'));
    // The PIR answer is zero-padded to the table width; it must equal the plain copy from /records.
    let expected = records.get(index as usize).ok_or_else(|| anyhow!("index {index} out of range"))?;
    let ok = rec.get(..expected.len()) == Some(expected.as_slice()) && rec[expected.len()..].iter().all(|&b| b == 0);
    println!("matches the plain /records copy: {ok}");
    if !ok {
        return Err(anyhow!("PIR result differs from the downloaded record"));
    }
    Ok(())
}

/// Send one HTTP request to `<onion>:80` over Tor and return the response body (bytes after the head).
async fn http_over_tor<R: Runtime>(
    tor: &TorClient<R>,
    onion: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let mut stream = tor.connect((onion, 80)).await?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {onion}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    // Tolerant read: an onion-service stream can END with a non-DONE (MISC) reason *after* delivering the body
    // (the lesson from asac-fetch), so keep whatever we got rather than erroring out on that end.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(k) => buf.extend_from_slice(&chunk[..k]),
        }
    }
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("no HTTP header terminator in response"))?;
    Ok(buf[end + 4..].to_vec())
}
