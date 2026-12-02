//! WASM client for ASAC private search (ROADMAP.md Phase 4). Compiles the client-side logic to wasm32 so a
//! browser can:
//!   - run a PIR retrieval so the server never learns which record was fetched (`asac-pir`),
//!   - generate decoy queries as client-side cover (`asac-decoy`),
//!   - pace sends with a Loopix-style Poisson cover-traffic schedule (`asac-mix`).
//!
//! The search index (tantivy) stays SERVER-side and is not pulled here. The browser<->onion-service
//! transport is NOT implemented yet - that is the open problem (a localhost bridge first, Nym browser SDK or
//! a WebSocket->Tor bridge later). Seeds and timing are passed in from JS (seed from `crypto.getRandomValues`,
//! delays driven by `setTimeout`) so this crate needs no OS entropy or timers of its own.

use asac_pir::single_server::{preprocess, query, Params, Server, SingleServerDb};
use wasm_bindgen::prelude::*;

/// Self-contained PIR demo. Build a tiny single-server DB from newline-separated `records`, then privately
/// fetch record `want_index`; returns that record's text (or "" if out of range or the hint budget is
/// exhausted). Client and server run in one process here purely to prove the PIR math runs in wasm; the
/// deployed design puts the server across the transport.
#[wasm_bindgen]
pub fn pir_fetch(records: &str, want_index: u32, seed: u32) -> String {
    let mut recs: Vec<Vec<u8>> = records.split('\n').map(|r| r.as_bytes().to_vec()).collect();
    let n = recs.len();
    let i = want_index as usize;
    if n == 0 || i >= n {
        return String::new();
    }
    // SingleServerDb needs uniform record width: pad with zero bytes, trim them back off the result.
    let width = recs.iter().map(Vec::len).max().unwrap_or(1).max(1);
    for r in &mut recs {
        r.resize(width, 0);
    }
    let db = SingleServerDb::from_records(&recs);
    let s = (n as f64).sqrt().ceil() as usize;
    let mut state = preprocess(&db, Params::for_sqrt_n(s.max(1)), seed as u64);
    let server = Server::new(&db);
    match query(&mut state, i, &server) {
        Some(bytes) => String::from_utf8_lossy(&bytes).trim_end_matches('\u{0}').to_string(),
        None => String::new(),
    }
}

/// Generate one decoy query from newline-separated `terms` (client-side cover for the real query).
/// Returns "" if the term list is empty.
#[wasm_bindgen]
pub fn decoy_query(terms: &str, seed: u32, max_words: u32) -> String {
    let list: Vec<&str> = terms.split('\n').filter(|t| !t.is_empty()).collect();
    match asac_decoy::DecoyGenerator::new(&list) {
        Some(g) => {
            let mut rng = asac_decoy::DecoyRng::new(seed as u64);
            g.one(&mut rng, (max_words as usize).max(1))
        }
        None => String::new(),
    }
}

/// Next Loopix cover-traffic delay in seconds for a Poisson scheduler at `rate` messages/second. The browser
/// waits this long (via `setTimeout`) before the next send, real or cover, so timing leaks nothing.
#[wasm_bindgen]
pub fn cover_delay_secs(rate: f64, seed: u32) -> f64 {
    let mut sched = asac_mix::PoissonScheduler::new(rate, seed as u64);
    sched.next_delay()
}
