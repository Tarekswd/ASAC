//! WASM client for ASAC private search (ROADMAP.md Phase 4). Compiles the client-side logic to wasm32 so a
//! browser can:
//!   - run the real split PIR retrieval against an `asac-pir-httpd` server ([`PirSession`]): preprocess hints
//!     from the server's record set, then per query send only an index batch and recover the record locally,
//!   - generate decoy queries as client-side cover (`asac-decoy`),
//!   - pace sends with a Loopix-style Poisson cover-traffic schedule (`asac-mix`).
//!
//! The search index (tantivy) stays SERVER-side. Only [`PirSession::begin`]'s index batch crosses the network;
//! the hints and recovery state never leave the client. The browser<->onion-service transport is still a plain
//! localhost endpoint for now (the open problem: Nym browser SDK or a WebSocket->Tor bridge).
//!
//! Wire format (little-endian u32, shared with asac-pir-httpd): records = [n][ (len)(bytes) * n ];
//! indices = [k][ idx * k ]; answer = raw bytes.

use asac_pir::single_server::{
    preprocess, query_begin, query_finish, ClientState, Params, PendingQuery, Server, SingleServerDb,
};
use wasm_bindgen::prelude::*;

/// A live private-search session against an `asac-pir-httpd` server. Build it from the server's `/records`
/// response (this preprocesses the PIANO hints once); then per query call [`begin`](Self::begin) to get the
/// index batch to POST to `/answer`, and [`finish`](Self::finish) with the server's reply to recover the
/// record. The server never learns which record was fetched.
#[wasm_bindgen]
pub struct PirSession {
    state: ClientState, // sublinear hints; the DB itself is dropped after preprocessing
    pending: Option<PendingQuery>,
}

#[wasm_bindgen]
impl PirSession {
    /// Build from the `/records` wire bytes and a `seed` (pass fresh entropy from `crypto.getRandomValues`).
    /// Errors if the record set is malformed or its count is not a perfect square >= 4 (asac-pir's requirement).
    #[wasm_bindgen(constructor)]
    pub fn new(records_wire: &[u8], seed: u32) -> Result<PirSession, JsValue> {
        let records = decode_records(records_wire).ok_or_else(|| JsValue::from_str("malformed /records"))?;
        let n = records.len();
        let s = (n as f64).sqrt() as usize;
        if s < 2 || s * s != n {
            return Err(JsValue::from_str("record count must be a perfect square >= 4"));
        }
        let db = SingleServerDb::from_records(&records);
        let state = preprocess(&db, Params::for_sqrt_n(s), seed as u64);
        Ok(PirSession { state, pending: None })
    }

    /// Start a private fetch of record `i`: returns the index batch to POST to `/answer`. The server sees one
    /// index per chunk and cannot tell which record is wanted. Errors if the hint budget is exhausted
    /// (make a new session to re-preprocess).
    pub fn begin(&mut self, i: u32) -> Result<Vec<u8>, JsValue> {
        let p = query_begin(&mut self.state, i as usize)
            .ok_or_else(|| JsValue::from_str("hint budget exhausted; create a new session"))?;
        let wire = encode_indices(p.indices());
        self.pending = Some(p);
        Ok(wire)
    }

    /// Finish the fetch with the server's `/answer` reply (raw XOR bytes): recover and return the record text.
    /// Errors if [`begin`](Self::begin) was not called first.
    pub fn finish(&mut self, answer: &[u8]) -> Result<String, JsValue> {
        let p = self
            .pending
            .take()
            .ok_or_else(|| JsValue::from_str("no pending query; call begin() first"))?;
        let rec = query_finish(&mut self.state, p, answer);
        Ok(String::from_utf8_lossy(&rec).trim_end_matches('\u{0}').to_string())
    }
}

/// Decode `/records` wire bytes [n][ (len)(bytes) * n ] into the record set. `None` if truncated.
fn decode_records(buf: &[u8]) -> Option<Vec<Vec<u8>>> {
    if buf.len() < 4 {
        return None;
    }
    let n = u32::from_le_bytes(buf[0..4].try_into().ok()?) as usize;
    let mut off = 4;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        if off + 4 > buf.len() {
            return None;
        }
        let len = u32::from_le_bytes(buf[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + len > buf.len() {
            return None;
        }
        out.push(buf[off..off + len].to_vec());
        off += len;
    }
    Some(out)
}

/// Encode an index batch as [k][ idx * k ], little-endian (matches asac-pir-httpd's decoder).
fn encode_indices(idx: &[usize]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + idx.len() * 4);
    out.extend_from_slice(&(idx.len() as u32).to_le_bytes());
    for &i in idx {
        out.extend_from_slice(&(i as u32).to_le_bytes());
    }
    out
}

/// Self-contained PIR demo (no server): build a tiny DB from newline-separated `records` and privately fetch
/// record `want_index`. Kept for a zero-setup sanity check; the real path is [`PirSession`].
#[wasm_bindgen]
pub fn pir_fetch(records: &str, want_index: u32, seed: u32) -> String {
    let mut recs: Vec<Vec<u8>> = records.split('\n').map(|r| r.as_bytes().to_vec()).collect();
    let n = recs.len();
    let i = want_index as usize;
    if n == 0 || i >= n {
        return String::new();
    }
    let width = recs.iter().map(Vec::len).max().unwrap_or(1).max(1);
    for r in &mut recs {
        r.resize(width, 0);
    }
    let db = SingleServerDb::from_records(&recs);
    let s = (n as f64).sqrt().ceil() as usize;
    let mut state = preprocess(&db, Params::for_sqrt_n(s.max(1)), seed as u64);
    let server = Server::new(&db);
    match asac_pir::single_server::query(&mut state, i, &server) {
        Some(bytes) => String::from_utf8_lossy(&bytes).trim_end_matches('\u{0}').to_string(),
        None => String::new(),
    }
}

/// Generate one decoy query from newline-separated `terms` (client-side cover for the real query).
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

/// Next Loopix cover-traffic delay in seconds for a Poisson scheduler at `rate` messages/second.
#[wasm_bindgen]
pub fn cover_delay_secs(rate: f64, seed: u32) -> f64 {
    let mut sched = asac_mix::PoissonScheduler::new(rate, seed as u64);
    sched.next_delay()
}

/// Private term search over the record set. Trivial-PIR model: the browser already downloaded the full (small)
/// corpus via `/records`, so the search runs entirely in the browser and the server never sees the query.
/// Records are `"title\turl\ttext"`; returns up to `max_results` lines of `"title\turl\tsnippet"` for records
/// matching ALL whitespace-separated query terms (case-insensitive). Keyword-PIR is the sublinear-bandwidth
/// upgrade for corpora too large to download.
#[wasm_bindgen]
pub fn search_corpus(records_wire: &[u8], query: &str, max_results: u32) -> String {
    let Some(records) = decode_records(records_wire) else {
        return String::new();
    };
    let terms: Vec<String> = query.to_lowercase().split_whitespace().map(str::to_string).collect();
    if terms.is_empty() {
        return String::new();
    }
    let cap = max_results.max(1) as usize;
    let mut out: Vec<String> = Vec::new();
    for rec in &records {
        let s = String::from_utf8_lossy(rec);
        let s = s.trim_end_matches('\u{0}');
        if s.is_empty() {
            continue;
        }
        let mut parts = s.splitn(3, '\t');
        let title = parts.next().unwrap_or("");
        let url = parts.next().unwrap_or("");
        let text = parts.next().unwrap_or("");
        let hay = format!("{title} {text}").to_lowercase();
        if terms.iter().all(|t| hay.contains(t.as_str())) {
            let snip: String = text.chars().take(180).collect();
            out.push(format!("{}\t{}\t{}", oneline(title), oneline(url), oneline(&snip)));
            if out.len() >= cap {
                break;
            }
        }
    }
    out.join("\n")
}

/// Collapse tabs/newlines to spaces so each result field stays on the one-line `\t`/`\n` wire the UI splits on.
fn oneline(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\t' || c == '\n' || c == '\r' { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_wire_roundtrips() {
        let recs = vec![b"ab".to_vec(), b"".to_vec(), b"xyz!".to_vec()];
        // encode in the server's format, then decode here
        let mut wire = (recs.len() as u32).to_le_bytes().to_vec();
        for r in &recs {
            wire.extend_from_slice(&(r.len() as u32).to_le_bytes());
            wire.extend_from_slice(r);
        }
        assert_eq!(decode_records(&wire), Some(recs));
        assert_eq!(decode_records(&[1, 0, 0]), None); // truncated
    }

    #[test]
    fn indices_wire_shape() {
        assert_eq!(encode_indices(&[3, 9]), vec![2, 0, 0, 0, 3, 0, 0, 0, 9, 0, 0, 0]);
    }

    #[test]
    fn search_corpus_matches_all_terms() {
        let recs = vec![
            b"Tor History\thttps://tp.org/history\tonion routing began in the 1990s".to_vec(),
            b"Apple Pie\thttps://food.example/pie\tbutter sugar apples".to_vec(),
        ];
        let mut wire = (recs.len() as u32).to_le_bytes().to_vec();
        for r in &recs {
            wire.extend_from_slice(&(r.len() as u32).to_le_bytes());
            wire.extend_from_slice(r);
        }
        let res = search_corpus(&wire, "onion routing", 10);
        assert!(res.contains("Tor History") && res.contains("tp.org/history"), "got: {res}");
        assert!(!res.contains("Apple Pie"), "non-matching record must be excluded");
        assert_eq!(search_corpus(&wire, "zzz", 10), ""); // no match
        assert_eq!(search_corpus(&wire, "", 10), ""); // empty query
    }
}
