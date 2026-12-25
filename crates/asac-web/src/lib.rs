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

use asac_pir::keyword;
use asac_pir::single_server::{
    fake_indices, preprocess, preprocess_streaming_keyed, query_begin, query_finish_checked, ClientState,
    Params, PendingQuery,
    Server, SingleServerDb,
};
use asac_pir::wire::encode_indices;
use wasm_bindgen::prelude::*;

/// Keyword fetches per search: constant, so the server cannot count the query's terms. Extra terms are dropped
/// (shortcut: raise it, at one more PIR round per search, if 3-term AND is too narrow).
const TERMS_PER_SEARCH: usize = 3;
/// Upper bound on document fetches per search; the actual count is `min(this, sqrt(n_docs))`, a corpus constant.
const MAX_FETCHES: usize = 10;

/// Private keyword search against an ASAC server's two PIR tables (`/records` documents, `/kw/records` keyword
/// buckets). Each search is exactly [`TERMS_PER_SEARCH`] keyword fetches and `fetches()` document fetches,
/// whatever the query, and every fetch is a PIANO query, so the server learns neither the terms nor the results.
///
/// Scaling: setup streams each table once into `Params::lean` hints (no in-memory copy of the database is built),
/// and [`export_state`](Self::export_state) lets the page cache the hints so later visits skip the download while
/// `/version` is unchanged.
#[wasm_bindgen]
pub struct KeywordSession {
    docs: ClientState,
    kw: ClientState,
    version: String,
    pending: Vec<Option<Lookup>>,    // lookups in flight this phase, by slot (keyword slots, then document slots)
    terms: Vec<String>,              // this search's real terms (at most TERMS_PER_SEARCH)
    postings: Vec<Option<(Vec<u32>, usize)>>, // per real term: (doc ids, true doc count)
    plan: Vec<usize>,                // document indices to fetch this search, real ones first
    real: usize,
    searches: [u32; 2],              // searches since the docs / keyword hints were (re)built
    digests: [Vec<[u8; 8]>; 2],      // per-record digests of the downloaded docs / keyword tables
    rejected: u32,                   // answers that failed the digest check (a wrong or tampered answer)
    // Records recovered this session, keyed (table, index): a repeated lookup is answered from here behind a fake
    // request and spends no hint. Memory only, never exported (a saved cache would show past results to anyone
    // with the device); cleared when the corpus version changes.
    cache: std::collections::HashMap<(u8, usize), Vec<u8>>,
}

/// One lookup in flight. Several can be in flight at once (all keyword slots, then all document slots), so a search
/// waits for two rounds of answers instead of thirteen.
struct Lookup {
    q: Option<PendingQuery>,              // the PIANO query (None: fake request, or served from the cache)
    want: Option<(u8, usize)>,            // (table, record) of a real lookup
    hit: Option<Vec<u8>>,                 // its cached record
    fp: Option<[u8; keyword::FP_LEN]>,    // keyword fingerprint (keyword slots with a term)
    real: bool,                           // document slots: a real result
}

/// Hints plus the table's per-record digests, built in one pass over a downloaded table.
struct Built {
    hints: ClientState,
    digests: Vec<[u8; 8]>,
}

#[wasm_bindgen]
impl KeywordSession {
    /// Build from the two tables' wire bytes, 64 bytes of fresh secret entropy (`crypto.getRandomValues`), and
    /// the server's `/version` tag.
    #[wasm_bindgen(constructor)]
    pub fn new(
        docs_wire: &[u8],
        kw_wire: &[u8],
        secret: &[u8],
        version: String,
    ) -> Result<KeywordSession, String> {
        if secret.len() != 64 {
            return Err("secret must be 64 random bytes".to_string());
        }
        let docs = stream_hints(docs_wire, secret[..32].try_into().unwrap())?;
        let kw = stream_hints(kw_wire, secret[32..].try_into().unwrap())?;
        let mut s = Self::from_parts(docs.hints, kw.hints, version);
        s.digests = [docs.digests, kw.digests];
        Ok(s)
    }

    /// Rebuild only the document hints (when [`refresh_due`](Self::refresh_due) names "docs") from a fresh
    /// `/records` download and 32 NEW random bytes. Cheap: the document table is small; the keyword hints are kept.
    pub fn refresh_docs(&mut self, docs_wire: &[u8], secret: &[u8]) -> Result<(), String> {
        let b = stream_hints(docs_wire, fresh_key(secret)?)?;
        (self.docs, self.digests[0]) = (b.hints, b.digests);
        self.pending.clear();
        self.searches[0] = 0;
        Ok(())
    }

    /// Rebuild only the keyword hints (when [`refresh_due`](Self::refresh_due) names "kw") from `/kw/records`.
    pub fn refresh_kw(&mut self, kw_wire: &[u8], secret: &[u8]) -> Result<(), String> {
        let b = stream_hints(kw_wire, fresh_key(secret)?)?;
        (self.kw, self.digests[1]) = (b.hints, b.digests);
        self.pending.clear();
        self.searches[1] = 0;
        Ok(())
    }

    /// Which tables to rebuild before the next search: "", "docs", "kw" or "docs kw". Due after a fixed number of
    /// searches that depends only on the table size, never on what was searched, so a refresh tells the server
    /// nothing. Records whose hints run out earlier are fetched as fake batches (`fake_indices`) and lost for that
    /// search, instead of ending the search early, which the server could see.
    pub fn refresh_due(&self) -> String {
        let due = |st: &ClientState, n: u32, lookups: usize| n >= refresh_every(st, lookups);
        match (due(&self.docs, self.searches[0], DOC_LOOKUPS), due(&self.kw, self.searches[1], KW_LOOKUPS)) {
            (true, true) => "docs kw",
            (true, false) => "docs",
            (false, true) => "kw",
            _ => "",
        }
        .to_string()
    }

    /// Restore a session saved by [`export_state`](Self::export_state).
    pub fn restore(saved: &[u8]) -> Result<KeywordSession, String> {
        let bad = || "corrupt saved session".to_string();
        let mut parts = split_frames(saved).ok_or_else(bad)?.into_iter();
        // Sessions saved before answer digests existed lack the last two frames: refused, so the page rebuilds.
        let (Some(v), Some(d), Some(k), Some(c), Some(hd), Some(hk), None) = (
            parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next(),
        ) else {
            return Err(bad());
        };
        let version = String::from_utf8(v.to_vec()).map_err(|_| bad())?;
        let docs = ClientState::from_bytes(d).ok_or_else(bad)?;
        let kw = ClientState::from_bytes(k).ok_or_else(bad)?;
        let mut s = Self::from_parts(docs, kw, version);
        let c: [u8; 8] = c.try_into().map_err(|_| bad())?;
        s.searches = [u32::from_le_bytes(c[..4].try_into().unwrap()), u32::from_le_bytes(c[4..].try_into().unwrap())];
        let digests = |b: &[u8], n: usize| -> Option<Vec<[u8; 8]>> {
            let (d, rest) = b.as_chunks::<8>();
            (rest.is_empty() && d.len() == n).then(|| d.to_vec())
        };
        s.digests = [
            digests(hd, s.docs.sqrt_n().pow(2)).ok_or_else(bad)?,
            digests(hk, s.kw.sqrt_n().pow(2)).ok_or_else(bad)?,
        ];
        Ok(s)
    }

    /// The SECRET hint state, to store on this device only. Save it after every `*_begin` call (before sending),
    /// so a closed tab can never replay a consumed hint.
    pub fn export_state(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for part in [
            self.version.as_bytes(),
            &self.docs.to_bytes(),
            &self.kw.to_bytes(),
            &[self.searches[0].to_le_bytes(), self.searches[1].to_le_bytes()].concat(),
            &self.digests[0].concat(),
            &self.digests[1].concat(),
        ] {
            out.extend_from_slice(&(part.len() as u32).to_le_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    /// Move these hints to the server's next corpus version with a published delta (`/records.delta` for
    /// `table` 0, `/kw/records.delta` for 1) instead of downloading the table again: every hint containing a
    /// changed record absorbs `old XOR new`, and that record's digest is replaced. The delta is the same for every
    /// client, so fetching it reveals nothing. Call `set_version` once both tables are updated (one may be
    /// re-downloaded with `refresh_docs` / `refresh_kw` when the server has no delta for it).
    pub fn apply_delta(&mut self, table: u8, delta: &[u8]) -> Result<(), String> {
        let from = delta.get(..16).ok_or("short delta")?;
        if from != self.version.as_bytes() {
            return Err("delta is for another version".to_string());
        }
        let (n, w, entries) = asac_pir::wire::decode_delta(&delta[16..]).ok_or("malformed delta")?;
        let (state, digests) = match table {
            0 => (&mut self.docs, &mut self.digests[0]),
            1 => (&mut self.kw, &mut self.digests[1]),
            _ => return Err("table must be 0 or 1".to_string()),
        };
        if n != state.sqrt_n().pow(2) || w != state.width() || digests.len() != n {
            return Err("delta does not fit these hints".to_string());
        }
        for e in &entries {
            if !state.apply_xor(e.index, &e.xor) {
                return Err("delta does not fit these hints".to_string());
            }
            digests[e.index] = asac_pir::wire::record_digest(&e.record, w);
        }
        self.pending.clear();
        Ok(())
    }

    /// The corpus version these hints now match (after `apply_delta` / `refresh_*` for a new version).
    pub fn set_version(&mut self, version: String) {
        if version != self.version {
            self.cache.clear(); // records of the old corpus
        }
        self.version = version;
    }

    /// How many answers so far failed the digest check: the server (or the path to it) returned a wrong record.
    /// Each such result was dropped, not shown; the page should warn the user if this ever grows.
    pub fn rejected_answers(&self) -> u32 {
        self.rejected
    }

    /// The `/version` tag these hints were built for.
    pub fn version(&self) -> String {
        self.version.clone()
    }

    /// Start a search: tokenizes `query` (same rules as the server) into up to [`TERMS_PER_SEARCH`] terms. Then
    /// call `kw_begin`/`kw_finish` exactly `TERMS_PER_SEARCH` times (slots 0..), then `plan_docs`, then
    /// `doc_begin`/`doc_finish` for each planned fetch.
    pub fn start(&mut self, query: &str) -> u32 {
        let mut t = keyword::terms(query);
        t.truncate(TERMS_PER_SEARCH);
        // Unknown until its lookup is finished: treated as a cut list (never an AND filter).
        self.postings = vec![Some((Vec::new(), usize::MAX)); t.len()];
        self.plan.clear();
        self.real = 0;
        self.pending.clear();
        self.terms = t;
        self.searches = self.searches.map(|n| n.saturating_add(1));
        TERMS_PER_SEARCH as u32
    }

    /// Index batch for keyword slot `slot` (POST it to `/kw/answer`). `noise`: fresh random bytes (1024 is enough).
    ///
    /// Free padding: a slot past the query's terms sends a FAKE request (one uniformly random index per chunk,
    /// `fake_indices`) that spends no hint. A real PIANO request is one PRF-random index per chunk, the same
    /// distribution, so the server sees the same thing either way while the hint budget pays only for real
    /// lookups. A term whose bucket was already fetched this session is served from the session cache, also behind
    /// a fake request. (The same fake request covers a real lookup whose hints ran out.)
    pub fn kw_begin(&mut self, slot: u32, noise: &[u8]) -> Result<Vec<u8>, String> {
        let slot = slot as usize;
        let Some(term) = self.terms.get(slot) else {
            self.put(slot, Lookup { q: None, want: None, hit: None, fp: None, real: false });
            return batch(None, self.kw.sqrt_n(), noise);
        };
        let (bucket, fp) = keyword::locate(term, self.kw.sqrt_n().pow(2));
        let (mut lk, wire) = self.begin_real(1, bucket, noise)?;
        lk.fp = Some(fp);
        self.put(slot, lk);
        Ok(wire)
    }

    /// Finish keyword slot `slot` with the server's `/kw/answer` reply. Slots may be finished in any order.
    pub fn kw_finish(&mut self, slot: u32, answer: &[u8]) -> Result<(), String> {
        let slot = slot as usize;
        let lk = self.pending.get_mut(slot).and_then(Option::take).ok_or("no pending keyword fetch")?;
        let Some(fp) = lk.fp else { return Ok(()) }; // padding: a fake request, nothing to recover
        // Checked against the download's digests (or taken from the session cache, checked when first fetched).
        let bucket = self.finish_real(1, lk, answer);
        // Hints ran out (fake batch) or the answer was malformed or wrong (empty record): the term is unknown, so
        // treat it as a cut list, never used as an AND filter.
        if !bucket.is_empty() {
            self.postings[slot] = keyword::find_with_len(&bucket, &fp);
        }
        Ok(())
    }

    /// Plan this search's document fetches; returns how many (`doc_begin` takes 0..that). Real matches come first
    /// (AND of the terms), padded with random distinct dummies. A term whose posting list was cut at
    /// `MAX_DOCS_PER_TERM` is too common to filter by (its list misses documents), so only complete lists filter;
    /// candidates come from the first complete list, or the first list if every term is that common.
    pub fn plan_docs(&mut self, rnd: u32) -> u32 {
        let k = self.fetches() as usize;
        // Step sqrt(n)+1 (coprime to n = sqrt(n)^2): consecutive dummies land in different PIANO chunks.
        let (real, n_real) =
            plan(&self.terms, &self.postings, self.docs.sqrt_n().pow(2), k, self.docs.sqrt_n() + 1, rnd);
        self.real = n_real;
        self.plan = real;
        self.pending = (0..k).map(|_| None).collect();
        k as u32
    }

    /// Document fetches per search (a corpus constant, never query-dependent).
    pub fn fetches(&self) -> u32 {
        MAX_FETCHES.min(self.docs.sqrt_n()) as u32
    }

    /// Index batch for planned fetch `j` (POST it to `/answer`). `noise` as for [`kw_begin`](Self::kw_begin).
    pub fn doc_begin(&mut self, j: u32, noise: &[u8]) -> Result<Vec<u8>, String> {
        let j = j as usize;
        let &i = self
            .plan
            .get(j)
            .ok_or_else(|| "call plan_docs first".to_string())?;
        if j >= self.real {
            // Padding: a fake request that spends no hint (see `kw_begin`).
            self.put(j, Lookup { q: None, want: None, hit: None, fp: None, real: false });
            return batch(None, self.docs.sqrt_n(), noise);
        }
        let (mut lk, wire) = self.begin_real(0, i, noise)?;
        lk.real = true;
        self.put(j, lk);
        Ok(wire)
    }

    /// Finish a document fetch: returns `"title\turl\tsnippet\tscore"` for a real result, `""` for a dummy.
    /// `score` is a BM25 relevance score computed here, on the device, from the full record and each term's true
    /// document count (which the private keyword lookups already returned), so ranking needs no extra request and
    /// reveals nothing; the page sorts by it.
    /// Slots may be finished in any order.
    pub fn doc_finish(&mut self, j: u32, answer: &[u8]) -> Result<String, String> {
        let lk = self.pending.get_mut(j as usize).and_then(Option::take).ok_or("no pending document fetch")?;
        if !lk.real {
            return Ok(String::new()); // padding
        }
        let rec = self.finish_real(0, lk, answer);
        if rec.is_empty() {
            return Ok(String::new()); // hints ran out or the answer was wrong: this result is lost
        }
        Ok(result_line(&rec, &self.terms, &self.postings, self.docs.sqrt_n().pow(2)))
    }
}

impl KeywordSession {
    /// Start a real lookup of record `i` in table `t` (0 docs, 1 keywords): from the session cache behind a fake
    /// request when already recovered, else a PIANO query (a fake request if its hints ran out).
    fn begin_real(&mut self, t: u8, i: usize, noise: &[u8]) -> Result<(Lookup, Vec<u8>), String> {
        let hit = self.cache.get(&(t, i)).cloned();
        let state = if t == 0 { &mut self.docs } else { &mut self.kw };
        let q = if hit.is_some() { None } else { query_begin(state, i) };
        let wire = batch(q.as_ref(), state.sqrt_n(), noise)?;
        Ok((Lookup { q, want: Some((t, i)), hit, fp: None, real: false }, wire))
    }

    /// Keep lookup `lk` in flight at slot `slot`.
    fn put(&mut self, slot: usize, lk: Lookup) {
        if self.pending.len() <= slot {
            self.pending.resize_with(slot + 1, || None);
        }
        self.pending[slot] = Some(lk);
    }

    /// Finish the real lookup started by `begin_real`: the cached record, or the checked answer (cached if good).
    fn finish_real(&mut self, t: usize, lk: Lookup, answer: &[u8]) -> Vec<u8> {
        let rec = match lk.hit {
            Some(rec) => rec,
            None => lk.q.map(|p| self.finish_checked(t, p, answer)).unwrap_or_default(),
        };
        if let (Some(key), false) = (lk.want, rec.is_empty()) {
            self.cache.insert(key, rec.clone());
        }
        rec
    }

    /// Finish a fetch from table `t` (0 docs, 1 keywords), accepting the record only if it matches its digest.
    fn finish_checked(&mut self, t: usize, p: PendingQuery, answer: &[u8]) -> Vec<u8> {
        let digests = &self.digests[t];
        let state = if t == 0 { &mut self.docs } else { &mut self.kw };
        let width = answer.len();
        let rec = query_finish_checked(state, p, answer, |i, rec| {
            digests.get(i) == Some(&asac_pir::wire::record_digest(rec, width))
        });
        if rec.is_empty() && answer.len() == state.width() {
            self.rejected += 1; // right length, wrong content: a tampered or wrong answer
        }
        rec
    }

    fn from_parts(docs: ClientState, kw: ClientState, version: String) -> Self {
        Self {
            docs,
            kw,
            version,
            pending: Vec::new(),
            postings: Vec::new(),
            plan: Vec::new(),
            real: 0,
            terms: Vec::new(),
            searches: [0; 2],
            digests: [Vec::new(), Vec::new()],
            rejected: 0,
            cache: Default::default(),
        }
    }
}

fn fresh_key(secret: &[u8]) -> Result<[u8; 32], String> {
    secret.try_into().map_err(|_| "secret must be 32 random bytes".to_string())
}

/// Two-operator mode: the same search, but each lookup goes to TWO independent servers holding the same tables
/// (`/2pir/answer`, `/kw/2pir/answer`). One gets a uniformly random selection vector, the other the same vector
/// with the wanted record's bit flipped; XORing their answers gives the record. Neither server alone learns
/// anything (information-theoretically, no hints, no table download), as long as the two operators do not
/// collude. Same request shape as [`KeywordSession`]: 3 keyword + `fetches()` document lookups per search.
/// Answers cannot be checked against digests here (nothing is downloaded); that is the trade.
#[wasm_bindgen]
pub struct TwoServerSearch {
    n_docs: usize,
    n_kw: usize,
    terms: Vec<String>,
    postings: Vec<Option<(Vec<u32>, usize)>>,
    plan: Vec<usize>,
    real: usize,
    pending: Option<(Option<[u8; keyword::FP_LEN]>, bool)>, // keyword fingerprint (None: dummy or a doc), real doc
}

#[wasm_bindgen]
impl TwoServerSearch {
    /// `n_docs n_kw` as served at `/2pir/sizes` (both operators must report the same).
    #[wasm_bindgen(constructor)]
    pub fn new(n_docs: u32, n_kw: u32) -> Result<TwoServerSearch, String> {
        if n_docs < 4 || n_kw < 4 {
            return Err("tables too small".to_string());
        }
        Ok(Self { n_docs: n_docs as usize, n_kw: n_kw as usize, terms: Vec::new(), postings: Vec::new(), plan: Vec::new(), real: 0, pending: None })
    }

    /// Start a search; then `kw_begin`/`kw_finish` for each of the returned number of slots.
    pub fn start(&mut self, query: &str) -> u32 {
        let mut t = keyword::terms(query);
        t.truncate(TERMS_PER_SEARCH);
        (self.terms, self.real, self.pending) = (t, 0, None);
        self.postings.clear();
        self.plan.clear();
        TERMS_PER_SEARCH as u32
    }

    /// Both operators' requests for keyword slot `slot`: `[len of A:u32][A][B]`; POST A to the first operator's
    /// `/kw/2pir/answer` and B to the second's. `noise`: at least `ceil(n_kw / 8)` fresh random bytes.
    pub fn kw_begin(&mut self, slot: u32, rnd: u32, noise: &[u8]) -> Result<Vec<u8>, String> {
        let (bucket, fp) = match self.terms.get(slot as usize) {
            Some(t) => {
                let (b, fp) = keyword::locate(t, self.n_kw);
                (b, Some(fp))
            }
            None => (rnd as usize % self.n_kw, None),
        };
        self.pending = Some((fp, false));
        two_queries(self.n_kw, bucket, noise)
    }

    /// Finish a keyword lookup with both operators' answers.
    pub fn kw_finish(&mut self, a: &[u8], b: &[u8]) -> Result<(), String> {
        let Some((fp, _)) = self.pending.take() else { return Err("no pending keyword fetch".to_string()) };
        let Some(fp) = fp else { return Ok(()) };
        let bucket = if a.len() == b.len() { asac_pir::two_server::combine(a, b) } else { Vec::new() };
        self.postings.push(if bucket.is_empty() { Some((Vec::new(), usize::MAX)) } else { keyword::find_with_len(&bucket, &fp) });
        Ok(())
    }

    /// Plan the document lookups (same rule and count as [`KeywordSession::plan_docs`]).
    pub fn plan_docs(&mut self, rnd: u32) -> u32 {
        let k = self.fetches() as usize;
        let s = (self.n_docs as f64).sqrt() as usize;
        (self.plan, self.real) = plan(&self.terms, &self.postings, self.n_docs, k, s + 1, rnd);
        k as u32
    }

    /// Document lookups per search: a corpus constant.
    pub fn fetches(&self) -> u32 {
        MAX_FETCHES.min((self.n_docs as f64).sqrt() as usize) as u32
    }

    /// Both operators' requests for planned document `j` (`[len of A][A][B]`, to `/2pir/answer`).
    pub fn doc_begin(&mut self, j: u32, noise: &[u8]) -> Result<Vec<u8>, String> {
        let &i = self.plan.get(j as usize).ok_or_else(|| "call plan_docs first".to_string())?;
        self.pending = Some((None, (j as usize) < self.real));
        two_queries(self.n_docs, i, noise)
    }

    /// `"title\turl\tsnippet\tscore"` for a real result, `""` for a dummy.
    pub fn doc_finish(&mut self, a: &[u8], b: &[u8]) -> Result<String, String> {
        let Some((_, real)) = self.pending.take() else { return Err("no pending document fetch".to_string()) };
        if !real || a.len() != b.len() {
            return Ok(String::new());
        }
        let rec = asac_pir::two_server::combine(a, b);
        Ok(result_line(&rec, &self.terms, &self.postings, self.n_docs))
    }
}

/// Two-server requests for record `i` of `n`: random vector A from `noise`, B = A with bit `i` flipped.
fn two_queries(n: usize, i: usize, noise: &[u8]) -> Result<Vec<u8>, String> {
    let bytes = noise.get(..n.div_ceil(8)).ok_or_else(|| format!("noise must be at least {} random bytes", n.div_ceil(8)))?;
    let r0: Vec<bool> = (0..n).map(|k| bytes[k / 8] >> (k % 8) & 1 == 1).collect();
    let (q0, q1) = asac_pir::two_server::make_queries(n, i, &r0);
    let (a, b) = (asac_pir::wire::encode_select(&q0), asac_pir::wire::encode_select(&q1));
    Ok([&(a.len() as u32).to_le_bytes()[..], &a, &b].concat())
}

/// Real matches (AND of the terms; a cut posting list is never used as a filter) first, padded to `k` with
/// distinct dummies walked with `step` from `rnd`. Returns (indices to fetch, how many are real).
fn plan(
    terms: &[String],
    postings: &[Option<(Vec<u32>, usize)>],
    n: usize,
    k: usize,
    step: usize,
    rnd: u32,
) -> (Vec<usize>, usize) {
    // None if any term is absent from the index: then no document has every term.
    let found: Option<Vec<&(Vec<u32>, usize)>> = postings.iter().map(Option::as_ref).collect();
    let mut real: Vec<usize> = match found {
        Some(lists) if !lists.is_empty() && !terms.is_empty() => {
            let complete: Vec<&Vec<u32>> =
                lists.iter().filter(|(ids, total)| *total <= ids.len()).map(|(ids, _)| ids).collect();
            let base = complete.first().copied().unwrap_or(&lists[0].0);
            base.iter()
                .filter(|d| complete.iter().all(|c| c.contains(d)))
                .map(|&d| d as usize)
                .filter(|&d| d < n)
                .collect()
        }
        _ => Vec::new(),
    };
    real.dedup();
    real.truncate(k);
    let n_real = real.len();
    let mut i = rnd as usize % n;
    while real.len() < k {
        if !real.contains(&i) {
            real.push(i);
        }
        i = (i + step) % n;
    }
    (real, n_real)
}

/// BM25 (k1 = 1.2, no length normalisation: records are capped) of the search terms in a record, title terms
/// counted twice. idf from each term's true document count; a term whose count is unknown weighs 1.
fn bm25(terms: &[String], postings: &[Option<(Vec<u32>, usize)>], n: usize, title: &str, text: &str) -> f64 {
    const K1: f64 = 1.2;
    let count = |hay: &str, term: &str| -> f64 {
        hay.to_lowercase().split(|c: char| !c.is_alphanumeric()).filter(|w| *w == term).count() as f64
    };
    terms
        .iter()
        .zip(postings.iter().map(|p| p.as_ref().map(|(_, total)| *total)))
        .map(|(term, df)| {
            let idf = match df {
                Some(df) if df != usize::MAX => (1.0 + (n as f64 - df as f64 + 0.5) / (df as f64 + 0.5)).ln(),
                _ => 1.0,
            };
            let tf = count(text, term) + count(title, term);
            idf * tf * (K1 + 1.0) / (tf + K1)
        })
        .sum()
}

/// `"title\turl\tsnippet\tscore"` for a fetched record (`"title\turl\ttext"`), scored on the device.
fn result_line(rec: &[u8], terms: &[String], postings: &[Option<(Vec<u32>, usize)>], n: usize) -> String {
    let s = String::from_utf8_lossy(rec);
    let mut parts = s.trim_end_matches('\u{0}').splitn(3, '\t');
    let (t, u, x) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let snip: String = x.chars().take(180).collect();
    let score = bm25(terms, postings, n, t, x);
    format!("{}\t{}\t{}\t{score:.4}", oneline(t), oneline(u), oneline(&snip))
}

/// The wire batch for a query, or a same-shaped fake one when its hints ran out.
fn batch(p: Option<&PendingQuery>, sqrt_n: usize, noise: &[u8]) -> Result<Vec<u8>, String> {
    match p {
        Some(p) => Ok(encode_indices(p.indices())),
        None => fake_indices(sqrt_n, noise)
            .map(|f| encode_indices(&f))
            .ok_or_else(|| "noise must be at least 4 random bytes per chunk".to_string()),
    }
}

/// Typical real (non-padding, non-cached) lookups per search, per table, for the rebuild schedule.
const KW_LOOKUPS: usize = 2;
const DOC_LOOKUPS: usize = 3;

/// Searches between rebuilds of a table: until, on average, a third of each chunk's spare hints is used by
/// `lookups` real lookups per search. Distinct lookups land uniformly over the sqrt(n) chunks (buckets by hash,
/// documents one per chunk in turn, repeats from the session cache), so the period grows with the table: measured
/// on Simple English Wikipedia (242 k documents, 1.03 M keyword buckets), fresh hints lasted ~4000 searches at
/// <= 0.04% lost results, where the old rule (twice a chunk's spare hints) rebuilt every 80-88 searches and
/// downloaded 819 MB per 100 searches (more than keeping both tables locally). Depends only on the table size.
fn refresh_every(st: &ClientState, lookups: usize) -> u32 {
    let s = st.sqrt_n();
    (s * Params::lean(s).replacements_per_chunk / (3 * lookups)).max(1) as u32
}

/// Stream a `/records`-format table straight into lean PIANO hints: one pass to validate and size it, one to fold
/// each record in. No `SingleServerDb` (a padded copy of the whole table) is ever built.
fn stream_hints(wire: &[u8], key: [u8; 32]) -> Result<Built, String> {
    let frames = split_frames_counted(wire).ok_or_else(|| "malformed table".to_string())?;
    let n = frames.len();
    let s = (n as f64).sqrt() as usize;
    if s < 2 || s * s != n {
        return Err("record count must be a perfect square >= 4".to_string());
    }
    let width = frames.iter().map(|f| f.len()).max().unwrap_or(0);
    let digests = frames.iter().map(|f| asac_pir::wire::record_digest(f, width)).collect();
    let hints = preprocess_streaming_keyed(n, width, Params::lean(s), key, frames.into_iter().map(<[u8]>::to_vec));
    Ok(Built { hints, digests })
}

/// Split `[n][(len)(bytes) * n]` into borrowed record slices (no copies). `None` if truncated or trailing bytes.
fn split_frames_counted(buf: &[u8]) -> Option<Vec<&[u8]>> {
    let n = u32::from_le_bytes(buf.get(0..4)?.try_into().ok()?) as usize;
    let mut out = Vec::with_capacity(n.min(buf.len() / 4));
    let mut off = 4;
    for _ in 0..n {
        let len = u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?) as usize;
        out.push(buf.get(off + 4..off + 4 + len)?);
        off += 4 + len;
    }
    (off == buf.len()).then_some(out)
}

/// Split `[(len)(bytes)]*` (no count prefix) into slices: the saved-session framing.
fn split_frames(mut buf: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let len = u32::from_le_bytes(buf.get(0..4)?.try_into().ok()?) as usize;
        out.push(buf.get(4..4 + len)?);
        buf = &buf[4 + len..];
    }
    Some(out)
}

/// Check the server's signed corpus-version log (`/log`, key from `/log/key`) against the version it served.
/// `known_head`: what this returned last time for this server, or "". Returns `"ok <head>"` (remember the head)
/// or `"error: <reason>"`: a bad signature, a version that is not the log's newest, or a rewritten history (a
/// fork, the sign of one user being shown a different corpus).
#[wasm_bindgen]
pub fn check_version_log(log: &str, key_hex: &str, version: &str, known_head: &str) -> String {
    let key: Option<[u8; 32]> = (key_hex.trim().len() == 64)
        .then(|| (0..32).map(|i| u8::from_str_radix(&key_hex.trim()[2 * i..2 * i + 2], 16).ok()).collect::<Option<Vec<u8>>>())
        .flatten()
        .and_then(|v| v.try_into().ok());
    let Some(key) = key else { return "error: bad log key".to_string() };
    match asac_pir::versionlog::check(log, &key, version, known_head) {
        Ok(head) => format!("ok {head}"),
        Err(e) => format!("error: {e}"),
    }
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
        Some(bytes) => String::from_utf8_lossy(&bytes)
            .trim_end_matches('\u{0}')
            .to_string(),
        None => String::new(),
    }
}

/// Generate one decoy query from newline-separated `terms` (client-side cover for the real query).
#[wasm_bindgen]
/// `key`: 32 fresh random bytes (`crypto.getRandomValues`); a short seed would let an observer try every seed and
/// recognise the decoys. Empty string for a bad key or no terms.
pub fn decoy_query(terms: &str, key: &[u8], max_words: u32) -> String {
    let list: Vec<&str> = terms.split('\n').filter(|t| !t.is_empty()).collect();
    let Ok(key) = <[u8; 32]>::try_from(key) else { return String::new() };
    match asac_decoy::DecoyGenerator::new(&list) {
        Some(g) => {
            let mut rng = asac_decoy::DecoyRng::from_key(key);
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

/// Collapse tabs/newlines to spaces so each result field stays on the one-line `\t`/`\n` wire the UI splits on.
fn oneline(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\t' || c == '\n' || c == '\r' {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use asac_pir::wire::{decode_indices, encode_records};

    fn table(recs: &[&str]) -> Vec<Vec<u8>> {
        recs.iter().map(|r| r.as_bytes().to_vec()).collect()
    }

    // Run one search end to end against in-process servers, through the same wire bytes the page sends.
    fn search(sess: &mut KeywordSession, q: &str, docs: &[Vec<u8>], kw: &[Vec<u8>]) -> (Vec<String>, usize) {
        try_search(sess, q, docs, kw).unwrap()
    }

    fn try_search(
        sess: &mut KeywordSession,
        q: &str,
        docs: &[Vec<u8>],
        kw: &[Vec<u8>],
    ) -> Result<(Vec<String>, usize), String> {
        let (ddb, kdb) = (
            SingleServerDb::from_records(docs),
            SingleServerDb::from_records(kw),
        );
        let mut sent = 0;
        for slot in 0..sess.start(q) {
            let b = sess.kw_begin(slot, &NOISE)?; // the page passes crypto randomness
            let ans = Server::new(&kdb).answer(&decode_indices(&b, kw.len()).unwrap());
            sess.kw_finish(slot, &ans)?;
            sent += 1;
        }
        let mut out = Vec::new();
        for j in 0..sess.plan_docs(3) {
            let b = sess.doc_begin(j, &NOISE)?;
            let ans = Server::new(&ddb).answer(&decode_indices(&b, docs.len()).unwrap());
            let r = sess.doc_finish(j, &ans)?;
            if !r.is_empty() {
                out.push(r);
            }
            sent += 1;
        }
        Ok((out, sent))
    }

    const NOISE: [u8; 1024] = [0x5a; 1024];

    #[test]
    fn running_out_of_hints_keeps_the_search_shape_and_refresh_is_scheduled() {
        let mut docs = table(&["Tor\thttps://t\tonion", "Pie\thttps://p\tbutter"]);
        docs.resize(64, Vec::new());
        let kw = keyword::table_from_records(&docs);
        let (dw, kww) = (encode_records(&docs), encode_records(&kw));

        // Never refreshed: the hints run out, yet every search still completes with the same request count.
        let mut sess = KeywordSession::new(&dw, &kww, &[3u8; 64], String::new()).unwrap();
        let counts: Vec<usize> = (0..200).map(|_| search(&mut sess, "onion", &docs, &kw).1).collect();
        assert!(counts.iter().all(|&c| c == counts[0]), "shape must not change when hints run out");
        assert_eq!(search(&mut sess, "onion", &docs, &kw).0.len(), 1, "a repeated search is served from the cache");
        assert_eq!(sess.refresh_due(), "docs kw");

        // Refreshed when due: the schedule depends on the search count only, and results stay right.
        let mut sess = KeywordSession::new(&dw, &kww, &[4u8; 64], String::new()).unwrap();
        let mut due_at = Vec::new();
        for round in 0..100u32 {
            let (hits, _) = search(&mut sess, if round % 2 == 0 { "onion" } else { "butter" }, &docs, &kw);
            assert_eq!(hits.len(), 1, "round {round}");
            let due = sess.refresh_due();
            if due.contains("docs") {
                let kw_before = sess.kw.to_bytes();
                sess.refresh_docs(&dw, &[round as u8; 32]).unwrap();
                assert_eq!(sess.kw.to_bytes(), kw_before, "keyword hints untouched");
                due_at.push(round);
            }
            if due.contains("kw") {
                sess.refresh_kw(&kww, &[round as u8; 32]).unwrap();
            }
        }
        let every = refresh_every(&sess.docs, DOC_LOOKUPS);
        assert!(due_at.iter().enumerate().all(|(k, &r)| r + 1 == every * (k as u32 + 1)), "{due_at:?} every {every}");
        assert!(sess.refresh_docs(&dw, &[4u8; 31]).is_err(), "secret must be 32 bytes");
    }

    #[test]
    fn two_operator_search_finds_results_with_a_constant_shape() {
        use asac_pir::two_server::{TwoServerDb, TwoServerServer};
        use asac_pir::wire::decode_select;
        let mut docs = table(&["Tor History\thttps://tp.org/history\tonion routing", "Pie\thttps://p\tbutter"]);
        docs.resize(256, Vec::new());
        let kw = keyword::table_from_records(&docs);
        let (d2, k2) = (TwoServerDb::from_records(&docs), TwoServerDb::from_records(&kw));
        let mut s = TwoServerSearch::new(docs.len() as u32, kw.len() as u32).unwrap();
        let noise = vec![0xa7u8; 1024];
        let ask = |db: &TwoServerDb, req: &[u8]| {
            let la = u32::from_le_bytes(req[..4].try_into().unwrap()) as usize;
            let (a, b) = (&req[4..4 + la], &req[4 + la..]);
            let (qa, qb) = (decode_select(a, db.len()).unwrap(), decode_select(b, db.len()).unwrap());
            assert_eq!(qa.iter().zip(&qb).filter(|(x, y)| x != y).count(), 1, "the vectors differ in one bit");
            assert!(qa.iter().filter(|&&x| x).count() > 1, "each operator sees a random-looking vector");
            (TwoServerServer::new(db).answer(&qa), TwoServerServer::new(db).answer(&qb))
        };
        let mut shapes = Vec::new();
        for q in ["onion", "zebra"] {
            let mut sent = 0;
            for slot in 0..s.start(q) {
                let (a, b) = ask(&k2, &s.kw_begin(slot, slot, &noise).unwrap());
                s.kw_finish(&a, &b).unwrap();
                sent += 1;
            }
            let mut hits = Vec::new();
            for j in 0..s.plan_docs(5) {
                let (a, b) = ask(&d2, &s.doc_begin(j, &noise).unwrap());
                let r = s.doc_finish(&a, &b).unwrap();
                if !r.is_empty() { hits.push(r); }
                sent += 1;
            }
            assert_eq!(hits.len(), usize::from(q == "onion"), "{q}: {hits:?}");
            shapes.push(sent);
        }
        assert_eq!(shapes[0], shapes[1], "request count does not depend on the query");
    }

    #[test]
    fn a_published_delta_moves_the_session_to_the_new_corpus() {
        let (v1, v2) = ("1111111111111111".to_string(), "2222222222222222".to_string());
        let mut docs = table(&["Old Page\thttps://o\told words", "Pie\thttps://p\tbutter"]);
        docs.resize(256, Vec::new());
        let kw = keyword::table_from_records(&docs);
        let mut sess = KeywordSession::new(&encode_records(&docs), &encode_records(&kw), &[9u8; 64], v1.clone()).unwrap();
        let mut new_docs = docs.clone();
        new_docs[1] = b"Tart\thttps://p\tbutter".to_vec(); // same table shape: a delta exists
        let delta = asac_pir::wire::encode_delta(&docs, &new_docs).unwrap();
        assert!(sess.apply_delta(0, &[v2.as_bytes(), &delta].concat()).is_err(), "a delta for another base version");
        sess.apply_delta(0, &[v1.as_bytes(), &delta].concat()).unwrap();
        sess.set_version(v2.clone());
        let (hits, _) = search(&mut sess, "butter", &new_docs, &kw);
        assert!(hits[0].starts_with("Tart\t"), "the new record decodes and passes its digest: {hits:?}");
        assert_eq!((sess.rejected_answers(), sess.version()), (0, v2));
    }

    // All lookups of a phase in flight at once, answered in reverse order: the same results as one at a time.
    #[test]
    fn lookups_can_be_in_flight_together_and_finish_in_any_order() {
        let mut docs = table(&["Tor History\thttps://tp\tonion routing", "Pie\thttps://p\tbutter onion"]);
        docs.resize(256, Vec::new());
        let kw = keyword::table_from_records(&docs);
        let (ddb, kdb) = (SingleServerDb::from_records(&docs), SingleServerDb::from_records(&kw));
        let mut sess = KeywordSession::new(&encode_records(&docs), &encode_records(&kw), &[4u8; 64], String::new()).unwrap();
        let n = sess.start("onion routing");
        let batches: Vec<Vec<u8>> = (0..n).map(|i| sess.kw_begin(i, &NOISE).unwrap()).collect();
        for i in (0..n).rev() {
            let ans = Server::new(&kdb).answer(&decode_indices(&batches[i as usize], kw.len()).unwrap());
            sess.kw_finish(i, &ans).unwrap();
        }
        let k = sess.plan_docs(2);
        let batches: Vec<Vec<u8>> = (0..k).map(|j| sess.doc_begin(j, &NOISE).unwrap()).collect();
        let mut hits = Vec::new();
        for j in (0..k).rev() {
            let ans = Server::new(&ddb).answer(&decode_indices(&batches[j as usize], docs.len()).unwrap());
            let r = sess.doc_finish(j, &ans).unwrap();
            if !r.is_empty() { hits.push(r); }
        }
        assert_eq!(hits.len(), 1, "AND of both terms: {hits:?}");
        assert!(hits[0].starts_with("Tor History\t"));
        assert!(sess.kw_finish(0, &[]).is_err(), "a slot finishes once");
    }

    #[test]
    fn padding_and_repeats_spend_no_hints() {
        let mut docs = table(&["Tor\thttps://t\tonion", "Pie\thttps://p\tbutter"]);
        docs.resize(256, Vec::new());
        let kw = keyword::table_from_records(&docs);
        let mut sess = KeywordSession::new(&encode_records(&docs), &encode_records(&kw), &[8u8; 64], String::new()).unwrap();
        let state = |s: &KeywordSession| (s.docs.to_bytes(), s.kw.to_bytes());

        // A term found nowhere: 1 real keyword lookup, 2 padding slots, 10 padding documents.
        let before = state(&sess);
        let (hits, sent) = search(&mut sess, "zebra", &docs, &kw);
        assert!(hits.is_empty());
        assert_eq!(state(&sess).0, before.0, "padding document requests spent no document hint");

        // First real search spends hints; the identical second one is all cache + fake requests.
        let (first, _) = search(&mut sess, "onion", &docs, &kw);
        let after_first = state(&sess);
        let (again, sent2) = search(&mut sess, "onion", &docs, &kw);
        assert_eq!((first.len(), again), (1, first.clone()));
        assert_eq!(state(&sess), after_first, "a repeated search spends no hint at all");
        assert_eq!(sent, sent2, "same number of requests either way");

        // A new corpus version empties the cache (its records may have changed).
        sess.set_version("other".into());
        assert!(sess.cache.is_empty());
    }

    #[test]
    fn results_are_ranked_on_the_device() {
        let mut docs = table(&[
            "Gardening\thttps://g\tone mention of onion here",
            "Onion Routing\thttps://o\tonion layers onion relays onion",
        ]);
        docs.resize(256, Vec::new());
        let kw = keyword::table_from_records(&docs);
        let mut sess = KeywordSession::new(&encode_records(&docs), &encode_records(&kw), &[2u8; 64], String::new()).unwrap();
        let (hits, _) = search(&mut sess, "onion", &docs, &kw);
        let score = |h: &String| h.rsplit('\t').next().unwrap().parse::<f64>().unwrap();
        let (garden, routing) = (hits.iter().find(|h| h.starts_with("Gardening")).unwrap(), hits.iter().find(|h| h.starts_with("Onion")).unwrap());
        assert!(score(routing) > score(garden), "the page about the term ranks first: {hits:?}");
    }

    #[test]
    fn the_version_log_is_checked_in_the_browser() {
        let k = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let mut log = String::new();
        log += &asac_pir::versionlog::next_line(&log, "v1", 1, &k).unwrap();
        let key = asac_pir::versionlog::key_hex(&k);
        let ok = check_version_log(&log, &key, "v1", "");
        assert!(ok.starts_with("ok 0:"), "{ok}");
        assert!(check_version_log(&log, &key, "v2", "").starts_with("error:"));
        assert!(check_version_log(&log, "zz", "v1", "").starts_with("error: bad log key"));
    }

    #[test]
    fn a_tampered_answer_is_dropped_and_counted() {
        let mut docs = table(&["Tor\thttps://t\tonion", "Pie\thttps://p\tbutter"]);
        docs.resize(256, Vec::new());
        let kw = keyword::table_from_records(&docs);
        let mut sess = KeywordSession::new(&encode_records(&docs), &encode_records(&kw), &[6u8; 64], String::new()).unwrap();
        assert_eq!(search(&mut sess, "onion", &docs, &kw).0.len(), 1, "honest server: found");
        assert_eq!(sess.rejected_answers(), 0);
        // A fresh session (the first one now has the record cached), against a server that flips one byte of
        // every document answer: right length, wrong content.
        let mut sess = KeywordSession::new(&encode_records(&docs), &encode_records(&kw), &[7u8; 64], String::new()).unwrap();
        let ddb = SingleServerDb::from_records(&docs);
        let kdb = SingleServerDb::from_records(&kw);
        for slot in 0..sess.start("onion") {
            let b = sess.kw_begin(slot, &NOISE).unwrap();
            sess.kw_finish(slot, &Server::new(&kdb).answer(&decode_indices(&b, kw.len()).unwrap())).unwrap();
        }
        let mut shown = 0;
        for j in 0..sess.plan_docs(1) {
            let b = sess.doc_begin(j, &NOISE).unwrap();
            let mut ans = Server::new(&ddb).answer(&decode_indices(&b, docs.len()).unwrap());
            ans[0] ^= 1;
            shown += usize::from(!sess.doc_finish(j, &ans).unwrap().is_empty());
        }
        assert_eq!(shown, 0, "a wrong record is never shown");
        // Only real lookups recover a record to check ("onion" matches one document); padding is fake.
        assert_eq!(sess.rejected_answers(), 1, "the tampered real answer is counted");
        let back = KeywordSession::restore(&sess.export_state()).unwrap();
        assert_eq!(back.digests, sess.digests, "digests survive a restore");
    }

    #[test]
    fn keyword_search_end_to_end_constant_shape_and_resume() {
        let mut docs = table(&[
            "Tor History\thttps://tp.org/history\tonion routing began in the 1990s",
            "Apple Pie\thttps://food.example/pie\tbutter sugar apples",
            "Mixnets\thttps://mix.example\tsphinx packets and onion layers",
        ]);
        docs.resize(256, Vec::new()); // s=16: 16 spare hints per chunk (n=16 runs out after ~1 search)
        let kw = keyword::table_from_records(&docs);
        let ver = keyword::corpus_version(&docs, &kw);
        let mut sess = KeywordSession::new(
            &encode_records(&docs),
            &encode_records(&kw),
            &[9u8; 64],
            ver.clone(),
        )
        .unwrap();

        let (hits, n1) = search(&mut sess, "Onion", &docs, &kw);
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert!(hits[0].starts_with("Tor History\thttps://tp.org/history\t"));
        let (hits, n2) = search(&mut sess, "onion routing", &docs, &kw);
        assert_eq!(hits.len(), 1, "AND of both terms");
        let (hits, n3) = search(&mut sess, "zebra", &docs, &kw);
        assert!(hits.is_empty());
        assert!(
            n1 == n2 && n2 == n3,
            "fetch count must not depend on the query: {n1} {n2} {n3}"
        );

        // Save, restore, keep searching with the same (partly consumed) hints.
        let mut back = KeywordSession::restore(&sess.export_state()).unwrap();
        assert_eq!(back.version(), ver);
        assert_eq!(back.searches, sess.searches, "search counters survive a restore");
        let (hits, _) = search(&mut back, "butter", &docs, &kw);
        assert_eq!(hits.len(), 1);
        assert!(KeywordSession::restore(b"junk").is_err());
    }

    #[test]
    fn common_term_does_not_hide_a_rare_match() {
        // "common" is in 40 docs (its list is cut at 16); "rare" only in doc 30, past the cut. Before, the AND used
        // the cut list and found nothing; now the cut list is not a filter, so doc 30 is found.
        let mut docs: Vec<Vec<u8>> = (0..40)
            .map(|i| format!("Doc {i}\thttps://x/{i}\tcommon words{}", if i == 30 { " rare" } else { "" }).into_bytes())
            .collect();
        docs.resize(256, Vec::new());
        let kw = keyword::table_from_records(&docs);
        let mut sess = KeywordSession::new(&encode_records(&docs), &encode_records(&kw), &[5u8; 64], String::new()).unwrap();
        let (hits, _) = search(&mut sess, "common rare", &docs, &kw);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].starts_with("Doc 30\t"));
        let (hits, _) = search(&mut sess, "common", &docs, &kw);
        assert_eq!(hits.len(), sess.fetches() as usize, "a common term alone still returns its first results");
    }

    #[test]
    fn rejects_short_secret_and_bad_tables() {
        let docs = encode_records(&table(&["a", "b", "c", "d"]));
        assert!(KeywordSession::new(&docs, &docs, &[0u8; 4], String::new()).is_err());
        assert!(KeywordSession::new(&docs[..5], &docs, &[0u8; 64], String::new()).is_err());
    }
}
