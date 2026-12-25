//! Single-server sublinear PIR, PIANO-style (Zhou et al., IEEE S&P 2024) — **milestone M3 (in progress)** (see
//! `docs/PIR-RESEARCH.md`), building on M2.
//!
//! M3 adds the cryptographic/analysis ingredients: offsets come from a **CSPRF** (BLAKE3 keyed hash), the
//! shared-seed database **permutation** ([`Permutation`]) puts adaptive query streams into the random-query
//! distribution the analysis assumes, and statistical tests check offset uniformity and that the permutation
//! is a bijection. **Still deferred (M6 / external review):** a *formal proof* that the refresh and permutation
//! together give the exact privacy guarantee — until then, treat privacy as empirically sanity-checked, not
//! proven.
//!
//! M2 added the privacy *mechanism*: equations are generated from random seeds (not the fixed diagonal), and
//! after each query the consumed equation is **refreshed** from a backup "conditioned on containing the queried
//! index" so the remaining pool's distribution is not skewed. Each equation and replacement is used at most
//! once. This supports a batch of up to ~sqrt(n) queries per preprocessing.
//!
//! What M2 is NOT (that is M3): a *proof* that the refresh yields exactly the right conditional distribution,
//! and the shared-seed database permutation that makes adaptive (data-dependent) queries look uniform. So M2
//! is "the private-scheme machinery, correct and single-use", not yet a formally argued guarantee.
//!
//! Group operation is XOR over fixed-width records. `n` must be a perfect square and sqrt(n) >= 2.
//!
//! shortcut: the formal privacy proof is pending (M6); the permutation here provides the mechanism, not a
//! proof, and the modulo reductions assume small sqrt_n / n.

/// Derive a 32-byte PRF key from a user-supplied master seed (BLAKE3 is a cryptographic hash).
fn derive_key(master_seed: u64) -> [u8; 32] {
    *blake3::hash(&master_seed.to_le_bytes()).as_bytes()
}

/// CSPRF: the offset chosen within `chunk` by equation `eq_id`, in `[0, sqrt_n)`, keyed by the client's secret
/// `key`. Uses BLAKE3's keyed hash (a PRF/MAC), so a server without the key cannot predict or recognise the
/// offsets — this is the cryptographic replacement for M2's splitmix stand-in.
///
/// shortcut: reducing a 64-bit value mod sqrt_n has negligible modulo bias for the small sqrt_n used here;
/// use rejection sampling if sqrt_n ever approaches 2^64.
fn offset(key: &[u8; 32], eq_id: u64, chunk: usize, sqrt_n: usize) -> usize {
    let mut input = [0u8; 16];
    input[..8].copy_from_slice(&eq_id.to_le_bytes());
    input[8..].copy_from_slice(&(chunk as u64).to_le_bytes());
    let digest = blake3::keyed_hash(key, &input);
    let v = u64::from_le_bytes(digest.as_bytes()[..8].try_into().expect("8 bytes"));
    (v % sqrt_n as u64) as usize
}

/// The `keep` replacement offsets of `chunk`, in a key-secret random order (a PRF-keyed Fisher-Yates over
/// `0..s`). They must look random to the server: the replacement is the one index it sees in the target's chunk,
/// so a fixed order (offset 0, 1, ...) would single that chunk out among the PRF-random offsets of the others.
fn replacement_offsets(key: &[u8; 32], chunk: usize, s: usize, keep: usize) -> Vec<usize> {
    let mut offs: Vec<usize> = (0..s).collect();
    // Counter domain disjoint from Permutation's (that one uses a different key) and from offset() (16-byte input).
    let mut ctr = (1u64 << 62) | ((chunk as u64) << 24);
    for j in (1..s).rev() {
        let r = (prng_u64(key, &mut ctr) % (j as u64 + 1)) as usize;
        offs.swap(j, r);
    }
    offs.truncate(keep);
    offs
}

/// Draw a pseudorandom u64 from `key` at counter `ctr` (BLAKE3 keyed hash), advancing `ctr`.
fn prng_u64(key: &[u8; 32], ctr: &mut u64) -> u64 {
    let digest = blake3::keyed_hash(key, &ctr.to_le_bytes());
    *ctr = ctr.wrapping_add(1);
    u64::from_le_bytes(digest.as_bytes()[..8].try_into().expect("8 bytes"))
}

/// A database permutation derived from a shared seed — PIANO's device for the *adaptive*-query setting: the
/// server stores records in a random permuted order whose seed it shares with the client, so an adaptive
/// sequence of logical queries maps to physical positions distributed as the security analysis assumes.
///
/// Note on scope: the server knows the seed, so the permutation does NOT by itself hide a single logical index
/// — the per-query equation/replacement mechanism (M2) does that. The permutation keeps the *query stream*
/// within the analysed random-query distribution. A formal privacy argument for the adaptive setting is
/// deferred to M6 / external review.
///
/// shortcut: Fisher-Yates with a modulo reduction (negligible bias for small n; use rejection sampling for
/// large n).
pub struct Permutation {
    phys: Vec<usize>, // phys[logical] = the physical slot holding that logical record
}

impl Permutation {
    pub fn from_seed(n: usize, seed: u64) -> Self {
        let key = derive_key(seed ^ 0x5041_524D_5554_4531); // domain-separate from the offset key
        let mut phys: Vec<usize> = (0..n).collect();
        let mut ctr = 0u64;
        for j in (1..n).rev() {
            let r = (prng_u64(&key, &mut ctr) % (j as u64 + 1)) as usize;
            phys.swap(j, r);
        }
        Self { phys }
    }

    /// The physical slot holding logical record `i`.
    pub fn physical(&self, i: usize) -> usize {
        self.phys[i]
    }
}

/// A database of fixed-width records (padded with zero bytes). `n` must be a perfect square.
pub struct SingleServerDb {
    width: usize,
    sqrt_n: usize,
    rows: Vec<Vec<u8>>,
}

impl SingleServerDb {
    pub fn from_records(records: &[Vec<u8>]) -> Self {
        let n = records.len();
        let sqrt_n = (n as f64).sqrt().round() as usize;
        assert_eq!(sqrt_n * sqrt_n, n, "record count must be a perfect square");
        assert!(sqrt_n >= 2, "need sqrt(n) >= 2");
        let width = records.iter().map(Vec::len).max().unwrap_or(0);
        let rows = records
            .iter()
            .map(|r| {
                let mut p = r.clone();
                p.resize(width, 0);
                p
            })
            .collect();
        Self { width, sqrt_n, rows }
    }

    /// Build the server's database in the order given by `perm`: physical slot `perm.physical(i)` holds logical
    /// record `i`. The client uses the same `perm` to translate logical queries (see [`logical_query`]).
    pub fn from_records_with_permutation(records: &[Vec<u8>], perm: &Permutation) -> Self {
        let n = records.len();
        let mut permuted = vec![Vec::new(); n];
        for (logical, rec) in records.iter().enumerate() {
            permuted[perm.physical(logical)] = rec.clone();
        }
        Self::from_records(&permuted)
    }

    fn xor_at(&self, indices: &[usize]) -> Vec<u8> {
        let mut acc = vec![0u8; self.width];
        for &idx in indices {
            for (a, b) in acc.iter_mut().zip(&self.rows[idx]) {
                *a ^= *b;
            }
        }
        acc
    }
}

/// The single server: XOR the records at the given indices. It never learns which record the client wants
/// (one random-looking index per chunk).
pub struct Server<'a> {
    db: &'a SingleServerDb,
}

impl<'a> Server<'a> {
    pub fn new(db: &'a SingleServerDb) -> Self {
        Self { db }
    }

    pub fn answer(&self, indices: &[usize]) -> Vec<u8> {
        self.db.xor_at(indices)
    }
}

/// How many hints to preprocess. Over-provisioned for the prototype; PIANO sizes these by a balls-into-bins
/// argument (O(sqrt(n)) primaries, O(log n) backups/replacements per chunk).
#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub primaries: usize,
    pub backups_per_chunk: usize,
    pub replacements_per_chunk: usize,
}

impl Params {
    /// Generous defaults that make a batch of sqrt(n) queries succeed with very high probability.
    pub fn for_sqrt_n(s: usize) -> Self {
        Self {
            primaries: 8 * s,
            backups_per_chunk: s,
            replacements_per_chunk: s,
        }
    }

    /// PIANO-sized hints: client state O(sqrt(n) log n) records instead of [`for_sqrt_n`](Self::for_sqrt_n)'s
    /// O(n) (whose s backups + s replacements per chunk hold about two copies of the database). Each chunk then
    /// serves `2*log2(n) + 4` queries before the pool is exhausted (queries return `None`; re-preprocess).
    pub fn lean(s: usize) -> Self {
        let n = (s * s).max(2);
        let per_chunk = (2 * (usize::BITS - n.leading_zeros()) as usize + 4).min(s);
        Self {
            primaries: 8 * s,
            backups_per_chunk: per_chunk,
            replacements_per_chunk: per_chunk,
        }
    }
}

/// A hint set is stored as its PRF id, not as its sqrt(n) offsets: offsets are recomputed with the secret key when
/// needed (`eq_offset`). A refreshed equation (from a backup) differs from its id's offsets in exactly one chunk,
/// kept as `patch`. This cuts the saved state from sqrt(n) x 4 bytes per hint to 8-17 bytes per hint plus parity
/// (Simple English Wikipedia keyword table: 272 MB before).
#[derive(PartialEq, Eq)]
struct Equation {
    id: u64,
    patch: Option<(u32, u32)>, // (chunk, offset) that replaces the PRF offset there
    parity: Vec<u8>,
    consumed: bool,
}

#[derive(PartialEq, Eq)]
struct Backup {
    id: u64, // offsets from the PRF; the hole (its chunk in `backups`) is excluded
    parity_without_hole: Vec<u8>,
    consumed: bool,
}

/// Offset of equation `e` in chunk `c`.
fn eq_offset(key: &[u8; 32], s: usize, e: &Equation, c: usize) -> usize {
    match e.patch {
        Some((pc, po)) if pc as usize == c => po as usize,
        _ => offset(key, e.id, c, s),
    }
}

/// PRF id of backup `k` with its hole in chunk `hole` (disjoint from primary ids 0..).
fn backup_id(hole: usize, k: usize) -> u64 {
    (1u64 << 63) | ((hole as u64) << 20) | k as u64
}

#[derive(PartialEq, Eq)]
struct Replacement {
    index: usize,
    value: Vec<u8>,
    consumed: bool,
}

/// Client state after preprocessing. The database is dropped; only these sublinear hints remain. Mutable
/// because querying consumes and refreshes hints.
#[derive(PartialEq, Eq)]
pub struct ClientState {
    sqrt_n: usize,
    key: [u8; 32], // the secret PRF key: hint offsets are derived from it
    equations: Vec<Equation>,
    backups: Vec<Vec<Backup>>, // backups[chunk] -> backups with their hole in `chunk`
    replacements: Vec<Vec<Replacement>>,
}

impl ClientState {
    /// Record width (bytes) of the database these hints were built for: the length of a correct answer.
    pub fn width(&self) -> usize {
        self.equations.first().map_or(0, |e| e.parity.len())
    }

    /// Update the hints for one changed record: `xor` = old record XOR new record (padded to the width). Every
    /// hint whose set contains `index` absorbs the change, so later answers from the NEW table decode correctly,
    /// with no re-download and no new hints (a re-crawl that changed a few records costs only their deltas).
    /// Returns false (and changes nothing) for an index or width that does not fit these hints.
    pub fn apply_xor(&mut self, index: usize, xor: &[u8]) -> bool {
        let s = self.sqrt_n;
        if index >= s * s || xor.len() != self.width() {
            return false;
        }
        let (c, o, key) = (index / s, index % s, self.key);
        for e in self.equations.iter_mut().filter(|e| eq_offset(&key, s, e, c) == o) {
            xor_into(&mut e.parity, xor);
        }
        for (hole, bs) in self.backups.iter_mut().enumerate() {
            if hole != c {
                for b in bs.iter_mut().filter(|b| offset(&key, b.id, c, s) == o) {
                    xor_into(&mut b.parity_without_hole, xor);
                }
            }
        }
        for r in self.replacements[c].iter_mut().filter(|r| r.index == index) {
            xor_into(&mut r.value, xor);
        }
        true
    }

    /// sqrt(n) of the database these hints were built for (so n = sqrt_n^2).
    pub fn sqrt_n(&self) -> usize {
        self.sqrt_n
    }

    /// Serialize the hints (including which ones are consumed) so a client can store them and resume later.
    /// The bytes are SECRET (they hold the client's offsets and parities): keep them on the client only. A
    /// client must save after every [`query_begin`], or a crash could replay a consumed hint (a linkable query).
    pub fn to_bytes(&self) -> Vec<u8> {
        let s = self.sqrt_n;
        let width = self.equations.first().map_or(0, |e| e.parity.len());
        let mut out = b"PST2".to_vec();
        let put = |out: &mut Vec<u8>, v: usize| out.extend_from_slice(&(v as u32).to_le_bytes());
        put(&mut out, s);
        put(&mut out, width);
        out.extend_from_slice(&self.key);
        put(&mut out, self.equations.len());
        for e in &self.equations {
            out.extend_from_slice(&e.id.to_le_bytes());
            match e.patch {
                Some((c, o)) => {
                    out.push(1);
                    put(&mut out, c as usize);
                    put(&mut out, o as usize);
                }
                None => out.push(0),
            }
            out.extend_from_slice(&e.parity);
            out.push(e.consumed as u8);
        }
        for bs in &self.backups {
            put(&mut out, bs.len());
            for b in bs {
                out.extend_from_slice(&b.id.to_le_bytes());
                out.extend_from_slice(&b.parity_without_hole);
                out.push(b.consumed as u8);
            }
        }
        for rs in &self.replacements {
            put(&mut out, rs.len());
            for r in rs {
                put(&mut out, r.index);
                out.extend_from_slice(&r.value);
                out.push(r.consumed as u8);
            }
        }
        out
    }

    /// Inverse of [`to_bytes`](Self::to_bytes). `None` on any truncation or out-of-range value (stored bytes are
    /// not trusted blindly: a corrupt cache must not panic a later query).
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        struct R<'a>(&'a [u8]);
        impl R<'_> {
            fn take(&mut self, k: usize) -> Option<&[u8]> {
                if self.0.len() < k {
                    return None;
                }
                let (a, b) = self.0.split_at(k);
                self.0 = b;
                Some(a)
            }
            fn u(&mut self) -> Option<usize> {
                Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize)
            }
            fn flag(&mut self) -> Option<bool> {
                match self.take(1)?[0] {
                    0 => Some(false),
                    1 => Some(true),
                    _ => None,
                }
            }
            fn u64(&mut self) -> Option<u64> {
                Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
            }
        }
        let mut r = R(buf);
        if r.take(4)? != b"PST2" {
            return None; // includes PST1 (offset-list hints): the caller rebuilds from the tables
        }
        let s = r.u()?;
        let width = r.u()?;
        if !(2..=1 << 16).contains(&s) {
            return None;
        }
        let key: [u8; 32] = r.take(32)?.try_into().ok()?;
        let n_eq = r.u()?;
        let mut equations = Vec::new();
        for _ in 0..n_eq {
            let id = r.u64()?;
            let patch = if r.flag()? {
                let (c, o) = (r.u()?, r.u()?);
                if c >= s || o >= s {
                    return None;
                }
                Some((c as u32, o as u32))
            } else {
                None
            };
            let parity = r.take(width)?.to_vec();
            equations.push(Equation { id, patch, parity, consumed: r.flag()? });
        }
        let mut backups = Vec::with_capacity(s);
        for _ in 0..s {
            let k = r.u()?;
            let mut bs = Vec::new();
            for _ in 0..k {
                let id = r.u64()?;
                let parity_without_hole = r.take(width)?.to_vec();
                bs.push(Backup { id, parity_without_hole, consumed: r.flag()? });
            }
            backups.push(bs);
        }
        let mut replacements = Vec::with_capacity(s);
        for c in 0..s {
            let k = r.u()?;
            let mut rs = Vec::new();
            for _ in 0..k {
                let index = r.u().filter(|&i| i / s == c)?; // must lie in its own chunk
                let value = r.take(width)?.to_vec();
                rs.push(Replacement {
                    index,
                    value,
                    consumed: r.flag()?,
                });
            }
            replacements.push(rs);
        }
        if !r.0.is_empty() {
            return None;
        }
        Some(Self {
            sqrt_n: s,
            key,
            equations,
            backups,
            replacements,
        })
    }
}

/// Preprocess the database into client hints using `master_seed` for all randomness.
pub fn preprocess(db: &SingleServerDb, params: Params, master_seed: u64) -> ClientState {
    let s = db.sqrt_n;
    let key = derive_key(master_seed);

    let equations = (0..params.primaries)
        .map(|k| {
            let indices: Vec<usize> = (0..s).map(|c| c * s + offset(&key, k as u64, c, s)).collect();
            Equation { id: k as u64, patch: None, parity: db.xor_at(&indices), consumed: false }
        })
        .collect();

    let backups = (0..s)
        .map(|hole| {
            (0..params.backups_per_chunk)
                .map(|k| {
                    let id = backup_id(hole, k);
                    let indices: Vec<usize> =
                        (0..s).filter(|&c| c != hole).map(|c| c * s + offset(&key, id, c, s)).collect();
                    Backup { id, parity_without_hole: db.xor_at(&indices), consumed: false }
                })
                .collect()
        })
        .collect();

    // Keep `replacements_per_chunk` distinct, randomly chosen offsets per chunk (values known to the client).
    let replacements = (0..s)
        .map(|c| {
            replacement_offsets(&key, c, s, params.replacements_per_chunk.min(s))
                .into_iter()
                .map(|off| Replacement {
                    index: c * s + off,
                    value: db.rows[c * s + off].clone(),
                    consumed: false,
                })
                .collect()
        })
        .collect();

    ClientState {
        sqrt_n: s,
        key,
        equations,
        backups,
        replacements,
    }
}

/// XOR `src` into `acc` (equal length).
fn xor_into(acc: &mut [u8], src: &[u8]) {
    for (a, b) in acc.iter_mut().zip(src) {
        *a ^= *b;
    }
}

/// Streaming preprocessing (M4): build **exactly the same hints** as [`preprocess`] without ever holding the
/// whole database in memory. Records arrive one at a time from `records` (padded/truncated to `width`) in index
/// order; each is folded into every hint it belongs to and then dropped, so peak memory is O(hints + width),
/// not O(n * width). Identical to the batch build because XOR is order-independent.
pub fn preprocess_streaming(
    n: usize,
    width: usize,
    params: Params,
    master_seed: u64,
    records: impl Iterator<Item = Vec<u8>>,
) -> ClientState {
    preprocess_streaming_keyed(n, width, params, derive_key(master_seed), records)
}

/// [`preprocess_streaming`] with a full 32-byte secret `key` (use this from a browser: a short seed could be
/// brute-forced by the server to recompute the offsets).
pub fn preprocess_streaming_keyed(
    n: usize,
    width: usize,
    params: Params,
    key: [u8; 32],
    records: impl Iterator<Item = Vec<u8>>,
) -> ClientState {
    let s = (n as f64).sqrt().round() as usize;
    assert_eq!(s * s, n, "record count must be a perfect square");
    assert!(s >= 2, "need sqrt(n) >= 2");

    let mut equations: Vec<Equation> = (0..params.primaries)
        .map(|k| Equation { id: k as u64, patch: None, parity: vec![0u8; width], consumed: false })
        .collect();

    let mut backups: Vec<Vec<Backup>> = (0..s)
        .map(|hole| {
            (0..params.backups_per_chunk)
                .map(|k| Backup { id: backup_id(hole, k), parity_without_hole: vec![0u8; width], consumed: false })
                .collect()
        })
        .collect();

    let keep = params.replacements_per_chunk.min(s);
    let mut replacements: Vec<Vec<Replacement>> = (0..s)
        .map(|c| {
            replacement_offsets(&key, c, s, keep)
                .into_iter()
                .map(|off| Replacement {
                    index: c * s + off,
                    value: vec![0u8; width],
                    consumed: false,
                })
                .collect()
        })
        .collect();

    // One chunk (sqrt(n) records) at a time: each hint reads exactly the one record it holds in that chunk, so
    // the work is O(hints x sqrt(n)) instead of testing every hint against every record (O(hints x n), hours for
    // a million records).
    let mut rows: Vec<Vec<u8>> = Vec::with_capacity(s);
    let mut count = 0usize;
    for rec in records {
        let mut row = rec;
        row.resize(width, 0);
        rows.push(row);
        count += 1;
        if rows.len() < s {
            continue;
        }
        let c = count / s - 1;
        for eq in equations.iter_mut() {
            xor_into(&mut eq.parity, &rows[offset(&key, eq.id, c, s)]);
        }
        for (hole, bs) in backups.iter_mut().enumerate() {
            if hole != c {
                for b in bs.iter_mut() {
                    xor_into(&mut b.parity_without_hole, &rows[offset(&key, b.id, c, s)]);
                }
            }
        }
        for r in replacements[c].iter_mut() {
            r.value = rows[r.index - c * s].clone();
        }
        rows.clear();
    }
    assert!(count == n && rows.is_empty(), "stream must yield exactly n records");

    ClientState {
        sqrt_n: s,
        key,
        equations,
        backups,
        replacements,
    }
}

/// What the client sends the server for one query, plus the client-side secrets to finish it. In a split
/// (browser) deployment, **only [`PendingQuery::indices`] crosses the network** — `parity`, `r_value`,
/// `chunk` and `off` are the client's secret recovery state and must never leave it.
pub struct PendingQuery {
    indices: Vec<usize>,
    parity: Vec<u8>,
    r_value: Vec<u8>,
    chunk: usize,
    off: usize,
}

impl PendingQuery {
    /// The index batch to hand to [`Server::answer`]: one index per chunk, the real target hidden among them
    /// (the server sees one index per chunk and cannot tell which record is wanted).
    pub fn indices(&self) -> &[usize] {
        &self.indices
    }
}

/// An index batch with the shape of a real query (one uniformly random index per chunk) that fetches nothing,
/// for when [`query_begin`] returns `None`: sending it instead of stopping keeps a search's request count and
/// shape independent of which records ran out of hints. `noise` is fresh secret randomness, 4 bytes per chunk
/// (`None` if shorter). A real batch's per-chunk offsets are PRF outputs, so the server cannot tell the two apart.
pub fn fake_indices(sqrt_n: usize, noise: &[u8]) -> Option<Vec<usize>> {
    let (words, _) = noise.get(..4 * sqrt_n)?.as_chunks::<4>();
    Some(words.iter().enumerate().map(|(c, w)| c * sqrt_n + u32::from_le_bytes(*w) as usize % sqrt_n).collect())
}

/// First half of a private fetch: consume the hints selecting record `i` and return the [`PendingQuery`] (the
/// index batch to send plus the secrets to finish). `None` when the hint pool is exhausted (raise [`Params`],
/// or re-preprocess). Pair with [`query_finish`]; [`query`] does both at once when the server is local.
pub fn query_begin(state: &mut ClientState, i: usize) -> Option<PendingQuery> {
    let s = state.sqrt_n;
    let chunk = i / s;
    let off = i % s;

    // 1. Consume a primary equation that selects index i (`None` => the hint pool is exhausted).
    let key = state.key;
    let pos = state
        .equations
        .iter()
        .position(|e| !e.consumed && eq_offset(&key, s, e, chunk) == off)?;
    let offsets: Vec<usize> = (0..s).map(|c| eq_offset(&key, s, &state.equations[pos], c)).collect();
    let parity = state.equations[pos].parity.clone();
    state.equations[pos].consumed = true;

    // 2. Consume a replacement in this chunk, distinct from i.
    let rpos = state.replacements[chunk]
        .iter()
        .position(|r| !r.consumed && r.index != i)?;
    let r_index = state.replacements[chunk][rpos].index;
    let r_value = state.replacements[chunk][rpos].value.clone();
    state.replacements[chunk][rpos].consumed = true;

    // 3. Build the index batch with i swapped for the replacement (server sees one index per chunk).
    let indices: Vec<usize> = (0..s)
        .map(|c| if c == chunk { r_index } else { c * s + offsets[c] })
        .collect();

    Some(PendingQuery {
        indices,
        parity,
        r_value,
        chunk,
        off,
    })
}

/// Second half of a private fetch: given the server's answer to [`PendingQuery::indices`], recover record `i`
/// and refresh the consumed hints. `y_prime` must be the server's XOR over exactly those indices.
/// Returns an EMPTY record when `y_prime` is not exactly one record wide (a broken or hostile answer): nothing
/// is recovered and no hint is refreshed from it, so a bad answer can never be stored in the saved hints.
pub fn query_finish(state: &mut ClientState, pending: PendingQuery, y_prime: &[u8]) -> Vec<u8> {
    query_finish_checked(state, pending, y_prime, |_, _| true)
}

/// [`query_finish`] that first asks `accept(index, record)` whether the recovered record is genuine (e.g. against a
/// [`wire::record_digest`](crate::wire::record_digest) kept from the download). A rejected record is returned as
/// EMPTY and refreshes no hint, so a wrong answer is neither shown nor stored.
pub fn query_finish_checked(
    state: &mut ClientState,
    pending: PendingQuery,
    y_prime: &[u8],
    accept: impl Fn(usize, &[u8]) -> bool,
) -> Vec<u8> {
    if y_prime.len() != pending.parity.len() {
        return Vec::new();
    }
    // 4. Recover: X_i = parity XOR y' XOR X_r.
    let xi: Vec<u8> = pending
        .parity
        .iter()
        .zip(y_prime)
        .zip(&pending.r_value)
        .map(|((&p, &y), &r)| p ^ y ^ r)
        .collect();
    if !accept(pending.chunk * state.sqrt_n + pending.off, &xi) {
        return Vec::new();
    }

    // 5. Refresh: turn a backup (hole in this chunk) into a fresh equation that contains i, using the X_i we
    //    just learned. This keeps the pool's size and distribution rather than skewing it.
    if let Some(bpos) = state.backups[pending.chunk].iter().position(|b| !b.consumed) {
        let id = state.backups[pending.chunk][bpos].id;
        let base = state.backups[pending.chunk][bpos].parity_without_hole.clone();
        state.backups[pending.chunk][bpos].consumed = true;
        let new_parity: Vec<u8> = base.iter().zip(&xi).map(|(&a, &b)| a ^ b).collect();
        // The backup's PRF offsets everywhere except its hole, which becomes the queried offset.
        let patch = Some((pending.chunk as u32, pending.off as u32));
        state.equations.push(Equation { id, patch, parity: new_parity, consumed: false });
    }

    xi
}

/// Privately fetch record `i`: one server round-trip, then refresh the consumed hints. Returns `None` when the
/// provisioned hint pool is exhausted (raise [`Params`], or re-preprocess) — it never answers non-privately.
/// Thin wrapper over [`query_begin`] + [`query_finish`] for a local server; a networked (browser) client runs
/// the two halves around its own transport.
pub fn query(state: &mut ClientState, i: usize, server: &Server) -> Option<Vec<u8>> {
    let pending = query_begin(state, i)?;
    let y_prime = server.answer(&pending.indices);
    Some(query_finish(state, pending, &y_prime))
}

/// Fetch logical record `i` through a shared permutation: translate to its physical slot, then run [`query`].
/// `None` if the hint pool is exhausted (see [`query`]).
pub fn logical_query(
    state: &mut ClientState,
    perm: &Permutation,
    i: usize,
    server: &Server,
) -> Option<Vec<u8>> {
    query(state, perm.physical(i), server)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delta_updates_hints_so_the_new_table_decodes() {
        let old: Vec<Vec<u8>> = (0..64).map(|k| format!("record-{k:03}").into_bytes()).collect();
        let mut new = old.clone();
        new[5] = b"changed-05".to_vec();
        new[40] = b"other-0040".to_vec();
        let delta = crate::wire::encode_delta(&old, &new).unwrap();
        let (_, _, entries) = crate::wire::decode_delta(&delta).unwrap();
        assert_eq!(entries.len(), 2, "only changed records travel");
        let mut st = preprocess(&SingleServerDb::from_records(&old), Params::lean(8), 11);
        for e in &entries {
            assert!(st.apply_xor(e.index, &e.xor));
        }
        let db = SingleServerDb::from_records(&new);
        for i in [5, 40, 6, 63] {
            let q = query_begin(&mut st, i).unwrap();
            let ans = Server::new(&db).answer(q.indices());
            let mut want = new[i].clone();
            want.resize(db.width, 0);
            assert_eq!(query_finish(&mut st, q, &ans), want, "record {i}");
        }
        assert_eq!(crate::wire::apply_delta(&old, &delta).unwrap(), new);
        assert!(crate::wire::encode_delta(&old, &old[..63]).is_none(), "shape changed: no delta");
    }

    #[test]
    fn a_wrong_length_answer_is_rejected_and_hints_stay_restorable() {
        let d = db(64);
        let mut st = preprocess(&d, Params::lean(8), 7);
        let q = query_begin(&mut st, 5).unwrap();
        let full = Server::new(&d).answer(q.indices());
        assert!(query_finish(&mut st, q, &full[..full.len() - 3]).is_empty());
        assert!(ClientState::from_bytes(&st.to_bytes()).is_some(), "saved hints still load");
        let q = query_begin(&mut st, 5).unwrap();
        let full = Server::new(&d).answer(q.indices());
        assert_eq!(query_finish(&mut st, q, &full), want(5, d.width), "later queries still work");
    }

    #[test]
    fn fake_batch_has_one_in_range_index_per_chunk() {
        let noise: Vec<u8> = (0..64u8).map(|b| b.wrapping_mul(37)).collect();
        let f = fake_indices(16, &noise).unwrap();
        assert_eq!(f.len(), 16);
        assert!(f.iter().enumerate().all(|(c, &i)| i / 16 == c), "{f:?}");
        assert!(fake_indices(16, &noise[..63]).is_none(), "too little noise");
    }

    fn db(n: usize) -> SingleServerDb {
        let records: Vec<Vec<u8>> = (0..n).map(|k| format!("record-{k:03}").into_bytes()).collect();
        SingleServerDb::from_records(&records)
    }

    fn want(i: usize, width: usize) -> Vec<u8> {
        let mut w = format!("record-{i:03}").into_bytes();
        w.resize(width, 0);
        w
    }

    #[test]
    fn batch_of_distinct_queries_all_correct() {
        let db = db(16);
        let s = 4;
        let mut state = preprocess(&db, Params::for_sqrt_n(s), 0xDEAD_BEEF);
        let server = Server::new(&db);
        // includes two queries in the same chunk (0 and 1) to exercise refresh + repeated consumption.
        for &i in &[0usize, 1, 5, 10, 15] {
            let got = query(&mut state, i, &server).expect("within budget");
            assert_eq!(got, want(i, got.len()), "record {i}");
        }
    }

    // The begin/finish split (used by the networked/browser client) must return the same records as query(),
    // exposing only the index batch to the "server".
    #[test]
    fn split_query_roundtrip_matches_query() {
        let db = db(16);
        let s = 4;
        let mut state = preprocess(&db, Params::for_sqrt_n(s), 0xABCD_1234);
        let server = Server::new(&db);
        for &i in &[0usize, 3, 7, 11] {
            let pending = query_begin(&mut state, i).expect("within budget");
            assert_eq!(pending.indices().len(), s, "server sees one index per chunk");
            let y_prime = server.answer(pending.indices()); // the only data that crosses the network
            let got = query_finish(&mut state, pending, &y_prime);
            assert_eq!(got, want(i, got.len()), "split record {i}");
        }
    }

    // Property-style: across many random databases and query batches (within the ~sqrt(n) budget), every PIR
    // query must return exactly the stored record. Seeded splitmix64 so any failure reproduces; no extra deps.
    #[test]
    fn randomized_queries_roundtrip() {
        let mut rng = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        for _ in 0..40 {
            let s = 2 + (next() % 7) as usize; // sqrt(n) in 2..=8
            let n = s * s;
            let width = 1 + (next() % 48) as usize;
            let mut records: Vec<Vec<u8>> = Vec::with_capacity(n);
            for _ in 0..n {
                let mut rec = Vec::with_capacity(width);
                for _ in 0..width {
                    rec.push((next() & 0xff) as u8);
                }
                records.push(rec);
            }
            let db = SingleServerDb::from_records(&records);
            let mut state = preprocess(&db, Params::for_sqrt_n(s), next());
            let server = Server::new(&db);
            // Distinct indices within the per-preprocessing budget (~sqrt(n) = s).
            let mut picked = std::collections::HashSet::new();
            while picked.len() < s {
                picked.insert((next() % n as u64) as usize);
            }
            for i in picked {
                let got = query(&mut state, i, &server).expect("within budget");
                let mut expect = records[i].clone();
                expect.resize(got.len(), 0);
                assert_eq!(got, expect, "n={n} width={width} index={i}");
            }
        }
    }

    // V4: exhausting the provisioned hint pool must return None (re-preprocess), never panic.
    #[test]
    fn query_returns_none_when_hints_exhausted_instead_of_panicking() {
        let db = db(16);
        let mut state = preprocess(&db, Params::for_sqrt_n(4), 123);
        let server = Server::new(&db);
        let mut got_none = false;
        for _ in 0..200 {
            if query(&mut state, 0, &server).is_none() {
                got_none = true;
                break;
            }
        }
        assert!(got_none, "exhausting the hint pool must yield None, not panic");
    }

    #[test]
    fn saved_hints_store_ids_not_offsets() {
        let n = 64 * 64;
        let recs: Vec<Vec<u8>> = (0..n).map(|k| (k as u32).to_le_bytes().repeat(4)).collect();
        let db = SingleServerDb::from_records(&recs);
        let mut st = preprocess(&db, Params::lean(64), 3);
        for i in [5, 900, 4095] {
            let q = query_begin(&mut st, i).unwrap();
            let ans = Server::new(&db).answer(q.indices());
            assert_eq!(query_finish(&mut st, q, &ans), recs[i], "record {i}");
        }
        let bytes = st.to_bytes();
        let hints = st.equations.len() + st.backups.iter().map(Vec::len).sum::<usize>();
        let old = hints * 64 * 4; // the offset lists alone in the old encoding
        assert!(bytes.len() < old / 4, "{} bytes vs {} for offsets alone", bytes.len(), old);
        let mut back = ClientState::from_bytes(&bytes).unwrap();
        let q = query_begin(&mut back, 900).unwrap(); // a refreshed (patched) hint may serve this
        let ans = Server::new(&db).answer(q.indices());
        assert_eq!(query_finish(&mut back, q, &ans), recs[900], "after a restore");
        assert!(ClientState::from_bytes(b"PST1").is_none(), "old saved hints are refused (rebuilt)");
    }

    #[test]
    fn query_refreshes_an_equation_containing_i() {
        let db = db(16);
        let mut state = preprocess(&db, Params::for_sqrt_n(4), 1);
        let server = Server::new(&db);
        let i = 6usize; // chunk 1, offset 2
        let before = state.equations.len();
        let _ = query(&mut state, i, &server);
        // A fresh, unconsumed equation that selects i exists (the refreshed one).
        let refreshed = state
            .equations
            .iter()
            .any(|e| !e.consumed && eq_offset(&state.key, 4, e, i / 4) == i % 4);
        assert!(refreshed, "refresh must leave an equation covering i");
        assert_eq!(state.equations.len(), before + 1, "refresh adds one equation");
    }

    #[test]
    fn each_equation_used_at_most_once() {
        // After a batch, the number of consumed primaries equals the number of queries (no double-spend).
        let db = db(16);
        let mut state = preprocess(&db, Params::for_sqrt_n(4), 99);
        let server = Server::new(&db);
        let batch = [2usize, 7, 8, 13];
        for &i in &batch {
            let _ = query(&mut state, i, &server);
        }
        let consumed = state.equations.iter().filter(|e| e.consumed).count();
        assert_eq!(consumed, batch.len());
    }

    #[test]
    fn csprf_offsets_are_roughly_uniform() {
        // Empirical sanity check (NOT a proof): the CSPRF's per-chunk offset is ~uniform over [0, s). This is
        // the randomness the server-visible indices depend on; a broken PRF would show as skew here.
        let key = derive_key(2026);
        let s = 16usize;
        let trials = 16_000u64;
        let mut counts = vec![0usize; s];
        for eq_id in 0..trials {
            counts[offset(&key, eq_id, 0, s)] += 1;
        }
        let expected = trials as f64 / s as f64; // 1000 per bucket
        for (off, &c) in counts.iter().enumerate() {
            let c = c as f64;
            assert!(
                c > expected * 0.75 && c < expected * 1.25,
                "offset {off}: {c} far from {expected}"
            );
        }
    }

    #[test]
    fn permutation_is_a_bijection() {
        let perm = Permutation::from_seed(100, 42);
        let mut seen = vec![false; 100];
        for i in 0..100 {
            let p = perm.physical(i);
            assert!(!seen[p], "physical slot {p} assigned twice");
            seen[p] = true;
        }
        assert!(seen.into_iter().all(|b| b), "every slot must be used");
    }

    #[test]
    fn permuted_scheme_recovers_logical_records() {
        let records: Vec<Vec<u8>> = (0..16).map(|k| format!("record-{k:03}").into_bytes()).collect();
        let perm = Permutation::from_seed(16, 0x5EED);
        let db = SingleServerDb::from_records_with_permutation(&records, &perm);
        let mut state = preprocess(&db, Params::for_sqrt_n(4), 7);
        let server = Server::new(&db);
        // An arbitrary (adaptive-looking) logical order; each must come back correct through the permutation.
        for &i in &[3usize, 9, 0, 15, 6] {
            let got = logical_query(&mut state, &perm, i, &server).expect("within budget");
            let mut want = format!("record-{i:03}").into_bytes();
            want.resize(got.len(), 0);
            assert_eq!(got, want, "logical {i}");
        }
    }

    #[test]
    fn streaming_builds_identical_hints() {
        let records: Vec<Vec<u8>> = (0..16).map(|k| format!("rec-{k:04}").into_bytes()).collect();
        let width = records.iter().map(Vec::len).max().unwrap();
        let params = Params::for_sqrt_n(4);
        let seed = 123;
        let batch = preprocess(&SingleServerDb::from_records(&records), params, seed);
        let streamed = preprocess_streaming(16, width, params, seed, records.iter().cloned());
        assert!(
            batch == streamed,
            "streaming must build byte-identical hints to the batch build"
        );
    }

    #[test]
    fn streamed_hints_answer_queries() {
        let records: Vec<Vec<u8>> = (0..16).map(|k| format!("rec-{k:04}").into_bytes()).collect();
        let width = records.iter().map(Vec::len).max().unwrap();
        let db = SingleServerDb::from_records(&records);
        let mut state = preprocess_streaming(16, width, Params::for_sqrt_n(4), 55, records.iter().cloned());
        let server = Server::new(&db);
        for i in [2usize, 7, 11] {
            let got = query(&mut state, i, &server).expect("within budget");
            let mut w = format!("rec-{i:04}").into_bytes();
            w.resize(got.len(), 0);
            assert_eq!(got, w, "record {i}");
        }
    }

    #[test]
    fn end_to_end_private_search_over_term_index() {
        // Full M5 path: public term->row directory, permuted + streamed index, private logical query.
        let terms = [
            "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p",
        ];
        let width = 8;
        let results: Vec<Vec<u8>> = terms
            .iter()
            .map(|t| {
                let mut v = format!("R-{t}").into_bytes();
                v.resize(width, 0);
                v
            })
            .collect();
        let perm = Permutation::from_seed(16, 1);
        let mut permuted = vec![Vec::new(); 16];
        for (logical, rec) in results.iter().enumerate() {
            permuted[perm.physical(logical)] = rec.clone();
        }
        let db = SingleServerDb::from_records(&permuted);
        let mut state = preprocess_streaming(16, width, Params::for_sqrt_n(4), 2, permuted.iter().cloned());
        let server = Server::new(&db);

        let q = "k";
        let row = terms.iter().position(|&t| t == q).unwrap();
        let got = logical_query(&mut state, &perm, row, &server).expect("within budget");
        let mut want = format!("R-{q}").into_bytes();
        want.resize(got.len(), 0);
        assert_eq!(got, want);
    }

    // Regression: the index sent in the target's chunk (the replacement) must not be predictable. It used to be
    // offset 0 on a chunk's first query, singling that chunk out. Over many keys it should be ~uniform.
    #[test]
    fn replacement_offset_in_target_chunk_is_not_fixed() {
        let s = 8;
        let d = db(s * s);
        let mut zero = 0;
        let trials = 400;
        for seed in 0..trials {
            let mut st = preprocess(&d, Params::for_sqrt_n(s), seed);
            let i = 3 * s + 5; // chunk 3
            let p = query_begin(&mut st, i).expect("budget");
            if p.indices()[3].is_multiple_of(s) {
                zero += 1;
            }
        }
        // Uniform would give ~trials/s = 50; the old fixed order gave 400.
        assert!(
            zero < trials / 4,
            "replacement offset 0 in {zero}/{trials} trials: predictable"
        );
    }

    #[test]
    fn state_bytes_roundtrip_and_resume() {
        let n = 64;
        let d = db(n);
        let server = Server::new(&d);
        let mut st = preprocess(&d, Params::lean(8), 9);
        assert_eq!(query(&mut st, 10, &server), Some(want(10, d.width)));
        let bytes = st.to_bytes();
        let mut back = ClientState::from_bytes(&bytes).expect("decodes");
        assert!(back == st, "roundtrip must be exact, consumed flags included");
        for i in [11usize, 40, 63] {
            assert_eq!(
                query(&mut back, i, &server),
                Some(want(i, d.width)),
                "record {i} after resume"
            );
        }
        assert!(
            ClientState::from_bytes(&bytes[..bytes.len() - 1]).is_none(),
            "truncated"
        );
        assert!(ClientState::from_bytes(b"nope").is_none());
    }

    #[test]
    fn lean_params_shrink_state_and_still_answer() {
        // Savings grow with n: per-chunk pool is 2*log2(n)+4 vs sqrt(n) (34 vs 128 here).
        let n = 16384;
        let d = db(n);
        let server = Server::new(&d);
        let full = preprocess(&d, Params::for_sqrt_n(128), 4).to_bytes().len();
        let mut lean = preprocess(&d, Params::lean(128), 4);
        assert!(
            lean.to_bytes().len() * 2 < full,
            "lean state should be well under half the full state"
        );
        for i in (0..n).step_by(547) {
            assert_eq!(query(&mut lean, i, &server), Some(want(i, d.width)), "record {i}");
        }
    }
}
