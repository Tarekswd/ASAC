//! Measure the hint-exhaustion leak of preprocessing PIR (PIR-SECURITY O9) and what the fix costs.
//!
//! A server watches a client's private keyword searches. It sees only what crosses the wire: how many PIR
//! lookups each search sends, and when the client downloads a table again. It never sees which records are
//! fetched. Can it still tell a user who REPEATS one search (R) from a user who searches RANDOM terms (U)?
//!
//! - `old` policy (what ASAC did before 2026-12-22): when a record's hints run out, stop the search, download
//!   that table again, and repeat the whole search. A repeated search drains one chunk's hints, so R runs out
//!   much sooner than U, and the server sees it.
//! - `new` policy (ASAC now): a lookup with no hints left sends a fake request of the same shape (that result
//!   is lost), and tables are rebuilt after a fixed number of searches set by the table size alone.
//!
//! The server's guess is a threshold on the number of table downloads in a run, trained on half the runs and
//! tested on the other half. Advantage = 2 x accuracy - 1 (0 = coin flip, 1 = always right). Real PIANO code and
//! ASAC's real parameters: keyword table 5929 buckets, document table 256 records, `Params::lean`, 3 keyword +
//! 10 document lookups per search.
//!
//! Run: `cargo run -p asac-pir --example exhaustion_leak --release [runs] [searches]`
//! Cost curve: `... --example exhaustion_leak --release curve [runs] [searches]` - the fixed schedule's rebuild
//! period (scaled from ASAC's default) against real results lost and bytes downloaded. Privacy does not depend on
//! the period (the schedule never depends on what was searched), so the period only trades loss for bandwidth.
//! Each period is run twice: `current` (padding lookups spend hints, as ASAC does now) and `free` (padding lookups
//! are fake requests that spend nothing, and a record already fetched this session is served from a local cache
//! behind a fake request). A real PIANO request is one PRF-random index per chunk, the same distribution as a fake
//! one, so `free` keeps the wire trace identical while spending hints only on genuinely new real lookups.

use asac_pir::single_server::{preprocess, query_begin, query_finish, ClientState, Params, Server, SingleServerDb};

const KW_N: usize = 5929; // 77^2: ASAC's live keyword table (RUN-LIVE 2026-12-22)
const DOC_N: usize = 256; // keyword::MIN_DOC_RECORDS
const TERMS: usize = 3;
const DOCS_PER_SEARCH: usize = 10;
const REAL_RESULTS: usize = 3; // documents a repeated search keeps returning

/// splitmix64: deterministic randomness for the simulated users and keys (simulation only).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

struct Table {
    db: SingleServerDb,
    s: usize,
}

impl Table {
    fn new(n: usize) -> Self {
        let recs: Vec<Vec<u8>> = (0..n).map(|i| (i as u64).to_le_bytes().to_vec()).collect();
        Self { db: SingleServerDb::from_records(&recs), s: (n as f64).sqrt() as usize }
    }
    fn hints(&self, rng: &mut Rng) -> ClientState {
        preprocess(&self.db, Params::lean(self.s), rng.next())
    }
    /// One private lookup; `false` if the hints for `i` ran out (no request could be built).
    fn lookup(&self, st: &mut ClientState, i: usize) -> bool {
        match query_begin(st, i) {
            Some(q) => {
                let ans = Server::new(&self.db).answer(q.indices());
                query_finish(st, q, &ans);
                true
            }
            None => false,
        }
    }
}

/// One search's lookups: (keyword buckets, document indices). `repeat` = the same search every time.
fn plan(rng: &mut Rng, repeat: bool, fixed: &(Vec<usize>, Vec<usize>)) -> (Vec<usize>, Vec<usize>) {
    if repeat {
        // The same term bucket plus random dummy slots; the same real results plus random dummy documents.
        let mut kw = vec![fixed.0[0]];
        kw.extend((1..TERMS).map(|_| rng.below(KW_N)));
        let mut docs = fixed.1.clone();
        docs.extend((REAL_RESULTS..DOCS_PER_SEARCH).map(|_| rng.below(DOC_N)));
        (kw, docs)
    } else {
        ((0..TERMS).map(|_| rng.below(KW_N)).collect(), (0..DOCS_PER_SEARCH).map(|_| rng.below(DOC_N)).collect())
    }
}

struct Outcome {
    downloads: usize, // what the server can count
    lost: usize,      // real results lost to fake requests (new policy's cost)
    real: usize,
    kw_downloads: usize,
}

/// ASAC's default schedule (asac-web `refresh_every`): half a chunk's spare hints, per table.
fn default_every(t: &Table) -> usize {
    (Params::lean(t.s).replacements_per_chunk / 2).max(1)
}

/// Table sizes on the wire, live corpus 2026-12-21 (RUN-LIVE): documents 26 628 B, keyword table 3 486 256 B.
const DOC_BYTES: f64 = 26_628.0;
const KW_BYTES: f64 = 3_486_256.0;

fn curve(runs: usize, searches: usize) {
    let (kw, docs) = (Table::new(KW_N), Table::new(DOC_N));
    let (dk, dd) = (default_every(&kw), default_every(&docs));
    println!("cost curve: {runs} runs per user type, {searches} searches; default periods keyword {dk}, documents {dd}\n");
    println!("lost real results, repeating user R / random user U, per policy:");
    println!("{:>7} {:>9} {:>9} {:>19} {:>19} {:>19} {:>8}", "scale", "kw per.", "doc per.", "current R / U", "free pad R / U", "pad+cache R / U", "MB/100");
    for scale in [1.0, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0, 16.0, f64::INFINITY] {
        let p = |d: usize| if scale.is_finite() { ((d as f64 * scale).round() as usize).max(1) } else { usize::MAX };
        let every = (p(dk), p(dd));
        // lost/real indexed [policy][user]: user 0 = repeating, 1 = random.
        let (mut lost, mut real, mut bytes) = ([[0usize; 2]; 3], [[0usize; 2]; 3], 0.0);
        for r in 0..runs {
            for (f, free) in [0u8, 1, 2].into_iter().enumerate() {
                for (k, repeat) in [true, false].into_iter().enumerate() {
                    let o = run(&kw, &docs, repeat, true, free, searches, (r as u64) << 1 | u64::from(repeat), every);
                    lost[f][k] += o.lost;
                    real[f][k] += o.real;
                    if free == 0 {
                        bytes += o.kw_downloads as f64 * KW_BYTES + (o.downloads - o.kw_downloads) as f64 * DOC_BYTES;
                    }
                }
            }
        }
        let pct = |f: usize, k: usize| 100.0 * lost[f][k] as f64 / real[f][k].max(1) as f64;
        let show = |v: usize| if v == usize::MAX { "never".to_string() } else { v.to_string() };
        println!(
            "{:>7} {:>9} {:>9} {:>8.2}% / {:>6.2}% {:>8.2}% / {:>6.2}% {:>8.2}% / {:>6.2}% {:>8.2}",
            if scale.is_finite() { format!("{scale}x") } else { "-".into() },
            show(every.0),
            show(every.1),
            pct(0, 0),
            pct(0, 1),
            pct(1, 0),
            pct(1, 1),
            pct(2, 0),
            pct(2, 1),
            bytes / (2 * runs) as f64 / searches as f64 * 100.0 / 1e6
        );
    }
    println!("\n(lost = real results replaced by same-shaped fake requests because their hints ran out before the next");
    println!(" scheduled rebuild; the server cannot tell which. MB counts table downloads only, not lookups.)");
}

/// `every`: rebuild periods (keyword, documents) in searches for the new policy; `usize::MAX` = never.
/// `free`: 0 = padding spends hints (ASAC now), 1 = padding is fake (spends nothing), 2 = 1 + a session cache of
/// records already recovered (a repeat is served locally behind a fake request).
#[allow(clippy::too_many_arguments)] // a simulation knob list
fn run(kw: &Table, docs: &Table, repeat: bool, new_policy: bool, free: u8, searches: usize, seed: u64, every: (usize, usize)) -> Outcome {
    let mut rng = Rng(seed);
    let fixed = (vec![rng.below(KW_N)], (0..REAL_RESULTS).map(|k| k * docs.s + rng.below(docs.s)).collect());
    let (mut kh, mut dh) = (kw.hints(&mut rng), docs.hints(&mut rng));
    let mut out = Outcome { downloads: 0, lost: 0, real: 0, kw_downloads: 0 };
    let mut cache: std::collections::HashSet<(u8, usize)> = Default::default(); // records already recovered
    for n in 1..=searches {
        let (kws, ds) = plan(&mut rng, repeat, &fixed);
        if new_policy {
            for (j, &b) in kws.iter().enumerate() {
                let real = j == 0;
                if free > 0 && (!real || (free == 2 && cache.contains(&(0, b)))) {
                    out.real += usize::from(real); // fake request on the wire; the record is cached or unneeded
                    continue;
                }
                let ok = kw.lookup(&mut kh, b);
                out.real += usize::from(real);
                out.lost += usize::from(real && !ok);
                if free == 2 && ok { cache.insert((0, b)); }
            }
            for (j, &d) in ds.iter().enumerate() {
                let real = j < REAL_RESULTS;
                if free > 0 && (!real || (free == 2 && cache.contains(&(1, d)))) {
                    out.real += usize::from(real);
                    continue;
                }
                let ok = docs.lookup(&mut dh, d);
                out.real += usize::from(real);
                out.lost += usize::from(real && !ok);
                if free == 2 && ok { cache.insert((1, d)); }
            }
            // Scheduled rebuilds: the same for every user, whatever they searched.
            if n % every.0 == 0 { kh = kw.hints(&mut rng); out.downloads += 1; out.kw_downloads += 1; }
            if n % every.1 == 0 { dh = docs.hints(&mut rng); out.downloads += 1; }
        } else {
            // Old: on a failed lookup, download that table again and redo the whole search (up to twice).
            for _attempt in 0..3 {
                let kw_ok = kws.iter().all(|&b| kw.lookup(&mut kh, b));
                if !kw_ok { kh = kw.hints(&mut rng); out.downloads += 1; continue; }
                let docs_ok = ds.iter().all(|&d| docs.lookup(&mut dh, d));
                if !docs_ok { dh = docs.hints(&mut rng); out.downloads += 1; continue; }
                break;
            }
        }
    }
    out
}

/// Best threshold rule "R if downloads >= t" (or <= t) on `train`, scored on `test`. Returns accuracy.
fn threshold_accuracy(train: &[(usize, bool)], test: &[(usize, bool)]) -> f64 {
    let max = train.iter().chain(test).map(|p| p.0).max().unwrap_or(0);
    let acc = |set: &[(usize, bool)], t: usize, ge: bool| {
        set.iter().filter(|&&(d, r)| ((d >= t) == ge) == r).count() as f64 / set.len() as f64
    };
    let (t, ge) = (0..=max + 1)
        .flat_map(|t| [(t, true), (t, false)])
        .max_by(|a, b| acc(train, a.0, a.1).total_cmp(&acc(train, b.0, b.1)))
        .unwrap();
    acc(test, t, ge)
}

fn main() {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("curve") {
        args.next();
        let runs = args.next().and_then(|a| a.parse().ok()).unwrap_or(40);
        let searches = args.next().and_then(|a| a.parse().ok()).unwrap_or(120);
        return curve(runs, searches);
    }
    let runs: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(100);
    let searches: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(60);
    let (kw, docs) = (Table::new(KW_N), Table::new(DOC_N));
    println!("hint-exhaustion leak: {runs} runs per user type, {searches} searches per run");
    println!("tables: keyword n={KW_N}, documents n={DOC_N}; per search {TERMS} keyword + {DOCS_PER_SEARCH} document lookups\n");
    println!("{:<6} {:>14} {:>14} {:>10} {:>10} {:>12}", "policy", "R downloads", "U downloads", "accuracy", "advantage", "R lost");
    for new_policy in [false, true] {
        let mut samples: Vec<(usize, bool)> = Vec::new();
        let (mut lost, mut real, mut sum) = (0, 0, [0usize; 2]);
        for r in 0..runs {
            for repeat in [true, false] {
                let every = (default_every(&kw), default_every(&docs));
                let o = run(&kw, &docs, repeat, new_policy, 0, searches, (r as u64) << 1 | u64::from(repeat), every);
                samples.push((o.downloads, repeat));
                sum[usize::from(!repeat)] += o.downloads;
                if repeat {
                    lost += o.lost;
                    real += o.real;
                }
            }
        }
        let (train, test): (Vec<_>, Vec<_>) = samples.iter().enumerate().partition(|(i, _)| i % 4 < 2);
        let strip = |v: Vec<(usize, &(usize, bool))>| v.into_iter().map(|(_, s)| *s).collect::<Vec<_>>();
        let acc = threshold_accuracy(&strip(train), &strip(test));
        println!(
            "{:<6} {:>14.2} {:>14.2} {:>9.1}% {:>10.2} {:>11}",
            if new_policy { "new" } else { "old" },
            sum[0] as f64 / runs as f64,
            sum[1] as f64 / runs as f64,
            100.0 * acc,
            2.0 * acc - 1.0,
            if new_policy { format!("{:.2}%", 100.0 * lost as f64 / real.max(1) as f64) } else { "-".to_string() }
        );
    }
    println!("\n(downloads = mean table re-downloads per run, the only signal here; R lost = real results the new");
    println!(" policy replaced with fake requests because their hints ran out before the scheduled rebuild)");
}
