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
}

fn run(kw: &Table, docs: &Table, repeat: bool, new_policy: bool, searches: usize, seed: u64) -> Outcome {
    let mut rng = Rng(seed);
    let fixed = (vec![rng.below(KW_N)], (0..REAL_RESULTS).map(|k| k * docs.s + rng.below(docs.s)).collect());
    let (mut kh, mut dh) = (kw.hints(&mut rng), docs.hints(&mut rng));
    let every = |t: &Table| (Params::lean(t.s).replacements_per_chunk / 2).max(1); // asac-web refresh_every
    let mut out = Outcome { downloads: 0, lost: 0, real: 0 };
    for n in 1..=searches {
        let (kws, ds) = plan(&mut rng, repeat, &fixed);
        if new_policy {
            for (j, &b) in kws.iter().enumerate() {
                let ok = kw.lookup(&mut kh, b);
                out.real += usize::from(repeat && j == 0);
                out.lost += usize::from(repeat && j == 0 && !ok);
            }
            for (j, &d) in ds.iter().enumerate() {
                let ok = docs.lookup(&mut dh, d);
                out.real += usize::from(repeat && j < REAL_RESULTS);
                out.lost += usize::from(repeat && j < REAL_RESULTS && !ok);
            }
            // Scheduled rebuilds: the same for every user, whatever they searched.
            if n % every(kw) == 0 { kh = kw.hints(&mut rng); out.downloads += 1; }
            if n % every(docs) == 0 { dh = docs.hints(&mut rng); out.downloads += 1; }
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
    let mut args = std::env::args().skip(1);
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
                let o = run(&kw, &docs, repeat, new_policy, searches, (r as u64) << 1 | u64::from(repeat));
                samples.push((o.downloads, repeat));
                sum[usize::from(!repeat)] += o.downloads;
                lost += o.lost;
                real += o.real;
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
