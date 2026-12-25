//! ASAC's private search at a real corpus size (paper evaluation, step 2).
//!
//! Input: a TSV file, one document per line: `title \t url \t text` (e.g. Simple English Wikipedia). Builds the two
//! tables exactly as asac-server does (document records capped at 512 bytes, one per PIANO chunk in turn via
//! `doc_slot`; keyword table over each page's full text), then measures what a client pays:
//! table sizes (= what one table download costs, and what keeping the corpus locally costs), PIANO preprocessing
//! time and saved hint size (`Params::lean`, as asac-web), per-lookup bytes and time, and table download per
//! 100 searches under ASAC's rebuild schedule (free padding, PIR-SECURITY O10). It also runs a few real keyword
//! lookups end to end to check results.
//!
//! Run: `cargo run -p asac-pir --example scale --release -- <docs.tsv> [max docs]`

use std::time::Instant;

use asac_pir::keyword;
use asac_pir::single_server::{preprocess_streaming_keyed, query_begin, query_finish, ClientState, Params, Server, SingleServerDb};
use asac_pir::wire;

const MAX_REC: usize = 512; // asac-server pir_records_from_docs
const LOOKUPS_PER_SEARCH: usize = 13; // asac-web: 3 keyword + 10 document

fn doc_slot(i: usize, s: usize) -> usize {
    (i % s) * s + i / s // asac-server doc_slot
}

fn mb(b: usize) -> f64 {
    b as f64 / 1e6
}

struct Measured {
    n: usize,
    width: usize,
    wire: usize,
    pre_s: f64,
    hint_bytes: usize,
    per_chunk: usize,
    req: usize,
    server_ms: f64,
    client_ms: f64,
}

/// Preprocess and time lookups over one table. `key` byte varies per table.
fn measure(name: &str, records: &[Vec<u8>], key: u8) -> (Measured, ClientState, SingleServerDb) {
    let n = records.len();
    let s = (n as f64).sqrt() as usize;
    let width = records.iter().map(Vec::len).max().unwrap_or(0);
    let wire_len = wire::encode_records(records).len();
    let t = Instant::now();
    let mut st = preprocess_streaming_keyed(n, width, Params::lean(s), [key; 32], records.iter().cloned());
    let pre_s = t.elapsed().as_secs_f64();
    let hint_bytes = st.to_bytes().len();
    let db = SingleServerDb::from_records(records);
    let (mut server, mut client, mut done) = (0.0, 0.0, 0);
    for k in 0..200usize {
        let i = (k * 7919 + 13) % n;
        let t = Instant::now();
        let Some(q) = query_begin(&mut st, i) else { continue };
        let c0 = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let ans = Server::new(&db).answer(q.indices());
        server += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let rec = query_finish(&mut st, q, &ans);
        client += c0 + t.elapsed().as_secs_f64();
        let mut want = records[i].clone();
        want.resize(width, 0);
        assert_eq!(rec, want, "{name}: record {i} decodes correctly");
        done += 1;
    }
    eprintln!("{name}: n={n} preprocessed in {pre_s:.1}s, {done} test lookups ok");
    let m = Measured {
        n,
        width,
        wire: wire_len,
        pre_s,
        hint_bytes,
        per_chunk: Params::lean(s).replacements_per_chunk,
        req: 4 + 4 * s,
        server_ms: 1e3 * server / done.max(1) as f64,
        client_ms: 1e3 * client / done.max(1) as f64,
    };
    (m, st, db)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("usage: scale <docs.tsv> [max docs]");
    let max: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(usize::MAX);

    let t = Instant::now();
    let text = std::fs::read_to_string(&path).expect("read corpus");
    let docs: Vec<&str> = text.lines().take(max).collect();
    let corpus_bytes: usize = docs.iter().map(|d| d.len()).sum();
    let n_docs = keyword::perfect_square_at_least(docs.len().max(keyword::MIN_DOC_RECORDS));
    let sd = (n_docs as f64).sqrt() as usize;
    let mut doc_recs = vec![Vec::new(); n_docs];
    for (i, d) in docs.iter().enumerate() {
        doc_recs[doc_slot(i, sd)] = d.as_bytes()[..d.len().min(MAX_REC)].to_vec();
    }
    let kw_recs = keyword::table_from_docs(docs.iter().enumerate().map(|(i, d)| (doc_slot(i, sd) as u32, d.as_bytes())));
    let build_s = t.elapsed().as_secs_f64();
    eprintln!("tables built in {build_s:.1}s");

    let (d, mut dst, ddb) = measure("documents", &doc_recs, 1);
    let (k, mut kst, kdb) = measure("keywords", &kw_recs, 2);

    // A few real searches end to end (one term each): bucket -> posting list -> first document.
    let mut found = Vec::new();
    for term in ["einstein", "photosynthesis", "volcano", "zzzzqqq"] {
        let (b, fp) = keyword::locate(term, kw_recs.len());
        let q = query_begin(&mut kst, b).expect("kw hint");
        let ans = Server::new(&kdb).answer(q.indices());
        let bucket = query_finish(&mut kst, q, &ans);
        let hit = keyword::find_with_len(&bucket, &fp).and_then(|(ids, total)| {
            let first = *ids.first()? as usize;
            let q = query_begin(&mut dst, first)?;
            let ans = Server::new(&ddb).answer(q.indices());
            let rec = query_finish(&mut dst, q, &ans);
            let title = String::from_utf8_lossy(&rec).split('\t').next().unwrap_or("").to_string();
            Some(format!("{total} pages, first \"{title}\""))
        });
        found.push(format!("{term}: {}", hit.unwrap_or_else(|| "not in the index".into())));
    }

    // asac-web refresh_every: until a third of each chunk's spare hints is used (2 keyword / 3 document lookups).
    let every = |m: &Measured| ((m.n as f64).sqrt().floor() * m.per_chunk as f64 / (3.0 * if m.width == 584 { 2.0 } else { 3.0 })).floor().max(1.0);
    let per100 = 100.0 / every(&k) * mb(k.wire) + 100.0 / every(&d) * mb(d.wire);
    let per_search_up = 3 * k.req + 10 * d.req;
    let per_search_down = 3 * k.width + 10 * d.width;

    println!("\nASAC at scale: {} documents ({:.0} MB of text), tables built in {build_s:.0} s\n", docs.len(), mb(corpus_bytes));
    println!("{:<34} {:>16} {:>16}", "", "documents", "keywords");
    println!("{:<34} {:>16} {:>16}", "records (n, padded to a square)", d.n, k.n);
    println!("{:<34} {:>16} {:>16}", "record width (bytes)", d.width, k.width);
    println!("{:<34} {:>13.1} MB {:>13.1} MB", "table download (= keep locally)", mb(d.wire), mb(k.wire));
    println!("{:<34} {:>14.1} s {:>14.1} s", "PIANO preprocessing", d.pre_s, k.pre_s);
    println!("{:<34} {:>13.1} MB {:>13.1} MB", "saved hint state (this impl.)", mb(d.hint_bytes), mb(k.hint_bytes));
    println!("{:<34} {:>16} {:>16}", "searches between rebuilds", every(&d) as usize, every(&k) as usize);
    println!("{:<34} {:>14} B {:>14} B", "request per lookup", d.req, k.req);
    println!("{:<34} {:>14} B {:>14} B", "answer per lookup", d.width, k.width);
    println!("{:<34} {:>13.3} ms {:>13.3} ms", "server time per lookup", d.server_ms, k.server_ms);
    println!("{:<34} {:>13.3} ms {:>13.3} ms", "client time per lookup", d.client_ms, k.client_ms);
    println!("\nper search ({LOOKUPS_PER_SEARCH} lookups): {:.1} KB up, {:.1} KB down", per_search_up as f64 / 1e3, per_search_down as f64 / 1e3);
    println!("table downloads per 100 searches (rebuild schedule): {per100:.0} MB");
    println!("keeping both tables locally instead: {:.0} MB once per corpus version, no online lookups", mb(d.wire + k.wire));
    println!("\nreal lookups through PIR:");
    for f in found {
        println!("  {f}");
    }

    // How long do fresh hints really last? Distinct real lookups land uniformly (keyword buckets by hash, documents
    // spread one per chunk, repeats come from the session cache), so: Q uniform lookups on fresh hints, counting
    // lookups that find no hint (the client sends a fake and loses that result). 1 keyword + 3 document lookups
    // per search on average after free padding.
    drop((dst, kst));
    println!("\nlost results under the rebuild schedule (keyword every {} searches, documents every {}; 2 + 3 real", every(&k), every(&d));
    println!("lookups per search, uniform; lost = no hint left, so the client sent a fake and dropped that result):");
    println!("{:>10} {:>18} {:>18} {:>22}", "searches", "keyword lost", "document lost", "MB/100 searches");
    let fresh = |recs: &[Vec<u8>], key: u8| {
        let s = (recs.len() as f64).sqrt() as usize;
        let w = recs.iter().map(Vec::len).max().unwrap_or(0);
        preprocess_streaming_keyed(recs.len(), w, Params::lean(s), [key; 32], recs.iter().cloned())
    };
    let (mut kh, mut dh) = (fresh(&kw_recs, 7), fresh(&doc_recs, 8));
    let (mut klost, mut dlost, mut rng) = (0usize, 0usize, 0x9E37_79B9_7F4A_7C15u64);
    let (ke, de) = (every(&k) as usize, every(&d) as usize);
    let mut next = |m: usize| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        (rng % m as u64) as usize
    };
    let mut searches = 0;
    for checkpoint in [500, 1000, 2000, 4000, 8000, 12000] {
        while searches < checkpoint {
            let look = |st: &mut ClientState, db: &SingleServerDb, i: usize| match query_begin(st, i) {
                Some(q) => {
                    let ans = Server::new(db).answer(q.indices());
                    query_finish(st, q, &ans);
                    0
                }
                None => 1,
            };
            // The asac-web mix (2 keyword + 3 document real lookups per search) and its rebuild schedule.
            for _ in 0..2 {
                klost += look(&mut kh, &kdb, next(kw_recs.len()));
            }
            for _ in 0..3 {
                dlost += look(&mut dh, &ddb, next(doc_recs.len()));
            }
            searches += 1;
            if searches % ke == 0 { kh = fresh(&kw_recs, 7 + (searches / ke) as u8); }
            if searches % de == 0 { dh = fresh(&doc_recs, 8 + (searches / de) as u8); }
        }
        println!(
            "{:>10} {:>17.2}% {:>17.2}% {:>22.1}",
            checkpoint,
            100.0 * klost as f64 / (2 * searches) as f64,
            100.0 * dlost as f64 / (3 * searches) as f64,
            per100
        );
    }
    println!("(full lookups: each answered by the server and finished, so used hints are refreshed from backups)");
}
