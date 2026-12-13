//! PIR-by-keyword table layout (FLAGSHIP-DESIGN.md F1), shared by the servers that build it and the clients
//! (in-process `asac-search`, browser `asac-web`) that read it, so both sides agree byte for byte.
//!
//! A term hashes (public BLAKE3) to a bucket; PIR hides *which* bucket is fetched, so the server learns neither
//! the bucket nor the term (Chor-Gilboa-Naor composition). Every bucket has the same width, so a response never
//! reveals how popular a term is.
//!
//! No term is ever dropped: [`build_table`] grows the table until every bucket fits. A posting list keeps at most
//! [`MAX_DOCS_PER_TERM`] doc ids, but its count byte holds the true length (saturating at 255), so a client can
//! tell a complete list from a cut one ([`find_with_len`]) and must not use a cut list as an AND filter.

pub const FP_LEN: usize = 8;
pub const MAX_DOCS_PER_TERM: usize = 16;
pub const MAX_ENTRIES_PER_BUCKET: usize = 8;
pub const ENTRY_LEN: usize = FP_LEN + 1 + MAX_DOCS_PER_TERM * 4; // fingerprint + count + doc ids (u32 LE)
pub const BUCKET_WIDTH: usize = MAX_ENTRIES_PER_BUCKET * ENTRY_LEN;
/// Floor on table size (64 x 584 B = ~37 KB): a tiny table has a tiny PIANO budget (sqrt(n) chunks, a few spare
/// hints each), which would force a re-download every couple of searches.
pub const MIN_BUCKETS: usize = 64;
/// Floor on the DOCUMENT table (servers pad with empty records). Each search spends ~10 document hints, so 64
/// records (8 chunks) ran out after 4 searches live (2026-12-13) and forced a full re-download. Padding records
/// are empty, so the download barely grows while sqrt(n), and with it the hint budget, doubles.
pub const MIN_DOC_RECORDS: usize = 256;

/// Smallest perfect square >= n, and at least 4 (PIANO needs sqrt(n) >= 2).
pub fn perfect_square_at_least(n: usize) -> usize {
    let s = ((n as f64).sqrt().ceil() as usize).max(2);
    s * s
}

/// term -> (bucket index, 8-byte fingerprint). The hash is public; PIR is what hides which bucket is fetched.
pub fn locate(term: &str, n_buckets: usize) -> (usize, [u8; FP_LEN]) {
    let h = blake3::hash(term.as_bytes());
    let h = h.as_bytes();
    let bucket = (u64::from_le_bytes(h[0..8].try_into().unwrap()) % n_buckets as u64) as usize;
    let mut fp = [0u8; FP_LEN];
    fp.copy_from_slice(&h[8..8 + FP_LEN]);
    (bucket, fp)
}

/// Split text into index terms: lowercase alphanumeric runs of 2+ chars, first occurrence order, no repeats.
/// Server and client must tokenize identically, which is why this lives here.
pub fn terms(text: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.chars().count() >= 2 && seen.insert(t.to_string()))
        .map(str::to_string)
        .collect()
}

/// Lay out `entries` (term, posting list) as the logical bucket table: a perfect-square number of
/// [`BUCKET_WIDTH`]-byte records. Callers may permute it before building the PIR database.
pub fn build_table<S: AsRef<str>>(entries: &[(S, Vec<u32>)]) -> Vec<Vec<u8>> {
    // Start at ~2 entries per bucket (half the size of 1 per bucket) and grow ~10% until no bucket overflows, so
    // no term is ever silently dropped. Bucket choice is a public hash, so growing reveals nothing about queries.
    let mut n = perfect_square_at_least((entries.len() / 2).max(MIN_BUCKETS));
    loop {
        let mut load = vec![0usize; n];
        entries
            .iter()
            .for_each(|(t, _)| load[locate(t.as_ref(), n).0] += 1);
        if load.iter().all(|&l| l <= MAX_ENTRIES_PER_BUCKET) {
            break;
        }
        n = perfect_square_at_least(n + n / 10 + 1);
    }
    let mut buckets = vec![vec![0u8; BUCKET_WIDTH]; n];
    let mut fill = vec![0usize; n];
    for (term, posting) in entries {
        let (bucket, fp) = locate(term.as_ref(), n);
        let off = fill[bucket] * ENTRY_LEN;
        let e = &mut buckets[bucket][off..off + ENTRY_LEN];
        e[0..FP_LEN].copy_from_slice(&fp);
        e[FP_LEN] = posting.len().min(255) as u8; // true length (saturating): lets clients detect a cut list
        for (j, &doc) in posting.iter().take(MAX_DOCS_PER_TERM).enumerate() {
            let p = FP_LEN + 1 + j * 4;
            e[p..p + 4].copy_from_slice(&doc.to_le_bytes());
        }
        fill[bucket] += 1;
    }
    buckets
}

/// Find the posting list for fingerprint `fp` in a fetched bucket. `None` if the term is absent. At most
/// [`MAX_DOCS_PER_TERM`] ids; see [`find_with_len`] to know whether the list was cut.
pub fn find(bucket: &[u8], fp: &[u8; FP_LEN]) -> Option<Vec<u32>> {
    find_with_len(bucket, fp).map(|(ids, _)| ids)
}

/// Like [`find`], plus the term's true document count (saturating at 255). The list is complete iff
/// `count == ids.len()`.
pub fn find_with_len(bucket: &[u8], fp: &[u8; FP_LEN]) -> Option<(Vec<u32>, usize)> {
    if *fp == [0u8; FP_LEN] {
        return None; // the all-zero fingerprint marks an empty slot
    }
    bucket
        .as_chunks::<ENTRY_LEN>()
        .0
        .iter()
        .take(MAX_ENTRIES_PER_BUCKET)
        .find(|e| e[0..FP_LEN] == fp[..])
        .map(|e| {
            let total = e[FP_LEN] as usize;
            let ids = (0..total.min(MAX_DOCS_PER_TERM))
                .map(|j| {
                    let p = FP_LEN + 1 + j * 4;
                    u32::from_le_bytes(e[p..p + 4].try_into().unwrap())
                })
                .collect();
            (ids, total)
        })
}

/// Build the keyword table for a document record set: record `i` (text) contributes doc id `i` to the posting
/// list of every term in it. Postings are in record order (shortcut: no per-term ranking yet; records are
/// expected to be served best-first or the client ranks after fetching).
pub fn table_from_records(records: &[Vec<u8>]) -> Vec<Vec<u8>> {
    table_from_docs(records.iter().enumerate().map(|(i, r)| (i as u32, r.as_slice())))
}

/// Keyword table from `(record id, text)` pairs. Each posting list keeps the order the pairs arrive in, so pass
/// documents best-first: clients take a term's first few ids as its results.
pub fn table_from_docs<'a>(docs: impl IntoIterator<Item = (u32, &'a [u8])>) -> Vec<Vec<u8>> {
    let mut postings: std::collections::BTreeMap<String, Vec<u32>> = Default::default();
    for (id, text) in docs {
        for t in terms(&String::from_utf8_lossy(text)) {
            postings.entry(t).or_default().push(id);
        }
    }
    let entries: Vec<(String, Vec<u32>)> = postings.into_iter().collect();
    build_table(&entries)
}

/// A short public version tag for a (documents, keyword table) pair, so a client can tell whether hints it
/// cached still match what the server serves. Reveals nothing about any query.
pub fn corpus_version(docs: &[Vec<u8>], table: &[Vec<u8>]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(&crate::wire::encode_records(docs));
    h.update(&crate::wire::encode_records(table));
    h.finalize().to_hex()[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terms_lowercase_dedup_and_drop_short() {
        assert_eq!(
            terms("Tor, tor! a Onion-routing 42"),
            vec!["tor", "onion", "routing", "42"]
        );
    }

    #[test]
    fn no_term_is_dropped_and_cut_lists_are_flagged() {
        // 20k terms: at ~2 per bucket some buckets would exceed 8 entries; the table must grow instead of dropping.
        let entries: Vec<(String, Vec<u32>)> = (0..20_000u32).map(|i| (format!("t{i}"), vec![i])).collect();
        let table = build_table(&entries);
        let n = table.len();
        for (t, ids) in &entries {
            let (b, fp) = locate(t, n);
            assert_eq!(find(&table[b], &fp).as_ref(), Some(ids), "term {t} lost");
        }
        // A posting longer than the cap keeps MAX_DOCS_PER_TERM ids but reports its true length.
        let long: Vec<u32> = (0..40).collect();
        let table = build_table(&[("common", long)]);
        let (b, fp) = locate("common", table.len());
        let (ids, total) = find_with_len(&table[b], &fp).unwrap();
        assert_eq!((ids.len(), total), (MAX_DOCS_PER_TERM, 40));
    }

    #[test]
    fn table_lookup_finds_postings_and_misses_cleanly() {
        let recs: Vec<Vec<u8>> = ["onion routing", "apple pie", "routing tables"]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        let table = table_from_records(&recs);
        let n = table.len();
        assert!(
            table.iter().all(|b| b.len() == BUCKET_WIDTH),
            "fixed-width buckets"
        );
        let get = |t: &str| {
            let (b, fp) = locate(t, n);
            find(&table[b], &fp)
        };
        assert_eq!(get("routing"), Some(vec![0, 2]));
        assert_eq!(get("pie"), Some(vec![1]));
        assert_eq!(get("zebra"), None);
    }
}
