//! Full-text BM25 index for the ASAC search engine (PLAN.md 4.3 #3), built on Tantivy.
//!
//! Stores only title, URL, extracted body text, and outgoing links (PLAN.md 4.3 #3). **Every insert passes
//! through `asac-safety` first** ([`AsacIndex::add`]): a document the content filter blocks is never indexed.
//! Use [`AsacIndex::new`] for an in-memory index (tests/one-shot) or [`AsacIndex::open_or_create`] for a
//! persistent one on disk that survives restarts. Inserts upsert by URL, so re-crawling refreshes a page
//! rather than duplicating it.

use std::path::Path;

pub use asac_safety::{ContentFilter, HashMatchBackend, Verdict};
use tantivy::collector::TopDocs;
use tantivy::directory::MmapDirectory;
use tantivy::doc;
use tantivy::query::QueryParser;
use tantivy::schema::{Field, Schema, STORED, STRING, TEXT};
use tantivy::{DocAddress, Document, Index, IndexReader, IndexWriter, Score, TantivyDocument, Term};

/// One search hit: the BM25 relevance score and the stored document as JSON.
pub struct Hit {
    pub score: f32,
    pub json: String,
}

/// A search hit with the stored fields parsed out of the JSON, ready for the front end to render.
pub struct DocHit {
    pub score: f32,
    pub title: String,
    pub url: String,
    pub body: String,
    pub links: String,
    /// When the document was indexed, Unix seconds (for freshness ranking).
    pub fetched_at: u64,
}

/// Pull the first string value of a stored field out of Tantivy's `to_json` output, which represents each
/// field as an array of values (tolerant of a bare string too).
fn first_str(v: &serde_json::Value, key: &str) -> String {
    match v.get(key) {
        Some(serde_json::Value::Array(a)) => {
            a.first().and_then(|x| x.as_str()).unwrap_or_default().to_string()
        }
        Some(serde_json::Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// Pull the first u64 value of a stored numeric field out of Tantivy's `to_json` output.
fn first_u64(v: &serde_json::Value, key: &str) -> u64 {
    match v.get(key) {
        Some(serde_json::Value::Array(a)) => a.first().and_then(serde_json::Value::as_u64).unwrap_or(0),
        Some(x) => x.as_u64().unwrap_or(0),
        None => 0,
    }
}

/// Current time in Unix seconds (0 if the clock is before the epoch, which should not happen).
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A BM25 full-text index. Inserts are gated by a content-safety filter; search ranks by BM25 over title+body.
pub struct AsacIndex {
    index: Index,
    schema: Schema,
    writer: IndexWriter,
    title: Field,
    url: Field,
    body: Field,
    links: Field,
    fetched_at: Field,
}

/// The ASAC schema fields (title, url, body, links, fetched_at).
type Fields = (Field, Field, Field, Field, Field);

impl AsacIndex {
    /// The ASAC schema and its fields (shared by the in-RAM and on-disk constructors).
    fn schema_fields() -> (Schema, Fields) {
        let mut b = Schema::builder();
        let title = b.add_text_field("title", TEXT | STORED);
        let url = b.add_text_field("url", STRING | STORED); // URLs stored verbatim, not tokenized (one term)
        let body = b.add_text_field("body", TEXT | STORED);
        let links = b.add_text_field("links", STORED);
        let fetched_at = b.add_u64_field("fetched_at", STORED);
        (b.build(), (title, url, body, links, fetched_at))
    }

    fn from_index(index: Index, schema: Schema, fields: Fields) -> tantivy::Result<Self> {
        let writer = index.writer(50_000_000)?;
        let (title, url, body, links, fetched_at) = fields;
        Ok(Self {
            index,
            schema,
            writer,
            title,
            url,
            body,
            links,
            fetched_at,
        })
    }

    /// Create an in-memory index with the ASAC schema.
    pub fn new() -> tantivy::Result<Self> {
        let (schema, fields) = Self::schema_fields();
        let index = Index::create_in_ram(schema.clone());
        Self::from_index(index, schema, fields)
    }

    /// Open a persistent on-disk index at `dir`, creating it (and the directory) if absent. Reopening the same
    /// directory keeps everything indexed on the previous run.
    pub fn open_or_create(dir: &Path) -> tantivy::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let (schema, fields) = Self::schema_fields();
        let index = Index::open_or_create(MmapDirectory::open(dir)?, schema.clone())?;
        Self::from_index(index, schema, fields)
    }

    /// Run the safety filter, then index the document only if it is allowed, stamped with the current time.
    /// Returns the filter's [`Verdict`]; a `Block` means nothing was indexed. Call [`AsacIndex::commit`] to
    /// make inserts searchable.
    pub fn add<B: HashMatchBackend>(
        &mut self,
        filter: &ContentFilter<B>,
        title: &str,
        url: &str,
        body: &str,
        links: &str,
    ) -> tantivy::Result<Verdict> {
        self.add_at(filter, title, url, body, links, now_secs())
    }

    /// Like [`AsacIndex::add`] but with an explicit `fetched_at` (Unix seconds) for the freshness signal. The
    /// safety hash is taken over `body` (fine when the body IS the fetched document, e.g. in tests).
    pub fn add_at<B: HashMatchBackend>(
        &mut self,
        filter: &ContentFilter<B>,
        title: &str,
        url: &str,
        body: &str,
        links: &str,
        fetched_at: u64,
    ) -> tantivy::Result<Verdict> {
        self.add_at_with_bytes(filter, title, url, body, links, body.as_bytes(), fetched_at)
    }

    /// Like [`AsacIndex::add`] but the content-safety hash is computed over `doc_bytes` — the document **as
    /// fetched** — rather than the indexed text. The crawl path indexes *extracted* text but must hash the
    /// real served bytes, so the exact-hash and partner [`HashMatchBackend`] layers match what a takedown or a
    /// partner list actually references. (Media is still out of scope: the crawler is HTML-only, so this does
    /// not enable image/perceptual CSAM hashing — see the `asac-safety` scope note.)
    pub fn add_with_bytes<B: HashMatchBackend>(
        &mut self,
        filter: &ContentFilter<B>,
        title: &str,
        url: &str,
        body: &str,
        links: &str,
        doc_bytes: &[u8],
    ) -> tantivy::Result<Verdict> {
        self.add_at_with_bytes(filter, title, url, body, links, doc_bytes, now_secs())
    }

    /// Core insert: safety-gate on the URL (host takedowns), `doc_bytes` (exact-hash + partner match), and the
    /// human-visible text (title + body); then index the document only if allowed.
    #[allow(clippy::too_many_arguments)] // a document is genuinely this many fields; grouping them would only move the noise
    pub fn add_at_with_bytes<B: HashMatchBackend>(
        &mut self,
        filter: &ContentFilter<B>,
        title: &str,
        url: &str,
        body: &str,
        links: &str,
        doc_bytes: &[u8],
        fetched_at: u64,
    ) -> tantivy::Result<Verdict> {
        // Drop any previously-committed doc with this URL first, allowed or not: a re-crawl refreshes rather than
        // dupes, and a page blocked now (new blocklist term, partner hash) leaves the index instead of lingering.
        self.writer.delete_term(Term::from_field_text(self.url, url));
        let verdict = filter.check(url, doc_bytes, &format!("{title} {body}"));
        if matches!(verdict, Verdict::Block(_)) {
            return Ok(verdict);
        }
        self.writer.add_document(doc!(
            self.title => title,
            self.url => url,
            self.body => body,
            self.links => links,
            self.fetched_at => fetched_at,
        ))?;
        Ok(verdict)
    }

    /// Flush pending inserts so they become searchable.
    pub fn commit(&mut self) -> tantivy::Result<()> {
        self.writer.commit()?;
        Ok(())
    }

    /// A cheap, cloneable, `Send + Sync` read handle for serving searches concurrently (e.g. one per request).
    /// It holds ONE tantivy `IndexReader` (opening one per search re-reads every segment), which reflects
    /// everything committed so far and reloads itself shortly after each later commit.
    pub fn reader(&self) -> tantivy::Result<AsacReader> {
        Ok(AsacReader {
            reader: self.index.reader()?,
            index: self.index.clone(),
            schema: self.schema.clone(),
            title: self.title,
            body: self.body,
        })
    }

    /// BM25 search over title + body; returns up to `limit` hits, most relevant first.
    pub fn search(&self, query: &str, limit: usize) -> tantivy::Result<Vec<Hit>> {
        self.reader()?.search(query, limit)
    }

    /// Like [`AsacIndex::search`] but returns each hit's stored fields already parsed out.
    pub fn search_docs(&self, query: &str, limit: usize) -> tantivy::Result<Vec<DocHit>> {
        self.reader()?.search_docs(query, limit)
    }
}

/// A read-only, cloneable handle onto an index's committed data. Safe to share across threads/tasks.
#[derive(Clone)]
pub struct AsacReader {
    reader: IndexReader,
    index: Index,
    schema: Schema,
    title: Field,
    body: Field,
}

impl AsacReader {
    /// BM25 search over title + body; returns up to `limit` hits, most relevant first.
    pub fn search(&self, query: &str, limit: usize) -> tantivy::Result<Vec<Hit>> {
        let searcher = self.reader.searcher();
        let parser = QueryParser::for_index(&self.index, vec![self.title, self.body]);
        // An unparseable user query yields no results (never an error) -- so the serving path has no
        // query-derived error to log, upholding the no-query-log policy (PLAN 4.3 #6).
        let Ok(parsed) = parser.parse_query(query) else {
            return Ok(Vec::new());
        };
        let top: Vec<(Score, DocAddress)> =
            searcher.search(&parsed, &TopDocs::with_limit(limit).order_by_score())?;
        let mut hits = Vec::with_capacity(top.len());
        for (score, addr) in top {
            let doc: TantivyDocument = searcher.doc(addr)?;
            hits.push(Hit {
                score,
                json: doc.to_json(&self.schema),
            });
        }
        Ok(hits)
    }

    /// Like [`AsacReader::search`] but returns each hit's stored fields already parsed out (title/url/body/
    /// links), so callers don't re-parse the JSON.
    pub fn search_docs(&self, query: &str, limit: usize) -> tantivy::Result<Vec<DocHit>> {
        Ok(self
            .search(query, limit)?
            .into_iter()
            .map(|h| {
                let v: serde_json::Value = serde_json::from_str(&h.json).unwrap_or(serde_json::Value::Null);
                DocHit {
                    score: h.score,
                    title: first_str(&v, "title"),
                    url: first_str(&v, "url"),
                    body: first_str(&v, "body"),
                    links: first_str(&v, "links"),
                    fetched_at: first_u64(&v, "fetched_at"),
                }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoKnownIllegal;
    impl HashMatchBackend for NoKnownIllegal {
        fn is_known_illegal(&self, _h: &[u8; 32]) -> bool {
            false
        }
    }

    #[test]
    fn a_page_blocked_on_recrawl_leaves_the_index() {
        let mut idx = AsacIndex::new().unwrap();
        idx.add(&ContentFilter::new(NoKnownIllegal), "Page", "http://x/p", "harmless words badword", "").unwrap();
        idx.commit().unwrap();
        assert_eq!(idx.search("harmless", 5).unwrap().len(), 1);
        let later = ContentFilter::new(NoKnownIllegal).block_term("badword");
        let v = idx.add(&later, "Page", "http://x/p", "harmless words badword", "").unwrap();
        idx.commit().unwrap();
        assert!(matches!(v, Verdict::Block(_)));
        assert_eq!(idx.search("harmless", 5).unwrap().len(), 0, "the old copy must be gone");
    }

    #[test]
    fn one_reader_sees_later_commits() {
        let mut idx = AsacIndex::new().unwrap();
        let f = ContentFilter::new(NoKnownIllegal);
        idx.add(&f, "A", "http://x/a", "alpha", "").unwrap();
        idx.commit().unwrap();
        let r = idx.reader().unwrap();
        idx.add(&f, "B", "http://x/b", "alpha beta", "").unwrap();
        idx.commit().unwrap();
        let mut seen = 0;
        for _ in 0..50 {
            seen = r.search("alpha", 5).unwrap().len();
            if seen == 2 { break; }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(seen, 2, "a long-lived reader reloads after a commit");
    }

    #[test]
    fn bm25_ranks_relevant_doc_first() {
        let mut idx = AsacIndex::new().unwrap();
        let f = ContentFilter::new(NoKnownIllegal);
        idx.add(
            &f,
            "The Old Man and the Sea",
            "http://x/sea",
            "He fished alone in the Gulf Stream chasing a great whale",
            "",
        )
        .unwrap();
        idx.add(
            &f,
            "Rust Programming",
            "http://x/rust",
            "a systems programming language focused on memory safety",
            "",
        )
        .unwrap();
        idx.commit().unwrap();

        let hits = idx.search("whale sea", 5).unwrap();
        assert!(!hits.is_empty(), "expected a hit");
        assert!(
            hits[0].json.contains("Old Man"),
            "the sea document should rank first"
        );
    }

    #[test]
    fn search_docs_parses_stored_fields() {
        let mut idx = AsacIndex::new().unwrap();
        let f = ContentFilter::new(NoKnownIllegal);
        idx.add(
            &f,
            "Rust Lang",
            "http://x/rust",
            "memory safety ownership",
            "http://x/a",
        )
        .unwrap();
        idx.commit().unwrap();

        let hits = idx.search_docs("ownership", 5).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Rust Lang");
        assert_eq!(hits[0].url, "http://x/rust");
        assert!(hits[0].body.contains("ownership"));
        assert_eq!(hits[0].links, "http://x/a");
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("asac-index-test-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn on_disk_index_survives_reopen() {
        let dir = temp_dir("persist");
        {
            let mut idx = AsacIndex::open_or_create(&dir).unwrap();
            let f = ContentFilter::new(NoKnownIllegal);
            idx.add(&f, "Persisted", "http://x/p", "durable body text", "")
                .unwrap();
            idx.commit().unwrap();
        } // writer/index dropped, mimicking a restart
        let idx = AsacIndex::open_or_create(&dir).unwrap();
        let hits = idx.search_docs("durable", 5).unwrap();
        assert_eq!(
            hits.len(),
            1,
            "doc indexed in the previous session must still be there"
        );
        assert_eq!(hits[0].title, "Persisted");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn re_adding_same_url_upserts_not_duplicates() {
        let mut idx = AsacIndex::new().unwrap();
        let f = ContentFilter::new(NoKnownIllegal);
        idx.add(&f, "Old Title", "http://x/same", "alpha keyword", "")
            .unwrap();
        idx.commit().unwrap();
        idx.add(&f, "New Title", "http://x/same", "alpha keyword refreshed", "")
            .unwrap();
        idx.commit().unwrap();

        let hits = idx.search_docs("alpha", 10).unwrap();
        assert_eq!(hits.len(), 1, "same URL must not produce a duplicate");
        assert_eq!(hits[0].title, "New Title", "latest crawl wins");
    }

    #[test]
    fn add_at_stores_fetched_at_for_freshness() {
        let mut idx = AsacIndex::new().unwrap();
        let f = ContentFilter::new(NoKnownIllegal);
        idx.add_at(
            &f,
            "Dated",
            "http://x/dated",
            "freshness keyword body",
            "",
            1_700_000_000,
        )
        .unwrap();
        idx.commit().unwrap();
        let hits = idx.search_docs("freshness", 5).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].fetched_at, 1_700_000_000);
    }

    #[test]
    fn unparseable_query_yields_empty_not_error() {
        // No-query-log policy: a malformed query must not produce an error (which could carry the query);
        // it returns no results instead.
        let mut idx = AsacIndex::new().unwrap();
        let f = ContentFilter::new(NoKnownIllegal);
        idx.add(&f, "Doc", "http://x/d", "some body", "").unwrap();
        idx.commit().unwrap();
        let hits = idx.search_docs("\"unbalanced quote", 5).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn safety_filter_blocks_insert() {
        let mut idx = AsacIndex::new().unwrap();
        let f = ContentFilter::new(NoKnownIllegal).block_term("forbidden");
        let verdict = idx
            .add(&f, "bad", "http://x/bad", "this page has forbidden content", "")
            .unwrap();
        assert!(
            matches!(verdict, Verdict::Block(_)),
            "filter must block the insert"
        );
        idx.commit().unwrap();
        assert!(
            idx.search("forbidden", 5).unwrap().is_empty(),
            "blocked doc must not be indexed"
        );
    }

    // The exact-hash / partner layers must hash the document AS FETCHED (doc_bytes), not the indexed text.
    // Capture every hash the backend is asked about: same indexed text + different fetched bytes must yield
    // different hashes, and add() (hashes the text) must differ from add_with_bytes() (hashes the bytes).
    #[test]
    fn safety_hash_is_over_fetched_bytes_not_indexed_text() {
        use std::cell::RefCell;
        use std::rc::Rc;

        struct Capture(Rc<RefCell<Vec<[u8; 32]>>>);
        impl HashMatchBackend for Capture {
            fn is_known_illegal(&self, h: &[u8; 32]) -> bool {
                self.0.borrow_mut().push(*h);
                false // never block; we only inspect which bytes were hashed
            }
        }

        let seen = Rc::new(RefCell::new(Vec::<[u8; 32]>::new()));
        let f = ContentFilter::new(Capture(seen.clone()));
        let mut idx = AsacIndex::new().unwrap();
        idx.add_with_bytes(&f, "t", "http://x/1", "indexed text", "", b"RAW-DOC-ONE")
            .unwrap();
        idx.add_with_bytes(&f, "t", "http://x/2", "indexed text", "", b"RAW-DOC-TWO")
            .unwrap();
        idx.add(&f, "t", "http://x/3", "indexed text", "").unwrap();

        let h = seen.borrow();
        assert_eq!(h.len(), 3);
        assert_ne!(
            h[0], h[1],
            "same indexed text, different fetched bytes -> different safety hash"
        );
        assert_ne!(
            h[0], h[2],
            "add_with_bytes hashes the fetched bytes; add hashes the indexed text"
        );
    }
}
