//! Serve ASAC as a v3 onion service (PLAN.md 4.3 #5).
//!
//! Two phases. First (synchronous) it crawls the seed URLs over Tor via `asac-fetch` and builds a
//! safety-gated index — `TorFetcher` owns its own runtime, so this finishes before any async work starts.
//! Then (async) it bootstraps a Tor client, launches an onion service, and answers each incoming stream with
//! the rendered HTML page from `asac-site`, served as plain HTTP over the onion circuit (the Tor layer is the
//! transport encryption; the page carries no JS, cookies, or third-party resources).
//!
//! Needs the live Tor network and a first-run bootstrap, so it is a manual binary, not a CI test. The request
//! parsing and response building are pure and unit-tested.
//!
//! Each request is served on its own task, with a bounded concurrency cap and a per-request timeout so a flood
//! of streams or a slow-loris client cannot exhaust the server (Equi-X PoW adds a further opt-in defence).
//!
//! shortcut: serves on port 80 regardless of the requested port. Fine for a single-user prototype.
//!
//! Usage: `cargo run -p asac-server -- <nickname> <seed-http-url> [more seeds...]`

use std::borrow::Cow;
use std::process::exit;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, Result};
use arti_client::{TorClient, TorClientConfig};
use asac_crawler::{crawl, CrawlConfig, CrawledDoc};
use asac_fetch::TorFetcher;
use asac_index::{AsacIndex, AsacReader, ContentFilter, HashMatchBackend, Verdict};
use asac_pir::single_server::{Server, SingleServerDb};
use asac_pir::two_server::{TwoServerDb, TwoServerServer};
use asac_pir::{keyword, versionlog, wire};
use asac_rank::Authority;
use asac_site::handle;
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use futures::StreamExt;
use safelog::DisplayRedacted;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::{config::OnionServiceConfigBuilder, handle_rend_requests, HsNickname};

/// The signed, append-only log of every corpus version served (asac_pir::versionlog; the split-view defence):
/// `<index dir>/versions.log`, signed with `<index dir>/log.key` (created once from OS randomness, never
/// served). Clients check the version they are served against it; `/log` and `/log/key` publish it.
struct VersionLog {
    path: std::path::PathBuf,
    key: ed25519_dalek::SigningKey,
    text: String,
}

impl VersionLog {
    fn open(dir: &std::path::Path) -> Result<Self> {
        let key_path = dir.join("log.key");
        let seed: [u8; 32] = match std::fs::read(&key_path) {
            Ok(b) => b.try_into().map_err(|_| anyhow!("{} is not a 32-byte key", key_path.display()))?,
            Err(_) => {
                let mut k = [0u8; 32];
                getrandom::getrandom(&mut k).map_err(|e| anyhow!("no OS randomness: {e}"))?;
                std::fs::write(&key_path, k)?;
                k
            }
        };
        let path = dir.join("versions.log");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        Ok(Self { path, key: ed25519_dalek::SigningKey::from_bytes(&seed), text })
    }

    /// Append `version` if it is new; then stamp the corpus with the log so it is served alongside the tables.
    fn record(&mut self, mut corpus: PirCorpus) -> PirCorpus {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if let Some(line) = versionlog::next_line(&self.text, &corpus.version, now, &self.key) {
            self.text.push_str(&line);
            if let Err(e) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path).and_then(|mut f| {
                use std::io::Write;
                f.write_all(line.as_bytes())
            }) {
                eprintln!("version log write failed: {e}");
            }
        }
        corpus.log = self.text.clone();
        corpus.log_key = versionlog::key_hex(&self.key);
        corpus
    }
}

/// Private usage counts (no logs): keyword lookups are counted in memory per UTC day; when a day ends its total
/// gets Laplace noise (scale [`STATS_NOISE`]) ONCE and only that noisy number is published at `/stats`. One
/// search changes a day's count by 3 lookups, so whether any single search happened is hidden (event-level
/// differential privacy, epsilon = 3 / STATS_NOISE per day); a heavy user's total is not.
struct Stats {
    day: std::sync::Mutex<DayCount>,
}
/// (current day, lookups today, last full day and its noisy total).
type DayCount = (u64, u64, Option<(u64, i64)>);
const STATS_NOISE: f64 = 30.0;
static STATS: Stats = Stats { day: std::sync::Mutex::new((0, 0, None)) };

impl Stats {
    fn today() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() / 86_400)
    }
    fn count_lookup(&self) {
        self.tick(Self::today(), 1);
    }
    /// Roll the day over if needed (noising the finished day once), then add `n` lookups to `day`.
    fn tick(&self, day: u64, n: u64) {
        let Ok(mut g) = self.day.lock() else { return };
        if g.0 != day {
            if g.0 != 0 {
                g.2 = Some((g.0, g.1 as i64 + laplace(STATS_NOISE)));
            }
            *g = (day, 0, g.2);
        }
        g.1 += n;
    }
    fn report(&self) -> String {
        self.tick(Self::today(), 0);
        match self.day.lock().ok().and_then(|g| g.2) {
            Some((day, noisy)) if noisy < -(1 << 40) => format!("day {day}: withheld (no randomness for the noise)\n"),
            Some((day, noisy)) => format!(
                "day {day} (days since 1970, UTC): about {} private searches ({noisy} keyword lookups, Laplace noise scale {STATS_NOISE}); today's count is published when the day ends\n",
                noisy.max(0) / 3
            ),
            None => "no full day counted yet\n".to_string(),
        }
    }
}

/// One Laplace(0, b) sample from OS randomness, rounded (0 if randomness fails: then nothing extra is revealed
/// beyond the exact count, so such a day is withheld instead).
fn laplace(b: f64) -> i64 {
    let mut r = [0u8; 8];
    if getrandom::getrandom(&mut r).is_err() {
        return i64::MIN / 2; // reported as a negative total, clamped to 0 searches: withheld
    }
    let u = (u64::from_le_bytes(r) >> 11) as f64 / (1u64 << 53) as f64 - 0.5; // (-0.5, 0.5)
    (-b * u.signum() * (1.0 - 2.0 * u.abs()).ln()).round() as i64
}

/// No partner hash-match backend in this binary; the operator's `blocklist.txt` terms still apply.
struct NoKnownIllegal;

/// The content filter: blocked terms are the lines of `blocklist.txt` in the working directory (blanks skipped),
/// the same format as asac-board's. No file = nothing blocked by term.
fn content_filter() -> ContentFilter<NoKnownIllegal> {
    let terms = std::fs::read_to_string("blocklist.txt").unwrap_or_default();
    terms.lines().map(str::trim).filter(|t| !t.is_empty()).fold(ContentFilter::new(NoKnownIllegal), |f, t| f.block_term(t))
}

/// Index `docs` and keep only those the filter allows (an index error also drops the page: fail closed). Every
/// served table (PIR records, keyword table, link authority) is built from this list, so a blocked page is never
/// served by any route, not just the HTML search.
fn index_allowed<B: HashMatchBackend>(index: &mut AsacIndex, filter: &ContentFilter<B>, docs: Vec<CrawledDoc>) -> Vec<CrawledDoc> {
    docs.into_iter()
        .filter(|d| {
            match index.add_with_bytes(filter, &d.title, &d.url, &d.text, &d.links.join("\n"), d.body.as_bytes()) {
                Ok(Verdict::Allow) => true,
                Ok(Verdict::Block(_)) => false, // reason not logged: it can name the page
                Err(e) => {
                    eprintln!("index error: {e}");
                    false
                }
            }
        })
        .collect()
}
impl HashMatchBackend for NoKnownIllegal {
    fn is_known_illegal(&self, _h: &[u8; 32]) -> bool {
        false
    }
}

const USER_AGENT: &str = "asac-crawler/0.0 (+https://github.com/Tarekswd/asac)";
const MAX_RESULTS: usize = 10;
/// Cap on concurrently-served requests. Past this, incoming streams are shed rather than spawned unboundedly
/// (a flood of rendezvous requests would otherwise exhaust memory/tasks). PoW (opt-in) is the upstream defence.
const MAX_CONCURRENT_REQUESTS: usize = 256;
/// Budget for READING a request (head + body). Bounds a slow-loris client that opens a stream and stalls.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Overall cap per request, including writing the response. Larger: the keyword table is a few MB and takes
/// 20-35 s over Tor, so a 30 s total budget cut real downloads short (live run 2026-12-13).
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);

fn main() -> Result<()> {
    // Print arti's own log/bootstrap events (silent by default). RUST_LOG overrides; default to info so a
    // stalled Tor bootstrap shows a reason (e.g. unreachable directory) instead of hanging quietly.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        let prog = args.first().map(String::as_str).unwrap_or("asac-server");
        eprintln!("usage: {prog} <nickname> <seed-http-url> [more seeds...]");
        exit(2);
    }
    let nickname = args[1].clone();
    let seeds: Vec<&str> = args[2..].iter().map(String::as_str).collect();

    // Phase 1 (sync): crawl over Tor and build the index. TorFetcher owns its runtime; drop it before serving.
    eprintln!("bootstrapping Tor to crawl (first run is slow)...");
    let fetcher = TorFetcher::bootstrap(USER_AGENT)?;
    let cfg = CrawlConfig {
        max_pages: 50,
        ..CrawlConfig::default()
    };
    let docs = crawl(&fetcher, &seeds, &cfg);
    eprintln!("crawled {} page(s)", docs.len());
    drop(fetcher);

    // Persistent index per nickname: survives restarts, and add() upserts by URL so this re-crawl refreshes.
    let index_dir = std::path::PathBuf::from(format!("asac-index-{nickname}"));
    let mut index = AsacIndex::open_or_create(&index_dir)?;
    let crawled = docs.len();
    let docs = index_allowed(&mut index, &content_filter(), docs);
    index.commit()?;
    eprintln!("{} page(s) passed the content filter ({} blocked)", docs.len(), crawled - docs.len());

    // Link-graph authority over the crawl, for ranking v2. Shared + swappable so a re-crawl can refresh it.
    let authority: SharedAuthority = Arc::new(RwLock::new(Arc::new(authority_from(&docs))));

    // PIR corpus for the private-query routes (/records, /answer). Shared + swappable like `authority`, so a
    // re-crawl rebuilds it in step with the index.
    let mut log = VersionLog::open(&index_dir)?;
    let pir: SharedPir = Arc::new(RwLock::new(Arc::new(log.record(PirCorpus::from_docs(&docs)))));
    eprintln!("corpus-version log key: {}", versionlog::key_hex(&log.key));

    // A read handle for serving; cloned before the index (writer) moves to the re-crawl thread (if any).
    let reader = Arc::new(index.reader()?);

    // Optional scheduled re-crawl (ASAC_RECRAWL_SECS=N): refreshes the index in the background while serving;
    // tantivy readers see each commit and the authority table is recomputed. Without it, the index and
    // authority are the one-shot startup crawl.
    match recrawl_interval(std::env::var("ASAC_RECRAWL_SECS").ok().as_deref()) {
        Some(interval) => {
            eprintln!("scheduled re-crawl every {}s", interval.as_secs());
            spawn_recrawl(
                index,
                args[2..].to_vec(),
                interval,
                authority.clone(),
                pir.clone(),
                log,
            );
        }
        None => drop(index),
    }

    // Phase 2 (async): serve as an onion service.
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(serve(reader, authority, pir, &nickname))
}

/// The PIR corpus, kept consistent: the document records (/records, /answer), the keyword table built from them
/// (/kw/records, /kw/answer) so a client can search by term without the server learning it, and a public
/// version tag (/version) so clients know when their cached hints are stale.
struct PirCorpus {
    records: Vec<Vec<u8>>,
    db: SingleServerDb,
    kw: Vec<Vec<u8>>,
    kw_db: SingleServerDb,
    version: String,
    /// `/records` and `/kw/records` bodies, encoded once per crawl (the keyword table is ~3.4 MB: encoding it per
    /// download cost a fresh copy for each of up to MAX_CONCURRENT_REQUESTS readers).
    records_wire: Vec<u8>,
    kw_wire: Vec<u8>,
    /// The signed corpus-version log and its public key (hex), served at `/log` and `/log/key`.
    log: String,
    log_key: String,
    /// The same two tables for two-operator mode (`/2pir/...`): a client sends a random selection vector to this
    /// server and its complement-by-one to a second, independent operator, so neither learns anything unless the
    /// two collude. No hints, no download.
    docs2: TwoServerDb,
    kw2: TwoServerDb,
    /// `/records.delta` and `/kw/records.delta`: `[previous version: 16 bytes][wire::encode_delta]`, when this
    /// corpus kept the previous one's table shape. Clients on the previous version apply it instead of
    /// downloading the whole table again.
    records_delta: Option<Vec<u8>>,
    kw_delta: Option<Vec<u8>>,
}

impl PirCorpus {
    fn from_docs(docs: &[asac_crawler::CrawledDoc]) -> Self {
        let records = pir_records_from_docs(docs);
        let db = SingleServerDb::from_records(&records);
        // Index each page's FULL text at the same slot as its record; the PIR records themselves are capped at 512
        // bytes, and indexing those made private search miss every word past a page's first ~500 bytes (live run
        // 2026-12-13).
        // Postings list slots in DOC (crawl, best-first) order, not slot order: a common term's first results are
        // then docs 0,1,2... which doc_slot puts in different chunks. In slot order they were docs 0,16,32...,
        // all in chunk 0, which drained that chunk's hints after ~6 searches (live run 2026-12-13).
        let sqrt = (records.len() as f64).sqrt() as usize;
        let full: Vec<Vec<u8>> = docs.iter().map(full_text).collect();
        let kw = keyword::table_from_docs(
            full.iter()
                .enumerate()
                .map(|(i, t)| (doc_slot(i, sqrt) as u32, t.as_slice())),
        );
        let kw_db = SingleServerDb::from_records(&kw);
        let version = keyword::corpus_version(&records, &kw);
        Self {
            records_wire: wire::encode_records(&records),
            kw_wire: wire::encode_records(&kw),
            log: String::new(),
            log_key: String::new(),
            docs2: TwoServerDb::from_records(&records),
            kw2: TwoServerDb::from_records(&kw),
            records_delta: None,
            kw_delta: None,
            records,
            db,
            kw,
            kw_db,
            version,
        }
    }

    /// Attach the deltas from `prev` (the corpus this one replaces), where the table shape allows one.
    fn with_delta_from(mut self, prev: &PirCorpus) -> Self {
        let tagged = |d: Vec<u8>| [prev.version.as_bytes(), &d].concat();
        self.records_delta = wire::encode_delta(&prev.records, &self.records).map(tagged);
        self.kw_delta = wire::encode_delta(&prev.kw, &self.kw).map(tagged);
        self
    }

    fn is_route(target: &str) -> bool {
        matches!(
            target,
            "/version" | "/records" | "/answer" | "/kw/records" | "/kw/answer" | "/log" | "/log/key" | "/stats"
                | "/2pir/sizes" | "/2pir/answer" | "/kw/2pir/answer" | "/records.delta" | "/kw/records.delta"
        )
    }

    /// Answer a PIR route (see [`is_route`](Self::is_route)).
    fn route(&self, method: &str, target: &str, body: &[u8]) -> (&'static str, Cow<'_, [u8]>) {
        match target {
            "/version" => ("200 OK", Cow::Borrowed(self.version.as_bytes())),
            "/log" => ("200 OK", Cow::Borrowed(self.log.as_bytes())),
            "/log/key" => ("200 OK", Cow::Borrowed(self.log_key.as_bytes())),
            "/stats" => ("200 OK", Cow::Owned(STATS.report().into_bytes())),
            "/records.delta" | "/kw/records.delta" => {
                let d = if target.starts_with("/kw") { &self.kw_delta } else { &self.records_delta };
                match d {
                    Some(d) => ("200 OK", Cow::Borrowed(d)),
                    None => ("404 Not Found", Cow::Borrowed(b"no delta: download the table")),
                }
            }
            "/2pir/sizes" => ("200 OK", Cow::Owned(format!("{} {}", self.records.len(), self.kw.len()).into_bytes())),
            "/2pir/answer" | "/kw/2pir/answer" if method == "POST" => {
                let db = if target.starts_with("/kw") { &self.kw2 } else { &self.docs2 };
                match wire::decode_select(body, db.len()) {
                    Ok(sel) => ("200 OK", Cow::Owned(TwoServerServer::new(db).answer(&sel))),
                    Err(why) => ("400 Bad Request", Cow::Borrowed(why.as_bytes())),
                }
            }
            "/kw/records" | "/kw/answer" => {
                pir_response(method, &target[3..], body, self.kw.len(), &self.kw_wire, &self.kw_db)
            }
            _ => pir_response(method, target, body, self.records.len(), &self.records_wire, &self.db),
        }
    }
}

/// A PIR corpus shared across request tasks and swappable by the re-crawl thread (mirrors `SharedAuthority`).
type SharedPir = Arc<RwLock<Arc<PirCorpus>>>;

/// A link-authority table shared across request tasks and swappable by the re-crawl thread.
type SharedAuthority = Arc<RwLock<Arc<Authority>>>;

/// Compute link-graph authority from crawled docs.
fn authority_from(docs: &[asac_crawler::CrawledDoc]) -> Authority {
    let pages: Vec<(String, Vec<String>)> = docs.iter().map(|d| (d.url.clone(), d.links.clone())).collect();
    Authority::from_pages(&pages)
}

/// Parse `ASAC_RECRAWL_SECS` into a re-crawl interval; `None` means crawl once (no re-crawl).
fn recrawl_interval(raw: Option<&str>) -> Option<Duration> {
    match raw.and_then(|s| s.trim().parse::<u64>().ok()) {
        Some(secs) if secs > 0 => Some(Duration::from_secs(secs)),
        _ => None,
    }
}

/// Re-crawl `seeds` every `interval` on a dedicated thread, upserting into `index` and recomputing `authority`;
/// serving readers (which share the underlying index) pick up each commit, and request tasks read the new
/// authority on their next request. Runs the sync `TorFetcher` off the async runtime.
fn spawn_recrawl(
    mut index: AsacIndex,
    seeds: Vec<String>,
    interval: Duration,
    authority: SharedAuthority,
    pir: SharedPir,
    mut log: VersionLog,
) {
    thread::spawn(move || {
        let fetcher = match TorFetcher::bootstrap(USER_AGENT) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("re-crawl disabled: Tor bootstrap failed: {e}");
                return;
            }
        };
        let filter = content_filter();
        let cfg = CrawlConfig {
            max_pages: 50,
            ..CrawlConfig::default()
        };
        loop {
            thread::sleep(interval);
            let seed_refs: Vec<&str> = seeds.iter().map(String::as_str).collect();
            let docs = index_allowed(&mut index, &filter, crawl(&fetcher, &seed_refs, &cfg));
            if let Err(e) = index.commit() {
                eprintln!("re-crawl commit error: {e}");
            }
            // Refresh the shared authority from this crawl (brief write lock; readers clone the old Arc until).
            if let Ok(mut slot) = authority.write() {
                *slot = Arc::new(authority_from(&docs));
            }
            // Rebuild the PIR corpus from this crawl so /records and /answer track the refreshed index.
            if let Ok(mut slot) = pir.write() {
                let fresh = PirCorpus::from_docs(&docs).with_delta_from(&slot);
                *slot = Arc::new(log.record(fresh));
            }
            eprintln!("re-crawled {} page(s)", docs.len());
        }
    });
}

async fn serve(
    reader: Arc<AsacReader>,
    authority: SharedAuthority,
    pir: SharedPir,
    nickname: &str,
) -> Result<()> {
    eprintln!("bootstrapping Tor to serve...");
    let client = TorClient::create_bootstrapped(TorClientConfig::default()).await?;

    let nick = HsNickname::new(nickname.to_string()).map_err(|e| anyhow!("invalid nickname: {e}"))?;
    let mut cfg_builder = OnionServiceConfigBuilder::default();
    cfg_builder.nickname(nick);
    #[cfg(feature = "pow")]
    cfg_builder.enable_pow(true); // require Equi-X proof-of-work under load (see the `pow` cargo feature)
    let svc_cfg = cfg_builder.build()?;
    let (service, requests) = client
        .launch_onion_service(svc_cfg)?
        .ok_or_else(|| anyhow!("onion service is disabled in the configuration"))?;

    match service.onion_address() {
        Some(addr) => eprintln!(
            "serving at http://{}/ (may take a few minutes to become reachable)",
            addr.display_unredacted()
        ),
        None => eprintln!("serving (onion address not yet available)"),
    }

    // handle_rend_requests accepts rendezvous requests and yields per-client stream requests. Serve each on
    // its own task so slow clients don't block others, and stop cleanly on Ctrl-C.
    let mut streams = Box::pin(handle_rend_requests(requests));
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    loop {
        tokio::select! {
            maybe_req = streams.next() => {
                let Some(req) = maybe_req else { break };
                // Bound concurrency: take a permit up front and shed the request if we are at capacity, rather
                // than spawn tasks without limit (DoS guard). The permit is released when the task ends.
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    eprintln!("at capacity ({MAX_CONCURRENT_REQUESTS} in flight); shedding a request");
                    continue;
                };
                let reader = reader.clone();
                // Snapshot the current authority + PIR corpus for this request (a re-crawl may later swap them).
                let authority = authority.read().map(|a| a.clone()).unwrap_or_else(|_| Arc::new(Authority::empty()));
                let pir = pir.read().map(|p| p.clone()).unwrap_or_else(|_| Arc::new(PirCorpus::from_docs(&[])));
                tokio::spawn(async move {
                    let _permit = permit; // held for the task's lifetime; frees a slot on drop
                    let stream = match req.accept(Connected::new_empty()).await {
                        Ok(s) => s,
                        Err(e) => { eprintln!("accept failed: {e}"); return; }
                    };
                    // Overall cap (reads have their own REQUEST_TIMEOUT inside): a stalled client can't hold a slot
                    // indefinitely, but a slow Tor download of a large table can finish.
                    match timeout(RESPONSE_TIMEOUT, serve_one(stream, &reader, &authority, &pir)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => eprintln!("request failed: {e}"),
                        Err(_) => eprintln!("request timed out after {}s", RESPONSE_TIMEOUT.as_secs()),
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("shutting down (Ctrl-C)...");
                break;
            }
        }
    }
    drop(service); // stop advertising the onion service
    Ok(())
}

/// Read one request off the stream, render its results page (or answer a PIR route), and write the response.
async fn serve_one<S>(
    mut stream: S,
    reader: &AsacReader,
    authority: &Authority,
    pir: &PirCorpus,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = timeout(REQUEST_TIMEOUT, read_request_head(&mut stream))
        .await
        .map_err(|_| anyhow!("request read timed out"))??;
    let target = parse_request_target(&head).unwrap_or_else(|| "/".to_string());

    // Private-query routes answer binary and need the request body (the index batch), so branch before the
    // HTML handler. The deployment plan: these are the onion-served PIR endpoints the wasm client talks to.
    if PirCorpus::is_route(&target) {
        let method = parse_request_method(&head).unwrap_or_default();
        let body = timeout(REQUEST_TIMEOUT, read_request_body(&mut stream, &head))
            .await
            .map_err(|_| anyhow!("request read timed out"))??;
        let (status, out) = pir.route(&method, &target, &body);
        if matches!(target.as_str(), "/kw/answer" | "/kw/2pir/answer") && status == "200 OK" {
            STATS.count_lookup(); // a count only: no time, path, body or address is kept
        }
        stream.write_all(binary_head(status, out.len()).as_bytes()).await?;
        stream.write_all(&out).await?; // the stored table bytes, not a copy
        stream.flush().await?;
        stream.close().await?;
        return Ok(());
    }

    // Drop the underlying error detail: it could echo the query, and we never log queries (PLAN 4.3 #6).
    let html = handle(reader, &target, MAX_RESULTS, authority).map_err(|_| anyhow!("search failed"))?;
    stream.write_all(http_response(&html).as_bytes()).await?;
    stream.flush().await?; // Arti buffers a partial cell until flush.
                           // Graceful close (flush + end the stream) rather than an abrupt drop. An Arti onion-service stream may
                           // still END with a non-DONE reason on the client side regardless, so the fetcher tolerates that (asac-fetch).
    stream.close().await?;
    Ok(())
}

/// Build the PIR record set from the crawled docs: one record per doc ("title\turl\ttext", byte-capped) at slot
/// [`doc_slot`], in a table of n = a perfect square >= MIN_DOC_RECORDS (asac-pir requires a square; a tiny table
/// has a tiny PIANO hint budget) whose other slots are empty records.
fn pir_records_from_docs(docs: &[asac_crawler::CrawledDoc]) -> Vec<Vec<u8>> {
    const MAX_REC: usize = 512; // cap record width to bound the PIR DB size (shortcut: fine for a top-N index)
    let n = keyword::perfect_square_at_least(docs.len().max(keyword::MIN_DOC_RECORDS));
    let sqrt = (n as f64).sqrt() as usize;
    let mut recs = vec![Vec::new(); n];
    for (i, d) in docs.iter().enumerate() {
        let mut b = full_text(d);
        b.truncate(MAX_REC);
        recs[doc_slot(i, sqrt)] = b;
    }
    recs
}

fn full_text(d: &asac_crawler::CrawledDoc) -> Vec<u8> {
    format!("{}\t{}\t{}", d.title, d.url, d.text).into_bytes()
}

/// Record slot of doc `i` in a table of `sqrt`^2 records: docs go one per PIANO chunk in turn (chunk = `i % sqrt`),
/// so a search's real results draw on many chunks' hint pools. Stored contiguously, the top docs all sat in the
/// first chunks and drained their pools after 4-5 searches (live run 2026-12-13). Bijective on `0..sqrt^2`.
fn doc_slot(i: usize, sqrt: usize) -> usize {
    (i % sqrt) * sqrt + i / sqrt
}

/// Answer a PIR route. The index batch is untrusted; `wire::decode_indices` bounds-checks it (< n) and caps
/// its size before `Server::answer`, which would otherwise panic out of range.
/// `n` records, `records_wire` their `/records` encoding (served as is).
fn pir_response<'a>(
    method: &str,
    target: &str,
    body: &[u8],
    n: usize,
    records_wire: &'a [u8],
    db: &SingleServerDb,
) -> (&'static str, Cow<'a, [u8]>) {
    match (method, target) {
        ("OPTIONS", _) => ("204 No Content", Cow::Borrowed(&[])),
        ("GET", "/records") => ("200 OK", Cow::Borrowed(records_wire)),
        ("POST", "/answer") => match wire::decode_indices(body, n) {
            Ok(idx) => ("200 OK", Cow::Owned(Server::new(db).answer(&idx))),
            Err(why) => ("400 Bad Request", Cow::Borrowed(why.as_bytes())),
        },
        _ => ("404 Not Found", Cow::Borrowed(b"not found")),
    }
}

/// First token of the request line (the HTTP method).
fn parse_request_method(head: &[u8]) -> Option<String> {
    String::from_utf8_lossy(head)
        .lines()
        .next()?
        .split_whitespace()
        .next()
        .map(str::to_string)
}

/// `Content-Length` of a request head (0 if absent/unparseable).
fn content_length_of(head: &[u8]) -> usize {
    for line in String::from_utf8_lossy(head).lines() {
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            return v.trim().parse().unwrap_or(0);
        }
    }
    0
}

/// Read the request body: the bytes already past the head's CRLFCRLF, then up to `Content-Length` more (capped).
async fn read_request_body<S: AsyncRead + Unpin>(stream: &mut S, head: &[u8]) -> std::io::Result<Vec<u8>> {
    const CAP: usize = 1 << 20; // 1 MiB (untrusted)
    let clen = content_length_of(head).min(CAP);
    let start = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(head.len());
    let mut body = head.get(start..).unwrap_or(&[]).to_vec();
    let mut chunk = [0u8; 1024];
    while body.len() < clen {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(clen);
    Ok(body)
}

/// The HTTP/1.1 response head for a `len`-byte octet-stream body, with CORS (so the wasm page can call it).
fn binary_head(status: &str, len: usize) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\n\
Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
Access-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n"
    )
}

/// Read until the end of the HTTP request head (`\r\n\r\n`), EOF, or a sanity cap.
async fn read_request_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 8192 || buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(buf)
}

/// Extract the request target (path+query) from an HTTP request head: the 2nd token of the request line.
fn parse_request_target(head: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let _method = parts.next()?;
    parts.next().map(|t| t.to_string())
}

/// Wrap an HTML body in a minimal HTTP/1.1 `200` response with `Connection: close`.
fn http_response(html: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
Content-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_reads_the_request_line() {
        let head = b"GET /search?q=rust+lang HTTP/1.1\r\nHost: x.onion\r\n\r\n";
        assert_eq!(parse_request_target(head).as_deref(), Some("/search?q=rust+lang"));
    }

    #[test]
    fn parse_target_handles_garbage() {
        assert_eq!(parse_request_target(b""), None);
        assert_eq!(parse_request_target(b"GET"), None); // no target token
    }

    #[test]
    fn http_response_has_matching_content_length() {
        let body = "<html>hi</html>";
        let resp = http_response(body);
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(resp.ends_with(body));
    }

    #[test]
    fn recrawl_interval_parsing() {
        assert_eq!(recrawl_interval(Some("3600")), Some(Duration::from_secs(3600)));
        assert_eq!(recrawl_interval(Some("  60 ")), Some(Duration::from_secs(60)));
        assert_eq!(recrawl_interval(Some("0")), None); // 0 disables
        assert_eq!(recrawl_interval(Some("nope")), None);
        assert_eq!(recrawl_interval(None), None);
    }

    #[test]
    fn pir_records_padded_to_perfect_square() {
        let r = pir_records_from_docs(&[]); // no docs -> 256 empty records (the MIN_DOC_RECORDS budget floor)
        let s = (r.len() as f64).sqrt() as usize;
        assert_eq!(s * s, r.len());
        assert_eq!(r.len(), keyword::MIN_DOC_RECORDS);
    }

    #[test]
    fn method_and_content_length_parse() {
        let h = b"POST /answer HTTP/1.1\r\nContent-Length: 8\r\n\r\n";
        assert_eq!(parse_request_method(h).as_deref(), Some("POST"));
        assert_eq!(content_length_of(h), 8);
    }

    #[test]
    fn pir_response_serves_records_answers_and_rejects() {
        let records: Vec<Vec<u8>> = vec![
            b"aaaa".to_vec(),
            b"bbbb".to_vec(),
            b"cccc".to_vec(),
            b"dddd".to_vec(),
        ];
        let db = SingleServerDb::from_records(&records);
        let w = wire::encode_records(&records);
        let n = records.len();
        // GET /records round-trips the record set
        let (st, body) = pir_response("GET", "/records", &[], n, &w, &db);
        assert_eq!(st, "200 OK");
        assert_eq!(wire::decode_records(&body), Some(records.clone()));
        // POST /answer returns the XOR of the requested records
        let batch = wire::encode_indices(&[0, 1]);
        let (st2, ans) = pir_response("POST", "/answer", &batch, n, &w, &db);
        assert_eq!(st2, "200 OK");
        let expect: Vec<u8> = records[0].iter().zip(&records[1]).map(|(a, b)| a ^ b).collect();
        assert_eq!(&ans[..], &expect[..]);
        // out-of-range index is rejected before answer() (would otherwise panic)
        assert_eq!(
            pir_response("POST", "/answer", &wire::encode_indices(&[99]), n, &w, &db).0,
            "400 Bad Request"
        );
        // unknown route
        assert_eq!(
            pir_response("GET", "/answer", &[], n, &w, &db).0,
            "404 Not Found"
        );
    }

    #[test]
    fn corpus_routes_keyword_table_and_version() {
        let pir = PirCorpus::from_docs(&[]);
        assert!(PirCorpus::is_route("/kw/answer") && !PirCorpus::is_route("/search"));
        let (st, v) = pir.route("GET", "/version", &[]);
        assert_eq!((st, v.len()), ("200 OK", 16));
        let (st, body) = pir.route("GET", "/kw/records", &[]);
        assert_eq!(st, "200 OK");
        assert_eq!(wire::decode_records(&body), Some(pir.kw.clone()));
        let (st, ans) = pir.route("POST", "/kw/answer", &wire::encode_indices(&[0, 1]));
        assert_eq!((st, ans.len()), ("200 OK", keyword::BUCKET_WIDTH));
    }

    #[test]
    fn docs_are_spread_one_per_chunk_and_slots_are_a_bijection() {
        let mut seen: Vec<usize> = (0..256).map(|i| doc_slot(i, 16)).collect();
        assert_eq!(
            &seen[..3],
            &[0, 16, 32],
            "consecutive docs land in different chunks"
        );
        seen.sort_unstable();
        assert_eq!(seen, (0..256).collect::<Vec<_>>());
    }

    #[test]
    fn common_term_results_come_from_different_chunks() {
        let docs: Vec<asac_crawler::CrawledDoc> = (0..40)
            .map(|i| asac_crawler::CrawledDoc {
                url: format!("https://x/{i}"),
                title: format!("Doc {i}"),
                text: "common".into(),
                links: vec![],
                body: String::new(),
                media: vec![],
            })
            .collect();
        let pir = PirCorpus::from_docs(&docs);
        let s = (pir.records.len() as f64).sqrt() as usize;
        let (b, fp) = keyword::locate("common", pir.kw.len());
        let ids = keyword::find(&pir.kw[b], &fp).unwrap();
        assert!(
            String::from_utf8_lossy(&pir.records[ids[1] as usize]).starts_with("Doc 1\t"),
            "doc order kept"
        );
        let mut chunks: Vec<u32> = ids.iter().map(|&id| id / s as u32).collect();
        chunks.dedup();
        assert_eq!(chunks.len(), ids.len(), "every result in its own chunk: {ids:?}");
    }

    #[test]
    fn keyword_index_covers_text_past_the_record_cap() {
        let doc = asac_crawler::CrawledDoc {
            url: "https://x/".into(),
            title: "Long page".into(),
            text: format!("{} zanzibar", "filler ".repeat(200)), // the rare word sits far past 512 bytes
            links: vec![],
            body: String::new(),
            media: vec![],
        };
        let pir = PirCorpus::from_docs(&[doc]);
        assert!(
            !String::from_utf8_lossy(&pir.records[0]).contains("zanzibar"),
            "record stays capped"
        );
        let (b, fp) = keyword::locate("zanzibar", pir.kw.len());
        assert_eq!(
            keyword::find(&pir.kw[b], &fp),
            Some(vec![0]),
            "but the index knows doc 0 has it"
        );
    }

    #[test]
    fn binary_head_has_cors_and_length() {
        let s = binary_head("200 OK", 2);
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(s.contains("Content-Length: 2\r\n"));
        assert!(s.contains("Access-Control-Allow-Origin: *"));
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[test]
    fn blocked_pages_never_reach_the_private_search_tables() {
        let doc = |url: &str, text: &str| CrawledDoc {
            url: url.into(),
            title: "t".into(),
            text: text.into(),
            links: Vec::new(),
            body: text.into(),
            media: Vec::new(),
        };
        let filter = ContentFilter::new(NoKnownIllegal).block_term("forbiddenword");
        let mut index = AsacIndex::new().unwrap();
        let kept = index_allowed(
            &mut index,
            &filter,
            vec![doc("http://a.example/", "clean page"), doc("http://b.example/", "has forbiddenword in it")],
        );
        assert_eq!(kept.len(), 1);
        let pir = PirCorpus::from_docs(&kept);
        assert!(pir.records.iter().all(|r| !String::from_utf8_lossy(r).contains("forbiddenword")));
        assert!(pir.records.iter().any(|r| String::from_utf8_lossy(r).contains("clean page")));
    }

    #[test]
    fn version_log_is_kept_across_restarts_and_served() {
        let dir = std::env::temp_dir().join(format!("asac-vlog-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let docs = |t: &str| vec![CrawledDoc { url: "http://a/".into(), title: t.into(), text: "x".into(), links: vec![], body: "x".into(), media: vec![] }];
        let mut log = VersionLog::open(&dir).unwrap();
        let a = log.record(PirCorpus::from_docs(&docs("one")));
        let b = log.record(PirCorpus::from_docs(&docs("two")));
        let key: [u8; 32] = ed25519_dalek::VerifyingKey::from(&log.key).to_bytes();
        let head = versionlog::check(&b.log, &key, &b.version, "").unwrap();
        assert!(head.starts_with("1:"), "two versions logged: {head}");
        let mut again = VersionLog::open(&dir).unwrap(); // a restart keeps the key and the history
        let c = again.record(PirCorpus::from_docs(&docs("two")));
        assert_eq!(c.log, b.log, "same version again: nothing appended");
        assert!(versionlog::check(&c.log, &key, &a.version, "").is_err(), "an old version is not current");
        assert_eq!(&*c.route("GET", "/log/key", &[]).1, c.log_key.as_bytes());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn two_operators_answer_a_record_neither_can_see() {
        let docs: Vec<CrawledDoc> = (0..20).map(|i| CrawledDoc { url: format!("http://a/{i}"), title: format!("Doc {i}"), text: "x".into(), links: vec![], body: "x".into(), media: vec![] }).collect();
        let pir = PirCorpus::from_docs(&docs); // both operators hold the same corpus
        let n = pir.records.len();
        let want = 7;
        let r0: Vec<bool> = (0..n).map(|k| k % 3 == 0).collect();
        let (q0, q1) = asac_pir::two_server::make_queries(n, want, &r0);
        let ask = |q: &[bool]| pir.route("POST", "/2pir/answer", &wire::encode_select(q)).1.into_owned();
        let rec = asac_pir::two_server::combine(&ask(&q0), &ask(&q1));
        let mut expect = pir.records[want].clone();
        expect.resize(rec.len(), 0);
        assert_eq!(rec, expect);
        assert_eq!(pir.route("POST", "/2pir/answer", &[1, 2, 3]).0, "400 Bad Request");
        assert_eq!(&*pir.route("GET", "/2pir/sizes", &[]).1, format!("{} {}", n, pir.kw.len()).as_bytes());
    }

    #[test]
    fn stats_publish_only_a_finished_noisy_day() {
        let s = Stats { day: std::sync::Mutex::new((0, 0, None)) };
        s.tick(100, 0);
        for _ in 0..300 { s.tick(100, 1); }
        assert!(s.day.lock().unwrap().2.is_none(), "nothing published during the day");
        s.tick(101, 0);
        let (day, noisy) = s.day.lock().unwrap().2.unwrap();
        assert_eq!(day, 100);
        assert!((noisy - 300).abs() < 2000, "noisy, not wild: {noisy}");
    }

    #[test]
    fn nickname_and_config_build_offline() {
        // The one onion-service-config step reachable without a live network.
        let nick = HsNickname::new("asac".to_string()).expect("valid nickname");
        OnionServiceConfigBuilder::default()
            .nickname(nick)
            .build()
            .expect("config builds");
    }

    // Slow-loris defence: a client that accepts the stream but never sends its request must be cut off by
    // REQUEST_TIMEOUT, so it cannot hold a request slot forever. Verifies serve_one is interruptible.
    #[tokio::test]
    async fn slow_client_is_cut_off_by_the_request_timeout() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct Stalled; // reads never resolve; writes are no-ops
        impl AsyncRead for Stalled {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for Stalled {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                b: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(b.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let idx = AsacIndex::new().expect("index");
        let reader = idx.reader().unwrap();
        let authority = Authority::empty();
        let pir = PirCorpus::from_docs(&[]); // unused here (the stalled client never completes a request)
        let res = timeout(
            Duration::from_millis(50),
            serve_one(Stalled, &reader, &authority, &pir),
        )
        .await;
        assert!(
            res.is_err(),
            "a stalled client must be bounded by the per-request timeout"
        );
    }
}
