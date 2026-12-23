//! P4 live: private search over the Nym mixnet, hidden in Loopix-style cover traffic (STATUS.md P4).
//!
//! The client sends one packet per Poisson tick (rate `λ`, delays independent of what is queued). A tick
//! carries a queued PIR index batch if there is one, otherwise cover; both are framed to [`PACKET`] bytes and
//! both carry [`SURBS`] reply SURBs. The service answers EVERY packet with a [`REPLY`]-byte reply sent back on
//! those SURBs (`send_reply`), so it never learns the client's Nym address, and both directions are a constant
//! stream of same-size packets. A network observer sees the same traffic whether or not the user is searching.
//!
//! What each party learns: the network sees uniform Sphinx packets at a fixed rate; the service sees PIR index
//! batches (which hide the record, see asac-pir) and cover, from an anonymous SURB sender.
//!
//! Wire (inside the frame): request `[id:u32][table:u8][index batch]`, cover = empty; reply
//! `[id:u32][version:16][answer]`, cover reply = empty. The corpus version in every answer lets the client notice
//! that the service has re-crawled since the client built its hints (the answer would then decode to garbage). Table download: request `[id][2 + table][chunk:u32]`, reply
//! `[id][version:16][total:u32][chunk bytes]` ([`CHUNK`] bytes of the table's `wire::encode_records` form).
//! Chunk requests ride ticks that would otherwise be cover, so downloading changes nothing an observer sees.
//!
//! Backup services: a client may know several service addresses (each serving the same tables); it sends to one
//! and moves to the next with [`CoverClient::fail_over`] when replies stop. shortcut: the scheduler's delay PRNG is not a CSPRNG, which is fine for Loopix
//! (timings are public Poisson; secrecy is not what hides real sends, see PIR-SECURITY O6).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use asac_mix::{frame, unframe, PoissonScheduler};
use asac_pir::single_server::{Server, SingleServerDb};
use asac_pir::{keyword, wire};
use nym_sdk::mixnet::{
    IncludedSurbs, MixnetClient, MixnetClientSender, MixnetMessageSender, Recipient,
};
use tokio::sync::oneshot;

/// Request frame size (an index batch for sqrt(n) <= 254 fits).
pub const PACKET: usize = 1024;
/// Reply frame size: fits a keyword bucket (584 B) or a document record (<= [`ANSWER_MAX`] B).
pub const REPLY: usize = 1024;
/// Largest PIR answer that fits a reply: REPLY minus frame length, id and version.
pub const ANSWER_MAX: usize = REPLY - 4 - 4 - 16;
/// Reply SURBs attached to every packet, real or cover, so the two look the same to the service's gateway too.
/// Must exceed nym client-core's `minimum_reply_surb_storage_threshold` (10): the replying side keeps that many
/// in reserve and only spends below it to re-request more, so with fewer per packet replies stall on 10 s
/// re-requests (seen live: 1 SURB/packet timed out).
pub const SURBS: u32 = 12;
/// While a fetch waits, its request is sent again this often: the mixnet can lose a packet (seen live: ~80% loss
/// on a bad day), and resending the same batch reveals nothing new. Duplicate replies are ignored.
pub const RESEND: Duration = Duration::from_secs(15);
/// Largest table a download accepts. The size comes from the service; without a cap a broken or hostile one
/// (backups may be run by others) could make the proxy queue millions of chunk requests. The real keyword table
/// is ~3.5 MB.
pub const MAX_TABLE_BYTES: usize = 64 << 20;
/// Table bytes per download chunk: REPLY minus frame length, id, version and total.
pub const CHUNK: usize = REPLY - 4 - 4 - 16 - 4;

/// Which PIR table a request reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Table {
    Docs = 0,
    Keywords = 1,
}

struct Pir {
    n: usize,
    db: SingleServerDb,
}

/// The service's two PIR tables, built from document records (`"title\turl\ttext"`, as asac-server serves).
pub struct Tables {
    docs: Pir,
    kw: Pir,
    /// `keyword::corpus_version`, the same value asac-server's `/version` returns for these tables.
    version: [u8; 16],
    /// `wire::encode_records` of docs and kw, served in [`CHUNK`]s.
    wire: [Vec<u8>; 2],
}

impl Tables {
    /// Build both tables. Records are truncated to fit [`REPLY`] and padded to a perfect square >= 64.
    pub fn from_records(records: &[Vec<u8>]) -> (Self, Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut docs: Vec<Vec<u8>> =
            records.iter().map(|r| r[..r.len().min(ANSWER_MAX)].to_vec()).collect();
        docs.resize(keyword::perfect_square_at_least(docs.len().max(keyword::MIN_BUCKETS)), Vec::new());
        let kw = keyword::table_from_records(&docs);
        (Self::from_tables(&docs, &kw), docs, kw)
    }

    /// Serve two tables exactly as given, e.g. asac-server's `/records` and `/kw/records`, so the answers match
    /// the hints a client built from those same downloads.
    pub fn from_tables(docs: &[Vec<u8>], kw: &[Vec<u8>]) -> Self {
        let mut version = [0u8; 16];
        version.copy_from_slice(keyword::corpus_version(docs, kw).as_bytes());
        Self {
            docs: Pir { n: docs.len(), db: SingleServerDb::from_records(docs) },
            kw: Pir { n: kw.len(), db: SingleServerDb::from_records(kw) },
            version,
            wire: [wire::encode_records(docs), wire::encode_records(kw)],
        }
    }

    /// The reply payload for a request payload: `[id][version][answer]`, or empty for cover or anything malformed
    /// (the batch is untrusted; `wire::decode_indices` bounds-checks it before `Server::answer`).
    pub fn answer(&self, payload: &[u8]) -> Vec<u8> {
        if payload.len() < 5 {
            return Vec::new();
        }
        let pir = match payload[4] {
            0 => &self.docs,
            1 => &self.kw,
            t @ (2 | 3) => return self.chunk(&payload[..4], &self.wire[t as usize - 2], &payload[5..]),
            _ => return Vec::new(),
        };
        match wire::decode_indices(&payload[5..], pir.n) {
            Ok(idx) => [&payload[..4], &self.version[..], &Server::new(&pir.db).answer(&idx)[..]].concat(),
            Err(_) => Vec::new(),
        }
    }
}

impl Tables {
    fn chunk(&self, id: &[u8], table: &[u8], idx: &[u8]) -> Vec<u8> {
        let Ok(idx) = <[u8; 4]>::try_from(idx).map(u32::from_le_bytes) else { return Vec::new() };
        let start = (idx as usize).saturating_mul(CHUNK);
        if start >= table.len() {
            return Vec::new();
        }
        let part = &table[start..(start + CHUNK).min(table.len())];
        [id, &self.version[..], &(table.len() as u32).to_le_bytes(), part].concat()
    }
}

/// Run the search service on `client` until the mixnet stream ends: answer every packet that carries SURBs.
/// Packets without SURBs are dropped (the service never asks for or uses a sender's address). `tables` may be
/// swapped while serving (a re-crawl); each packet is answered from one consistent snapshot.
pub async fn serve(mut client: MixnetClient, tables: Arc<RwLock<Tables>>, stats: Arc<Sent>) {
    let sender = client.split_sender();
    while let Some(msgs) = client.wait_for_messages().await {
        for m in msgs {
            stats.received.fetch_add(1, Ordering::Relaxed);
            let Some(tag) = m.sender_tag else { continue };
            let payload = unframe(&m.message).unwrap_or_default();
            let answer = tables.read().map(|t| t.answer(&payload)).unwrap_or_default();
            let reply = frame(&answer, REPLY).unwrap_or_else(|| frame(&[], REPLY).unwrap());
            if sender.send_reply(tag, reply).await.is_ok() {
                stats.replied.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Traffic counters (client: real/cover sent, replies received; service: received, replied).
#[derive(Default)]
pub struct Sent {
    pub real: AtomicU64,
    pub cover: AtomicU64,
    pub filler: AtomicU64,
    pub received: AtomicU64,
    pub replied: AtomicU64,
    /// Set when the client's send loop has stopped (no more real or cover packets will go out).
    pub dead: AtomicBool,
}

impl std::fmt::Display for Sent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        write!(f, "sent {} real + {} download + {} cover, received {}, replied {}", g(&self.real), g(&self.filler), g(&self.cover), g(&self.received), g(&self.replied))
    }
}

/// A client that keeps a constant Poisson-rate packet stream to the service and multiplexes PIR fetches onto it.
pub struct CoverClient {
    queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    filler: Arc<Mutex<VecDeque<Vec<u8>>>>,
    services: Arc<Vec<Recipient>>,
    current: Arc<AtomicUsize>,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>>,
    next_id: AtomicU32,
    pub sent: Arc<Sent>,
}

impl CoverClient {
    /// Start the send loop (rate `rate` packets/s) and the reply loop on `client`, aimed at the first of
    /// `services` (the others are backups, see [`fail_over`](Self::fail_over)).
    pub fn start(mut client: MixnetClient, services: Vec<Recipient>, rate: f64, seed: u64) -> Self {
        assert!(!services.is_empty(), "at least one service");
        let services = Arc::new(services);
        let current: Arc<AtomicUsize> = Arc::default();
        let queue: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::default();
        let filler: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::default();
        let pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>> = Arc::default();
        let sent: Arc<Sent> = Arc::default();
        let sender: MixnetClientSender = client.split_sender();

        let (q, fq, s, svc, cur) = (queue.clone(), filler.clone(), sent.clone(), services.clone(), current.clone());
        tokio::spawn(async move {
            let mut sched = PoissonScheduler::new(rate, seed);
            loop {
                // Delay drawn before looking at the queue: the schedule never depends on real traffic.
                tokio::time::sleep(Duration::from_secs_f64(sched.next_delay())).await;
                // Real first, then a download chunk, else cover: all three are the same size on the wire.
                let real = q.lock().unwrap().pop_front();
                let (payload, counter) = match real {
                    Some(r) => (r, &s.real),
                    None => match fq.lock().unwrap().pop_front() {
                        Some(f) => (f, &s.filler),
                        None => (Vec::new(), &s.cover),
                    },
                };
                let pkt = frame(&payload, PACKET).expect("request fits PACKET");
                let to = svc[cur.load(Ordering::Relaxed) % svc.len()];
                // A send that errors or hangs means the stream (and cover) has stopped: say so and stop, so the owner
                // can restart rather than sit silently with real requests queued behind a dead stream.
                let send = sender.send_message(to, pkt, IncludedSurbs::new(SURBS));
                let failure = match tokio::time::timeout(Duration::from_secs(30), send).await {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(e.to_string()),
                    Err(_) => Some("send blocked for 30 s".to_string()),
                };
                if let Some(why) = failure {
                    eprintln!("mixnet send failed: {why}");
                    s.dead.store(true, Ordering::Relaxed);
                    break;
                }
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });

        let (p, s) = (pending.clone(), sent.clone());
        tokio::spawn(async move {
            while let Some(msgs) = client.wait_for_messages().await {
                for m in msgs {
                    s.received.fetch_add(1, Ordering::Relaxed);
                    let payload = unframe(&m.message).unwrap_or_default();
                    if payload.len() < 4 {
                        continue; // cover reply
                    }
                    let id = u32::from_le_bytes(payload[..4].try_into().unwrap());
                    if let Some(tx) = p.lock().unwrap().remove(&id) {
                        let _ = tx.send(payload[4..].to_vec());
                    }
                }
            }
        });

        Self { queue, filler, services, current, pending, next_id: AtomicU32::new(1), sent }
    }

    /// Switch to the next service address (call when one stops replying). Returns the new index.
    pub fn fail_over(&self) -> usize {
        (self.current.fetch_add(1, Ordering::Relaxed) + 1) % self.services.len()
    }

    /// How many service addresses this client knows.
    pub fn service_count(&self) -> usize {
        self.services.len()
    }

    fn register(&self, body: &[u8]) -> (Vec<u8>, oneshot::Receiver<Vec<u8>>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        ([&id.to_le_bytes()[..], body].concat(), rx)
    }

    /// Download one table (its `wire::encode_records` bytes) over the mixnet in [`CHUNK`]s carried by would-be
    /// cover ticks. Returns `(version, bytes)`, or `None` if the service stopped answering or its version
    /// changed mid-download (call again).
    pub async fn download(&self, table: Table) -> Option<([u8; 16], Vec<u8>)> {
        let ask = |idx: u32| self.register(&[&[2 + table as u8][..], &idx.to_le_bytes()].concat());
        let parse = |r: Vec<u8>| -> Option<([u8; 16], usize, Vec<u8>)> {
            let v: [u8; 16] = r.get(..16)?.try_into().ok()?;
            let total = u32::from_le_bytes(r.get(16..20)?.try_into().ok()?) as usize;
            Some((v, total, r[20..].to_vec()))
        };
        let (p, rx) = ask(0);
        self.filler.lock().unwrap().push_back(p);
        let (version, total, first) =
            parse(tokio::time::timeout(Duration::from_secs(120), rx).await.ok()?.ok()?)?;
        if total > MAX_TABLE_BYTES {
            return None;
        }
        let n = total.div_ceil(CHUNK).max(1);
        let mut parts: Vec<Option<Vec<u8>>> = vec![None; n];
        parts[0] = Some(first);
        for _pass in 0..3 {
            let missing: Vec<usize> = (0..n).filter(|&i| parts[i].is_none()).collect();
            if missing.is_empty() {
                break;
            }
            let rxs: Vec<_> = missing
                .iter()
                .map(|&i| {
                    let (p, rx) = ask(i as u32);
                    self.filler.lock().unwrap().push_back(p);
                    (i, rx)
                })
                .collect();
            // Wait while replies keep coming (the real send rate can be below `rate` when the Nym client applies
            // backpressure); give the pass up after 3 chunks in a row see nothing for 90 s.
            let mut misses = 0;
            for (i, rx) in rxs {
                if misses >= 3 {
                    break;
                }
                match tokio::time::timeout(Duration::from_secs(90), rx).await {
                    Ok(Ok(r)) => {
                        let (v, t, bytes) = parse(r)?;
                        if v != version || t != total {
                            return None; // re-crawled mid-download
                        }
                        parts[i] = Some(bytes);
                        misses = 0;
                    }
                    _ => misses += 1,
                }
            }
            self.filler.lock().unwrap().clear(); // drop requests the deadline gave up on
            self.pending.lock().unwrap().retain(|_, tx| !tx.is_closed());
        }
        let mut out: Vec<u8> = parts.into_iter().collect::<Option<Vec<_>>>()?.concat();
        out.truncate(total);
        (out.len() == total).then_some((version, out))
    }

    /// Fetch the server's PIR answer for `batch` (wire-encoded indices) from `table`, with the corpus version it
    /// was computed on. The request rides the next free Poisson tick in place of a cover packet. `None` on
    /// timeout or a malformed reply.
    pub async fn fetch(&self, table: Table, batch: &[u8], wait: Duration) -> Option<([u8; 16], Vec<u8>)> {
        if 5 + batch.len() + 4 > PACKET {
            return None; // too big for one packet: queueing it would kill the send loop
        }
        let (payload, rx) = self.register(&[&[table as u8][..], batch].concat());
        let id = u32::from_le_bytes(payload[..4].try_into().unwrap());
        let got = wait_resending(rx, wait, RESEND, || self.queue.lock().unwrap().push_back(payload.clone())).await;
        self.pending.lock().unwrap().remove(&id);
        let got = got?;
        Some((got.get(..16)?.try_into().ok()?, got[16..].to_vec()))
    }
}

/// Call `send`, then wait up to `wait` for `rx`, calling `send` again every `every` until a reply comes.
async fn wait_resending<T>(
    mut rx: oneshot::Receiver<T>,
    wait: Duration,
    every: Duration,
    mut send: impl FnMut(),
) -> Option<T> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        send();
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(every.min(left), &mut rx).await {
            Ok(r) => return r.ok(),
            Err(_) if left <= every => return None,
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A lost request is sent again every `every` until the reply arrives; with no reply it gives up at `wait`.
    #[test]
    fn fetch_resends_until_a_reply_or_the_deadline() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let ms = Duration::from_millis;
            let (tx, rx) = oneshot::channel::<u8>();
            tokio::spawn(async move {
                tokio::time::sleep(ms(250)).await;
                let _ = tx.send(7);
            });
            let mut sends = 0;
            assert_eq!(wait_resending(rx, ms(2000), ms(100), || sends += 1).await, Some(7));
            assert!((3..=4).contains(&sends), "resent while waiting: {sends}");

            let (_tx, rx) = oneshot::channel::<u8>();
            let (mut sends, t0) = (0, std::time::Instant::now());
            assert_eq!(wait_resending(rx, ms(350), ms(100), || sends += 1).await, None);
            assert!(t0.elapsed() < ms(600) && sends == 4, "gave up at the deadline after {sends} sends");
        });
    }
    use asac_pir::single_server::{preprocess_streaming_keyed, query_begin, query_finish, Params};

    fn demo() -> Vec<Vec<u8>> {
        ["Tor History\thttps://tp.org/history\tonion routing began in the 1990s",
         "Apple Pie\thttps://food.example/pie\tbutter sugar apples",
         "Mixnets\thttps://mix.example\tsphinx packets and loopix cover traffic"]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect()
    }

    // Offline: the service's answer equals Server::answer, cover and junk get an empty reply, all fit REPLY.
    #[test]
    fn answer_handles_real_cover_and_junk() {
        let (t, docs, _) = Tables::from_records(&demo());
        let batch = wire::encode_indices(&[0, 9]);
        let payload = [&7u32.to_le_bytes()[..], &[Table::Docs as u8], &batch].concat();
        let reply = t.answer(&payload);
        assert_eq!(&reply[..4], &7u32.to_le_bytes());
        assert_eq!(&reply[4..20], &t.version[..], "every answer names its corpus version");
        let want = Server::new(&SingleServerDb::from_records(&docs)).answer(&[0, 9]);
        assert_eq!(&reply[20..], &want[..]);
        assert!(frame(&reply, REPLY).is_some());
        assert!(t.answer(&[]).is_empty(), "cover");
        assert!(t.answer(&[1, 0, 0, 0, 9, 1, 0, 0, 0]).is_empty(), "bad table");
        let oob = [&1u32.to_le_bytes()[..], &[0], &wire::encode_indices(&[999])].concat();
        assert!(t.answer(&oob).is_empty(), "out-of-range index rejected");
    }

    // Offline: chunks rebuild the exact wire form of each table and carry the corpus version.
    #[test]
    fn chunks_rebuild_the_tables() {
        let (t, docs, kw) = Tables::from_records(&demo());
        let version = keyword::corpus_version(&docs, &kw);
        for (table, want) in [(Table::Docs, wire::encode_records(&docs)), (Table::Keywords, wire::encode_records(&kw))] {
            let mut got = Vec::new();
            for i in 0u32.. {
                let req = [&9u32.to_le_bytes()[..], &[2 + table as u8], &i.to_le_bytes()].concat();
                let r = t.answer(&req);
                if r.is_empty() {
                    break;
                }
                assert!(frame(&r, REPLY).is_some(), "chunk reply fits REPLY");
                assert_eq!(&r[..4], &9u32.to_le_bytes());
                assert_eq!(&r[4..20], version.as_bytes());
                assert_eq!(u32::from_le_bytes(r[20..24].try_into().unwrap()) as usize, want.len());
                got.extend_from_slice(&r[24..]);
            }
            assert_eq!(got, want);
        }
        assert!(t.answer(&[1, 0, 0, 0, 2, 0]).is_empty(), "short chunk index rejected");
    }

    // Gateway registration / directory reads on the live network time out now and then; retry a few times.
    async fn connect_retry() -> MixnetClient {
        let mut last = None;
        for attempt in 1..=3 {
            match MixnetClient::connect_new().await {
                Ok(c) => return c,
                Err(e) => {
                    eprintln!("connect attempt {attempt} failed: {e}");
                    last = Some(e);
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        }
        panic!("could not connect to Nym after 3 attempts: {last:?}");
    }

    // LIVE P4: a search service and a client, each its own Nym client, talking only through the mixnet. The
    // client runs constant-rate cover traffic and slips a private keyword lookup + document fetch into it.
    // Run: cargo test --manifest-path crates/asac-mix-nym/Cargo.toml -- --ignored live_private_search --nocapture
    #[test]
    #[ignore = "requires the live Nym network"]
    fn live_private_search_under_cover_traffic() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (tables, docs, kw) = Tables::from_records(&demo());
            let svc = connect_retry().await;
            let addr = *svc.nym_address();
            let svc_stats: Arc<Sent> = Arc::default();
            tokio::spawn(serve(svc, Arc::new(RwLock::new(tables)), svc_stats.clone()));
            let cli = connect_retry().await;
            let cover = CoverClient::start(cli, vec![addr], 4.0, 0xA5AC);

            // Client hints, as the browser builds them from /records and /kw/records.
            let width = |t: &[Vec<u8>]| t.iter().map(Vec::len).max().unwrap();
            let s = |n: usize| (n as f64).sqrt() as usize;
            let mut kh = preprocess_streaming_keyed(kw.len(), width(&kw), Params::lean(s(kw.len())), [1; 32], kw.iter().cloned());
            let mut dh = preprocess_streaming_keyed(docs.len(), width(&docs), Params::lean(s(docs.len())), [2; 32], docs.iter().cloned());
            let wait = Duration::from_secs(90);

            let t0 = std::time::Instant::now();
            let (bucket, fp) = keyword::locate("onion", kw.len());
            let q = query_begin(&mut kh, bucket).unwrap();
            let Some((_, ans)) = cover.fetch(Table::Keywords, &wire::encode_indices(q.indices()), wait).await else {
                panic!("keyword reply timed out. client: {}; service: {}", cover.sent, svc_stats);
            };
            let ids = keyword::find(&query_finish(&mut kh, q, &ans), &fp).expect("term present");
            assert_eq!(ids, vec![0]);
            let q = query_begin(&mut dh, ids[0] as usize).unwrap();
            let Some((_, ans)) = cover.fetch(Table::Docs, &wire::encode_indices(q.indices()), wait).await else {
                panic!("doc reply timed out. client: {}; service: {}", cover.sent, svc_stats);
            };
            let rec = query_finish(&mut dh, q, &ans);
            let text = String::from_utf8_lossy(&rec);
            assert!(text.starts_with("Tor History\thttps://tp.org/history"), "got {text:?}");

            let (real, cov) = (cover.sent.real.load(Ordering::Relaxed), cover.sent.cover.load(Ordering::Relaxed));
            println!("private search over Nym OK in {:.1}s. client: {}; service: {}", t0.elapsed().as_secs_f64(), cover.sent, svc_stats);
            assert_eq!(real, 2);
            assert!(cov > 0, "real packets must be mixed into cover");
        });
    }
}
