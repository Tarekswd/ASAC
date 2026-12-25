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

/// PIR-request bytes per fragment: a packet minus the frame length (4) and the fragment header (7).
pub const FRAG: usize = PACKET - 4 - 7;
/// Most fragments one PIR request may have (64 x 1013 B: a batch for sqrt(n) up to ~16 000).
pub const MAX_FRAGS: usize = 64;

/// Split a PIR request `[id][table][batch]` into packets `[id][table][idx:u8][count:u8][<= FRAG bytes]`. Every
/// request of a table splits into the same number of fragments (the batch length is fixed by the table size), real
/// or fake, so fragmentation reveals nothing; it lifts the one-packet limit (a 1.03 M-bucket keyword table needs a
/// 4 068-byte batch).
fn fragments(req: &[u8]) -> Vec<Vec<u8>> {
    let (head, batch) = req.split_at(5);
    let parts: Vec<&[u8]> = if batch.is_empty() { vec![&[][..]] } else { batch.chunks(FRAG).collect() };
    let count = parts.len() as u8;
    parts.iter().enumerate().map(|(i, p)| [head, &[i as u8, count], p].concat()).collect()
}

/// Service side: collects fragments per (sender, request id) and yields the whole request once all arrived.
/// Untrusted input: bounded counts, bounded table of partial requests (oldest dropped), no panics.
struct Reassembly<K> {
    parts: HashMap<(K, u32), Partial>,
}

/// Fragments received so far for one request, and when its first one arrived.
type Partial = (Vec<Option<Vec<u8>>>, std::time::Instant);

impl<K: std::hash::Hash + Eq + Copy> Reassembly<K> {
    fn new() -> Self {
        Self { parts: HashMap::new() }
    }

    /// The whole request for this packet, if it completes one; cover and download requests pass through.
    fn push(&mut self, from: K, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < 5 || !matches!(pkt[4], 0 | 1) {
            return Some(pkt.to_vec()); // cover (empty) or a table-download chunk request
        }
        let (idx, count) = (*pkt.get(5)? as usize, *pkt.get(6)? as usize);
        if count == 0 || count > MAX_FRAGS || idx >= count {
            return None;
        }
        let id = u32::from_le_bytes(pkt[..4].try_into().ok()?);
        let data = &pkt[7..];
        if count == 1 {
            return Some([&pkt[..5], data].concat());
        }
        if self.parts.len() >= 4096 {
            // Drop the oldest partial request (a sender that never completes cannot fill memory).
            let oldest = self.parts.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| *k)?;
            self.parts.remove(&oldest);
        }
        let entry = self.parts.entry((from, id)).or_insert_with(|| (vec![None; count], std::time::Instant::now()));
        if entry.0.len() != count {
            *entry = (vec![None; count], std::time::Instant::now()); // inconsistent count: start over
        }
        entry.0[idx] = Some(data.to_vec());
        if entry.0.iter().any(Option::is_none) {
            return None;
        }
        let (all, _) = self.parts.remove(&(from, id))?;
        Some([&pkt[..5], &all.into_iter().flatten().flatten().collect::<Vec<u8>>()[..]].concat())
    }
}

/// Run the search service on `client` until the mixnet stream ends: answer every packet that carries SURBs.
/// Packets without SURBs are dropped (the service never asks for or uses a sender's address). `tables` may be
/// swapped while serving (a re-crawl); each packet is answered from one consistent snapshot.
pub async fn serve(mut client: MixnetClient, tables: Arc<RwLock<Tables>>, stats: Arc<Sent>) {
    let sender = client.split_sender();
    let mut re = Reassembly::new();
    while let Some(msgs) = client.wait_for_messages().await {
        for m in msgs {
            stats.received.fetch_add(1, Ordering::Relaxed);
            let Some(tag) = m.sender_tag else { continue };
            let payload = unframe(&m.message).unwrap_or_default();
            // Every packet gets one reply: the answer when it completes a request, else an empty one.
            let answer = match re.push(tag, &payload) {
                Some(req) => tables.read().map(|t| t.answer(&req)).unwrap_or_default(),
                None => Vec::new(),
            };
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

/// Search shape for PIR cover traffic: table sizes and lookups per search, as the web client sends them
/// (asac-web: `TERMS_PER_SEARCH` = 3 keyword lookups, then `min(MAX_FETCHES = 10, sqrt(n_docs))` documents).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub sqrt: [usize; 2], // sqrt(n) of the docs (Table::Docs) and keyword (Table::Keywords) tables
}

impl Shape {
    /// From the two tables' record counts (perfect squares, as served).
    pub fn from_counts(n_docs: usize, n_kw: usize) -> Option<Self> {
        let r = |n: usize| { let s = (n as f64).sqrt().round() as usize; (s >= 2 && s * s == n).then_some(s) };
        Some(Self { sqrt: [r(n_docs)?, r(n_kw)?] })
    }
    fn slots(&self) -> usize {
        3 + self.sqrt[0].min(10)
    }
    /// The table slot `pos` of the repeating search pattern serves: 3 keyword slots, then the document slots.
    fn table_at(&self, pos: usize) -> usize {
        if pos % self.slots() < 3 { Table::Keywords as usize } else { Table::Docs as usize }
    }
}

/// What a tick sends.
#[derive(Debug, PartialEq, Eq)]
enum Pick {
    Real(Vec<u8>),   // a queued real request (or a resend, real or fake)
    Filler(Vec<u8>), // a table-download chunk
    Fake(usize),     // a fresh fake PIR request for this table
    Cover,           // empty cover (only until the shape is known)
}

/// Endpoint-unobservable cover traffic: with a known shape, EVERY tick carries a PIR request, real or fake, and the
/// table it targets follows a fixed search-shaped cycle (3 keyword slots, then the document slots), so the service
/// itself (the party PIR hides queries from) cannot tell when, or how often, a user searches. A real request waits
/// for the next slot of its table; a fake one (uniform index per chunk, spending no hint: PIR-SECURITY O10) fills
/// every other slot. Download chunks take a tick without moving the cycle.
#[derive(Default)]
struct Shaper {
    pos: usize,
    cur: VecDeque<(Vec<u8>, Kind)>, // the remaining fragments of the request being sent
}

/// What a sent packet was, for the traffic counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Real,
    Filler,
    Cover,
    Fake,
}

impl Shaper {
    /// `queues[t]`: new requests for table `t`; `queues[t + 2]`: resends. New requests go first: which queued item
    /// fills a slot is invisible to the service, and resends queued ahead of them once starved real searches (live
    /// 2026-12-25, ~40 s replies).
    fn pick(&mut self, shape: Option<&Shape>, queues: &mut [VecDeque<Vec<u8>>; 4], filler: &mut VecDeque<Vec<u8>>) -> Pick {
        let Some(shape) = shape else {
            // Shape unknown (no tables yet): real first, then a download chunk, else empty cover.
            let next = [1, 0, 3, 2].into_iter().find_map(|i| queues[i].pop_front());
            return match next {
                Some(r) => Pick::Real(r),
                None => filler.pop_front().map_or(Pick::Cover, Pick::Filler),
            };
        };
        let t = shape.table_at(self.pos);
        if let Some(r) = queues[t].pop_front().or_else(|| queues[t + 2].pop_front()) {
            self.pos += 1;
            return Pick::Real(r);
        }
        if let Some(f) = filler.pop_front() {
            return Pick::Filler(f);
        }
        self.pos += 1;
        Pick::Fake(t)
    }

    /// The next packet: the next fragment of the request in progress, else a newly picked request (split into
    /// fragments, sent over consecutive ticks). The cycle counts whole requests, so the trace stays the same.
    fn tick(
        &mut self,
        shape: Option<&Shape>,
        queues: &mut [VecDeque<Vec<u8>>; 4],
        filler: &mut VecDeque<Vec<u8>>,
        fake: &mut dyn FnMut(usize) -> Vec<u8>,
    ) -> (Vec<u8>, Kind) {
        if let Some(next) = self.cur.pop_front() {
            return next;
        }
        let (req, kind) = match self.pick(shape, queues, filler) {
            Pick::Real(r) => (r, Kind::Real),
            Pick::Fake(t) => (fake(t), Kind::Fake),
            Pick::Filler(f) => return (f, Kind::Filler),
            Pick::Cover => return (Vec::new(), Kind::Cover),
        };
        if req.len() < 5 {
            return (req, kind); // a fake that could not be made (no randomness): empty cover
        }
        let mut frs = fragments(&req).into_iter().map(|f| (f, kind));
        let first = frs.next().expect("at least one fragment");
        self.cur.extend(frs);
        first
    }
}

/// A fake PIR request for table `t`: the same bytes a real one has (`[id][table][index batch]`), with one uniformly
/// random index per chunk drawn from OS randomness (a predictable fake could be told apart from a real request).
fn fake_payload(id: u32, t: usize, shape: &Shape) -> Option<Vec<u8>> {
    let s = shape.sqrt[t];
    let mut noise = vec![0u8; 4 * s];
    getrandom::getrandom(&mut noise).ok()?;
    let idx = asac_pir::single_server::fake_indices(s, &noise)?;
    Some([&id.to_le_bytes()[..], &[t as u8], &wire::encode_indices(&idx)].concat())
}

/// How long a fake request waits for its reply (resent every [`RESEND`] meanwhile), as the proxy's real fetches do
/// (asac-nym `FETCH_WAIT`): a lost fake is resent exactly like a lost real request, so a resend reveals nothing.
pub const FAKE_WAIT: Duration = Duration::from_secs(45);

/// Active-interference check from the fake requests (Loopix's loop messages, for free): the service answers every
/// request, so each fake is a probe whose reply should come back. A passive observer cannot be detected; one who
/// drops or delays this client's traffic shows up here as lost or slow replies.
/// shortcut: a heuristic over the last [`PROBE_WINDOW`] probes; it cannot tell targeted interference from a bad
/// network day (live 2026-12-22 saw ~80% loss network-wide), so it warns rather than acts.
#[derive(Default)]
pub struct Probes {
    recent: VecDeque<Option<f64>>, // reply time in seconds, None = no reply within FAKE_WAIT
    best: Option<f64>,             // lowest median reply time seen this session
}

/// Probes the check looks at.
pub const PROBE_WINDOW: usize = 60;

/// Resend interval and give-up time for any request, real or fake (the same rule for both, so it reveals nothing),
/// from the measured reply time: resend after max(RESEND, 2 x median), give up after 3 x median within [45 s, 150 s].
/// With fixed 15 s resends, a gateway answering in ~40 s turned most traffic into resends (live 2026-12-25).
fn timing(p: &Probes) -> (Duration, Duration) {
    match p.median_reply() {
        Some(m) => (RESEND.max(Duration::from_secs_f64(2.0 * m)), Duration::from_secs_f64((3.0 * m).clamp(45.0, 150.0))),
        None => (RESEND, FAKE_WAIT),
    }
}

impl Probes {
    fn record(&mut self, reply: Option<f64>) {
        self.recent.push_back(reply);
        if self.recent.len() > PROBE_WINDOW {
            self.recent.pop_front();
        }
        if let Some(m) = self.median().filter(|_| self.recent.len() >= 20) {
            self.best = Some(self.best.map_or(m, |b| b.min(m)));
        }
    }

    /// Median reply time once at least 10 replies came back.
    fn median_reply(&self) -> Option<f64> {
        (self.recent.iter().flatten().count() >= 10).then(|| self.median()).flatten()
    }

    fn median(&self) -> Option<f64> {
        let mut t: Vec<f64> = self.recent.iter().flatten().copied().collect();
        t.sort_by(f64::total_cmp);
        t.get(t.len() / 2).copied()
    }

    /// True when every one of the last [`PROBE_WINDOW`] probes went unanswered: this client's stream receives
    /// nothing any more (seen live 2026-12-25: sends kept succeeding while no reply arrived), so it should reconnect.
    pub fn stalled(&self) -> bool {
        self.recent.len() == PROBE_WINDOW && self.recent.iter().all(Option::is_none)
    }

    /// `"ok: ..."`, `"warning: ..."` or `"warming up: ..."` (one line, counts only).
    pub fn report(&self) -> String {
        let n = self.recent.len();
        if n < 20 {
            return format!("warming up: {n} probe replies so far");
        }
        let lost = self.recent.iter().filter(|r| r.is_none()).count() as f64 / n as f64;
        let (med, best) = (self.median().unwrap_or(f64::INFINITY), self.best.unwrap_or(f64::INFINITY));
        let bad = lost > 0.5 || (med > 3.0 * best && med > 10.0);
        format!(
            "{}: last {n} probes, {:.0}% lost, median reply {med:.1} s (best this session {best:.1} s){}",
            if bad { "warning" } else { "ok" },
            100.0 * lost,
            if bad { " - your traffic may be dropped or delayed on purpose, or the mixnet is struggling" } else { "" }
        )
    }
}

/// A client that keeps a constant Poisson-rate packet stream to the service and multiplexes PIR fetches onto it.
pub struct CoverClient {
    probes: Arc<Mutex<Probes>>,
    queues: Arc<Mutex<[VecDeque<Vec<u8>>; 4]>>, // new requests by table (Docs, Keywords), then their resends
    shape: Arc<Mutex<Option<Shape>>>,
    filler: Arc<Mutex<VecDeque<Vec<u8>>>>,
    services: Arc<Vec<Recipient>>,
    current: Arc<AtomicUsize>,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>>,
    next_id: Arc<AtomicU32>, // one counter for real and fake requests, so ids reveal nothing either
    pub sent: Arc<Sent>,
}

impl CoverClient {
    /// Start the send loop (rate `rate` packets/s) and the reply loop on `client`, aimed at the first of
    /// `services` (the others are backups, see [`fail_over`](Self::fail_over)).
    pub fn start(mut client: MixnetClient, services: Vec<Recipient>, rate: f64, seed: u64) -> Self {
        assert!(!services.is_empty(), "at least one service");
        let services = Arc::new(services);
        let current: Arc<AtomicUsize> = Arc::default();
        let queues: Arc<Mutex<[VecDeque<Vec<u8>>; 4]>> = Arc::default();
        let shape: Arc<Mutex<Option<Shape>>> = Arc::default();
        let filler: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::default();
        let pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>> = Arc::default();
        let next_id = Arc::new(AtomicU32::new(1));
        let probes: Arc<Mutex<Probes>> = Arc::default();
        let sent: Arc<Sent> = Arc::default();
        let sender: MixnetClientSender = client.split_sender();

        let (qs, sh, fq, s, svc, cur) =
            (queues.clone(), shape.clone(), filler.clone(), sent.clone(), services.clone(), current.clone());
        let (pend, nid, prb) = (pending.clone(), next_id.clone(), probes.clone());
        tokio::spawn(async move {
            let mut sched = PoissonScheduler::new(rate, seed);
            let mut shaper = Shaper::default();
            loop {
                // Delay drawn before looking at the queue: the schedule never depends on real traffic.
                tokio::time::sleep(Duration::from_secs_f64(sched.next_delay())).await;
                let shape_now = *sh.lock().unwrap();
                let mut make_fake = |t: usize| {
                        let id = nid.fetch_add(1, Ordering::Relaxed);
                        // shape_now is Some here (Fake is only picked with a shape).
                        let body = shape_now.as_ref().and_then(|sh| fake_payload(id, t, sh)).unwrap_or_default();
                        if !body.is_empty() {
                            // Await its reply and resend it like a real request (first send is this tick).
                            let (tx, rx) = oneshot::channel();
                            pend.lock().unwrap().insert(id, tx);
                            let (qs2, pend2, prb2, again) = (qs.clone(), pend.clone(), prb.clone(), body.clone());
                            tokio::spawn(async move {
                                let (mut first, t0) = (true, std::time::Instant::now());
                                let (every, wait) = timing(&prb2.lock().unwrap());
                                let got = wait_resending(rx, wait, every, || {
                                    if !std::mem::take(&mut first) {
                                        qs2.lock().unwrap()[t + 2].push_back(again.clone());
                                    }
                                })
                                .await;
                                pend2.lock().unwrap().remove(&id);
                                prb2.lock().unwrap().record(got.map(|_| t0.elapsed().as_secs_f64()));
                            });
                        }
                        body
                };
                let (payload, kind) =
                    shaper.tick(shape_now.as_ref(), &mut qs.lock().unwrap(), &mut fq.lock().unwrap(), &mut make_fake);
                let counter = match kind {
                    Kind::Real => &s.real,
                    Kind::Filler => &s.filler,
                    Kind::Cover | Kind::Fake => &s.cover,
                };
                let pkt = frame(&payload, PACKET).expect("a fragment fits PACKET");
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

        Self { probes, queues, shape, filler, services, current, pending, next_id, sent }
    }

    /// The active-interference check over the fake requests' replies (see [`Probes`]).
    pub fn health(&self) -> String {
        self.probes.lock().unwrap().report()
    }

    /// See [`Probes::stalled`].
    pub fn stalled(&self) -> bool {
        self.probes.lock().unwrap().stalled()
    }

    /// Turn on endpoint-unobservable cover traffic for tables of this shape (call once the tables are known, and
    /// again if a new corpus changes their sizes). See [`Shaper`].
    pub fn set_shape(&self, shape: Shape) {
        *self.shape.lock().unwrap() = Some(shape);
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
        if batch.len() > MAX_FRAGS * FRAG {
            return None; // more fragments than the service accepts
        }
        let (payload, rx) = self.register(&[&[table as u8][..], batch].concat());
        let id = u32::from_le_bytes(payload[..4].try_into().unwrap());
        let t = table as usize;
        let (every, adaptive) = timing(&self.probes.lock().unwrap());
        let mut first = true;
        let got = wait_resending(rx, wait.max(adaptive), every, || {
            let q = if std::mem::take(&mut first) { t } else { t + 2 };
            self.queues.lock().unwrap()[q].push_back(payload.clone());
        })
        .await;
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

    // What the SERVICE sees per tick (the table byte and payload length of each PIR request; indices are uniform in
    // both cases) must be the same whether or not the user searches, and every real request must still go out.
    #[test]
    fn the_service_sees_the_same_traffic_whether_or_not_the_user_searches() {
        // Simple English Wikipedia sizes: a keyword request is 5 fragments, a document request 1.
        let shape = Shape::from_counts(256, 1_032_256).unwrap();
        let real = |t: usize, id: u32| {
            let idx: Vec<usize> = (0..shape.sqrt[t]).map(|c| c * shape.sqrt[t]).collect();
            [&id.to_le_bytes()[..], &[t as u8], &wire::encode_indices(&idx)].concat()
        };
        let trace = |searches: &[usize]| {
            let (mut sh, mut q, mut f) = (Shaper::default(), <[VecDeque<Vec<u8>>; 4]>::default(), VecDeque::new());
            let mut fake = |t: usize| fake_payload(7, t, &shape).unwrap();
            let (mut seen, mut real_pkts) = (Vec::new(), 0);
            for tick in 0..400 {
                if searches.contains(&tick) {
                    // A search as the page sends it: 3 keyword then 10 document requests, all at once.
                    for k in 0..3 { q[1].push_back(real(1, 1000 + k)); }
                    for k in 0..10 { q[0].push_back(real(0, 2000 + k)); }
                }
                let (p, kind) = sh.tick(Some(&shape), &mut q, &mut f, &mut fake);
                real_pkts += usize::from(kind == Kind::Real);
                // What the service sees: table, fragment index and count, and the packet length.
                seen.push((p[4], p[5], p[6], p.len()));
            }
            (seen, real_pkts, q[0].len() + q[1].len())
        };
        let (idle, n0, _) = trace(&[]);
        let (busy, n1, left) = trace(&[5, 90, 91, 250]);
        assert_eq!(idle, busy, "identical observable traffic");
        assert_eq!((n0, n1, left), (0, 4 * (3 * 5 + 10), 0), "all 4 searches (100 packets) went out");
        let first: Vec<(u8, u8, u8)> = idle[..7].iter().map(|x| (x.0, x.1, x.2)).collect();
        assert_eq!(first, [(1, 0, 5), (1, 1, 5), (1, 2, 5), (1, 3, 5), (1, 4, 5), (1, 0, 5), (1, 1, 5)]);
        assert!(idle.iter().all(|x| x.3 + 4 <= PACKET), "every fragment fits a packet");
    }

    #[test]
    fn fragments_reassemble_in_any_order_and_bad_ones_are_dropped() {
        let batch: Vec<u8> = (0..4068u32).map(|i| i as u8).collect();
        let req = [&9u32.to_le_bytes()[..], &[1], &batch].concat();
        let mut frs = fragments(&req);
        assert_eq!(frs.len(), 5);
        frs.reverse();
        let mut re = Reassembly::new();
        let mut got = None;
        for f in &frs {
            assert!(got.is_none());
            got = re.push(42u8, f);
        }
        assert_eq!(got.unwrap(), req, "whole request back");
        assert!(re.parts.is_empty());
        // Two senders with the same request id do not mix.
        let other = [&9u32.to_le_bytes()[..], &[1], &vec![7u8; 4068]].concat();
        let (a, b) = (fragments(&req), fragments(&other));
        for (x, y) in a.iter().zip(&b).take(4) { assert!(re.push(1u8, x).is_none() && re.push(2u8, y).is_none()); }
        assert_eq!(re.push(2u8, &b[4]).unwrap(), other);
        assert_eq!(re.push(1u8, &a[4]).unwrap(), req);
        // Small requests, cover and downloads pass straight through; nonsense is dropped.
        let small = [&3u32.to_le_bytes()[..], &[0], &[1, 2, 3][..]].concat();
        assert_eq!(re.push(1u8, &fragments(&small)[0]).unwrap(), small);
        assert_eq!(re.push(1u8, &[]).unwrap(), Vec::<u8>::new());
        assert!(re.push(1u8, &[0, 0, 0, 0, 1, 9, 3]).is_none(), "index past count");
        assert!(re.push(1u8, &[0, 0, 0, 0, 1, 0, 200]).is_none(), "too many fragments");
    }

    #[test]
    fn new_requests_go_before_resends_and_timing_follows_reply_time() {
        let shape = Shape::from_counts(256, 5929).unwrap();
        let (mut sh, mut q, mut f) = (Shaper::default(), <[VecDeque<Vec<u8>>; 4]>::default(), VecDeque::new());
        q[3].push_back(b"resend".to_vec()); // a keyword resend queued first
        q[1].push_back(b"new".to_vec());    // then a new keyword request
        assert_eq!(sh.pick(Some(&shape), &mut q, &mut f), Pick::Real(b"new".to_vec()));
        assert_eq!(sh.pick(Some(&shape), &mut q, &mut f), Pick::Real(b"resend".to_vec()));

        let mut p = Probes::default();
        assert_eq!(timing(&p), (RESEND, FAKE_WAIT), "defaults until replies are measured");
        for _ in 0..20 { p.record(Some(40.0)); }
        let (every, wait) = timing(&p);
        assert_eq!((every.as_secs(), wait.as_secs()), (80, 120), "slow gateway: fewer resends, longer wait");
    }

    #[test]
    fn probes_warn_on_lost_or_slowed_replies() {
        let mut p = Probes::default();
        assert!(p.report().starts_with("warming up"));
        for _ in 0..60 { p.record(Some(2.0)); }
        assert!(p.report().starts_with("ok"), "{}", p.report());
        for _ in 0..40 { p.record(None); } // replies stop coming back
        assert!(p.report().starts_with("warning"), "{}", p.report());
        assert!(!p.stalled(), "some replies still in the window");
        for _ in 0..20 { p.record(None); }
        assert!(p.stalled(), "a whole window without a reply: reconnect");
        let mut slow = Probes::default();
        for _ in 0..60 { slow.record(Some(2.0)); }
        for _ in 0..40 { slow.record(Some(30.0)); } // replies held back
        assert!(slow.report().starts_with("warning"), "{}", slow.report());
    }

    #[test]
    fn fake_requests_are_valid_and_unpredictable() {
        let shape = Shape::from_counts(256, 5929).unwrap();
        let (a, b) = (fake_payload(1, 1, &shape).unwrap(), fake_payload(1, 1, &shape).unwrap());
        assert_ne!(a, b, "fresh randomness each time");
        let idx = wire::decode_indices(&a[5..], 5929).unwrap();
        assert!(idx.iter().enumerate().all(|(c, &i)| i / 77 == c), "one index per chunk, in range");
        assert!(Shape::from_counts(255, 5929).is_none());
    }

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
            // A document table of 300^2 records, so each document request is 2 fragments over the mixnet.
            let mut docs = demo();
            docs.resize(300 * 300, Vec::new());
            let kw = keyword::table_from_records(&docs);
            let tables = Tables::from_tables(&docs, &kw);
            let svc = connect_retry().await;
            let addr = *svc.nym_address();
            let svc_stats: Arc<Sent> = Arc::default();
            tokio::spawn(serve(svc, Arc::new(RwLock::new(tables)), svc_stats.clone()));
            let cli = connect_retry().await;
            let cover = CoverClient::start(cli, vec![addr], 4.0, 0xA5AC);
            cover.set_shape(Shape::from_counts(docs.len(), kw.len()).unwrap()); // PIR cover traffic on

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
            assert!(real >= 2, "the 2 real requests (plus any resends)");
            assert!(cov > 0, "real packets must be mixed into fake PIR requests");
        });
    }
}
