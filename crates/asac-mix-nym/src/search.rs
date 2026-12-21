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
//! Wire (inside the frame): request `[id:u32][table:u8][index batch]`, cover = empty; reply `[id:u32][answer]`,
//! cover reply = empty.
//!
//! shortcut: the client's PIANO hints come from the tables' `/records` download (Tor/HTTP), not over Nym; one
//! service, no replication. shortcut: the scheduler's delay PRNG is not a CSPRNG, which is fine for Loopix
//! (timings are public Poisson; secrecy is not what hides real sends, see PIR-SECURITY O6).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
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
/// Reply frame size: fits a keyword bucket (584 B) or a document record (<= 1016 B).
pub const REPLY: usize = 1024;
/// Reply SURBs attached to every packet, real or cover, so the two look the same to the service's gateway too.
/// Must exceed nym client-core's `minimum_reply_surb_storage_threshold` (10): the replying side keeps that many
/// in reserve and only spends below it to re-request more, so with fewer per packet replies stall on 10 s
/// re-requests (seen live: 1 SURB/packet timed out).
pub const SURBS: u32 = 12;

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
}

impl Tables {
    /// Build both tables. Records are truncated to fit [`REPLY`] and padded to a perfect square >= 64.
    pub fn from_records(records: &[Vec<u8>]) -> (Self, Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut docs: Vec<Vec<u8>> =
            records.iter().map(|r| r[..r.len().min(REPLY - 8)].to_vec()).collect();
        docs.resize(keyword::perfect_square_at_least(docs.len().max(keyword::MIN_BUCKETS)), Vec::new());
        let kw = keyword::table_from_records(&docs);
        (Self::from_tables(&docs, &kw), docs, kw)
    }

    /// Serve two tables exactly as given, e.g. asac-server's `/records` and `/kw/records`, so the answers match
    /// the hints a client built from those same downloads.
    pub fn from_tables(docs: &[Vec<u8>], kw: &[Vec<u8>]) -> Self {
        Self {
            docs: Pir { n: docs.len(), db: SingleServerDb::from_records(docs) },
            kw: Pir { n: kw.len(), db: SingleServerDb::from_records(kw) },
        }
    }

    /// The reply payload for a request payload: `[id][answer]`, or empty for cover or anything malformed
    /// (the batch is untrusted; `wire::decode_indices` bounds-checks it before `Server::answer`).
    pub fn answer(&self, payload: &[u8]) -> Vec<u8> {
        if payload.len() < 5 {
            return Vec::new();
        }
        let pir = match payload[4] {
            0 => &self.docs,
            1 => &self.kw,
            _ => return Vec::new(),
        };
        match wire::decode_indices(&payload[5..], pir.n) {
            Ok(idx) => [&payload[..4], &Server::new(&pir.db).answer(&idx)[..]].concat(),
            Err(_) => Vec::new(),
        }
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
    pub received: AtomicU64,
    pub replied: AtomicU64,
}

impl std::fmt::Display for Sent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        write!(f, "sent {} real + {} cover, received {}, replied {}", g(&self.real), g(&self.cover), g(&self.received), g(&self.replied))
    }
}

/// A client that keeps a constant Poisson-rate packet stream to the service and multiplexes PIR fetches onto it.
pub struct CoverClient {
    queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>>,
    next_id: AtomicU32,
    pub sent: Arc<Sent>,
}

impl CoverClient {
    /// Start the send loop (rate `rate` packets/s) and the reply loop on `client`, aimed at `service`.
    pub fn start(mut client: MixnetClient, service: Recipient, rate: f64, seed: u64) -> Self {
        let queue: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::default();
        let pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>> = Arc::default();
        let sent: Arc<Sent> = Arc::default();
        let sender: MixnetClientSender = client.split_sender();

        let (q, s) = (queue.clone(), sent.clone());
        tokio::spawn(async move {
            let mut sched = PoissonScheduler::new(rate, seed);
            loop {
                // Delay drawn before looking at the queue: the schedule never depends on real traffic.
                tokio::time::sleep(Duration::from_secs_f64(sched.next_delay())).await;
                let real = q.lock().unwrap().pop_front();
                let counter = if real.is_some() { &s.real } else { &s.cover };
                let pkt = frame(&real.unwrap_or_default(), PACKET).expect("request fits PACKET");
                if sender.send_message(service, pkt, IncludedSurbs::new(SURBS)).await.is_err() {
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

        Self { queue, pending, next_id: AtomicU32::new(1), sent }
    }

    /// Fetch the server's PIR answer for `batch` (wire-encoded indices) from `table`. The request rides the next
    /// free Poisson tick in place of a cover packet. `None` on timeout.
    pub async fn fetch(&self, table: Table, batch: &[u8], wait: Duration) -> Option<Vec<u8>> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let payload = [&id.to_le_bytes()[..], &[table as u8], batch].concat();
        frame(&payload, PACKET)?; // too big for one packet: queueing it would kill the send loop
        self.queue.lock().unwrap().push_back(payload);
        let got = tokio::time::timeout(wait, rx).await.ok().and_then(Result::ok);
        self.pending.lock().unwrap().remove(&id);
        got
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let want = Server::new(&SingleServerDb::from_records(&docs)).answer(&[0, 9]);
        assert_eq!(&reply[4..], &want[..]);
        assert!(frame(&reply, REPLY).is_some());
        assert!(t.answer(&[]).is_empty(), "cover");
        assert!(t.answer(&[1, 0, 0, 0, 9, 1, 0, 0, 0]).is_empty(), "bad table");
        let oob = [&1u32.to_le_bytes()[..], &[0], &wire::encode_indices(&[999])].concat();
        assert!(t.answer(&oob).is_empty(), "out-of-range index rejected");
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
            let cover = CoverClient::start(cli, addr, 4.0, 0xA5AC);

            // Client hints, as the browser builds them from /records and /kw/records.
            let width = |t: &[Vec<u8>]| t.iter().map(Vec::len).max().unwrap();
            let s = |n: usize| (n as f64).sqrt() as usize;
            let mut kh = preprocess_streaming_keyed(kw.len(), width(&kw), Params::lean(s(kw.len())), [1; 32], kw.iter().cloned());
            let mut dh = preprocess_streaming_keyed(docs.len(), width(&docs), Params::lean(s(docs.len())), [2; 32], docs.iter().cloned());
            let wait = Duration::from_secs(90);

            let t0 = std::time::Instant::now();
            let (bucket, fp) = keyword::locate("onion", kw.len());
            let q = query_begin(&mut kh, bucket).unwrap();
            let Some(ans) = cover.fetch(Table::Keywords, &wire::encode_indices(q.indices()), wait).await else {
                panic!("keyword reply timed out. client: {}; service: {}", cover.sent, svc_stats);
            };
            let ids = keyword::find(&query_finish(&mut kh, q, &ans), &fp).expect("term present");
            assert_eq!(ids, vec![0]);
            let q = query_begin(&mut dh, ids[0] as usize).unwrap();
            let Some(ans) = cover.fetch(Table::Docs, &wire::encode_indices(q.indices()), wait).await else {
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
