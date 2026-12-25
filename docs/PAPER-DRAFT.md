# Preprocessing PIR in the Wild: Hint Exhaustion, Free Padding, and Cover Traffic the Server Cannot Recognise

*Draft, 2026-12-25. Not yet reviewed by a cryptographer. Every number comes from the runs named next to it
(RUN-LIVE.md, PIR-SECURITY.md, `asac-pir/examples/`). Items marked **[check]** must be verified before submission;
novelty statements rest on abstract-level searches only (REFERENCES.md §2).*

## Abstract

Single-server PIR with client preprocessing (PIANO and its successors) makes private lookups cheap for the server,
and private keyword search can be built on it by fetching a fixed number of hashed posting-list buckets and
documents. We built such a system, ASAC, and ran it over Tor and over the Nym mixnet with a browser and a desktop
client. Deploying it exposed three problems that the scheme-level analyses do not cover, and we give a fix and a
measurement for each. (1) **Hint exhaustion leaks.** A client whose hints for a record run out must do *something*
visible; the natural recovery (re-download and retry) lets the server tell a user who repeats a search from one who
does not with 69% accuracy after 10 searches and 100% after 30. A fixed rebuild schedule plus same-shaped fake requests
removes the signal (50%, a coin flip) at a cost of 0.02-0.03% of results. (2) **Padding need not cost hints.**
Constant-shape search pads every search to a fixed number of lookups; because a real PIANO request is distributed as
one uniformly random index per chunk, padding can be a fake request that spends no hint. With a session cache for
repeats, this keeps result loss at 0.02% while rebuilding tables 4x less often. (3) **Cover traffic the destination
cannot recognise.** Mixnet cover traffic hides activity from third parties, but the PIR server is the destination and
could tell empty cover from real requests. Making every cover packet a fake PIR request, sent in a search-shaped cycle
and resent under the same rule as real requests, makes the server's view independent of whether the user searches.
We evaluate ASAC on Simple English Wikipedia (241 787 articles, 1.03 M keyword buckets): lookups take under 1 ms of
server time, and with a rebuild period that grows with the table, a client downloads 12.9 MB of tables per 100
searches at 0.04-0.10% lost results. We also report where the approach does not pay off: preprocessing still streams
the whole table, so it beats keeping the corpus locally only on client storage, and our hint encoding is not yet
compact enough to win clearly there.

## 1. Introduction

A search engine learns what its users want to know. Private information retrieval (PIR) lets a client fetch a record
without the server learning which one, and recent single-server schemes with client-side preprocessing make each
lookup cost the server about sqrt(n) record operations instead of n [Zhou et al., PIANO, eprint 2023/452]. Private
keyword search follows by composing a public hash from terms to buckets with PIR [Chor, Gilboa, Naor, eprint 1998/003];
recent systems do essentially this with a fixed number of PIR queries per search [PILLAR, arXiv 2609.36326], or with
embeddings and lattice PIR [Tiptoe, eprint 2023/1438].

Scheme papers analyse one query, or a batch, against an honest-but-curious server. A deployed client does more: it
runs out of hints and must recover, it pads searches to a fixed shape, it resends lost requests, and it reaches the
server through an anonymity network whose cover traffic ends at that same server. Each of these is observable. This
paper reports what we found when we deployed preprocessing PIR for search, over Tor and the Nym mixnet, and measured it.

**Contributions.**
1. *Hint-exhaustion leakage* (§4): the recovery a preprocessing-PIR client performs when hints run out depends on what
   it looked up, and is visible. We measure a repeat-search distinguisher and a fix (fixed schedule + fake requests).
2. *Free padding* (§5): fake requests are distributed like real ones, so constant-shape padding and repeated lookups
   need not spend hints. We measure loss and bandwidth across rebuild periods.
3. *Endpoint-unobservable cover traffic* (§6): PIR requests as mixnet cover, so the destination cannot tell cover from
   real, including resends. Implemented over Nym and tested live.
4. *A deployment and evaluation* (§3, §7): an open-source system (onion service, browser/WebAssembly client, Nym proxy,
   desktop app) evaluated on 242 k Wikipedia articles, with the costs that do *not* favour PIR reported alongside.

## 2. Background

**PIANO.** The database of n records is split into sqrt(n) chunks. Offline, the client streams the database once and
keeps *hints*: primary sets (one PRF-chosen offset per chunk) with their XOR parity, backup sets with a hole in one
chunk, and a few known *replacement* records per chunk. To fetch record i in chunk c, it takes a primary set
containing i, swaps i for a replacement from chunk c, and sends the resulting set (one index per chunk); the server
returns the XOR of those records, from which the client recovers record i, then refreshes the used primary from a
backup. Each hint is used once; after about sqrt(n) queries the client re-runs the offline phase [PIANO;
our implementation `asac-pir/src/single_server.rs`, `Params::lean`: 8 sqrt(n) primaries, 2 log2(n) + 4 backups and
replacements per chunk].

**Keyword search over PIR.** Terms hash publicly to buckets of a fixed width holding (fingerprint, posting list)
entries. A search fetches a fixed number of buckets (3 in ASAC) and then a fixed number of documents (10), real
matches first and padding after, so the request count never depends on the query.

**Mixnets.** Loopix-style mixnets send packets at Poisson-distributed times, filling idle slots with cover, so a
network observer cannot tell when a user communicates [Piotrowska et al., arXiv 1703.00536]. Nym deploys such a network
with SURB-based anonymous replies.

## 3. ASAC

An onion-service server crawls pages, applies a content filter, and serves two PIR tables (documents capped at 512
bytes, placed one per chunk in turn; keyword buckets of 584 bytes over each page's full text), a corpus version tag,
and table deltas. Clients reach it over Tor (a local bridge) or over Nym: a local proxy keeps a constant Poisson stream
of same-size packets to one of several redundant *services* that answer PIR requests over SURBs. The client is a
WebAssembly module in a web page, also packaged as a Tauri desktop app in which the page reaches the proxy through
in-process messaging and pipes rather than a socket. Further mechanisms (answer verification against per-record digests
from the public download, a signed corpus-version log, two-operator mode) are described in PIR-SECURITY.md §5b and
are not claimed as contributions here.

## 4. Hint exhaustion leaks

**Problem.** A replacement is consumed from the target's chunk on every lookup, so lookups concentrated on one chunk
exhaust it first. A user who repeats a search hits the same keyword bucket and the same result documents every time.
When `query_begin` finds no usable hint, the client must act; ASAC's first client stopped the search, re-downloaded
that table and repeated the whole search. The server sees an aborted search and a table download, at a time that
depends on which records were looked up.

**Measurement.** `examples/exhaustion_leak.rs` runs the real PIANO code at ASAC's live sizes (keyword table 5929
buckets, document table 256 records; 3 + 10 lookups per search). The server observes only lookups per search and table
downloads, and must distinguish a user who repeats one search (R) from one who searches random terms (U), with a
threshold on downloads trained on half of the runs (150 runs per type at 10-30 searches, 200 at 60):

| Searches | Old recovery: accuracy | R / U downloads | Fixed schedule + fakes: accuracy | Real results lost |
|---|---|---|---|---|
| 10 | 69.3% | 0.43 / 0.02 | 50.0% | 0.00% |
| 20 | 77.3% | 1.56 / 0.94 | 50.0% | 0.02% |
| 30 | 100% | 3.64 / 1.23 | 50.0% | 0.02% |
| 60 | 100% | 7.83 / 3.25 | 50.0% | 0.03% |

**Fix.** (a) A lookup with no usable hint sends a fake request: one uniformly random index per chunk, the distribution
of a real request. That result is lost; nothing visible changes. (b) Tables are rebuilt after a number of searches that
depends only on the table size, never on what was looked up. The attacker above uses only download counts; the old
client also revealed *where* in a search it stopped, so the true leak was at least this large.

**Related.** In searchable encryption, leaking whether two queries are the same (search-pattern leakage) defeats
schemes that hide the access pattern [Oya and Kerschbaum, arXiv 2010.03465]. We found no published treatment of the
analogous leak through a preprocessing-PIR client's exhaustion and recovery behaviour **[check]**.

## 5. Free padding

**Observation.** In PIANO, every offset of a primary set is PRF-chosen and the target chunk shows a random replacement,
so a real request is distributed as one uniformly random index per chunk; a fake request is exactly that. Padding
lookups (unused term slots, padding documents) therefore need not spend hints, and a record recovered earlier in the
session can be served from a memory-only cache behind a fake request. The wire trace is unchanged (13 requests of the
same shape per search; verified in a browser for a first search, a repeat, a miss and a two-term search).

**Measurement** (`exhaustion_leak curve 30 240`; lost real results, repeating user / random user; table bytes from the
live corpus, 26.6 KB documents + 3.49 MB keywords):

| Rebuild period | Padding spends hints | Free padding | Free padding + cache | MB per 100 searches |
|---|---|---|---|---|
| 1x (15 / 8 searches) | 0.03% / 0.05% | 0.00% / 0.03% | 0.00% / 0.03% | 23.57 |
| 2x | 23.26% / 0.32% | 5.00% / 0.03% | 0.00% / 0.03% | 11.79 |
| 4x | 59.92% / 14.41% | 50.20% / 0.04% | 0.00% / 0.02% | 5.89 |
| 8x | 79.95% / 42.78% | 75.08% / 1.27% | 0.00% / 0.02% | 2.94 |

At the same loss, free padding with a cache rebuilds 4x less often. The cache figures flatter a 256-document corpus,
where a session soon holds every document; §7 measures without a cache.

**Argument.** If each real request is an independent uniformly random index-per-chunk set (the property PIANO's
privacy rests on), fake and real requests are identically distributed, and the cache changes no request
**[check: confirm the independence property for the refreshed hints in our implementation]**. Dummy-query relaxations
of PIR exist [Toledo, Danezis, Goldberg, arXiv 1604.00223]; we found none that makes padding free in preprocessing PIR
**[check]**.

## 6. Cover traffic the server cannot recognise

**Problem.** Mixnet cover hides activity from third parties; Loopix states its unobservability against third parties
[arXiv 1703.00536]. In ASAC the packets end at the PIR service, the very party PIR hides queries from. Cover packets were
empty and real ones carried a PIR request, so the service learned when and how often each client searched (it can link
one client's packets by their reply SURBs). Lost real requests were resent byte-identical, which also marked them.

**Design** (`asac-mix-nym::search`, `Shaper`). Once table sizes are known, every Poisson tick carries a PIR request:
a queued real request or a fake one (OS randomness, no hint spent, §5). The table a tick targets follows a fixed cycle
shaped like a search (3 keyword slots, then min(10, sqrt(n_docs)) document slots); a real request waits for its slot.
Fakes share the request-id counter, are answered by the service like any request, and are resent under the same rule
as real requests. New requests are sent before resends, and resend and give-up times follow the measured reply time
(2x and 3x the median), the same rule for both; with fixed 15 s resends, a gateway answering in ~40 s turned most
traffic into resends that starved real requests.

**Evaluation.** Offline: over 400 ticks the service-side trace (table, request length, ids) is identical with no
searches and with four searches, and all 52 real requests are delivered. Live over Nym: a private search completed in
5.3 s with its 2 real requests among 12 fake ones, every packet answered by the service. In the Windows desktop app
with parallel lookup rounds: searches in 12.9 s, 28.2 s and 37.8 s (median reply 6.3 s); one lookup at a time took 54 s.
The fake requests double as Loopix-style loop probes: the proxy reports loss and reply time over the last 60 and
reconnects when none come back (live: 0% lost; a stalled gateway was caught at 100% lost).

**Related.** Fuzzy Message Detection makes cover indistinguishable to a server in message filtering [arXiv 2109.06576];
Wally sends fake queries through an anonymizer for differential privacy [arXiv 2406.06761]. Here indistinguishability is
exact, because a PIR request is uniform by construction **[check]**.

## 7. Evaluation at scale

Corpus: Simple English Wikipedia, `wikimedia/wikipedia` 20231101.simple (241 787 articles, 283 MB). One machine (WSL,
16 cores, 7 GB RAM), `examples/scale.rs`, peak 2.5 GB.

| | Documents | Keywords |
|---|---|---|
| Records (padded square) | 242 064 | 1 032 256 |
| Table size | 103.3 MB | 607.0 MB |
| Preprocessing | 5.4 s | 29.3 s |
| Saved hints (seed-based) | 22.5 MB | 57.7 MB |
| Request / answer | 1 972 / 512 B | 4 068 / 584 B |
| Server / client time per lookup | 0.16 / 0.11 ms | 0.58 / 0.27 ms |

A search (13 lookups) sends 31.9 KB and receives 6.9 KB. Real terms resolve correctly through PIR.

**Rebuild period.** Distinct lookups land uniformly over sqrt(n) chunks, so hints last for about sqrt(n) times the
spare hints per chunk. Rebuilding when on average a third of each chunk's spare hints is used (2 keyword and 3
document real lookups per search) gives periods of 7 450 and 2 186 searches; over 12 000 simulated searches, 0.04-0.10%
of real results were lost and table downloads averaged **12.9 MB per 100 searches**. A rule tuned on a small table
(twice the per-chunk spare hints) rebuilt every 80-88 searches, 819 MB per 100 searches. At 50 documents the new rule
gives 0.05% lost and 0.9 MB per 100 searches.

**Where PIR does not pay off.** Preprocessing streams the whole table: the client downloads 710 MB at setup and again
at every rebuild. Keeping both tables and searching locally costs the same 710 MB once per corpus version (small
deltas after) and reveals nothing either. So for search, preprocessing PIR wins over local search **only on client
storage** (hints instead of tables). Storing each hint as its PRF id (plus one patched offset for refreshed hints)
instead of its sqrt(n) offsets brought the saved state from 341 MB to 80 MB, 11% of the tables, with the same lookup
results. Below a corpus a device can store, local search is the better design; the crossover is set by device
storage, not bandwidth.

**Transport.** A keyword request of 4 KB at this size exceeds a Nym packet (1 KB in ASAC's framing). Requests are split
into fixed-size fragments, the same count for every request of a table (fakes included), and the cover cycle counts
whole requests, so the service's view stays independent of the user's searches (offline trace test at these sizes:
identical with and without searches, 5 fragments per keyword request); the service reassembles per sender and answers
once. Live over Nym with 2-fragment requests: a search in 6.1 s.

## 8. Related work

*Private search with PIR:* Tiptoe (eprint 2023/1438), PILLAR (arXiv 2609.36326), ENCORE (arXiv 2612.03596), SPRINT
(arXiv 2612.04567), Wally (arXiv 2406.06761), Truffle (arXiv 2608.25735), and MPC-based retrieval (arXiv 2311.12955,
2609.03376). PILLAR's binned posting lists are closest to ASAC's keyword layout; ASAC's contributions are not in the
layout but in client behaviour under deployment. *Preprocessing PIR:* PIANO (eprint 2023/452), TreePIR adaptations
(arXiv 2510.04882), SPIDER (arXiv 2605.21857), lower bounds (arXiv 2607.06451), and update costs noted by ZipPIR
(arXiv 2603.09190). *Leakage:* search-pattern attacks (arXiv 2010.03465, 2102.09651). *Anonymity:* Loopix
(arXiv 1703.00536), Pudding on Nym (arXiv 2311.10825), Outfox (arXiv 2412.19937). *Integrity:* authenticated and
committed PIR (arXiv 2604.22505, 2302.01733). Full list with links: REFERENCES.md.

## 9. Limitations and open questions

- The privacy arguments in §§4-6 reduce to PIANO's query uniformity; a formal proof, and review of our implementation
  against it, are open (PIR-SECURITY O4).
- Wall-clock timing of client computation (cache hits skip work) is not analysed (O5).
- The exhaustion and padding simulations use one repeated term and uniform dummies; skewed real query logs may differ.
- Fragmented requests multiply packets per search (here 3 x 5 + 10 = 25 at Wikipedia scale), which lengthens a search
  at a fixed packet rate; the rate/latency trade-off at scale is not yet measured live.
- Table-download chunks over Nym are visible as downloads (their schedule does not depend on searches).
- All novelty statements need a full literature review.

## 10. Conclusion

Deploying preprocessing PIR for private search surfaced leaks and costs that live in the client, not the scheme: how it
recovers from exhausted hints, how it pads, and what its cover traffic looks like to the server at the other end. Each
has a simple fix that keeps the wire trace independent of the user's searches, and each fix also lowers cost. At
Wikipedia scale the system is fast on the server and frugal in bandwidth, and it is honest to add that the remaining
advantage over local search is client storage.

## Artifact

Code: https://github.com/Tarekswd/ASAC (Rust; `asac-pir/examples/exhaustion_leak.rs` and `scale.rs` reproduce §4, §5
and §7; `asac-mix-nym` tests reproduce §6 offline).
