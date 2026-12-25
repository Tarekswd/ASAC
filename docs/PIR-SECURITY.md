# ASAC Private-Search Security Argument (DRAFT for review)

**Status: DRAFT. This is not a validated proof.** It is the written argument a cryptographer should review
(FLAGSHIP-DESIGN.md F6). Until that review and the open obligations in §5 are discharged, ASAC claims only
"query-content privacy by construction, prototype stage," never a guarantee. Nothing here should be quoted as
a proven property.

## 1. What we argue, and what we don't

**In scope (this document):** *query-content privacy* — a curious or compromised ASAC operator, seeing
everything the server processes, learns nothing about **which term** a user searched or **which documents**
were returned, beyond the explicit leakage in §4.

**Out of scope here:**
- *Metadata privacy* (that/when a user searched, linking user↔ASAC) — that is the mixnet layer
  (`asac-mix`, FLAGSHIP-DESIGN.md Gap C), argued separately.
- *Correctness/availability* of results, index poisoning, and the content-safety filter.
- The user's endpoint, and Tor's own global-passive-adversary limit.

## 2. Building blocks and assumptions

- **PIANO single-server PIR** [Zhou et al., IEEE S&P 2024, eprint 2023/452], implemented in
  `asac-pir::single_server`. We use it as a black box with:
  - **(A1)** *PIANO security*: the server's view of a query reveals nothing about the logical index fetched.
    We rely on the PIANO paper's theorem; we do **not** re-prove it here, and the in-repo implementation's own
    proof obligations are flagged as deferred in the `single_server` module docs.
- **(A2)** *CSPRF is a PRF*: PIANO offsets come from `blake3::keyed_hash` with the client's secret key
  [proof: `crates/asac-pir/src/single_server.rs` `offset()`], assumed a secure pseudo-random function.
- **Keyword→position composition** [Chor, Gilboa, Naor, "Private Information Retrieval by Keywords", eprint
  1998/003]: a keyword lookup is a PIR fetch of a position derived from the term by a public hash.

## 3. The constructions and the argument (sketch)

### 3.1 `PrivateKeyword` (PIR-by-keyword)
The client computes `bucket = H(term) mod n_buckets` with a **public** hash and PIR-fetches that bucket; it
then scans the returned fixed-width bucket for its term's fingerprint.

*Argument:* the server sees only a PIANO query. By **A1** that view is independent of the bucket index, hence
(the hash being a fixed public function) independent of the term. The response is a **constant-width bucket**
regardless of term or popularity — [proof: measured constant 256-B-class response and constant `sqrt(n)`
server indices per query, FLAGSHIP-DESIGN.md §4 table] — so there is no response-size or query-shape side
channel. There is no published term→row directory (unlike `PrivateSearch`), so the *set of possible terms* is
not revealed by the protocol itself (but see §4 on the vocabulary).

### 3.2 `PrivateCorpus` (keyword PIR ∘ document PIR)
Two independent PIANO instances: one keyword table (§3.1), one keyed by document id. `search(term)` fetches the
posting list from the first, then fetches each listed document from the second.

*Argument:* the operator sees two PIANO query streams, each leaking nothing about its index by **A1**; the
instances are independent. Each `search` performs **exactly `fetches_per_query` document fetches** — a corpus
constant `min(MAX, sqrt(n_docs))`, independent of the query (real results first, the rest dummy fetches that
are discarded) — so the fetch *count* reveals nothing about a term's posting-list length (O2, closed in code).

### 3.3 Sharding (`asac-pir::sharded`)
Splitting into K shards and querying only the owning shard reveals the shard index (coarse `log2 K` bits). For
full privacy a caller queries every shard (cover). Documented in the module; not used on the private path by
default.

## 4. Leakage summary (what the operator can still learn)

| Observable | Leaks | Status |
|---|---|---|
| PIANO query (keyword or doc) | nothing about the index (under A1) | argued; constant size/shape **measured** |
| Number of doc fetches per search | nothing (fixed `min(MAX, sqrt(n_docs))`, query-independent) | **closed (O2)** |
| Shard index (if single-shard queried) | coarse bucket of the record | documented; avoid via query-all-shards |
| The public vocabulary / bucket count | the *universe* of searchable terms (not which one) | by design; quantify (O3) |
| Bucket overflow (dropped entries) | availability only, not privacy | correctness, not a leak |

## 5. Open obligations (the F6 review checklist)

- **O1 — Formalize §3.1.** **Drafted in §6.3** (a game-based reduction from keyword-privacy to PIANO
  index-hiding, with the public-hash hoisting made explicit). For review: check the reduction is tight and the
  hybrid composition with the document-PIR step (§3.2) is sound.
- **O2 — Closed in code.** `PrivateCorpus::search` now performs exactly `fetches_per_query =
  min(MAX_FETCHES_PER_QUERY, sqrt(n_docs))` document fetches every time (real results first, dummy fetches for
  the remainder, discarded), with the dummies spread across the index by a rotating cursor. The count is a
  corpus constant, independent of the query, and `K ≤ sqrt(n)` keeps it within the per-chunk PIANO budget.
  Remaining for review: confirm the dummy indices carry no exploitable correlation, and that truncating a
  posting list longer than `K` (a result cap) is acceptable.
- **O3 — Quantify vocabulary leakage.** **Drafted in §6.4** (bounds the term universe and the term-level
  anonymity set; flags the public-hash membership-oracle question). For review: confirm the bound and that no
  cross-system oracle leaks term membership.
- **O4 — Discharge PIANO's own deferred obligations** flagged in `single_server` (the in-repo implementation,
  not just the paper's scheme).
- **O5 — Timing side channel.** A1 covers the logical view, not wall-clock. Measure timing independence from
  the term under Shadow (FLAGSHIP-DESIGN.md §7).
- **O6 — PRNG. Resolved.** `asac-decoy` now uses a **ChaCha20 CSPRNG** (`rand_chacha`) for decoy selection, so
  observing decoys does not reveal the generator state and an adversary cannot predict/filter future decoys;
  deployment must seed it from an unpredictable source (2026-12-23: the browser's `decoy_query` took a 32-bit seed
  and `asac-emit` defaulted to seed 1, so their decoys could be recognised by trying seeds; the browser now passes a
  32-byte key to `DecoyRng::from_key` and `asac-emit` defaults to an OS-random seed). `asac-mix` keeps a fast non-CSPRNG for delay *sampling*
  on purpose: Loopix's resistance comes from the Poisson distribution and cover volume, which are public, not
  from secret delays — so predictable delays do not reveal which sends were real. (Still confirm this
  distribution argument in review.)

- **O7 — Replacement order leaked the target chunk. Fixed in code (2026-12-13).** `query_begin` sends, in the
  target's chunk, a replacement index; replacements used to be offsets `0, 1, 2, ...` taken in that fixed order,
  while every other chunk shows a PRF-random offset, so the server could pick out the target chunk (about half
  the bits of the record index). Replacement offsets are now a PRF-keyed random subset in random order
  (`replacement_offsets`); regression test `replacement_offset_in_target_chunk_is_not_fixed`. For review: this
  is part of O4.
- **O8 — Short browser seed. Fixed in code (2026-12-13).** The wasm client derived the PIANO key from a 32-bit
  seed, which a server could enumerate to recompute the client's offsets. The client now takes 64 bytes from
  `crypto.getRandomValues` and passes full 32-byte keys (`preprocess_streaming_keyed`).

- **O9 — Hint exhaustion was visible. Fixed in code (2026-12-22).** When a record's hints ran out, the web client
  stopped the search, re-downloaded the table and repeated the whole search, so the server saw a cut-short search
  whose timing depended on which records were queried (repeating a term drained its chunk early, linking repeat
  searches). Now a lookup with no hints left sends `fake_indices` (one random index per chunk, the shape of a
  real batch) and that result is lost, and tables are rebuilt after a fixed number of searches set by the table
  size (`refresh_due`). Test: `running_out_of_hints_keeps_the_search_shape_and_refresh_is_scheduled`.
  **Measured (2026-12-23, `cargo run -p asac-pir --example exhaustion_leak --release`):** real PIANO code, ASAC's
  table sizes (keyword 5929, documents 256), 3 + 10 lookups per search. The server sees only lookups per search and
  table downloads, and must tell a user who repeats one search (R) from one who searches random terms (U), with a
  threshold on downloads trained on half the runs:

  | Searches per user | Old policy: R / U downloads | Old: server accuracy | New: R / U downloads | New: accuracy | New: real results lost |
  |---|---|---|---|---|---|
  | 10 | 0.43 / 0.02 | 69.3% | 1.00 / 1.00 | 50.0% | 0.00% |
  | 20 | 1.56 / 0.94 | 77.3% | 3.00 / 3.00 | 50.0% | 0.02% |
  | 30 | 3.64 / 1.23 | 100.0% | 5.00 / 5.00 | 50.0% | 0.02% |
  | 60 | 7.83 / 3.25 | 100.0% | 11.00 / 11.00 | 50.0% | 0.03% |

  (150 runs per type at 10-30 searches, 200 at 60.) The fix removes this signal entirely (the trace no longer depends on
  what was searched) at the cost of a few lost results and MORE downloads: 4 keyword-table rebuilds (~3.4 MB each) per
  60 searches at the current schedule. Limits of this model: the attacker here uses only download counts (the real old
  client also revealed WHERE in a search it stopped, so it leaked at least this much); dummy lookups are uniform; one
  repeated term.

  **Cost curve (`--example exhaustion_leak --release curve 40 120`):** the rebuild period, scaled from the default
  (keyword table every 15 searches, documents every 8), against real results lost and table bytes downloaded, 40 runs
  per user type of 120 searches. Privacy is the same at every period (the schedule never depends on the searches).

  | Scale | Keyword / doc period | Repeating user: lost | Random user: lost | MB downloaded per 100 searches |
  |---|---|---|---|---|
  | 0.5x | 8 / 4 | 0.01% | 0.01% | 44.24 |
  | **1x (current)** | 15 / 8 | 0.05% | 0.03% | 23.57 |
  | 1.5x | 23 / 12 | 6.33% | 0.04% | 14.75 |
  | 2x | 30 / 16 | 21.65% | 0.29% | 11.78 |
  | 3x | 45 / 24 | 46.89% | 4.99% | 5.92 |
  | 4x | 60 / 32 | 60.05% | 13.48% | 5.88 |
  | 8x | 120 / 64 | 80.02% | 42.79% | 2.93 |
  | never | - | 86.97% | 58.90% | 0 |

  There is a sharp knee just past the current schedule: at 1.5x a repeating user already loses 6% of results. The current
  default is the right side of the knee, but costs ~24 MB of table downloads per 100 searches, almost all of it the
  3.4 MB keyword table. (3x and 4x download alike because 120 searches hold two keyword rebuilds either way.) Cheaper
  options to test next: rebuild each table on its own period, or refresh only the hints of exhausted chunks.

- **O10 — Free padding for hint-based PIR (2026-12-24, new; for review).** Constant-shape private search pads every
  search to a fixed number of lookups (here 3 keyword + 10 document = 13, usually ~4 real). Padding used to spend PIANO
  hints like real lookups, so hints ran out about 3x faster than necessary. Observation: a real PIANO request is one
  index per chunk at PRF-random offsets (the target's chunk shows a random replacement), i.e. distributed as one
  uniformly random index per chunk, which is exactly a fake request (`fake_indices`). So padding can be a fake request
  that spends NO hint, and a record already recovered this session can be served from a memory-only cache behind a
  fake request. The wire trace is unchanged (13 requests of the same shape per search, verified in the browser); the
  hint budget pays only for genuinely new real lookups. Implemented in `asac-web` (`kw_begin`, `doc_begin`,
  `begin_real` / `finish_real`); refresh period raised 4x.
  **Measured** (`exhaustion_leak curve 30 240`, lost real results, repeating user R / random user U):

  | Rebuild period | Padding spends hints (before) | Free padding | Free padding + cache | MB per 100 searches |
  |---|---|---|---|---|
  | 1x (15 / 8 searches) | 0.03% / 0.05% | 0.00% / 0.03% | 0.00% / 0.03% | 23.57 |
  | 2x | 23.26% / 0.32% | 5.00% / 0.03% | 0.00% / 0.03% | 11.79 |
  | **4x (new default)** | 59.92% / 14.41% | 50.20% / 0.04% | **0.00% / 0.02%** | **5.89** |
  | 8x | 79.95% / 42.78% | 75.08% / 1.27% | 0.00% / 0.02% | 2.94 |

  Same loss, about 4x less table bandwidth. Claims for review: (a) the privacy of free padding reduces to PIANO's own
  query-uniformity property (each real request is distributed as an independent uniformly random index-per-chunk set);
  if that property holds, fake and real requests are identically distributed; (b) the cache changes no request. Caveats:
  serving from the cache skips client computation, a microsecond-scale timing difference between requests (part of
  O5); the cache is not saved, so after a page reload a repeat spends hints again. **Scale caveat:** the simulated
  cache figures flatter ASAC's tiny corpus (256 documents: a session soon holds all of them). More fundamentally, at
  ASAC's current size PIANO's preprocessing already streams the whole 3.5 MB corpus to the client, so keeping it and
  searching locally (trivial PIR) would be cheaper and more private than any online PIR; hint-based PIR, and this
  step, matter when the corpus is too large to keep on the device.

- **O11 — Cover traffic the destination cannot recognise (2026-12-25, new; for review).** Mixnet cover traffic
  (Loopix, Nym) hides activity from third parties, but in ASAC the destination is the PIR service, the very party PIR
  hides queries from, and it could tell cover from real: cover packets were empty, real ones carried a PIR request,
  so the service learned exactly when and how often each anonymous client searched (it links a client's packets by
  their reply SURBs). Lost real requests were also resent byte-identical, which marked them real. Now
  (`asac-mix-nym::search`, `Shaper`): once the table sizes are known, EVERY tick carries a PIR request: a queued real
  one, or a fake (uniform index per chunk from OS randomness, spending no hint: O10). The table each tick targets
  follows a fixed cycle shaped like a search (3 keyword slots, then min(10, sqrt(n_docs)) document slots); a real
  request waits for the next slot of its table. Fakes use the same id counter, are answered by the service like any
  request, and are resent under the same rule as real ones (every 15 s, up to 45 s), so a resend reveals nothing.
  The service's view per tick (table, request length, uniform indices, ids, resends) is then independent of whether the
  user searches. Tests: identical observable traffic over 400 ticks with and without 4 searches, all 52 real requests
  delivered (`the_service_sees_the_same_traffic_whether_or_not_the_user_searches`); live over Nym: a private search in
  5.3 s, its 2 real requests among 12 fake PIR requests, every packet answered by the service (2026-12-25).
  Costs: the service computes one PIR answer per tick (sqrt(n) record XORs), and a real request waits up to one cycle
  (13 ticks) for its slot. Claims for review: endpoint unobservability against the service reduces to (a) PIANO query
  uniformity (as O10) and (b) the schedule being independent of real traffic. Not covered: table-download chunks
  (types 2/3) are visible as downloads (their schedule is not search-dependent); timing inside the client (O5); a
  service that drops replies on purpose and watches which requests are resent sees the same resend rule for both.
  Related: Loopix (arXiv 1703.00536, third-party unobservability), Fuzzy Message Detection (cover the server cannot
  distinguish, for message filtering; arXiv 2109.06576), Wally (fake queries through an anonymizer for DP; arXiv
  2406.06761). Here the fakes are exact (not DP) because a PIR request is uniform by construction.

- **Local capture and active observers (2026-12-25).** (a) The desktop app no longer uses a socket between page and
  proxy: the page calls the app's `proxy` command (Tauri in-process messaging) and the app talks to `asac-nym` over its
  stdin/stdout pipes (`ASAC_PIPE=1`). Before, only REAL requests crossed 127.0.0.1:8099 in plain HTTP (fakes are made
  inside the proxy), so a loopback capture on the same machine saw exactly when the user searched. Live in the Windows
  app: nothing listening on 8099, zero page requests to it, tables over Nym in 42 s, search "tor" 2 results. A
  compromised device is still out of scope (memory, screen, keystrokes). (b) `/health`: the fake requests double as
  Loopix-style probes (the service answers every request); over the last 60, the proxy reports loss and median reply
  time and warns at >50% loss or a median over 3x the session's best and above 10 s. A passive observer cannot be
  detected; this flags dropping or delaying, but cannot tell targeted interference from a bad network day. Live: "ok,
  0% lost, median reply 2.6 s". Cost seen live: a 13-request search took 54 s in the app (each request waits for its
  slot in the cover cycle, at ~2-3.5 packets/s).

- **Latency fixes (2026-12-25).** (a) The page sends each round's lookups at once (3 keyword, then the document
  lookups) instead of one at a time; the session keeps one lookup per slot (`Lookup`), finishable in any order. (b) Live
  on a gateway answering in ~40 s, fixed 15 s resends turned most traffic into resends that queued ahead of real
  requests (searches failed with 504): new requests now go before resends, and resend / give-up times follow the
  measured reply time (`timing`: 2x and 3x the median), the same rule for real and fake requests. (c) A proxy whose
  probe window is entirely lost exits so the app reconnects it (sends kept succeeding while no reply arrived). In the
  Windows app over Nym: searches in 12.9 s, 28.2 s and 37.8 s (one at a time before: 54 s), network check 0% lost,
  median reply 6.3 s.

Only once O1-O11 are resolved and an external cryptographer has reviewed this argument does any public
"mathematically unable to profile you" claim become defensible.

## 5b. Post-quantum status and the 2026-12-23 additions (for review)

| Part | Relies on | Quantum status |
|---|---|---|
| PIANO query privacy (offsets, hints) | BLAKE3 keyed hash as a PRF (one-way functions only) | Not broken by known quantum attacks, beyond a generic Grover speed-up against the 256-bit key (unverified: no formal post-quantum proof here). Preprocessing PIR from one-way functions alone is the setting of TreePIR / PIANO / PPPS (arXiv 2510.04882) |
| Two-operator mode (`/2pir`) | XOR of random selection vectors, non-collusion | Information-theoretic: no computational assumption, so quantum-safe as long as the operators do not collude |
| Answer digests (8 bytes per record, BLAKE3) | Second-preimage resistance of a 64-bit truncation | Classical: forging a record that matches a digest needs about 2^64 work; quantum (Grover) about 2^32 per targeted record. Lengthen the digest if that matters |
| Corpus-version log | ed25519 signatures | **Not** quantum-safe (a quantum computer could forge entries); move to a post-quantum signature (e.g. ML-DSA) when a reviewed Rust crate is available |
| Board identities | ed25519 | **Not** quantum-safe (same) |
| Tor (Arti) and Nym transport | Classical Diffie-Hellman (ntor, Sphinx) | **Not** quantum-safe today; Nym researchers published Outfox, a packet format designed for post-quantum security (arXiv 2412.19937). ASAC inherits whatever the transports ship |

New mechanisms to review with the rest of this document:
- **Answer verification** (`wire::record_digest`, `query_finish_checked`): a wrong record is rejected before it refreshes any
  hint. Claim: a server cannot make a client accept a wrong record without a digest collision, and a rejected answer is
  handled exactly like a lost one (no query-dependent behaviour visible to the server). For review: whether the *rate* of
  rejections a server can induce is itself a selective-failure channel (the page only warns the user; it changes no request).
- **Table deltas** (`ClientState::apply_xor`): every hint containing a changed record absorbs `old XOR new`. Claim: the
  updated hints are distributed exactly as hints built from the new table with the same key, because hint sets are
  chosen by the key alone and parities are linear. The delta is public and identical for all clients.
- **Version log** (`versionlog`): detection of split views only for users who compare heads (no gossip network).
- **Usage counts** (`/stats`): one finished day's keyword-lookup total, Laplace noise of scale 30, published once.
  Event-level differential privacy (a single search is 3 lookups, epsilon = 0.1 per day); it does not bound what a heavy
  user's total reveals.

## 6. Formal arguments (DRAFT, for review)

This section discharges the *written* parts of O1 and O3. It is a draft for a cryptographer to check; it
reduces to the assumptions in §2 and does not re-prove them.

### 6.1 Model and server view

A single honest-but-curious operator runs the server and sees the full protocol transcript. For one
`PrivateKeyword` lookup of term `t` ([proof: `crates/asac-search/src/lib.rs` `locate`/`PrivateKeyword::search`]):

- The client computes `locate(t) = (b, fp)` **locally**, where `b = (blake3(t)[0..8] as u64 LE) mod n_buckets`
  and `fp = blake3(t)[8..16]`. `blake3` here is **unkeyed and public** — a bucketing function, not a secret.
- The client issues one PIANO query `Q` for logical bucket index `b` and receives the whole fixed-width bucket
  (`BUCKET_WIDTH = MAX_ENTRIES_PER_BUCKET · ENTRY_LEN = 8 · 73 = 584` bytes), then matches `fp` **client-side**.

So the only part of the server's view that depends on `t` is the PIANO query `Q(b)`. The response size is a
constant independent of `t`, its popularity, or its posting-list length; the fingerprint match happens on the
client and is never sent to the server. (`PrivateCorpus` composes this with a second, independent PIANO
instance keyed by document id, §3.2; the per-query document-fetch *count* is fixed by O2.)

### 6.2 Assumptions (restated from §2)

- **A1 (PIANO index-hiding).** For the single-server PIANO scheme, the server's view of a query for logical
  index `i` is computationally indistinguishable from its view for any `j`, over the client's secret key and
  randomness. Relied upon from the PIANO paper [Zhou et al., IEEE S&P 2024]; our implementation's own
  obligations are **O4**.
- **A2 (CSPRF).** PIANO's keyed offset function (`blake3::keyed_hash` under the client's secret key) is a
  secure PRF. PIANO's index-hiding (A1) is argued relative to A2. Note this is a *different* use of blake3
  from the *unkeyed* `locate` hash in §6.1, which carries no secret and is not relied on for hiding.

### 6.3 O1 — keyword privacy reduces to PIANO index-hiding

**Game `KW-IND`.** The adversary `A` (the server) outputs two terms `t0, t1`. The challenger samples a bit
`β`, runs the client lookup for `t_β`, and gives `A` the resulting server-side transcript. `A` outputs `β'`.
Define `Adv_KW(A) = |Pr[β' = β] − 1/2|`.

**Claim.** For every `A` there is a reduction `B` of essentially the same running time with
`Adv_KW(A) ≤ Adv_IH(B)`, where `Adv_IH` is advantage against PIANO index-hiding (A1). Hence under A1,
`Adv_KW(A)` is negligible.

**Reduction `B`.** `B` receives `t0, t1` from `A` and computes `b0, b1` via the public `locate` (it needs no
secret to do so).
1. If `b0 = b1`, the server's view is identical for both terms (same bucket queried, same constant-width
   response), so `Adv_KW = 0` on this pair; `B` outputs a random bit.
2. If `b0 ≠ b1`, `B` forwards `(b0, b1)` to its index-hiding challenger, receives the server-view of `Q(b_β)`,
   relays it to `A`, and outputs `A`'s guess. Then `Adv_IH(B) = Adv_KW(A)`.

**Hoisting the public hash.** `locate` is public, deterministic, and evaluated entirely client-side; the
server never receives `t`. The hash influences the server's view *only* through the bucket index `b`, and the
response width is a constant. An operator may freely recompute `locate` on any guessed term, but by A1 it still
cannot tell which `b` was queried — so distinguishing `t0` from `t1` is exactly distinguishing `Q(b0)` from
`Q(b1)`. The fingerprint `fp` lives inside the PIR-fetched bucket and is matched on the client, adding nothing
to the server's view.

**Full chain.** `KW-privacy ⇐ A1 ⇐ A2`: the end-to-end assumption is "`blake3::keyed_hash` is a PRF" plus "the
PIANO scheme, and our implementation (O4), is index-hiding."

**Composition (`PrivateCorpus`).** The document-PIR step is a second, independent PIANO instance; the same
reduction applies to it, and independence gives a two-step hybrid: an adversary distinguishing the whole
transcript implies one distinguishing a single PIANO instance. For review: confirm the hybrid and that the two
instances share no state that could correlate the queries.

**Out of scope here.** Wall-clock timing (**O5**), the result-cap truncation (**O2**), and vocabulary-level
leakage (**O3**, next).

### 6.4 O3 — vocabulary-leakage bound

**What the transcript reveals.** The public parameters `n_buckets`, `BUCKET_WIDTH`, `MAX_ENTRIES_PER_BUCKET =
8`, `FP_LEN = 8`, `MAX_DOCS_PER_TERM = 16` are known. Because each bucket holds at most
`MAX_ENTRIES_PER_BUCKET` entries (overflow dropped at build time), the number of distinct indexed terms is at
most `n_buckets · 8`. That bounds the *size* of the searchable vocabulary; it does not reveal *which* terms are
in it. The term→bucket map is public (anyone can evaluate `locate`), but corpus membership is already known to
the server (it built the index), and a network observer sees only that a fixed-shape PIANO query occurred.

**Term anonymity set.** Under A1 the bucket index is hidden, so from the server's view a lookup is consistent
with every term in the vocabulary: the server's posterior over the queried term equals its prior. The
term-level anonymity set is therefore the full indexed vocabulary (`≤ n_buckets · 8`).

**Caveats to review.**
- *Bucket collisions.* About `|vocab| / n_buckets` terms share a bucket; the 64-bit fingerprint disambiguates
  client-side. A within-bucket fingerprint collision (≤ 8 entries, so probability on the order of `2^-61`) would
  return a wrong posting — a correctness issue, not a privacy leak.
- *Public (unkeyed) hash.* Because `locate` is public, an adversary who could observe whether a specific
  client's query *succeeds* (hit vs. miss) could test membership of guessed terms. The protocol as written does
  not expose hit/miss to the server — matching is client-side and the per-query document-fetch count is fixed
  (O2). **For review:** confirm no cross-system oracle (e.g., follow-on fetch behaviour) leaks hit/miss.
- *Overflow drop.* Dropping entries past `MAX_ENTRIES_PER_BUCKET` is availability, not privacy.

**Residual leakage.** The public parameters bound `|vocab|`; nothing in the transcript reveals which term was
searched. This is the "by design" row of §4's table, now quantified.
