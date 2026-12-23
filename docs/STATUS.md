# ASAC — Project status (2026-12-13)

One page covering what "privacy" means in this project, what we set out to do, how, what is actually
done, what is extra, what is still weak, and which local build artifacts can be deleted. Where this page
and an older doc disagree, this page is newer. Every "done" claim names its evidence.

## 1. What "privacy" means in ASAC

ASAC protects **what you search for** and **who you are while searching or publishing**, against the
people running the service and the network in between. In concrete terms:

| # | Property | Against whom | Mechanism |
|---|----------|--------------|-----------|
| P1 | **Query content privacy** — the server never learns which records you fetched or which term you searched | The ASAC operator, a compromised server | PIANO single-server PIR; trivial-PIR (whole-corpus download, search runs in your browser) |
| P2 | **Network anonymity** — the server never learns your IP | Operator, ISP, local network | Tor v3 onion service; the browser reaches it through Tor (bridge or Tor Browser) |
| P3 | **No query logs** — nothing about a query is written down server-side | Later subpoena, server seizure | Policy ([PRIVACY.md](PRIVACY.md)) plus code: no server logs query text, paths, bodies or addresses; failed/shed requests print one content-free line (audit 2026-12-13) |
| P4 | **Timing / volume hiding** — an observer cannot tell real queries from idle time | Network observer watching your link | Poisson cover traffic over the Nym mixnet (`asac-nym` service + local proxy, live 2026-12-21) |
| P5 | **Pseudonymous publishing** — authors are known only by a signing key, never by identity | Readers, the operator | asac-board: ed25519-signed posts under a self-chosen handle, submitted over Tor |

**What privacy does NOT mean here** (non-goals, from [THREAT-MODEL.md](THREAT-MODEL.md)): no protection
against a global passive adversary, a compromised device, browser fingerprinting, or denial of service.
Board posts are **public by design** — the board hides the author, not the content. The operator can
still see that *someone* used the service and roughly how often (global counts), but not who or what.

## 2. Goals

1. A search engine whose operator **cannot** see queries (P1), not one that merely promises not to look.
2. Usable over Tor from a normal browser, with no install beyond Tor.
3. A place to publish facts about corruption and abuse without exposing the author (P5).
4. Stay legally safe: fail-closed content filtering, pre-moderation, no hosting of illegal media.
5. Honest claims: nothing marked "private" until an external cryptographer has reviewed it.

## 3. Methods

- **PIR:** PIANO single-server PIR (preprocessing + sublinear online queries), plus keyword-to-index
  mapping; trivial-PIR fallback for small corpora.
- **Transport:** Arti 0.47 onion services; `asac-tor-bridge` lets a normal browser reach an onion via
  local SOCKS; `asac-onion-front` puts any local service behind an onion.
- **Abuse resistance without identity:** onion services expose no per-client identity, so limits are
  global (token bucket + concurrency cap), per-client cost is Tor's proof-of-work (`--features pow`),
  and "who may connect" is client authorization (`--auth`, restricted discovery).
- **Publishing:** ed25519 signatures, pre-moderation queue (pending → approve → published), a
  fail-closed text ContentFilter in front of submission.
- **Evaluation:** unit tests per crate, Shadow network simulation, measured PIR costs.

## 4. Achieved (with evidence)

| What | Evidence |
|------|----------|
| PIR round trip over **live Tor** | 2026-12-03, [RUN-LIVE.md](RUN-LIVE.md) |
| Browser term search over **live Tor** (query "privacy" returned real EFF/Tor pages) | 2026-12-03 run, onion `y6bcied2…4yd.onion` |
| Live crawl over Tor (http + https), 50 pages | Codespace asac-server log |
| **Board over live Tor** (2026-12-13): signed post submitted via onion, tampered post rejected, hidden until approved, then public | [RUN-LIVE.md](RUN-LIVE.md#live-results-2026-12-13) |
| **Onion-front rate limit over Tor**: burst of 40 -> 22 served, 18 shed, service recovers | same |
| **`--auth` over Tor**: client with `client-key` secret gets 200, client without key cannot reach the service | same |
| **PIR over Tor, verified**: 4 private fetches from asac-server's onion, each byte-equal to the plain record | same |
| Measured PIR cost: 64 rec → 0.79 ms … 16384 rec → 484 ms preprocessing, 256 B responses | [FLAGSHIP-DESIGN.md](FLAGSHIP-DESIGN.md) |
| Cover traffic: Shadow sim, 6 trials, adversary at chance | [ROADMAP.md](ROADMAP.md) |
| Audit fixes V1, V4, E1–E3 closed; PIR-SECURITY O2 closed in code | [ROADMAP.md](ROADMAP.md), [PIR-SECURITY.md](PIR-SECURITY.md) |
| No per-request logging in pir-httpd, onion-front, bridge | Code audit 2026-12-13: these only log startup, rate-shedding and errors |
| Search pipeline: crawl, safety filter, BM25 index, PageRank blend, onion front end | crates `asac-crawler`, `asac-safety`, `asac-index`, `asac-rank`, `asac-site` (unit tests) |

## 5. Extras (beyond the original plan)

- **WebAssembly browser client** with private term search (`search_corpus`) — search runs in the user's browser.
- **asac-tor-bridge** — normal browser to onion without Tor Browser.
- **`.potato` names** — friendly display names for onion sites (`aliases.json`); links still use the real onion.
- **asac-board** — signed-pseudonym publishing with pre-moderation and content gate (6 tests).
- **asac-onion-front** — generic onion reverse proxy with global rate limit, optional PoW and client auth.

## 6. Needs enhancement

Ordered by how much it blocks an honest "private" claim:

1. **External cryptographer review** — PIR-SECURITY O4 (PIANO deferred obligations) and O5 (wall-clock
   timing leak) are open. Until closed, P1 is "tested mechanism", not guarantee.
2. **Potato routing layer is designed, not built.** `crates/potato` is a Phase 0 smoke binary
   (bootstrap Tor, fetch one page); `potato-policy` holds only data types; there is no CGO, Conflux,
   Vegas, post-quantum handshake or vanguard code. The README previously overstated this.
3. **P4 in the product over Nym (2026-12-21).** `asac-nym service` serves asac-server's own PIR tables at a
   persistent Nym address; run several for backup. `asac-nym proxy` is the web client's 127.0.0.1 endpoint and needs
   no Tor: PIR fetches, and the table downloads too, ride one constant Poisson stream of same-size packets (table
   chunks fill would-be cover ticks, so downloading changes nothing an observer sees). It fails over to the next
   service address, caches the tables on disk, and exits if its stream dies so a supervisor restarts it.
   Live (WSL, real Tor + Nym, see RUN-LIVE.md): 3.5 MB of tables downloaded over Nym in 23 min, version equal to
   the server's; searches byte-equal to `/records`; killing a service -> next search succeeds via the backup (46 s).
   Desktop app `crates/asac-desktop` (Tauri): the same page in a window, proxy started, supervised and stopped by
   the app; window verified on Linux (WSLg). Remaining: Nym gives ~3.5 packets/s here, not the configured rate
   (sends carry 12 SURBs), so a first download takes ~20-30 min; backup services must serve the same corpus
   version; the app is unsigned and untested on Windows/macOS; browsers without the app/proxy still can't use Nym.
4. **Live Tor runs — mostly done 2026-12-13** (Linux/WSL, real Tor network; see RUN-LIVE.md). Board, rate limit,
   `--auth` and PIR over Tor pass. Open: `--features pow` was compiled in and ran, but PoW never visibly engaged
   (not observable at this load); the wasm keyword-PIR client ran through `asac-tor-bridge` over Tor (item 6).
   Found and fixed on the way: onion-front panicked at startup (no rustls CryptoProvider). On Windows Arti hung at "fetching a consensus"
   with one core busy (any toolchain, fresh cache, with or without 360). Cause: an infinite loop in the
   `saturating-time` crate on Windows' 100 ns clock (Arti issues #2678, #2726, still open). Fixed by a patched copy
   in `vendor/` (2026-12-21): asac-server on Windows (MSVC) now bootstraps in 9 s, crawls and publishes its onion.
5. **`--auth` client keys — done 2026-12-13.** `asac-onion-front client-key <name> <dir> [<onion>]` writes the
   public `.auth` file and prints the client secret (tested against RFC 7748 and Arti's own parser). Caveat from
   Arti: deleting a `.auth` file does not reliably revoke a client; see [RUN-LIVE.md](RUN-LIVE.md).
6. **Keyword PIR in the web client — done 2026-12-13** and **verified over live Tor** (wasm client -> asac-tor-bridge ->
   Tor Browser -> asac-server onion, 2026-12-13). Recall fixed the same day: the keyword table indexes each page's full
   text (`onion routing`: 0 -> 4 PIR results, matching plain search; table 311 KB -> 3.49 MB). Hints now last
   longer (docs spread across PIANO chunks) and a used-up table is re-downloaded alone (26 KB for documents):
   20 searches over Tor needed two 26 KB refreshes and no keyword-table re-download. Remaining limits: a
   posting list keeps 16 ids (cut lists are not used as AND filters), results are in crawl order (no ranking). The page
   searches via `/kw/answer` + `/answer` with a constant fetch count, streams the tables into lean hints, and
   caches hints in IndexedDB keyed to `/version`. Remaining limit: setup still downloads each table once per
   corpus version (inherent to PIANO).
   Two PIANO leaks were found and fixed on the way: PIR-SECURITY O7 (replacement order) and O8 (32-bit seed).
7. **Board handle squatting** — handles are not unique; readers must check the key fingerprint.
8. **Stale docs — done 2026-12-13.** [PRIVACY.md](PRIVACY.md) re-audited against all serving components (board,
   onion front, PIR server, Nym service, browser cache), split into PIR vs plain-HTML guarantees, and the web
   client got a *Forget this device* button (the cached hints can reveal past searches to someone with the profile).
9. **Legal gate (Phase 3)** — partner organization and counsel still open; external review pending
   before continuing.
10. **Audit 2026-12-22 — fixed.** (a) The local Nym proxy and Tor bridge answered any web page (`CORS *`): a site
   could detect ASAC and time the user's searches. Now only the desktop app's page and `ASAC_ALLOWED_ORIGINS` may
   call them, `Host` must be localhost (DNS rebinding), connections are capped. (b) Hint exhaustion was visible to
   the server: PIR-SECURITY O9. (c) Nym answers now carry the corpus version; after a re-crawl the proxy refuses
   stale answers (409) instead of passing on garbage, and re-downloads at once (wire change: upgrade services and proxies together). (d) Results are no longer links
   (in a non-Tor browser a click shows the site your IP; in the app links did nothing): a Copy button instead.
   (e) Board: 32 KiB posts, a 50 MB moderation queue cap, 10 s read timeout, and newlines are refused in handle
   and title (they let anyone move the title/body boundary of a signed post). Remaining: with very repetitive
   searches a lookup can still run out of hints before the scheduled refresh; that result is then lost (the
   search keeps its shape).
11. **Second audit 2026-12-22 — fixed.** (a) The private-search tables were built from every crawled page, so a page
   the content filter blocked was still served by `/records` and `/answer`; now every served table is built only from
   pages the filter allows, and asac-server reads blocked terms from `blocklist.txt` in its working directory (it
   had none before). (b) A gzip "bomb" could make the crawler expand a few MiB into gigabytes and crash the server;
   decoded bodies are now capped at 8 MiB too. (c) A killed desktop app left its Nym proxy running; the proxy now
   exits when the app's pipe closes, and a proxy that keeps dying is restarted with a growing delay (3 s to 60 s).
12. **Third audit 2026-12-23 — fixed.** (a) Blocking a page that was already indexed left it in the HTML search; the
   old copy is now deleted before the filter runs. (b) Approving a board post rewrote the queue and could erase a
   post submitted at that moment; the queue is now append-only (a published post just drops out of `pending()`), and
   the cap counts waiting posts (2000). (c) The server re-encoded its 3.4 MB tables for every download and opened a
   new index reader per HTML search; both are now built once. (d) The page hid finished results when the scheduled
   table refresh failed; the refresh now runs after the results are shown. (e) A wrong-length PIR answer broke the
   saved hints; it is now rejected (that result is lost). (f) A Nym table download larger than 64 MiB is refused.
   (g) Decoys from the browser and `asac-emit` used guessable seeds (PIR-SECURITY O6). (h) Connect / Forget during a
   search broke that search; they now wait.
13. **Nine additions 2026-12-23 (verifiable private search).** (1) Every PIR answer is checked against an 8-byte
   digest per record kept from the table download; a wrong record is dropped before it touches the hints, and the
   page warns. (2) A signed, hash-chained log of corpus versions (`/log`, `/log/key`): the page checks the served
   version is its newest entry under the key seen first and that history was not rewritten (split-view / fork
   detection; users compare heads). (3) After a re-crawl that kept the table shape, `/records.delta` and
   `/kw/records.delta` let clients XOR the change into their hints instead of re-downloading. (4) The Nym proxy's
   cache must hash to its version; `asac-nym mirror` fills it from any plain-HTTP copy (skips the 20-30 min first
   download). (5) Results are ranked on the device (BM25 from the fetched records and the terms' document counts).
   (6) Board posts need a 20-bit proof of work. (7) Two-operator mode (`/2pir/*`): two independent operators, no
   hints, information-theoretic privacy unless they collude. (8) Post-quantum status documented (PIR-SECURITY 5b).
   (9) `/stats`: one finished day's lookup count with Laplace noise, from in-memory counters only.
   Not done: the Nym proxy does not use deltas yet (it still re-downloads over Nym after a re-crawl); no gossip
   network for log heads; anonymous rate-limit tokens were replaced by proof of work (no audited token library);
   ranking is BM25, not a small language model; two-operator answers cannot be digest-checked.

## 7. Deletable local build artifacts

None of these are tracked in git; all can be regenerated.

| Path (under `custom_search_engine/`) | Size | Safe? | Regenerate with |
|---|---|---|---|
| `ASAC/target/` | 7.0 GB | Yes | `cargo build` (slow first build) |
| `ASAC/crates/asac-web/target/` | 492 MB | Yes | `wasm-pack build` |
| `tokio_with_wasm_proc-0.10.1/` (workspace root) | 469 KB | Yes — unreferenced; the real copy is `ASAC/vendor/` | — |
| `ASAC/docs/ASAC-PRESENTATION.pptx.bak`, `.pptx.bak2` | small | Yes — old backups of the deck | — |
| `PLAN.md` (workspace root) | 605 lines | Yes — older copy; `ASAC/PLAN.md` is current | — |

**Keep:** `ASAC/crates/asac-web/www/pkg/` and `pkg-node/` (needed to serve the search page; gitignored),
`ASAC-OVERVIEW.pdf`, and the presentation / talk script / budget files (deliverables, currently untracked).
