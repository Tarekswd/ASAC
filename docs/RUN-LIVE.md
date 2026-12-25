# Running ASAC's private search over live Tor

**Verified working end to end on 2026-12-03** (GitHub Codespaces): the native client did a full PIR query
against the ASAC onion service over the real Tor network and recovered a real crawled record, with the server
only ever seeing the index batch. Observed client output:

```
got 64 records; preprocessing...
record[2] = "Tor Project | History	https://www.torproject.org/about/history/	Tor Logo Donate Now About ..."
```

## Requirements
- **Linux with real outbound Tor access.** A restricted Wi-Fi/ISP often throttles Tor's directory download
  (`directory timed out` / `Partial response`) or its onion-service circuits — that stalls bootstrap. A
  **GitHub Codespace on this repo** is the easiest free box that works; a VPS also works. (Plain HTTPS working
  does *not* mean Tor will — they use different paths.)
- **Rust >= 1.92** (Arti 0.47 MSRV) and a C linker (`build-essential`). On Windows the MSVC toolchain here has
  no `link.exe`, so use the GNU toolchain + mingw linker; on Linux it's a plain `rustup` install.
- **RAM:** the Arti build is memory-heavy (~4 GB+; Codespaces default is fine).

## Steps (two terminals)

**0. Toolchain + deps (once, on a fresh Linux box / Codespace):**
```sh
rustup update stable 2>/dev/null || curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
sudo apt-get update && sudo apt-get install -y build-essential pkg-config tmux
```

**1. Build both binaries:**
```sh
cargo build --release -p asac-server -p asac-pir-client
```

**2. Terminal A — serve the onion, crawling real sites over Tor.** Log to a file so you can read the `.onion`
(web terminals auto-scroll while it logs):
```sh
cargo run --release -p asac-server -- asac \
  "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/" \
  "https://www.torproject.org/" \
  "https://www.eff.org/" 2>&1 | tee server.log
```
Then grab the address (first bootstrap is slow; the onion also needs a minute or two to publish its
descriptor before it is reachable):
```sh
grep -a "serving at" server.log     # -> serving at http://<base32>.onion/
```

**3. Terminal B — run the client against that onion:**
```sh
cargo run --release -p asac-pir-client -- <base32>.onion 2
```
Expect `got N records; preprocessing...` then `record[2] = "<title>\t<url>\t<text>"`.

## What this proves
Query-content privacy (PIR) over a live v3 onion service: the client builds the query, **only the index batch
crosses the wire**, and the record is recovered client-side — the server never learns which record was wanted.
The record is drawn from the *real* crawled index (not a demo corpus). The metadata/mixnet layer and external
cryptographer review remain separate, open gates.

## Troubleshooting (all seen while getting this to run)
- `rustc 1.89 is not supported`: use Rust >= 1.92. Windows: GNU toolchain (`rustup toolchain install
  stable-x86_64-pc-windows-gnu`) with mingw's linker on PATH; Linux: plain rustup.
- `bootstrapping Tor...` forever, `directory timed out`, `Partial response`: the network is throttling/cutting
  Tor's consensus download. Use a Codespace or VPS. Not a code issue; adding bridges does **not** help (Tor
  isn't blocked, the download is being cut).
- `Too many preemptive onion service circuits failed` / descriptor upload `Timeout exceeded`: the environment
  is choking on onion-service circuits; usually transient — arti retries, give it a few minutes.
- rustls `Could not determine ... CryptoProvider`: fixed — `asac-pir-client` installs ring's default provider.
- Can't scroll the Codespaces terminal: pipe to a file with `| tee server.log` and `grep` it.
- `RUST_LOG=info` (the asac-server default) prints arti's bootstrap progress; `RUST_LOG=debug` for more.

## Browser variant — private term search over Tor (verified 2026-12-03)

The wasm `asac-web` search box reaching the live onion through `asac-tor-bridge` (a localhost<->Tor
SOCKS5 byte relay). Verified: searching `privacy` returned real EFF + torproject.org result cards, with
the onion only ever seeing a `GET /records` (the whole corpus), never the query.

Needs a Tor SOCKS proxy on this machine. Tor Browser provides one on `127.0.0.1:9150` (the standalone
`tor` daemon uses `9050`). Point a browser at the onion first (`http://<base32>.onion/`) to confirm its
descriptor has published and it is reachable before bridging.

```sh
# 1. build + serve the page (from crates/asac-web)
wasm-pack build --target web --out-dir www/pkg
python -m http.server 8000 --bind 127.0.0.1 --directory www    # any static server works

# 2. relay localhost:8098 -> Tor -> onion:80  (9150 = Tor Browser, 9050 = tor daemon). The bridge (and the
#    asac-nym proxy) refuse browser pages they don't know: list the page's origin (2026-12-22).
ASAC_ALLOWED_ORIGINS=http://127.0.0.1:8000 cargo run --release -p asac-tor-bridge -- 8098 <base32>.onion 80 127.0.0.1:9150
```

Open `http://127.0.0.1:8000`, set the **Private search** endpoint to `http://127.0.0.1:8098`, click
**Connect**, then search real terms (`tor`, `privacy`, `history`).

**Since 2026-12-13 the page searches by keyword-PIR, not by downloading and scanning the corpus.** Connect
fetches `/version`, `/records` and `/kw/records` once and streams them into small secret PIANO hints cached
in the browser (IndexedDB). Each search then sends exactly 3 keyword batches to `/kw/answer` and a constant
number of document batches to `/answer`, whatever the query. A later visit with an unchanged `/version`
downloads nothing. When the hint budget is used up (about 5 searches on a 64-record corpus; it grows with
corpus size), the page rebuilds the hints automatically. The 2026-12-03 run above predates this and used the
old download-and-scan search. Verified locally against `asac-pir-httpd` (2026-12-13); not yet re-run over Tor.

On Windows the bridge is a pure-std TCP relay, so a plain `cargo run` (GNU toolchain) builds it; it needs
no arti. If the browser shows `ERR_CONNECTION_REFUSED` on `:8098`, the bridge process is not running
(closed window / firewall block) — re-run it. If `Connect` errors, the bridge window prints `bridge:
<reason>` (e.g. the onion's descriptor is not published yet).

## Live results 2026-12-13

Run on Linux (WSL Ubuntu) against the real Tor network: services use embedded Arti, the client side uses the
system `tor` daemon (SOCKS 9050), so every request crossed real Tor circuits to a real onion service.

| Test | Result |
| --- | --- |
| Board behind `asac-onion-front` | onion reachable in 4 s; signed post accepted (id returned); tampered post -> `invalid signature`; post absent before `approve`, present after |
| Rate limit (5/s) | burst of 40 parallel GETs -> 22 x 200, 18 shed (front logged 18 x `accept-rate limit (5/s) exceeded`); next GET 200 |
| `--auth` + `client-key` | `restricted discovery ON`; tor with alice's `.auth_private` -> 200; tor without a key -> SOCKS failure (curl 97) |
| `--features pow` | built and running; no PoW activity observed at this load (our reading: Arti only raises PoW effort when intro points are under pressure; not verified) |
| asac-server PIR routes | crawled 50 pages over Tor; `/version`, `/records` (25 860 B), `/kw/records` (311 056 B), `/?q=tor` (10 results) all served over Tor |
| Native PIR over Tor | `asac-pir-client` indices 2, 17, 40, 63: every result byte-equal to the plain `/records` copy |
| wasm keyword-PIR client via `asac-tor-bridge` | (first run, before the fixes below) real wasm package in node -> Windows `asac-tor-bridge` -> Tor Browser SOCKS 9150 -> onion: `tor` -> 8 results, all containing the term; constant 11 fetches per search, 10-12.5 s each; hints exhausted after 4 searches at 64 records (expected). First 2-4 bridge connects failed (SOCKS rep 1/6) while Tor Browser built its first circuits; after that 18/18 parallel requests succeeded |
| Recall limit found | `onion routing` -> 0 PIR results vs 7 from plain search: the keyword table is built from the **512-byte** PIR records, and neither word occurs in them (0 occurrences; `tor`: 85). Private search only sees each page's first ~500 bytes |
| Recall fix (same day) | keyword table built from each page's **full text**: `onion routing` -> 4 PIR results = exactly the 4 pages in both plain-search lists for `onion` and `routing`. Cost: `/kw/records` 311 KB -> 3.49 MB, ~20 s once per corpus version over Tor |
| Gaps fixed on the way | (1) asac-server's 30 s total request timeout cut the 3.5 MB download mid-transfer (`request timed out after 30s` x2): reads keep 30 s, responses now get 300 s. (2) documents sat in the first PIANO chunks and common terms drained them: docs now spread one per chunk, postings in crawl order, doc table padded to >= 256. (3) running out of hints re-downloaded both tables: now only the used-up one (`refresh_docs` / `refresh_kw`) |
| Hint budget after fixes | 20 mixed searches over Tor: constant 13 fetches each; 2 document-table refreshes of 26 KB (before #10 and #19); the 3.5 MB keyword table never re-downloaded. Before: full 3.5 MB rebuild every 4-5 searches |

Found while running: `asac-onion-front` panicked at startup (`Could not automatically determine the
process-level CryptoProvider`); fixed by installing rustls' ring provider in `main`, as `asac-pir-client` does.

## Posting board (`asac-board`) — signed pseudonyms + pre-moderation

Let people publish facts/opinions as ed25519-signed posts that, once approved, become searchable through the
same private search. The board is a plain localhost HTTP service; `asac-onion-front` exposes it over its own
v3 onion (needs real Tor access — a Codespace/Linux box, like the search server).

```sh
# make an identity (keep the secret)
cargo run -p asac-board -- keygen                       # prints: secret <hex>  /  public <hex>

# serve the board; an optional <dir>/blocklist.txt (one term per line) is the content-safety gate
cargo run -p asac-board -- serve 8077 ./board

# a poster signs and submits
cargo run -p asac-board -- sign <secret_hex> myhandle "Title" "Body text"   # prints one JSON line
curl -X POST --data-raw '<that json>' http://127.0.0.1:8077/submit          # -> post id, or "rejected: ..."

# operator moderates (local CLI only; never exposed over HTTP)
cargo run -p asac-board -- pending ./board              # list the queue
cargo run -p asac-board -- approve ./board <id>         # publish one post
```

Approved posts appear at `GET http://127.0.0.1:8077/` as plain HTML. `POST /submit` rejects a post whose
signature does not verify (tamper-evident) and one whose text hits the blocklist (fail-closed). To make the
board reachable over Tor and searchable:

```sh
# expose the local board as an onion (prints the .onion; first bootstrap + descriptor publish take minutes)
cargo run --release -p asac-onion-front -- board 8077 [conns_per_sec=5]
# optional: proof-of-work DoS defense (per-client CPU cost under load)
cargo run --release -p asac-onion-front --features pow -- board 8077
# optional: PRIVATE board - only clients whose public keys are in ./clients/*.auth can connect.
# One key per client: writes ./clients/alice.auth (public) and prints alice's SECRET key once.
cargo run --release -p asac-onion-front -- client-key alice ./clients [<board-base32>.onion]
cargo run --release -p asac-onion-front --features auth -- board 8077 --auth ./clients
# then add that onion URL as a crawl seed for asac-server so approved posts are indexed:
cargo run --release -p asac-server -- asac "http://<board-base32>.onion/"
```

DoS/abuse limits on `asac-onion-front`: a **global** accept-rate ceiling (token bucket, `conns_per_sec`,
default 5), a 64-connection concurrency cap, and a per-connection timeout. There is **no per-client** rate
limit: a Tor onion exposes no stable client identity (the anonymity guarantee), so per-IP limiting is not
possible. Per-client *cost* is the `--features pow` proof-of-work; restricting *who* may connect is onion
client-auth via `--features auth -- ... --auth <dir>` (restricted discovery), where `<dir>` holds one
`<name>.auth` file per client containing that client's public descriptor-encryption key — for a **private**
service, not a public board. `client-key <name> <dir> [<onion>]` generates one: the public half goes to
`<dir>/<name>.auth` (never overwritten), the secret is printed once (plus a ready `.auth_private` line for C Tor
clients when the onion is given). Send the secret over a private channel. **Removing a `.auth` file does not
reliably revoke that client** (Arti 0.47: introduction points are not rotated, so the client may still connect;
restricted discovery is DoS resistance, not access control). To truly cut someone off, start the front under a
new nickname (new onion address) and hand out fresh keys only to the clients you keep. The board's own gates — signature check, content filter, moderation queue — are
the per-post defenses for a public board.

Legal/safety: hosting third-party claims (e.g. about corruption) sits behind the Phase 3 gate
([ROADMAP.md](ROADMAP.md)) — legal counsel + an abuse/takedown process before any public board. The
signature + pre-moderation queue + blocklist are a first safety layer, not legal clearance.

## P4 over Nym (2026-12-21)

Stack (WSL): `asac-server` onion -> `asac-tor-bridge 8098 <onion>` -> `asac-nym service 127.0.0.1:8098 <key dir>`
(prints its Nym address; keys in `<key dir>` keep it stable) -> `asac-nym proxy 8099 <service address> 127.0.0.1:8098 [rate]`.
Point the web client's endpoint at `http://127.0.0.1:8099`. Check: `cargo run --manifest-path
crates/asac-mix-nym/Cargo.toml --example nym_check -- 127.0.0.1:8099 tor 3`.

| Check | Result |
|---|---|
| Tables through proxy (relayed over Tor) | 256 docs, 5929 keyword buckets |
| Keyword "tor" over Nym | 16 ids, 1.2 s |
| 3 documents over Nym | 2.3 s, 3.2 s, 1.2 s; each byte-equal to `/records` |
| Logs | service and proxy printed startup lines only |

### Backups, table download over Nym, desktop app (2026-12-21)

`asac-nym proxy 8099 <svc1>,<svc2> - [rate] [cache dir]` (`-` = no Tor upstream).

| Check | Result |
|---|---|
| Tables over Nym (in cover ticks) | 26 628 + 3 486 256 B in 1 368 s; proxy `/version` = server's `ac4404b3dd13a788` |
| Real send rate | ~3.5 packets/s although 10 was configured (Nym client backpressure with 12 SURBs/packet) |
| Proxy restart with cache | tables loaded from disk; version re-checked with 27 chunk packets |
| Search, 2 services up | "tor" 16 ids 1.4 s; docs byte-equal; 7.4 s |
| Service #0 killed | "privacy" 46.1 s (45 s timeout, switched to #1); docs byte-equal |
| Stream death (first run) | send loop stopped silently during a network/WSL interruption -> fixed: 30 s send timeout, proxy exits for restart |
| Junk table bytes | `wire::decode_records` tried to allocate 43 GB -> fixed: capacity capped by buffer size |
| Desktop app (WSLg) | window opens with the page; app starts its proxy, which loads the cache |

| Desktop app (native Windows, 2026-12-22) | MSVC build; window "ASAC private search" opens with no console; app starts `asac-nym.exe proxy` as a child; `/version` = WSL server's `08ed54549632da3b`; `nym_check 127.0.0.1:8099 tor 2`: 16 ids in 3.5 s, 2 docs byte-equal, 7.4 s total |

Windows build notes: Nym crates fail on rustc 1.100.1 (`thiserror` / `::core::write` errors in
`nym-directory-contract-common`), so build `asac-mix-nym` with `cargo +1.99.1-x86_64-pc-windows-msvc`. The
desktop app builds on current stable. Put `asac-nym.exe` next to `asac-desktop.exe` (or set `ASAC_NYM_BIN`)
and list the services in `ASAC_NYM_SERVICES` or `asac-services.txt` beside the exe. The app's table cache is
`%LOCALAPPDATA%\org.asac.desktop\tables`.

### Re-run after the 2026-12-22 audit fixes (same day, evening)

| Check | Result |
|---|---|
| Proxy caller rules (desktop app on Windows) | foreign `Origin` -> 403; `Origin: http://tauri.localhost` -> 200 with that origin echoed |
| Bridge caller rules (live, WSL) | foreign `Origin` -> 403; `Host: evil.example` (DNS rebinding) -> 403 |
| `blocklist.txt` (`wikipedia`) | server: "49 page(s) passed the content filter (1 blocked)"; `/records` over Tor contains 0 matches, other pages intact; new version `68a33168894ee05a` |
| Killed desktop app | its `asac-nym` proxy exits within 3 s (stdin pipe) |
| Search over Nym | **not verifiable today**: the mixnet delivered ~18% of packets (in-process live test: 49 of 274 reached the service, 26 of 49 replies returned). The commit before the fixes fails the same way; Nym's own no-SURB self-roundtrip passes. Re-run when delivery recovers |
| Service reload after the corpus change | first attempt: `/kw/records: bad records` (3.4 MB cut off while the restarted onion settled); the service keeps its old tables and retries every 60 s (retry not observed: stack stopped) |

### Resend + second full run (2026-12-22, night)

| Check | Result |
|---|---|
| Fetch resends every 15 s while waiting (`RESEND`) | unit test passes; live in-process search over Nym OK in 14.5 s (2 real packets, no resend needed: delivery had recovered) |
| Windows proxy -> 2 WSL services, full search | `tor`: 16 ids in 49.8 s (service #0 silent, failover to #1), 2 docs byte-equal in 1.9 s / 1.1 s |
| Bug found: bridge refused the proxy's relayed requests | the proxy forwards the browser's `Host: 127.0.0.1:<proxy port>`; the bridge only took its own port -> 403. Fixed: `Host` must name 127.0.0.1/localhost, any port (rebinding pages send their own host name, still refused) |
| Corpus change -> 409 | **not verified**: both services reloaded the new tables, then answered no real requests (504), and later no packets at all (a fresh proxy received 0). Open question: the service sends replies one by one and `send_reply` waits on a bounded channel, so a stuck reply (e.g. to a killed client) may stall all replies. Next: reproduce on a fresh stack by killing one client mid-run |

### Does a killed client stall a Nym service? (2026-12-22, 21:21-21:32)

One service (fresh keys, local `asac-pir-httpd` tables, no Tor), two proxies A and B; B killed with `kill -9`, then
A searched every ~45 s while a temporary env-gated log counted the requests the service answered (reverted after).

| Time | Event | Service had answered |
|---|---|---|
| 21:22:48 / 21:23:28 | A search OK 20 s; B search OK 40 s | 86 |
| 21:23:28 | B killed | 86 |
| 21:24:58 | A search FAILED (45 s, 504) | 87 |
| 21:27:01 | A search OK, 78 s | 94 |
| 21:28:12 | A search OK, 26 s | 99 |
| 21:29 - 21:32 | A search OK, 4-9 s each (5 searches) | 101 -> 109 |

Result: the service is **not** wedged by a dead client: it kept answering and A's searches recovered to 4-9 s within
~4 minutes. Right after the kill, replies to A were slow for 2-3 minutes (one failed search, one at 78 s). One run, so
whether the kill caused that slowdown or ordinary mixnet variance did is not settled. The total stop seen earlier
the same night (several killed clients plus a table reload) was not reproduced.

### Verifiable-search additions, local browser test (2026-12-23)

Two `asac-pir-httpd` demo servers (ports 8099 and 8097, standing in for two operators) and the page in Edge (Playwright).

| Check | Result |
|---|---|
| Version log on first connect | "version log: ok, head 0:ffc82d99..." |
| Revisit (hints restored) | log re-checked, same head |
| Simulated rewritten history (remembered head not in the log) | "WARNING - the server's version history changed since your last visit (a fork)"; status pill stays on the warning |
| Single-server search `tor` | 2 results, ranked on the device |
| Two-operator mode | "nothing downloaded"; `tor` 2 results, `onion` 1 result |
| A second endpoint that is not an operator | refused (`/version -> 404`) |
| Unit tests | tampered answers dropped and counted; delta moves a session to the new corpus; version-log forks detected; two-operator shape constant |

Not run live: deltas and the version log over Tor/Nym against a real re-crawling `asac-server`.

### Scale: Simple English Wikipedia (2026-12-25)

`cargo run -p asac-pir --example scale --release -- docs.tsv` on the Hugging Face `wikimedia/wikipedia` dump
`20231101.simple` (241 787 articles, 283 MB of text; converted to `title\turl\ttext` lines). Tables built as
asac-server builds them; WSL, 16 cores, 7 GB RAM; one process, peak 2.5 GB.

| | Documents | Keywords |
|---|---|---|
| Records (padded to a square) | 242 064 | 1 032 256 |
| Record width | 512 B | 584 B |
| Table download (= keeping it locally) | 103.3 MB | 607.0 MB |
| PIANO preprocessing (after the chunk-at-a-time fix) | 5.4 s | 29.3 s |
| Saved hint state (this implementation) | 68.8 MB | 272.0 MB |
| Request / answer per lookup | 1 972 B / 512 B | 4 068 B / 584 B |
| Server / client time per lookup | 0.18 ms / 0.04 ms | 0.74 ms / 0.32 ms |
| Searches between rebuilds (new rule) | 2 186 | 7 450 |

Per search (13 lookups): 31.9 KB up, 6.9 KB down. Real terms through PIR: "einstein" 255 pages, "photosynthesis" 143,
"volcano" 255, a nonsense term none. Under the new rebuild rule (2 keyword + 3 document real lookups per search,
uniform): 0.04-0.10% of real results lost over 12 000 searches, **12.9 MB of table downloads per 100 searches**
(old rule: rebuild every 80-88 searches, 819 MB per 100 searches; keeping both tables locally: 710 MB once per corpus
version). At 50 documents the same rule gives 0.05% lost and 0.9 MB per 100 searches.

Found on the way: (1) streaming preprocessing tested every hint against every record (O(hints x n), hours at 1 M
records); now one chunk at a time, same hints (`streaming_builds_identical_hints`). (2) The old rebuild rule was tuned
on a 77-chunk table; hints last ~sqrt(n) x spare-hints-per-chunk lookups, so the period now scales with the table.
(3) Saved hints kept every offset (sqrt(n) x 4 bytes per hint): 68.8 + 272.0 MB. **Fixed (same day):** hints now store
their PRF id (plus one patched offset for a refreshed hint) and offsets are recomputed from the key: **22.5 + 57.7 MB**
(11% of the 710 MB of tables), same lookup times (0.16 / 0.58 ms server, 0.11 / 0.27 ms client) and the same losses;
peak memory 1.9 GB. Saved format `PST2`; older saved hints are rebuilt once. (4) A keyword request at this size (4 KB)
did not fit one Nym packet (1 KB). **Fixed:** PIR requests are split into fixed 1 013-byte fragments (every request of a
table the same count, fakes included; the cover cycle counts whole requests) and the service reassembles them per
sender. Live over Nym with 2-fragment document requests (300^2-record table): search OK in 6.1 s, all 31 packets
answered.
