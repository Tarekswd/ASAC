# ASAC — work by others that this project uses or builds on

Everything ASAC takes from other people: the research behind each part, the papers we compared against, the
software libraries, and the specifications. Each entry says **where ASAC uses it**.

**How sure each link is:**
- **Checked:** the source was read or found during the 2026-12-21 to 2026-12-23 work: its abstract, its issue page,
  or its use in our code.
- **From the docs:** the citation was already in ASAC's own docs (PIR-RESEARCH, FLAGSHIP-DESIGN and others), written
  earlier; the link is built from the ID given there.
- **Not checked:** standard background for a technique ASAC implements, cited here so it can be looked up. Confirm
  the details before citing any of these in public.

arXiv links are `https://arxiv.org/abs/<id>`; IACR ePrint links are `https://eprint.iacr.org/<year>/<number>`.

---

## 1. Core research ASAC is built on

| Work | Link | Where ASAC uses it | How sure |
|---|---|---|---|
| Zhou, Park, Shi, Gilad et al.: **PIANO**: extremely simple, single-server PIR with sublinear server computation (IEEE S&P 2024) | https://eprint.iacr.org/2023/452 | The whole private-search core: `asac-pir/src/single_server.rs` (hints, primaries, backups, replacements, refresh) | From the docs |
| Chor, Gilboa, Naor: **Private Information Retrieval by Keywords** (1998) | https://eprint.iacr.org/1998/003 | Keyword lookup composed with PIR: term → hashed bucket → PIR fetch (`asac-pir/src/keyword.rs`) | From the docs |
| Chor, Goldreich, Kushilevitz, Sudan: **Private Information Retrieval** (FOCS 1995 / J. ACM 1998) | https://doi.org/10.1145/293347.293350 | The classic two-server XOR scheme: `asac-pir/src/two_server.rs`, two-operator mode (`/2pir`) | Not checked |
| Piotrowska, Hayes, Elahi, Meiser, Danezis: **The Loopix Anonymity System** (USENIX Security 2017) | https://arxiv.org/abs/1703.00536 | Poisson cover traffic: `asac-mix` scheduler, the Nym client's send loop | Checked (abstract) |
| **Nym** mixnet (Loopix-based, deployed) and its Rust SDK | https://github.com/nymtech/nym · https://nymtech.net | Transport for searches and table downloads (`asac-mix-nym`) | Checked (our code builds against it) |
| **Tor** and **Arti** (Rust Tor) | https://www.torproject.org · https://gitlab.torproject.org/tpo/core/arti | Onion service, crawler over Tor, client keys (`asac-server`, `asac-fetch`, `asac-onion-front`) | Checked (our code builds against it) |
| Robertson & Zaragoza: **The Probabilistic Relevance Framework: BM25 and Beyond** (2009) | https://doi.org/10.1561/1500000019 | BM25 ranking: Tantivy on the server; our own on-device scorer (`asac-web`, `bm25`) | Not checked |
| Brin & Page: **The Anatomy of a Large-Scale Hypertextual Web Search Engine** (1998), PageRank | http://infolab.stanford.edu/~backrub/google.html | Link-authority ranking (`asac-rank`) | Not checked |
| Dwork, McSherry, Nissim, Smith: **Calibrating Noise to Sensitivity in Private Data Analysis** (TCC 2006), the Laplace mechanism | https://doi.org/10.1007/11681878_14 | Noisy daily counts at `/stats` | Not checked |
| Back: **Hashcash — A Denial of Service Counter-Measure** (2002) | http://www.hashcash.org/papers/hashcash.pdf | Proof of work on board posts (`asac-board`) | Not checked |
| **Certificate Transparency** (append-only logs, split-view detection); see the SoK and gossip papers in §2 | https://certificate.transparency.dev | The idea behind the signed corpus-version log (`asac-pir/src/versionlog.rs`) | Checked (via the papers in §2) |

## 2. Papers we compared ASAC against (novelty search, 2026-12-23)

All found and read **as abstracts only** this week. Read them in full before claiming anything is new.

### Private search with PIR (closest prior work)
| Work | Link | Why it matters to ASAC |
|---|---|---|
| Nguyen, Blackley, Trieu, Kornaropoulos: **PILLAR** — private inverted-index lexical lookup (2026) | https://arxiv.org/abs/2609.36326 | Nearly the same keyword design: posting lists binned in a hash table, a fixed number of PIR queries |
| Henzinger et al.: **Private Web Search with Tiptoe** (SOSP 2023) | https://eprint.iacr.org/2023/1438 | The best-known private web search engine (embeddings + lattice PIR) |
| Kim, Kim, Son, Seo: **ENCORE** — private retrieval beyond vector similarity (2026) | https://arxiv.org/abs/2612.03596 | Compares Tiptoe, PACMANN, PILLAR; shows reranking closes the quality gap |
| Asi et al. (Apple): **Wally** — batched private nearest-neighbour search (2026) | https://arxiv.org/abs/2406.06761 | Private search sent through an anonymization service with fake queries; closest to ASAC + Nym |
| Xu, Cormode, Ferhatosmanoglu: **SPRINT** — private retrieval with indexed neighbour trees (2026) | https://arxiv.org/abs/2612.04567 | Private vector search in fixed-size PIR steps |
| Hua et al.: **Truffle** — practical private dense retrieval at scale (2026) | https://arxiv.org/abs/2608.25735 | Private dense retrieval, single provider |
| Tremblay Thibault et al.: **Quantization enables private dense retrieval against malicious providers** (2026) | https://arxiv.org/abs/2609.36376 | Query privacy plus integrity against a malicious server |
| Hua, Xiao: **Spruce** — private outsourced retrieval with compact embeddings (2026) | https://arxiv.org/abs/2609.03376 | Two-server MPC retrieval |
| Zyskind, South, Pentland: **Private retrieval for LLMs** (PRAG, 2023) | https://arxiv.org/abs/2311.12955 | MPC private retrieval |
| Wang et al.: **PMKPIR** — multi-keyword PIR for boolean retrieval (2026) | https://arxiv.org/abs/2611.24248 | Keyword PIR with AND/OR |
| Akhavan Mahdavi, Kerschbaum: **Constant-weight PIR** — single-round keyword PIR (2022) | https://arxiv.org/abs/2202.07569 | Keyword PIR without extra rounds |

### Preprocessing PIR (PIANO's family) — relevant to our two possible contributions
| Work | Link | Why it matters to ASAC |
|---|---|---|
| Hoover, Persiano, Yeo: **Lower bounds for PIR with preprocessing** (2026) | https://arxiv.org/abs/2607.06451 | Theory limits of PIANO-style schemes |
| Morel: **Enhancing TreePIR for a single-server setting** (2025) | https://arxiv.org/abs/2510.04882 | Compares TreePIR, PIANO, PPPS; one-way functions only (our post-quantum note) |
| Akhavan Mahdavi, Diaa, Kerschbaum: **ZipPIR** (2026) | https://arxiv.org/abs/2603.09190 | Says Piano-style updates need costly hint regeneration — the gap our table deltas address |
| Dvir et al.: **SPIDER** (2026) | https://arxiv.org/abs/2605.21857 | Single-server preprocessing PIR with simpler hints |
| Mathai, Chen, Wu, Chidambaram: **BevoDB** — subsecond PIR on multi-terabyte databases (2026) | https://arxiv.org/abs/2612.27817 | Scale reference; no client hints |
| Oya, Kerschbaum: **Hiding the access pattern is not enough** — search-pattern leakage (2020) | https://arxiv.org/abs/2010.03465 | Closest relative of our hint-exhaustion leak (O9), in searchable encryption |
| Shang, Oya, Peter, Kerschbaum: **Obfuscated access and search patterns** (2021) | https://arxiv.org/abs/2102.09651 | Same leakage family |

### Answer integrity (our answer digests)
| Work | Link | Why it matters to ASAC |
|---|---|---|
| Ke, Qin, Zhang: **Information-theoretic authenticated PIR** (2026) | https://arxiv.org/abs/2604.22505 | Selective-failure attacks and authenticated PIR |
| Cao et al.: **Committed Private Information Retrieval** (2023) | https://arxiv.org/abs/2302.01733 | Verifiable PIR when all servers may lie |
| Kruglik, Dau, Kiah, Wang: **Two-server PIR with result verification** (2023) | https://arxiv.org/abs/2301.11730 | Verification for two-server PIR (our two-operator mode) |

### Anonymity, transparency, rate limiting, statistics, post-quantum
| Work | Link | Where it relates |
|---|---|---|
| Kocaoğullar, Hugenroth, Kleppmann, Beresford: **Pudding** — private user discovery on Nym (2023) | https://arxiv.org/abs/2311.10825 | A private lookup protocol run on Nym |
| Rial, Piotrowska, Halpin: **Outfox** — packet format for a layered mixnet, post-quantum (2024) | https://arxiv.org/abs/2412.19937 | The path to post-quantum Nym transport |
| Scherer, Weis, Strufe: **Provable security for Sphinx** (2023) | https://arxiv.org/abs/2312.08028 | Security of Nym's packet format |
| Piotrowska: **Studying the anonymity trilemma with a mix simulator** (2021) | https://arxiv.org/abs/2107.12172 | Mixnet simulation methods |
| Meiklejohn et al.: **SoK: SCT Auditing in Certificate Transparency** (2022) | https://arxiv.org/abs/2203.01661 | Version-log design |
| Dahlberg et al.: **Aggregation-based Certificate Transparency gossip** (2018) | https://arxiv.org/abs/1806.08817 | Split-view detection |
| Taheri-Boshrooyeh et al.: **WAKU-RLN-RELAY** — rate-limiting nullifiers (2022) | https://arxiv.org/abs/2207.00116 | Anonymous spam limits (we used proof of work instead) |
| Akama et al.: **STAR** — TEE-based anonymous rate limiter (2026) | https://arxiv.org/abs/2610.38602 | Same |
| Ding, Kulkarni, Yekhanin: **Collecting telemetry data privately** (2017) | https://arxiv.org/abs/1712.01524 | Private usage counts (`/stats`) |
| Li et al.: **ProRank** — small language models for reranking (2025) | https://arxiv.org/abs/2506.03487 | Future on-device reranking |
| Zerhoudi, Granitzer: **In-browser agents for search assistance** (2026) | https://arxiv.org/abs/2601.09928 | On-device search help |

## 3. Software libraries ASAC uses (Rust crates)

Look each up at `https://crates.io/crates/<name>`. Versions are pinned in `Cargo.lock`.

| Library | Used for |
|---|---|
| `arti-client`, `tor-hsservice`, `tor-hscrypto`, `tor-llcrypto`, `tor-cell`, `tor-rtcompat`, `safelog` (Tor Project) | Tor connections and onion services |
| `nym-sdk` (Nym) | Mixnet client |
| `tantivy` | Full-text BM25 index |
| `blake3` | Hashes: PIR offsets (PRF), keyword buckets, corpus version, answer digests, proof of work |
| `ed25519-dalek` | Signatures: board posts, corpus-version log |
| `rand_chacha`, `rand_core` | ChaCha20 random generator for decoy queries |
| `getrandom` | Operating-system randomness (keys, noise) |
| `rustls`, `tokio-rustls`, `webpki-roots` | TLS for crawling https sites |
| `scraper` | HTML parsing in the crawler |
| `texting_robots` | robots.txt rules |
| `url` | URL parsing |
| `flate2` | gzip/deflate decoding of fetched pages |
| `tokio`, `tokio-util`, `futures` | Async runtime |
| `serde`, `serde_json` | Board post format |
| `data-encoding` | Base32 for onion client keys |
| `wasm-bindgen` (+ `wasm-pack` tool) | Browser (WebAssembly) client |
| `tauri` | Desktop app |
| `anyhow`, `tracing-subscriber` | Errors and logs |

Other tools: **Playwright** (browser tests), **Shadow** network simulator (https://shadow.github.io, used in `sim/shadow`),
**Scrapling** (Python, optional clear-web crawling; see the project memory), Microsoft Edge / WebView2.

**Vendored, patched code:** `vendor/saturating-time-0.5.0` — a copy of the `saturating-time` crate with a fix for the
Windows infinite loop reported in Arti issues #2678 and #2726
(https://gitlab.torproject.org/tpo/core/arti/-/issues/2678, https://gitlab.torproject.org/tpo/core/arti/-/issues/2726).
`crates/asac-mix-nym/vendor/tokio_with_wasm-0.10.1` — a vendored copy of a yanked crate Nym depends on.

## 4. Specifications

| Spec | Link | Where |
|---|---|---|
| RFC 1928 — SOCKS 5 | https://www.rfc-editor.org/rfc/rfc1928 | `asac-tor-bridge` talks SOCKS5 to Tor |
| RFC 7686 — the `.onion` special-use domain | https://www.rfc-editor.org/rfc/rfc7686 | Why links keep the real `.onion` address (`.potato` names are display-only) |
| RFC 7748 — X25519 | https://www.rfc-editor.org/rfc/rfc7748 | Onion-service client keys (`asac-onion-front client-key`, tested against its vector) |
| RFC 9309 — Robots Exclusion Protocol | https://www.rfc-editor.org/rfc/rfc9309 | The crawler honours robots.txt |
| Tor proposal 324 — RTT congestion control | https://spec.torproject.org/proposals/324-rtt-congestion-control.html | Potato routing design (not built) |
| Tor proposal 329 — traffic splitting (Conflux) | https://spec.torproject.org/proposals/329-traffic-splitting.html | Potato routing design (not built) |
| Tor specifications | https://spec.torproject.org | Onion services, client auth |

## 5. What is ASAC's own

For contrast, the parts not taken from anyone above (details in STATUS.md and PIR-SECURITY.md):
the hint-exhaustion fix and its measurement (O9, `examples/exhaustion_leak.rs`), table deltas for PIANO hints
(`ClientState::apply_xor`), answer checking against digests from the public download, table downloads carried in Nym
cover traffic, and the way the pieces are combined into one system. Whether any of these is new in the research sense is
**not yet established** — see the reading list in §2.
