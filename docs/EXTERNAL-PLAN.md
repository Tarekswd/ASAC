# Proceeding with the work that needs external help or validation

Everything self-contained and self-verifiable in a dev environment is built and tested (engine Phases 0-1 and
4; flagship mechanisms F1-F5 at the in-process level; see ARCHITECTURE.md and FLAGSHIP-DESIGN.md). What
remains cannot be *finished or proven here* — it needs a network simulator, a live Tor deployment, outside
experts, a legal/partner agreement, or a decision. This is the plan for each, with what it needs, the concrete
steps, what it depends on, and the gate it clears.

Ordered roughly by dependency and by how much it unblocks.

## 1. Live onion-service validation (cheapest external step)
- **Needs:** a networked host that can reach Tor, and a second client (Tor Browser, or a second arti client)
  to connect to the service.
- **Steps:** run `cargo run -p asac-server -- <nickname> <seed>`; note the printed `.onion`; from the second
  client open `http://<onion>/search?q=...`; confirm a rendezvous connects and the results page renders. Then
  repeat with `--features pow` and `ASAC_RECRAWL_SECS` set.
- **Depends on:** nothing new (code is done).
- **Status: DONE (observed end to end).** `asac-server` publishes a v3 onion, and a second arti client (a
  `beta` server crawling `alpha`'s `/search` over Tor) fetches the rendered results page — "crawled 1 page(s)"
  with the server serving cleanly. Getting there fixed three real bugs the automated test surfaced: (1)
  `asac-fetch` never enabled arti's `onion-service-client`, so it could not dial a `.onion` at all; (2) the
  crawler/fetcher swallowed transport errors (now logged, with the full anyhow cause); (3) an onion-service
  stream ends with a non-DONE (MISC) reason *after* delivering the body, and the fetcher was discarding the
  already-received response — it now keeps it. Tor Browser against the printed `.onion` is still the nicest
  manual confirmation, but the arti-to-arti path is verified.
- **Clears:** the "live serving" half of PLAN Phase 4 — turns `asac-server`/`asac-fetch` from "compiles +
  response-parsing tested" into "observed working end to end."

## 2. F5 — network-level Shadow simulation
- **Needs:** [Shadow](https://shadow.github.io) installed, plus a mix-transport stub (item 3) to measure the
  full path (the scheduler-level anonymity is already measured in-process — `asac_mix::timing_observer_accuracy`).
- **Built + measured in-repo:** `sim/shadow/` has the `asac-emit` + `asac-observe` binaries, the `analyze.py`
  adversary (with a two-sample KS timing-independence test), `mix-anonymity.yaml`, and `run_multitrial.sh`.
  **Multi-trial result (6 emitters, searcher rotated across all 6):** the timing adversary is correct on
  **1/6 trials = 0.167 = chance (1/N)**, and the KS test finds the searcher's send-gap distribution
  **indistinguishable from the cover clients at the 5% level in all 6 trials**. So a global observer of the
  (loopback) links gains no timing signal about who is searching.
- **Steps (remaining):** this is the *scheduler/loopback* measurement. For the **full-path** result, route the
  emitters through the Nym transport (item 3) instead of loopback UDP and re-run; and scale N well beyond 6 for
  a tighter accuracy bound. (The scheduler-level in-process check — `asac_mix::timing_observer_accuracy` — and
  this network-level run now agree.)
- **Depends on:** item 3 for the full path; the scheduler-level harness is done.
- **Clears:** the metadata-unobservability measurement — the evidence half of the flagship claim.

## 3. F4-live — mix transport (Nym backend)
- **Decision: made — ride Nym** (deployed Rust Sphinx mixnet), not our own mixes: we never roll crypto and
  Sphinx is per-hop public-key crypto, and a real anonymity set needs a crowd (FLAGSHIP-DESIGN.md §5/§10).
- **Done in-repo:** the `asac_mix::MixTransport` seam + fixed-size framing (tested), AND the Nym backend itself
  — `crates/asac-mix-nym` implements `MixTransport::send` via `nym-sdk` (`send_message`). It builds and its
  offline test passes on the **stable** toolchain; it is an **excluded** crate (own lockfile) and documents the
  four upstream nym packaging workarounds in its `Cargo.toml` (blake3 pin, rustc floor, git tag, vendored yanked
  `tokio_with_wasm`). See the filed/pending nym issue about the yanked dep.
- **Needs (external):** a reachable Nym gateway to run the live send against.
- **Steps (remaining):** wire the scheduler's send loop to a `NymTransport` (sleep the delay, then `send`); run
  the `#[ignore]`d `live_send` test against a gateway (`NYM_TEST_RECIPIENT`) to confirm packets traverse the
  mixnet; validate alongside Shadow (item 2).
- **Depends on:** `asac-mix` seam (done); the Nym network.
- **Clears:** the actual metadata-privacy transport (today only the local send schedule + framing exist).

## 4. F6 — external cryptographer review + published artifact
- **Needs:** an applied cryptographer (PLAN §7 lists this role), then a PETS/PoPETs submission.
- **Steps:** complete the written reduction (O1, O3) and discharge PIANO's remaining in-repo obligation (O4);
  the code-side leakage obligations **O2 (fixed-count fetches) and O6 (ChaCha20 CSPRNG) are already closed in
  code** (see [PIR-SECURITY.md](PIR-SECURITY.md) §5); engage a reviewer; incorporate findings; submit the
  measured write-up (Shadow results from item 2
  + the PIR cost numbers already measured). **No public privacy guarantee ships before this.**
- **Depends on:** PIR-SECURITY.md (drafted), items 2 and the O-obligations.
- **Clears:** the honesty-bar gate for claiming provable query privacy (FLAGSHIP-DESIGN.md §0/§8).

## 5. Content-safety partner + legal review (launch blockers)
- **Needs:** legal counsel in the operating jurisdiction, and an agreement with an industry known-illegal-content
  hash-matching partner.
- **Steps:** obtain legal advice before any public crawl (PLAN §4.3, §8); sign the partner agreement; implement
  `asac_safety::HashMatchBackend` against their API (the type seam already forces a backend to exist); stand up
  the manual abuse-report process on top of the `block_host` takedown hook that is already built.
- **Depends on:** nothing in code (the seam is ready).
- **Clears:** the Phase 4 launch gate — these are explicit launch *blockers*, not optional.

## 6. Potato Phase 2 — hybrid post-quantum handshake
- **Needs:** a cryptographer, a formal-methods tool (Tamarin), and engagement with the Tor/Arti community
  (proposal 355) — a private handshake fork would make ASAC a fingerprintable minority (PLAN §3.9).
- **Steps:** implement hybrid ntor-v3 + ML-KEM; multi-cell reassembly with memquota; formal model + 72h fuzzing
  + external review; prefer upstreaming to Arti over a fork.
- **Depends on:** upstream coordination.
- **Clears:** PLAN Phase 2 gate.

## 7. Potato Phase 3 — Swift / Fortress modes
- **Needs:** Arti-internal work (0.47's client config exposes no CGO/Conflux toggle, per the research log) and
  Shadow measurement of the location-inference advantage.
- **Steps:** upstream the needed toggles to Arti (or maintain a minimal fork); implement bounded latency-aware
  middle selection (Swift) and padding/cover traffic (Fortress); measure each mode's leak and cost in Shadow;
  ship Swift only if the §3.3 leak gate passes.
- **Depends on:** Arti upstream; a Shadow testbed.
- **Clears:** PLAN Phase 3 gate.

## 8. Potato Phase 5 — security audit + release engineering
- **Needs:** external auditors.
- **Steps:** freeze a release candidate; reproducible builds, signed releases, a vulnerability-disclosure
  policy; external audit of Potato and ASAC; fix all critical/high findings; closed beta measuring real-world
  latency.
- **Depends on:** everything above being stable.
- **Clears:** PLAN Phase 5 gate (ship readiness).

### Known dependency advisories (inherited from Arti)
`cargo audit` runs in CI. These advisories are in the **Arti/Tor dependency tree, not ASAC's own crates**, and
have no available fix; they are ignored in `.cargo/audit.toml` (CI still fails on anything new) and re-reviewed
on every Arti upgrade:
- **RUSTSEC-2023-0071** — `rsa` 0.9.x "Marvin" timing sidechannel, via `arti-client → tor-hscrypto →
  ssh-key-fork-arti → rsa`. Medium; relevant to raise with the Tor/crypto contacts.
- **RUSTSEC-2026-0387** — `crypto-bigint` 0.5.5 constant-time variability, same tree.
- **RUSTSEC-2025-0141** (`bincode`), **RUSTSEC-2024-0436** (`paste`) — unmaintained-crate warnings.

ASAC's own crates carry **no `unsafe`** (forbidden workspace-wide) and no untrusted-input panics.

## 9. Publish the repository — DONE
- **Done:** pushed to `github.com/Tarekswd/ASAC` (public), renamed from `potarek` to `asac`. CI is in place
  (`.github/workflows/ci.yml`): `cargo fmt --check`, `cargo clippy --workspace --all-targets` with
  `-D warnings`, and `cargo test --workspace` on Rust 1.92 for every push/PR.
- **Remaining (minor):** rename the local working folder to `asac` (cosmetic), and tag a release when ready.

---

### What this unblocks, shortest path
Item **1** (live validation) and item **9** (push + CI) need nothing but access and can happen immediately.
Item **5** (legal + partner) is the true launch blocker and is purely external. The flagship's credibility
runs through **3 → 2 → 4** (transport, then Shadow measurement, then cryptographer review); the code-side
obligations from PIR-SECURITY.md can be done in parallel in this repo whenever you want to prioritize them.

---

## Who to contact (people, groups, channels)

Real organizations and their **official public channels** (verified 2026-10-31 unless tagged otherwise). No
personal emails are invented; use the listed public channels and the project's own contact forms. Approach
openly — explain ASAC's goal and its honest limits, and share PLAN.md / PIR-SECURITY.md. Short, honest
cold-email templates for each group below are in [OUTREACH.md](OUTREACH.md).

### Cryptographer review of the PIR work (items 4 / F6; obligations O1, O3, O4, O5)
- **PETS / PoPETs** — the premier privacy-tech venue, open-access journal with four submission deadlines a
  year and an artifact-review track [verified: petsymposium.org, cfp26]. Submit the write-up there for formal
  peer review; use **HotPETs** for the early-stage idea [verified: cfp26]. Artifact questions:
  `artifact26@petsymposium.org` [verified: cfp26].
- **Applied-crypto / PIR academics** — PoPETs program-committee members working in this exact area are the
  natural reviewers/collaborators to approach via their university pages, e.g. **Dimitrios Papadopoulos**
  (HKUST) and **Melek Önen** (EURECOM) [verified: cfp27 PC list]. The **Tiptoe** authors at **MIT CSAIL**
  (private web search over PIR) are the closest prior-art group [verified: eprint 2023/1438, earlier].
- **Tor research community** — PETS infrastructure chairs include **Roger Dingledine** (Tor Project) and
  **Ian Goldberg** (U. Waterloo) [verified: cfp26]; the Tor research list / forum (below) reaches this crowd.

### Mixnet transport — Nym (item 3)
- **Nym** — deployed Rust Sphinx mixnet; engage via **github.com/nymtech** (the `nym-sdk` and `sphinx` repos)
  and their community channels linked there [verified: github.com/nymtech, earlier]. Start with an SDK-
  integration issue/discussion for `MixTransport`.

### Tor / Arti upstream (items 6, 7 — Potato Phases 2/3)
- **tor-dev mailing list** `tor-dev@lists.torproject.org` — where Tor **proposals** (incl. prop 355, the PQ
  handshake) are discussed [verified: github.com/torproject]. 
- **Tor Forum** (forum.torproject.org) [verified: blog.torproject.org] and **GitLab** at
  gitlab.torproject.org / gitlab.com/torproject [verified: gitlab.com/torproject].
- Upstream the CGO/Conflux toggles and the PQ handshake here rather than forking (PLAN §3.9).

### Content-safety hash-matching partner (item 5 — launch blocker)
- **NCMEC** (US) — CyberTipline and hash-sharing initiatives for platforms [verified: technologycoalition.org].
- **Microsoft PhotoDNA** — perceptual hashing offered to qualified organizations [verified: scribd/tech post;
  microsoft.com/photodna].
- **Thorn** — maintains 57M+ known-CSAM hashes with NCMEC updates [verified: thorn.org].
- **IWF** (UK) — image/video hash feeds to members [verified: thehive.ai].
- **Tech Coalition / Project Lantern** — cross-platform signal sharing among members [verified:
  technologycoalition.org].
- **Hive AI** — commercial CSAM-detection API bundling IWF hashes + classifiers, if a turnkey integration is
  preferred [verified: thehive.ai]. Open perceptual-hash algorithms: **PDQ**, **pHash** [verified:
  globalchildexploitationpolicy.org].
- These wire into `asac_safety::HashMatchBackend`. Access requires eligibility/agreements — start the
  conversation early; it gates launch.

### Security audit (item 8 — Phase 5)
- **Radically Open Security (ROS)** — non-profit, open-source-principled; **did the Tor Project's 2023 code
  audit** [verified: blog.torproject.org].
- **Cure53** — infrastructure/crypto audits since 2007; public contact on cure53.de [verified: cure53.de].

### Funding (optional, to pay for audits/partners/time)
- **NLnet / NGI Zero** — grants for open, privacy-friendly internet tech (NGI Zero Commons Fund, recurring open
  calls; historically the NGI0 PET fund) [verified: nlnet.nl, ngi-0.eu]. The closest fit for ASAC.
- **Open Technology Fund — Internet Freedom Fund** — has funded Tor and Signal [verified: opentech.fund,
  Wikipedia]. **Caveat:** OTF's US government funding was disrupted by a March 2025 executive order affecting
  USAGM, so its status may be uncertain — check before relying on it [verified: en.wikipedia.org/Open_Technology_Fund].

### Legal review (item 5 — launch blocker)
- Engage **digital-rights / internet-law counsel in your operating jurisdiction** before any public crawl; the
  **Electronic Frontier Foundation (EFF)** is a well-known digital-rights organization to look to for pointers
  {unverified: not checked this session — confirm current intake/scope}. This needs a real lawyer, not a
  reference list.
