# asac-web - browser (wasm32) client for ASAC

Compiles ASAC's **client-side** logic to WebAssembly so a browser can drive the private-search path
(ROADMAP.md Phase 4). It reuses only the lightweight, dependency-light crates:

- `asac-pir` - PIR query/retrieval (so the server never learns the index)
- `asac-decoy` - decoy queries (client-side cover)
- `asac-mix` - Loopix-style Poisson cover-traffic delays

The search **index (tantivy) stays server-side** and is deliberately not a dependency here. Seeds come from
the browser (`crypto.getRandomValues`) and timing from `setTimeout`, so this crate needs no OS entropy or
timers of its own.

**Status:** the three bindings (`pir_fetch`, `decoy_query`, `cover_delay_secs`) compile to
`wasm32-unknown-unknown` and are **runtime-verified** executing in a JS engine (via a `--target nodejs`
build: `pir_fetch` privately returns the requested record, decoy and cover-delay return correctly;
see `www/selftest.html` for the same check in a browser). The browser<->onion-service **transport is not wired
yet** - that is the open problem (start with a localhost bridge to Tor; Nym browser SDK or a WebSocket->Tor
bridge later). The PIR demo in `www/index.html` runs client+server in-page to show the math works in wasm.

## Build

Standalone crate (own workspace/lockfile), excluded from the main workspace and its stable/1.92 CI.

```sh
# one-time: a rustup toolchain with the wasm target. On Windows, use the GNU host toolchain -
# the MSVC one fails here because there is no MSVC linker (see note below).
rustup target add wasm32-unknown-unknown

# compile-check (produces target/wasm32-unknown-unknown/debug/asac_web.wasm):
cargo build --target wasm32-unknown-unknown

# emit JS glue + optimized wasm into pkg/ for the page:
cargo install wasm-pack          # one-time
wasm-pack build --target web     # writes pkg/asac_web.js + asac_web_bg.wasm

# serve the demo (pkg/ must sit next to index.html, so serve from the crate dir):
python3 -m http.server 8000      # then open http://localhost:8000/www/
```

### Windows note (verified 2026-12-02)
This repo's box has a Rust **MSVC** toolchain but **no MSVC `link.exe`**, so host build scripts (blake3,
zerocopy) fail to link. Fix: build with the **GNU** host toolchain, which uses the mingw linker:

```sh
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup target add wasm32-unknown-unknown --toolchain stable-x86_64-pc-windows-gnu
cargo +stable-x86_64-pc-windows-gnu build --target wasm32-unknown-unknown
```

On Linux/macOS with a normal toolchain, the plain `cargo build --target wasm32-unknown-unknown` works.

## Real split (done)
`PirSession` runs the genuine client/server split against the [`asac-pir-httpd`](../asac-pir-httpd) endpoint:
`new(records, seed)` downloads `/records` once and preprocesses the PIANO hints; `begin(i)` returns the index
batch to POST to `/answer`; `finish(answer)` recovers the record. Only the index batch leaves the client.
Verified end to end in a JS engine against the live server (record index 2 recovered correctly). `www/index.html`
drives the same flow in a browser.

## Next steps
1. `wasm-pack build --target web` and confirm `www/index.html` runs the split in a real browser.
2. Wire the transport: today it is a plain localhost endpoint; next a Tor bridge (browser -> localhost -> Tor
   -> onion `asac-server`), then the Nym browser SDK or a WebSocket->Tor bridge.
3. Serve the real crawled index from the endpoint instead of the fixed demo corpus, and move the routes onto
   the onion service.
