# Vendored crates

- `saturating-time-0.5.0`: crates.io 0.5.0 plus two fixes for a Windows hang (Arti bootstrap stuck at 15% with one
  CPU core busy, Arti issues #2678 and #2726): `saturating_add`/`saturating_sub` use `unwrap_or_else` so the
  platform-limit search only runs on overflow, and `find_limit` stops when a step below the clock's resolution
  (100 ns on Windows) leaves the time unchanged. Patched in via `[patch.crates-io]` in the workspace Cargo.toml.
  Drop this once a fixed saturating-time release is in the Arti tree.
