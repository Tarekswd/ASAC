# ASAC privacy policy: what each component records

> Audited against the code on 2026-12-13. The privacy goals (P1-P5), threat model and open work are in
> [STATUS.md](STATUS.md). Every claim below points at the code that makes it true; if the code changes, this
> file must change with it.

## The policy in one paragraph

**ASAC writes down nothing about what anyone searched.** No search term, request path, request body, result,
client address or per-user identifier is logged or stored by any ASAC server. The only things written to disk
are the crawled public index and, on the board, the posts people submit for publication. Servers print
operational lines to their console (startup, crawl progress, shutdown) and one fixed, content-free line when a
request fails, times out or is shed under load.

## Two search modes, two different guarantees

| Mode | Route | What the server sees | Guarantee |
| --- | --- | --- | --- |
| **Keyword PIR** (web client) | `/kw/answer`, `/answer` | Fixed-size index batches; not which term or document | **By construction** (PIANO PIR), prototype, not yet externally reviewed (STATUS P1) |
| **Plain HTML search** | `/?q=...` | The query text, in memory, while it builds the page | **By policy only**: the query is not logged or stored (see below), but the server process does see it |

Use the keyword-PIR client when the server must not learn the query.

## Server side, per component

- **`asac-server`** (onion search service, [main.rs](../crates/asac-server/src/main.rs)): keeps no query.
  Search errors are replaced by the fixed text `search failed` before anything is printed (line 350). On a
  failed, timed-out or shed request it prints one line: `request failed: <I/O error>`, `request timed out`,
  `accept failed: <error>` or `at capacity ... shedding a request` (lines 293, 304-310). These carry no path,
  query, body or address. If the operator runs it under a service manager, that manager may add a timestamp to
  each such line, so the operator can see *when* requests failed, never *what* they asked.
- **`asac-pir-httpd`** (local PIR server): prints one startup line and nothing per request
  ([main.rs](../crates/asac-pir-httpd/src/main.rs) line 171).
- **`asac-onion-front`** (onion reverse proxy): forwards bytes without parsing them. It prints one content-free
  line per shed or failed connection (rate limit, capacity, `proxy: <I/O error>`, timeout;
  [main.rs](../crates/asac-onion-front/src/main.rs) lines 138-150). Its rate limit is a single global
  counter: it holds no per-client state.
- **`asac-mix-nym` search service**: answers each packet over a single-use anonymous reply (SURB) and prints
  nothing per packet; it keeps only aggregate counters (real / cover / received / replied) in memory
  ([search.rs](../crates/asac-mix-nym/src/search.rs)). Test-only today (STATUS P4).
- **`asac-site`, `asac-frontend`, `asac-index`**: no logging and no writes of query data. `asac-index`
  persists only crawled documents; an unparseable query returns empty results rather than an error.
- **No component sees a client IP address.** Onion services receive no client address, and the board and the
  local servers bind to `127.0.0.1` behind the onion front.

## The board stores posts, by design

`asac-board` ([lib.rs](../crates/asac-board/src/lib.rs), [main.rs](../crates/asac-board/src/main.rs)) is a
publishing tool, so it does store data. Exactly what:

- Each accepted post is stored as signed: **handle, public key, `time`, title, body, signature** (lib.rs lines
  19-25). Nothing else: no address, no request headers, no server-side timestamp.
- `time` is chosen and signed by the author and is shown publicly. Authors who do not want to reveal when they
  wrote a post should put a coarse value in it.
- Posts wait in a pending queue on disk until the operator approves them; approved posts are public. **There is
  no reject command yet**, so a post that is never approved stays in the pending file until the operator
  deletes it by hand. Posts blocked by the content filter are not stored.
- Handles are not unique; the public-key fingerprint is the real identity (STATUS item 7).

## Client side: the user's own device

- **The web client caches secret PIR hints in the browser (IndexedDB),** keyed by server address, so it does not
  re-download the tables on every visit. That state records which hints were used and how they were refreshed,
  so **someone who gets the browser profile may be able to infer past searches** and which ASAC server was used.
  The page has a **Forget this device** button that deletes the cache; a browser that clears site data on close
  (for example Tor Browser) also removes it.
- `asac-tor-bridge` runs on the user's machine and prints connection errors to the user's own terminal only.
- `asac-demo` is a developer CLI that prints the query it was given to its own terminal; it is not a service.

## Limits

- **This is a property of the published code, not a promise about any deployment.** An operator who patches in
  logging, or runs a modified build, breaks it. The PIR mode is the answer to that: it removes the query from
  the server's view instead of asking the operator not to look.
- **Timing and volume are not hidden in the product yet.** A network observer can see *that* and *when* a user
  talks to ASAC; the Nym cover-traffic layer that hides this works in a live test but is not shipped (STATUS P4).
- **PIR is a prototype.** Two leaks (O7, O8) were found and fixed in our own review; an external cryptographic
  review is still pending ([PIR-SECURITY.md](PIR-SECURITY.md)).
