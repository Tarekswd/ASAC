//! Signed-pseudonym post board for ASAC (ROADMAP Phase 4): let people publish facts/opinions as
//! ed25519-signed posts, hold them in a pre-moderation queue, and once an operator approves them, serve
//! them as plain crawlable HTML so asac-server's crawler indexes them -> searchable via the private search.
//!
//! Identity = the ed25519 **public key**. `handle` is a self-asserted display label; the signature proves a
//! post's content was not altered after signing by that key. It does NOT stop two different keys from
//! claiming the same handle, so the UI shows a short key fingerprint next to the handle (see [`Post::fp`]).
//! shortcut: identity is first-come-anonymous (no handle registry); add a handle->key registry if squatting
//! becomes a problem.

use asac_safety::{ContentFilter, HashMatchBackend, Verdict};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// One board post. `pubkey`/`sig` are lowercase hex (32 / 64 bytes); `time` is unix seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Post {
    pub handle: String,
    pub pubkey: String,
    pub time: u64,
    pub title: String,
    pub body: String,
    pub sig: String,
    /// Proof-of-work nonce ([`POW_BITS`]): makes each submission cost the poster ~2^POW_BITS hashes (about a
    /// second) and the board one, with no identity, account or token. Not covered by the signature.
    #[serde(default)]
    pub pow: u64,
}

/// Leading zero bits a submission's proof-of-work hash must have (~1M hashes at 20). Flooding the queue costs
/// real compute per post, alongside the onion front's global rate limit and the queue cap.
pub const POW_BITS: u32 = if cfg!(test) { 8 } else { 20 };

fn pow_hash(sig: &str, nonce: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"asac-board-pow-v1");
    h.update(sig.as_bytes());
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

fn leading_zero_bits(h: &[u8; 32]) -> u32 {
    u128::from_be_bytes(h[..16].try_into().unwrap()).leading_zeros()
}

/// The exact bytes a signature covers: every field but the signature, newline-joined. Changing any of them
/// invalidates the signature.
fn signed_message(handle: &str, pubkey: &str, time: u64, title: &str, body: &str) -> Vec<u8> {
    format!("{handle}\n{pubkey}\n{time}\n{title}\n{body}").into_bytes()
}

impl Post {
    /// A stable id for this post: hex of the signature's first 16 bytes (the sig is unique per post).
    pub fn id(&self) -> String {
        self.sig.chars().take(32).collect()
    }

    /// Short public-key fingerprint to show beside the handle, so distinct keys using the same handle are
    /// visibly different.
    pub fn fp(&self) -> String {
        self.pubkey.chars().take(8).collect()
    }

    /// True iff the proof-of-work nonce is valid for this post's signature.
    pub fn pow_ok(&self) -> bool {
        leading_zero_bits(&pow_hash(&self.sig, self.pow)) >= POW_BITS
    }

    /// True iff `sig` is a valid ed25519 signature by `pubkey` over this post's content. Any tamper fails.
    /// `handle` and `title` must be one line: the signed bytes join fields with newlines, so a newline in them
    /// would let anyone move the title/body boundary of a signed post and keep the signature valid.
    pub fn verify(&self) -> bool {
        if [&self.handle, &self.title].iter().any(|f| f.contains(['\n', '\r'])) {
            return false;
        }
        let (Some(pk), Some(sg)) = (from_hex(&self.pubkey), from_hex(&self.sig)) else {
            return false;
        };
        let (Ok(pk), Ok(sg)) = (<[u8; 32]>::try_from(pk.as_slice()), <[u8; 64]>::try_from(sg.as_slice()))
        else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk) else { return false };
        let msg = signed_message(&self.handle, &self.pubkey, self.time, &self.title, &self.body);
        vk.verify(&msg, &Signature::from_bytes(&sg)).is_ok()
    }
}

/// Make a post signed by `sk`. `pubkey` is derived from `sk`, so [`Post::verify`] will pass.
pub fn sign(sk: &SigningKey, handle: &str, time: u64, title: &str, body: &str) -> Post {
    let pubkey = to_hex(sk.verifying_key().as_bytes());
    let msg = signed_message(handle, &pubkey, time, title, body);
    let sig = to_hex(&sk.sign(&msg).to_bytes());
    let pow = (0u64..).find(|&n| leading_zero_bits(&pow_hash(&sig, n)) >= POW_BITS).unwrap();
    Post {
        handle: handle.to_string(),
        pubkey,
        time,
        title: title.to_string(),
        body: body.to_string(),
        sig,
        pow,
    }
}

/// Generate a new identity: returns (signing-key hex [keep secret], verifying-key hex).
pub fn new_keypair() -> (String, String) {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("OS RNG");
    let sk = SigningKey::from_bytes(&seed);
    (to_hex(&seed), to_hex(sk.verifying_key().as_bytes()))
}

/// Parse a signing key from the hex that [`new_keypair`] printed.
pub fn signing_key_from_hex(hex: &str) -> Option<SigningKey> {
    let b = from_hex(hex)?;
    <[u8; 32]>::try_from(b.as_slice()).ok().map(|s| SigningKey::from_bytes(&s))
}

/// No partner media-hash backend: the board is text-only, so asac-safety's CSAM/perceptual-hash (media)
/// layer does not apply (see its scope note). The keyword / host / exact-hash local blocklists still gate
/// every post. shortcut: no media backend, since posts carry no media; wire one if attachments are added.
pub struct TextOnly;
impl HashMatchBackend for TextOnly {
    fn is_known_illegal(&self, _h: &[u8; 32]) -> bool {
        false
    }
}

/// Build a text-only content filter whose keyword blocklist is the newline-separated `terms` (blanks skipped).
pub fn text_filter(terms: &str) -> ContentFilter<TextOnly> {
    terms.lines().map(str::trim).filter(|t| !t.is_empty()).fold(ContentFilter::new(TextOnly), |f, t| f.block_term(t))
}

/// Second gate before the queue: run a post through the content-safety filter (fail-closed). `Block(reason)`
/// means refuse; `Allow` means it may be queued for moderation.
pub fn screen<B: HashMatchBackend>(filter: &ContentFilter<B>, post: &Post) -> Verdict {
    filter.check("board://post", post.body.as_bytes(), &format!("{}\n{}", post.title, post.body))
}

/// Most posts waiting for moderation; past it, submissions are refused until the operator approves some (anyone
/// can submit over Tor, so without a cap the queue could fill the disk: 2000 x 32 KiB = 64 MiB at most).
pub const MAX_PENDING_POSTS: usize = 2000;

/// Append-only file store: a pending queue and a published list, one JSON post per line (JSONL).
pub struct Store {
    pending: PathBuf,
    published: PathBuf,
}

impl Store {
    /// Open (creating `dir` if needed) the pending/published JSONL files under `dir`.
    pub fn open(dir: impl AsRef<Path>) -> std::io::Result<Store> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        Ok(Store {
            pending: dir.join("pending.jsonl"),
            published: dir.join("published.jsonl"),
        })
    }

    /// Verify a submitted post and, if valid, append it to the pending queue. Returns its id, or an error
    /// string on a bad signature / malformed post. Untrusted input: rejected before it is stored.
    pub fn submit(&self, post: &Post) -> Result<String, String> {
        if !post.verify() {
            return Err("invalid signature".into());
        }
        if !post.pow_ok() {
            return Err("missing or invalid proof of work (use `asac-board sign`)".into());
        }
        if post.title.is_empty() || post.body.is_empty() {
            return Err("empty title or body".into());
        }
        if self.pending().len() >= MAX_PENDING_POSTS {
            return Err("the moderation queue is full; try again later".into());
        }
        append_line(&self.pending, post).map_err(|e| e.to_string())?;
        Ok(post.id())
    }

    /// Posts waiting for moderation: the queue minus those already published. The queue file is append-only
    /// (never rewritten), so a post submitted while the operator approves another can never be lost.
    pub fn pending(&self) -> Vec<Post> {
        let published: std::collections::HashSet<String> = self.published().iter().map(Post::id).collect();
        read_jsonl(&self.pending).into_iter().filter(|p| !published.contains(&p.id())).collect()
    }

    pub fn published(&self) -> Vec<Post> {
        read_jsonl(&self.published)
    }

    /// Move the pending post with this id to the published list. Returns true if one was moved.
    pub fn approve(&self, id: &str) -> std::io::Result<bool> {
        let all = self.pending();
        let Some(post) = all.iter().find(|p| p.id() == id) else {
            return Ok(false);
        };
        append_line(&self.published, post)?; // that alone takes it out of pending()
        Ok(true)
    }
}

fn append_line(path: &Path, post: &Post) -> std::io::Result<()> {
    use std::io::Write;
    let line = serde_json::to_string(post).map_err(std::io::Error::other)? + "\n";
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())
}

fn read_jsonl(path: &Path) -> Vec<Post> {
    let Ok(text) = fs::read_to_string(path) else { return Vec::new() };
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// Render published posts as a self-contained, crawlable HTML page (what asac-server's crawler indexes).
pub fn render_html(posts: &[Post]) -> String {
    let mut s = String::from(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>ASAC board</title></head><body><h1>ASAC board</h1>",
    );
    if posts.is_empty() {
        s.push_str("<p>No posts yet.</p>");
    }
    for p in posts {
        s.push_str(&format!(
            "<article><h2>{}</h2><p class=\"by\">by {} ({}) at {}</p><p>{}</p></article>",
            esc(&p.title),
            esc(&p.handle),
            esc(&p.fp()),
            p.time,
            esc(&p.body),
        ));
    }
    s.push_str("</body></html>");
    s
}

/// Minimal HTML entity escape for untrusted post text.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn to_hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut a, x| {
        let _ = write!(a, "{x:02x}");
        a
    })
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kp() -> SigningKey {
        signing_key_from_hex(&new_keypair().0).unwrap()
    }

    #[test]
    fn sign_then_verify_roundtrips() {
        let p = sign(&kp(), "alice", 100, "Graft at city hall", "Invoices don't add up.");
        assert!(p.verify());
    }

    #[test]
    fn tampered_post_fails_verify() {
        let mut p = sign(&kp(), "alice", 100, "title", "body");
        p.body.push_str(" EDITED");
        assert!(!p.verify(), "editing content after signing must invalidate the signature");
    }

    #[test]
    fn hex_roundtrips() {
        assert_eq!(from_hex(&to_hex(&[0, 255, 16, 1])), Some(vec![0, 255, 16, 1]));
        assert_eq!(from_hex("zz"), None);
        assert_eq!(from_hex("abc"), None); // odd length
    }

    #[test]
    fn submit_rejects_bad_signature_and_approve_moves_to_published() {
        let dir = std::env::temp_dir().join(format!("asac-board-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();

        let mut forged = sign(&kp(), "eve", 1, "t", "b");
        forged.body = "swapped".into(); // breaks the signature
        assert!(store.submit(&forged).is_err());
        assert_eq!(store.pending().len(), 0);

        let good = sign(&kp(), "bob", 2, "real", "content");
        let id = store.submit(&good).unwrap();
        assert_eq!(store.pending().len(), 1);
        assert_eq!(store.published().len(), 0);

        assert!(store.approve(&id).unwrap());
        assert_eq!(store.pending().len(), 0);
        assert_eq!(store.published(), vec![good]);
        assert!(!store.approve(&id).unwrap(), "already-approved id moves nothing");

        // A post submitted while another is approved survives (the queue is never rewritten).
        let a = sign(&kp(), "bob", 3, "first", "x");
        let b = sign(&kp(), "bob", 4, "second", "y");
        let ida = store.submit(&a).unwrap();
        store.submit(&b).unwrap();
        assert!(store.approve(&ida).unwrap());
        assert_eq!(store.pending(), vec![b.clone()]);

        // A full queue refuses new posts instead of growing without limit.
        let line = serde_json::to_string(&b).unwrap() + "\n";
        fs::write(&store.pending, line.repeat(MAX_PENDING_POSTS)).unwrap();
        assert!(store.submit(&sign(&kp(), "bob", 5, "more", "text")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_post_without_proof_of_work_is_refused() {
        let dir = std::env::temp_dir().join(format!("asac-board-pow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        let good = sign(&kp(), "bob", 9, "t", "b");
        assert!(good.pow_ok());
        let bad_nonce = (0u64..).find(|&n| !Post { pow: n, ..good.clone() }.pow_ok()).unwrap();
        assert!(store.submit(&Post { pow: bad_nonce, ..good.clone() }).is_err());
        assert!(store.submit(&good).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn title_body_boundary_cannot_be_moved() {
        let p = sign(&kp(), "bob", 1, "A", "B\nC");
        assert!(p.verify());
        let moved = Post { title: "A\nB".into(), body: "C".into(), ..p.clone() };
        assert!(!moved.verify(), "same signed bytes, different post");
        let handle = Post { handle: "bob\nx".into(), ..p };
        assert!(!handle.verify());
    }

    #[test]
    fn screen_blocks_listed_term_and_allows_clean() {
        let f = text_filter("ssn\n\ncredit-card\n");
        let bad = sign(&kp(), "x", 1, "leak", "here is an SSN dump");
        assert!(matches!(screen(&f, &bad), Verdict::Block(_)), "listed term must be refused");
        let ok = sign(&kp(), "x", 2, "report", "ordinary accountability text");
        assert_eq!(screen(&f, &ok), Verdict::Allow);
    }

    #[test]
    fn render_escapes_untrusted_text() {
        let mut p = sign(&kp(), "x", 1, "<script>", "a & b");
        p = Post { title: "<script>".into(), ..p };
        let html = render_html(&[p]);
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
    }
}
