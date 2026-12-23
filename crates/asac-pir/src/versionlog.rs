//! A signed, append-only log of corpus versions: the split-view defence (Certificate-Transparency style).
//!
//! The corpus version tags everything a client downloads. An operator who served one user a slightly different
//! table would give that user a unique version, which links all of their searches together even over Nym or
//! Tor. To make that detectable, the server appends every version it serves to a hash chain and signs each
//! entry with a long-lived key. A client checks that the version it is served is the newest entry of a valid
//! chain under the key it saw first (trust on first use), and that the chain still contains the head it saw
//! last time (no rewritten history). Two users, or an auditor, who compare heads see any fork.
//!
//! Line format (one entry per line, all hex lowercase):
//!   `<seq> <version> <unix time> <prev hash> <entry hash> <signature>`
//! `entry hash = BLAKE3("asac-version-log-v1" | seq | time | prev | version)`, `signature = ed25519(entry hash)`.
//!
//! shortcut: detection only, and only for users who compare heads (the page shows its head; `verify` checks
//! the chain). There is no gossip network; publish the head somewhere public to make forks visible to everyone.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// One verified log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub version: String,
    pub time: u64,
    pub hash: [u8; 32],
}

fn entry_hash(seq: u64, time: u64, prev: &[u8; 32], version: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"asac-version-log-v1");
    h.update(&seq.to_le_bytes());
    h.update(&time.to_le_bytes());
    h.update(prev);
    h.update(version.as_bytes());
    *h.finalize().as_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The public key, as served at `/log/key` (64 hex chars).
pub fn key_hex(key: &SigningKey) -> String {
    hex(key.verifying_key().as_bytes())
}

/// The line to append to `log` so that `version` becomes its newest entry, or `None` if it already is (or `log`
/// does not verify under `key`, in which case nothing should be appended).
pub fn next_line(log: &str, version: &str, time: u64, key: &SigningKey) -> Option<String> {
    let entries = verify(log, key.verifying_key().as_bytes()).ok()?;
    if entries.last().is_some_and(|e| e.version == version) {
        return None;
    }
    let seq = entries.len() as u64;
    let prev = entries.last().map_or([0u8; 32], |e| e.hash);
    let hash = entry_hash(seq, time, &prev, version);
    let sig = key.sign(&hash);
    Some(format!("{seq} {version} {time} {} {} {}\n", hex(&prev), hex(&hash), hex(&sig.to_bytes())))
}

/// Check a whole log under `key`: sequence numbers count up from 0, each entry links to the one before, every
/// hash is recomputed and every signature verified. Returns the entries, oldest first.
pub fn verify(log: &str, key: &[u8; 32]) -> Result<Vec<Entry>, String> {
    let vk = VerifyingKey::from_bytes(key).map_err(|_| "bad log key".to_string())?;
    let mut out: Vec<Entry> = Vec::new();
    for (i, line) in log.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        let bad = || format!("log entry {i} is malformed or does not verify");
        let f: Vec<&str> = line.split(' ').collect();
        let [seq, version, time, prev, hash, sig] = f[..] else { return Err(bad()) };
        let (seq, time): (u64, u64) = (seq.parse().map_err(|_| bad())?, time.parse().map_err(|_| bad())?);
        let (prev, hash, sig) = (unhex::<32>(prev).ok_or_else(bad)?, unhex::<32>(hash).ok_or_else(bad)?, unhex::<64>(sig).ok_or_else(bad)?);
        let want_prev = out.last().map_or([0u8; 32], |e| e.hash);
        if seq != i as u64 || prev != want_prev || hash != entry_hash(seq, time, &prev, version) {
            return Err(bad());
        }
        vk.verify(&hash, &Signature::from_bytes(&sig)).map_err(|_| bad())?;
        out.push(Entry { seq, version: version.to_string(), time, hash });
    }
    Ok(out)
}

/// A client's check of what it is being served. `key`: the log key it trusts (seen first). `version`: the corpus
/// version it was served. `known_head`: `"<seq>:<hash hex>"` it saw last time, or empty. On success returns the
/// new head to remember; on failure a reason a user can act on.
pub fn check(log: &str, key: &[u8; 32], version: &str, known_head: &str) -> Result<String, String> {
    let entries = verify(log, key)?;
    let last = entries.last().ok_or("the version log is empty")?;
    if last.version != version {
        return Err("the served version is not the newest entry of the server's signed log".to_string());
    }
    if let Some((seq, h)) = known_head.split_once(':') {
        let seq: usize = seq.parse().map_err(|_| "bad saved head".to_string())?;
        match entries.get(seq) {
            Some(e) if hex(&e.hash) == h => {}
            _ => return Err("the server's version history changed since your last visit (a fork)".to_string()),
        }
    }
    Ok(format!("{}:{}", last.seq, hex(&last.hash)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn a_chain_grows_verifies_and_detects_forks() {
        let k = key();
        let pk = *k.verifying_key().as_bytes();
        let mut log = String::new();
        log += &next_line(&log, "aaaa", 1, &k).unwrap();
        assert!(next_line(&log, "aaaa", 2, &k).is_none(), "same version: nothing appended");
        log += &next_line(&log, "bbbb", 3, &k).unwrap();
        assert_eq!(verify(&log, &pk).unwrap().len(), 2);

        let head = check(&log, &pk, "bbbb", "").unwrap();
        assert!(check(&log, &pk, "aaaa", "").is_err(), "an old version is not what the log says is current");

        // The server rewrites history (a fork): a client that remembered the old head notices.
        let mut forked = String::new();
        forked += &next_line(&forked, "zzzz", 1, &k).unwrap();
        forked += &next_line(&forked, "bbbb", 3, &k).unwrap();
        assert!(check(&forked, &pk, "bbbb", &head).is_err());
        let mut longer = log.clone();
        longer += &next_line(&longer, "cccc", 4, &k).unwrap();
        assert!(check(&longer, &pk, "cccc", &head).is_ok(), "appending is fine");

        // Tampering and a foreign key are refused.
        assert!(verify(&log.replace("bbbb", "bbbc"), &pk).is_err());
        assert!(verify(&log, SigningKey::from_bytes(&[8u8; 32]).verifying_key().as_bytes()).is_err());
    }
}
