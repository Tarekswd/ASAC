//! Wire format for the split PIR path, shared by the server endpoints (asac-pir-httpd, asac-server) and the
//! client (asac-web). Little-endian u32 framing:
//!   records = [n:u32][ (len:u32)(bytes) * n ]
//!   indices = [k:u32][ idx:u32 * k ]
//!   answer  = raw bytes (one record width)
//!
//! [`decode_indices`] is the server-side trust boundary: the index batch is UNTRUSTED, and
//! `single_server::Server::answer` indexes rows directly (an out-of-range index panics), so every index is
//! bounds-checked (< n) and the batch size is capped here before the server ever calls `answer`.

/// Cap on indices per query (a real PIANO query sends ~sqrt(n); this bounds a malicious batch).
pub const MAX_INDICES: usize = 1 << 16;

/// Short digest of one record padded with zeros to the table's `width` (exactly what a PIR answer recovers).
/// A client that downloaded the table keeps one per record and checks every recovered record against it, so a
/// server cannot return a wrong record unnoticed (selective-failure / integrity), and nothing extra crosses the
/// network: the digests come from the same public download.
pub fn record_digest(record: &[u8], width: usize) -> [u8; 8] {
    let mut h = blake3::Hasher::new();
    h.update(&record[..record.len().min(width)]);
    h.update(&vec![0u8; width.saturating_sub(record.len())]);
    h.finalize().as_bytes()[..8].try_into().unwrap()
}

/// Encode a two-server selection vector (`two_server::make_queries`) as `[n:u32][bits, LSB first, ceil(n/8) bytes]`.
pub fn encode_select(bits: &[bool]) -> Vec<u8> {
    let mut out = (bits.len() as u32).to_le_bytes().to_vec();
    out.extend(bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |b, (k, &on)| b | (u8::from(on) << k))));
    out
}

/// Decode and VALIDATE a selection vector for a table of `n` rows (untrusted: exact length, unused bits zero).
pub fn decode_select(buf: &[u8], n: usize) -> Result<Vec<bool>, &'static str> {
    let k = u32::from_le_bytes(buf.get(..4).ok_or("short")?.try_into().unwrap()) as usize;
    if k != n || buf.len() != 4 + n.div_ceil(8) {
        return Err("length");
    }
    let bits: Vec<bool> = (0..n.div_ceil(8) * 8).map(|i| buf[4 + i / 8] >> (i % 8) & 1 == 1).collect();
    if bits[n..].iter().any(|&b| b) {
        return Err("padding");
    }
    Ok(bits[..n].to_vec())
}

/// Encode a record set as `[n][ (len)(bytes) * n ]`.
pub fn encode_records(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for r in records {
        out.extend_from_slice(&(r.len() as u32).to_le_bytes());
        out.extend_from_slice(r);
    }
    out
}

/// Decode a record set encoded by [`encode_records`]. `None` if the buffer is truncated or inconsistent.
pub fn decode_records(buf: &[u8]) -> Option<Vec<Vec<u8>>> {
    if buf.len() < 4 {
        return None;
    }
    let n = u32::from_le_bytes(buf[0..4].try_into().ok()?) as usize;
    let mut off = 4;
    // The count is untrusted: every record takes at least 4 bytes, so never reserve more than the buffer can hold.
    let mut out = Vec::with_capacity(n.min((buf.len() - 4) / 4));
    for _ in 0..n {
        if off + 4 > buf.len() {
            return None;
        }
        let len = u32::from_le_bytes(buf[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + len > buf.len() {
            return None;
        }
        out.push(buf[off..off + len].to_vec());
        off += len;
    }
    Some(out)
}

/// Encode an index batch as `[k][ idx * k ]`.
pub fn encode_indices(idx: &[usize]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + idx.len() * 4);
    out.extend_from_slice(&(idx.len() as u32).to_le_bytes());
    for &i in idx {
        out.extend_from_slice(&(i as u32).to_le_bytes());
    }
    out
}

/// Decode and VALIDATE an index batch against a database of `n` records. Rejects a truncated buffer, an empty
/// or over-cap batch, and any index `>= n` (which would panic `Server::answer`). The `Err` is a short reason.
pub fn decode_indices(buf: &[u8], n: usize) -> Result<Vec<usize>, &'static str> {
    if buf.len() < 4 {
        return Err("short");
    }
    let k = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if k == 0 || k > MAX_INDICES {
        return Err("count");
    }
    if buf.len() != 4 + k * 4 {
        return Err("length");
    }
    let mut idx = Vec::with_capacity(k);
    for c in 0..k {
        let p = 4 + c * 4;
        let v = u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]) as usize;
        if v >= n {
            return Err("range"); // would index out of bounds in Server::answer
        }
        idx.push(v);
    }
    Ok(idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A forged count must be rejected, not turned into a huge allocation (4 junk bytes once asked for 43 GB).
    #[test]
    fn forged_record_count_is_rejected_cheaply() {
        assert_eq!(decode_records(b"junk"), None);
        assert_eq!(decode_records(&u32::MAX.to_le_bytes()), None);
        let ok = encode_records(&[b"a".to_vec(), Vec::new()]);
        assert_eq!(decode_records(&ok), Some(vec![b"a".to_vec(), Vec::new()]));
    }

    #[test]
    fn records_roundtrip() {
        let recs = vec![b"ab".to_vec(), Vec::new(), b"xyz!".to_vec()];
        assert_eq!(decode_records(&encode_records(&recs)), Some(recs));
        assert_eq!(decode_records(&[1, 0, 0]), None); // truncated header
        assert_eq!(decode_records(&[1, 0, 0, 0, 9, 0, 0, 0]), None); // claims a 9-byte record that isn't there
    }

    #[test]
    fn indices_roundtrip_and_validate() {
        assert_eq!(encode_indices(&[3, 9]), vec![2, 0, 0, 0, 3, 0, 0, 0, 9, 0, 0, 0]);
        assert_eq!(decode_indices(&encode_indices(&[3, 9]), 16), Ok(vec![3, 9]));
        // out of range (16 >= n=16)
        assert_eq!(decode_indices(&encode_indices(&[16]), 16), Err("range"));
        // empty batch / truncated / wrong length
        assert_eq!(decode_indices(&0u32.to_le_bytes(), 16), Err("count"));
        assert_eq!(decode_indices(&[1, 2], 16), Err("short"));
        assert_eq!(decode_indices(&2u32.to_le_bytes(), 16), Err("length"));
    }
}
