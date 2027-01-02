use std::fmt;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use zeroize::{Zeroize, Zeroizing};

pub const REDACTED_BYTES: &[u8] = b"[REDACTED]";

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Percent-encodes bytes matching RFC 3986 unreserved characters using uppercase or lowercase hex.
pub fn url_encode_secret(secret: &str, uppercase_hex: bool) -> Zeroizing<String> {
    let table = if uppercase_hex { HEX_UPPER } else { HEX_LOWER };
    let mut out = Zeroizing::new(Vec::with_capacity(secret.len() * 3));
    for &b in secret.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(table[(b >> 4) as usize]);
            out.push(table[(b & 0x0f) as usize]);
        }
    }
    // Safety: every pushed byte is valid ASCII.
    let s = String::from_utf8(std::mem::take(&mut *out)).unwrap_or_default();
    Zeroizing::new(s)
}

/// Builds deduplicated needle variants of a secret for redaction:
/// raw, URL-encoded (upper & lower), Base64, Base64URL (no-pad), and optional Basic `base64(user:secret)`.
pub fn build_secret_needles(secret: &str, basic_username: Option<&str>) -> Vec<Zeroizing<Vec<u8>>> {
    let mut needles: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let push_unique = |list: &mut Vec<Zeroizing<Vec<u8>>>, val: Vec<u8>| {
        if val.len() < 4 {
            return;
        }
        if !list.iter().any(|n| n.as_slice() == val.as_slice()) {
            list.push(Zeroizing::new(val));
        }
    };

    push_unique(&mut needles, secret.as_bytes().to_vec());

    let enc_upper = url_encode_secret(secret, true);
    let enc_lower = url_encode_secret(secret, false);
    push_unique(&mut needles, enc_upper.as_bytes().to_vec());
    push_unique(&mut needles, enc_lower.as_bytes().to_vec());

    let b64 = Zeroizing::new(STANDARD.encode(secret.as_bytes()));
    let b64_unpadded = Zeroizing::new(b64.trim_end_matches('=').to_string());
    let b64_url = Zeroizing::new(URL_SAFE_NO_PAD.encode(secret.as_bytes()));
    push_unique(&mut needles, b64.as_bytes().to_vec());
    push_unique(&mut needles, b64_unpadded.as_bytes().to_vec());
    push_unique(&mut needles, b64_url.as_bytes().to_vec());

    if let Some(user) = basic_username {
        let pair = Zeroizing::new(format!("{}:{}", user, secret));
        let basic_b64 = Zeroizing::new(STANDARD.encode(pair.as_bytes()));
        let basic_b64_unpadded = Zeroizing::new(basic_b64.trim_end_matches('=').to_string());
        push_unique(&mut needles, basic_b64.as_bytes().to_vec());
        push_unique(&mut needles, basic_b64_unpadded.as_bytes().to_vec());
    }

    // Match longest needles first so partial substrings do not leave trailing characters.
    needles.sort_by(|a, b| b.len().cmp(&a.len()));
    needles
}

/// Precomputed multi-needle matcher with an L1-resident 256-entry first-byte bitmask
/// for single-pass `O(n)` scanning without heap allocations.
pub struct NeedleSet {
    needles: Vec<Zeroizing<Vec<u8>>>,
    max_len: usize,
    first_byte_mask: [u16; 256],
    use_fallback: bool,
}

impl fmt::Debug for NeedleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeedleSet")
            .field("needle_count", &self.needles.len())
            .field("max_len", &self.max_len)
            .field("needles", &"[REDACTED]")
            .finish()
    }
}

impl Drop for NeedleSet {
    fn drop(&mut self) {
        for n in &mut self.needles {
            n.zeroize();
        }
        self.needles.clear();
        self.first_byte_mask.zeroize();
    }
}

impl NeedleSet {
    pub fn from_secret(secret: &str, basic_username: Option<&str>) -> Self {
        Self::from_needles(build_secret_needles(secret, basic_username))
    }

    pub fn from_needles(needles: Vec<Zeroizing<Vec<u8>>>) -> Self {
        let max_len = needles.iter().map(|n| n.len()).max().unwrap_or(0);
        let use_fallback = needles.len() > 16;
        let mut first_byte_mask = [0u16; 256];
        if !use_fallback {
            for (idx, needle) in needles.iter().enumerate() {
                if let Some(&first) = needle.first() {
                    first_byte_mask[first as usize] |= 1u16 << idx;
                }
            }
        }
        Self {
            needles,
            max_len,
            first_byte_mask,
            use_fallback,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    pub fn max_len(&self) -> usize {
        self.max_len
    }

    #[inline]
    fn match_at(&self, haystack: &[u8], pos: usize) -> usize {
        let remain = haystack.len() - pos;
        if self.use_fallback {
            for needle in &self.needles {
                let n = needle.as_slice();
                if n.len() <= remain && &haystack[pos..pos + n.len()] == n {
                    return n.len();
                }
            }
            return 0;
        }

        let mut mask = self.first_byte_mask[haystack[pos] as usize];
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let n = self.needles[idx].as_slice();
            if n.len() <= remain && &haystack[pos..pos + n.len()] == n {
                return n.len();
            }
        }
        0
    }

    #[inline]
    fn match_at_crossing(&self, haystack: &[u8], pos: usize, min_end: usize) -> usize {
        let remain = haystack.len() - pos;
        if self.use_fallback {
            for needle in &self.needles {
                let n = needle.as_slice();
                if n.len() <= remain && pos + n.len() > min_end && &haystack[pos..pos + n.len()] == n {
                    return n.len();
                }
            }
            return 0;
        }

        let mut mask = self.first_byte_mask[haystack[pos] as usize];
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let n = self.needles[idx].as_slice();
            if n.len() <= remain && pos + n.len() > min_end && &haystack[pos..pos + n.len()] == n {
                return n.len();
            }
        }
        0
    }

    /// Returns `true` if `haystack` contains any needle variant in a single `O(n)` pass.
    pub fn contains(&self, haystack: &[u8]) -> bool {
        if self.needles.is_empty() || haystack.is_empty() {
            return false;
        }
        for i in 0..haystack.len() {
            if self.match_at(haystack, i) > 0 {
                return true;
            }
        }
        false
    }

    fn find_first_crossing(&self, haystack: &[u8], scan_start: usize, old_len: usize) -> Option<(usize, usize)> {
        let mut i = scan_start;
        while i < haystack.len() {
            let matched_len = self.match_at_crossing(haystack, i, old_len);
            if matched_len > 0 {
                return Some((i, matched_len));
            }
            i += 1;
        }
        None
    }

    fn replace_all_from(&self, haystack: &[u8], first_hit: usize, first_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(haystack.len());
        out.extend_from_slice(&haystack[..first_hit]);
        out.extend_from_slice(REDACTED_BYTES);
        let mut i = first_hit + first_len;
        while i < haystack.len() {
            let matched_len = self.match_at(haystack, i);
            if matched_len > 0 {
                out.extend_from_slice(REDACTED_BYTES);
                i += matched_len;
            } else {
                out.push(haystack[i]);
                i += 1;
            }
        }
        out
    }

    fn replace_all(&self, haystack: &[u8]) -> Vec<u8> {
        if haystack.is_empty() || self.needles.is_empty() {
            return haystack.to_vec();
        }
        let mut i = 0usize;
        while i < haystack.len() {
            let matched_len = self.match_at(haystack, i);
            if matched_len > 0 {
                return self.replace_all_from(haystack, i, matched_len);
            }
            i += 1;
        }
        haystack.to_vec()
    }
}

/// Streaming-safe secret reflection scrubber using a sliding overlap window of
/// `max_needle_len + 16` bytes so secrets split across chunk or SSE boundaries
/// (down to 1-byte chunks) are ALWAYS caught and replaced with `[REDACTED]`.
pub struct StreamingSecretScrubber {
    matcher: NeedleSet,
    overlap_len: usize,
    pending: Vec<u8>,
}

impl fmt::Debug for StreamingSecretScrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingSecretScrubber")
            .field("matcher", &self.matcher)
            .field("overlap_len", &self.overlap_len)
            .field("pending_len", &self.pending.len())
            .finish()
    }
}

impl Drop for StreamingSecretScrubber {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

impl StreamingSecretScrubber {
    pub fn new(secret: &str, basic_username: Option<&str>) -> Self {
        let matcher = NeedleSet::from_secret(secret, basic_username);
        let overlap_len = matcher.max_len().saturating_add(16);
        Self {
            matcher,
            overlap_len,
            pending: Vec::with_capacity(overlap_len),
        }
    }

    /// Feeds a new chunk of upstream response bytes and returns bytes safe to flush immediately.
    /// Zero-realloc fast path when no secret matches in the newly appended window.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.matcher.is_empty() {
            return chunk.to_vec();
        }
        if chunk.is_empty() && self.pending.len() <= self.overlap_len {
            return Vec::new();
        }

        let old_len = self.pending.len();
        self.pending.extend_from_slice(chunk);

        let scan_start = old_len.saturating_sub(self.matcher.max_len().saturating_sub(1));
        if let Some((hit_pos, hit_len)) = self.matcher.find_first_crossing(&self.pending, scan_start, old_len) {
            let replaced = self.matcher.replace_all_from(&self.pending, hit_pos, hit_len);
            self.pending.zeroize();
            self.pending = replaced;
        }

        if self.pending.len() <= self.overlap_len {
            return Vec::new();
        }
        let emit_len = self.pending.len() - self.overlap_len;
        let out = self.pending[..emit_len].to_vec();
        self.pending.copy_within(emit_len.., 0);
        let new_len = self.overlap_len;
        self.pending[new_len..].zeroize();
        self.pending.truncate(new_len);
        out
    }

    /// Flushes remaining buffered bytes at EOF after running a defensive final redaction pass.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.matcher.is_empty() {
            return std::mem::take(&mut self.pending);
        }
        let redacted = self.matcher.replace_all(&self.pending);
        self.pending.zeroize();
        self.pending.clear();
        redacted
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Oneshot scrubbing for response header values.
    pub fn scrub_str(&self, input: &str) -> String {
        if self.matcher.is_empty() {
            return input.to_string();
        }
        let out = self.matcher.replace_all(input.as_bytes());
        String::from_utf8_lossy(&out).into_owned()
    }
}

pub fn contains_any_needle(haystack: &[u8], needles: &[Zeroizing<Vec<u8>>]) -> bool {
    for needle in needles {
        let n = needle.as_slice();
        if n.is_empty() || n.len() > haystack.len() {
            continue;
        }
        if haystack.windows(n.len()).any(|w| w == n) {
            return true;
        }
    }
    false
}
