use crate::normalizer::normalize_payload;
use crate::types::{
    format_masked_hint, BlastRadiusTier, DetectionKind, PepperVersion, RedactedAuditEvent,
    SecretMeta, MIN_SECRET_LEN,
};
use dashmap::DashMap;
use ring::hmac;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Maximum bytes scanned per decoded/normalized variant to bound CPU work.
pub const MAX_DECODED_VARIANT_BYTES: usize = 16 * 1024;

/// Fast structural pre-filter signature for a candidate window or span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpanSignature {
    has_digit: bool,
    has_upper: bool,
    has_lower: bool,
    has_symbol: bool,
}

impl SpanSignature {
    #[inline]
    fn from_bytes(bytes: &[u8]) -> Self {
        let mut sig = Self {
            has_digit: false,
            has_upper: false,
            has_lower: false,
            has_symbol: false,
        };
        for &b in bytes {
            if b.is_ascii_digit() {
                sig.has_digit = true;
            } else if b.is_ascii_uppercase() {
                sig.has_upper = true;
            } else if b.is_ascii_lowercase() {
                sig.has_lower = true;
            } else if !b.is_ascii_whitespace() {
                sig.has_symbol = true;
            }
        }
        sig
    }

    /// Returns true if the span has at least 2 distinct character classes
    /// (filtering out pure lowercase/uppercase prose words).
    #[inline]
    fn is_secret_like(&self) -> bool {
        let classes = (self.has_digit as u8)
            + (self.has_upper as u8)
            + (self.has_lower as u8)
            + (self.has_symbol as u8);
        classes >= 2
    }
}

/// Extracts contiguous non-whitespace spans from `data`.
fn non_whitespace_spans(data: &[u8]) -> Vec<&[u8]> {
    let mut spans = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        if b.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                spans.push(&data[s..i]);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        spans.push(&data[s..]);
    }
    spans
}

/// Composite key in the lock-free EDM store supporting simultaneous pepper versions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DigestKey {
    pub pepper_version: PepperVersion,
    pub digest: [u8; 32],
}

/// Lock-free Exact Data Match (EDM) store with length-bucketed sliding-window HMAC matching.
#[derive(Clone)]
pub struct EdmEngine {
    index: Arc<DashMap<DigestKey, SecretMeta>>,
    /// Active secret lengths keyed by pepper version for fast window sizing.
    lengths_by_version: Arc<DashMap<PepperVersion, HashSet<usize>>>,
    /// Active customer HMAC peppers keyed by version (supports dual-version rotation).
    peppers: Arc<DashMap<PepperVersion, hmac::Key>>,
    heuristic_prefixes: Vec<&'static str>,
    min_b64_len: usize,
    min_b64_entropy: f64,
}

impl EdmEngine {
    pub fn new() -> Self {
        Self {
            index: Arc::new(DashMap::new()),
            lengths_by_version: Arc::new(DashMap::new()),
            peppers: Arc::new(DashMap::new()),
            heuristic_prefixes: vec!["sk-", "AKIA", "ghp_", "gho_", "xoxb-", "xoxp-", "AIza"],
            min_b64_len: 20,
            min_b64_entropy: 4.5,
        }
    }

    /// Registers or rotates an HMAC-SHA256 pepper key for a given version.
    pub fn set_pepper(&self, version: PepperVersion, pepper_bytes: &[u8]) {
        let key = hmac::Key::new(hmac::HMAC_SHA256, pepper_bytes);
        self.peppers.insert(version, key);
        self.lengths_by_version.entry(version).or_default();
    }

    /// Removes a retired pepper version and purges its indexed entries and length buckets.
    pub fn retire_pepper_version(&self, version: PepperVersion) {
        self.peppers.remove(&version);
        self.lengths_by_version.remove(&version);
        self.index.retain(|k, _| k.pepper_version != version);
    }

    /// Computes a keyed HMAC-SHA256 digest for a secret slice using the specified pepper version.
    pub fn compute_digest(
        &self,
        pepper_version: PepperVersion,
        secret: &[u8],
    ) -> Option<[u8; 32]> {
        if secret.len() < MIN_SECRET_LEN {
            return None;
        }
        let key_ref = self.peppers.get(&pepper_version)?;
        let tag = hmac::sign(key_ref.value(), secret);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        Some(out)
    }

    /// Inserts an indexed digest and metadata entry if the secret meets minimum length rules.
    pub fn insert_digest(&self, digest: [u8; 32], meta: SecretMeta) -> bool {
        if meta.secret_len < MIN_SECRET_LEN {
            return false;
        }
        self.lengths_by_version
            .entry(meta.pepper_version)
            .or_default()
            .insert(meta.secret_len);
        self.index.insert(
            DigestKey {
                pepper_version: meta.pepper_version,
                digest,
            },
            meta,
        );
        true
    }

    /// Evicts entries whose `expires_at` timestamp is at or before `now_unix_secs`.
    pub fn evict_expired(&self, now_unix_secs: u64) -> usize {
        let mut removed = 0usize;
        self.index.retain(|_, meta| {
            let expired = meta.is_expired(now_unix_secs);
            if expired {
                removed += 1;
            }
            !expired
        });
        self.rebuild_length_buckets();
        removed
    }

    fn rebuild_length_buckets(&self) {
        let mut new_buckets: HashMap<PepperVersion, HashSet<usize>> = HashMap::new();
        for entry in self.index.iter() {
            new_buckets
                .entry(entry.key().pepper_version)
                .or_default()
                .insert(entry.value().secret_len);
        }
        self.lengths_by_version.clear();
        for (ver, set) in new_buckets {
            self.lengths_by_version.insert(ver, set);
        }
    }

    /// Scans an incoming payload (prompt or streaming chunk) against all active HMAC digests
    /// and fallback entropy/prefix heuristics.
    pub fn scan(&self, payload: &[u8], now_unix_secs: u64) -> Vec<RedactedAuditEvent> {
        let normalized = normalize_payload(payload);
        let mut events = Vec::new();
        let mut checked_windows: HashSet<(PepperVersion, usize, u64)> = HashSet::new();

        // 1. Exact Data Match (EDM) across all active pepper versions and length buckets
        for variant in &normalized.variants {
            let capped_variant = if variant.len() > MAX_DECODED_VARIANT_BYTES {
                &variant[..MAX_DECODED_VARIANT_BYTES]
            } else {
                variant.as_slice()
            };

            let spans: Vec<&[u8]> = if capped_variant.len() > 512 {
                non_whitespace_spans(capped_variant)
            } else {
                vec![capped_variant]
            };

            for pepper_entry in self.peppers.iter() {
                let version = *pepper_entry.key();
                let key = pepper_entry.value();
                let lengths = match self.lengths_by_version.get(&version) {
                    Some(l) => l.clone(),
                    None => continue,
                };

                for &span in &spans {
                    if !SpanSignature::from_bytes(span).is_secret_like() {
                        continue;
                    }
                    for &len in &lengths {
                        if span.len() < len {
                            continue;
                        }
                        // Sliding window over span bytes for exact match
                        for window in span.windows(len) {
                            let sig = SpanSignature::from_bytes(window);
                            if !sig.is_secret_like() {
                                continue;
                            }
                            let fast_tag = fast_window_hash(window);
                            if !checked_windows.insert((version, len, fast_tag)) {
                                continue;
                            }

                            let tag = hmac::sign(key, window);
                            let mut digest = [0u8; 32];
                            digest.copy_from_slice(tag.as_ref());

                            let digest_key = DigestKey {
                                pepper_version: version,
                                digest,
                            };
                            if let Some(meta) = self.index.get(&digest_key) {
                                if !meta.is_expired(now_unix_secs) {
                                    let event = RedactedAuditEvent {
                                        secret_id: meta.secret_id.clone(),
                                        pepper_version: version,
                                        blast_tier: meta.blast_tier,
                                        byte_offset: 0,
                                        masked_hint: format_masked_hint(window),
                                        detection_kind: DetectionKind::ExactVaultMatch,
                                    };
                                    if !events
                                        .iter()
                                        .any(|e: &RedactedAuditEvent| e.secret_id == event.secret_id)
                                    {
                                        events.push(event);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Fallback Heuristic Match (high-entropy tokens following known prefix markers)
        let text_lossy = String::from_utf8_lossy(payload);
        for prefix in &self.heuristic_prefixes {
            let mut search_start = 0;
            while let Some(pos) = text_lossy[search_start..].find(prefix) {
                let absolute_pos = search_start + pos;
                search_start = absolute_pos + prefix.len();

                let slice_bytes = &payload[absolute_pos..];
                let token_len = slice_bytes
                    .iter()
                    .take_while(|&&b| {
                        b.is_ascii_alphanumeric()
                            || b == b'_'
                            || b == b'-'
                            || b == b'.'
                            || b == b'/'
                            || b == b'+'
                    })
                    .count();

                if token_len >= self.min_b64_len {
                    let token = &slice_bytes[..token_len];
                    let entropy = shannon_entropy(token);
                    if entropy >= self.min_b64_entropy {
                        let event = RedactedAuditEvent {
                            secret_id: "heuristic:high-entropy-b64".to_string(),
                            pepper_version: 0,
                            blast_tier: BlastRadiusTier::AutoRevoke,
                            byte_offset: absolute_pos,
                            masked_hint: format_masked_hint(token),
                            detection_kind: DetectionKind::HeuristicMatch,
                        };
                        if !events.iter().any(|e: &RedactedAuditEvent| {
                            e.secret_id == event.secret_id && e.byte_offset == event.byte_offset
                        }) {
                            events.push(event);
                        }
                    }
                }
            }
        }

        events
    }
}

impl Default for EdmEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn fast_window_hash(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_vault_secret_and_supports_pepper_rotation_and_expiry() {
        let engine = EdmEngine::new();
        engine.set_pepper(1, b"pepper-v1-key");
        let secret = b"prod_db_password_998877";
        let digest_v1 = engine.compute_digest(1, secret).unwrap();
        engine.insert_digest(
            digest_v1,
            SecretMeta {
                secret_id: "sec-db-prod".to_string(),
                pepper_version: 1,
                blast_tier: BlastRadiusTier::Quarantine,
                secret_len: secret.len(),
                expires_at: Some(2_000),
            },
        );

        let hits = engine.scan(b"connect using prod_db_password_998877 now", 1_500);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].secret_id, "sec-db-prod");
        assert_eq!(hits[0].masked_hint, "pr****77");

        // Expired dynamic secret should not trigger at t = 2000
        let after_expiry = engine.scan(b"connect using prod_db_password_998877 now", 2_000);
        assert!(after_expiry.is_empty());
    }

    #[test]
    fn ignores_short_secrets_and_catches_prefix_heuristics() {
        let engine = EdmEngine::new();
        engine.set_pepper(1, b"pepper-v1-key");
        assert!(engine.compute_digest(1, b"short7").is_none());

        let hits = engine.scan(b"leaked key ghp_abcdef1234567890xyz in prompt", 1_000);
        assert!(hits
            .iter()
            .any(|h| h.detection_kind == DetectionKind::HeuristicMatch));
    }
}
