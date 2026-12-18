use crate::edm::EdmEngine;
use crate::types::RedactedAuditEvent;
use std::collections::VecDeque;

/// Default rolling ring-buffer capacity for streaming Server-Sent Events (SSE) and multi-turn windows.
pub const DEFAULT_RING_BUFFER_CAPACITY: usize = 512;

/// Rolling ring-buffer that retains trailing bytes across SSE chunks or conversation turns
/// so credentials split across chunk or turn boundaries are detected immediately.
#[derive(Debug, Clone)]
pub struct RollingWindowBuffer {
    capacity: usize,
    window: VecDeque<u8>,
    total_bytes_seen: usize,
}

impl RollingWindowBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            capacity: cap,
            window: VecDeque::with_capacity(cap),
            total_bytes_seen: 0,
        }
    }

    /// Appends a new chunk (e.g., an SSE data frame or user turn) and returns a contiguous
    /// byte slice containing the active rolling window.
    pub fn push_chunk<'a>(&mut self, chunk: &[u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
        for &b in chunk {
            if self.window.len() == self.capacity {
                self.window.pop_front();
            }
            self.window.push_back(b);
            self.total_bytes_seen += 1;
        }
        scratch.clear();
        scratch.extend(self.window.iter().copied());
        scratch.as_slice()
    }

    /// Appends a chunk and runs `EdmEngine::scan` across the rolling window, adjusting byte offsets
    /// relative to the start of the current rolling window.
    pub fn push_and_scan(
        &mut self,
        chunk: &[u8],
        engine: &EdmEngine,
        now_unix_secs: u64,
    ) -> Vec<RedactedAuditEvent> {
        let mut scratch = Vec::with_capacity(self.capacity);
        let slice = self.push_chunk(chunk, &mut scratch);
        let window_start_offset = self.total_bytes_seen.saturating_sub(slice.len());
        engine
            .scan(slice, now_unix_secs)
            .into_iter()
            .map(|mut ev| {
                ev.byte_offset = window_start_offset.saturating_add(ev.byte_offset);
                ev
            })
            .collect()
    }

    pub fn clear(&mut self) {
        self.window.clear();
    }
}

impl Default for RollingWindowBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_RING_BUFFER_CAPACITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BlastRadiusTier, SecretMeta};

    #[test]
    fn detects_secret_split_across_multiple_sse_chunks() {
        let engine = EdmEngine::new();
        engine.set_pepper(1, b"sse-pepper");
        let secret = b"sk_live_9876543210abcdef";
        let digest = engine.compute_digest(1, secret).unwrap();
        engine.insert_digest(
            digest,
            SecretMeta {
                secret_id: "sec-stripe-live".to_string(),
                pepper_version: 1,
                blast_tier: BlastRadiusTier::Quarantine,
                secret_len: secret.len(),
                expires_at: None,
            },
        );

        let mut buf = RollingWindowBuffer::new(64);
        assert!(buf
            .push_and_scan(b"data: {\"token\":\"sk_li", &engine, 1000)
            .is_empty());
        assert!(buf.push_and_scan(b"ve_987654", &engine, 1000).is_empty());
        let events = buf.push_and_scan(b"3210abcdef\"}\n\n", &engine, 1000);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].secret_id, "sec-stripe-live");
    }
}
