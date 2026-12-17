use dashmap::DashMap;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdempotencyKey {
    pub secret_id: String,
    pub time_bucket_60s: u64,
}

#[derive(Debug, Clone)]
pub struct Deduplicator {
    store: DashMap<IdempotencyKey, u64>,
}

impl Deduplicator {
    pub fn new() -> Self {
        Self {
            store: DashMap::new(),
        }
    }

    pub fn should_trigger(&self, secret_id: &str, now_unix_secs: u64) -> bool {
        let bucket = now_unix_secs / 60;
        let key = IdempotencyKey {
            secret_id: secret_id.to_string(),
            time_bucket_60s: bucket,
        };

        if self.store.contains_key(&key) {
            false
        } else {
            self.store.insert(key, now_unix_secs);
            true
        }
    }

    pub fn evict_stale(&self, now_unix_secs: u64) {
        let current_bucket = now_unix_secs / 60;
        self.store.retain(|k, _| {
            k.time_bucket_60s + 5 >= current_bucket && current_bucket >= k.time_bucket_60s
        });
    }
}

impl Default for Deduplicator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_deduplicator_window_and_rollover() {
        let dedup = Deduplicator::new();
        let secret = "sec_test_123";

        // First trigger in bucket 10 (t = 600)
        assert!(dedup.should_trigger(secret, 600));
        // Immediate duplicate in same bucket should return false
        assert!(!dedup.should_trigger(secret, 620));
        // Another duplicate in same bucket
        assert!(!dedup.should_trigger(secret, 659));

        // Rollover to next bucket (t = 660, bucket 11) should allow trigger
        assert!(dedup.should_trigger(secret, 660));
        assert!(!dedup.should_trigger(secret, 670));
    }
}
