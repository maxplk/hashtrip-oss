use crate::idempotency::Deduplicator;
use crate::providers::{RevocationOutcome, RevocationProvider};
use crate::slack_approvals::SlackQuarantinePayload;
use hashtrip_core::types::{BlastRadiusTier, RedactedAuditEvent};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RevokerError {
    #[error("Revocation provider error: {0}")]
    Provider(#[from] crate::providers::RevocationError),
    #[error("Slack notification error: {0}")]
    SlackError(String),
}

pub struct RevokerWorker<P, F>
where
    P: RevocationProvider,
    F: Fn(&SlackQuarantinePayload) -> Result<(), String> + Send + Sync,
{
    provider: P,
    deduplicator: Deduplicator,
    slack_sender: F,
}

impl<P, F> RevokerWorker<P, F>
where
    P: RevocationProvider,
    F: Fn(&SlackQuarantinePayload) -> Result<(), String> + Send + Sync,
{
    pub fn new(provider: P, slack_sender: F) -> Self {
        Self {
            provider,
            deduplicator: Deduplicator::new(),
            slack_sender,
        }
    }

    pub async fn handle_event(
        &self,
        event: &RedactedAuditEvent,
        now_unix_secs: u64,
    ) -> Result<RevocationOutcome, RevokerError> {
        if !self.deduplicator.should_trigger(&event.secret_id, now_unix_secs) {
            return Ok(RevocationOutcome::SkippedDuplicate);
        }

        match event.blast_tier {
            BlastRadiusTier::AutoRevoke => {
                self.provider.revoke(&event.secret_id).await?;
                Ok(RevocationOutcome::Revoked)
            }
            BlastRadiusTier::Quarantine => {
                let payload = SlackQuarantinePayload::from_audit_event(event);
                (self.slack_sender)(&payload).map_err(RevokerError::SlackError)?;
                Ok(RevocationOutcome::Quarantined)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::MockRevocationProvider;
    use hashtrip_core::types::DetectionKind;
    use std::sync::Arc;

    #[tokio::test]
    async fn tests_worker_auto_revoke_deduplication() {
        let provider = MockRevocationProvider::new();
        let slack_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let slack_calls_clone = slack_calls.clone();

        let worker = RevokerWorker::new(provider.clone(), move |_payload| {
            slack_calls_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        });

        let event = RedactedAuditEvent {
            secret_id: "sec_critical_key".to_string(),
            pepper_version: 1,
            blast_tier: BlastRadiusTier::AutoRevoke,
            byte_offset: 10,
            masked_hint: "sk****00".to_string(),
            detection_kind: DetectionKind::ExactVaultMatch,
        };

        // First call should succeed and revoke
        let outcome = worker.handle_event(&event, 1000).await.unwrap();
        assert_eq!(outcome, RevocationOutcome::Revoked);
        assert!(provider.is_revoked("sec_critical_key"));

        // 50 rapid retries in same 60s bucket should be skipped as duplicates
        for _ in 0..50 {
            let outcome = worker.handle_event(&event, 1010).await.unwrap();
            assert_eq!(outcome, RevocationOutcome::SkippedDuplicate);
        }

        // Rollover to next bucket (t = 1060) should allow new action
        let outcome_rollover = worker.handle_event(&event, 1060).await.unwrap();
        assert_eq!(outcome_rollover, RevocationOutcome::Revoked);
    }

    #[tokio::test]
    async fn tests_worker_quarantine_slack() {
        let provider = MockRevocationProvider::new();
        let last_payload = Arc::new(tokio::sync::Mutex::new(None));
        let last_payload_clone = last_payload.clone();

        let worker = RevokerWorker::new(provider, move |payload| {
            let lp = last_payload_clone.clone();
            let p = payload.clone();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                rt.block_on(async {
                    *lp.lock().await = Some(p);
                });
            })
            .join()
            .unwrap();
            Ok(())
        });

        let event = RedactedAuditEvent {
            secret_id: "sec_med_key".to_string(),
            pepper_version: 1,
            blast_tier: BlastRadiusTier::Quarantine,
            byte_offset: 20,
            masked_hint: "ab****ef".to_string(),
            detection_kind: DetectionKind::ExactVaultMatch,
        };

        let outcome = worker.handle_event(&event, 2000).await.unwrap();
        assert_eq!(outcome, RevocationOutcome::Quarantined);

        let locked = last_payload.lock().await;
        let payload = locked.as_ref().unwrap();
        assert!(payload.text.contains("sec_med_key"));
        assert!(payload.text.contains("ab****ef"));
    }
}
