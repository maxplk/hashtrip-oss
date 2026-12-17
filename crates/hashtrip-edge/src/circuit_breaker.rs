use hashtrip_core::edm::EdmEngine;
use hashtrip_core::types::RedactedAuditEvent;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircuitDecision {
    Allow,
    BlockTimeout { fail_closed: bool },
    BlockLeak(Vec<RedactedAuditEvent>),
}

pub async fn scan_with_timeout(
    edm: Arc<EdmEngine>,
    payload: Vec<u8>,
    fail_closed: bool,
    timeout_ms: u64,
    now_unix_secs: u64,
) -> CircuitDecision {
    let duration = Duration::from_millis(if timeout_ms == 0 { 15 } else { timeout_ms });

    let scan_fut = async move {
        let mut engine = edm;
        tokio::task::spawn_blocking(move || {
            Arc::get_mut(&mut engine)
                .map(|e| e.scan(&payload, now_unix_secs))
                .unwrap_or_else(|| engine.scan(&payload, now_unix_secs))
        })
        .await
        .unwrap_or_default()
    };

    match timeout(duration, scan_fut).await {
        Ok(events) => {
            if events.is_empty() {
                CircuitDecision::Allow
            } else {
                CircuitDecision::BlockLeak(events)
            }
        }
        Err(_elapsed) => CircuitDecision::BlockTimeout { fail_closed },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashtrip_core::types::{BlastRadiusTier, SecretMeta};

    #[tokio::test]
    async fn tests_scan_with_timeout_clean_and_leak() {
        let edm = {
            let e = EdmEngine::new();
            e.set_pepper(1, b"pepper");
            let secret = b"secret-token-1";
            let digest = e.compute_digest(1, secret).unwrap();
            e.insert_digest(
                digest,
                SecretMeta {
                    secret_id: "API_KEY".to_string(),
                    pepper_version: 1,
                    blast_tier: BlastRadiusTier::AutoRevoke,
                    secret_len: secret.len(),
                    expires_at: None,
                },
            );
            e
        };
        let edm_arc = Arc::new(edm);

        let clean_payload = b"Hello world".to_vec();
        let decision = scan_with_timeout(edm_arc.clone(), clean_payload, true, 100, 1000).await;
        assert_eq!(decision, CircuitDecision::Allow);

        let leak_payload = b"Here is my token: secret-token-1!".to_vec();
        let decision_leak = scan_with_timeout(edm_arc, leak_payload, true, 100, 1000).await;
        match decision_leak {
            CircuitDecision::BlockLeak(events) => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].secret_id, "API_KEY");
            }
            _ => panic!("Expected BlockLeak"),
        }
    }
}
