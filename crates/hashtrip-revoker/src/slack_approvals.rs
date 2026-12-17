use hashtrip_core::types::RedactedAuditEvent;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlackQuarantinePayload {
    pub text: String,
    pub blocks: Vec<serde_json::Value>,
}

impl SlackQuarantinePayload {
    pub fn from_audit_event(event: &RedactedAuditEvent) -> Self {
        let text = format!(
            "🚨 [HashTrip Quarantine] Secret leaked! ID: `{}`, Hint: `{}`",
            event.secret_id, event.masked_hint
        );

        let blocks = vec![
            serde_json::json!({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!("*HashTrip Secret Quarantine Alert*\nA leak was detected for secret ID `{}`, tier `{:?}` at byte offset `{}`. Masked hint: `{}`.", event.secret_id, event.blast_tier, event.byte_offset, event.masked_hint)
                }
            }),
            serde_json::json!({
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {
                            "type": "plain_text",
                            "text": "Revoke & Rotate"
                        },
                        "style": "danger",
                        "action_id": format!("revoke_rotate_{}", event.secret_id)
                    }
                ]
            })
        ];

        Self { text, blocks }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashtrip_core::types::{BlastRadiusTier, DetectionKind};

    #[test]
    fn tests_slack_payload_redaction() {
        let event = RedactedAuditEvent {
            secret_id: "sec_api_key".to_string(),
            pepper_version: 1,
            blast_tier: BlastRadiusTier::Quarantine,
            byte_offset: 42,
            masked_hint: "sk****99".to_string(),
            detection_kind: DetectionKind::ExactVaultMatch,
        };

        let payload = SlackQuarantinePayload::from_audit_event(&event);
        assert!(payload.text.contains("sec_api_key"));
        assert!(payload.text.contains("sk****99"));
        assert!(!payload.text.contains("sk_live_secret")); // No raw secret
        assert_eq!(payload.blocks.len(), 2);
    }
}
