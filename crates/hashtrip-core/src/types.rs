use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Minimum byte length required for vault-indexed secrets to avoid short-token collisions.
pub const MIN_SECRET_LEN: usize = 8;

/// Version identifier for rotating customer HMAC pepper keys without downtime.
pub type PepperVersion = u8;

/// Protected raw secret buffer that wipes memory on drop.
pub type SecretBuffer = Zeroizing<Vec<u8>>;

/// Policy action determined by the blast radius of a leaked credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlastRadiusTier {
    /// Ephemeral or low-blast-radius token: revoke immediately via provider API.
    AutoRevoke,
    /// Shared, production, or high-blast-radius secret: block traffic and quarantine via approval workflow.
    Quarantine,
}

/// Metadata associated with an indexed secret digest in the gateway store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMeta {
    pub secret_id: String,
    pub pepper_version: PepperVersion,
    pub blast_tier: BlastRadiusTier,
    pub secret_len: usize,
    /// Optional Unix epoch timestamp (seconds) after which dynamic credentials are considered expired.
    pub expires_at: Option<u64>,
}

impl SecretMeta {
    pub fn is_expired(&self, now_unix_secs: u64) -> bool {
        self.expires_at.is_some_and(|exp| now_unix_secs >= exp)
    }
}

/// Zero-leak audit event containing only non-sensitive metadata and masked positional hints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedAuditEvent {
    pub secret_id: String,
    pub pepper_version: PepperVersion,
    pub blast_tier: BlastRadiusTier,
    pub byte_offset: usize,
    /// Masked preview using only the first 2 and last 2 characters (or `****` if shorter).
    pub masked_hint: String,
    pub detection_kind: DetectionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetectionKind {
    ExactVaultMatch,
    HeuristicMatch,
}

/// Builds a non-sensitive hint from a matched byte slice without exposing interior secret material.
pub fn format_masked_hint(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let chars: Vec<char> = text.chars().collect();
    if chars.len() >= 6 {
        let prefix: String = chars.iter().take(2).collect();
        let suffix: String = chars.iter().skip(chars.len() - 2).collect();
        format!("{prefix}****{suffix}")
    } else if chars.len() >= 2 {
        let prefix: String = chars.iter().take(1).collect();
        let suffix: String = chars.iter().skip(chars.len() - 1).collect();
        format!("{prefix}**{suffix}")
    } else {
        "****".to_string()
    }
}
