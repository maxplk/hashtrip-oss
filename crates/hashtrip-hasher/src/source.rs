use hashtrip_core::types::{BlastRadiusTier, SecretBuffer, MIN_SECRET_LEN};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Error, Debug)]
pub enum SourceError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Parse error: {0}")]
    Parse(String),
    #[error("Secret length {0} below minimum required length {MIN_SECRET_LEN}")]
    InvalidSecretLength(usize),
}

#[derive(Debug, Clone)]
pub struct RawVaultSecret {
    pub secret_id: String,
    pub bytes: SecretBuffer,
    pub blast_tier: BlastRadiusTier,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSyncRecord {
    pub secret_id: String,
    pub pepper_version: u8,
    pub digest_hex: String,
    pub blast_tier: BlastRadiusTier,
    pub secret_len: usize,
    pub expires_at: Option<u64>,
}

pub fn parse_dotenv_str(content: &str) -> Result<Vec<RawVaultSecret>, SourceError> {
    let mut secrets = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let line_content = if let Some(stripped) = trimmed.strip_prefix("export ") {
            stripped.trim()
        } else {
            trimmed
        };

        let parts: Vec<&str> = line_content.splitn(2, '=').collect();
        if parts.len() != 2 {
            continue;
        }

        let key = parts[0].trim();
        if key.is_empty() {
            continue;
        }

        let mut val = parts[1].trim();

        if ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
            && val.len() >= 2
        {
            val = &val[1..val.len() - 1];
        }

        let bytes = val.as_bytes();
        if bytes.len() < MIN_SECRET_LEN {
            continue;
        }

        let blast_tier = if key.to_uppercase().contains("PROD")
            || key.to_uppercase().contains("CRITICAL")
            || key.to_uppercase().contains("MASTER")
        {
            BlastRadiusTier::Quarantine
        } else {
            BlastRadiusTier::AutoRevoke
        };

        secrets.push(RawVaultSecret {
            secret_id: key.to_string(),
            bytes: Zeroizing::new(bytes.to_vec()),
            blast_tier,
            expires_at: None,
        });
    }

    Ok(secrets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dotenv_correctly() {
        let content = "\n        # Comment\n        export API_KEY=\"secret-api-token-1234\"\n        DB_PASS='db-password-secure-99'\n        SHORT=tiny\n        PROD_SECRET=production-secret-key-xyz\n    ";
        let parsed = parse_dotenv_str(content).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].secret_id, "API_KEY");
        assert_eq!(parsed[0].blast_tier, BlastRadiusTier::AutoRevoke);
        assert_eq!(parsed[1].secret_id, "DB_PASS");
        assert_eq!(parsed[2].secret_id, "PROD_SECRET");
        assert_eq!(parsed[2].blast_tier, BlastRadiusTier::Quarantine);
    }
}
