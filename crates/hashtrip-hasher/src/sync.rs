use crate::source::{RawVaultSecret, SecretSyncRecord, SourceError};
use hashtrip_core::types::PepperVersion;
use ring::hmac;
use std::collections::HashMap;
use std::time::Duration;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[derive(Error, Debug)]
pub enum HasherError {
    #[error("Crypto error: {0}")]
    CryptoError(String),
    #[error("Pepper version {0} not found")]
    PepperNotFound(PepperVersion),
    #[error("Source error: {0}")]
    SourceError(#[from] SourceError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

pub struct VpcHasher {
    peppers: HashMap<PepperVersion, Zeroizing<Vec<u8>>>,
    current_version: PepperVersion,
}

impl VpcHasher {
    pub fn new(current_version: PepperVersion, initial_pepper: &[u8]) -> Self {
        let mut peppers = HashMap::new();
        peppers.insert(current_version, Zeroizing::new(initial_pepper.to_vec()));
        Self {
            peppers,
            current_version,
        }
    }

    pub fn rotate_pepper(&mut self, new_version: PepperVersion, new_pepper: &[u8]) {
        self.peppers
            .insert(new_version, Zeroizing::new(new_pepper.to_vec()));
        self.current_version = new_version;
    }

    pub fn current_version(&self) -> PepperVersion {
        self.current_version
    }

    pub fn compute_hmac(
        &self,
        version: PepperVersion,
        secret: &[u8],
    ) -> Result<Vec<u8>, HasherError> {
        let pepper = self
            .peppers
            .get(&version)
            .ok_or(HasherError::PepperNotFound(version))?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, pepper.as_slice());
        let tag = hmac::sign(&key, secret);
        Ok(tag.as_ref().to_vec())
    }

    pub fn hash_and_index(
        &self,
        raw_secret: &mut RawVaultSecret,
        version: PepperVersion,
    ) -> Result<SecretSyncRecord, HasherError> {
        let digest_bytes = self.compute_hmac(version, raw_secret.bytes.as_slice())?;
        let digest_hex = encode_hex(&digest_bytes);
        let secret_len = raw_secret.bytes.len();

        let record = SecretSyncRecord {
            secret_id: raw_secret.secret_id.clone(),
            pepper_version: version,
            digest_hex,
            blast_tier: raw_secret.blast_tier,
            secret_len,
            expires_at: raw_secret.expires_at,
        };

        // Zeroize raw secret bytes immediately after indexing
        raw_secret.bytes.zeroize();

        Ok(record)
    }

    pub fn sync_batch(
        &self,
        mut secrets: Vec<RawVaultSecret>,
        version: PepperVersion,
    ) -> Result<Vec<SecretSyncRecord>, HasherError> {
        let mut records = Vec::with_capacity(secrets.len());
        for secret in &mut secrets {
            let record = self.hash_and_index(secret, version)?;
            records.push(record);
        }
        Ok(records)
    }
}

pub async fn run_reconciliation_loop<F, Fut>(
    interval: Duration,
    mut sync_fn: F,
) -> Result<(), HasherError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), HasherError>>,
{
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        sync_fn().await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashtrip_core::types::BlastRadiusTier;

    #[test]
    fn tests_vpc_hasher_hmac_and_rotation() {
        let mut hasher = VpcHasher::new(1, b"initial-pepper-secret");
        let digest1 = hasher.compute_hmac(1, b"my-super-secret-token").unwrap();
        assert_eq!(digest1.len(), 32);

        hasher.rotate_pepper(2, b"new-rotated-pepper-secret");
        let digest2 = hasher.compute_hmac(2, b"my-super-secret-token").unwrap();
        assert_ne!(digest1, digest2);
    }

    #[test]
    fn tests_hash_and_index_zeroizes_raw() {
        let hasher = VpcHasher::new(1, b"pepper");
        let mut raw = RawVaultSecret {
            secret_id: "API_KEY".to_string(),
            bytes: Zeroizing::new(b"secret-value-12345".to_vec()),
            blast_tier: BlastRadiusTier::AutoRevoke,
            expires_at: None,
        };

        let record = hasher.hash_and_index(&mut raw, 1).unwrap();
        assert_eq!(record.secret_id, "API_KEY");
        assert_eq!(record.pepper_version, 1);
        assert_eq!(record.digest_hex.len(), 64);
        assert!(raw.bytes.iter().all(|&b| b == 0));
    }
}
