use async_trait::async_trait;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RevocationError {
    #[error("Provider network or API error: {0}")]
    ApiError(String),
    #[error("Secret not found or already revoked: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationOutcome {
    Revoked,
    Quarantined,
    SkippedDuplicate,
}

#[async_trait]
pub trait RevocationProvider: Send + Sync {
    async fn revoke(&self, secret_id: &str) -> Result<(), RevocationError>;
}

#[derive(Debug, Default, Clone)]
pub struct MockRevocationProvider {
    revoked_list: std::sync::Arc<dashmap::DashSet<String>>,
}

impl MockRevocationProvider {
    pub fn new() -> Self {
        Self {
            revoked_list: std::sync::Arc::new(dashmap::DashSet::new()),
        }
    }

    pub fn is_revoked(&self, secret_id: &str) -> bool {
        self.revoked_list.contains(secret_id)
    }
}

#[async_trait]
impl RevocationProvider for MockRevocationProvider {
    async fn revoke(&self, secret_id: &str) -> Result<(), RevocationError> {
        self.revoked_list.insert(secret_id.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tests_mock_provider() {
        let provider = MockRevocationProvider::new();
        assert!(!provider.is_revoked("key_1"));
        provider.revoke("key_1").await.unwrap();
        assert!(provider.is_revoked("key_1"));
    }
}
