use crate::source::SecretSyncRecord;
use hashtrip_core::types::BlastRadiusTier;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum GrpcSyncError {
    #[error("Invalid batch size: batch size cannot be 0")]
    ZeroBatchSize,
    #[error("Transport error: {0}")]
    Transport(String),
    #[error("Serialization error: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncBatch {
    pub tenant_id: String,
    pub batch_seq: u64,
    pub records: Vec<SecretSyncRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAck {
    pub batch_seq: u64,
    pub accepted: bool,
    pub message: String,
}

#[async_trait::async_trait]
pub trait SyncStreamTransport: Send + Sync {
    async fn send_stream(&self, batches: Vec<SyncBatch>) -> Result<SyncAck, GrpcSyncError>;
}

pub fn blast_tier_label(tier: BlastRadiusTier) -> &'static str {
    match tier {
        BlastRadiusTier::AutoRevoke => "AutoRevoke",
        BlastRadiusTier::Quarantine => "Quarantine",
    }
}

pub struct EdgeGrpcStreamer<T: SyncStreamTransport> {
    tenant_id: String,
    batch_size: usize,
    pub transport: T,
    next_seq: AtomicU64,
}

impl<T: SyncStreamTransport> EdgeGrpcStreamer<T> {
    pub fn new(tenant_id: String, batch_size: usize, transport: T) -> Result<Self, GrpcSyncError> {
        if batch_size == 0 {
            return Err(GrpcSyncError::ZeroBatchSize);
        }
        Ok(Self {
            tenant_id,
            batch_size,
            transport,
            next_seq: AtomicU64::new(1),
        })
    }

    pub async fn stream_sync(
        &self,
        records: Vec<SecretSyncRecord>,
    ) -> Result<SyncAck, GrpcSyncError> {
        if self.batch_size == 0 {
            return Err(GrpcSyncError::ZeroBatchSize);
        }

        let mut batches = Vec::new();
        for chunk in records.chunks(self.batch_size) {
            let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
            batches.push(SyncBatch {
                tenant_id: self.tenant_id.clone(),
                batch_seq: seq,
                records: chunk.to_vec(),
            });
        }

        if batches.is_empty() {
            let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
            return Ok(SyncAck {
                batch_seq: seq,
                accepted: true,
                message: "Empty record set".to_string(),
            });
        }

        self.transport.send_stream(batches).await
    }
}

#[cfg(feature = "grpc")]
pub mod tonic_wire {
    use super::*;
    use tonic::transport::{Certificate, Channel, ClientTlsConfig};

    pub mod pb {
        tonic::include_proto!("hashtrip.sync");
    }

    pub struct TonicEdgeClient {
        endpoint: String,
        tls_ca_cert: Option<Vec<u8>>,
        domain_name: Option<String>,
    }

    impl TonicEdgeClient {
        pub fn new(
            endpoint: String,
            tls_ca_cert: Option<Vec<u8>>,
            domain_name: Option<String>,
        ) -> Self {
            Self {
                endpoint,
                tls_ca_cert,
                domain_name,
            }
        }

        async fn connect(
            &self,
        ) -> Result<pb::edge_sync_service_client::EdgeSyncServiceClient<Channel>, GrpcSyncError>
        {
            let mut channel_endpoint = Channel::from_shared(self.endpoint.clone())
                .map_err(|e| GrpcSyncError::Transport(e.to_string()))?;

            if let Some(ca_bytes) = &self.tls_ca_cert {
                let cert = Certificate::from_pem(ca_bytes);
                let mut tls_config = ClientTlsConfig::new().ca_certificate(cert);
                if let Some(domain) = &self.domain_name {
                    tls_config = tls_config.domain_name(domain.clone());
                }
                channel_endpoint = channel_endpoint
                    .tls_config(tls_config)
                    .map_err(|e| GrpcSyncError::Transport(e.to_string()))?;
            }

            let channel = channel_endpoint
                .connect()
                .await
                .map_err(|e| GrpcSyncError::Transport(e.to_string()))?;

            Ok(pb::edge_sync_service_client::EdgeSyncServiceClient::new(
                channel,
            ))
        }
    }

    #[async_trait::async_trait]
    impl SyncStreamTransport for TonicEdgeClient {
        async fn send_stream(&self, batches: Vec<SyncBatch>) -> Result<SyncAck, GrpcSyncError> {
            let mut client = self.connect().await?;

            let requests = batches.into_iter().map(|b| {
                let pb_records = b
                    .records
                    .into_iter()
                    .map(|r| pb::SyncRecordProto {
                        secret_id: r.secret_id,
                        pepper_version: r.pepper_version as u32,
                        digest_hex: r.digest_hex,
                        blast_tier: match r.blast_tier {
                            BlastRadiusTier::AutoRevoke => {
                                pb::BlastTierProto::BlastTierAutoRevoke.into()
                            }
                            BlastRadiusTier::Quarantine => {
                                pb::BlastTierProto::BlastTierQuarantine.into()
                            }
                        },
                        secret_len: r.secret_len as u64,
                        expires_at: r.expires_at,
                    })
                    .collect();

                pb::SyncBatchRequest {
                    tenant_id: b.tenant_id,
                    batch_seq: b.batch_seq,
                    records: pb_records,
                }
            });

            let stream = tokio_stream::iter(requests);
            let response = client
                .stream_sync_batches(stream)
                .await
                .map_err(|e| GrpcSyncError::Transport(e.to_string()))?
                .into_inner();

            Ok(SyncAck {
                batch_seq: response.batch_seq,
                accepted: response.accepted,
                message: response.message,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockTransport {
        pub received_batches: std::sync::Mutex<Vec<SyncBatch>>,
    }

    #[async_trait::async_trait]
    impl SyncStreamTransport for MockTransport {
        async fn send_stream(&self, batches: Vec<SyncBatch>) -> Result<SyncAck, GrpcSyncError> {
            let last_seq = batches.last().map(|b| b.batch_seq).unwrap_or(0);
            let mut guard = self.received_batches.lock().unwrap();
            guard.extend(batches);
            Ok(SyncAck {
                batch_seq: last_seq,
                accepted: true,
                message: "OK".to_string(),
            })
        }
    }

    #[tokio::test]
    async fn tests_edge_grpc_streamer_chunking_and_seq() {
        let mock = MockTransport {
            received_batches: std::sync::Mutex::new(Vec::new()),
        };

        let streamer = EdgeGrpcStreamer::new("tenant-1".to_string(), 2, mock).unwrap();

        let records = vec![
            SecretSyncRecord {
                secret_id: "s1".to_string(),
                pepper_version: 1,
                digest_hex: "d1".to_string(),
                blast_tier: BlastRadiusTier::AutoRevoke,
                secret_len: 10,
                expires_at: None,
            },
            SecretSyncRecord {
                secret_id: "s2".to_string(),
                pepper_version: 1,
                digest_hex: "d2".to_string(),
                blast_tier: BlastRadiusTier::Quarantine,
                secret_len: 12,
                expires_at: None,
            },
            SecretSyncRecord {
                secret_id: "s3".to_string(),
                pepper_version: 1,
                digest_hex: "d3".to_string(),
                blast_tier: BlastRadiusTier::AutoRevoke,
                secret_len: 14,
                expires_at: None,
            },
        ];

        let ack = streamer.stream_sync(records).await.unwrap();
        assert!(ack.accepted);
        assert_eq!(ack.batch_seq, 2);

        let transport_ref = streamer.transport.received_batches.lock().unwrap();
        assert_eq!(transport_ref.len(), 2);
        assert_eq!(transport_ref[0].batch_seq, 1);
        assert_eq!(transport_ref[0].records.len(), 2);
        assert_eq!(transport_ref[1].batch_seq, 2);
        assert_eq!(transport_ref[1].records.len(), 1);
    }

    #[test]
    fn tests_zero_batch_size_rejected() {
        let mock = MockTransport {
            received_batches: std::sync::Mutex::new(Vec::new()),
        };
        let res = EdgeGrpcStreamer::new("tenant-1".to_string(), 0, mock);
        assert!(matches!(res, Err(GrpcSyncError::ZeroBatchSize)));
    }
}
