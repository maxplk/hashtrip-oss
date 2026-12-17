pub mod edm;
pub mod normalizer;
pub mod sse_buffer;
pub mod types;
pub mod unpacker;

pub use edm::{DigestKey, EdmEngine};
pub use normalizer::{normalize_payload, NormalizedVariants, MAX_DECODE_DEPTH};
pub use sse_buffer::{RollingWindowBuffer, DEFAULT_RING_BUFFER_CAPACITY};
pub use types::{
    format_masked_hint, BlastRadiusTier, DetectionKind, PepperVersion, RedactedAuditEvent,
    SecretBuffer, SecretMeta, MIN_SECRET_LEN,
};
pub use unpacker::{unpack_zip_in_memory, UnpackError, UnpackLimits, UnpackedContent};
