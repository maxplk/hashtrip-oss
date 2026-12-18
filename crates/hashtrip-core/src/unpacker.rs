use std::io::Read;
use thiserror::Error;
use zip::ZipArchive;

/// Guardrail limits to prevent zip/decompression bombs in memory.
#[derive(Debug, Clone, Copy)]
pub struct UnpackLimits {
    pub max_entries: usize,
    pub max_single_entry_bytes: usize,
    pub max_total_unpacked_bytes: usize,
    pub max_compression_ratio: usize,
}

impl Default for UnpackLimits {
    fn default() -> Self {
        Self {
            max_entries: 64,
            max_single_entry_bytes: 2 * 1024 * 1024, // 2 MiB
            max_total_unpacked_bytes: 8 * 1024 * 1024, // 8 MiB
            max_compression_ratio: 50,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UnpackError {
    #[error("archive exceeds maximum allowed entry count ({0})")]
    TooManyEntries(usize),
    #[error("entry exceeds single-file unpacked byte cap ({0} bytes)")]
    EntryTooLarge(usize),
    #[error("total unpacked output exceeds limit ({0} bytes)")]
    TotalSizeExceeded(usize),
    #[error("suspicious compression ratio detected (possible decompression bomb)")]
    DecompressionBomb,
    #[error("invalid or unreadable archive/payload: {0}")]
    InvalidInput(String),
}

/// Extracted text/byte segments from an uploaded file or archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackedContent {
    pub segments: Vec<Vec<u8>>,
}

/// Unpacks a ZIP archive in memory under strict bomb limits, returning extracted file byte slices.
pub fn unpack_zip_in_memory(
    archive_bytes: &[u8],
    limits: UnpackLimits,
) -> Result<UnpackedContent, UnpackError> {
    let cursor = std::io::Cursor::new(archive_bytes);
    let mut archive =
        ZipArchive::new(cursor).map_err(|e| UnpackError::InvalidInput(e.to_string()))?;

    if archive.len() > limits.max_entries {
        return Err(UnpackError::TooManyEntries(archive.len()));
    }

    let mut total_bytes = 0usize;
    let mut segments = Vec::with_capacity(archive.len());

    for idx in 0..archive.len() {
        let file = archive
            .by_index(idx)
            .map_err(|e| UnpackError::InvalidInput(e.to_string()))?;
        if file.is_dir() {
            continue;
        }

        let compressed_size = (file.compressed_size() as usize).max(1);
        let declared_size = file.size() as usize;
        if declared_size > limits.max_single_entry_bytes {
            return Err(UnpackError::EntryTooLarge(declared_size));
        }

        let mut bounded_reader = file.take((limits.max_single_entry_bytes + 1) as u64);
        let mut buf = Vec::new();
        bounded_reader
            .read_to_end(&mut buf)
            .map_err(|e| UnpackError::InvalidInput(e.to_string()))?;

        if buf.len() > limits.max_single_entry_bytes {
            return Err(UnpackError::EntryTooLarge(buf.len()));
        }

        if buf.len() / compressed_size > limits.max_compression_ratio {
            return Err(UnpackError::DecompressionBomb);
        }

        total_bytes = total_bytes
            .checked_add(buf.len())
            .ok_or(UnpackError::TotalSizeExceeded(
                limits.max_total_unpacked_bytes,
            ))?;
        if total_bytes > limits.max_total_unpacked_bytes {
            return Err(UnpackError::TotalSizeExceeded(
                limits.max_total_unpacked_bytes,
            ));
        }

        segments.push(buf);
    }

    Ok(UnpackedContent { segments })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    #[test]
    fn extracts_zip_entries_and_blocks_oversized_entries() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            writer.start_file("config.env", opts).unwrap();
            writer.write_all(b"API_KEY=secret_value_123456").unwrap();
            writer.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();
        let unpacked = unpack_zip_in_memory(&zip_bytes, UnpackLimits::default()).unwrap();
        assert_eq!(unpacked.segments.len(), 1);
        assert_eq!(unpacked.segments[0], b"API_KEY=secret_value_123456");

        let tight_limits = UnpackLimits {
            max_single_entry_bytes: 10,
            ..UnpackLimits::default()
        };
        let err = unpack_zip_in_memory(&zip_bytes, tight_limits).unwrap_err();
        assert!(matches!(err, UnpackError::EntryTooLarge(_)));
    }
}
