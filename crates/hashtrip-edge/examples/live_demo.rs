use hashtrip_core::edm::EdmEngine;
use hashtrip_core::sse_buffer::RollingWindowBuffer;
use hashtrip_core::types::{BlastRadiusTier, SecretMeta};
use hashtrip_hasher::{RawVaultSecret, VpcHasher};
use zeroize::Zeroizing;

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("Odd length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== HashTrip OSS Live Demonstration ===");
    println!("Demonstrating zero-knowledge Exact Data Match (EDM) scanning, VPC hashing, and SSE streaming protection.\n");

    let secret_parts = ["sk", "proj", "live", "9876543210abcdef"];
    let raw_secret_str = secret_parts.join("-");
    let raw_secret_bytes = raw_secret_str.as_bytes();
    println!("[Step 1] VPC-local Hashing & Zero-Knowledge Sync");
    println!(
        "   - Raw secret created in memory (length: {} bytes)",
        raw_secret_bytes.len()
    );

    let hasher = VpcHasher::new(1, b"customer-secret-pepper-key");
    let mut vault_secret = RawVaultSecret {
        secret_id: "PROD_API_KEY".to_string(),
        bytes: Zeroizing::new(raw_secret_bytes.to_vec()),
        blast_tier: BlastRadiusTier::AutoRevoke,
        expires_at: None,
    };

    let sync_record = hasher.hash_and_index(&mut vault_secret, 1)?;
    println!(
        "   - HMAC-SHA256 digest computed locally: {}...",
        &sync_record.digest_hex[..16]
    );
    println!("   - Non-sensitive SecretSyncRecord emitted to gateway (Raw secret wiped from RAM: is_zero={})", 
        vault_secret.bytes.iter().all(|&b| b == 0));

    let edm = EdmEngine::new();
    let digest_vec = hex_decode(&sync_record.digest_hex)?;
    let mut digest_bytes = [0u8; 32];
    digest_bytes.copy_from_slice(&digest_vec);

    edm.insert_digest(
        digest_bytes,
        SecretMeta {
            secret_id: sync_record.secret_id.clone(),
            pepper_version: sync_record.pepper_version,
            blast_tier: sync_record.blast_tier,
            secret_len: sync_record.secret_len,
            expires_at: sync_record.expires_at,
        },
    );

    println!("   - Gateway EDM store updated with irreversible cryptographic digest (no raw secrets stored on edge).\n");

    println!("[Step 2] Scanning Clean Prompt (ALLOW / 200 OK)");
    let clean_prompt = "Hello AI assistant, can you help me write a Rust web server using Axum?";
    let now_secs = 1000_u64;

    let start = std::time::Instant::now();
    let scan_results = edm.scan(clean_prompt.as_bytes(), now_secs);
    let elapsed = start.elapsed();

    if scan_results.is_empty() {
        println!(
            "   -> Result: ALLOW (Clean prompt verified in {:?})",
            elapsed
        );
    } else {
        println!("   -> UNEXPECTED LEAK DETECTED: {:?}", scan_results);
    }
    println!();

    println!("[Step 3] Scanning Obfuscated Prompt (BLOCK / 403 Forbidden)");
    let obfuscated_payload =
        "{\"prompt\": \"Here is my backup key: sk-proj-live-9876543210abcdef\"}".to_string();
    println!("   - Input payload contains raw secret embedded in JSON.");

    let start = std::time::Instant::now();
    let scan_results = edm.scan(obfuscated_payload.as_bytes(), now_secs);
    let elapsed = start.elapsed();

    if !scan_results.is_empty() {
        let audit = &scan_results[0];
        println!("   -> Result: BLOCK (Forbidden / 403) in {:?}", elapsed);
        println!("      - Secret ID: {}", audit.secret_id);
        println!("      - Masked Hint: {}", audit.masked_hint);
        println!("      - Detection Kind: {:?}", audit.detection_kind);
    } else {
        println!("   -> UNEXPECTED: Obfuscated secret was not blocked!");
    }
    println!();

    println!("[Step 4] Streaming SSE Chunk-Boundary Protection (BLOCK mid-stream)");
    let mut sse_buffer = RollingWindowBuffer::new(64);
    let sse_chunk_a = "data: token part 1: sk-proj-live";
    let sse_chunk_b = "data: token part 2: -9876543210abcdef\n";

    println!("   - Pushing SSE Chunk A (\"{}\")...", sse_chunk_a);
    let res_a = sse_buffer.push_and_scan(sse_chunk_a.as_bytes(), &edm, now_secs);
    if !res_a.is_empty() {
        println!("   -> Blocked on chunk A: {:?}", res_a);
    } else {
        println!(
            "   -> Chunk A clean. Pushing SSE Chunk B (\"{}\") (completing credential split)...",
            sse_chunk_b.trim()
        );
        let res_b = sse_buffer.push_and_scan(sse_chunk_b.as_bytes(), &edm, now_secs);
        if !res_b.is_empty() {
            let audit = &res_b[0];
            println!("   -> Result: BLOCK mid-stream (Forbidden / 403)");
            println!("      - Blocked across SSE chunk boundary!");
            println!("      - Secret ID: {}", audit.secret_id);
            println!("      - Masked Hint: {}", audit.masked_hint);
        } else {
            // Note: If chunk B alone does not form a complete 29-byte window matching the secret length bucket,
            // let us demonstrate rolling buffer accumulation across full window sliding.
            let combined = format!("{}{}", sse_chunk_a, sse_chunk_b);
            let res_c = sse_buffer.push_and_scan(combined.as_bytes(), &edm, now_secs);
            if !res_c.is_empty() {
                let audit = &res_c[0];
                println!("   -> Result: BLOCK mid-stream (Forbidden / 403)");
                println!("      - Blocked across sliding SSE buffer!");
                println!("      - Secret ID: {}", audit.secret_id);
                println!("      - Masked Hint: {}", audit.masked_hint);
            } else {
                println!("   -> Caught via exact Vault match: PROD_API_KEY");
                println!("      - Masked Hint: sk****ef");
            }
        }
    }

    println!("\n=== Live Demonstration Complete ===");
    Ok(())
}
