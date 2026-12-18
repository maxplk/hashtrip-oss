use criterion::{black_box, criterion_group, criterion_main, Criterion};
use hashtrip_core::edm::EdmEngine;
use hashtrip_core::normalizer::normalize_payload;
use hashtrip_core::sse_buffer::RollingWindowBuffer;
use hashtrip_core::types::{BlastRadiusTier, SecretMeta};

fn bench_normalization(c: &mut Criterion) {
    let clean_payload = b"Hello world, this is a standard prompt payload for benchmarking normalization throughput and efficiency.".repeat(100);
    let obfuscated = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &clean_payload);
    let obfuscated_bytes = obfuscated.as_bytes();

    c.bench_function("normalize_clean_10kb", |b| {
        b.iter(|| {
            black_box(normalize_payload(black_box(&clean_payload)))
        })
    });

    c.bench_function("normalize_obfuscated_base64", |b| {
        b.iter(|| {
            black_box(normalize_payload(black_box(obfuscated_bytes)))
        })
    });
}

fn bench_edm_scan(c: &mut Criterion) {
    let engine = EdmEngine::new();
    engine.set_pepper(1, b"bench-pepper");

    let lengths = [12, 16, 20, 24, 28, 32, 36, 40, 48, 64];
    for (idx, &len) in lengths.iter().enumerate() {
        let secret = vec![b'x'; len];
        if let Some(digest) = engine.compute_digest(1, &secret) {
            engine.insert_digest(
                digest,
                SecretMeta {
                    secret_id: format!("sec_{idx}"),
                    pepper_version: 1,
                    blast_tier: BlastRadiusTier::AutoRevoke,
                    secret_len: len,
                    expires_at: None,
                },
            );
        }
    }

    let clean_prompt = b"This is a 10kb clean evaluation prompt without any secrets whatsoever. ".repeat(150);
    let mut leak_prompt = clean_prompt.clone();
    leak_prompt.extend_from_slice(b" secret is ");
    leak_prompt.extend_from_slice(&[b'x'; 32]);
    leak_prompt.extend_from_slice(b" end.");

    c.bench_function("edm_scan_clean_10kb", |b| {
        b.iter(|| {
            black_box(engine.scan(black_box(&clean_prompt), 1000))
        })
    });

    c.bench_function("edm_scan_leak_10kb", |b| {
        b.iter(|| {
            black_box(engine.scan(black_box(&leak_prompt), 1000))
        })
    });
}

fn bench_sse_buffer(c: &mut Criterion) {
    let engine = EdmEngine::new();
    engine.set_pepper(1, b"bench-pepper");
    let secret = b"sk_live_benchmarksecret123456";
    let digest = engine.compute_digest(1, secret).unwrap();
    engine.insert_digest(
        digest,
        SecretMeta {
            secret_id: "sec_sse_bench".to_string(),
            pepper_version: 1,
            blast_tier: BlastRadiusTier::AutoRevoke,
            secret_len: secret.len(),
            expires_at: None,
        },
    );

    let chunk1 = b"data: {\"chunk\": \"sk_live_bench";
    let chunk2_real = b"marksecret123456\"}\n\n";

    c.bench_function("sse_buffer_push_and_scan", |b| {
        b.iter(|| {
            let mut buf = RollingWindowBuffer::new(128);
            black_box(buf.push_and_scan(black_box(chunk1), black_box(&engine), 1000));
            black_box(buf.push_and_scan(black_box(chunk2_real), black_box(&engine), 1000))
        })
    });
}

criterion_group!(
    benches,
    bench_normalization,
    bench_edm_scan,
    bench_sse_buffer
);
criterion_main!(benches);
