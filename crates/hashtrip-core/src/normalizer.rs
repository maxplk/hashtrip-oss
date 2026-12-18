use base64::Engine;

/// Maximum recursion depth for Base64 and Hex decoding layers.
pub const MAX_DECODE_DEPTH: usize = 2;

/// Normalized byte representations derived from an incoming payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedVariants {
    pub variants: Vec<Vec<u8>>,
}

/// Produces canonical byte variants (raw, quote/JSON-unescaped, URL-decoded, and up to 2 layers
/// of Base64/Hex decoding) while deduplicating identical byte sequences.
pub fn normalize_payload(input: &[u8]) -> NormalizedVariants {
    let mut candidates: Vec<Vec<u8>> = Vec::with_capacity(8);

    // 1. Raw bytes
    push_unique(&mut candidates, input.to_vec());

    // 2. Quote, newline, and common JSON escape stripped
    let unescaped_json = strip_quotes_and_json_escapes(input);
    push_unique(&mut candidates, unescaped_json.clone());

    // 3. URL-decoded (%40 -> @, etc.)
    let decoded_url = urlencoding::decode_binary(input);
    push_unique(&mut candidates, decoded_url.into_owned());
    let decoded_unescaped_url = urlencoding::decode_binary(&unescaped_json);
    push_unique(&mut candidates, decoded_unescaped_url.into_owned());

    // 4. Recursive Base64 & Hex decoded variants (up to 2 layers deep)
    let mut frontier: Vec<Vec<u8>> = candidates.clone();
    for _depth in 0..MAX_DECODE_DEPTH {
        let mut next_frontier: Vec<Vec<u8>> = Vec::new();
        for item in &frontier {
            if let Some(b64) = try_decode_base64(item) {
                if push_unique(&mut candidates, b64.clone()) {
                    next_frontier.push(b64);
                }
            }
            if let Some(hex) = try_decode_hex(item) {
                if push_unique(&mut candidates, hex.clone()) {
                    next_frontier.push(hex);
                }
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        frontier = next_frontier;
    }

    NormalizedVariants {
        variants: candidates,
    }
}

fn push_unique(target: &mut Vec<Vec<u8>>, candidate: Vec<u8>) -> bool {
    if candidate.is_empty() || target.iter().any(|existing| existing == &candidate) {
        return false;
    }
    target.push(candidate);
    true
}

fn strip_quotes_and_json_escapes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'"' | b'\'' | b'\n' | b'\r' => {
                i += 1;
            }
            b'\\' if i + 1 < input.len() => match input[i + 1] {
                b'"' | b'\'' | b'n' | b'r' | b't' | b'\\' | b'/' => {
                    if input[i + 1] == b't' {
                        out.push(b'\t');
                    }
                    i += 2;
                }
                _ => {
                    out.push(input[i]);
                    i += 1;
                }
            },
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

fn try_decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    let trimmed: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if trimmed.len() < 8 {
        return None;
    }
    let engine = base64::engine::general_purpose::STANDARD;
    let decoded = engine.decode(&trimmed).ok()?;
    if decoded.is_empty() || decoded == trimmed {
        return None;
    }
    Some(decoded)
}

fn try_decode_hex(input: &[u8]) -> Option<Vec<u8>> {
    let trimmed: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let hex_slice = trimmed.strip_prefix(b"0x").unwrap_or(&trimmed);
    if hex_slice.len() < 16 || !hex_slice.len().is_multiple_of(2) {
        return None;
    }
    if !hex_slice.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(hex_slice.len() / 2);
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for pair in hex_slice.chunks_exact(2) { #[allow(clippy::chunks_exact_to_as_chunks)]
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_nested_base64_and_url_encoding() {
        let secret = b"AKIAIOSFODNN7EXAMPLE";
        let b64_layer1 = base64::engine::general_purpose::STANDARD.encode(secret);
        let b64_layer2 = base64::engine::general_purpose::STANDARD.encode(b64_layer1.as_bytes());
        let norm = normalize_payload(b64_layer2.as_bytes());
        assert!(norm.variants.iter().any(|v| v == secret));

        let url_encoded = b"user%40example.com%3Apass%21123";
        let norm_url = normalize_payload(url_encoded);
        assert!(norm_url
            .variants
            .iter()
            .any(|v| v == b"user@example.com:pass!123"));
    }

    #[test]
    fn strips_json_escapes_and_quotes() {
        let payload = br#"{"token": "ghp_1234567890abcdef\"quoted\"\n"}"#;
        let norm = normalize_payload(payload);
        assert!(norm
            .variants
            .iter()
            .any(|v| v.windows(16).any(|w| w == b"ghp_1234567890ab")));
    }
}
