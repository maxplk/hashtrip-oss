use hashtrip_core::types::format_masked_hint;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreflightFinding {
    pub byte_offset: usize,
    pub masked_hint: String,
    pub detection_reason: String,
}

#[derive(Debug, Clone)]
pub struct PreflightScanner {
    heuristic_prefixes: Vec<&'static str>,
    min_b64_len: usize,
    min_b64_entropy: f64,
}

impl PreflightScanner {
    pub fn new() -> Self {
        Self {
            heuristic_prefixes: vec!["sk-", "AKIA", "ghp_", "gho_", "xoxb-", "xoxp-", "AIza"],
            min_b64_len: 20,
            min_b64_entropy: 4.5,
        }
    }

    pub fn scan(&self, input: &str) -> Vec<PreflightFinding> {
        let bytes = input.as_bytes();
        let mut findings = Vec::new();
        let len = bytes.len();

        if len < 8 {
            return findings;
        }

        // 1. Check heuristic prefixes
        for &prefix in &self.heuristic_prefixes {
            let p_bytes = prefix.as_bytes();
            let p_len = p_bytes.len();
            if len >= p_len {
                for i in 0..=(len - p_len) {
                    if &bytes[i..i + p_len] == p_bytes {
                        // Extract token substring up to whitespace or end
                        let mut end = i;
                        while end < len {
                            let b = bytes[end];
                            if b.is_ascii_whitespace()
                                || b == b'"'
                                || b == b'\''
                                || b == b','
                                || b == b';'
                                || b == b'}'
                                || b == b']'
                            {
                                break;
                            }
                            end += 1;
                        }
                        let token = &bytes[i..end];
                        // Only trigger if token is reasonably long (e.g. >= 12 chars or prefix + meaningful body)
                        if token.len() >= 12 {
                            let finding = PreflightFinding {
                                byte_offset: i,
                                masked_hint: format_masked_hint(token),
                                detection_reason: format!("Prefix heuristic: {}", prefix),
                            };
                            if !findings
                                .iter()
                                .any(|f: &PreflightFinding| f.byte_offset == i)
                            {
                                findings.push(finding);
                            }
                        }
                    }
                }
            }
        }

        // 2. Check high-entropy base64 tokens
        let mut i = 0;
        while i < len {
            if is_base64_alphanumeric(bytes[i]) {
                let start = i;
                while i < len && is_base64_alphanumeric(bytes[i]) {
                    i += 1;
                }
                let token_len = i - start;
                if token_len >= self.min_b64_len {
                    let token = &bytes[start..i];
                    let entropy = shannon_entropy(token);
                    if entropy >= self.min_b64_entropy {
                        let finding = PreflightFinding {
                            byte_offset: start,
                            masked_hint: format_masked_hint(token),
                            detection_reason: format!(
                                "High-entropy token (entropy: {:.2})",
                                entropy
                            ),
                        };
                        if !findings
                            .iter()
                            .any(|f: &PreflightFinding| f.byte_offset == start)
                        {
                            findings.push(finding);
                        }
                    }
                }
            } else {
                i += 1;
            }
        }

        findings
    }
}

impl Default for PreflightScanner {
    fn default() -> Self {
        Self::new()
    }
}

fn is_base64_alphanumeric(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'/' || b == b'+'
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_preflight_scanner_clean() {
        let scanner = PreflightScanner::new();
        let clean = "Hello world, this is a completely normal sentence with no secrets.";
        assert!(scanner.scan(clean).is_empty());
    }

    #[test]
    fn tests_preflight_scanner_prefixes() {
        let scanner = PreflightScanner::new();
        let payload = "My api key is sk-proj-1234567890abcdefghijklmnopqrstuvwxyz here.";
        let findings = scanner.scan(payload);
        assert!(!findings.is_empty());
        assert!(findings[0].detection_reason.contains("sk-"));
        assert_eq!(findings[0].masked_hint, "sk****yz");
    }

    #[test]
    fn tests_preflight_scanner_high_entropy() {
        let scanner = PreflightScanner::new();
        let payload = "token=4Jv9xK2mQ8wZ1yL5n3p7sR6tB0vF4dH2j";
        let findings = scanner.scan(payload);
        assert!(!findings.is_empty());
        assert!(findings
            .iter()
            .any(|f| f.detection_reason.contains("High-entropy")));
    }

    #[test]
    fn tests_preflight_scanner_short_ignored() {
        let scanner = PreflightScanner::new();
        let payload = "short sk-abc";
        let findings = scanner.scan(payload);
        assert!(findings.is_empty());
    }
}
