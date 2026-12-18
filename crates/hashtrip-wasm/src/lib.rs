pub mod scanner;

pub use scanner::{PreflightFinding, PreflightScanner};

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

#[cfg_attr(feature = "wasm", wasm_bindgen)]
pub fn scan_preflight_json(input: &str) -> String {
    let scanner = PreflightScanner::new();
    let findings = scanner.scan(input);
    serde_json::to_string(&findings).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_wasm_json_wrapper() {
        let json_res = scan_preflight_json("Here is ghp_abcdef1234567890xyz token");
        assert!(json_res.contains("ghp_"));
        assert!(
            json_res.contains("gh****yz")
                || json_res.contains("mask")
                || json_res.contains("masked_hint")
        );
    }
}
