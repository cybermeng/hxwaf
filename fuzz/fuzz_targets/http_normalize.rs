#![no_main]

use libfuzzer_sys::fuzz_target;
use hxwaf_core::CompatProfile;
use hxwaf_normalize::{bounded_percent_decode, validate_headers};

fuzz_target!(|data: &[u8]| {
    let _ = bounded_percent_decode(data, 3);
    if let Ok(text) = std::str::from_utf8(data) {
        let headers: Vec<(&str, &str)> = text
            .lines()
            .filter_map(|line| line.split_once(':'))
            .collect();
        let _ = validate_headers(&headers, CompatProfile::Balanced);
        let _ = validate_headers(&headers, CompatProfile::Strict);
    }
});
