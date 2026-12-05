#![forbid(unsafe_code)]

//! Format-preserving sanitization for replay sampling and privacy-compliant node-side redaction.

/// Deterministic length- and character-class-preserving redactor.
///
/// Replaces sensitive tokens without collapsing payload length or character types
/// (unlike naive `***` masking), preserving WAF rule matching fidelity during replay.
#[derive(Debug, Clone)]
pub struct FormatPreservingSanitizer {
    salt: u64,
}

impl FormatPreservingSanitizer {
    pub fn new(salt: u64) -> Self {
        Self { salt }
    }

    /// Deterministically transforms ASCII bytes keeping byte length and character class
    /// (`0-9`, `a-z`, `A-Z`; punctuation and non-ASCII bytes are kept unchanged).
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        let mut state = self.salt ^ (input.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);

        for &b in input {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407 ^ u64::from(b));
            let mapped = match b {
                b'0'..=b'9' => b'0' + ((state >> 32) % 10) as u8,
                b'a'..=b'z' => b'a' + ((state >> 32) % 26) as u8,
                b'A'..=b'Z' => b'A' + ((state >> 32) % 26) as u8,
                other => other,
            };
            out.push(mapped);
        }
        out
    }

    /// Redacts sensitive HTTP header values (Cookie, Authorization, X-Api-Key, Token).
    pub fn redact_header_value(&self, name: &str, value: &[u8]) -> Vec<u8> {
        if is_sensitive_header(name) {
            self.redact_bytes(value)
        } else {
            value.to_vec()
        }
    }
}

pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "cookie"
        || lower == "set-cookie"
        || lower == "authorization"
        || lower == "proxy-authorization"
        || lower.contains("token")
        || lower.contains("api-key")
        || lower.contains("secret")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_is_deterministic_and_preserves_length_and_classes() {
        let sanitizer = FormatPreservingSanitizer::new(42);
        let original = b"Bearer eyJhbGciOiJIUzI1NiJ9.123456";
        let r1 = sanitizer.redact_header_value("Authorization", original);
        let r2 = sanitizer.redact_header_value("Authorization", original);

        assert_eq!(r1, r2);
        assert_eq!(r1.len(), original.len());
        assert_ne!(r1, original);
        assert_eq!(r1[6], b' ');
        assert_eq!(r1[27], b'.');
        for (&orig, &red) in original.iter().zip(r1.iter()) {
            assert_eq!(orig.is_ascii_digit(), red.is_ascii_digit());
            assert_eq!(orig.is_ascii_lowercase(), red.is_ascii_lowercase());
            assert_eq!(orig.is_ascii_uppercase(), red.is_ascii_uppercase());
        }
    }
}
