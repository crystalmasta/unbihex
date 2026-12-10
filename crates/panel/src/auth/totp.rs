//! TOTP (RFC 6238): SHA-1, 6 digits, 30-second steps; secrets in base32.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use data_encoding::BASE32_NOPAD;

/// A new secret: 20 random bytes, base32 without padding (`data_encoding::BASE32_NOPAD`).
pub fn generate_secret() -> String {
    let bytes: [u8; 20] = rand::random();
    BASE32_NOPAD.encode(&bytes)
}

/// The 6-digit code of `secret` (base32, case-insensitive, no padding) at unix time `now`:
/// counter = now / 30 as big-endian u64, HMAC-SHA1, dynamic truncation (RFC 4226), mod 10^6,
/// zero-padded. `None` for a secret that is not base32.
pub fn code_at(secret: &str, now: i64) -> Option<String> {
    let key = BASE32_NOPAD.decode(secret.trim_end_matches('=').to_ascii_uppercase().as_bytes()).ok()?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).ok()?;
    mac.update(&((now / 30) as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = ((h[off] as u32 & 0x7f) << 24) | ((h[off + 1] as u32) << 16) | ((h[off + 2] as u32) << 8) | (h[off + 3] as u32);
    Some(format!("{:06}", bin % 1_000_000))
}

/// Whether `code` matches the step of `now` or the one before or after (clock drift).
pub fn verify(secret: &str, code: &str, now: i64) -> bool {
    let code = code.trim();
    code.len() == 6 && (-1..=1).any(|i| code_at(secret, now + i * 30).as_deref() == Some(code))
}

/// `otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}` for authenticator apps;
/// issuer and account percent-encoded (spaces as %20).
pub fn otpauth_url(secret: &str, issuer: &str, account: &str) -> String {
    fn enc(s: &str) -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    }
    let issuer = enc(issuer);
    format!("otpauth://totp/{issuer}:{}?secret={secret}&issuer={issuer}", enc(account))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B, SHA-1, secret "12345678901234567890", last 6 digits.
    const RFC: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors() {
        assert_eq!(code_at(RFC, 59).as_deref(), Some("287082"));
        assert_eq!(code_at(RFC, 1_111_111_109).as_deref(), Some("081804"));
        assert_eq!(code_at(RFC, 1_234_567_890).as_deref(), Some("005924"));
        assert_eq!(code_at(RFC, 2_000_000_000).as_deref(), Some("279037"));
        assert_eq!(code_at("not base32!", 59), None);
    }

    #[test]
    fn neighbouring_steps_verify() {
        assert!(verify(RFC, "287082", 59));
        assert!(verify(RFC, "287082", 59 + 30));
        assert!(!verify(RFC, "287082", 59 + 60));
        assert!(!verify(RFC, "000000", 59));
        let s = generate_secret();
        assert_eq!(s.len(), 32);
        assert!(verify(&s, &code_at(&s, 1_700_000_000).unwrap(), 1_700_000_000));
    }

    #[test]
    fn otpauth_urls() {
        assert_eq!(otpauth_url("ABC", "Unbihex Panel", "root"), "otpauth://totp/Unbihex%20Panel:root?secret=ABC&issuer=Unbihex%20Panel");
    }
}
