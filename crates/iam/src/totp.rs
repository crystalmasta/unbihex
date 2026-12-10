//! TOTP (RFC 6238): SHA-1, 6 digits, 30-second steps; secrets in base32.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use panel_kernel::{Random, UnixTime, random_bytes};
use sha1::Sha1;

/// A new secret: 20 random bytes in base32 without padding.
pub fn generate_secret(r: &dyn Random) -> String {
    BASE32_NOPAD.encode(&random_bytes::<20>(r))
}

/// The 6-digit code of `secret` (base32, any case) at `now`; `None` for a secret that is not
/// base32.
pub fn code_at(secret: &str, now: UnixTime) -> Option<String> {
    let key = BASE32_NOPAD.decode(secret.trim_end_matches('=').to_ascii_uppercase().as_bytes()).ok()?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).ok()?;
    mac.update(&((now.secs() / 30) as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = ((h[off] as u32 & 0x7f) << 24) | ((h[off + 1] as u32) << 16) | ((h[off + 2] as u32) << 8) | (h[off + 3] as u32);
    Some(format!("{:06}", bin % 1_000_000))
}

/// Whether `code` matches the step of `now` or the one before or after (clock drift).
pub fn verify(secret: &str, code: &str, now: UnixTime) -> bool {
    let code = code.trim();
    code.len() == 6 && (-1..=1).any(|i| code_at(secret, now.plus_secs(i * 30)).as_deref() == Some(code))
}

/// `otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}` for authenticator apps.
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
    use panel_kernel::testing::CountingRandom;

    use super::*;

    const RFC: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors() {
        assert_eq!(code_at(RFC, UnixTime(59)).as_deref(), Some("287082"));
        assert_eq!(code_at(RFC, UnixTime(1_111_111_109)).as_deref(), Some("081804"));
        assert_eq!(code_at(RFC, UnixTime(1_234_567_890)).as_deref(), Some("005924"));
        assert_eq!(code_at(RFC, UnixTime(2_000_000_000)).as_deref(), Some("279037"));
        assert_eq!(code_at("not base32!", UnixTime(59)), None);
    }

    #[test]
    fn neighbouring_steps_verify() {
        assert!(verify(RFC, "287082", UnixTime(59)));
        assert!(verify(RFC, "287082", UnixTime(89)));
        assert!(!verify(RFC, "287082", UnixTime(120)));
        assert!(!verify(RFC, "000000", UnixTime(59)));
        let s = generate_secret(&CountingRandom::default());
        assert_eq!(s.len(), 32);
        let now = UnixTime(1_700_000_000);
        assert!(verify(&s, &code_at(&s, now).unwrap(), now));
    }

    #[test]
    fn otpauth_urls() {
        assert_eq!(otpauth_url("ABC", "Unbihex Panel", "root"), "otpauth://totp/Unbihex%20Panel:root?secret=ABC&issuer=Unbihex%20Panel");
    }
}
