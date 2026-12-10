//! Password hashes: bcrypt, so hashes imported from Marzban (passlib `$2b$`) keep working.

/// Shortest password the panel accepts.
pub const MIN_PASSWORD_LEN: usize = 8;

/// bcrypt hash with cost 12 (`bcrypt::hash`).
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    bcrypt::hash(password, 12).map_err(Into::into)
}

/// Whether `password` matches `hash` (`bcrypt::verify`); false on a malformed hash.
pub fn verify_password(password: &str, hash: &str) -> bool {
    bcrypt::verify(password, hash).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_verify() {
        let h = hash_password("correct horse").unwrap();
        assert!(h.starts_with("$2b$12$"));
        assert!(verify_password("correct horse", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "not a hash"));
    }
}
