//! Time-based one-time passwords (RFC 6238: HMAC-SHA1, 30 second steps, 6 digits), as
//! authenticator apps expect.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

const STEP: i64 = 30;

/// A new 160-bit secret, Base32 encoded.
pub fn generate_secret() -> String {
    let seed = Sha256::digest(laravel::str::random(64).as_bytes());
    BASE32_NOPAD.encode(&seed[..20])
}

pub fn otpauth_url(issuer: &str, account: &str, secret: &str) -> String {
    let encode = |text: &str| text.replace('%', "%25").replace(' ', "%20").replace(':', "%3A").replace('@', "%40");
    format!("otpauth://totp/{}:{}?secret={secret}&issuer={}&algorithm=SHA1&digits=6&period=30", encode(issuer), encode(account), encode(issuer))
}

/// The code for the 30 second step that `unix_time` falls in.
pub fn code_at(secret: &str, unix_time: i64) -> Option<String> {
    let key = BASE32_NOPAD.decode(secret.trim().to_ascii_uppercase().as_bytes()).ok()?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).ok()?;
    mac.update(&((unix_time / STEP) as u64).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let value = u32::from_be_bytes([digest[offset], digest[offset + 1], digest[offset + 2], digest[offset + 3]]) & 0x7fff_ffff;
    Some(format!("{:06}", value % 1_000_000))
}

/// Accepts the current step and one either side, for clocks that are slightly off.
pub fn verify(secret: &str, code: &str) -> bool {
    let code = code.trim();
    let now = crate::now().as_second();
    code.len() == 6 && [-1, 0, 1].iter().any(|step| code_at(secret, now + step * STEP).as_deref() == Some(code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_rfc_6238_test_vectors() {
        // The RFC's SHA-1 secret is the ASCII text "12345678901234567890".
        let secret = BASE32_NOPAD.encode(b"12345678901234567890");
        assert_eq!(code_at(&secret, 59).as_deref(), Some("287082"));
        assert_eq!(code_at(&secret, 1_111_111_109).as_deref(), Some("081804"));
        assert_eq!(code_at(&secret, 20_000_000_000).as_deref(), Some("353130"));
    }
}
