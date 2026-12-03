use argon2::{Algorithm, Argon2, ParamsBuilder, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use core::fmt;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"SZWLLET1";
const VERSION: u8 = 1;
const KDF_PROFILE: u8 = 1;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

const HEADER_LEN: usize = 54;
const MAX_PASSWORD_LEN: usize = 1024;
const MAX_PLAINTEXT_LEN: usize = 12 * 1024 * 1024;

const MEMORY_COST: u32 = 19 * 1024;
const TIME_COST: u32 = 2;
const PARALLELISM: u32 = 1;
const KEY_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionError {
    InvalidPassword,
    InvalidFormat,
    UnsupportedVersion,
    UnsupportedKdfProfile,
    EntropyUnavailable,
    KdfFailure,
    EncryptionFailure,
    AuthenticationFailed,
    InputTooLarge,
}

impl fmt::Display for EncryptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPassword => write!(f, "Invalid wallet password"),
            Self::InvalidFormat => write!(f, "Invalid encrypted wallet format"),
            Self::UnsupportedVersion => write!(f, "Unsupported wallet file version"),
            Self::UnsupportedKdfProfile => write!(f, "Unsupported KDF profile"),
            Self::EntropyUnavailable => write!(f, "Secure random entropy is unavailable"),
            Self::KdfFailure => write!(f, "Key derivation failed"),
            Self::EncryptionFailure => write!(f, "Wallet encryption failed"),
            Self::AuthenticationFailed => write!(f, "Wallet authentication failed"),
            Self::InputTooLarge => write!(f, "Wallet input exceeds the allowed size"),
        }
    }
}

impl std::error::Error for EncryptionError {}

fn derive_encryption_key(
    password: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, EncryptionError> {
    let params = ParamsBuilder::new()
        .m_cost(MEMORY_COST)
        .t_cost(TIME_COST)
        .p_cost(PARALLELISM)
        .output_len(KEY_LEN)
        .build()
        .map_err(|_| EncryptionError::KdfFailure)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);

    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|_| EncryptionError::KdfFailure)?;

    Ok(key)
}

fn validate_password(password: &str) -> Result<(), EncryptionError> {
    if password.is_empty() {
        return Err(EncryptionError::InvalidPassword);
    }

    if password.len() > MAX_PASSWORD_LEN {
        return Err(EncryptionError::InputTooLarge);
    }

    Ok(())
}

pub fn encrypt(plaintext: &[u8], password: &str) -> Result<Vec<u8>, EncryptionError> {
    validate_password(password)?;

    if plaintext.is_empty() {
        return Err(EncryptionError::InvalidFormat);
    }

    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(EncryptionError::InputTooLarge);
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];

    getrandom::fill(&mut salt).map_err(|_| EncryptionError::EntropyUnavailable)?;

    getrandom::fill(&mut nonce_bytes).map_err(|_| EncryptionError::EntropyUnavailable)?;

    let key = derive_encryption_key(password, &salt)?;

    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| EncryptionError::EncryptionFailure)?;

    let ciphertext_len = plaintext
        .len()
        .checked_add(TAG_LEN)
        .ok_or(EncryptionError::InputTooLarge)?;

    let ciphertext_len_u32 =
        u32::try_from(ciphertext_len).map_err(|_| EncryptionError::InputTooLarge)?;

    let mut header = [0u8; HEADER_LEN];

    header[0..8].copy_from_slice(MAGIC);
    header[8] = VERSION;
    header[9] = KDF_PROFILE;
    header[10..26].copy_from_slice(&salt);
    header[26..50].copy_from_slice(&nonce_bytes);
    header[50..54].copy_from_slice(&ciphertext_len_u32.to_be_bytes());

    let nonce =
        XNonce::try_from(&nonce_bytes[..]).map_err(|_| EncryptionError::EncryptionFailure)?;

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| EncryptionError::EncryptionFailure)?;

    if ciphertext.len() != ciphertext_len {
        return Err(EncryptionError::EncryptionFailure);
    }

    let mut output = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    output.extend_from_slice(&header);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

pub fn decrypt(encrypted: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, EncryptionError> {
    validate_password(password)?;

    if encrypted.len() < HEADER_LEN + TAG_LEN {
        return Err(EncryptionError::InvalidFormat);
    }

    if encrypted.len() > HEADER_LEN + MAX_PLAINTEXT_LEN + TAG_LEN {
        return Err(EncryptionError::InputTooLarge);
    }

    let header = &encrypted[..HEADER_LEN];

    if &header[0..8] != MAGIC {
        return Err(EncryptionError::InvalidFormat);
    }

    if header[8] != VERSION {
        return Err(EncryptionError::UnsupportedVersion);
    }

    if header[9] != KDF_PROFILE {
        return Err(EncryptionError::UnsupportedKdfProfile);
    }

    let salt = &header[10..26];
    let nonce_bytes = &header[26..50];

    let declared_len = u32::from_be_bytes(
        header[50..54]
            .try_into()
            .map_err(|_| EncryptionError::InvalidFormat)?,
    ) as usize;

    let ciphertext = &encrypted[HEADER_LEN..];

    if declared_len != ciphertext.len()
        || !(TAG_LEN..=MAX_PLAINTEXT_LEN + TAG_LEN).contains(&declared_len)
    {
        return Err(EncryptionError::InvalidFormat);
    }

    let key = derive_encryption_key(password, salt)?;

    let cipher =
        XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| EncryptionError::KdfFailure)?;

    let nonce = XNonce::try_from(nonce_bytes).map_err(|_| EncryptionError::InvalidFormat)?;

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| EncryptionError::AuthenticationFailed)?,
    );

    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(EncryptionError::InvalidFormat);
    }

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_round_trip() {
        let plaintext = b"SOLZIN wallet recovery data";
        let encrypted = encrypt(plaintext, "StrongPassword123!").unwrap();
        let decrypted = decrypt(&encrypted, "StrongPassword123!").unwrap();

        assert_eq!(&decrypted[..], plaintext);
    }

    #[test]
    fn rejects_wrong_password() {
        let encrypted = encrypt(b"wallet secret", "CorrectPassword123!").unwrap();
        let result = decrypt(&encrypted, "WrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::AuthenticationFailed)));
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let mut encrypted = encrypt(b"wallet secret", "StrongPassword123!").unwrap();
        let last_index = encrypted.len() - 1;
        encrypted[last_index] ^= 0x01;

        let result = decrypt(&encrypted, "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::AuthenticationFailed)));
    }

    #[test]
    fn accepts_maximum_plaintext_size() {
        let plaintext = vec![0x5Au8; MAX_PLAINTEXT_LEN];
        let encrypted = encrypt(&plaintext, "StrongPassword123!").unwrap();
        let decrypted = decrypt(&encrypted, "StrongPassword123!").unwrap();

        assert_eq!(decrypted.len(), MAX_PLAINTEXT_LEN);
        assert_eq!(&decrypted[..], &plaintext[..]);
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    #[test]
    fn rejects_oversized_encrypted_wallet() {
        let encrypted = vec![0u8; HEADER_LEN + MAX_PLAINTEXT_LEN + TAG_LEN + 1];
        let result = decrypt(&encrypted, "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::InputTooLarge)));
    }

    #[test]
    fn generates_unique_salt_and_nonce() {
        let first = encrypt(b"wallet secret", "StrongPassword123!").unwrap();
        let second = encrypt(b"wallet secret", "StrongPassword123!").unwrap();

        assert_ne!(&first[10..26], &second[10..26]);
        assert_ne!(&first[26..50], &second[26..50]);
    }

    #[test]
    fn rejects_unsupported_kdf_profile() {
        let mut encrypted = encrypt(b"wallet secret", "StrongPassword123!").unwrap();
        encrypted[9] = KDF_PROFILE + 1;

        let result = decrypt(&encrypted, "StrongPassword123!");

        assert!(matches!(
            result,
            Err(EncryptionError::UnsupportedKdfProfile)
        ));
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut encrypted = encrypt(b"wallet secret", "StrongPassword123!").unwrap();
        encrypted[8] = VERSION + 1;

        let result = decrypt(&encrypted, "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::UnsupportedVersion)));
    }

    #[test]
    fn rejects_invalid_magic() {
        let mut encrypted = encrypt(b"wallet secret", "StrongPassword123!").unwrap();
        encrypted[0] ^= 0x01;

        let result = decrypt(&encrypted, "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::InvalidFormat)));
    }

    #[test]
    fn rejects_empty_plaintext() {
        let result = encrypt(b"", "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::InvalidFormat)));
    }

    #[test]
    fn rejects_oversized_plaintext() {
        let plaintext = vec![0u8; MAX_PLAINTEXT_LEN + 1];
        let result = encrypt(&plaintext, "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::InputTooLarge)));
    }

    #[test]
    fn rejects_truncated_encrypted_wallet() {
        let result = decrypt(&[0u8; 20], "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::InvalidFormat)));
    }

    #[test]
    fn rejects_tampered_salt() {
        let mut encrypted = encrypt(b"wallet secret", "StrongPassword123!").unwrap();
        encrypted[10] ^= 0x01;

        let result = decrypt(&encrypted, "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::AuthenticationFailed)));
    }

    #[test]
    fn rejects_tampered_nonce() {
        let mut encrypted = encrypt(b"wallet secret", "StrongPassword123!").unwrap();
        encrypted[26] ^= 0x01;

        let result = decrypt(&encrypted, "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::AuthenticationFailed)));
    }

    #[test]
    fn rejects_empty_password() {
        let result = encrypt(b"wallet secret", "");

        assert!(matches!(result, Err(EncryptionError::InvalidPassword)));
    }

    #[test]
    fn rejects_invalid_ciphertext_length() {
        let mut encrypted = encrypt(b"wallet secret", "StrongPassword123!").unwrap();
        encrypted[53] ^= 0x01;

        let result = decrypt(&encrypted, "StrongPassword123!");

        assert!(matches!(result, Err(EncryptionError::InvalidFormat)));
    }
}
