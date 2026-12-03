use bip39::Mnemonic;
use core::fmt;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletError {
    EntropyUnavailable,
    InvalidEntropy,
    InvalidMnemonic,
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntropyUnavailable => write!(f, "Secure random entropy is unavailable"),
            Self::InvalidEntropy => write!(f, "Invalid BIP39 entropy"),
            Self::InvalidMnemonic => write!(f, "Invalid BIP39 recovery phrase"),
        }
    }
}

impl std::error::Error for WalletError {}

pub fn generate_mnemonic() -> Result<Mnemonic, WalletError> {
    let mut entropy = [0u8; 16];

    if getrandom::fill(&mut entropy).is_err() {
        entropy.zeroize();
        return Err(WalletError::EntropyUnavailable);
    }

    let result = Mnemonic::from_entropy(&entropy);

    entropy.zeroize();

    result.map_err(|_| WalletError::InvalidEntropy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_mnemonic_has_twelve_words() {
        let mnemonic = generate_mnemonic().expect("secure entropy should be available");
        assert_eq!(mnemonic.word_count(), 12);
    }

    #[test]
    fn generated_mnemonic_is_valid() {
        let mnemonic = generate_mnemonic().expect("secure entropy should be available");
        let phrase = mnemonic.to_string();
        let parsed = Mnemonic::parse(&phrase);
        assert!(parsed.is_ok());
    }

    #[test]
    fn bip39_zero_entropy_vector_is_correct() {
        let entropy = [0u8; 16];
        let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
        assert_eq!(
            mnemonic.to_string(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
    }
}

pub fn validate_mnemonic(phrase: &str) -> Result<Mnemonic, WalletError> {
    let mnemonic = Mnemonic::parse_in(bip39::Language::English, phrase)
        .map_err(|_| WalletError::InvalidMnemonic)?;

    if mnemonic.word_count() != 12 {
        return Err(WalletError::InvalidMnemonic);
    }

    Ok(mnemonic)
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    #[test]
    fn accepts_valid_twelve_word_phrase() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(validate_mnemonic(phrase).is_ok());
    }

    #[test]
    fn rejects_invalid_phrase() {
        assert!(validate_mnemonic("invalid recovery phrase").is_err());
    }
}

pub fn derive_seed(mnemonic: &Mnemonic, passphrase: &str) -> zeroize::Zeroizing<[u8; 64]> {
    use unicode_normalization::UnicodeNormalization;
    use zeroize::Zeroizing;

    let normalized_passphrase = Zeroizing::new(passphrase.nfkd().collect::<String>());

    Zeroizing::new(mnemonic.to_seed_normalized(normalized_passphrase.as_str()))
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    #[test]
    fn matches_official_bip39_trezor_vector() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = validate_mnemonic(phrase).unwrap();
        let seed = derive_seed(&mnemonic, "TREZOR");

        let expected: [u8; 64] = [
            0xc5, 0x52, 0x57, 0xc3, 0x60, 0xc0, 0x7c, 0x72, 0x02, 0x9a, 0xeb, 0xc1, 0xb5, 0x3c,
            0x05, 0xed, 0x03, 0x62, 0xad, 0xa3, 0x8e, 0xad, 0x3e, 0x3e, 0x9e, 0xfa, 0x37, 0x08,
            0xe5, 0x34, 0x95, 0x53, 0x1f, 0x09, 0xa6, 0x98, 0x75, 0x99, 0xd1, 0x82, 0x64, 0xc1,
            0xe1, 0xc9, 0x2f, 0x2c, 0xf1, 0x41, 0x63, 0x0c, 0x7a, 0x3c, 0x4a, 0xb7, 0xc8, 0x1b,
            0x2f, 0x00, 0x16, 0x98, 0xe7, 0x46, 0x3b, 0x04,
        ];

        assert_eq!(&seed[..], &expected[..]);
    }

    #[test]
    fn normalizes_equivalent_unicode_passphrases() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = validate_mnemonic(phrase).unwrap();

        let seed_composed = derive_seed(&mnemonic, "\u{00e9}");
        let seed_decomposed = derive_seed(&mnemonic, "e\u{0301}");

        assert_eq!(&seed_composed[..], &seed_decomposed[..]);
    }
}
