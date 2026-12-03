use crate::blockchain::{
    chain::CHAIN_ID,
    transaction::{SignedTransaction, Transaction, derive_address},
};
use core::fmt;
use zeroize::{Zeroize, Zeroizing};

const HARDENED_OFFSET: u32 = 1 << 31;
const MASTER_KEY: &[u8] = b"ed25519 seed";
const MAX_PATH_LENGTH: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slip10Error {
    HmacFailure,
    InvalidChildIndex,
    InvalidPathLength,
    InvalidSeedLength,
}

impl fmt::Display for Slip10Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HmacFailure => write!(f, "Key derivation failed"),
            Self::InvalidChildIndex => write!(f, "Ed25519 requires hardened child indices"),
            Self::InvalidPathLength => write!(f, "Derivation path exceeds the maximum length"),
            Self::InvalidSeedLength => write!(f, "Seed length must be between 16 and 64 bytes"),
        }
    }
}

impl std::error::Error for Slip10Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletSigningError {
    WrongNetwork,
    InvalidTransaction,
    SenderMismatch,
}

impl fmt::Display for WalletSigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongNetwork => write!(f, "Transaction belongs to another network"),
            Self::InvalidTransaction => write!(f, "Transaction is invalid"),
            Self::SenderMismatch => write!(f, "Transaction sender does not match wallet"),
        }
    }
}

impl std::error::Error for WalletSigningError {}

use ed25519_dalek::SigningKey;
pub struct ExtendedPrivateKey {
    private_key: Zeroizing<[u8; 32]>,
    chain_code: Zeroizing<[u8; 32]>,
}

impl ExtendedPrivateKey {
    fn to_signing_key(&self) -> SigningKey {
        let secret = Zeroizing::new(*self.private_key);
        SigningKey::from_bytes(&secret)
    }

    pub fn to_address(&self) -> String {
        let signing_key = self.to_signing_key();
        derive_address(&signing_key.verifying_key())
    }

    pub fn sign_transaction(
        &self,
        transaction: Transaction,
    ) -> Result<SignedTransaction, WalletSigningError> {
        if transaction.chain_id != CHAIN_ID {
            return Err(WalletSigningError::WrongNetwork);
        }

        if !transaction.is_valid() {
            return Err(WalletSigningError::InvalidTransaction);
        }

        let signing_key = self.to_signing_key();
        let wallet_address = derive_address(&signing_key.verifying_key());

        if transaction.sender != wallet_address {
            return Err(WalletSigningError::SenderMismatch);
        }

        Ok(SignedTransaction::new(transaction, &signing_key))
    }
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<Zeroizing<[u8; 64]>, Slip10Error> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2_11::Sha512;

    let mut mac = Hmac::<Sha512>::new_from_slice(key).map_err(|_| Slip10Error::HmacFailure)?;

    mac.update(data);

    let mut result = mac.finalize().into_bytes();
    let mut output = Zeroizing::new([0u8; 64]);
    output.copy_from_slice(result.as_slice());
    result.as_mut_slice().zeroize();

    Ok(output)
}

pub fn derive_master(seed: &[u8]) -> Result<ExtendedPrivateKey, Slip10Error> {
    if !(16..=64).contains(&seed.len()) {
        return Err(Slip10Error::InvalidSeedLength);
    }

    let output = hmac_sha512(MASTER_KEY, seed)?;

    let mut private_key = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);

    private_key.copy_from_slice(&output[..32]);
    chain_code.copy_from_slice(&output[32..]);

    Ok(ExtendedPrivateKey {
        private_key,
        chain_code,
    })
}

pub fn derive_child(
    parent: &ExtendedPrivateKey,
    index: u32,
) -> Result<ExtendedPrivateKey, Slip10Error> {
    if index < HARDENED_OFFSET {
        return Err(Slip10Error::InvalidChildIndex);
    }

    let mut data = Zeroizing::new([0u8; 37]);
    data[0] = 0;
    data[1..33].copy_from_slice(&parent.private_key[..]);
    data[33..37].copy_from_slice(&index.to_be_bytes());

    let output = hmac_sha512(&parent.chain_code[..], &data[..])?;

    let mut private_key = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);

    private_key.copy_from_slice(&output[..32]);
    chain_code.copy_from_slice(&output[32..]);

    Ok(ExtendedPrivateKey {
        private_key,
        chain_code,
    })
}

pub fn derive_path(seed: &[u8], path: &[u32]) -> Result<ExtendedPrivateKey, Slip10Error> {
    if path.len() > MAX_PATH_LENGTH {
        return Err(Slip10Error::InvalidPathLength);
    }

    let mut current = derive_master(seed)?;

    for &index in path {
        current = derive_child(&current, index)?;
    }

    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn derived_address_matches_blockchain_address_format() {
        let seed = [0u8; 16];
        let key = derive_path(&seed, &[HARDENED_OFFSET]).unwrap();
        let signing_key = key.to_signing_key();
        let expected = crate::blockchain::transaction::derive_address(&signing_key.verifying_key());
        let address = key.to_address();

        assert_eq!(address, expected);
        assert_eq!(address.len(), 42);
        assert!(address.starts_with("SZ"));
        assert!(
            address[2..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn official_ed25519_master_vector_is_correct() {
        let seed = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];

        let master = derive_master(&seed).unwrap();

        assert_eq!(
            to_hex(&master.private_key[..]),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        assert_eq!(
            to_hex(&master.chain_code[..]),
            "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb"
        );
    }

    #[test]
    fn official_ed25519_child_vectors_are_correct() {
        let seed = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];

        let master = derive_master(&seed).unwrap();
        let child = derive_child(&master, HARDENED_OFFSET).unwrap();

        assert_eq!(
            to_hex(&child.private_key[..]),
            "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"
        );
        assert_eq!(
            to_hex(&child.chain_code[..]),
            "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69"
        );

        let grandchild = derive_child(&child, HARDENED_OFFSET + 1).unwrap();

        assert_eq!(
            to_hex(&grandchild.private_key[..]),
            "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2"
        );
        assert_eq!(
            to_hex(&grandchild.chain_code[..]),
            "a320425f77d1b5c2505a6b1b27382b37368ee640e3557c315416801243552f14"
        );
    }

    #[test]
    fn rejects_non_hardened_child_index() {
        let seed = [1u8; 16];
        let master = derive_master(&seed).unwrap();

        assert_eq!(
            derive_child(&master, 1).err(),
            Some(Slip10Error::InvalidChildIndex)
        );
    }
    #[test]
    fn derived_signing_key_signs_and_verifies_messages() {
        let seed = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let master = derive_master(&seed).unwrap();
        let signing_key = master.to_signing_key();
        let verifying_key = signing_key.verifying_key();
        let message = b"SOLZIN wallet signing test";
        let signature = signing_key.try_sign(message).unwrap();

        assert!(verifying_key.verify_strict(message, &signature).is_ok());
        assert!(
            verifying_key
                .verify_strict(b"Modified message", &signature)
                .is_err()
        );
    }

    #[test]
    fn derive_path_matches_sequential_derivation() {
        let seed = [0u8; 16];
        let path = [HARDENED_OFFSET, HARDENED_OFFSET + 1];
        let derived = derive_path(&seed, &path).unwrap();
        let master = derive_master(&seed).unwrap();
        let child = derive_child(&master, path[0]).unwrap();
        let expected = derive_child(&child, path[1]).unwrap();
        assert_eq!(&derived.private_key[..], &expected.private_key[..]);
        assert_eq!(&derived.chain_code[..], &expected.chain_code[..]);
    }

    #[test]
    fn derive_path_rejects_excessive_length() {
        let seed = [0u8; 16];
        let path = [HARDENED_OFFSET; MAX_PATH_LENGTH + 1];
        assert_eq!(
            derive_path(&seed, &path).err(),
            Some(Slip10Error::InvalidPathLength)
        );
    }

    #[test]
    fn rejects_seed_outside_slip10_length_bounds() {
        assert_eq!(
            derive_master(&[0u8; 15]).err(),
            Some(Slip10Error::InvalidSeedLength)
        );
        assert_eq!(
            derive_master(&[0u8; 65]).err(),
            Some(Slip10Error::InvalidSeedLength)
        );
    }

    #[test]
    fn accepts_seed_length_boundaries() {
        assert!(derive_master(&[0u8; 16]).is_ok());
        assert!(derive_master(&[0u8; 64]).is_ok());
    }

    #[test]
    fn signs_and_verifies_transaction_for_correct_wallet() {
        use ed25519_dalek::{Signature, VerifyingKey};

        let seed = [7u8; 16];
        let key = derive_path(&seed, &[HARDENED_OFFSET]).unwrap();

        let transaction = Transaction::new(
            CHAIN_ID,
            key.to_address(),
            format!("SZ{}", "1".repeat(40)),
            10,
            1,
            0,
        );

        let signed = key.sign_transaction(transaction).unwrap();
        let signature = Signature::from_bytes(&signed.signature);
        let verifying_key = VerifyingKey::from_bytes(&signed.public_key).unwrap();

        assert!(signed.transaction.verify_sender(&signature, &verifying_key));
    }

    #[test]
    fn rejects_transaction_from_another_network() {
        let seed = [7u8; 16];
        let key = derive_path(&seed, &[HARDENED_OFFSET]).unwrap();

        let transaction = Transaction::new(
            CHAIN_ID + 1,
            key.to_address(),
            format!("SZ{}", "1".repeat(40)),
            10,
            1,
            0,
        );

        assert_eq!(
            key.sign_transaction(transaction),
            Err(WalletSigningError::WrongNetwork)
        );
    }

    #[test]
    fn rejects_transaction_with_wrong_sender() {
        let seed = [7u8; 16];
        let key = derive_path(&seed, &[HARDENED_OFFSET]).unwrap();

        let transaction = Transaction::new(
            CHAIN_ID,
            format!("SZ{}", "2".repeat(40)),
            format!("SZ{}", "1".repeat(40)),
            10,
            1,
            0,
        );

        assert_eq!(
            key.sign_transaction(transaction),
            Err(WalletSigningError::SenderMismatch)
        );
    }

    #[test]
    fn rejects_invalid_transaction_before_signing() {
        let seed = [7u8; 16];
        let key = derive_path(&seed, &[HARDENED_OFFSET]).unwrap();
        let sender = key.to_address();

        let transaction = Transaction::new(CHAIN_ID, sender.clone(), sender, 10, 1, 0);

        assert_eq!(
            key.sign_transaction(transaction),
            Err(WalletSigningError::InvalidTransaction)
        );
    }
}
