pub mod encryption;
pub mod format;
pub mod mnemonic;
pub mod model;
pub mod slip10;
pub mod storage;

use core::fmt;

#[derive(Debug)]
pub enum WalletCoreError {
    Mnemonic(mnemonic::WalletError),
    Slip10(slip10::Slip10Error),
    Model(model::WalletModelError),
}

impl fmt::Display for WalletCoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mnemonic(error) => write!(f, "Mnemonic error: {}", error),
            Self::Slip10(error) => write!(f, "Key derivation error: {}", error),
            Self::Model(error) => write!(f, "Wallet model error: {}", error),
        }
    }
}

impl std::error::Error for WalletCoreError {}

pub fn import_wallet(phrase: &str) -> Result<model::WalletData, WalletCoreError> {
    let mnemonic = mnemonic::validate_mnemonic(phrase).map_err(WalletCoreError::Mnemonic)?;

    model::WalletData::from_mnemonic(&mnemonic).map_err(WalletCoreError::Model)
}

pub fn derive_wallet_key(
    phrase: &str,
    passphrase: &str,
    path: &[u32],
) -> Result<slip10::ExtendedPrivateKey, WalletCoreError> {
    let mnemonic = mnemonic::validate_mnemonic(phrase).map_err(WalletCoreError::Mnemonic)?;
    let seed = mnemonic::derive_seed(&mnemonic, passphrase);
    slip10::derive_path(&seed[..], path).map_err(WalletCoreError::Slip10)
}

pub fn sign_wallet_transaction(
    wallet: &model::WalletData,
    account_id: &[u8; 16],
    address_index: u32,
    passphrase: &str,
    transaction: crate::blockchain::transaction::Transaction,
) -> Result<crate::blockchain::transaction::SignedTransaction, WalletCoreError> {
    wallet
        .sign_transaction(account_id, address_index, passphrase, transaction)
        .map_err(WalletCoreError::Model)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn public_api_signs_transaction_from_wallet() {
        let mut wallet = import_wallet(PHRASE).unwrap();
        let account_id = *wallet.active_account_id().unwrap();
        let sender = wallet.add_address(&account_id, "", None).unwrap();

        let receiver_key = ed25519_dalek::SigningKey::from_bytes(&[95u8; 32]);
        let receiver =
            crate::blockchain::transaction::derive_address(&receiver_key.verifying_key());

        let transaction = crate::blockchain::transaction::Transaction::new(
            crate::blockchain::chain::CHAIN_ID,
            sender,
            receiver,
            100,
            2,
            0,
        );

        let signed =
            sign_wallet_transaction(&wallet, &account_id, 0, "", transaction.clone()).unwrap();

        assert_eq!(signed.transaction, transaction);
        assert!(signed.verify());
    }

    #[test]
    fn public_api_rejects_wrong_network() {
        let mut wallet = import_wallet(PHRASE).unwrap();
        let account_id = *wallet.active_account_id().unwrap();
        let sender = wallet.add_address(&account_id, "", None).unwrap();

        let receiver_key = ed25519_dalek::SigningKey::from_bytes(&[96u8; 32]);
        let receiver =
            crate::blockchain::transaction::derive_address(&receiver_key.verifying_key());

        let transaction = crate::blockchain::transaction::Transaction::new(
            crate::blockchain::chain::CHAIN_ID + 1,
            sender,
            receiver,
            100,
            2,
            0,
        );

        assert!(matches!(
            sign_wallet_transaction(&wallet, &account_id, 0, "", transaction,),
            Err(WalletCoreError::Model(
                model::WalletModelError::NetworkMismatch
            ))
        ));
    }

    #[test]
    fn public_api_rejects_unknown_account() {
        let wallet = import_wallet(PHRASE).unwrap();
        let account_id = [9u8; 16];

        let transaction = crate::blockchain::transaction::Transaction::new(
            crate::blockchain::chain::CHAIN_ID,
            format!("SZ{}", "1".repeat(40)),
            format!("SZ{}", "2".repeat(40)),
            100,
            2,
            0,
        );

        assert!(matches!(
            sign_wallet_transaction(&wallet, &account_id, 0, "", transaction,),
            Err(WalletCoreError::Model(
                model::WalletModelError::InvalidAccountId
            ))
        ));
    }

    #[test]
    fn public_api_rejects_unknown_address_index() {
        let wallet = import_wallet(PHRASE).unwrap();
        let account_id = *wallet.active_account_id().unwrap();

        let transaction = crate::blockchain::transaction::Transaction::new(
            crate::blockchain::chain::CHAIN_ID,
            format!("SZ{}", "1".repeat(40)),
            format!("SZ{}", "2".repeat(40)),
            100,
            2,
            0,
        );

        assert!(matches!(
            sign_wallet_transaction(&wallet, &account_id, 99, "", transaction,),
            Err(WalletCoreError::Model(
                model::WalletModelError::InvalidAddressIndex
            ))
        ));
    }

    #[test]
    fn import_wallet_accepts_valid_mnemonic() {
        let wallet = import_wallet(PHRASE).unwrap();

        assert_eq!(wallet.accounts.len(), 1);
        assert_eq!(wallet.format_version, model::WALLET_FORMAT_VERSION);
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn imported_wallet_derives_and_restores_same_address() {
        let mut wallet = import_wallet(PHRASE).unwrap();
        let account_id = *wallet.active_account_id().unwrap();

        let created = wallet.add_address(&account_id, "", None).unwrap();

        let restored = wallet.derive_address(&account_id, 0, "").unwrap();

        assert_eq!(created, restored);
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn imported_wallet_survives_encrypted_file_roundtrip() {
        let mut wallet = import_wallet(PHRASE).unwrap();
        let account_id = *wallet.active_account_id().unwrap();

        wallet.add_address(&account_id, "", None).unwrap();
        let expected = wallet.derive_address(&account_id, 0, "").unwrap();

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "solzin-wallet-import-{}-{unique}.dat",
            std::process::id()
        ));

        storage::save_wallet_to_file(&wallet, "correct horse battery staple", &path).unwrap();

        let loaded = storage::load_wallet_from_file("correct horse battery staple", &path).unwrap();

        let restored = loaded.derive_address(&account_id, 0, "").unwrap();

        assert_eq!(expected, restored);
        assert!(loaded.validate().is_ok());

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn imported_wallet_rejects_wrong_storage_password() {
        let wallet = import_wallet(PHRASE).unwrap();

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "solzin-wallet-wrong-password-{}-{unique}.dat",
            std::process::id()
        ));

        storage::save_wallet_to_file(&wallet, "correct horse battery staple", &path).unwrap();

        let result = storage::load_wallet_from_file("incorrect password", &path);

        assert!(result.is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn imported_wallet_uses_bip39_passphrase_for_address_derivation() {
        let mut wallet = import_wallet(PHRASE).unwrap();
        let account_id = *wallet.active_account_id().unwrap();

        let created = wallet
            .add_address(&account_id, "correct horse", None)
            .unwrap();

        let restored = wallet
            .derive_address(&account_id, 0, "correct horse")
            .unwrap();

        let wrong_passphrase = wallet
            .derive_address(&account_id, 0, "different passphrase")
            .unwrap();

        assert_eq!(created, restored);
        assert_ne!(created, wrong_passphrase);
    }

    #[test]
    fn import_wallet_rejects_invalid_mnemonic() {
        let result = import_wallet("invalid phrase");

        assert!(matches!(result, Err(WalletCoreError::Mnemonic(_))));
    }

    #[test]
    fn unified_api_matches_direct_derivation() {
        let path = [0x80000000];
        let wallet_key = derive_wallet_key(PHRASE, "TREZOR", &path).unwrap();
        let mnemonic = mnemonic::validate_mnemonic(PHRASE).unwrap();
        let seed = mnemonic::derive_seed(&mnemonic, "TREZOR");
        let direct_key = slip10::derive_path(&seed[..], &path).unwrap();

        assert_eq!(wallet_key.to_address(), direct_key.to_address());
    }

    #[test]
    fn unified_api_rejects_invalid_mnemonic() {
        let result = derive_wallet_key("invalid phrase", "", &[0x80000000]);

        assert!(matches!(result, Err(WalletCoreError::Mnemonic(_))));
    }

    #[test]
    fn unified_api_rejects_non_hardened_path() {
        let result = derive_wallet_key(PHRASE, "", &[0]);

        assert!(matches!(result, Err(WalletCoreError::Slip10(_))));
    }
}
