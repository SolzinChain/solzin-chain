use super::slip10::WalletSigningError;
use crate::blockchain::transaction::{SignedTransaction, Transaction};
use core::fmt;
use zeroize::Zeroizing;

pub const WALLET_FORMAT_VERSION: u16 = 2;
pub(super) const LEGACY_WALLET_FORMAT_VERSION: u16 = 1;
pub const MAX_ACCOUNTS: usize = 1_000;
pub const MAX_ADDRESSES_PER_ACCOUNT: usize = 10_000;
pub const MAX_TOTAL_ADDRESSES: usize = 100_000;
pub const MAX_LABEL_LENGTH: usize = 64;
pub const MAX_PATH_LENGTH: usize = 10;

const HARDENED_OFFSET: u32 = 1 << 31;

pub struct WalletData {
    pub format_version: u16,
    pub network_id: u32,
    entropy: Zeroizing<[u8; 16]>,
    pub accounts: Vec<AccountData>,
    active_account_id: Option<[u8; 16]>,
    active_address_index: Option<u32>,
}

#[derive(Clone)]
pub struct AccountData {
    pub id: [u8; 16],
    pub account_index: u32,
    pub derivation_path: Vec<u32>,
    pub next_address_index: u32,
    pub label: Option<String>,
    pub addresses: Vec<AddressData>,
}

#[derive(Clone)]
pub struct AddressData {
    pub address_index: u32,
    pub derivation_path: Vec<u32>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletModelError {
    UnsupportedFormatVersion,
    NetworkMismatch,
    InvalidAccountCount,
    InvalidAccountId,
    DuplicateAccountId,
    InvalidAccountIndex,
    DuplicateAccountIndex,
    DuplicateAccountPath,
    InvalidAccountPath,
    InvalidAddressCount,
    TooManyAddresses,
    DuplicateAddressIndex,
    DuplicateAddressPath,
    InvalidAddressIndex,
    InvalidAddressPath,
    InvalidNextAddressIndex,
    InvalidLabel,
    InvalidActiveAccount,
    InvalidActiveAddress,
    RandomGenerationFailed,
    AddressLimitReached,
    AccountLimitReached,
    MnemonicDerivationFailed,
    KeyDerivationFailed,
    InvalidTransaction,
    SenderMismatch,
}

impl fmt::Display for WalletModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Wallet model validation failed: {:?}", self)
    }
}

impl std::error::Error for WalletModelError {}

impl WalletData {
    pub fn new(entropy: [u8; 16]) -> Self {
        Self {
            format_version: WALLET_FORMAT_VERSION,
            network_id: crate::blockchain::chain::CHAIN_ID,
            entropy: Zeroizing::new(entropy),
            accounts: Vec::new(),
            active_account_id: None,
            active_address_index: None,
        }
    }

    pub fn new_random() -> Result<Self, WalletModelError> {
        let mut entropy = Zeroizing::new([0u8; 16]);
        getrandom::fill(&mut entropy[..]).map_err(|_| WalletModelError::RandomGenerationFailed)?;

        let mut account_id = [0u8; 16];
        getrandom::fill(&mut account_id).map_err(|_| WalletModelError::RandomGenerationFailed)?;

        if account_id.iter().all(|byte| *byte == 0) {
            return Err(WalletModelError::RandomGenerationFailed);
        }

        let wallet = Self {
            format_version: WALLET_FORMAT_VERSION,
            network_id: crate::blockchain::chain::CHAIN_ID,
            entropy,
            accounts: vec![AccountData {
                id: account_id,
                account_index: 0,
                derivation_path: vec![HARDENED_OFFSET],
                next_address_index: 0,
                label: Some("Main".to_string()),
                addresses: Vec::new(),
            }],
            active_account_id: Some(account_id),
            active_address_index: None,
        };

        wallet.validate()?;
        Ok(wallet)
    }

    pub fn from_mnemonic(mnemonic: &bip39::Mnemonic) -> Result<Self, WalletModelError> {
        let mnemonic_entropy = Zeroizing::new(mnemonic.to_entropy());

        let mut entropy = Zeroizing::new([0u8; 16]);
        if mnemonic_entropy.len() != entropy.len() {
            return Err(WalletModelError::MnemonicDerivationFailed);
        }
        entropy.copy_from_slice(&mnemonic_entropy);

        let mut account_id = [0u8; 16];
        getrandom::fill(&mut account_id).map_err(|_| WalletModelError::RandomGenerationFailed)?;

        if account_id.iter().all(|byte| *byte == 0) {
            return Err(WalletModelError::RandomGenerationFailed);
        }

        let wallet = Self {
            format_version: WALLET_FORMAT_VERSION,
            network_id: crate::blockchain::chain::CHAIN_ID,
            entropy,
            accounts: vec![AccountData {
                id: account_id,
                account_index: 0,
                derivation_path: vec![HARDENED_OFFSET],
                next_address_index: 0,
                label: Some("Main".to_string()),
                addresses: Vec::new(),
            }],
            active_account_id: Some(account_id),
            active_address_index: None,
        };

        wallet.validate()?;
        Ok(wallet)
    }

    pub fn entropy(&self) -> &[u8; 16] {
        &self.entropy
    }

    #[cfg(test)]
    pub(super) fn from_parts(
        format_version: u16,
        network_id: u32,
        entropy: Zeroizing<[u8; 16]>,
        accounts: Vec<AccountData>,
    ) -> Result<Self, WalletModelError> {
        let active_account_id = accounts.first().map(|account| account.id);
        let active_address_index = accounts
            .first()
            .and_then(|account| account.addresses.first())
            .map(|address| address.address_index);

        Self::from_parts_v2(
            format_version,
            network_id,
            entropy,
            accounts,
            active_account_id,
            active_address_index,
        )
    }

    pub(super) fn from_parts_v1(
        network_id: u32,
        entropy: Zeroizing<[u8; 16]>,
        accounts: Vec<AccountData>,
    ) -> Result<Self, WalletModelError> {
        let active_account_id = accounts.first().map(|account| account.id);
        let active_address_index = accounts
            .first()
            .and_then(|account| account.addresses.first())
            .map(|address| address.address_index);

        Self::from_parts_v2(
            WALLET_FORMAT_VERSION,
            network_id,
            entropy,
            accounts,
            active_account_id,
            active_address_index,
        )
    }

    pub(super) fn from_parts_v2(
        format_version: u16,
        network_id: u32,
        entropy: Zeroizing<[u8; 16]>,
        accounts: Vec<AccountData>,
        active_account_id: Option<[u8; 16]>,
        active_address_index: Option<u32>,
    ) -> Result<Self, WalletModelError> {
        let wallet = Self {
            format_version,
            network_id,
            entropy,
            accounts,
            active_account_id,
            active_address_index,
        };

        wallet.validate()?;
        Ok(wallet)
    }

    pub fn derive_address(
        &self,
        account_id: &[u8; 16],
        address_index: u32,
        passphrase: &str,
    ) -> Result<String, WalletModelError> {
        self.validate()?;

        let account = self
            .accounts
            .iter()
            .find(|account| &account.id == account_id)
            .ok_or(WalletModelError::InvalidAccountId)?;

        let address = account
            .addresses
            .iter()
            .find(|address| address.address_index == address_index)
            .ok_or(WalletModelError::InvalidAddressIndex)?;

        let mnemonic = bip39::Mnemonic::from_entropy(&self.entropy[..])
            .map_err(|_| WalletModelError::MnemonicDerivationFailed)?;

        let seed = super::mnemonic::derive_seed(&mnemonic, passphrase);

        let key = super::slip10::derive_path(&seed[..], &address.derivation_path)
            .map_err(|_| WalletModelError::KeyDerivationFailed)?;

        Ok(key.to_address())
    }

    pub fn sign_transaction(
        &self,
        account_id: &[u8; 16],
        address_index: u32,
        passphrase: &str,
        transaction: Transaction,
    ) -> Result<SignedTransaction, WalletModelError> {
        self.validate()?;

        if self.network_id != crate::blockchain::chain::CHAIN_ID {
            return Err(WalletModelError::NetworkMismatch);
        }

        let account = self
            .accounts
            .iter()
            .find(|account| &account.id == account_id)
            .ok_or(WalletModelError::InvalidAccountId)?;

        let address = account
            .addresses
            .iter()
            .find(|address| address.address_index == address_index)
            .ok_or(WalletModelError::InvalidAddressIndex)?;

        let mnemonic = bip39::Mnemonic::from_entropy(&self.entropy[..])
            .map_err(|_| WalletModelError::MnemonicDerivationFailed)?;

        let seed = super::mnemonic::derive_seed(&mnemonic, passphrase);
        let key = super::slip10::derive_path(&seed[..], &address.derivation_path)
            .map_err(|_| WalletModelError::KeyDerivationFailed)?;

        key.sign_transaction(transaction)
            .map_err(|error| match error {
                WalletSigningError::WrongNetwork => WalletModelError::NetworkMismatch,
                WalletSigningError::InvalidTransaction => WalletModelError::InvalidTransaction,
                WalletSigningError::SenderMismatch => WalletModelError::SenderMismatch,
            })
    }

    pub fn add_account(&mut self, label: Option<String>) -> Result<[u8; 16], WalletModelError> {
        self.validate()?;
        validate_label(label.as_deref())?;

        if self.accounts.len() >= MAX_ACCOUNTS {
            return Err(WalletModelError::AccountLimitReached);
        }

        let account_index = (0..HARDENED_OFFSET)
            .find(|index| {
                !self
                    .accounts
                    .iter()
                    .any(|account| account.account_index == *index)
            })
            .ok_or(WalletModelError::AccountLimitReached)?;

        let mut account_id = [0u8; 16];
        getrandom::fill(&mut account_id).map_err(|_| WalletModelError::RandomGenerationFailed)?;

        if account_id.iter().all(|byte| *byte == 0)
            || self.accounts.iter().any(|account| account.id == account_id)
        {
            return Err(WalletModelError::RandomGenerationFailed);
        }

        let account = AccountData {
            id: account_id,
            account_index,
            derivation_path: vec![HARDENED_OFFSET + account_index],
            next_address_index: 0,
            label,
            addresses: Vec::new(),
        };

        self.accounts.push(account);

        if let Err(error) = self.validate() {
            self.accounts.pop();
            return Err(error);
        }

        Ok(account_id)
    }

    pub fn add_address(
        &mut self,
        account_id: &[u8; 16],
        passphrase: &str,
        label: Option<String>,
    ) -> Result<String, WalletModelError> {
        self.validate()?;
        validate_label(label.as_deref())?;

        let account_position = self
            .accounts
            .iter()
            .position(|account| &account.id == account_id)
            .ok_or(WalletModelError::InvalidAccountId)?;

        let total_addresses: usize = self
            .accounts
            .iter()
            .map(|account| account.addresses.len())
            .sum();

        let account = &self.accounts[account_position];

        if account.addresses.len() >= MAX_ADDRESSES_PER_ACCOUNT
            || total_addresses >= MAX_TOTAL_ADDRESSES
            || account.next_address_index >= HARDENED_OFFSET
            || account.derivation_path.len() >= MAX_PATH_LENGTH
        {
            return Err(WalletModelError::AddressLimitReached);
        }

        let address_index = account.next_address_index;
        let mut derivation_path = account.derivation_path.clone();
        derivation_path.push(HARDENED_OFFSET + address_index);

        let mnemonic = bip39::Mnemonic::from_entropy(&self.entropy[..])
            .map_err(|_| WalletModelError::MnemonicDerivationFailed)?;

        let seed = super::mnemonic::derive_seed(&mnemonic, passphrase);

        let key = super::slip10::derive_path(&seed[..], &derivation_path)
            .map_err(|_| WalletModelError::KeyDerivationFailed)?;

        let address = key.to_address();

        let account = &mut self.accounts[account_position];
        account.addresses.push(AddressData {
            address_index,
            derivation_path,
            label,
        });
        account.next_address_index = address_index + 1;

        let activate_new_address =
            self.active_account_id == Some(*account_id) && self.active_address_index.is_none();

        if activate_new_address {
            self.active_address_index = Some(address_index);
        }

        if let Err(error) = self.validate() {
            let account = &mut self.accounts[account_position];
            account.addresses.pop();
            account.next_address_index = address_index;
            if activate_new_address {
                self.active_address_index = None;
            }
            return Err(error);
        }

        Ok(address)
    }

    pub fn remove_account(&mut self, account_id: &[u8; 16]) -> Result<(), WalletModelError> {
        self.validate()?;

        let position = self
            .accounts
            .iter()
            .position(|account| &account.id == account_id)
            .ok_or(WalletModelError::InvalidAccountId)?;

        if self.accounts.len() <= 1 {
            return Err(WalletModelError::InvalidAccountCount);
        }

        let previous_active_account_id = self.active_account_id;
        let previous_active_address_index = self.active_address_index;
        let was_active = previous_active_account_id == Some(*account_id);
        let removed = self.accounts.remove(position);

        if was_active {
            let replacement_position = position.min(self.accounts.len() - 1);
            let replacement = &self.accounts[replacement_position];
            self.active_account_id = Some(replacement.id);
            self.active_address_index = replacement
                .addresses
                .first()
                .map(|address| address.address_index);
        }

        if let Err(error) = self.validate() {
            self.accounts.insert(position, removed);
            self.active_account_id = previous_active_account_id;
            self.active_address_index = previous_active_address_index;
            return Err(error);
        }

        Ok(())
    }

    pub fn remove_address(
        &mut self,
        account_id: &[u8; 16],
        address_index: u32,
    ) -> Result<(), WalletModelError> {
        self.validate()?;

        let account_position = self
            .accounts
            .iter()
            .position(|account| &account.id == account_id)
            .ok_or(WalletModelError::InvalidAccountId)?;

        let address_position = self.accounts[account_position]
            .addresses
            .iter()
            .position(|address| address.address_index == address_index)
            .ok_or(WalletModelError::InvalidAddressIndex)?;

        let was_active = self.active_account_id == Some(*account_id)
            && self.active_address_index == Some(address_index);

        let removed = self.accounts[account_position]
            .addresses
            .remove(address_position);

        if was_active {
            self.active_address_index = self.accounts[account_position]
                .addresses
                .first()
                .map(|address| address.address_index);
        }

        if let Err(error) = self.validate() {
            self.accounts[account_position]
                .addresses
                .insert(address_position, removed);
            if was_active {
                self.active_address_index = Some(address_index);
            }
            return Err(error);
        }

        Ok(())
    }

    pub fn active_account_id(&self) -> Option<&[u8; 16]> {
        self.active_account_id.as_ref()
    }

    pub fn active_address_index(&self) -> Option<u32> {
        self.active_address_index
    }

    pub fn set_active_account(&mut self, account_id: &[u8; 16]) -> Result<(), WalletModelError> {
        self.validate()?;
        let account = self
            .accounts
            .iter()
            .find(|account| &account.id == account_id)
            .ok_or(WalletModelError::InvalidActiveAccount)?;

        let first_address = account
            .addresses
            .first()
            .map(|address| address.address_index);

        self.active_account_id = Some(*account_id);
        self.active_address_index = first_address;
        self.validate()
    }

    pub fn set_active_address(&mut self, address_index: u32) -> Result<(), WalletModelError> {
        self.validate()?;

        let account_id = self
            .active_account_id
            .ok_or(WalletModelError::InvalidActiveAccount)?;

        let account = self
            .accounts
            .iter()
            .find(|account| account.id == account_id)
            .ok_or(WalletModelError::InvalidActiveAccount)?;

        if !account
            .addresses
            .iter()
            .any(|address| address.address_index == address_index)
        {
            return Err(WalletModelError::InvalidActiveAddress);
        }

        self.active_address_index = Some(address_index);
        self.validate()
    }

    pub fn validate(&self) -> Result<(), WalletModelError> {
        if self.format_version != WALLET_FORMAT_VERSION {
            return Err(WalletModelError::UnsupportedFormatVersion);
        }

        if self.network_id != crate::blockchain::chain::CHAIN_ID {
            return Err(WalletModelError::NetworkMismatch);
        }

        if self.accounts.is_empty() || self.accounts.len() > MAX_ACCOUNTS {
            return Err(WalletModelError::InvalidAccountCount);
        }

        let mut total_addresses = 0usize;

        for (i, account) in self.accounts.iter().enumerate() {
            if account.id.iter().all(|byte| *byte == 0) {
                return Err(WalletModelError::InvalidAccountId);
            }

            if self.accounts[..i].iter().any(|item| item.id == account.id) {
                return Err(WalletModelError::DuplicateAccountId);
            }

            if account.account_index >= HARDENED_OFFSET {
                return Err(WalletModelError::InvalidAccountIndex);
            }

            if self.accounts[..i]
                .iter()
                .any(|item| item.account_index == account.account_index)
            {
                return Err(WalletModelError::DuplicateAccountIndex);
            }

            validate_path(&account.derivation_path)
                .map_err(|_| WalletModelError::InvalidAccountPath)?;

            if self.accounts[..i]
                .iter()
                .any(|item| item.derivation_path == account.derivation_path)
            {
                return Err(WalletModelError::DuplicateAccountPath);
            }

            if self.accounts[..i].iter().any(|item| {
                item.derivation_path.starts_with(&account.derivation_path)
                    || account.derivation_path.starts_with(&item.derivation_path)
            }) {
                return Err(WalletModelError::InvalidAccountPath);
            }

            validate_label(account.label.as_deref())?;

            if account.addresses.len() > MAX_ADDRESSES_PER_ACCOUNT {
                return Err(WalletModelError::InvalidAddressCount);
            }

            total_addresses = total_addresses
                .checked_add(account.addresses.len())
                .ok_or(WalletModelError::TooManyAddresses)?;

            if total_addresses > MAX_TOTAL_ADDRESSES {
                return Err(WalletModelError::TooManyAddresses);
            }

            let mut highest_index: Option<u32> = None;

            for (j, address) in account.addresses.iter().enumerate() {
                if address.address_index >= HARDENED_OFFSET {
                    return Err(WalletModelError::InvalidAddressIndex);
                }

                if account.addresses[..j]
                    .iter()
                    .any(|item| item.address_index == address.address_index)
                {
                    return Err(WalletModelError::DuplicateAddressIndex);
                }

                validate_path(&address.derivation_path)
                    .map_err(|_| WalletModelError::InvalidAddressPath)?;

                if address.derivation_path.len() != account.derivation_path.len() + 1
                    || !address
                        .derivation_path
                        .starts_with(&account.derivation_path)
                    || address.derivation_path.last().copied()
                        != Some(HARDENED_OFFSET + address.address_index)
                {
                    return Err(WalletModelError::InvalidAddressPath);
                }

                if account.addresses[..j]
                    .iter()
                    .any(|item| item.derivation_path == address.derivation_path)
                    || self.accounts[..i].iter().any(|item| {
                        item.addresses
                            .iter()
                            .any(|previous| previous.derivation_path == address.derivation_path)
                    })
                {
                    return Err(WalletModelError::DuplicateAddressPath);
                }

                validate_label(address.label.as_deref())?;

                highest_index = Some(highest_index.map_or(address.address_index, |current| {
                    current.max(address.address_index)
                }));
            }

            if highest_index.is_some_and(|index| account.next_address_index <= index)
                || account.next_address_index > HARDENED_OFFSET
            {
                return Err(WalletModelError::InvalidNextAddressIndex);
            }
        }

        let active_id = self
            .active_account_id
            .ok_or(WalletModelError::InvalidActiveAccount)?;
        let active_account = self
            .accounts
            .iter()
            .find(|account| account.id == active_id)
            .ok_or(WalletModelError::InvalidActiveAccount)?;

        match self.active_address_index {
            Some(index)
                if active_account
                    .addresses
                    .iter()
                    .any(|address| address.address_index == index) => {}
            None if active_account.addresses.is_empty() => {}
            _ => return Err(WalletModelError::InvalidActiveAddress),
        }

        Ok(())
    }
}

fn validate_path(path: &[u32]) -> Result<(), WalletModelError> {
    if path.is_empty()
        || path.len() > MAX_PATH_LENGTH
        || path.iter().any(|index| *index < HARDENED_OFFSET)
    {
        return Err(WalletModelError::InvalidAccountPath);
    }

    Ok(())
}

fn validate_label(label: Option<&str>) -> Result<(), WalletModelError> {
    if let Some(value) = label
        && (value.is_empty()
            || value.len() > MAX_LABEL_LENGTH
            || value.chars().any(char::is_control))
    {
        return Err(WalletModelError::InvalidLabel);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_wallet() -> WalletData {
        WalletData::from_parts(
            WALLET_FORMAT_VERSION,
            crate::blockchain::chain::CHAIN_ID,
            zeroize::Zeroizing::new([7u8; 16]),
            vec![AccountData {
                id: [1u8; 16],
                account_index: 0,
                derivation_path: vec![HARDENED_OFFSET],
                next_address_index: 1,
                label: Some("Main".to_string()),
                addresses: vec![AddressData {
                    address_index: 0,
                    derivation_path: vec![HARDENED_OFFSET, HARDENED_OFFSET],
                    label: Some("Receive 1".to_string()),
                }],
            }],
        )
        .unwrap()
    }

    #[test]
    fn new_random_creates_valid_wallet_with_first_account() {
        let wallet = WalletData::new_random().unwrap();

        assert!(wallet.validate().is_ok());
        assert_eq!(wallet.accounts.len(), 1);
        assert_eq!(wallet.accounts[0].account_index, 0);
        assert_eq!(wallet.accounts[0].derivation_path, vec![HARDENED_OFFSET]);
        assert!(wallet.accounts[0].addresses.is_empty());
        assert_ne!(wallet.entropy(), &[0u8; 16]);
    }

    #[test]
    fn new_random_generates_distinct_wallet_material() {
        let first = WalletData::new_random().unwrap();
        let second = WalletData::new_random().unwrap();

        assert_ne!(first.entropy(), second.entropy());
        assert_ne!(first.accounts[0].id, second.accounts[0].id);
    }

    #[test]
    fn new_random_wallet_is_bound_to_current_network() {
        let wallet = WalletData::new_random().unwrap();

        assert_eq!(wallet.network_id, crate::blockchain::chain::CHAIN_ID);
    }

    #[test]
    fn add_address_matches_direct_slip10_derivation() {
        let mut wallet = valid_wallet();
        let account_id = wallet.accounts[0].id;
        let passphrase = "SOLZIN-test";

        let address = wallet
            .add_address(&account_id, passphrase, Some("Receive".to_string()))
            .unwrap();

        let mnemonic = bip39::Mnemonic::from_entropy(wallet.entropy()).unwrap();
        let seed = super::super::mnemonic::derive_seed(&mnemonic, passphrase);
        let key =
            super::super::slip10::derive_path(&seed[..], &[HARDENED_OFFSET, HARDENED_OFFSET + 1])
                .unwrap();

        assert_eq!(address, key.to_address());
        assert_eq!(wallet.accounts[0].addresses.len(), 2);
        assert_eq!(wallet.accounts[0].addresses[1].address_index, 1);
        assert_eq!(wallet.accounts[0].next_address_index, 2);
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn add_address_increments_index_and_derives_distinct_addresses() {
        let mut wallet = valid_wallet();
        let account_id = wallet.accounts[0].id;

        let first = wallet.add_address(&account_id, "", None).unwrap();
        let second = wallet.add_address(&account_id, "", None).unwrap();

        assert_ne!(first, second);
        assert_eq!(wallet.accounts[0].addresses.len(), 3);
        assert_eq!(wallet.accounts[0].addresses[1].address_index, 1);
        assert_eq!(wallet.accounts[0].addresses[2].address_index, 2);
        assert_eq!(wallet.accounts[0].next_address_index, 3);
    }

    #[test]
    fn add_address_failure_does_not_change_wallet() {
        let mut wallet = valid_wallet();
        let account_id = wallet.accounts[0].id;
        let original_next_index = wallet.accounts[0].next_address_index;

        let result = wallet.add_address(&account_id, "", Some(String::new()));

        assert_eq!(result, Err(WalletModelError::InvalidLabel));
        assert_eq!(wallet.accounts[0].addresses.len(), 1);
        assert_eq!(wallet.accounts[0].next_address_index, original_next_index);
    }

    #[test]
    fn add_account_creates_valid_independent_account() {
        let mut wallet = valid_wallet();

        let account_id = wallet.add_account(Some("Savings".to_string())).unwrap();

        let account = wallet
            .accounts
            .iter()
            .find(|account| account.id == account_id)
            .unwrap();

        assert_eq!(account.account_index, 1);
        assert_eq!(account.derivation_path, vec![HARDENED_OFFSET + 1]);
        assert_eq!(account.label.as_deref(), Some("Savings"));
        assert!(account.addresses.is_empty());
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn add_account_uses_first_available_index() {
        let mut wallet = valid_wallet();

        let mut second = wallet.accounts[0].clone();
        second.id = [2u8; 16];
        second.account_index = 2;
        second.derivation_path = vec![HARDENED_OFFSET + 2];
        second.addresses.clear();
        second.next_address_index = 0;
        wallet.accounts.push(second);

        let account_id = wallet.add_account(None).unwrap();
        let account = wallet
            .accounts
            .iter()
            .find(|account| account.id == account_id)
            .unwrap();

        assert_eq!(account.account_index, 1);
        assert_eq!(account.derivation_path, vec![HARDENED_OFFSET + 1]);
    }

    #[test]
    fn add_account_failure_does_not_change_wallet() {
        let mut wallet = valid_wallet();
        let original_count = wallet.accounts.len();

        let result = wallet.add_account(Some(String::new()));

        assert_eq!(result, Err(WalletModelError::InvalidLabel));
        assert_eq!(wallet.accounts.len(), original_count);
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn new_account_can_derive_its_first_address() {
        let mut wallet = valid_wallet();
        let account_id = wallet.add_account(Some("Savings".to_string())).unwrap();

        let address = wallet
            .add_address(&account_id, "SOLZIN-test", None)
            .unwrap();

        let mnemonic = bip39::Mnemonic::from_entropy(wallet.entropy()).unwrap();
        let seed = super::super::mnemonic::derive_seed(&mnemonic, "SOLZIN-test");
        let key =
            super::super::slip10::derive_path(&seed[..], &[HARDENED_OFFSET + 1, HARDENED_OFFSET])
                .unwrap();

        assert_eq!(address, key.to_address());

        let account = wallet
            .accounts
            .iter()
            .find(|account| account.id == account_id)
            .unwrap();

        assert_eq!(account.addresses.len(), 1);
        assert_eq!(account.addresses[0].address_index, 0);
        assert_eq!(account.next_address_index, 1);
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn wallet_signs_transaction_from_derived_address() {
        let wallet = valid_wallet();
        let account_id = wallet.accounts[0].id;
        let sender = wallet
            .derive_address(&account_id, 0, "test-passphrase")
            .unwrap();

        let receiver_key = ed25519_dalek::SigningKey::from_bytes(&[91u8; 32]);
        let receiver =
            crate::blockchain::transaction::derive_address(&receiver_key.verifying_key());

        let transaction = Transaction::new(
            crate::blockchain::chain::CHAIN_ID,
            sender,
            receiver,
            100,
            2,
            0,
        );

        let signed = wallet
            .sign_transaction(&account_id, 0, "test-passphrase", transaction.clone())
            .unwrap();

        assert_eq!(signed.transaction, transaction);
        assert!(signed.verify());
    }

    #[test]
    fn wallet_signing_rejects_sender_mismatch() {
        let wallet = valid_wallet();
        let account_id = wallet.accounts[0].id;

        let wrong_sender_key = ed25519_dalek::SigningKey::from_bytes(&[92u8; 32]);
        let receiver_key = ed25519_dalek::SigningKey::from_bytes(&[93u8; 32]);

        let wrong_sender =
            crate::blockchain::transaction::derive_address(&wrong_sender_key.verifying_key());
        let receiver =
            crate::blockchain::transaction::derive_address(&receiver_key.verifying_key());

        let transaction = Transaction::new(
            crate::blockchain::chain::CHAIN_ID,
            wrong_sender,
            receiver,
            100,
            2,
            0,
        );

        assert!(matches!(
            wallet.sign_transaction(&account_id, 0, "test-passphrase", transaction),
            Err(WalletModelError::SenderMismatch)
        ));
    }

    #[test]
    fn wallet_signing_rejects_wrong_network() {
        let wallet = valid_wallet();
        let account_id = wallet.accounts[0].id;
        let sender = wallet
            .derive_address(&account_id, 0, "test-passphrase")
            .unwrap();

        let receiver_key = ed25519_dalek::SigningKey::from_bytes(&[94u8; 32]);
        let receiver =
            crate::blockchain::transaction::derive_address(&receiver_key.verifying_key());

        let transaction = Transaction::new(
            crate::blockchain::chain::CHAIN_ID + 1,
            sender,
            receiver,
            100,
            2,
            0,
        );

        assert!(matches!(
            wallet.sign_transaction(&account_id, 0, "test-passphrase", transaction),
            Err(WalletModelError::NetworkMismatch)
        ));
    }

    #[test]
    fn derive_address_recovers_existing_address_without_mutation() {
        let mut wallet = valid_wallet();
        let account_id = wallet.accounts[0].id;

        let created = wallet
            .add_address(&account_id, "SOLZIN-test", None)
            .unwrap();

        let count_before = wallet.accounts[0].addresses.len();
        let next_index_before = wallet.accounts[0].next_address_index;

        let recovered = wallet
            .derive_address(&account_id, 1, "SOLZIN-test")
            .unwrap();

        assert_eq!(created, recovered);
        assert_eq!(wallet.accounts[0].addresses.len(), count_before);
        assert_eq!(wallet.accounts[0].next_address_index, next_index_before);

        let different_passphrase = wallet
            .derive_address(&account_id, 1, "different-passphrase")
            .unwrap();

        assert_ne!(created, different_passphrase);
    }

    #[test]
    fn from_mnemonic_restores_entropy_and_account_structure() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = crate::wallet::mnemonic::validate_mnemonic(phrase).unwrap();
        let wallet = WalletData::from_mnemonic(&mnemonic).unwrap();

        assert_eq!(wallet.entropy(), &[0u8; 16]);
        assert_eq!(wallet.accounts.len(), 1);
        assert_eq!(wallet.accounts[0].account_index, 0);
        assert_eq!(wallet.accounts[0].derivation_path, vec![HARDENED_OFFSET]);
        assert!(wallet.accounts[0].addresses.is_empty());
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn mnemonic_import_derives_same_address_as_original_wallet() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = crate::wallet::mnemonic::validate_mnemonic(phrase).unwrap();
        let mut original = WalletData::from_mnemonic(&mnemonic).unwrap();
        let original_id = original.accounts[0].id;
        let original_address = original
            .add_address(&original_id, "Recovery test", None)
            .unwrap();

        let mut restored = WalletData::from_mnemonic(&mnemonic).unwrap();
        let restored_id = restored.accounts[0].id;
        let restored_address = restored
            .add_address(&restored_id, "Recovery test", None)
            .unwrap();

        assert_ne!(original_id, restored_id);
        assert_eq!(original_address, restored_address);
    }

    #[test]
    fn mnemonic_import_requires_same_bip39_passphrase_for_same_address() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = crate::wallet::mnemonic::validate_mnemonic(phrase).unwrap();

        let mut wallet = WalletData::from_mnemonic(&mnemonic).unwrap();
        let account_id = wallet.accounts[0].id;
        wallet.add_address(&account_id, "", None).unwrap();

        let address = wallet
            .derive_address(&account_id, 0, "correct horse")
            .unwrap();
        let restored_address = wallet
            .derive_address(&account_id, 0, "correct horse")
            .unwrap();
        let wrong_passphrase_address = wallet
            .derive_address(&account_id, 0, "different passphrase")
            .unwrap();

        assert_eq!(address, restored_address);
        assert_ne!(address, wrong_passphrase_address);
    }

    #[test]
    fn from_parts_restores_valid_wallet() {
        let wallet = valid_wallet();
        let entropy = Zeroizing::new(*wallet.entropy());
        let accounts = wallet.accounts.clone();

        let restored = WalletData::from_parts(
            WALLET_FORMAT_VERSION,
            crate::blockchain::chain::CHAIN_ID,
            entropy,
            accounts,
        )
        .unwrap();

        assert!(restored.validate().is_ok());
        assert_eq!(restored.entropy(), &[7u8; 16]);
    }

    #[test]
    fn from_parts_rejects_unsupported_version() {
        let wallet = valid_wallet();
        let entropy = Zeroizing::new(*wallet.entropy());
        let accounts = wallet.accounts.clone();

        let result =
            WalletData::from_parts(99, crate::blockchain::chain::CHAIN_ID, entropy, accounts);

        assert_eq!(
            result.err(),
            Some(WalletModelError::UnsupportedFormatVersion)
        );
    }

    #[test]
    fn valid_wallet_passes_validation() {
        assert!(valid_wallet().validate().is_ok());
    }

    #[test]
    fn entropy_is_preserved() {
        let wallet = valid_wallet();
        assert_eq!(wallet.entropy(), &[7u8; 16]);
    }

    #[test]
    fn wrong_network_is_rejected() {
        let mut wallet = valid_wallet();
        wallet.network_id = 99;
        assert_eq!(wallet.validate(), Err(WalletModelError::NetworkMismatch));
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let mut wallet = valid_wallet();
        wallet.format_version = 99;
        assert_eq!(
            wallet.validate(),
            Err(WalletModelError::UnsupportedFormatVersion)
        );
    }

    #[test]
    fn empty_wallet_is_rejected() {
        let wallet = WalletData::new([7u8; 16]);
        assert_eq!(
            wallet.validate(),
            Err(WalletModelError::InvalidAccountCount)
        );
    }

    #[test]
    fn zero_account_id_is_rejected() {
        let mut wallet = valid_wallet();
        wallet.accounts[0].id = [0u8; 16];
        assert_eq!(wallet.validate(), Err(WalletModelError::InvalidAccountId));
    }

    #[test]
    fn duplicate_account_id_is_rejected() {
        let mut wallet = valid_wallet();
        let mut account = wallet.accounts[0].clone();
        account.account_index = 1;
        account.derivation_path = vec![HARDENED_OFFSET + 1];
        wallet.accounts.push(account);

        assert_eq!(wallet.validate(), Err(WalletModelError::DuplicateAccountId));
    }

    #[test]
    fn non_hardened_account_path_is_rejected() {
        let mut wallet = valid_wallet();
        wallet.accounts[0].derivation_path = vec![1];

        assert_eq!(wallet.validate(), Err(WalletModelError::InvalidAccountPath));
    }

    #[test]
    fn mismatched_address_path_is_rejected() {
        let mut wallet = valid_wallet();
        wallet.accounts[0].addresses[0].derivation_path =
            vec![HARDENED_OFFSET, HARDENED_OFFSET + 1];

        assert_eq!(wallet.validate(), Err(WalletModelError::InvalidAddressPath));
    }

    #[test]
    fn reused_address_index_is_rejected() {
        let mut wallet = valid_wallet();
        wallet.accounts[0].addresses.push(AddressData {
            address_index: 0,
            derivation_path: vec![HARDENED_OFFSET, HARDENED_OFFSET],
            label: None,
        });

        assert_eq!(
            wallet.validate(),
            Err(WalletModelError::DuplicateAddressIndex)
        );
    }

    #[test]
    fn next_address_index_must_be_greater_than_used_indices() {
        let mut wallet = valid_wallet();
        wallet.accounts[0].next_address_index = 0;

        assert_eq!(
            wallet.validate(),
            Err(WalletModelError::InvalidNextAddressIndex)
        );
    }

    #[test]
    fn oversized_label_is_rejected() {
        let mut wallet = valid_wallet();
        wallet.accounts[0].label = Some("a".repeat(MAX_LABEL_LENGTH + 1));

        assert_eq!(wallet.validate(), Err(WalletModelError::InvalidLabel));
    }

    #[test]
    fn nested_account_path_is_rejected() {
        let mut wallet = valid_wallet();
        wallet.accounts.push(AccountData {
            id: [2u8; 16],
            account_index: 1,
            derivation_path: vec![HARDENED_OFFSET, HARDENED_OFFSET + 1],
            next_address_index: 0,
            label: None,
            addresses: Vec::new(),
        });

        assert_eq!(wallet.validate(), Err(WalletModelError::InvalidAccountPath));
    }

    #[test]
    fn hardened_offset_is_valid_as_exhausted_address_index() {
        let mut wallet = valid_wallet();
        wallet.accounts[0].next_address_index = HARDENED_OFFSET;

        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn removing_active_account_selects_another_account() {
        let mut wallet = valid_wallet();
        let first_id = wallet.accounts[0].id;
        let second_id = wallet.add_account(None).unwrap();
        wallet.add_address(&second_id, "", None).unwrap();
        wallet.set_active_account(&second_id).unwrap();

        wallet.remove_account(&second_id).unwrap();

        assert_eq!(wallet.accounts.len(), 1);
        assert_eq!(wallet.active_account_id(), Some(&first_id));
        assert_eq!(wallet.active_address_index(), Some(0));
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn removing_inactive_account_preserves_active_selection() {
        let mut wallet = valid_wallet();
        let first_id = wallet.accounts[0].id;
        let second_id = wallet.add_account(None).unwrap();

        wallet.remove_account(&second_id).unwrap();

        assert_eq!(wallet.active_account_id(), Some(&first_id));
        assert_eq!(wallet.active_address_index(), Some(0));
        assert_eq!(wallet.accounts.len(), 1);
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn removing_last_account_is_rejected_without_mutation() {
        let mut wallet = valid_wallet();
        let original_id = wallet.accounts[0].id;
        let original_count = wallet.accounts.len();

        assert_eq!(
            wallet.remove_account(&original_id),
            Err(WalletModelError::InvalidAccountCount)
        );

        assert_eq!(wallet.accounts.len(), original_count);
        assert_eq!(wallet.active_account_id(), Some(&original_id));
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn removing_active_address_selects_remaining_address() {
        let mut wallet = valid_wallet();
        let account_id = wallet.accounts[0].id;
        wallet.add_address(&account_id, "", None).unwrap();

        wallet.remove_address(&account_id, 0).unwrap();

        assert_eq!(wallet.active_address_index(), Some(1));
        assert_eq!(wallet.accounts[0].next_address_index, 2);
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn removing_last_address_preserves_next_index() {
        let mut wallet = valid_wallet();
        let account_id = wallet.accounts[0].id;

        wallet.remove_address(&account_id, 0).unwrap();

        assert_eq!(wallet.active_address_index(), None);
        assert_eq!(wallet.accounts[0].next_address_index, 1);

        wallet.add_address(&account_id, "", None).unwrap();

        assert_eq!(wallet.accounts[0].addresses[0].address_index, 1);
        assert_eq!(wallet.active_address_index(), Some(1));
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn selecting_account_updates_active_address() {
        let mut wallet = valid_wallet();
        let first_id = wallet.accounts[0].id;
        wallet.add_account(Some("Second".to_string())).unwrap();
        let second_id = wallet.accounts[1].id;

        wallet.add_address(&second_id, "", None).unwrap();
        wallet.set_active_account(&second_id).unwrap();

        assert_eq!(wallet.active_account_id(), Some(&second_id));
        assert_eq!(wallet.active_address_index(), Some(0));

        wallet.set_active_account(&first_id).unwrap();
        assert_eq!(wallet.active_account_id(), Some(&first_id));
        assert_eq!(wallet.active_address_index(), Some(0));
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn selecting_unknown_account_is_rejected_without_mutation() {
        let mut wallet = valid_wallet();
        let active_before = *wallet.active_account_id().unwrap();
        let address_before = wallet.active_address_index();

        assert_eq!(
            wallet.set_active_account(&[9u8; 16]),
            Err(WalletModelError::InvalidActiveAccount)
        );
        assert_eq!(wallet.active_account_id(), Some(&active_before));
        assert_eq!(wallet.active_address_index(), address_before);
    }

    #[test]
    fn selecting_unknown_address_is_rejected_without_mutation() {
        let mut wallet = valid_wallet();
        let active_before = wallet.active_address_index();

        assert_eq!(
            wallet.set_active_address(99),
            Err(WalletModelError::InvalidActiveAddress)
        );
        assert_eq!(wallet.active_address_index(), active_before);
    }

    #[test]
    fn first_new_address_becomes_active_automatically() {
        let mut wallet = WalletData::new_random().unwrap();
        let account_id = *wallet.active_account_id().unwrap();

        assert_eq!(wallet.active_address_index(), None);
        wallet.add_address(&account_id, "", None).unwrap();

        assert_eq!(wallet.active_address_index(), Some(0));
        assert!(wallet.validate().is_ok());
    }

    #[test]
    fn out_of_range_account_index_is_rejected() {
        let mut wallet = valid_wallet();
        wallet.accounts[0].account_index = HARDENED_OFFSET;

        assert_eq!(
            wallet.validate(),
            Err(WalletModelError::InvalidAccountIndex)
        );
    }
}
