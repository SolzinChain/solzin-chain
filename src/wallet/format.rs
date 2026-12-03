use std::vec::Vec;
use zeroize::Zeroizing;

use super::model::{
    MAX_ACCOUNTS, MAX_ADDRESSES_PER_ACCOUNT, MAX_LABEL_LENGTH, MAX_PATH_LENGTH,
    MAX_TOTAL_ADDRESSES, WalletData,
};
use super::storage::WalletStorageError;

const MAGIC: &[u8; 8] = b"SZWALLET";
pub const MAX_SERIALIZED_WALLET_SIZE: usize = 12 * 1024 * 1024;

fn append_bytes(output: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) -> Result<(), WalletStorageError> {
    let new_len = output
        .len()
        .checked_add(bytes.len())
        .ok_or(WalletStorageError::SizeOverflow)?;

    if new_len > MAX_SERIALIZED_WALLET_SIZE {
        return Err(WalletStorageError::SizeLimitExceeded);
    }

    output
        .try_reserve(bytes.len())
        .map_err(|_| WalletStorageError::AllocationFailed)?;

    output.extend_from_slice(bytes);
    Ok(())
}

fn append_u16(output: &mut Zeroizing<Vec<u8>>, value: u16) -> Result<(), WalletStorageError> {
    append_bytes(output, &value.to_be_bytes())
}

fn append_u32(output: &mut Zeroizing<Vec<u8>>, value: u32) -> Result<(), WalletStorageError> {
    append_bytes(output, &value.to_be_bytes())
}

fn append_path(output: &mut Zeroizing<Vec<u8>>, path: &[u32]) -> Result<(), WalletStorageError> {
    let length = u8::try_from(path.len()).map_err(|_| WalletStorageError::InvalidFormat)?;

    append_bytes(output, &[length])?;

    for index in path {
        append_u32(output, *index)?;
    }

    Ok(())
}

fn append_label(
    output: &mut Zeroizing<Vec<u8>>,
    label: &Option<String>,
) -> Result<(), WalletStorageError> {
    match label {
        None => append_bytes(output, &[0]),
        Some(value) => {
            let length =
                u8::try_from(value.len()).map_err(|_| WalletStorageError::InvalidFormat)?;

            append_bytes(output, &[1])?;
            append_bytes(output, &[length])?;
            append_bytes(output, value.as_bytes())
        }
    }
}

pub fn encode_wallet(wallet: &WalletData) -> Result<Zeroizing<Vec<u8>>, WalletStorageError> {
    wallet.validate()?;

    let account_count =
        u16::try_from(wallet.accounts.len()).map_err(|_| WalletStorageError::InvalidFormat)?;

    let mut output = Zeroizing::new(Vec::new());

    append_bytes(&mut output, MAGIC)?;
    append_u16(&mut output, wallet.format_version)?;
    append_u32(&mut output, wallet.network_id)?;
    append_bytes(&mut output, wallet.entropy())?;
    append_u16(&mut output, account_count)?;

    for account in &wallet.accounts {
        let address_count = u16::try_from(account.addresses.len())
            .map_err(|_| WalletStorageError::InvalidFormat)?;

        append_bytes(&mut output, &account.id)?;
        append_u32(&mut output, account.account_index)?;
        append_path(&mut output, &account.derivation_path)?;
        append_u32(&mut output, account.next_address_index)?;
        append_label(&mut output, &account.label)?;
        append_u16(&mut output, address_count)?;

        for address in &account.addresses {
            append_u32(&mut output, address.address_index)?;
            append_path(&mut output, &address.derivation_path)?;
            append_label(&mut output, &address.label)?;
        }
    }

    match wallet.active_account_id() {
        Some(account_id) => {
            append_bytes(&mut output, &[1])?;
            append_bytes(&mut output, account_id)?;
        }
        None => append_bytes(&mut output, &[0])?,
    }

    match wallet.active_address_index() {
        Some(index) => {
            append_bytes(&mut output, &[1])?;
            append_u32(&mut output, index)?;
        }
        None => append_bytes(&mut output, &[0])?,
    }

    Ok(output)
}

use std::string::String;

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], WalletStorageError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(WalletStorageError::SizeOverflow)?;

        let bytes = self
            .data
            .get(self.position..end)
            .ok_or(WalletStorageError::UnexpectedEnd)?;

        self.position = end;
        Ok(bytes)
    }

    fn read_u8(&mut self) -> Result<u8, WalletStorageError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, WalletStorageError> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, WalletStorageError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_path(&mut self) -> Result<Vec<u32>, WalletStorageError> {
        let length = self.read_u8()? as usize;

        if length == 0 || length > MAX_PATH_LENGTH {
            return Err(WalletStorageError::InvalidFormat);
        }

        let mut path = Vec::new();
        path.try_reserve_exact(length)
            .map_err(|_| WalletStorageError::AllocationFailed)?;

        for _ in 0..length {
            path.push(self.read_u32()?);
        }

        Ok(path)
    }

    fn read_label(&mut self) -> Result<Option<String>, WalletStorageError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => {
                let length = self.read_u8()? as usize;

                if length == 0 || length > MAX_LABEL_LENGTH {
                    return Err(WalletStorageError::InvalidFormat);
                }

                let bytes = self.read_bytes(length)?;
                let value =
                    core::str::from_utf8(bytes).map_err(|_| WalletStorageError::InvalidUtf8)?;

                let mut label = String::new();
                label
                    .try_reserve_exact(length)
                    .map_err(|_| WalletStorageError::AllocationFailed)?;
                label.push_str(value);

                Ok(Some(label))
            }
            _ => Err(WalletStorageError::InvalidFormat),
        }
    }
}

use super::model::{AccountData, AddressData};

pub fn decode_wallet(data: &[u8]) -> Result<WalletData, WalletStorageError> {
    if data.len() > MAX_SERIALIZED_WALLET_SIZE {
        return Err(WalletStorageError::SizeLimitExceeded);
    }

    let mut reader = Reader::new(data);

    if reader.read_bytes(MAGIC.len())? != MAGIC {
        return Err(WalletStorageError::InvalidMagic);
    }

    let format_version = reader.read_u16()?;
    if format_version != super::model::LEGACY_WALLET_FORMAT_VERSION
        && format_version != super::model::WALLET_FORMAT_VERSION
    {
        return Err(WalletStorageError::UnsupportedVersion);
    }

    let network_id = reader.read_u32()?;

    let mut entropy = Zeroizing::new([0u8; 16]);
    entropy.copy_from_slice(reader.read_bytes(16)?);

    let account_count = reader.read_u16()? as usize;
    if account_count == 0 || account_count > MAX_ACCOUNTS {
        return Err(WalletStorageError::InvalidFormat);
    }

    let mut accounts = Vec::new();
    accounts
        .try_reserve_exact(account_count)
        .map_err(|_| WalletStorageError::AllocationFailed)?;

    let mut total_addresses = 0usize;

    for _ in 0..account_count {
        let mut id = [0u8; 16];
        id.copy_from_slice(reader.read_bytes(16)?);

        let account_index = reader.read_u32()?;
        let derivation_path = reader.read_path()?;
        let next_address_index = reader.read_u32()?;
        let label = reader.read_label()?;

        let address_count = reader.read_u16()? as usize;

        if address_count > MAX_ADDRESSES_PER_ACCOUNT {
            return Err(WalletStorageError::InvalidFormat);
        }

        total_addresses = total_addresses
            .checked_add(address_count)
            .ok_or(WalletStorageError::SizeOverflow)?;

        if total_addresses > MAX_TOTAL_ADDRESSES {
            return Err(WalletStorageError::InvalidFormat);
        }

        let mut addresses = Vec::new();
        addresses
            .try_reserve_exact(address_count)
            .map_err(|_| WalletStorageError::AllocationFailed)?;

        for _ in 0..address_count {
            let address_index = reader.read_u32()?;
            let derivation_path = reader.read_path()?;
            let label = reader.read_label()?;

            addresses.push(AddressData {
                address_index,
                derivation_path,
                label,
            });
        }

        accounts.push(AccountData {
            id,
            account_index,
            derivation_path,
            next_address_index,
            label,
            addresses,
        });
    }

    if format_version == super::model::LEGACY_WALLET_FORMAT_VERSION {
        if reader.position != data.len() {
            return Err(WalletStorageError::TrailingData);
        }

        return WalletData::from_parts_v1(network_id, entropy, accounts)
            .map_err(WalletStorageError::Model);
    }

    let active_account_id = match reader.read_u8()? {
        0 => None,
        1 => {
            let mut id = [0u8; 16];
            id.copy_from_slice(reader.read_bytes(16)?);
            Some(id)
        }
        _ => return Err(WalletStorageError::InvalidFormat),
    };

    let active_address_index = match reader.read_u8()? {
        0 => None,
        1 => Some(reader.read_u32()?),
        _ => return Err(WalletStorageError::InvalidFormat),
    };

    if reader.position != data.len() {
        return Err(WalletStorageError::TrailingData);
    }

    WalletData::from_parts_v2(
        format_version,
        network_id,
        entropy,
        accounts,
        active_account_id,
        active_address_index,
    )
    .map_err(WalletStorageError::Model)
}

#[cfg(test)]
mod version_tests {
    use super::super::model::WALLET_FORMAT_VERSION;
    use super::*;

    fn wallet_with_two_addresses() -> WalletData {
        let mut wallet = WalletData::new_random().unwrap();
        let account_id = *wallet.active_account_id().unwrap();

        wallet.add_address(&account_id, "", None).unwrap();
        wallet.add_address(&account_id, "", None).unwrap();
        wallet.set_active_address(1).unwrap();

        wallet
    }

    #[test]
    fn version_two_roundtrip_preserves_active_selection() {
        let wallet = wallet_with_two_addresses();
        let encoded = encode_wallet(&wallet).unwrap();
        let decoded = decode_wallet(&encoded).unwrap();

        assert_eq!(decoded.format_version, WALLET_FORMAT_VERSION);
        assert_eq!(decoded.active_account_id(), wallet.active_account_id());
        assert_eq!(decoded.active_address_index(), Some(1));
        assert!(decoded.validate().is_ok());
    }

    #[test]
    fn version_one_file_migrates_to_version_two() {
        let wallet = wallet_with_two_addresses();
        let encoded = encode_wallet(&wallet).unwrap();
        let mut legacy = encoded.to_vec();

        legacy.truncate(legacy.len() - 22);
        legacy[8..10].copy_from_slice(&1u16.to_be_bytes());

        let decoded = decode_wallet(&legacy).unwrap();

        assert_eq!(decoded.format_version, WALLET_FORMAT_VERSION);
        assert_eq!(decoded.active_account_id(), wallet.active_account_id());
        assert_eq!(decoded.active_address_index(), Some(0));
        assert!(decoded.validate().is_ok());
    }

    #[test]
    fn version_two_rejects_unknown_active_account() {
        let wallet = wallet_with_two_addresses();
        let encoded = encode_wallet(&wallet).unwrap();
        let mut invalid = encoded.to_vec();

        let active_id_offset = invalid.len() - 22 + 1;
        invalid[active_id_offset] ^= 0xFF;

        assert!(matches!(
            decode_wallet(&invalid),
            Err(WalletStorageError::Model(_))
        ));
    }
}
