use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
use super::economics::GenesisAllocations;
use super::{Block, Blockchain};
use std::convert::TryFrom;
use std::io::Read;

const FILE_MAGIC: &[u8; 8] = b"SOLZIN03";
const MAX_BLOCKS: u64 = 10_000_000;
const MAX_TRANSACTIONS_PER_BLOCK: u64 = 100_000;
const MAX_STRING_LENGTH: u64 = 1_000_000;
const MAX_FILE_SIZE: u64 = 104_857_600;

fn check_file_size(size: usize) -> Result<(), String> {
    if size as u64 > MAX_FILE_SIZE {
        return Err("Serialized blockchain exceeds maximum file size".to_string());
    }
    Ok(())
}

fn write_raw(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let new_size = output
        .len()
        .checked_add(bytes.len())
        .ok_or_else(|| "Serialized data size overflow".to_string())?;
    check_file_size(new_size)?;
    output.extend_from_slice(bytes);
    Ok(())
}

fn write_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() as u64 > MAX_STRING_LENGTH {
        return Err("String exceeds maximum length".to_string());
    }
    let additional_size = 8usize
        .checked_add(bytes.len())
        .ok_or_else(|| "Serialized data size overflow".to_string())?;
    let new_size = output
        .len()
        .checked_add(additional_size)
        .ok_or_else(|| "Serialized data size overflow".to_string())?;
    check_file_size(new_size)?;

    let length = u64::try_from(bytes.len()).map_err(|_| "Data length overflow".to_string())?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn write_network_data(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let new_size = output
        .len()
        .checked_add(bytes.len())
        .ok_or_else(|| "Serialized block size overflow".to_string())?;

    if new_size > super::super::network::message::MAX_BLOCK_SIZE {
        return Err("Serialized block exceeds maximum block size".to_string());
    }

    output.extend_from_slice(bytes);
    Ok(())
}

fn write_network_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() as u64 > MAX_STRING_LENGTH {
        return Err("String exceeds maximum length".to_string());
    }

    let new_size = output
        .len()
        .checked_add(8)
        .and_then(|size| size.checked_add(bytes.len()))
        .ok_or_else(|| "Serialized block size overflow".to_string())?;

    if new_size > super::super::network::message::MAX_BLOCK_SIZE {
        return Err("Serialized block exceeds maximum block size".to_string());
    }

    let length = u64::try_from(bytes.len()).map_err(|_| "Data length overflow".to_string())?;

    write_network_data(output, &length.to_le_bytes())?;
    write_network_data(output, bytes)
}

pub fn encode_chain(chain: &Blockchain) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();

    write_raw(&mut output, FILE_MAGIC)?;

    let block_count =
        u64::try_from(chain.blocks.len()).map_err(|_| "Block count overflow".to_string())?;

    if block_count == 0 || block_count > MAX_BLOCKS {
        return Err("Invalid block count".to_string());
    }

    write_raw(&mut output, &block_count.to_le_bytes())?;

    for block in &chain.blocks {
        write_raw(&mut output, &block.index.to_le_bytes())?;
        write_raw(&mut output, &block.timestamp.to_le_bytes())?;

        write_bytes(&mut output, block.previous_hash.as_bytes())?;

        let tx_count = u64::try_from(block.transactions.len())
            .map_err(|_| "Transaction count overflow".to_string())?;

        if tx_count > MAX_TRANSACTIONS_PER_BLOCK {
            return Err("Too many transactions in block".to_string());
        }

        write_raw(&mut output, &tx_count.to_le_bytes())?;

        for signed_tx in &block.transactions {
            let tx = &signed_tx.transaction;

            write_raw(&mut output, &tx.chain_id.to_le_bytes())?;
            write_bytes(&mut output, tx.sender.as_bytes())?;
            write_bytes(&mut output, tx.receiver.as_bytes())?;
            write_raw(&mut output, &tx.amount.to_le_bytes())?;
            write_raw(&mut output, &tx.fee.to_le_bytes())?;
            write_raw(&mut output, &tx.nonce.to_le_bytes())?;
            write_raw(&mut output, &signed_tx.public_key)?;
            write_raw(&mut output, &signed_tx.signature)?;
        }

        match &block.reward_recipient {
            Some(address) => {
                output.push(1);
                write_bytes(&mut output, address.as_bytes())?;
            }
            None => output.push(0),
        }

        match &block.genesis_allocations {
            Some(allocations) => {
                allocations.validate()?;
                output.push(1);
                for address in [
                    &allocations.founder,
                    &allocations.community,
                    &allocations.games_rewards,
                    &allocations.development,
                ] {
                    write_bytes(&mut output, address.as_bytes())?;
                }
            }
            None => output.push(0),
        }

        write_raw(&mut output, &block.nonce.to_le_bytes())?;
        write_bytes(&mut output, block.hash.as_bytes())?;
        check_file_size(output.len())?;
    }

    Ok(output)
}

pub fn encode_block(block: &Block) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();

    write_network_data(&mut output, &block.index.to_le_bytes())?;
    write_network_data(&mut output, &block.timestamp.to_le_bytes())?;
    write_network_bytes(&mut output, block.previous_hash.as_bytes())?;

    let tx_count = u64::try_from(block.transactions.len())
        .map_err(|_| "Transaction count overflow".to_string())?;

    if tx_count > MAX_TRANSACTIONS_PER_BLOCK {
        return Err("Too many transactions in block".to_string());
    }

    write_network_data(&mut output, &tx_count.to_le_bytes())?;

    for signed_tx in &block.transactions {
        let tx = &signed_tx.transaction;

        write_network_data(&mut output, &tx.chain_id.to_le_bytes())?;
        write_network_bytes(&mut output, tx.sender.as_bytes())?;
        write_network_bytes(&mut output, tx.receiver.as_bytes())?;
        write_network_data(&mut output, &tx.amount.to_le_bytes())?;
        write_network_data(&mut output, &tx.fee.to_le_bytes())?;
        write_network_data(&mut output, &tx.nonce.to_le_bytes())?;
        write_network_data(&mut output, &signed_tx.public_key)?;
        write_network_data(&mut output, &signed_tx.signature)?;
    }

    match &block.reward_recipient {
        Some(address) => {
            write_network_data(&mut output, &[1])?;
            write_network_bytes(&mut output, address.as_bytes())?;
        }
        None => write_network_data(&mut output, &[0])?,
    }

    match &block.genesis_allocations {
        Some(allocations) => {
            allocations.validate()?;
            write_network_data(&mut output, &[1])?;
            for address in [
                &allocations.founder,
                &allocations.community,
                &allocations.games_rewards,
                &allocations.development,
            ] {
                write_network_bytes(&mut output, address.as_bytes())?;
            }
        }
        None => write_network_data(&mut output, &[0])?,
    }

    write_network_data(&mut output, &block.nonce.to_le_bytes())?;
    write_network_bytes(&mut output, block.hash.as_bytes())?;

    Ok(output)
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn read_exact(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| "Read position overflow".to_string())?;

        let bytes = self
            .data
            .get(self.position..end)
            .ok_or_else(|| "Unexpected end of storage data".to_string())?;

        self.position = end;
        Ok(bytes)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let bytes: [u8; 4] = self
            .read_exact(4)?
            .try_into()
            .map_err(|_| "Invalid u32".to_string())?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let bytes: [u8; 8] = self
            .read_exact(8)?
            .try_into()
            .map_err(|_| "Invalid u64".to_string())?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn read_bytes(&mut self, maximum: u64) -> Result<&'a [u8], String> {
        let length = self.read_u64()?;

        if length > maximum {
            return Err("Stored field exceeds maximum length".to_string());
        }

        let length = usize::try_from(length)
            .map_err(|_| "Stored field length exceeds platform limits".to_string())?;

        self.read_exact(length)
    }

    fn read_string(&mut self) -> Result<String, String> {
        let bytes = self.read_bytes(MAX_STRING_LENGTH)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| "Invalid UTF-8 in storage data".to_string())
    }

    fn read_genesis_allocations(&mut self) -> Result<Option<GenesisAllocations>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => {
                let allocations = GenesisAllocations {
                    founder: self.read_string()?,
                    community: self.read_string()?,
                    games_rewards: self.read_string()?,
                    development: self.read_string()?,
                };
                allocations.validate()?;
                Ok(Some(allocations))
            }
            _ => Err("Invalid Genesis allocations marker".to_string()),
        }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.position
    }

    fn is_finished(&self) -> bool {
        self.position == self.data.len()
    }
}

pub fn decode_block(data: &[u8]) -> Result<Block, String> {
    use super::transaction::{SignedTransaction, Transaction};

    if data.is_empty() || data.len() > super::super::network::message::MAX_BLOCK_SIZE {
        return Err("Invalid serialized block size".to_string());
    }

    let mut reader = Reader::new(data);

    let index = reader.read_u64()?;
    let timestamp = reader.read_u64()?;
    let previous_hash = reader.read_string()?;

    let tx_count = reader.read_u64()?;
    if tx_count > MAX_TRANSACTIONS_PER_BLOCK {
        return Err("Too many stored transactions".to_string());
    }

    const MIN_TRANSACTION_SIZE: usize = 140;
    let minimum_tx_size = usize::try_from(tx_count)
        .ok()
        .and_then(|count| count.checked_mul(MIN_TRANSACTION_SIZE))
        .ok_or_else(|| "Stored transaction count overflow".to_string())?;

    if minimum_tx_size > reader.remaining() {
        return Err("Stored transaction count exceeds available data".to_string());
    }

    let mut transactions = Vec::new();

    for _ in 0..tx_count {
        let chain_id = reader.read_u32()?;
        let sender = reader.read_string()?;
        let receiver = reader.read_string()?;
        let amount = reader.read_u64()?;
        let fee = reader.read_u64()?;
        let nonce = reader.read_u64()?;

        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(reader.read_exact(32)?);

        let mut signature = [0u8; 64];
        signature.copy_from_slice(reader.read_exact(64)?);

        transactions.push(SignedTransaction {
            transaction: Transaction {
                chain_id,
                sender,
                receiver,
                amount,
                fee,
                nonce,
            },
            public_key,
            signature,
        });
    }

    let reward_recipient = match reader.read_u8()? {
        0 => None,
        1 => Some(reader.read_string()?),
        _ => return Err("Invalid reward recipient marker".to_string()),
    };

    let genesis_allocations = reader.read_genesis_allocations()?;
    let nonce = reader.read_u64()?;
    let hash = reader.read_string()?;

    if !reader.is_finished() {
        return Err("Unexpected trailing data in block".to_string());
    }

    Ok(Block {
        index,
        timestamp,
        previous_hash,
        transactions,
        reward_recipient,
        genesis_allocations,
        nonce,
        hash,
    })
}

pub fn decode_chain(data: &[u8]) -> Result<Blockchain, String> {
    use super::transaction::{SignedTransaction, Transaction};

    let mut reader = Reader::new(data);

    if reader.read_exact(FILE_MAGIC.len())? != FILE_MAGIC {
        return Err("Invalid storage file magic".to_string());
    }

    let block_count = reader.read_u64()?;

    if block_count == 0 || block_count > MAX_BLOCKS {
        return Err("Invalid stored block count".to_string());
    }

    const MIN_BLOCK_SIZE: usize = 57;

    let minimum_size = usize::try_from(block_count)
        .ok()
        .and_then(|count| count.checked_mul(MIN_BLOCK_SIZE))
        .ok_or_else(|| "Stored block count overflow".to_string())?;

    if minimum_size > reader.remaining() {
        return Err("Stored block count exceeds available data".to_string());
    }

    let mut blocks = Vec::new();

    for _ in 0..block_count {
        let index = reader.read_u64()?;
        let timestamp = reader.read_u64()?;
        let previous_hash = reader.read_string()?;

        let tx_count = reader.read_u64()?;

        if tx_count > MAX_TRANSACTIONS_PER_BLOCK {
            return Err("Too many stored transactions".to_string());
        }

        const MIN_TRANSACTION_SIZE: usize = 140;

        let minimum_tx_size = usize::try_from(tx_count)
            .ok()
            .and_then(|count| count.checked_mul(MIN_TRANSACTION_SIZE))
            .ok_or_else(|| "Stored transaction count overflow".to_string())?;

        if minimum_tx_size > reader.remaining() {
            return Err("Stored transaction count exceeds available data".to_string());
        }

        let mut transactions = Vec::new();

        for _ in 0..tx_count {
            let chain_id = reader.read_u32()?;
            let sender = reader.read_string()?;
            let receiver = reader.read_string()?;
            let amount = reader.read_u64()?;
            let fee = reader.read_u64()?;
            let nonce = reader.read_u64()?;

            let mut public_key = [0u8; 32];
            public_key.copy_from_slice(reader.read_exact(32)?);

            let mut signature = [0u8; 64];
            signature.copy_from_slice(reader.read_exact(64)?);

            transactions.push(SignedTransaction {
                transaction: Transaction {
                    chain_id,
                    sender,
                    receiver,
                    amount,
                    fee,
                    nonce,
                },
                public_key,
                signature,
            });
        }

        let reward_recipient = match reader.read_u8()? {
            0 => None,
            1 => Some(reader.read_string()?),
            _ => return Err("Invalid reward recipient marker".to_string()),
        };

        let genesis_allocations = reader.read_genesis_allocations()?;
        let nonce = reader.read_u64()?;
        let hash = reader.read_string()?;

        blocks.push(Block {
            index,
            timestamp,
            previous_hash,
            transactions,
            reward_recipient,
            genesis_allocations,
            nonce,
            hash,
        });
    }

    if !reader.is_finished() {
        return Err("Unexpected trailing data in storage file".to_string());
    }

    let chain = Blockchain { blocks };

    if !chain.is_valid() {
        return Err("Stored blockchain failed validation".to_string());
    }

    Ok(chain)
}

pub fn save_chain(chain: &Blockchain, path: &std::path::Path) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::Write;

    if !chain.is_valid() {
        return Err("Cannot save an invalid blockchain".to_string());
    }

    let data = encode_chain(chain)?;
    let counter = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary_path = path.with_extension(format!("tmp-{}-{}", std::process::id(), counter));
    let mut created = false;

    let result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary_path)
            .map_err(|e| format!("Cannot create temporary file: {e}"))?;
        created = true;

        file.write_all(&data)
            .map_err(|e| format!("Cannot write blockchain: {e}"))?;

        file.sync_all()
            .map_err(|e| format!("Cannot sync blockchain file: {e}"))?;

        std::fs::rename(&temporary_path, path)
            .map_err(|e| format!("Cannot finalize blockchain file: {e}"))?;

        Ok(())
    })();

    if result.is_err() && created {
        let _ = std::fs::remove_file(&temporary_path);
    }

    result
}

pub fn create_chain_if_absent(chain: &Blockchain, path: &std::path::Path) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::Write;

    if !chain.is_valid() {
        return Err("Cannot create storage for an invalid blockchain".to_string());
    }

    let data = encode_chain(chain)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(path)
        .map_err(|error| format!("Cannot create new blockchain file: {error}"))?;

    file.write_all(&data)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("Cannot persist new blockchain: {error}"))
}

pub fn load_chain(path: &std::path::Path) -> Result<Blockchain, String> {
    let metadata =
        std::fs::metadata(path).map_err(|e| format!("Cannot read blockchain metadata: {e}"))?;

    if metadata.len() > MAX_FILE_SIZE {
        return Err("Blockchain file exceeds maximum size".to_string());
    }

    let file =
        std::fs::File::open(path).map_err(|e| format!("Cannot open blockchain file: {e}"))?;

    let mut data = Vec::new();
    file.take(MAX_FILE_SIZE + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("Cannot read blockchain file: {e}"))?;

    if data.len() as u64 > MAX_FILE_SIZE {
        return Err("Blockchain file exceeds maximum size".to_string());
    }

    decode_chain(&data)
}

#[cfg(test)]
mod tests {
    use super::super::transaction::derive_address;
    use super::*;
    use ed25519_dalek::SigningKey;

    fn sample_chain() -> Blockchain {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let miner = derive_address(&key.verifying_key());
        let mut chain = crate::test_support::sample_chain();
        chain.add_block(Vec::new(), 600, miner).unwrap();
        chain
    }

    #[test]
    fn check_file_size_enforces_maximum() {
        assert!(check_file_size(MAX_FILE_SIZE as usize).is_ok());
        assert!(check_file_size(MAX_FILE_SIZE as usize + 1).is_err());
    }

    #[test]
    fn encode_decode_preserves_chain() {
        let chain = sample_chain();
        let encoded = encode_chain(&chain).unwrap();
        let decoded = decode_chain(&encoded).unwrap();

        assert_eq!(decoded.blocks.len(), chain.blocks.len());

        for (original, restored) in chain.blocks.iter().zip(decoded.blocks.iter()) {
            assert_eq!(original.index, restored.index);
            assert_eq!(original.timestamp, restored.timestamp);
            assert_eq!(original.previous_hash, restored.previous_hash);
            assert_eq!(original.hash, restored.hash);
            assert_eq!(original.nonce, restored.nonce);
            assert_eq!(original.reward_recipient, restored.reward_recipient);
            assert_eq!(original.transactions.len(), restored.transactions.len());
        }
    }

    #[test]
    fn encode_decode_preserves_block() {
        let chain = sample_chain();
        let original = &chain.blocks[1];

        let encoded = encode_block(original).unwrap();
        let decoded = decode_block(&encoded).unwrap();
        let re_encoded = encode_block(&decoded).unwrap();

        assert_eq!(encoded, re_encoded);
        assert_eq!(original.hash, decoded.hash);
        assert_eq!(original.transactions.len(), decoded.transactions.len());
    }

    #[test]
    fn rejects_block_exceeding_network_message_limit() {
        let chain = sample_chain();
        let mut block = chain.blocks[1].clone();
        block.previous_hash = "a".repeat(1_000_000);
        block.reward_recipient = Some("b".repeat(1_000_000));
        block.hash = "c".repeat(1_000_000);

        let result = encode_block(&block);

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("maximum block size"));
    }

    #[test]
    fn rejects_trailing_block_data() {
        let chain = sample_chain();
        let mut encoded = encode_block(&chain.blocks[1]).unwrap();

        encoded.push(0);

        assert!(decode_block(&encoded).is_err());
    }

    #[test]
    fn rejects_impossible_block_count() {
        let chain = sample_chain();
        let mut encoded = encode_chain(&chain).unwrap();

        encoded[8..16].copy_from_slice(&10_000_000u64.to_le_bytes());

        assert!(decode_chain(&encoded).is_err());
    }

    #[test]
    fn rejects_impossible_transaction_count() {
        let chain = sample_chain();
        let mut encoded = encode_chain(&chain).unwrap();

        let offset = 16 + 16 + 8 + chain.blocks[0].previous_hash.len();
        encoded[offset..offset + 8].copy_from_slice(&100_000u64.to_le_bytes());

        assert!(decode_chain(&encoded).is_err());
    }

    #[test]
    fn rejects_truncated_storage() {
        let chain = sample_chain();
        let mut encoded = encode_chain(&chain).unwrap();
        encoded.pop();
        assert!(decode_chain(&encoded).is_err());
    }

    #[test]
    fn rejects_trailing_storage_data() {
        let chain = sample_chain();
        let mut encoded = encode_chain(&chain).unwrap();
        encoded.push(0);
        assert!(decode_chain(&encoded).is_err());
    }

    #[test]
    fn create_chain_if_absent_creates_valid_chain() {
        let path = std::env::temp_dir().join(format!(
            "solzin-genesis-create-test-{}.dat",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let chain = sample_chain();
        create_chain_if_absent(&chain, &path).unwrap();

        let loaded = load_chain(&path).unwrap();
        assert_eq!(
            loaded.blocks.last().unwrap().hash,
            chain.blocks.last().unwrap().hash
        );

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn create_chain_if_absent_preserves_existing_file() {
        let path = std::env::temp_dir().join(format!(
            "solzin-genesis-existing-test-{}.dat",
            std::process::id()
        ));
        let original = b"existing blockchain data";
        std::fs::write(&path, original).unwrap();

        assert!(create_chain_if_absent(&sample_chain(), &path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn save_and_load_chain_from_file() {
        let chain = sample_chain();
        let path =
            std::env::temp_dir().join(format!("solzin-storage-test-{}.dat", std::process::id()));

        save_chain(&chain, &path).unwrap();
        let loaded = load_chain(&path).unwrap();

        assert_eq!(loaded.blocks.len(), chain.blocks.len());
        assert_eq!(
            loaded.blocks.last().unwrap().hash,
            chain.blocks.last().unwrap().hash
        );

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_file_larger_than_maximum_size() {
        let path =
            std::env::temp_dir().join(format!("solzin-oversized-test-{}.dat", std::process::id()));

        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_FILE_SIZE + 1).unwrap();

        assert!(load_chain(&path).is_err());

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn refuses_to_save_invalid_chain() {
        let mut chain = sample_chain();
        chain.blocks.last_mut().unwrap().hash = "invalid".to_string();

        let path =
            std::env::temp_dir().join(format!("solzin-invalid-test-{}.dat", std::process::id()));

        assert!(save_chain(&chain, &path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn does_not_delete_existing_temporary_file() {
        let path = std::env::temp_dir().join(format!(
            "solzin-existing-temp-test-{}.dat",
            std::process::id()
        ));
        let counter = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temporary_path = path.with_extension(format!("tmp-{}-{}", std::process::id(), counter));
        let original = b"another operation's temporary data";

        std::fs::write(&temporary_path, original).unwrap();

        assert!(save_chain(&sample_chain(), &path).is_ok());
        assert_eq!(std::fs::read(&temporary_path).unwrap(), original);
        assert!(path.exists());
        std::fs::remove_file(&path).unwrap();

        std::fs::remove_file(temporary_path).unwrap();
    }
}
