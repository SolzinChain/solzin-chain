use primitive_types::U256;
use sha2::{Digest, Sha256};
use std::fmt::Write;

use super::economics::GenesisAllocations;
use super::pow::hash_meets_target;
use super::transaction::SignedTransaction;

#[derive(Debug, Clone)]
pub struct Block {
    pub index: u64,
    pub timestamp: u64,
    pub previous_hash: String,
    pub transactions: Vec<SignedTransaction>,
    pub reward_recipient: Option<String>,
    pub genesis_allocations: Option<GenesisAllocations>,
    pub nonce: u64,
    pub hash: String,
}

fn hash_bytes_match_hex(bytes: &[u8; 32], hex: &str) -> bool {
    if hex.len() != 64 {
        return false;
    }

    let encoded = hex.as_bytes();

    for (index, byte) in bytes.iter().enumerate() {
        let high = b"0123456789abcdef"[(byte >> 4) as usize];
        let low = b"0123456789abcdef"[(byte & 0x0f) as usize];

        if encoded[index * 2] != high || encoded[index * 2 + 1] != low {
            return false;
        }
    }

    true
}

fn hash_with_nonce(mut hasher: Sha256, nonce: u64) -> [u8; 32] {
    hasher.update(nonce.to_le_bytes());
    let first = hasher.finalize();
    let second = Sha256::digest(first);

    let mut result = [0u8; 32];
    result.copy_from_slice(&second);
    result
}

pub struct BlockMiningJob {
    block: Block,
    target: U256,
    prefix_hasher: Sha256,
    finished: bool,
}

impl BlockMiningJob {
    pub fn new(mut block: Block, target: U256) -> Self {
        block.nonce = 0;
        block.hash.clear();
        let prefix_hasher = block.hash_hasher_before_nonce();

        Self {
            block,
            target,
            prefix_hasher,
            finished: false,
        }
    }

    pub fn block_index(&self) -> u64 {
        self.block.index
    }

    pub fn timestamp(&self) -> u64 {
        self.block.timestamp
    }

    pub fn step(&mut self, max_attempts: u64) -> Result<bool, String> {
        if self.finished {
            return Err(String::from("Mining job is already finished"));
        }

        for _ in 0..max_attempts {
            let hash_bytes = hash_with_nonce(self.prefix_hasher.clone(), self.block.nonce);

            if hash_meets_target(&hash_bytes, self.target) {
                let mut output = String::with_capacity(64);
                for byte in hash_bytes {
                    write!(&mut output, "{byte:02x}").expect("String write failed");
                }
                self.block.hash = output;
                self.finished = true;
                return Ok(true);
            }

            self.block.nonce = self
                .block
                .nonce
                .checked_add(1)
                .ok_or_else(|| String::from("Nonce space exhausted"))?;
        }

        Ok(false)
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn into_block(self) -> Result<Block, String> {
        if !self.finished {
            return Err(String::from("Mining job is not finished"));
        }
        Ok(self.block)
    }
}

impl Block {
    fn hash_hasher_before_nonce(&self) -> Sha256 {
        let mut hasher = Sha256::new();

        hasher.update(b"SOLZIN-BLOCK-V3");
        hasher.update(self.index.to_le_bytes());
        hasher.update(self.timestamp.to_le_bytes());

        let previous = self.previous_hash.as_bytes();
        let previous_len = u64::try_from(previous.len()).expect("Previous hash too long");
        hasher.update(previous_len.to_le_bytes());
        hasher.update(previous);

        let transaction_count =
            u64::try_from(self.transactions.len()).expect("Too many transactions");
        hasher.update(transaction_count.to_le_bytes());

        for tx in &self.transactions {
            tx.update_hash(&mut hasher);
        }

        match &self.reward_recipient {
            Some(address) => {
                hasher.update([1]);
                let address_len = u64::try_from(address.len()).expect("Reward address too long");
                hasher.update(address_len.to_le_bytes());
                hasher.update(address.as_bytes());
            }
            None => hasher.update([0]),
        }

        match &self.genesis_allocations {
            Some(allocations) => {
                hasher.update([1]);
                for (address, amount) in allocations.entries() {
                    let address_len =
                        u64::try_from(address.len()).expect("Genesis address too long");
                    hasher.update(address_len.to_le_bytes());
                    hasher.update(address.as_bytes());
                    hasher.update(amount.to_le_bytes());
                }
            }
            None => hasher.update([0]),
        }

        hasher
    }

    pub fn calculate_hash_bytes(&self) -> [u8; 32] {
        hash_with_nonce(self.hash_hasher_before_nonce(), self.nonce)
    }

    pub fn calculate_hash(&self) -> String {
        let bytes = self.calculate_hash_bytes();
        let mut output = String::with_capacity(64);

        for byte in bytes {
            write!(&mut output, "{byte:02x}").expect("String write failed");
        }

        output
    }

    pub fn is_valid(&self) -> bool {
        let hash_bytes = self.calculate_hash_bytes();
        hash_bytes_match_hex(&hash_bytes, &self.hash)
    }

    pub fn has_valid_pow_target(&self, target: U256) -> bool {
        let hash_bytes = self.calculate_hash_bytes();
        hash_bytes_match_hex(&hash_bytes, &self.hash) && hash_meets_target(&hash_bytes, target)
    }

    pub fn mine_to_target(&mut self, target: U256, max_attempts: u64) -> Result<(), String> {
        self.nonce = 0;
        let prefix_hasher = self.hash_hasher_before_nonce();

        for _ in 0..max_attempts {
            let hash_bytes = hash_with_nonce(prefix_hasher.clone(), self.nonce);

            if hash_meets_target(&hash_bytes, target) {
                let mut output = String::with_capacity(64);
                for byte in hash_bytes {
                    write!(&mut output, "{byte:02x}").expect("String write failed");
                }
                self.hash = output;
                return Ok(());
            }

            self.nonce = self
                .nonce
                .checked_add(1)
                .ok_or_else(|| String::from("Nonce space exhausted"))?;
        }

        Err(String::from("Mining attempt limit reached"))
    }
}

#[cfg(test)]
mod pow_tests {
    use super::*;

    fn sample_block() -> Block {
        Block {
            index: 1,
            timestamp: 600,
            previous_hash: String::from("genesis"),
            transactions: Vec::new(),
            reward_recipient: None,
            genesis_allocations: None,
            nonce: 0,
            hash: String::new(),
        }
    }

    #[test]
    fn hash_hex_comparison_accepts_valid_lowercase_hash() {
        let bytes = [0xab; 32];
        assert!(hash_bytes_match_hex(&bytes, &"ab".repeat(32)));
    }

    #[test]
    fn hash_hex_comparison_rejects_uppercase_hash() {
        let bytes = [0xab; 32];
        assert!(!hash_bytes_match_hex(&bytes, &"AB".repeat(32)));
    }

    #[test]
    fn hash_hex_comparison_rejects_invalid_length() {
        let bytes = [0xab; 32];
        assert!(!hash_bytes_match_hex(&bytes, &"ab".repeat(31)));
        assert!(!hash_bytes_match_hex(&bytes, &"ab".repeat(33)));
    }

    #[test]
    fn hash_hex_comparison_rejects_invalid_character() {
        let bytes = [0xab; 32];
        let mut hash = "ab".repeat(32);
        hash.replace_range(0..1, "g");
        assert!(!hash_bytes_match_hex(&bytes, &hash));
    }

    #[test]
    fn target_mining_produces_valid_hash() {
        let mut block = sample_block();
        block.mine_to_target(U256::MAX, 1_000_000).unwrap();

        assert!(block.has_valid_pow_target(U256::MAX));
    }

    #[test]
    fn rejects_hash_that_does_not_meet_target() {
        let mut block = sample_block();
        block.mine_to_target(U256::MAX, 1_000_000).unwrap();

        assert!(!block.has_valid_pow_target(U256::zero()));
    }

    #[test]
    fn mining_stops_at_attempt_limit() {
        let mut block = sample_block();

        let result = block.mine_to_target(U256::zero(), 1);

        assert_eq!(result, Err(String::from("Mining attempt limit reached")));
    }

    #[test]
    fn incremental_mining_preserves_nonce_between_steps() {
        let mut job = BlockMiningJob::new(sample_block(), U256::zero());

        assert!(!job.step(3).unwrap());
        assert_eq!(job.block.nonce, 3);

        assert!(!job.step(2).unwrap());
        assert_eq!(job.block.nonce, 5);
        assert!(!job.is_finished());
    }

    #[test]
    fn incremental_mining_finds_valid_hash() {
        let mut job = BlockMiningJob::new(sample_block(), U256::MAX);

        assert!(job.step(1).unwrap());
        assert!(job.is_finished());

        let block = job.into_block().unwrap();
        assert!(block.has_valid_pow_target(U256::MAX));
    }

    #[test]
    fn incremental_and_existing_mining_produce_same_hash() {
        let mut expected = sample_block();
        expected.mine_to_target(U256::MAX, 1).unwrap();

        let mut job = BlockMiningJob::new(sample_block(), U256::MAX);
        assert!(job.step(1).unwrap());
        let actual = job.into_block().unwrap();

        assert_eq!(actual.hash, expected.hash);
        assert_eq!(actual.nonce, expected.nonce);
    }
}
