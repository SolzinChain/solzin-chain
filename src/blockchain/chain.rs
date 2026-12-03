use super::Block;
use super::block::BlockMiningJob;
use super::economics::GenesisAllocations;
use super::ledger::Ledger;
use super::mempool::Mempool;
use super::pow::{calculate_block_work, calculate_next_target};
use primitive_types::{U256, U512};
use std::collections::VecDeque;

pub const INITIAL_TARGET: U256 = U256([u64::MAX, u64::MAX, u64::MAX, 0x00FFFFFFFFFFFFFF]);
pub const POW_LIMIT: U256 = U256([u64::MAX, u64::MAX, u64::MAX, 0x0FFFFFFFFFFFFFFF]);

pub const CHAIN_ID: u32 = 2;
pub const COIN: u64 = 100_000_000;
pub const MAX_SUPPLY: u64 = 42_000_000 * COIN;
pub const MINING_BUDGET: u64 = 21_000_000 * COIN;

pub const FOUNDER_ALLOCATION: u64 = 2_100_000 * COIN;
pub const COMMUNITY_ALLOCATION: u64 = 2_520_000 * COIN;
pub const GAMES_REWARDS_ALLOCATION: u64 = 10_500_000 * COIN;
pub const DEVELOPMENT_ALLOCATION: u64 = 5_880_000 * COIN;

pub const INITIAL_BLOCK_SUBSIDY: u64 = 50 * COIN;
pub const HALVING_INTERVAL: u64 = 210_000;

pub const TARGET_BLOCK_TIME: u64 = 600;
pub const DIFFICULTY_ADJUSTMENT_INTERVAL: u64 = 2016;
pub const MAX_DIFFICULTY_ADJUSTMENT_FACTOR: u64 = 4;
pub const MAX_BLOCK_LOCATOR_HASHES: usize = 101;
pub const MAX_BLOCKS_PER_BATCH: usize = 128;
pub const MEDIAN_TIME_PAST_WINDOW: usize = 11;

pub fn block_subsidy(block_height: u64) -> u64 {
    if block_height == 0 {
        return 0;
    }

    let halvings = block_height / HALVING_INTERVAL;

    if halvings >= u64::BITS as u64 {
        return 0;
    }

    INITIAL_BLOCK_SUBSIDY >> halvings
}

fn median_time_past(blocks: &[Block]) -> Result<u64, String> {
    if blocks.is_empty() {
        return Err(String::from(
            "Cannot calculate median time past from empty history",
        ));
    }

    let count = blocks.len().min(MEDIAN_TIME_PAST_WINDOW);
    let start = blocks.len() - count;

    let mut timestamps: Vec<u64> = blocks[start..]
        .iter()
        .map(|block| block.timestamp)
        .collect();

    timestamps.sort_unstable();

    Ok(timestamps[count / 2])
}

fn calculate_target_for_next_block(
    blocks: &[Block],
    interval: u64,
    target_block_time: u64,
    initial_target: U256,
    pow_limit: U256,
) -> Result<U256, String> {
    if target_block_time == 0 {
        return Err(String::from("Target block time must be greater than zero"));
    }

    if initial_target.is_zero() || pow_limit.is_zero() {
        return Err(String::from(
            "Initial target and proof-of-work limit must be greater than zero",
        ));
    }

    if initial_target > pow_limit {
        return Err(String::from("Initial target exceeds proof-of-work limit"));
    }

    if interval < 2 {
        return Err(String::from("Difficulty interval must be at least 2"));
    }

    if blocks.is_empty() {
        return Err(String::from("Blockchain cannot be empty"));
    }

    for (position, block) in blocks.iter().enumerate() {
        let expected_index = u64::try_from(position)
            .map_err(|_| String::from("Block position exceeds index limits"))?;

        if block.index != expected_index {
            return Err(String::from("Invalid block indexes in history"));
        }
    }

    calculate_target_for_validated_history(
        blocks,
        interval,
        target_block_time,
        initial_target,
        pow_limit,
    )
}

fn calculate_target_for_validated_history(
    blocks: &[Block],
    interval: u64,
    target_block_time: u64,
    initial_target: U256,
    pow_limit: U256,
) -> Result<U256, String> {
    if interval < 2 || target_block_time == 0 {
        return Err(String::from("Invalid difficulty parameters"));
    }

    if initial_target.is_zero() || pow_limit.is_zero() || initial_target > pow_limit {
        return Err(String::from("Invalid proof-of-work targets"));
    }

    let previous = blocks
        .last()
        .ok_or_else(|| String::from("Blockchain cannot be empty"))?;

    let next_index = previous
        .index
        .checked_add(1)
        .ok_or_else(|| String::from("Block index overflow"))?;

    let expected_timespan = target_block_time
        .checked_mul(interval - 1)
        .ok_or_else(|| String::from("Expected timespan overflow"))?;

    let mut target = initial_target;
    let mut boundary = interval;

    while boundary <= next_index {
        let first_index = boundary - interval;
        let last_index = boundary - 1;

        let first_position = usize::try_from(first_index)
            .map_err(|_| String::from("First retarget index exceeds platform limits"))?;

        let first = blocks
            .get(first_position)
            .ok_or_else(|| String::from("Missing first retarget block"))?;

        let last_position = usize::try_from(last_index)
            .map_err(|_| String::from("Last retarget index exceeds platform limits"))?;

        let last = blocks
            .get(last_position)
            .ok_or_else(|| String::from("Missing last retarget block"))?;

        if first.index != first_index || last.index != last_index {
            return Err(String::from("Invalid block indexes in retarget history"));
        }

        let actual_timespan = last.timestamp.saturating_sub(first.timestamp);

        target = calculate_next_target(
            target,
            actual_timespan,
            expected_timespan,
            pow_limit,
            MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
        )?;

        if next_index - boundary < interval {
            break;
        }

        boundary = boundary
            .checked_add(interval)
            .ok_or_else(|| String::from("Difficulty boundary overflow"))?;
    }

    Ok(target)
}

fn expected_target_for_next_block(blocks: &[Block]) -> Result<U256, String> {
    calculate_target_for_next_block(
        blocks,
        DIFFICULTY_ADJUSTMENT_INTERVAL,
        TARGET_BLOCK_TIME,
        INITIAL_TARGET,
        POW_LIMIT,
    )
}

#[derive(Clone)]
pub struct Blockchain {
    pub blocks: Vec<Block>,
}

pub(crate) struct IncrementalChainValidator {
    ledger: Ledger,
    target: U256,
    total_work: U512,
    next_index: Option<u64>,
    last_hash: String,
    timestamps: VecDeque<u64>,
}

impl IncrementalChainValidator {
    pub(crate) fn new(blockchain: &Blockchain) -> Result<Self, String> {
        let (ledger, total_work) = blockchain.validate_and_replay_with_work_params(
            DIFFICULTY_ADJUSTMENT_INTERVAL,
            TARGET_BLOCK_TIME,
            INITIAL_TARGET,
            POW_LIMIT,
            MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
        )?;

        let last = blockchain
            .blocks
            .last()
            .ok_or_else(|| String::from("Blockchain cannot be empty"))?;

        let next_index = last.index.checked_add(1);

        let target = calculate_target_for_validated_history(
            &blockchain.blocks,
            DIFFICULTY_ADJUSTMENT_INTERVAL,
            TARGET_BLOCK_TIME,
            INITIAL_TARGET,
            POW_LIMIT,
        )?;

        let timestamps = blockchain
            .blocks
            .iter()
            .rev()
            .take(MEDIAN_TIME_PAST_WINDOW)
            .map(|block| block.timestamp)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();

        Ok(Self {
            ledger,
            target,
            total_work,
            next_index,
            last_hash: last.hash.clone(),
            timestamps,
        })
    }

    pub(crate) fn add_received_blocks(
        &mut self,
        candidate: &mut Blockchain,
        blocks: Vec<Block>,
    ) -> Result<(), String> {
        if blocks.is_empty() {
            return Ok(());
        }

        if blocks.len() > MAX_BLOCKS_PER_BATCH {
            return Err(String::from("Received block batch exceeds maximum size"));
        }

        let last = candidate
            .blocks
            .last()
            .ok_or_else(|| String::from("Blockchain cannot be empty"))?;

        if last.index.checked_add(1) != self.next_index || last.hash != self.last_hash {
            return Err(String::from(
                "Incremental validator state does not match candidate chain",
            ));
        }

        let mut next_ledger = self.ledger.clone();
        let mut next_target = self.target;
        let mut next_total_work = self.total_work;
        let mut next_index = self.next_index;
        let mut next_last_hash = self.last_hash.clone();
        let mut next_timestamps = self.timestamps.clone();
        let mut new_blocks = Vec::with_capacity(blocks.len());

        let expected_timespan = TARGET_BLOCK_TIME
            .checked_mul(DIFFICULTY_ADJUSTMENT_INTERVAL - 1)
            .ok_or_else(|| String::from("Expected timespan overflow"))?;

        let mut blocks = blocks.into_iter().peekable();

        while let Some(block) = blocks.next() {
            super::storage::encode_block(&block)?;

            let expected_index = next_index.ok_or_else(|| String::from("Block index overflow"))?;

            if block.index != expected_index {
                return Err(String::from("Invalid received block index"));
            }

            if block.previous_hash != next_last_hash {
                return Err(String::from("Invalid previous block hash"));
            }

            if block.genesis_allocations.is_some() {
                return Err(String::from(
                    "Non-genesis block cannot contain genesis allocations",
                ));
            }

            let mut timestamps: Vec<u64> = next_timestamps.iter().copied().collect();

            if timestamps.is_empty() {
                return Err(String::from("Missing timestamp history"));
            }

            timestamps.sort_unstable();
            let median_time = timestamps[timestamps.len() / 2];

            if block.timestamp <= median_time {
                return Err(String::from(
                    "Block timestamp is not greater than median time past",
                ));
            }

            let miner = block
                .reward_recipient
                .as_deref()
                .ok_or_else(|| String::from("Block is missing reward recipient"))?;

            if !super::transaction::is_valid_address(miner) {
                return Err(String::from("Invalid miner reward address"));
            }

            if !block.has_valid_pow_target(next_target) {
                return Err(String::from("Received block has invalid proof of work"));
            }

            next_ledger.apply_block_in_place(&block.transactions, miner, block.index)?;

            let block_work = calculate_block_work(next_target)?;
            let (updated_work, overflow) = next_total_work.overflowing_add(block_work);

            if overflow {
                return Err(String::from("Cumulative chain work overflow"));
            }

            next_total_work = updated_work;
            next_last_hash = block.hash.clone();

            let accepted_index = block.index;
            let last_timestamp = block.timestamp;
            next_timestamps.push_back(last_timestamp);

            if next_timestamps.len() > MEDIAN_TIME_PAST_WINDOW {
                next_timestamps.pop_front();
            }

            new_blocks.push(block);

            next_index = accepted_index.checked_add(1);

            if let Some(index) = next_index {
                if index % DIFFICULTY_ADJUSTMENT_INTERVAL == 0 {
                    let first_index = index
                        .checked_sub(DIFFICULTY_ADJUSTMENT_INTERVAL)
                        .ok_or_else(|| String::from("Invalid difficulty boundary"))?;

                    let first_position = usize::try_from(first_index).map_err(|_| {
                        String::from("First retarget index exceeds platform limits")
                    })?;

                    let first = if first_position < candidate.blocks.len() {
                        &candidate.blocks[first_position]
                    } else {
                        new_blocks
                            .get(first_position - candidate.blocks.len())
                            .ok_or_else(|| String::from("Missing first retarget block"))?
                    };

                    let actual_timespan = last_timestamp.saturating_sub(first.timestamp);

                    next_target = calculate_next_target(
                        next_target,
                        actual_timespan,
                        expected_timespan,
                        POW_LIMIT,
                        MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
                    )?;
                }
            } else if blocks.peek().is_some() {
                return Err(String::from("Block index overflow"));
            }
        }

        candidate.blocks.extend(new_blocks);
        self.ledger = next_ledger;
        self.target = next_target;
        self.total_work = next_total_work;
        self.next_index = next_index;
        self.last_hash = next_last_hash;
        self.timestamps = next_timestamps;

        Ok(())
    }

    pub(crate) fn build_locator(&self, blockchain: &Blockchain) -> Result<Vec<[u8; 32]>, String> {
        let last = blockchain
            .blocks
            .last()
            .ok_or_else(|| String::from("Blockchain cannot be empty"))?;

        if last.index.checked_add(1) != self.next_index || last.hash != self.last_hash {
            return Err(String::from(
                "Incremental validator state does not match candidate chain",
            ));
        }

        build_locator_from_blocks(&blockchain.blocks)
    }
}

fn build_locator_from_blocks(blocks: &[Block]) -> Result<Vec<[u8; 32]>, String> {
    if blocks.is_empty() {
        return Err(String::from("Blockchain cannot be empty"));
    }

    let mut locator = Vec::with_capacity(MAX_BLOCK_LOCATOR_HASHES);
    let mut position = blocks.len() - 1;
    let mut step = 1usize;

    loop {
        locator.push(blocks[position].calculate_hash_bytes());

        if position == 0 || locator.len() == MAX_BLOCK_LOCATOR_HASHES {
            break;
        }

        position = position.saturating_sub(step);

        if locator.len() >= 10 {
            step = step.saturating_mul(2);
        }
    }

    if locator.last() != Some(&blocks[0].calculate_hash_bytes()) {
        if locator.len() == MAX_BLOCK_LOCATOR_HASHES {
            locator.pop();
        }
        locator.push(blocks[0].calculate_hash_bytes());
    }

    Ok(locator)
}

impl Blockchain {
    pub fn new_with_genesis(allocations: GenesisAllocations) -> Result<Self, String> {
        allocations.validate()?;

        let mut genesis = Block {
            index: 0,
            timestamp: 0,
            previous_hash: String::from("0"),
            transactions: Vec::new(),
            reward_recipient: None,
            genesis_allocations: Some(allocations),
            nonce: 0,
            hash: String::new(),
        };

        genesis.hash = genesis.calculate_hash();

        Ok(Self {
            blocks: vec![genesis],
        })
    }

    pub fn prepare_mining_job(
        &self,
        transactions: Vec<super::transaction::SignedTransaction>,
        timestamp: u64,
        reward_recipient: String,
        adjusted_time: u64,
    ) -> Result<BlockMiningJob, String> {
        let max_future_timestamp =
            adjusted_time.saturating_add(super::time::MAX_FUTURE_BLOCK_TIME_SECS);
        if timestamp > max_future_timestamp {
            return Err(String::from(
                "Local block timestamp is too far in the future",
            ));
        }

        let mut ledger = self
            .validate_and_replay_with_params(
                DIFFICULTY_ADJUSTMENT_INTERVAL,
                TARGET_BLOCK_TIME,
                INITIAL_TARGET,
                POW_LIMIT,
                MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
            )
            .map_err(|_| String::from("Cannot prepare a block on an invalid blockchain"))?;

        if !super::transaction::is_valid_address(&reward_recipient) {
            return Err(String::from("Invalid miner reward address"));
        }

        let previous = self
            .blocks
            .last()
            .ok_or_else(|| String::from("Blockchain cannot be empty"))?;
        let median_time = median_time_past(&self.blocks)?;
        if timestamp <= median_time {
            return Err(String::from(
                "Block timestamp is not greater than median time past",
            ));
        }

        let next_index = previous
            .index
            .checked_add(1)
            .ok_or_else(|| String::from("Block index overflow"))?;

        let block = Block {
            index: next_index,
            timestamp,
            previous_hash: previous.hash.clone(),
            transactions,
            reward_recipient: Some(reward_recipient.clone()),
            genesis_allocations: None,
            nonce: 0,
            hash: String::new(),
        };

        let mut size_check_block = block.clone();
        size_check_block.hash = "0".repeat(64);
        super::storage::encode_block(&size_check_block)?;

        ledger.apply_block_in_place(&block.transactions, &reward_recipient, block.index)?;

        let target = expected_target_for_next_block(&self.blocks)?;
        Ok(BlockMiningJob::new(block, target))
    }

    pub fn add_block(
        &mut self,
        transactions: Vec<super::transaction::SignedTransaction>,
        timestamp: u64,
        reward_recipient: String,
    ) -> Result<(), String> {
        let mut ledger = self
            .validate_and_replay_with_params(
                DIFFICULTY_ADJUSTMENT_INTERVAL,
                TARGET_BLOCK_TIME,
                INITIAL_TARGET,
                POW_LIMIT,
                MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
            )
            .map_err(|_| String::from("Cannot add block to an invalid blockchain"))?;

        if !super::transaction::is_valid_address(&reward_recipient) {
            return Err(String::from("Invalid miner reward address"));
        }

        let previous = self
            .blocks
            .last()
            .ok_or_else(|| String::from("Blockchain cannot be empty"))?;

        let median_time = median_time_past(&self.blocks)?;
        if timestamp <= median_time {
            return Err(String::from(
                "Block timestamp is not greater than median time past",
            ));
        }

        let next_index = previous
            .index
            .checked_add(1)
            .ok_or_else(|| String::from("Block index overflow"))?;

        let mut block = Block {
            index: next_index,
            timestamp,
            previous_hash: previous.hash.clone(),
            transactions,
            reward_recipient: Some(reward_recipient.clone()),
            genesis_allocations: None,
            nonce: 0,
            hash: String::new(),
        };

        let mut size_check_block = block.clone();
        size_check_block.hash = "0".repeat(64);
        super::storage::encode_block(&size_check_block)?;

        ledger.apply_block_in_place(&block.transactions, &reward_recipient, block.index)?;
        let target = expected_target_for_next_block(&self.blocks)?;
        block.mine_to_target(target, 1_000_000)?;

        self.blocks.push(block);

        Ok(())
    }

    pub fn add_local_block(
        &mut self,
        transactions: Vec<super::transaction::SignedTransaction>,
        timestamp: u64,
        reward_recipient: String,
        adjusted_time: u64,
    ) -> Result<(), String> {
        let max_future_timestamp =
            adjusted_time.saturating_add(super::time::MAX_FUTURE_BLOCK_TIME_SECS);

        if timestamp > max_future_timestamp {
            return Err(String::from(
                "Local block timestamp is too far in the future",
            ));
        }

        self.add_block(transactions, timestamp, reward_recipient)
    }

    pub fn add_local_block_from_mempool(
        &mut self,
        mempool: &mut Mempool,
        timestamp: u64,
        reward_recipient: String,
        adjusted_time: u64,
        max_transactions: usize,
        max_bytes: usize,
    ) -> Result<(), String> {
        let confirmed_ledger = self.ledger()?;

        let selected = mempool.select_for_block(&confirmed_ledger, max_transactions, max_bytes);

        self.add_local_block(selected.clone(), timestamp, reward_recipient, adjusted_time)?;

        let updated_ledger = self.ledger()?;
        mempool.reconcile_after_block(&selected, &updated_ledger);

        Ok(())
    }

    pub fn add_received_block(&mut self, block: Block) -> Result<(), String> {
        self.add_received_blocks(vec![block])
    }

    pub fn add_received_blocks(&mut self, blocks: Vec<Block>) -> Result<(), String> {
        if blocks.is_empty() {
            return Ok(());
        }

        if blocks.len() > MAX_BLOCKS_PER_BATCH {
            return Err(String::from("Received block batch exceeds maximum size"));
        }

        let mut ledger = self
            .validate_and_replay_with_params(
                DIFFICULTY_ADJUSTMENT_INTERVAL,
                TARGET_BLOCK_TIME,
                INITIAL_TARGET,
                POW_LIMIT,
                MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
            )
            .map_err(|_| String::from("Cannot add blocks to an invalid blockchain"))?;
        let mut new_blocks = Vec::with_capacity(blocks.len());
        let mut target = calculate_target_for_validated_history(
            &self.blocks,
            DIFFICULTY_ADJUSTMENT_INTERVAL,
            TARGET_BLOCK_TIME,
            INITIAL_TARGET,
            POW_LIMIT,
        )?;

        let expected_timespan = TARGET_BLOCK_TIME
            .checked_mul(DIFFICULTY_ADJUSTMENT_INTERVAL - 1)
            .ok_or_else(|| String::from("Expected timespan overflow"))?;

        let mut blocks = blocks.into_iter().peekable();

        while let Some(block) = blocks.next() {
            super::storage::encode_block(&block)?;

            let previous = new_blocks
                .last()
                .or_else(|| self.blocks.last())
                .ok_or_else(|| String::from("Blockchain cannot be empty"))?;

            let expected_index = previous
                .index
                .checked_add(1)
                .ok_or_else(|| String::from("Block index overflow"))?;

            if block.index != expected_index {
                return Err(String::from("Invalid received block index"));
            }

            if block.previous_hash != previous.hash {
                return Err(String::from("Invalid previous block hash"));
            }

            let mut timestamps = Vec::with_capacity(MEDIAN_TIME_PAST_WINDOW);

            for previous_block in new_blocks
                .iter()
                .rev()
                .chain(self.blocks.iter().rev())
                .take(MEDIAN_TIME_PAST_WINDOW)
            {
                timestamps.push(previous_block.timestamp);
            }

            timestamps.sort_unstable();
            let median_time = timestamps[timestamps.len() / 2];

            if block.timestamp <= median_time {
                return Err(String::from(
                    "Block timestamp is not greater than median time past",
                ));
            }

            let miner = block
                .reward_recipient
                .as_deref()
                .ok_or_else(|| String::from("Block is missing reward recipient"))?;

            if !super::transaction::is_valid_address(miner) {
                return Err(String::from("Invalid miner reward address"));
            }

            if !block.has_valid_pow_target(target) {
                return Err(String::from("Received block has invalid proof of work"));
            }

            ledger.apply_block_in_place(&block.transactions, miner, block.index)?;

            if expected_index == u64::MAX {
                new_blocks.push(block);
                if blocks.peek().is_some() {
                    return Err(String::from("Block index overflow"));
                }
                break;
            }

            let next_index = expected_index
                .checked_add(1)
                .ok_or_else(|| String::from("Block index overflow"))?;

            let last_timestamp = block.timestamp;
            new_blocks.push(block);

            if next_index % DIFFICULTY_ADJUSTMENT_INTERVAL == 0 {
                let first_index = next_index
                    .checked_sub(DIFFICULTY_ADJUSTMENT_INTERVAL)
                    .ok_or_else(|| String::from("Invalid difficulty boundary"))?;

                let first_position = usize::try_from(first_index)
                    .map_err(|_| String::from("First retarget index exceeds platform limits"))?;

                let first = if first_position < self.blocks.len() {
                    &self.blocks[first_position]
                } else {
                    new_blocks
                        .get(first_position - self.blocks.len())
                        .ok_or_else(|| String::from("Missing first retarget block"))?
                };

                let actual_timespan = last_timestamp.saturating_sub(first.timestamp);

                target = calculate_next_target(
                    target,
                    actual_timespan,
                    expected_timespan,
                    POW_LIMIT,
                    MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
                )?;
            }
        }

        self.blocks.extend(new_blocks);
        Ok(())
    }

    pub fn cumulative_work(&self) -> Result<U512, String> {
        self.validate_and_replay_with_work_params(
            DIFFICULTY_ADJUSTMENT_INTERVAL,
            TARGET_BLOCK_TIME,
            INITIAL_TARGET,
            POW_LIMIT,
            MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
        )
        .map(|(_, total_work)| total_work)
    }

    pub fn try_replace_with_higher_work_chain(
        &mut self,
        candidate_blocks: Vec<Block>,
    ) -> Result<bool, String> {
        let (_, current_work) = self.validate_and_replay_with_work_params(
            DIFFICULTY_ADJUSTMENT_INTERVAL,
            TARGET_BLOCK_TIME,
            INITIAL_TARGET,
            POW_LIMIT,
            MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
        )?;

        let candidate = Blockchain {
            blocks: candidate_blocks,
        };

        let (_, candidate_work) = candidate.validate_and_replay_with_work_params(
            DIFFICULTY_ADJUSTMENT_INTERVAL,
            TARGET_BLOCK_TIME,
            INITIAL_TARGET,
            POW_LIMIT,
            MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
        )?;

        let current_genesis = self
            .blocks
            .first()
            .ok_or_else(|| String::from("Current chain is empty"))?;
        let candidate_genesis = candidate
            .blocks
            .first()
            .ok_or_else(|| String::from("Candidate chain is empty"))?;

        if current_genesis.hash != candidate_genesis.hash {
            return Err(String::from(
                "Candidate chain has a different genesis block",
            ));
        }

        if candidate_work <= current_work {
            return Ok(false);
        }

        self.blocks = candidate.blocks;
        Ok(true)
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_with_params(
            DIFFICULTY_ADJUSTMENT_INTERVAL,
            TARGET_BLOCK_TIME,
            INITIAL_TARGET,
            POW_LIMIT,
            MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
        )
    }

    fn is_valid_with_params(
        &self,
        difficulty_interval: u64,
        target_block_time: u64,
        initial_target: U256,
        pow_limit: U256,
        adjustment_factor: u64,
    ) -> bool {
        self.validate_and_replay_with_params(
            difficulty_interval,
            target_block_time,
            initial_target,
            pow_limit,
            adjustment_factor,
        )
        .is_ok()
    }

    fn validate_and_replay_with_params(
        &self,
        difficulty_interval: u64,
        target_block_time: u64,
        initial_target: U256,
        pow_limit: U256,
        adjustment_factor: u64,
    ) -> Result<Ledger, String> {
        self.validate_and_replay_with_work_params(
            difficulty_interval,
            target_block_time,
            initial_target,
            pow_limit,
            adjustment_factor,
        )
        .map(|(ledger, _)| ledger)
    }

    fn validate_and_replay_with_work_params(
        &self,
        difficulty_interval: u64,
        target_block_time: u64,
        initial_target: U256,
        pow_limit: U256,
        adjustment_factor: u64,
    ) -> Result<(Ledger, U512), String> {
        if self.blocks.is_empty()
            || difficulty_interval < 2
            || target_block_time == 0
            || initial_target.is_zero()
            || pow_limit.is_zero()
            || initial_target > pow_limit
            || adjustment_factor < 2
        {
            return Err(String::from("Invalid blockchain parameters or empty chain"));
        }

        let genesis = &self.blocks[0];

        if genesis.index != 0
            || genesis.timestamp != 0
            || genesis.previous_hash != "0"
            || !genesis.transactions.is_empty()
            || genesis.nonce != 0
            || genesis.genesis_allocations.is_none()
            || genesis.hash != genesis.calculate_hash()
        {
            return Err(String::from("Invalid genesis block"));
        }

        let interval = usize::try_from(difficulty_interval)
            .map_err(|_| String::from("Difficulty interval overflow"))?;

        let expected_timespan = target_block_time
            .checked_mul(difficulty_interval - 1)
            .ok_or_else(|| String::from("Expected timespan overflow"))?;

        let mut target = initial_target;
        let mut total_work = U512::zero();

        for i in 0..self.blocks.len() {
            let current = &self.blocks[i];

            if !current.is_valid() {
                return Err(String::from("Invalid block"));
            }

            if i > 0 {
                let previous = &self.blocks[i - 1];

                if current.previous_hash != previous.hash
                    || previous.index.checked_add(1) != Some(current.index)
                {
                    return Err(String::from("Invalid block linkage"));
                }

                let median_time = median_time_past(&self.blocks[..i])?;
                if current.timestamp <= median_time {
                    return Err(String::from(
                        "Block timestamp is not greater than median time past",
                    ));
                }

                if i % interval == 0 {
                    let first = &self.blocks[i - interval];

                    let actual_timespan = previous.timestamp.saturating_sub(first.timestamp);

                    target = calculate_next_target(
                        target,
                        actual_timespan,
                        expected_timespan,
                        pow_limit,
                        adjustment_factor,
                    )?;
                }

                if !current.has_valid_pow_target(target) {
                    return Err(String::from("Invalid proof of work"));
                }
                let block_work = calculate_block_work(target)?;
                let (next_total, overflow) = total_work.overflowing_add(block_work);
                if overflow {
                    return Err(String::from("Cumulative chain work overflow"));
                }
                total_work = next_total;
            }
        }

        let ledger = replay_ledger(&self.blocks)?;
        Ok((ledger, total_work))
    }

    pub fn build_locator(&self) -> Result<Vec<[u8; 32]>, String> {
        if !self.is_valid() {
            return Err("Cannot build a locator from an invalid blockchain".into());
        }

        build_locator_from_blocks(&self.blocks)
    }

    pub fn headers_after_locator(
        &self,
        locator_hashes: &[[u8; 32]],
        stop_hash: Option<[u8; 32]>,
    ) -> Result<Vec<super::super::network::message::BlockHeaderMessage>, String> {
        if !self.is_valid() {
            return Err("Cannot serve headers from an invalid blockchain".into());
        }

        let start = locator_hashes.iter().find_map(|locator| {
            self.blocks
                .iter()
                .position(|block| block.calculate_hash_bytes() == *locator)
        });

        let start = start.unwrap_or(0);

        let mut headers = Vec::new();

        for (index, block) in self.blocks.iter().enumerate().skip(start + 1) {
            if headers.len() >= 2_000 {
                break;
            }

            let previous_hash = if index == 0 {
                [0; 32]
            } else {
                self.blocks[index - 1].calculate_hash_bytes()
            };

            let hash = block.calculate_hash_bytes();

            headers.push(super::super::network::message::BlockHeaderMessage {
                index: block.index,
                timestamp: block.timestamp,
                previous_hash,
                nonce: block.nonce,
                hash,
            });

            if stop_hash == Some(hash) {
                break;
            }
        }

        Ok(headers)
    }

    pub fn ledger(&self) -> Result<Ledger, String> {
        if !self.is_valid() {
            return Err("Cannot replay an invalid blockchain".to_string());
        }
        replay_ledger(&self.blocks)
    }
}

fn replay_ledger(blocks: &[Block]) -> Result<Ledger, String> {
    if blocks.is_empty() {
        return Err("Blockchain is empty".to_string());
    }

    let genesis = &blocks[0];

    if genesis.reward_recipient.is_some() {
        return Err("Genesis block cannot have a reward recipient".to_string());
    }

    let allocations = genesis
        .genesis_allocations
        .as_ref()
        .ok_or("Genesis allocations are missing")?;
    let mut ledger = Ledger::from_genesis(allocations)?;

    for (position, block) in blocks.iter().enumerate().skip(1) {
        let height = u64::try_from(position).map_err(|_| "Block height overflow".to_string())?;
        if block.genesis_allocations.is_some() {
            return Err("Non-genesis block cannot contain Genesis allocations".to_string());
        }

        let miner = block
            .reward_recipient
            .as_deref()
            .ok_or("Block is missing reward recipient")?;

        ledger.apply_block_in_place(&block.transactions, miner, height)?;
    }

    Ok(ledger)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_chain() -> Blockchain {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let allocations = GenesisAllocations {
            founder: derive_address(&SigningKey::from_bytes(&[11u8; 32]).verifying_key()),
            community: derive_address(&SigningKey::from_bytes(&[12u8; 32]).verifying_key()),
            games_rewards: derive_address(&SigningKey::from_bytes(&[13u8; 32]).verifying_key()),
            development: derive_address(&SigningKey::from_bytes(&[14u8; 32]).verifying_key()),
        };

        Blockchain::new_with_genesis(allocations).unwrap()
    }

    fn reference_target_for_next_block(
        blocks: &[Block],
        interval: u64,
        target_block_time: u64,
        initial_target: U256,
        pow_limit: U256,
    ) -> Result<U256, String> {
        if blocks.is_empty() || interval < 2 || target_block_time == 0 {
            return Err(String::from("Invalid reference difficulty parameters"));
        }

        let expected_timespan = target_block_time
            .checked_mul(interval - 1)
            .ok_or_else(|| String::from("Expected timespan overflow"))?;

        let next_index = blocks
            .last()
            .unwrap()
            .index
            .checked_add(1)
            .ok_or_else(|| String::from("Block index overflow"))?;

        let mut target = initial_target;
        let mut boundary = interval;

        while boundary <= next_index {
            let first_index = boundary - interval;
            let last_index = boundary - 1;

            let first = blocks
                .get(usize::try_from(first_index).map_err(|_| String::from("Index overflow"))?)
                .ok_or_else(|| String::from("Missing reference block"))?;

            let last = blocks
                .get(usize::try_from(last_index).map_err(|_| String::from("Index overflow"))?)
                .ok_or_else(|| String::from("Missing reference block"))?;

            let actual_timespan = last.timestamp.saturating_sub(first.timestamp);

            target = calculate_next_target(
                target,
                actual_timespan,
                expected_timespan,
                pow_limit,
                MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
            )?;

            boundary = boundary
                .checked_add(interval)
                .ok_or_else(|| String::from("Difficulty boundary overflow"))?;
        }

        Ok(target)
    }

    #[test]
    fn genesis_chain_has_zero_cumulative_work() {
        let chain = sample_chain();

        assert_eq!(chain.cumulative_work().unwrap(), U512::zero());
    }

    #[test]
    fn valid_chain_accumulates_block_work() {
        let mut chain = sample_chain();
        chain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        assert_eq!(
            chain.cumulative_work().unwrap(),
            calculate_block_work(INITIAL_TARGET).unwrap()
        );
    }

    #[test]
    fn cumulative_work_rejects_tampered_chain() {
        let mut chain = sample_chain();
        chain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        chain.blocks[1].nonce = chain.blocks[1].nonce.wrapping_add(1);

        assert!(chain.cumulative_work().is_err());
    }

    #[test]
    fn replaces_chain_with_higher_cumulative_work() {
        let miner = sample_miner_address();

        let mut current = sample_chain();
        current.add_block(Vec::new(), 600, miner.clone()).unwrap();

        let mut candidate = sample_chain();
        candidate.add_block(Vec::new(), 600, miner.clone()).unwrap();
        candidate.add_block(Vec::new(), 1200, miner).unwrap();

        let replaced = current
            .try_replace_with_higher_work_chain(candidate.blocks.clone())
            .unwrap();

        assert!(replaced);
        assert_eq!(current.blocks.len(), 3);
        assert_eq!(
            current.cumulative_work().unwrap(),
            candidate.cumulative_work().unwrap()
        );
    }

    #[test]
    fn rejects_higher_work_chain_with_different_genesis() {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let miner = sample_miner_address();
        let mut current = sample_chain();
        current.add_block(Vec::new(), 600, miner.clone()).unwrap();

        let allocations = GenesisAllocations {
            founder: derive_address(&SigningKey::from_bytes(&[21u8; 32]).verifying_key()),
            community: derive_address(&SigningKey::from_bytes(&[22u8; 32]).verifying_key()),
            games_rewards: derive_address(&SigningKey::from_bytes(&[23u8; 32]).verifying_key()),
            development: derive_address(&SigningKey::from_bytes(&[24u8; 32]).verifying_key()),
        };

        let mut candidate = Blockchain::new_with_genesis(allocations).unwrap();
        candidate.add_block(Vec::new(), 600, miner.clone()).unwrap();
        candidate.add_block(Vec::new(), 1200, miner).unwrap();

        assert!(candidate.cumulative_work().unwrap() > current.cumulative_work().unwrap());

        let original_hashes: Vec<String> = current
            .blocks
            .iter()
            .map(|block| block.hash.clone())
            .collect();

        let result = current.try_replace_with_higher_work_chain(candidate.blocks);

        assert!(result.is_err());
        assert_eq!(
            current
                .blocks
                .iter()
                .map(|block| block.hash.clone())
                .collect::<Vec<_>>(),
            original_hashes
        );
    }

    #[test]
    fn rejects_equal_work_chain_without_modifying_current_chain() {
        let miner = sample_miner_address();

        let mut current = sample_chain();
        current.add_block(Vec::new(), 600, miner.clone()).unwrap();

        let mut candidate = sample_chain();
        candidate.add_block(Vec::new(), 600, miner).unwrap();

        let original_blocks = current.blocks.clone();

        let replaced = current
            .try_replace_with_higher_work_chain(candidate.blocks)
            .unwrap();

        assert!(!replaced);
        assert_eq!(current.blocks.len(), original_blocks.len());
        assert_eq!(current.blocks[1].hash, original_blocks[1].hash);
    }

    #[test]
    fn rejects_invalid_candidate_without_modifying_current_chain() {
        let miner = sample_miner_address();

        let mut current = sample_chain();
        current.add_block(Vec::new(), 600, miner.clone()).unwrap();

        let mut candidate = sample_chain();
        candidate.add_block(Vec::new(), 600, miner).unwrap();
        candidate.blocks[1].nonce = candidate.blocks[1].nonce.wrapping_add(1);

        let original_blocks = current.blocks.clone();

        assert!(
            current
                .try_replace_with_higher_work_chain(candidate.blocks)
                .is_err()
        );
        assert_eq!(current.blocks.len(), original_blocks.len());
        assert_eq!(current.blocks[1].hash, original_blocks[1].hash);
    }

    #[test]
    fn rejects_lower_work_chain_without_modifying_current_chain() {
        let miner = sample_miner_address();

        let mut current = sample_chain();
        current.add_block(Vec::new(), 600, miner.clone()).unwrap();
        current.add_block(Vec::new(), 1200, miner.clone()).unwrap();

        let mut candidate = sample_chain();
        candidate.add_block(Vec::new(), 600, miner).unwrap();

        let original_hashes: Vec<String> = current
            .blocks
            .iter()
            .map(|block| block.hash.clone())
            .collect();

        let replaced = current
            .try_replace_with_higher_work_chain(candidate.blocks)
            .unwrap();

        assert!(!replaced);
        assert_eq!(
            current
                .blocks
                .iter()
                .map(|block| block.hash.clone())
                .collect::<Vec<_>>(),
            original_hashes
        );
    }

    #[test]
    fn add_local_block_from_mempool_confirms_selected_transactions() {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);

        let confirmed_ledger = chain.ledger().unwrap();
        let mut mempool = Mempool::new(&confirmed_ledger);
        mempool.submit(sample_signed_transaction(0)).unwrap();

        chain
            .add_local_block_from_mempool(
                &mut mempool,
                1200,
                sample_miner_address(),
                1200,
                100,
                1024,
            )
            .unwrap();

        assert_eq!(chain.blocks.len(), 3);
        assert!(mempool.is_empty());

        let ledger = chain.ledger().unwrap();
        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let receiver_key = SigningKey::from_bytes(&[8u8; 32]);
        let sender = derive_address(&sender_key.verifying_key());
        let receiver = derive_address(&receiver_key.verifying_key());

        assert_eq!(ledger.next_nonce(&sender), 1);
        assert_eq!(ledger.balance_of(&receiver), 10);
    }

    #[test]
    fn failed_mempool_block_creation_preserves_pending_transactions() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);

        let confirmed_ledger = chain.ledger().unwrap();
        let mut mempool = Mempool::new(&confirmed_ledger);
        mempool.submit(sample_signed_transaction(0)).unwrap();

        let original_block_count = chain.blocks.len();

        let result = chain.add_local_block_from_mempool(
            &mut mempool,
            0,
            sample_miner_address(),
            1200,
            100,
            1024,
        );

        assert!(result.is_err());
        assert_eq!(chain.blocks.len(), original_block_count);
        assert_eq!(mempool.len(), 1);
    }

    #[test]
    fn block_subsidy_follows_halving_schedule() {
        assert_eq!(block_subsidy(0), 0);
        assert_eq!(block_subsidy(1), 50 * COIN);
        assert_eq!(block_subsidy(209_999), 50 * COIN);
        assert_eq!(block_subsidy(210_000), 25 * COIN);
        assert_eq!(block_subsidy(419_999), 25 * COIN);
        assert_eq!(block_subsidy(420_000), 12 * COIN + 50_000_000);
    }

    #[test]
    fn total_block_subsidy_respects_max_supply() {
        let mut total = 0u64;
        for height in 1..10_000_000 {
            let subsidy = block_subsidy(height);
            if subsidy == 0 {
                break;
            }
            total = total.checked_add(subsidy).unwrap();
        }
        assert!(total <= MAX_SUPPLY);
        assert_eq!(total, 2_099_994_997_690_000);
    }

    fn sample_signed_transaction(nonce: u64) -> crate::blockchain::transaction::SignedTransaction {
        use crate::blockchain::transaction::{SignedTransaction, Transaction, derive_address};
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let receiver_key = SigningKey::from_bytes(&[8u8; 32]);

        let sender = derive_address(&sender_key.verifying_key());
        let receiver = derive_address(&receiver_key.verifying_key());

        let tx = Transaction::new(CHAIN_ID, sender, receiver, 10, 1, nonce);
        SignedTransaction::new(tx, &sender_key)
    }

    fn sample_miner_address() -> String {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        derive_address(&key.verifying_key())
    }

    fn fund_sample_sender(chain: &mut Blockchain) {
        chain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
    }

    #[test]
    fn ledger_replays_mining_reward_correctly() {
        let mut chain = sample_chain();
        let miner = sample_miner_address();

        chain.add_block(Vec::new(), 600, miner.clone()).unwrap();

        let ledger = chain.ledger().unwrap();

        assert_eq!(ledger.balance_of(&miner), 50 * COIN);
        assert_eq!(ledger.total_issued(), MINING_BUDGET + 50 * COIN);
        assert_eq!(ledger.next_nonce(&miner), 0);
    }

    #[test]
    fn validation_applies_retarget_at_small_interval() {
        let mut chain = sample_chain();

        for index in 1..=3 {
            let previous = chain.blocks.last().unwrap();

            let mut block = Block {
                index,
                timestamp: index * 100,
                previous_hash: previous.hash.clone(),
                transactions: Vec::new(),
                reward_recipient: Some(sample_miner_address()),
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            };

            block.mine_to_target(INITIAL_TARGET, 1_000_000).unwrap();

            chain.blocks.push(block);
        }

        let new_target = calculate_next_target(INITIAL_TARGET, 300, 1800, POW_LIMIT, 4).unwrap();

        assert!(new_target < INITIAL_TARGET);

        let previous = chain.blocks.last().unwrap();

        let mut block = Block {
            index: 4,
            timestamp: 400,
            previous_hash: previous.hash.clone(),
            transactions: Vec::new(),
            reward_recipient: Some(sample_miner_address()),
            genesis_allocations: None,
            nonce: 0,
            hash: String::new(),
        };

        block.mine_to_target(new_target, 1_000_000).unwrap();
        chain.blocks.push(block);

        assert!(chain.is_valid_with_params(4, 600, INITIAL_TARGET, POW_LIMIT, 4,));
    }

    #[test]
    fn rejects_expected_timespan_overflow() {
        let chain = sample_chain();

        let result =
            calculate_target_for_next_block(&chain.blocks, u64::MAX, 2, INITIAL_TARGET, POW_LIMIT);

        assert!(result.is_err());
    }

    #[test]
    fn rejects_zero_pow_limit() {
        let chain = sample_chain();

        let result = calculate_target_for_next_block(
            &chain.blocks,
            2016,
            TARGET_BLOCK_TIME,
            INITIAL_TARGET,
            U256::zero(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_zero_initial_target() {
        let chain = sample_chain();

        let result = calculate_target_for_next_block(
            &chain.blocks,
            2016,
            TARGET_BLOCK_TIME,
            U256::zero(),
            POW_LIMIT,
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_zero_target_block_time() {
        let chain = sample_chain();

        let result =
            calculate_target_for_next_block(&chain.blocks, 2016, 0, INITIAL_TARGET, POW_LIMIT);

        assert!(result.is_err());
    }

    #[test]
    fn rejects_invalid_difficulty_interval() {
        let chain = sample_chain();

        let result = calculate_target_for_next_block(
            &chain.blocks,
            1,
            TARGET_BLOCK_TIME,
            INITIAL_TARGET,
            POW_LIMIT,
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_block_without_valid_pow() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);
        chain
            .add_block(
                vec![sample_signed_transaction(0)],
                1200,
                sample_miner_address(),
            )
            .unwrap();

        let block = &mut chain.blocks[1];
        block.nonce += 1;
        block.hash = block.calculate_hash();

        assert!(!chain.is_valid());
    }

    #[test]
    fn accepts_batch_count_at_maximum_limit() {
        let mut receiver = sample_chain();
        let batch = vec![receiver.blocks[0].clone(); MAX_BLOCKS_PER_BATCH];

        let result = receiver.add_received_blocks(batch);

        assert_eq!(result, Err(String::from("Invalid received block index")));
        assert_eq!(receiver.blocks.len(), 1);
    }

    #[test]
    fn rejects_received_batch_above_maximum_size() {
        let mut receiver = sample_chain();
        let original_hash = receiver.blocks[0].hash.clone();
        let oversized_batch = vec![receiver.blocks[0].clone(); MAX_BLOCKS_PER_BATCH + 1];

        let result = receiver.add_received_blocks(oversized_batch);

        assert!(result.is_err());
        assert_eq!(receiver.blocks.len(), 1);
        assert_eq!(receiver.blocks[0].hash, original_hash);
    }

    #[test]
    fn rejects_oversized_received_block_atomically() {
        let mut receiver = sample_chain();
        let original_hash = receiver.blocks[0].hash.clone();

        let mut oversized_block = receiver.blocks[0].clone();
        oversized_block.previous_hash = "x".repeat(2 * 1024 * 1024);

        let result = receiver.add_received_block(oversized_block);

        assert!(result.is_err());
        assert_eq!(receiver.blocks.len(), 1);
        assert_eq!(receiver.blocks[0].hash, original_hash);
    }

    #[test]
    fn incremental_validator_rejects_oversized_block_atomically() {
        let mut candidate = sample_chain();
        let original_hash = candidate.blocks[0].hash.clone();
        let mut validator = IncrementalChainValidator::new(&candidate).unwrap();
        let original_work = validator.total_work;
        let original_next_index = validator.next_index;
        let original_last_hash = validator.last_hash.clone();

        let mut oversized_block = candidate.blocks[0].clone();
        oversized_block.previous_hash = "x".repeat(2 * 1024 * 1024);

        let result = validator.add_received_blocks(&mut candidate, vec![oversized_block]);

        assert!(result.is_err());
        assert_eq!(candidate.blocks.len(), 1);
        assert_eq!(candidate.blocks[0].hash, original_hash);
        assert_eq!(validator.total_work, original_work);
        assert_eq!(validator.next_index, original_next_index);
        assert_eq!(validator.last_hash, original_last_hash);
    }

    #[test]
    fn rejects_oversized_local_block_before_mining() {
        let mut chain = sample_chain();
        let mut transactions = Vec::new();
        for nonce in 0..3 {
            let mut transaction = sample_signed_transaction(nonce);
            transaction.transaction.receiver = "x".repeat(800_000);
            transactions.push(transaction);
        }

        let result = chain.add_block(transactions, 600, sample_miner_address());

        assert!(result.is_err());
        let error = result.unwrap_err();
        assert!(
            error.contains("maximum block size"),
            "Actual error: {error}"
        );
        assert_eq!(chain.blocks.len(), 1);
    }

    #[test]
    fn accepts_valid_received_block_without_mining_again() {
        let mut source = sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let received_block = source.blocks[1].clone();
        let mut receiver = sample_chain();

        receiver.add_received_block(received_block.clone()).unwrap();

        assert_eq!(receiver.blocks.len(), 2);
        assert_eq!(receiver.blocks[1].hash, received_block.hash);
        assert!(receiver.is_valid());
    }

    #[test]
    fn rejects_received_block_with_invalid_hash() {
        let mut source = sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let mut received_block = source.blocks[1].clone();
        received_block.hash.push('0');

        let mut receiver = sample_chain();
        assert!(receiver.add_received_block(received_block).is_err());
        assert_eq!(receiver.blocks.len(), 1);
    }

    #[test]
    fn rejects_received_blocks_atomically() {
        let mut source = sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        source
            .add_block(Vec::new(), 1200, sample_miner_address())
            .unwrap();

        let first_block = source.blocks[1].clone();
        let mut second_block = source.blocks[2].clone();
        second_block.hash.push('0');

        let mut receiver = sample_chain();
        let original_genesis_hash = receiver.blocks[0].hash.clone();

        let result = receiver.add_received_blocks(vec![first_block, second_block]);

        assert!(result.is_err());
        assert_eq!(receiver.blocks.len(), 1);
        assert_eq!(receiver.blocks[0].hash, original_genesis_hash);
    }

    #[test]
    fn rejects_received_batch_atomically_on_ledger_error() {
        let mut source = sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let previous = source.blocks.last().unwrap();
        let mut invalid_block = Block {
            index: 2,
            timestamp: 1200,
            previous_hash: previous.hash.clone(),
            transactions: vec![sample_signed_transaction(1)],
            reward_recipient: Some(sample_miner_address()),
            genesis_allocations: None,
            nonce: 0,
            hash: String::new(),
        };

        let target = expected_target_for_next_block(&source.blocks).unwrap();
        invalid_block.mine_to_target(target, 1_000_000).unwrap();

        let first_block = source.blocks[1].clone();
        let mut receiver = sample_chain();
        let original_hash = receiver.blocks[0].hash.clone();

        let result = receiver.add_received_blocks(vec![first_block, invalid_block]);

        assert!(result.is_err());
        assert_eq!(receiver.blocks.len(), 1);
        assert_eq!(receiver.blocks[0].hash, original_hash);
    }

    #[test]
    fn incremental_validator_accepts_valid_batch_and_matches_full_validation() {
        let mut source = sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        source
            .add_block(Vec::new(), 1200, sample_miner_address())
            .unwrap();

        let batch = source.blocks[1..].to_vec();
        let mut candidate = sample_chain();
        let mut validator = IncrementalChainValidator::new(&candidate).unwrap();

        validator
            .add_received_blocks(&mut candidate, batch)
            .unwrap();

        assert_eq!(candidate.blocks.len(), 3);
        assert!(candidate.is_valid());
        assert_eq!(validator.total_work, candidate.cumulative_work().unwrap());
        assert_eq!(validator.total_work, source.cumulative_work().unwrap());
        assert_eq!(validator.last_hash, candidate.blocks.last().unwrap().hash);
        assert_eq!(validator.next_index, Some(3));
    }

    #[test]
    fn incremental_validator_rejects_invalid_batch_atomically() {
        let mut source = sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        source
            .add_block(Vec::new(), 1200, sample_miner_address())
            .unwrap();

        let first_block = source.blocks[1].clone();
        let mut invalid_block = source.blocks[2].clone();
        invalid_block.hash.push('0');

        let mut candidate = sample_chain();
        let original_hash = candidate.blocks[0].hash.clone();
        let mut validator = IncrementalChainValidator::new(&candidate).unwrap();

        let original_work = validator.total_work;
        let original_target = validator.target;
        let original_next_index = validator.next_index;
        let original_last_hash = validator.last_hash.clone();
        let original_timestamps = validator.timestamps.clone();

        let result =
            validator.add_received_blocks(&mut candidate, vec![first_block.clone(), invalid_block]);

        assert!(result.is_err());
        assert_eq!(candidate.blocks.len(), 1);
        assert_eq!(candidate.blocks[0].hash, original_hash);
        assert_eq!(validator.total_work, original_work);
        assert_eq!(validator.target, original_target);
        assert_eq!(validator.next_index, original_next_index);
        assert_eq!(validator.last_hash, original_last_hash);
        assert_eq!(validator.timestamps, original_timestamps);

        validator
            .add_received_blocks(&mut candidate, vec![first_block, source.blocks[2].clone()])
            .unwrap();

        assert!(candidate.is_valid());
        assert_eq!(candidate.blocks.len(), 3);
    }

    #[test]
    fn genesis_hash_commits_to_allocations() {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let chain = sample_chain();
        let genesis = &chain.blocks[0];

        assert_eq!(genesis.hash, genesis.calculate_hash());

        let mut changed = genesis.clone();
        changed.genesis_allocations.as_mut().unwrap().founder =
            derive_address(&SigningKey::from_bytes(&[15u8; 32]).verifying_key());

        assert_ne!(changed.calculate_hash(), genesis.hash);
    }

    #[test]
    fn rejects_empty_chain() {
        let chain = Blockchain { blocks: vec![] };
        assert!(!chain.is_valid());
    }

    #[test]
    fn add_local_block_rejects_timestamp_too_far_in_future() {
        let mut chain = sample_chain();
        let original_len = chain.blocks.len();
        let original_hash = chain.blocks.last().unwrap().hash.clone();

        let result = chain.add_local_block(
            vec![],
            super::super::time::MAX_FUTURE_BLOCK_TIME_SECS + 1,
            sample_miner_address(),
            0,
        );

        assert!(result.is_err());
        assert_eq!(chain.blocks.len(), original_len);
        assert_eq!(chain.blocks.last().unwrap().hash, original_hash);
    }

    #[test]
    fn add_local_block_accepts_timestamp_at_future_limit() {
        let mut chain = sample_chain();

        let result = chain.add_local_block(
            vec![],
            super::super::time::MAX_FUTURE_BLOCK_TIME_SECS,
            sample_miner_address(),
            0,
        );

        assert!(result.is_ok());
        assert_eq!(chain.blocks.len(), 2);
    }

    #[test]
    fn add_block_rejects_timestamp_equal_to_median_time_past() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);

        chain
            .add_block(
                vec![sample_signed_transaction(0)],
                1200,
                sample_miner_address(),
            )
            .unwrap();

        let original_len = chain.blocks.len();
        let original_hash = chain.blocks.last().unwrap().hash.clone();

        let result = chain.add_block(
            vec![sample_signed_transaction(1)],
            600,
            sample_miner_address(),
        );

        assert!(result.is_err());
        assert_eq!(chain.blocks.len(), original_len);
        assert_eq!(chain.blocks.last().unwrap().hash, original_hash);
    }

    #[test]
    fn add_block_accepts_timestamp_lower_than_previous_block() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);

        chain
            .add_block(
                vec![sample_signed_transaction(0)],
                1200,
                sample_miner_address(),
            )
            .unwrap();

        chain
            .add_block(
                vec![sample_signed_transaction(1)],
                900,
                sample_miner_address(),
            )
            .unwrap();

        assert_eq!(chain.blocks.last().unwrap().timestamp, 900);
        assert!(chain.is_valid());
    }

    #[test]
    fn add_block_accepts_timestamp_equal_to_previous_block() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);
        chain
            .add_block(
                vec![sample_signed_transaction(0)],
                1200,
                sample_miner_address(),
            )
            .unwrap();

        let original_len = chain.blocks.len();

        chain
            .add_block(
                vec![sample_signed_transaction(1)],
                1200,
                sample_miner_address(),
            )
            .unwrap();

        assert_eq!(chain.blocks.len(), original_len + 1);
        assert!(chain.is_valid());
    }

    #[test]
    fn add_block_rejects_insufficient_balance_without_changing_chain() {
        let mut chain = sample_chain();
        let original_len = chain.blocks.len();

        let result = chain.add_block(
            vec![sample_signed_transaction(0)],
            600,
            sample_miner_address(),
        );

        assert!(result.is_err());
        assert_eq!(chain.blocks.len(), original_len);
        assert!(chain.is_valid());
    }

    #[test]
    fn add_block_rejects_empty_chain() {
        let mut chain = Blockchain { blocks: vec![] };

        let result = chain.add_block(
            vec![sample_signed_transaction(0)],
            600,
            sample_miner_address(),
        );

        assert!(result.is_err());
        assert!(chain.blocks.is_empty());
    }

    #[test]
    fn add_block_rejects_tampered_chain() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);
        chain
            .add_block(
                vec![sample_signed_transaction(0)],
                1200,
                sample_miner_address(),
            )
            .unwrap();

        chain.blocks[2].transactions[0].signature[0] ^= 1;

        let original_len = chain.blocks.len();
        let result = chain.add_block(
            vec![sample_signed_transaction(1)],
            1800,
            sample_miner_address(),
        );

        assert!(result.is_err());
        assert_eq!(chain.blocks.len(), original_len);
    }

    #[test]
    fn rejects_modified_genesis() {
        let mut chain = sample_chain();
        chain.blocks[0].timestamp = 1;
        chain.blocks[0].hash = chain.blocks[0].calculate_hash();

        assert!(!chain.is_valid());
    }

    #[test]
    fn rejects_equal_timestamp() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);
        chain
            .add_block(
                vec![sample_signed_transaction(0)],
                1200,
                sample_miner_address(),
            )
            .unwrap();
        chain
            .add_block(
                vec![sample_signed_transaction(1)],
                1800,
                sample_miner_address(),
            )
            .unwrap();

        chain.blocks[3].timestamp = 1200;
        chain.blocks[2]
            .mine_to_target(INITIAL_TARGET, 1_000_000)
            .expect("Mining failed");

        assert!(!chain.is_valid());
    }

    #[test]
    fn rejects_decreasing_timestamp() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);
        chain
            .add_block(
                vec![sample_signed_transaction(0)],
                1200,
                sample_miner_address(),
            )
            .unwrap();
        chain
            .add_block(
                vec![sample_signed_transaction(1)],
                1800,
                sample_miner_address(),
            )
            .unwrap();

        chain.blocks[3].timestamp = 1100;
        chain.blocks[2]
            .mine_to_target(INITIAL_TARGET, 1_000_000)
            .expect("Mining failed");

        assert!(!chain.is_valid());
    }

    #[test]
    fn rejects_modified_block_history() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);
        chain
            .add_block(
                vec![sample_signed_transaction(0)],
                1200,
                sample_miner_address(),
            )
            .unwrap();
        chain
            .add_block(
                vec![sample_signed_transaction(1)],
                1800,
                sample_miner_address(),
            )
            .unwrap();

        chain.blocks[2].transactions[0].signature[0] ^= 1;

        assert!(!chain.is_valid());
    }

    #[test]
    fn pow_target_can_ease_to_pow_limit() {
        let blocks: Vec<Block> = (0..4032)
            .map(|index| Block {
                index,
                timestamp: index * 2400,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            })
            .collect();

        let target = expected_target_for_next_block(&blocks).unwrap();

        assert_eq!(target, INITIAL_TARGET * U256::from(16));
        assert!(target <= POW_LIMIT);
    }

    #[test]
    fn pow_target_never_exceeds_pow_limit() {
        let blocks: Vec<Block> = (0..6048)
            .map(|index| Block {
                index,
                timestamp: index * 2400,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            })
            .collect();

        let target = expected_target_for_next_block(&blocks).unwrap();

        assert_eq!(target, POW_LIMIT);
        assert!(target <= POW_LIMIT);
    }

    #[test]
    fn mainnet_difficulty_adjusts_at_block_2016() {
        let blocks: Vec<Block> = (0..2016)
            .map(|index| Block {
                index,
                timestamp: index * TARGET_BLOCK_TIME,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            })
            .collect();

        let target = expected_target_for_next_block(&blocks).unwrap();

        assert_eq!(target, INITIAL_TARGET);
    }

    #[test]
    fn target_carries_forward_across_multiple_periods() {
        let blocks: Vec<Block> = (0..8)
            .map(|index| Block {
                index,
                timestamp: index * 1200,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            })
            .collect();

        let target =
            calculate_target_for_next_block(&blocks, 4, 600, INITIAL_TARGET, U256::MAX).unwrap();

        assert_eq!(target, INITIAL_TARGET * U256::from(4));
    }

    #[test]
    fn optimized_target_matches_full_history_calculation() {
        for length in 1..=25 {
            let blocks: Vec<Block> = (0..length)
                .map(|index| Block {
                    index,
                    timestamp: index * 1200,
                    previous_hash: String::from("test"),
                    transactions: Vec::new(),
                    reward_recipient: None,
                    genesis_allocations: None,
                    nonce: 0,
                    hash: String::new(),
                })
                .collect();

            let full_target =
                reference_target_for_next_block(&blocks, 4, 600, INITIAL_TARGET, U256::MAX)
                    .unwrap();

            let optimized_target =
                calculate_target_for_validated_history(&blocks, 4, 600, INITIAL_TARGET, U256::MAX)
                    .unwrap();

            assert_eq!(optimized_target, full_target);
        }
    }

    #[test]
    fn slower_blocks_increase_target_with_small_interval() {
        let blocks: Vec<Block> = (0..4)
            .map(|index| Block {
                index,
                timestamp: index * 1200,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            })
            .collect();

        let target =
            calculate_target_for_next_block(&blocks, 4, 600, INITIAL_TARGET, U256::MAX).unwrap();

        assert!(target > INITIAL_TARGET);
    }

    #[test]
    fn faster_blocks_reduce_target_with_small_interval() {
        let blocks: Vec<Block> = (0..4)
            .map(|index| Block {
                index,
                timestamp: index * 100,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            })
            .collect();

        let target =
            calculate_target_for_next_block(&blocks, 4, 600, INITIAL_TARGET, INITIAL_TARGET)
                .unwrap();

        assert!(target < INITIAL_TARGET);
    }

    #[test]
    fn unchanged_timespan_keeps_target_with_small_interval() {
        let blocks: Vec<Block> = (0..4)
            .map(|index| Block {
                index,
                timestamp: index * 600,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            })
            .collect();

        let target =
            calculate_target_for_next_block(&blocks, 4, 600, INITIAL_TARGET, INITIAL_TARGET)
                .unwrap();

        assert_eq!(target, INITIAL_TARGET);
    }

    #[test]
    fn accepts_non_monotonic_timestamps_in_retarget_history() {
        let blocks: Vec<Block> = vec![
            Block {
                index: 0,
                timestamp: 0,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            },
            Block {
                index: 1,
                timestamp: 1200,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            },
            Block {
                index: 2,
                timestamp: 1800,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            },
            Block {
                index: 3,
                timestamp: 1500,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            },
        ];

        let target =
            calculate_target_for_next_block(&blocks, 4, 600, INITIAL_TARGET, POW_LIMIT).unwrap();

        assert!(target < INITIAL_TARGET);
    }

    #[test]
    fn reversed_retarget_endpoints_use_minimum_timespan() {
        let blocks: Vec<Block> = vec![1800, 1200, 1600, 1500]
            .into_iter()
            .enumerate()
            .map(|(index, timestamp)| Block {
                index: index as u64,
                timestamp,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            })
            .collect();

        let target =
            calculate_target_for_next_block(&blocks, 4, 600, INITIAL_TARGET, POW_LIMIT).unwrap();

        assert_eq!(target, INITIAL_TARGET / U256::from(4));
    }

    #[test]
    fn rejects_invalid_indexes_in_retarget_history() {
        let mut blocks: Vec<Block> = (0..4)
            .map(|index| Block {
                index,
                timestamp: index * 600,
                previous_hash: String::from("test"),
                transactions: Vec::new(),
                reward_recipient: None,
                genesis_allocations: None,
                nonce: 0,
                hash: String::new(),
            })
            .collect();

        blocks[2].index = 99;

        assert!(
            calculate_target_for_next_block(&blocks, 4, 600, INITIAL_TARGET, POW_LIMIT,).is_err()
        );
    }

    #[test]
    fn rejects_reminted_tampered_block() {
        let mut chain = sample_chain();
        fund_sample_sender(&mut chain);
        chain
            .add_block(
                vec![sample_signed_transaction(0)],
                1200,
                sample_miner_address(),
            )
            .unwrap();
        chain
            .add_block(
                vec![sample_signed_transaction(1)],
                1800,
                sample_miner_address(),
            )
            .unwrap();

        chain.blocks[2].transactions[0].signature[0] ^= 1;
        chain.blocks[1]
            .mine_to_target(INITIAL_TARGET, 1_000_000)
            .expect("Mining failed");

        assert!(!chain.is_valid());
    }

    #[test]
    fn headers_after_locator_returns_successive_headers() {
        let mut chain = sample_chain();
        chain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        chain
            .add_block(Vec::new(), 1200, sample_miner_address())
            .unwrap();

        let genesis_hash = chain.blocks[0].calculate_hash_bytes();
        let headers = chain.headers_after_locator(&[genesis_hash], None).unwrap();

        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].index, 1);
        assert_eq!(headers[1].index, 2);
        assert_eq!(headers[0].previous_hash, genesis_hash);
        assert_eq!(headers[0].hash, chain.blocks[1].calculate_hash_bytes());
    }

    #[test]
    fn headers_after_unknown_locator_starts_from_genesis() {
        let mut chain = sample_chain();
        chain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let headers = chain.headers_after_locator(&[[99; 32]], None).unwrap();

        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].index, 1);
        assert_eq!(
            headers[0].previous_hash,
            chain.blocks[0].calculate_hash_bytes()
        );
    }

    #[test]
    fn headers_after_locator_stops_at_stop_hash() {
        let mut chain = sample_chain();
        chain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        chain
            .add_block(Vec::new(), 1200, sample_miner_address())
            .unwrap();

        let genesis_hash = chain.blocks[0].calculate_hash_bytes();
        let stop_hash = chain.blocks[1].calculate_hash_bytes();
        let headers = chain
            .headers_after_locator(&[genesis_hash], Some(stop_hash))
            .unwrap();

        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].hash, stop_hash);
    }

    #[test]
    fn headers_after_locator_rejects_invalid_chain() {
        let mut chain = sample_chain();
        chain.blocks[0].timestamp += 1;

        assert!(chain.headers_after_locator(&[[0; 32]], None).is_err());
    }

    #[test]
    fn build_locator_returns_genesis_for_new_chain() {
        let chain = sample_chain();
        let locator = chain.build_locator().unwrap();

        assert_eq!(locator, vec![chain.blocks[0].calculate_hash_bytes()]);
    }

    #[test]
    fn build_locator_returns_hashes_from_tip_to_genesis() {
        let mut chain = sample_chain();
        chain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        chain
            .add_block(Vec::new(), 1200, sample_miner_address())
            .unwrap();

        let locator = chain.build_locator().unwrap();

        assert_eq!(locator.len(), 3);
        assert_eq!(locator[0], chain.blocks[2].calculate_hash_bytes());
        assert_eq!(locator[1], chain.blocks[1].calculate_hash_bytes());
        assert_eq!(locator[2], chain.blocks[0].calculate_hash_bytes());
    }

    #[test]
    fn build_locator_rejects_invalid_chain() {
        let mut chain = sample_chain();
        chain.blocks[0].timestamp += 1;

        assert!(chain.build_locator().is_err());
    }

    #[test]
    fn prepare_mining_job_does_not_modify_chain() {
        let chain = sample_chain();
        let original_height = chain.blocks.len();
        let original_tip = chain.blocks.last().unwrap().hash.clone();

        let job = chain
            .prepare_mining_job(Vec::new(), 600, sample_miner_address(), 600)
            .unwrap();

        assert_eq!(chain.blocks.len(), original_height);
        assert_eq!(chain.blocks.last().unwrap().hash, original_tip);
        assert_eq!(job.block_index(), 1);
        assert_eq!(job.timestamp(), 600);
    }

    #[test]
    fn prepare_mining_job_rejects_timestamp_before_median_time() {
        let chain = sample_chain();

        assert!(
            chain
                .prepare_mining_job(Vec::new(), 0, sample_miner_address(), 600,)
                .is_err()
        );
    }

    #[test]
    fn prepare_mining_job_rejects_invalid_miner_address() {
        let chain = sample_chain();

        assert!(
            chain
                .prepare_mining_job(Vec::new(), 600, String::from("invalid-address"), 600,)
                .is_err()
        );
    }
}
