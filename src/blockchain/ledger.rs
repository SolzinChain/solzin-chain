use super::chain::{MAX_SUPPLY, MINING_BUDGET, block_subsidy};
use super::transaction::{SignedTransaction, verify_signed_transactions_batch};
use std::collections::HashMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub(crate) balance: u64,
    pub(crate) nonce: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Ledger {
    accounts: HashMap<String, Account>,
    total_issued: u64,
    mining_issued: u64,
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_genesis(
        allocations: &super::economics::GenesisAllocations,
    ) -> Result<Self, String> {
        allocations.validate()?;

        let mut ledger = Self::default();
        let mut initial_issued = 0u64;

        for (address, amount) in allocations.entries() {
            initial_issued = initial_issued
                .checked_add(amount)
                .ok_or("Genesis allocation total overflow")?;

            ledger.accounts.insert(
                address.to_string(),
                Account {
                    balance: amount,
                    nonce: 0,
                },
            );
        }

        if initial_issued != MINING_BUDGET || initial_issued > MAX_SUPPLY {
            return Err("Invalid Genesis issuance total".to_string());
        }

        ledger.total_issued = initial_issued;
        ledger.mining_issued = 0;

        Ok(ledger)
    }

    pub fn balance_of(&self, address: &str) -> u64 {
        self.accounts
            .get(address)
            .map_or(0, |account| account.balance)
    }

    pub fn next_nonce(&self, address: &str) -> u64 {
        self.accounts
            .get(address)
            .map_or(0, |account| account.nonce)
    }

    pub fn apply_transaction(&mut self, signed_tx: &SignedTransaction) -> Result<(), String> {
        if signed_tx.transaction.chain_id != super::chain::CHAIN_ID
            || !signed_tx.transaction.is_valid()
            || !signed_tx.verify()
        {
            return Err(String::from("Invalid transaction or signature"));
        }

        self.apply_transaction_verified(signed_tx)
    }

    fn apply_transaction_verified(&mut self, signed_tx: &SignedTransaction) -> Result<(), String> {
        if signed_tx.transaction.chain_id != super::chain::CHAIN_ID
            || !signed_tx.transaction.is_valid()
        {
            return Err(String::from("Invalid transaction"));
        }

        let tx = &signed_tx.transaction;
        let required = tx.amount.checked_add(tx.fee).ok_or("Amount overflow")?;

        let sender_balance = self.balance_of(&tx.sender);
        let sender_nonce = self.next_nonce(&tx.sender);

        if tx.nonce != sender_nonce {
            return Err(String::from("Invalid transaction nonce"));
        }

        if sender_balance < required {
            return Err(String::from("Insufficient balance"));
        }

        let receiver_balance = self.balance_of(&tx.receiver);
        let new_receiver_balance = receiver_balance
            .checked_add(tx.amount)
            .ok_or("Receiver balance overflow")?;

        let new_nonce = sender_nonce.checked_add(1).ok_or("Nonce overflow")?;

        self.accounts.entry(tx.sender.clone()).or_default().balance -= required;

        self.accounts
            .entry(tx.receiver.clone())
            .or_default()
            .balance = new_receiver_balance;

        self.accounts
            .get_mut(&tx.sender)
            .ok_or("Sender account missing")?
            .nonce = new_nonce;

        Ok(())
    }

    pub fn apply_block(
        &mut self,
        transactions: &[SignedTransaction],
        miner: &str,
        block_height: u64,
    ) -> Result<(), String> {
        let mut candidate = self.clone();
        candidate.apply_block_in_place(transactions, miner, block_height)?;
        *self = candidate;
        Ok(())
    }

    pub(crate) fn apply_block_in_place(
        &mut self,
        transactions: &[SignedTransaction],
        miner: &str,
        block_height: u64,
    ) -> Result<(), String> {
        let mut total_fees = 0u64;

        for signed_tx in transactions {
            if signed_tx.transaction.chain_id != super::chain::CHAIN_ID {
                return Err(String::from("Invalid transaction chain ID"));
            }

            total_fees = total_fees
                .checked_add(signed_tx.transaction.fee)
                .ok_or("Total transaction fees overflow")?;
        }

        if !verify_signed_transactions_batch(transactions) {
            return Err(String::from("Invalid transaction batch signature"));
        }

        for signed_tx in transactions {
            self.apply_transaction_verified(signed_tx)?;
        }

        self.apply_block_reward(miner, block_height, total_fees)
    }

    fn apply_block_reward(
        &mut self,
        miner: &str,
        block_height: u64,
        total_fees: u64,
    ) -> Result<(), String> {
        if !super::transaction::is_valid_address(miner) {
            return Err(String::from("Invalid miner address"));
        }

        let subsidy = block_subsidy(block_height);

        let new_mining_issued = self
            .mining_issued
            .checked_add(subsidy)
            .ok_or("Mining budget overflow")?;

        if new_mining_issued > MINING_BUDGET {
            return Err(String::from("Mining budget exceeded"));
        }

        let new_total_issued = self
            .total_issued
            .checked_add(subsidy)
            .ok_or("Total supply overflow")?;

        if new_total_issued > MAX_SUPPLY {
            return Err(String::from("Maximum supply exceeded"));
        }

        let reward = subsidy
            .checked_add(total_fees)
            .ok_or("Miner reward overflow")?;

        let miner_balance = self.balance_of(miner);
        let new_miner_balance = miner_balance
            .checked_add(reward)
            .ok_or("Miner balance overflow")?;

        self.accounts.entry(miner.to_string()).or_default().balance = new_miner_balance;
        self.total_issued = new_total_issued;
        self.mining_issued = new_mining_issued;

        Ok(())
    }

    pub fn mining_issued(&self) -> u64 {
        self.mining_issued
    }

    pub fn total_issued(&self) -> u64 {
        self.total_issued
    }
}

#[cfg(test)]
mod tests {
    use super::super::transaction::{Transaction, derive_address};
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn applies_valid_transaction_and_updates_balances() {
        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let receiver_key = SigningKey::from_bytes(&[8u8; 32]);

        let sender = derive_address(&sender_key.verifying_key());
        let receiver = derive_address(&receiver_key.verifying_key());

        let tx = Transaction::new(
            super::super::chain::CHAIN_ID,
            sender.clone(),
            receiver.clone(),
            100,
            2,
            0,
        );
        let signed_tx = SignedTransaction::new(tx, &sender_key);

        let mut ledger = Ledger::new();
        ledger.accounts.insert(
            sender.clone(),
            Account {
                balance: 1000,
                nonce: 0,
            },
        );

        assert_eq!(ledger.apply_transaction(&signed_tx), Ok(()));
        assert_eq!(ledger.balance_of(&sender), 898);
        assert_eq!(ledger.balance_of(&receiver), 100);
        assert_eq!(ledger.next_nonce(&sender), 1);
    }

    #[test]
    fn rejects_insufficient_balance_without_changing_ledger() {
        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let receiver_key = SigningKey::from_bytes(&[8u8; 32]);

        let sender = derive_address(&sender_key.verifying_key());
        let receiver = derive_address(&receiver_key.verifying_key());

        let tx = Transaction::new(
            super::super::chain::CHAIN_ID,
            sender.clone(),
            receiver,
            100,
            2,
            0,
        );
        let signed_tx = SignedTransaction::new(tx, &sender_key);

        let mut ledger = Ledger::new();
        ledger.accounts.insert(
            sender.clone(),
            Account {
                balance: 50,
                nonce: 0,
            },
        );

        assert!(ledger.apply_transaction(&signed_tx).is_err());
        assert_eq!(ledger.balance_of(&sender), 50);
        assert_eq!(ledger.next_nonce(&sender), 0);
    }
    #[test]
    fn rejects_invalid_nonce_without_changing_ledger() {
        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let receiver_key = SigningKey::from_bytes(&[8u8; 32]);

        let sender = derive_address(&sender_key.verifying_key());
        let receiver = derive_address(&receiver_key.verifying_key());

        let tx = Transaction::new(
            super::super::chain::CHAIN_ID,
            sender.clone(),
            receiver,
            100,
            2,
            1,
        );
        let signed_tx = SignedTransaction::new(tx, &sender_key);

        let mut ledger = Ledger::new();
        ledger.accounts.insert(
            sender.clone(),
            Account {
                balance: 1000,
                nonce: 0,
            },
        );

        assert!(ledger.apply_transaction(&signed_tx).is_err());
        assert_eq!(ledger.balance_of(&sender), 1000);
        assert_eq!(ledger.next_nonce(&sender), 0);
    }

    #[test]
    fn rejects_wrong_chain_id_without_changing_ledger() {
        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let receiver_key = SigningKey::from_bytes(&[8u8; 32]);

        let sender = derive_address(&sender_key.verifying_key());
        let receiver = derive_address(&receiver_key.verifying_key());

        let tx = Transaction::new(1, sender.clone(), receiver, 100, 2, 0);
        let signed_tx = SignedTransaction::new(tx, &sender_key);

        let mut ledger = Ledger::new();
        ledger.accounts.insert(
            sender.clone(),
            Account {
                balance: 1000,
                nonce: 0,
            },
        );

        assert!(ledger.apply_transaction(&signed_tx).is_err());
        assert_eq!(ledger.balance_of(&sender), 1000);
        assert_eq!(ledger.next_nonce(&sender), 0);
    }

    #[test]
    fn applies_block_transactions_fees_and_reward() {
        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let receiver_key = SigningKey::from_bytes(&[8u8; 32]);
        let miner_key = SigningKey::from_bytes(&[9u8; 32]);

        let sender = derive_address(&sender_key.verifying_key());
        let receiver = derive_address(&receiver_key.verifying_key());
        let miner = derive_address(&miner_key.verifying_key());

        let tx = Transaction::new(
            super::super::chain::CHAIN_ID,
            sender.clone(),
            receiver.clone(),
            100,
            2,
            0,
        );
        let signed_tx = SignedTransaction::new(tx, &sender_key);

        let mut ledger = Ledger::new();
        ledger.accounts.insert(
            sender.clone(),
            Account {
                balance: 1000,
                nonce: 0,
            },
        );

        assert_eq!(ledger.apply_block(&[signed_tx], &miner, 1), Ok(()));
        assert_eq!(ledger.balance_of(&sender), 898);
        assert_eq!(ledger.balance_of(&receiver), 100);
        assert_eq!(
            ledger.balance_of(&miner),
            50 * super::super::chain::COIN + 2
        );
        assert_eq!(ledger.total_issued(), 50 * super::super::chain::COIN);
    }

    #[test]
    fn applies_mining_reward_and_updates_total_issued() {
        let miner_key = SigningKey::from_bytes(&[9u8; 32]);
        let miner = derive_address(&miner_key.verifying_key());

        let mut ledger = Ledger::new();

        assert_eq!(ledger.apply_block_reward(&miner, 1, 0), Ok(()));
        assert_eq!(ledger.balance_of(&miner), 50 * super::super::chain::COIN);
        assert_eq!(ledger.total_issued(), 50 * super::super::chain::COIN);
    }

    #[test]
    fn rejects_self_transfer_without_changing_ledger() {
        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let sender = derive_address(&sender_key.verifying_key());

        let tx = Transaction::new(
            super::super::chain::CHAIN_ID,
            sender.clone(),
            sender.clone(),
            100,
            2,
            0,
        );
        let signed_tx = SignedTransaction::new(tx, &sender_key);

        let mut ledger = Ledger::new();
        ledger.accounts.insert(
            sender.clone(),
            Account {
                balance: 1000,
                nonce: 0,
            },
        );

        assert!(ledger.apply_transaction(&signed_tx).is_err());
        assert_eq!(ledger.balance_of(&sender), 1000);
        assert_eq!(ledger.next_nonce(&sender), 0);
    }

    #[test]
    fn miner_fees_do_not_increase_total_issued() {
        let miner_key = SigningKey::from_bytes(&[9u8; 32]);
        let miner = derive_address(&miner_key.verifying_key());

        let mut ledger = Ledger::new();

        assert_eq!(
            ledger.apply_block_reward(&miner, 1, 2 * super::super::chain::COIN),
            Ok(())
        );
        assert_eq!(ledger.balance_of(&miner), 52 * super::super::chain::COIN);
        assert_eq!(ledger.total_issued(), 50 * super::super::chain::COIN);
    }
}

#[cfg(test)]
mod genesis_tests {
    use super::*;
    use crate::blockchain::economics::GenesisAllocations;

    fn allocations() -> GenesisAllocations {
        GenesisAllocations {
            founder: format!("SZ{}", "1".repeat(40)),
            community: format!("SZ{}", "2".repeat(40)),
            games_rewards: format!("SZ{}", "3".repeat(40)),
            development: format!("SZ{}", "4".repeat(40)),
        }
    }

    #[test]
    fn genesis_initializes_all_treasury_balances() {
        let config = allocations();
        let ledger = Ledger::from_genesis(&config).unwrap();

        assert_eq!(ledger.balance_of(&config.founder), 2_100_000 * 100_000_000);
        assert_eq!(
            ledger.balance_of(&config.community),
            2_520_000 * 100_000_000
        );
        assert_eq!(
            ledger.balance_of(&config.games_rewards),
            10_500_000 * 100_000_000
        );
        assert_eq!(
            ledger.balance_of(&config.development),
            5_880_000 * 100_000_000
        );
    }

    #[test]
    fn genesis_counts_initial_issuance_but_not_mining() {
        let ledger = Ledger::from_genesis(&allocations()).unwrap();

        assert_eq!(ledger.total_issued(), 21_000_000 * 100_000_000);
        assert_eq!(ledger.mining_issued, 0);
    }

    #[test]
    fn genesis_rejects_invalid_allocations() {
        let mut config = allocations();
        config.development = config.founder.clone();

        assert!(Ledger::from_genesis(&config).is_err());
    }
}
