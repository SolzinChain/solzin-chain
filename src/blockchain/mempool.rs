use super::ledger::Ledger;
use super::transaction::SignedTransaction;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};

pub const MAX_MEMPOOL_TRANSACTIONS: usize = 10_000;
pub const MAX_MEMPOOL_BYTES: usize = 2 * 1024 * 1024;

fn signed_transaction_size(transaction: &SignedTransaction) -> Result<usize, String> {
    let transaction_size = usize::try_from(transaction.transaction.serialized_len())
        .map_err(|_| "Transaction size overflow".to_string())?;

    transaction_size
        .checked_add(8 + 32 + 64)
        .ok_or_else(|| "Transaction size overflow".to_string())
}

pub struct Mempool {
    transactions: Vec<SignedTransaction>,
    transaction_ids: HashSet<String>,
    total_bytes: usize,
    projected_ledger: Ledger,
}

impl Mempool {
    pub fn new(confirmed_ledger: &Ledger) -> Self {
        Self {
            transactions: Vec::new(),
            transaction_ids: HashSet::new(),
            total_bytes: 0,
            projected_ledger: confirmed_ledger.clone(),
        }
    }

    pub fn submit(&mut self, transaction: SignedTransaction) -> Result<String, String> {
        if self.transactions.len() >= MAX_MEMPOOL_TRANSACTIONS {
            return Err("Mempool capacity reached".to_string());
        }

        let transaction_id = transaction.transaction.calculate_id();

        if self.transaction_ids.contains(&transaction_id) {
            return Err("Duplicate transaction".to_string());
        }

        let transaction_size = signed_transaction_size(&transaction)?;
        let new_total = self
            .total_bytes
            .checked_add(transaction_size)
            .ok_or_else(|| "Mempool size overflow".to_string())?;

        if new_total > MAX_MEMPOOL_BYTES {
            return Err("Mempool byte capacity reached".to_string());
        }

        self.projected_ledger.apply_transaction(&transaction)?;

        self.transaction_ids.insert(transaction_id.clone());
        self.total_bytes = new_total;
        self.transactions.push(transaction);

        Ok(transaction_id)
    }

    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    pub fn transactions(&self) -> impl Iterator<Item = &SignedTransaction> {
        self.transactions.iter()
    }

    pub fn projected_balance_of(&self, address: &str) -> u64 {
        self.projected_ledger.balance_of(address)
    }

    pub fn projected_nonce(&self, address: &str) -> u64 {
        self.projected_ledger.next_nonce(address)
    }

    pub fn select_for_block(
        &self,
        confirmed_ledger: &Ledger,
        max_transactions: usize,
        max_bytes: usize,
    ) -> Vec<SignedTransaction> {
        let mut queues: HashMap<String, Vec<&SignedTransaction>> = HashMap::new();

        for transaction in &self.transactions {
            queues
                .entry(transaction.transaction.sender.clone())
                .or_default()
                .push(transaction);
        }

        for queue in queues.values_mut() {
            queue.sort_by_key(|tx| tx.transaction.nonce);
        }

        let mut heap: BinaryHeap<(u64, Reverse<String>, String, usize)> = BinaryHeap::new();

        for (sender, queue) in &queues {
            if let Some(transaction) = queue.first() {
                heap.push((
                    transaction.transaction.fee,
                    Reverse(transaction.transaction.calculate_id()),
                    sender.clone(),
                    0,
                ));
            }
        }

        let mut selection_ledger = confirmed_ledger.clone();
        let mut selected = Vec::new();
        let mut total_bytes = 0usize;

        while selected.len() < max_transactions {
            let Some((_fee, _id, sender, index)) = heap.pop() else {
                break;
            };

            let Some(transaction) = queues
                .get(&sender)
                .and_then(|queue| queue.get(index))
                .copied()
            else {
                continue;
            };

            if transaction.transaction.nonce != selection_ledger.next_nonce(&sender) {
                continue;
            }

            let size = match signed_transaction_size(transaction) {
                Ok(size) => size,
                Err(_) => continue,
            };

            let Some(new_total) = total_bytes.checked_add(size) else {
                continue;
            };

            if new_total > max_bytes {
                continue;
            }

            if selection_ledger.apply_transaction(transaction).is_err() {
                continue;
            }

            total_bytes = new_total;
            selected.push(transaction.clone());

            let next_index = index + 1;
            if let Some(next) = queues.get(&sender).and_then(|queue| queue.get(next_index)) {
                heap.push((
                    next.transaction.fee,
                    Reverse(next.transaction.calculate_id()),
                    sender,
                    next_index,
                ));
            }
        }

        selected
    }

    pub fn reconcile_after_block(
        &mut self,
        confirmed_transactions: &[SignedTransaction],
        confirmed_ledger: &Ledger,
    ) {
        let confirmed_ids: HashSet<String> = confirmed_transactions
            .iter()
            .map(|tx| tx.transaction.calculate_id())
            .collect();

        let mut candidate_ledger = confirmed_ledger.clone();
        let mut retained = Vec::with_capacity(self.transactions.len());
        let mut retained_ids = HashSet::with_capacity(self.transaction_ids.len());
        let mut retained_bytes = 0usize;

        for transaction in self.transactions.drain(..) {
            let id = transaction.transaction.calculate_id();

            if confirmed_ids.contains(&id) {
                continue;
            }

            let size = match signed_transaction_size(&transaction) {
                Ok(size) => size,
                Err(_) => continue,
            };

            let new_total = match retained_bytes.checked_add(size) {
                Some(total) if total <= MAX_MEMPOOL_BYTES => total,
                _ => continue,
            };

            if candidate_ledger.apply_transaction(&transaction).is_ok() {
                retained_bytes = new_total;
                retained_ids.insert(id);
                retained.push(transaction);
            }
        }

        self.transactions = retained;
        self.transaction_ids = retained_ids;
        self.total_bytes = retained_bytes;
        self.projected_ledger = candidate_ledger;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::economics::GenesisAllocations;
    use crate::blockchain::transaction::{Transaction, derive_address};
    use ed25519_dalek::{SigningKey, VerifyingKey};

    fn setup() -> (Ledger, SigningKey, String, String) {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);
        let sender = derive_address(&verifying_key);
        let receiver = format!("SZ{}", "2".repeat(40));

        let allocations = GenesisAllocations {
            founder: sender.clone(),
            community: format!("SZ{}", "3".repeat(40)),
            games_rewards: format!("SZ{}", "4".repeat(40)),
            development: format!("SZ{}", "5".repeat(40)),
        };

        let ledger = Ledger::from_genesis(&allocations).unwrap();

        (ledger, signing_key, sender, receiver)
    }

    fn signed_transaction_with_fee(
        signing_key: &SigningKey,
        sender: &str,
        receiver: &str,
        amount: u64,
        fee: u64,
        nonce: u64,
    ) -> SignedTransaction {
        let transaction = Transaction::new(
            crate::blockchain::chain::CHAIN_ID,
            sender.to_string(),
            receiver.to_string(),
            amount,
            fee,
            nonce,
        );

        SignedTransaction::new(transaction, signing_key)
    }

    fn signed_transaction(
        signing_key: &SigningKey,
        sender: &str,
        receiver: &str,
        amount: u64,
        nonce: u64,
    ) -> SignedTransaction {
        signed_transaction_with_fee(signing_key, sender, receiver, amount, 2, nonce)
    }

    fn setup_two_senders() -> (Ledger, SigningKey, String, SigningKey, String, String) {
        let key_a = SigningKey::from_bytes(&[9u8; 32]);
        let key_b = SigningKey::from_bytes(&[8u8; 32]);
        let sender_a = derive_address(&VerifyingKey::from(&key_a));
        let sender_b = derive_address(&VerifyingKey::from(&key_b));
        let receiver = format!("SZ{}", "2".repeat(40));

        let allocations = GenesisAllocations {
            founder: sender_a.clone(),
            community: sender_b.clone(),
            games_rewards: format!("SZ{}", "4".repeat(40)),
            development: format!("SZ{}", "5".repeat(40)),
        };

        let ledger = Ledger::from_genesis(&allocations).unwrap();

        (ledger, key_a, sender_a, key_b, sender_b, receiver)
    }

    #[test]
    fn accepts_valid_transaction_and_updates_projected_state() {
        let (ledger, key, sender, receiver) = setup();
        let mut pool = Mempool::new(&ledger);
        let transaction = signed_transaction(&key, &sender, &receiver, 100, 0);

        assert!(pool.submit(transaction).is_ok());
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.projected_nonce(&sender), 1);
        assert_eq!(
            pool.projected_balance_of(&sender),
            ledger.balance_of(&sender) - 102
        );
        assert_eq!(pool.projected_balance_of(&receiver), 100);
    }

    #[test]
    fn rejects_duplicate_transaction() {
        let (ledger, key, sender, receiver) = setup();
        let mut pool = Mempool::new(&ledger);
        let transaction = signed_transaction(&key, &sender, &receiver, 100, 0);

        assert!(pool.submit(transaction.clone()).is_ok());
        assert!(pool.submit(transaction).is_err());
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn rejects_nonce_gap() {
        let (ledger, key, sender, receiver) = setup();
        let mut pool = Mempool::new(&ledger);
        let transaction = signed_transaction(&key, &sender, &receiver, 100, 1);

        assert!(pool.submit(transaction).is_err());
        assert!(pool.is_empty());
    }

    #[test]
    fn rejects_insufficient_balance() {
        let (ledger, key, sender, receiver) = setup();
        let mut pool = Mempool::new(&ledger);
        let transaction =
            signed_transaction(&key, &sender, &receiver, ledger.balance_of(&sender), 0);

        assert!(pool.submit(transaction).is_err());
        assert!(pool.is_empty());
    }

    #[test]
    fn rejects_transaction_when_byte_capacity_is_exceeded() {
        let (ledger, key, sender, receiver) = setup();
        let mut pool = Mempool::new(&ledger);
        let transaction = signed_transaction(&key, &sender, &receiver, 100, 0);
        let original_balance = pool.projected_balance_of(&sender);

        pool.total_bytes = MAX_MEMPOOL_BYTES - 1;

        assert!(pool.submit(transaction).is_err());
        assert!(pool.is_empty());
        assert_eq!(pool.projected_nonce(&sender), 0);
        assert_eq!(pool.projected_balance_of(&sender), original_balance);
        assert!(pool.transaction_ids.is_empty());
    }

    #[test]
    fn removes_confirmed_transactions_and_retains_valid_pending_transactions() {
        let (ledger, key, sender, receiver) = setup();
        let mut pool = Mempool::new(&ledger);

        let first = signed_transaction(&key, &sender, &receiver, 100, 0);
        let second = signed_transaction(&key, &sender, &receiver, 200, 1);

        pool.submit(first.clone()).unwrap();
        pool.submit(second.clone()).unwrap();

        let mut updated_ledger = ledger.clone();
        updated_ledger.apply_transaction(&first).unwrap();

        pool.reconcile_after_block(&[first], &updated_ledger);

        assert_eq!(pool.len(), 1);
        assert_eq!(pool.projected_nonce(&sender), 2);
        assert_eq!(
            pool.projected_balance_of(&sender),
            updated_ledger.balance_of(&sender) - 202
        );
        assert_eq!(
            pool.transactions().next().unwrap().transaction,
            second.transaction
        );
    }

    #[test]
    fn selects_higher_fee_transaction_first_across_senders() {
        let (ledger, key_a, sender_a, key_b, sender_b, receiver) = setup_two_senders();
        let mut pool = Mempool::new(&ledger);

        let low_fee = signed_transaction_with_fee(&key_a, &sender_a, &receiver, 100, 1, 0);
        let high_fee = signed_transaction_with_fee(&key_b, &sender_b, &receiver, 100, 20, 0);

        pool.submit(low_fee).unwrap();
        pool.submit(high_fee).unwrap();

        let selected = pool.select_for_block(&ledger, 10, MAX_MEMPOOL_BYTES);

        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].transaction.sender, sender_b);
        assert_eq!(selected[1].transaction.sender, sender_a);
    }

    #[test]
    fn preserves_sender_nonce_order_during_fee_prioritization() {
        let (ledger, key_a, sender_a, key_b, sender_b, receiver) = setup_two_senders();
        let mut pool = Mempool::new(&ledger);

        let first_a = signed_transaction_with_fee(&key_a, &sender_a, &receiver, 100, 1, 0);
        let second_a = signed_transaction_with_fee(&key_a, &sender_a, &receiver, 100, 100, 1);
        let transaction_b = signed_transaction_with_fee(&key_b, &sender_b, &receiver, 100, 10, 0);

        pool.submit(first_a).unwrap();
        pool.submit(second_a).unwrap();
        pool.submit(transaction_b).unwrap();

        let selected = pool.select_for_block(&ledger, 10, MAX_MEMPOOL_BYTES);

        assert_eq!(selected.len(), 3);
        assert_eq!(selected[0].transaction.sender, sender_b);
        assert_eq!(selected[1].transaction.sender, sender_a);
        assert_eq!(selected[1].transaction.nonce, 0);
        assert_eq!(selected[2].transaction.sender, sender_a);
        assert_eq!(selected[2].transaction.nonce, 1);
    }

    #[test]
    fn selection_respects_limits_and_does_not_mutate_state() {
        let (ledger, key_a, sender_a, key_b, sender_b, receiver) = setup_two_senders();
        let mut pool = Mempool::new(&ledger);

        let low_fee = signed_transaction_with_fee(&key_a, &sender_a, &receiver, 100, 1, 0);
        let high_fee = signed_transaction_with_fee(&key_b, &sender_b, &receiver, 100, 20, 0);

        let single_transaction_size = signed_transaction_size(&low_fee).unwrap();

        pool.submit(low_fee).unwrap();
        pool.submit(high_fee).unwrap();

        let selected_by_bytes = pool.select_for_block(&ledger, 10, single_transaction_size);

        assert_eq!(selected_by_bytes.len(), 1);
        assert_eq!(selected_by_bytes[0].transaction.sender, sender_b);

        let selected_by_count = pool.select_for_block(&ledger, 1, MAX_MEMPOOL_BYTES);

        assert_eq!(selected_by_count.len(), 1);
        assert_eq!(selected_by_count[0].transaction.sender, sender_b);

        assert_eq!(pool.len(), 2);
        assert_eq!(pool.projected_nonce(&sender_a), 1);
        assert_eq!(pool.projected_nonce(&sender_b), 1);
        assert_eq!(ledger.next_nonce(&sender_a), 0);
        assert_eq!(ledger.next_nonce(&sender_b), 0);
    }
}
