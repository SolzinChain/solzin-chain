use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey, verify_batch};
use primitive_types::U256;
use sha2::{Digest, Sha256};
use solzin_chain::blockchain::{Block, SignedTransaction, Transaction};
use std::hint::black_box;

fn sample_block(transaction_count: usize) -> Block {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let sender = "SZ0123456789abcdef0123456789abcdef01234567".to_string();
    let receiver = "SZabcdef0123456789abcdef0123456789abcdef01".to_string();

    let transactions = (0..transaction_count)
        .map(|i| {
            let transaction = Transaction::new(
                1,
                sender.clone(),
                receiver.clone(),
                100_000_000,
                1_000,
                i as u64,
            );
            SignedTransaction::new(transaction, &signing_key)
        })
        .collect();

    Block {
        index: 1,
        timestamp: 1_700_000_000,
        previous_hash: "1bfc9f6aa57638b94599bc0c34109080633fbe9fd254c58ab563da3eb6051e31"
            .to_string(),
        transactions,
        reward_recipient: Some(sender),
        genesis_allocations: None,
        nonce: 0,
        hash: String::new(),
    }
}

fn old_hash_bytes(block: &Block) -> [u8; 32] {
    let mut data = Vec::new();

    data.extend_from_slice(b"SOLZIN-BLOCK-V2");
    data.extend_from_slice(&block.index.to_le_bytes());
    data.extend_from_slice(&block.timestamp.to_le_bytes());

    let previous = block.previous_hash.as_bytes();
    data.extend_from_slice(&(previous.len() as u64).to_le_bytes());
    data.extend_from_slice(previous);

    data.extend_from_slice(&(block.transactions.len() as u64).to_le_bytes());

    for tx in &block.transactions {
        data.extend_from_slice(&tx.serialize_for_block());
    }

    match &block.reward_recipient {
        Some(address) => {
            data.push(1);
            data.extend_from_slice(&(address.len() as u64).to_le_bytes());
            data.extend_from_slice(address.as_bytes());
        }
        None => data.push(0),
    }

    data.extend_from_slice(&block.nonce.to_le_bytes());

    let first = Sha256::digest(&data);
    let second = Sha256::digest(first);

    let mut result = [0u8; 32];
    result.copy_from_slice(&second);
    result
}

fn fresh_streaming_hash_bytes(block: &Block) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update(b"SOLZIN-BLOCK-V2");
    hasher.update(block.index.to_le_bytes());
    hasher.update(block.timestamp.to_le_bytes());

    let previous = block.previous_hash.as_bytes();
    hasher.update((previous.len() as u64).to_le_bytes());
    hasher.update(previous);

    hasher.update((block.transactions.len() as u64).to_le_bytes());

    for tx in &block.transactions {
        tx.update_hash(&mut hasher);
    }

    match &block.reward_recipient {
        Some(address) => {
            hasher.update([1]);
            hasher.update((address.len() as u64).to_le_bytes());
            hasher.update(address.as_bytes());
        }
        None => hasher.update([0]),
    }

    hasher.update(block.nonce.to_le_bytes());
    let first = hasher.finalize();
    let second = Sha256::digest(first);

    let mut result = [0u8; 32];
    result.copy_from_slice(&second);
    result
}

fn benchmark_hash(c: &mut Criterion) {
    for count in [0, 10] {
        let block = sample_block(count);

        assert_eq!(old_hash_bytes(&block), block.calculate_hash_bytes());

        c.bench_function(&format!("old_hash_{count}_tx"), |b| {
            b.iter(|| black_box(old_hash_bytes(black_box(&block))))
        });

        c.bench_function(&format!("new_hash_{count}_tx"), |b| {
            b.iter(|| black_box(block.calculate_hash_bytes()))
        });
    }
}

fn benchmark_validation(c: &mut Criterion) {
    let mut block = sample_block(10);
    block.mine_to_target(U256::MAX, 1).unwrap();

    assert!(block.is_valid());
    assert!(block.has_valid_pow_target(U256::MAX));

    c.bench_function("block_is_valid_10_tx", |b| {
        b.iter(|| black_box(black_box(&block).is_valid()))
    });

    c.bench_function("block_has_valid_pow_target_10_tx", |b| {
        b.iter(|| black_box(black_box(&block).has_valid_pow_target(U256::MAX)))
    });
}

fn old_pow_attempts(block: &mut Block, attempts: u64) -> u64 {
    block.nonce = 0;

    for _ in 0..attempts {
        let hash = fresh_streaming_hash_bytes(block);

        if U256::from_big_endian(&hash).is_zero() {
            break;
        }

        block.nonce += 1;
    }

    block.nonce
}

fn benchmark_pow(c: &mut Criterion) {
    const ATTEMPTS: u64 = 500;
    let mut reference = sample_block(10);
    for nonce in [0, 1, 17, 499] {
        reference.nonce = nonce;
        assert_eq!(
            fresh_streaming_hash_bytes(&reference),
            reference.calculate_hash_bytes()
        );
    }

    let mut old_check = sample_block(10);
    let old_nonce = old_pow_attempts(&mut old_check, ATTEMPTS);

    let mut new_check = sample_block(10);
    assert!(new_check.mine_to_target(U256::zero(), ATTEMPTS).is_err());
    assert_eq!(old_nonce, ATTEMPTS);
    assert_eq!(new_check.nonce, ATTEMPTS);

    c.bench_function("pow_old_full_hash_500_attempts_10_tx", |b| {
        b.iter_batched(
            || sample_block(10),
            |mut block| {
                black_box(old_pow_attempts(&mut block, ATTEMPTS));
            },
            BatchSize::SmallInput,
        )
    });

    c.bench_function("pow_new_prefix_hash_500_attempts_10_tx", |b| {
        b.iter_batched(
            || sample_block(10),
            |mut block| {
                let _ = black_box(block.mine_to_target(U256::zero(), ATTEMPTS));
            },
            BatchSize::SmallInput,
        )
    });
}

fn benchmark_signature_verification(c: &mut Criterion) {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let sender = solzin_chain::blockchain::transaction::derive_address(
        &ed25519_dalek::VerifyingKey::from(&signing_key),
    );

    let receiver = String::from("SZabcdef0123456789abcdef0123456789abcdef01");
    let mut group = c.benchmark_group("signature_verification");

    for count in [10, 100] {
        let transactions: Vec<SignedTransaction> = (0..count)
            .map(|i| {
                let tx = Transaction::new(
                    1,
                    sender.clone(),
                    receiver.clone(),
                    100_000_000,
                    1_000,
                    i as u64,
                );
                SignedTransaction::new(tx, &signing_key)
            })
            .collect();

        assert!(transactions.iter().all(SignedTransaction::verify));

        group.bench_function(format!("{count}_transactions"), |b| {
            b.iter(|| {
                let valid_count = transactions
                    .iter()
                    .filter(|tx| black_box(tx).verify())
                    .count();
                black_box(valid_count);
            })
        });
    }

    group.finish();
}

fn benchmark_batch_signature_verification(c: &mut Criterion) {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying_key = VerifyingKey::from(&signing_key);
    let sender = solzin_chain::blockchain::transaction::derive_address(&verifying_key);
    let receiver = String::from("SZabcdef0123456789abcdef0123456789abcdef01");
    let mut group = c.benchmark_group("signature_crypto_comparison");

    for count in [10, 100] {
        let transactions: Vec<SignedTransaction> = (0..count)
            .map(|i| {
                let tx = Transaction::new(
                    1,
                    sender.clone(),
                    receiver.clone(),
                    100_000_000,
                    1_000,
                    i as u64,
                );
                SignedTransaction::new(tx, &signing_key)
            })
            .collect();

        let messages: Vec<Vec<u8>> = transactions
            .iter()
            .map(|tx| tx.transaction.serialize())
            .collect();
        let message_refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        let signatures: Vec<Signature> = transactions
            .iter()
            .map(|tx| Signature::from_bytes(&tx.signature))
            .collect();
        let verifying_keys: Vec<VerifyingKey> = transactions
            .iter()
            .map(|tx| VerifyingKey::from_bytes(&tx.public_key).unwrap())
            .collect();

        assert!(
            message_refs
                .iter()
                .zip(&signatures)
                .zip(&verifying_keys)
                .all(|((message, signature), key)| { key.verify(message, signature).is_ok() })
        );
        assert!(verify_batch(&message_refs, &signatures, &verifying_keys).is_ok());

        group.bench_function(format!("individual_{count}"), |b| {
            b.iter(|| {
                let valid = message_refs
                    .iter()
                    .zip(&signatures)
                    .zip(&verifying_keys)
                    .all(|((message, signature), key)| {
                        black_box(key)
                            .verify(black_box(*message), black_box(signature))
                            .is_ok()
                    });
                black_box(valid);
            })
        });

        group.bench_function(format!("batch_{count}"), |b| {
            b.iter(|| {
                let valid = verify_batch(
                    black_box(&message_refs),
                    black_box(&signatures),
                    black_box(&verifying_keys),
                )
                .is_ok();
                black_box(valid);
            })
        });
    }

    group.finish();
}

criterion_group!(
    benches,
    benchmark_hash,
    benchmark_validation,
    benchmark_pow,
    benchmark_signature_verification,
    benchmark_batch_signature_verification
);
criterion_main!(benches);
