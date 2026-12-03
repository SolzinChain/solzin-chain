use ed25519_dalek::{Signature, SigningKey, VerifyingKey, verify_batch};
use solzin_chain::blockchain::{SignedTransaction, Transaction};

fn prepared_batch(count: usize) -> (Vec<Vec<u8>>, Vec<Signature>, Vec<VerifyingKey>) {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying_key = VerifyingKey::from(&signing_key);
    let sender = solzin_chain::blockchain::transaction::derive_address(&verifying_key);
    let receiver = String::from("SZabcdef0123456789abcdef0123456789abcdef01");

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

    let messages = transactions
        .iter()
        .map(|tx| tx.transaction.serialize())
        .collect();

    let signatures = transactions
        .iter()
        .map(|tx| Signature::from_bytes(&tx.signature))
        .collect();

    let verifying_keys = transactions
        .iter()
        .map(|tx| VerifyingKey::from_bytes(&tx.public_key).unwrap())
        .collect();

    (messages, signatures, verifying_keys)
}

#[test]
fn accepts_valid_batch() {
    let (messages, signatures, keys) = prepared_batch(10);
    let message_refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();

    assert!(verify_batch(&message_refs, &signatures, &keys).is_ok());
}

#[test]
fn rejects_batch_with_modified_signature() {
    let (messages, mut signatures, keys) = prepared_batch(10);
    let message_refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();

    let mut corrupted = signatures[0].to_bytes();
    corrupted[0] ^= 1;
    signatures[0] = Signature::from_bytes(&corrupted);

    assert!(verify_batch(&message_refs, &signatures, &keys).is_err());
}

#[test]
fn rejects_batch_with_modified_message() {
    let (mut messages, signatures, keys) = prepared_batch(10);
    messages[0][0] ^= 1;
    let message_refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();

    assert!(verify_batch(&message_refs, &signatures, &keys).is_err());
}

#[test]
fn rejects_batch_with_mismatched_lengths() {
    let (messages, mut signatures, keys) = prepared_batch(10);
    let message_refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
    signatures.pop();

    assert!(verify_batch(&message_refs, &signatures, &keys).is_err());
}

#[test]
fn empty_batch_is_accepted_by_library() {
    let messages: Vec<&[u8]> = Vec::new();
    let signatures: Vec<Signature> = Vec::new();
    let keys: Vec<VerifyingKey> = Vec::new();

    assert!(verify_batch(&messages, &signatures, &keys).is_ok());
}
