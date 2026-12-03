use ed25519_dalek::{
    Signature, Signer, SigningKey, Verifier, VerifyingKey, verify_batch as dalek_verify_batch,
};
use sha2::{Digest, Sha256};

pub fn is_valid_address(address: &str) -> bool {
    let Some(body) = address.strip_prefix("SZ") else {
        return false;
    };

    body.len() == 40
        && body
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn derive_address(verifying_key: &VerifyingKey) -> String {
    let public_key_hash = Sha256::digest(verifying_key.as_bytes());
    let address_body: String = public_key_hash[..20]
        .iter()
        .map(|byte| format!("{:02x}", byte))
        .collect();

    format!("SZ{}", address_body)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub chain_id: u32,
    pub sender: String,
    pub receiver: String,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
}

impl Transaction {
    pub fn new(
        chain_id: u32,
        sender: String,
        receiver: String,
        amount: u64,
        fee: u64,
        nonce: u64,
    ) -> Self {
        Self {
            chain_id,
            sender,
            receiver,
            amount,
            fee,
            nonce,
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.serialized_len() as usize);

        bytes.extend_from_slice(b"SOLZIN-TX-V2");
        bytes.extend_from_slice(&self.chain_id.to_le_bytes());

        bytes.extend_from_slice(&(self.sender.len() as u64).to_le_bytes());
        bytes.extend_from_slice(self.sender.as_bytes());

        bytes.extend_from_slice(&(self.receiver.len() as u64).to_le_bytes());
        bytes.extend_from_slice(self.receiver.as_bytes());

        bytes.extend_from_slice(&self.amount.to_le_bytes());
        bytes.extend_from_slice(&self.fee.to_le_bytes());
        bytes.extend_from_slice(&self.nonce.to_le_bytes());

        bytes
    }

    pub fn serialized_len(&self) -> u64 {
        let fixed_len = b"SOLZIN-TX-V2".len() + 4 + 8 + 8 + 8 * 3;

        let total_len = fixed_len
            .checked_add(self.sender.len())
            .and_then(|len| len.checked_add(self.receiver.len()))
            .expect("Transaction length overflow");

        u64::try_from(total_len).expect("Transaction too large")
    }

    pub fn update_hash(&self, hasher: &mut Sha256) {
        hasher.update(b"SOLZIN-TX-V2");
        hasher.update(self.chain_id.to_le_bytes());

        let sender_len = u64::try_from(self.sender.len()).expect("Sender address too long");
        hasher.update(sender_len.to_le_bytes());
        hasher.update(self.sender.as_bytes());

        let receiver_len = u64::try_from(self.receiver.len()).expect("Receiver address too long");
        hasher.update(receiver_len.to_le_bytes());
        hasher.update(self.receiver.as_bytes());

        hasher.update(self.amount.to_le_bytes());
        hasher.update(self.fee.to_le_bytes());
        hasher.update(self.nonce.to_le_bytes());
    }

    pub fn calculate_id(&self) -> String {
        let serialized = self.serialize();
        let first_hash = Sha256::digest(&serialized);
        let second_hash = Sha256::digest(first_hash);

        second_hash
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect()
    }

    pub fn sign(&self, signing_key: &SigningKey) -> Signature {
        signing_key.sign(&self.serialize())
    }

    pub fn verify_signature(&self, signature: &Signature, verifying_key: &VerifyingKey) -> bool {
        verifying_key.verify(&self.serialize(), signature).is_ok()
    }

    pub fn verify_sender(&self, signature: &Signature, verifying_key: &VerifyingKey) -> bool {
        self.sender == derive_address(verifying_key)
            && self.verify_signature(signature, verifying_key)
    }

    pub fn is_valid(&self) -> bool {
        is_valid_address(&self.sender)
            && is_valid_address(&self.receiver)
            && self.sender != self.receiver
            && self.amount > 0
            && self.amount.checked_add(self.fee).is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTransaction {
    pub transaction: Transaction,
    pub signature: [u8; 64],
    pub public_key: [u8; 32],
}

impl SignedTransaction {
    pub fn new(transaction: Transaction, signing_key: &SigningKey) -> Self {
        let signature = transaction.sign(signing_key);
        let verifying_key = VerifyingKey::from(signing_key);

        Self {
            transaction,
            signature: signature.to_bytes(),
            public_key: verifying_key.to_bytes(),
        }
    }

    pub fn update_hash(&self, hasher: &mut Sha256) {
        hasher.update(self.transaction.serialized_len().to_le_bytes());
        self.transaction.update_hash(hasher);
        hasher.update(self.public_key);
        hasher.update(self.signature);
    }

    pub fn serialize_for_block(&self) -> Vec<u8> {
        let mut data = Vec::new();
        let transaction_bytes = self.transaction.serialize();

        data.extend_from_slice(
            &u64::try_from(transaction_bytes.len())
                .expect("Transaction too large")
                .to_le_bytes(),
        );
        data.extend_from_slice(&transaction_bytes);
        data.extend_from_slice(&self.public_key);
        data.extend_from_slice(&self.signature);

        data
    }

    pub fn deserialize_for_block(data: &[u8]) -> Result<Self, String> {
        fn take<'a>(data: &'a [u8], offset: &mut usize, length: usize) -> Result<&'a [u8], String> {
            let end = offset
                .checked_add(length)
                .ok_or("Transaction length overflow")?;
            let value = data
                .get(*offset..end)
                .ok_or("Truncated signed transaction")?;
            *offset = end;
            Ok(value)
        }

        fn read_u64(data: &[u8], offset: &mut usize) -> Result<u64, String> {
            let bytes: [u8; 8] = take(data, offset, 8)?
                .try_into()
                .map_err(|_| "Invalid integer field")?;
            Ok(u64::from_le_bytes(bytes))
        }

        if data.len() > 2 * 1024 * 1024 {
            return Err("Signed transaction exceeds size limit".into());
        }

        let mut offset = 0;
        let transaction_length = usize::try_from(read_u64(data, &mut offset)?)
            .map_err(|_| "Transaction length is too large")?;

        if transaction_length > 1024 {
            return Err("Transaction payload exceeds size limit".into());
        }

        let transaction_data = take(data, &mut offset, transaction_length)?;
        let public_key: [u8; 32] = take(data, &mut offset, 32)?
            .try_into()
            .map_err(|_| "Invalid public key length")?;
        let signature: [u8; 64] = take(data, &mut offset, 64)?
            .try_into()
            .map_err(|_| "Invalid signature length")?;

        if offset != data.len() {
            return Err("Unexpected trailing transaction data".into());
        }

        let mut tx_offset = 0;
        if take(transaction_data, &mut tx_offset, b"SOLZIN-TX-V2".len())? != b"SOLZIN-TX-V2" {
            return Err("Invalid transaction format".into());
        }

        let chain_id_bytes: [u8; 4] = take(transaction_data, &mut tx_offset, 4)?
            .try_into()
            .map_err(|_| "Invalid chain ID")?;
        let chain_id = u32::from_le_bytes(chain_id_bytes);

        let sender_length = usize::try_from(read_u64(transaction_data, &mut tx_offset)?)
            .map_err(|_| "Sender length is too large")?;
        if sender_length != 42 {
            return Err("Invalid sender address length".into());
        }
        let sender =
            String::from_utf8(take(transaction_data, &mut tx_offset, sender_length)?.to_vec())
                .map_err(|_| "Invalid sender address encoding")?;

        let receiver_length = usize::try_from(read_u64(transaction_data, &mut tx_offset)?)
            .map_err(|_| "Receiver length is too large")?;
        if receiver_length != 42 {
            return Err("Invalid receiver address length".into());
        }
        let receiver =
            String::from_utf8(take(transaction_data, &mut tx_offset, receiver_length)?.to_vec())
                .map_err(|_| "Invalid receiver address encoding")?;

        let amount = read_u64(transaction_data, &mut tx_offset)?;
        let fee = read_u64(transaction_data, &mut tx_offset)?;
        let nonce = read_u64(transaction_data, &mut tx_offset)?;

        if tx_offset != transaction_data.len() {
            return Err("Unexpected transaction payload data".into());
        }

        let transaction = Transaction::new(chain_id, sender, receiver, amount, fee, nonce);

        if chain_id != crate::blockchain::chain::CHAIN_ID || !transaction.is_valid() {
            return Err("Invalid transaction or chain ID".into());
        }

        let signed = Self {
            transaction,
            signature,
            public_key,
        };

        if !signed.verify() {
            return Err("Invalid transaction signature".into());
        }

        Ok(signed)
    }

    pub fn verify(&self) -> bool {
        let Ok(verifying_key) = VerifyingKey::from_bytes(&self.public_key) else {
            return false;
        };

        let signature = Signature::from_bytes(&self.signature);

        self.transaction.verify_sender(&signature, &verifying_key)
    }
}

pub(crate) fn verify_signed_transactions_batch(transactions: &[SignedTransaction]) -> bool {
    if transactions.is_empty() {
        return true;
    }

    let mut messages = Vec::with_capacity(transactions.len());
    let mut signatures = Vec::with_capacity(transactions.len());
    let mut verifying_keys = Vec::with_capacity(transactions.len());

    for signed_tx in transactions {
        if !signed_tx.transaction.is_valid() {
            return false;
        }

        let Ok(verifying_key) = VerifyingKey::from_bytes(&signed_tx.public_key) else {
            return false;
        };

        if signed_tx.transaction.sender != derive_address(&verifying_key) {
            return false;
        }

        messages.push(signed_tx.transaction.serialize());
        signatures.push(Signature::from_bytes(&signed_tx.signature));
        verifying_keys.push(verifying_key);
    }

    let message_refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();

    dalek_verify_batch(&message_refs, &signatures, &verifying_keys).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_address_format() {
        assert!(is_valid_address(
            "SZ0123456789abcdef0123456789abcdef01234567"
        ));
        assert!(!is_valid_address(
            "SZ0123456789ABCDEF0123456789ABCDEF01234567"
        ));
        assert!(!is_valid_address(
            "XX0123456789abcdef0123456789abcdef01234567"
        ));
        assert!(!is_valid_address("SZ1234"));
        assert!(!is_valid_address(
            "SZ0123456789abcdef0123456789abcdef0123456g"
        ));
    }

    #[test]
    fn derives_stable_public_key_address() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);

        let address = derive_address(&verifying_key);

        assert!(address.starts_with("SZ"));
        assert_eq!(address.len(), 42);
        assert_eq!(address, derive_address(&verifying_key));
    }

    #[test]
    fn rejects_modified_transaction_signature() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);

        let tx = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);

        let signature = tx.sign(&signing_key);

        let modified_tx =
            Transaction::new(1, String::from("ALICE"), String::from("BOB"), 101, 2, 0);

        assert!(!modified_tx.verify_signature(&signature, &verifying_key));
    }

    #[test]
    fn rejects_signature_from_wrong_key() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let wrong_key = SigningKey::from_bytes(&[8u8; 32]);
        let wrong_verifying_key = VerifyingKey::from(&wrong_key);

        let tx = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);

        let signature = tx.sign(&signing_key);

        assert!(!tx.verify_signature(&signature, &wrong_verifying_key));
    }

    #[test]
    fn verifies_valid_signature() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);

        let tx = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);

        let signature = tx.sign(&signing_key);

        assert!(tx.verify_signature(&signature, &verifying_key));
    }

    #[test]
    fn rejects_signature_from_different_chain_id() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);

        let tx1 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);
        let tx2 = Transaction::new(2, String::from("ALICE"), String::from("BOB"), 100, 2, 0);

        let signature = tx1.sign(&signing_key);

        assert!(!tx2.verify_signature(&signature, &verifying_key));
    }

    #[test]
    fn verifies_sender_address_and_signature() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);
        let sender = derive_address(&verifying_key);

        let tx = Transaction::new(1, sender, String::from("BOB"), 100, 2, 0);
        let signature = tx.sign(&signing_key);

        assert!(tx.verify_sender(&signature, &verifying_key));

        let fake_tx = Transaction::new(
            1,
            String::from("SZ0000000000000000000000000000000000000000"),
            String::from("BOB"),
            100,
            2,
            0,
        );
        let fake_signature = fake_tx.sign(&signing_key);

        assert!(!fake_tx.verify_sender(&fake_signature, &verifying_key));
    }

    #[test]
    fn signed_streaming_hash_matches_block_serialization() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let tx = Transaction::new(
            1,
            String::from("SZ0123456789abcdef0123456789abcdef01234567"),
            String::from("SZabcdef0123456789abcdef0123456789abcdef01"),
            123456,
            789,
            42,
        );
        let signed = SignedTransaction::new(tx, &signing_key);

        let mut hasher = Sha256::new();
        signed.update_hash(&mut hasher);

        assert_eq!(
            hasher.finalize().as_slice(),
            Sha256::digest(signed.serialize_for_block()).as_slice()
        );
    }

    #[test]
    fn serialized_len_matches_actual_serialization() {
        let tx = Transaction::new(
            1,
            String::from("SZ0123456789abcdef0123456789abcdef01234567"),
            String::from("SZabcdef0123456789abcdef0123456789abcdef01"),
            123456,
            789,
            42,
        );

        assert_eq!(tx.serialized_len(), tx.serialize().len() as u64);
    }

    #[test]
    fn streaming_hash_matches_transaction_serialization() {
        let tx = Transaction::new(
            1,
            String::from("SZ0123456789abcdef0123456789abcdef01234567"),
            String::from("SZabcdef0123456789abcdef0123456789abcdef01"),
            123456,
            789,
            42,
        );

        let mut hasher = Sha256::new();
        tx.update_hash(&mut hasher);

        assert_eq!(
            hasher.finalize().as_slice(),
            Sha256::digest(tx.serialize()).as_slice()
        );
    }

    #[test]
    fn serialization_has_expected_prefix_and_field_order() {
        let tx = Transaction::new(1, String::from("A"), String::from("B"), 100, 2, 3);
        let bytes = tx.serialize();

        assert_eq!(&bytes[..12], b"SOLZIN-TX-V2");
        assert_eq!(&bytes[12..16], &1u32.to_le_bytes());
        assert_eq!(&bytes[16..24], &1u64.to_le_bytes());
        assert_eq!(&bytes[24..25], b"A");
        assert_eq!(&bytes[25..33], &1u64.to_le_bytes());
        assert_eq!(&bytes[33..34], b"B");
        assert_eq!(&bytes[34..42], &100u64.to_le_bytes());
        assert_eq!(&bytes[42..50], &2u64.to_le_bytes());
        assert_eq!(&bytes[50..58], &3u64.to_le_bytes());
    }

    #[test]
    fn transaction_id_matches_independent_reference() {
        let tx = Transaction::new(1, String::from("A"), String::from("B"), 100, 2, 3);

        assert_eq!(
            tx.calculate_id(),
            "e9a22363e07a545340b35b7793bb5b046f862180ea00e42d365bc47bcfba6be3"
        );
    }

    #[test]
    fn identical_transactions_have_identical_ids() {
        let tx1 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);
        let tx2 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);

        assert_eq!(tx1.calculate_id(), tx2.calculate_id());
    }

    #[test]
    fn changing_amount_changes_transaction_id() {
        let tx1 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);
        let tx2 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 101, 2, 0);

        assert_ne!(tx1.calculate_id(), tx2.calculate_id());
    }

    #[test]
    fn changing_fee_changes_transaction_id() {
        let tx1 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);
        let tx2 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 3, 0);

        assert_ne!(tx1.calculate_id(), tx2.calculate_id());
    }

    #[test]
    fn changing_nonce_changes_transaction_id() {
        let tx1 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);
        let tx2 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 1);

        assert_ne!(tx1.calculate_id(), tx2.calculate_id());
    }

    #[test]
    fn changing_chain_id_changes_transaction_id() {
        let tx1 = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);
        let tx2 = Transaction::new(2, String::from("ALICE"), String::from("BOB"), 100, 2, 0);

        assert_ne!(tx1.calculate_id(), tx2.calculate_id());
    }

    #[test]
    fn transaction_id_has_64_hex_characters() {
        let tx = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 100, 2, 0);

        assert_eq!(tx.calculate_id().len(), 64);
    }

    #[test]
    fn accepts_valid_transaction() {
        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let receiver_key = SigningKey::from_bytes(&[8u8; 32]);
        let sender = derive_address(&sender_key.verifying_key());
        let receiver = derive_address(&receiver_key.verifying_key());

        let tx = Transaction::new(1, sender, receiver, 100, 2, 0);
        assert!(tx.is_valid());
    }

    #[test]
    fn rejects_amount_and_fee_overflow() {
        let tx = Transaction::new(
            1,
            String::from("ALICE"),
            String::from("BOB"),
            u64::MAX,
            1,
            0,
        );

        assert!(!tx.is_valid());
    }

    #[test]
    fn rejects_zero_amount() {
        let tx = Transaction::new(1, String::from("ALICE"), String::from("BOB"), 0, 2, 0);

        assert!(!tx.is_valid());
    }

    #[test]
    fn rejects_empty_receiver() {
        let tx = Transaction::new(1, String::from("ALICE"), String::new(), 100, 2, 0);

        assert!(!tx.is_valid());
    }

    #[test]
    fn rejects_empty_sender() {
        let tx = Transaction::new(1, String::new(), String::from("BOB"), 100, 2, 0);

        assert!(!tx.is_valid());
    }

    #[test]
    fn signed_transaction_verifies_valid_signature() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);
        let sender = derive_address(&verifying_key);

        let tx = Transaction::new(1, sender, String::from("BOB"), 100, 2, 0);
        let signed_tx = SignedTransaction::new(tx, &signing_key);

        assert!(signed_tx.verify());
    }

    #[test]
    fn signed_transaction_block_serialization_has_expected_length() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);
        let sender = derive_address(&verifying_key);

        let tx = Transaction::new(1, sender, String::from("BOB"), 100, 2, 0);
        let signed_tx = SignedTransaction::new(tx, &signing_key);

        let bytes = signed_tx.serialize_for_block();
        let tx_length = signed_tx.transaction.serialize().len();

        assert_eq!(bytes.len(), 8 + tx_length + 32 + 64);
        assert_eq!(&bytes[..8], &(tx_length as u64).to_le_bytes());
        assert_eq!(
            &bytes[8 + tx_length..8 + tx_length + 32],
            &signed_tx.public_key
        );
        assert_eq!(&bytes[8 + tx_length + 32..], &signed_tx.signature);
    }

    #[test]
    fn signed_transaction_rejects_modified_transaction() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);
        let sender = derive_address(&verifying_key);

        let tx = Transaction::new(1, sender, String::from("BOB"), 100, 2, 0);
        let mut signed_tx = SignedTransaction::new(tx, &signing_key);

        signed_tx.transaction.amount = 200;

        assert!(!signed_tx.verify());
    }

    #[test]
    fn rejects_same_sender_and_receiver() {
        let tx = Transaction::new(1, String::from("ALICE"), String::from("ALICE"), 100, 2, 0);

        assert!(!tx.is_valid());
    }

    fn sample_signed_batch(count: usize) -> Vec<SignedTransaction> {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);
        let sender = derive_address(&verifying_key);
        let receiver = String::from("SZabcdef0123456789abcdef0123456789abcdef01");

        (0..count)
            .map(|nonce| {
                let tx =
                    Transaction::new(1, sender.clone(), receiver.clone(), 100, 2, nonce as u64);
                SignedTransaction::new(tx, &signing_key)
            })
            .collect()
    }

    #[test]
    fn verifies_valid_signed_batch() {
        let transactions = sample_signed_batch(10);
        assert!(verify_signed_transactions_batch(&transactions));
    }

    #[test]
    fn accepts_empty_signed_batch() {
        assert!(verify_signed_transactions_batch(&[]));
    }

    #[test]
    fn rejects_batch_with_modified_signature() {
        let mut transactions = sample_signed_batch(10);
        transactions[0].signature[0] ^= 1;
        assert!(!verify_signed_transactions_batch(&transactions));
    }

    #[test]
    fn rejects_batch_with_mismatched_sender() {
        let mut transactions = sample_signed_batch(1);
        transactions[0].transaction.sender =
            String::from("SZ0000000000000000000000000000000000000000");
        assert!(!verify_signed_transactions_batch(&transactions));
    }

    fn sample_v3_signed_transaction() -> SignedTransaction {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);
        let sender = derive_address(&verifying_key);
        let receiver = String::from("SZabcdef0123456789abcdef0123456789abcdef01");
        let tx = Transaction::new(
            crate::blockchain::chain::CHAIN_ID,
            sender,
            receiver,
            100,
            2,
            0,
        );
        SignedTransaction::new(tx, &signing_key)
    }

    #[test]
    fn block_deserialization_roundtrips_valid_transaction() {
        let original = sample_v3_signed_transaction();
        let encoded = original.serialize_for_block();

        let decoded = SignedTransaction::deserialize_for_block(&encoded).unwrap();

        assert_eq!(decoded.transaction, original.transaction);
        assert_eq!(decoded.public_key, original.public_key);
        assert_eq!(decoded.signature, original.signature);
        assert!(decoded.verify());
    }

    #[test]
    fn block_deserialization_rejects_truncated_data() {
        let original = sample_v3_signed_transaction();
        let mut encoded = original.serialize_for_block();
        encoded.pop();

        assert!(SignedTransaction::deserialize_for_block(&encoded).is_err());
    }

    #[test]
    fn block_deserialization_rejects_trailing_data() {
        let original = sample_v3_signed_transaction();
        let mut encoded = original.serialize_for_block();
        encoded.push(0);

        assert!(SignedTransaction::deserialize_for_block(&encoded).is_err());
    }

    #[test]
    fn block_deserialization_rejects_modified_signature() {
        let original = sample_v3_signed_transaction();
        let mut encoded = original.serialize_for_block();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;

        assert!(SignedTransaction::deserialize_for_block(&encoded).is_err());
    }
}
