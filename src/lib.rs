pub mod blockchain;
pub mod network;

pub mod wallet;

#[cfg(test)]
pub(crate) mod test_support {
    use crate::blockchain::{
        Blockchain, economics::GenesisAllocations, transaction::derive_address,
    };
    use ed25519_dalek::SigningKey;

    pub(crate) fn sample_chain() -> Blockchain {
        let allocations = GenesisAllocations {
            founder: derive_address(&SigningKey::from_bytes(&[11u8; 32]).verifying_key()),
            community: derive_address(&SigningKey::from_bytes(&[12u8; 32]).verifying_key()),
            games_rewards: derive_address(&SigningKey::from_bytes(&[13u8; 32]).verifying_key()),
            development: derive_address(&SigningKey::from_bytes(&[14u8; 32]).verifying_key()),
        };

        Blockchain::new_with_genesis(allocations).expect("Test genesis allocations must be valid")
    }
}
