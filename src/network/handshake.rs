use crate::blockchain::{Blockchain, chain::CHAIN_ID};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::message::{
    AuthInitMessage, AuthProofMessage, NETWORK_MAGIC, PROTOCOL_VERSION, VersionMessage,
};

#[derive(Clone)]
pub struct HandshakeConfig {
    pub node_id: [u8; 32],
    signing_key: Option<Arc<SigningKey>>,
}

impl std::fmt::Debug for HandshakeConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HandshakeConfig")
            .field("node_id", &self.node_id)
            .field("authenticated", &self.signing_key.is_some())
            .finish()
    }
}

impl HandshakeConfig {
    pub fn new(node_id: [u8; 32]) -> Self {
        Self {
            node_id,
            signing_key: None,
        }
    }

    pub fn new_authenticated(signing_key: SigningKey) -> Self {
        use sha2::Digest;

        let mut hasher = sha2::Sha256::new();
        hasher.update(b"SOLZIN-NODE-ID-V1");
        hasher.update(signing_key.verifying_key().as_bytes());
        let node_id = hasher.finalize().into();

        Self {
            node_id,
            signing_key: Some(Arc::new(signing_key)),
        }
    }

    pub fn is_authenticated(&self) -> bool {
        self.signing_key.is_some()
    }

    pub(crate) fn signing_key(&self) -> Option<&SigningKey> {
        self.signing_key.as_deref()
    }

    pub fn local_version(&self, blockchain: &Blockchain) -> Result<VersionMessage, String> {
        let best_block = blockchain
            .blocks
            .last()
            .ok_or_else(|| String::from("Blockchain cannot be empty"))?;

        Ok(VersionMessage {
            protocol_version: PROTOCOL_VERSION,
            chain_id: CHAIN_ID,
            node_id: self.node_id,
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| error.to_string())?
                .as_secs(),
            best_height: best_block.index,
            best_hash: best_block.calculate_hash_bytes(),
        })
    }
}

pub fn create_auth_init(config: &HandshakeConfig) -> Result<AuthInitMessage, String> {
    let signing_key = config
        .signing_key()
        .ok_or_else(|| String::from("Authenticated handshake requires a signing key"))?;

    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|error| error.to_string())?;

    Ok(AuthInitMessage {
        public_key: signing_key.verifying_key().to_bytes(),
        nonce,
    })
}

pub fn build_auth_transcript(
    local_version: &VersionMessage,
    remote_version: &VersionMessage,
    local_auth: &AuthInitMessage,
    remote_auth: &AuthInitMessage,
) -> Result<Vec<u8>, String> {
    fn derive_node_id(public_key: &[u8; 32]) -> [u8; 32] {
        use sha2::Digest;

        let mut hasher = sha2::Sha256::new();
        hasher.update(b"SOLZIN-NODE-ID-V1");
        hasher.update(public_key);
        hasher.finalize().into()
    }

    if derive_node_id(&local_auth.public_key) != local_version.node_id
        || derive_node_id(&remote_auth.public_key) != remote_version.node_id
    {
        return Err(String::from(
            "Authentication public key does not match node ID",
        ));
    }

    if local_version.protocol_version != remote_version.protocol_version
        || local_version.chain_id != remote_version.chain_id
    {
        return Err(String::from("Cannot authenticate incompatible peers"));
    }

    let mut parties = [(local_version, local_auth), (remote_version, remote_auth)];
    parties.sort_by_key(|(version, _)| version.node_id);

    let mut transcript = Vec::with_capacity(256);
    transcript.extend_from_slice(b"SOLZIN-P2P-AUTH-V1");
    transcript.extend_from_slice(&NETWORK_MAGIC);
    transcript.extend_from_slice(&local_version.protocol_version.to_be_bytes());
    transcript.extend_from_slice(&local_version.chain_id.to_be_bytes());

    for (version, auth) in parties {
        transcript.extend_from_slice(&version.node_id);
        transcript.extend_from_slice(&auth.public_key);
        transcript.extend_from_slice(&auth.nonce);
        transcript.extend_from_slice(&version.timestamp.to_be_bytes());
        transcript.extend_from_slice(&version.best_height.to_be_bytes());
        transcript.extend_from_slice(&version.best_hash);
    }

    Ok(transcript)
}

pub fn sign_auth_transcript(
    config: &HandshakeConfig,
    transcript: &[u8],
) -> Result<AuthProofMessage, String> {
    let signing_key = config
        .signing_key()
        .ok_or_else(|| String::from("Authenticated handshake requires a signing key"))?;

    let signature = signing_key.sign(transcript);

    Ok(AuthProofMessage {
        signature: signature.to_bytes(),
    })
}

pub fn verify_auth_proof(
    remote_version: &VersionMessage,
    remote_auth: &AuthInitMessage,
    transcript: &[u8],
    proof: &AuthProofMessage,
) -> Result<(), String> {
    use sha2::Digest;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"SOLZIN-NODE-ID-V1");
    hasher.update(remote_auth.public_key);
    let expected_node_id: [u8; 32] = hasher.finalize().into();

    if expected_node_id != remote_version.node_id {
        return Err(String::from("Remote public key does not match node ID"));
    }

    let verifying_key = VerifyingKey::from_bytes(&remote_auth.public_key)
        .map_err(|error| format!("Invalid remote public key: {error}"))?;

    let signature = Signature::from_bytes(&proof.signature);

    verifying_key
        .verify_strict(transcript, &signature)
        .map_err(|_| String::from("Remote authentication signature is invalid"))
}

pub fn validate_remote_version(
    local: &VersionMessage,
    remote: &VersionMessage,
) -> Result<(), String> {
    if remote.protocol_version != local.protocol_version {
        return Err(String::from("Incompatible protocol version"));
    }

    if remote.chain_id != local.chain_id {
        return Err(String::from("Peer belongs to a different chain"));
    }

    if local.node_id == [0; 32] || remote.node_id == [0; 32] {
        return Err(String::from("Node ID cannot be zero"));
    }

    if remote.node_id == local.node_id {
        return Err(String::from("Cannot connect to the same node"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_version(node_id: [u8; 32]) -> VersionMessage {
        VersionMessage {
            protocol_version: PROTOCOL_VERSION,
            chain_id: CHAIN_ID,
            node_id,
            timestamp: 1_700_000_000,
            best_height: 0,
            best_hash: [0; 32],
        }
    }

    #[test]
    fn authenticated_config_derives_node_id_from_public_key() {
        use sha2::Digest;

        let key = SigningKey::from_bytes(&[31u8; 32]);
        let public_key = key.verifying_key().to_bytes();

        let mut hasher = sha2::Sha256::new();
        hasher.update(b"SOLZIN-NODE-ID-V1");
        hasher.update(public_key);
        let expected_id: [u8; 32] = hasher.finalize().into();

        let config = HandshakeConfig::new_authenticated(key);

        assert!(config.is_authenticated());
        assert_eq!(config.node_id, expected_id);
        assert!(config.signing_key().is_some());
    }

    #[test]
    fn legacy_config_remains_unauthenticated() {
        let config = HandshakeConfig::new([7u8; 32]);

        assert!(!config.is_authenticated());
        assert!(config.signing_key().is_none());
    }

    #[test]
    fn authenticated_transcript_is_identical_on_both_sides() {
        let local_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[41u8; 32]));
        let remote_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[42u8; 32]));

        let local_version = sample_version(local_config.node_id);
        let remote_version = sample_version(remote_config.node_id);
        let local_auth = create_auth_init(&local_config).unwrap();
        let remote_auth = create_auth_init(&remote_config).unwrap();

        let local_transcript =
            build_auth_transcript(&local_version, &remote_version, &local_auth, &remote_auth)
                .unwrap();

        let remote_transcript =
            build_auth_transcript(&remote_version, &local_version, &remote_auth, &local_auth)
                .unwrap();

        assert_eq!(local_transcript, remote_transcript);
    }

    #[test]
    fn authenticated_init_uses_fresh_nonces() {
        let config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[43u8; 32]));

        let first = create_auth_init(&config).unwrap();
        let second = create_auth_init(&config).unwrap();

        assert_eq!(first.public_key, second.public_key);
        assert_ne!(first.nonce, second.nonce);
    }

    #[test]
    fn verifies_valid_authentication_signature() {
        let local_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[44u8; 32]));
        let remote_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[45u8; 32]));

        let local_version = sample_version(local_config.node_id);
        let remote_version = sample_version(remote_config.node_id);
        let local_auth = create_auth_init(&local_config).unwrap();
        let remote_auth = create_auth_init(&remote_config).unwrap();

        let transcript =
            build_auth_transcript(&local_version, &remote_version, &local_auth, &remote_auth)
                .unwrap();

        let proof = sign_auth_transcript(&remote_config, &transcript).unwrap();

        assert_eq!(
            verify_auth_proof(&remote_version, &remote_auth, &transcript, &proof),
            Ok(())
        );
    }

    #[test]
    fn rejects_modified_authentication_signature() {
        let local_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[46u8; 32]));
        let remote_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[47u8; 32]));

        let local_version = sample_version(local_config.node_id);
        let remote_version = sample_version(remote_config.node_id);
        let local_auth = create_auth_init(&local_config).unwrap();
        let remote_auth = create_auth_init(&remote_config).unwrap();

        let transcript =
            build_auth_transcript(&local_version, &remote_version, &local_auth, &remote_auth)
                .unwrap();

        let mut proof = sign_auth_transcript(&remote_config, &transcript).unwrap();
        proof.signature[0] ^= 1;

        assert!(verify_auth_proof(&remote_version, &remote_auth, &transcript, &proof).is_err());
    }

    #[test]
    fn rejects_authentication_public_key_mismatched_with_node_id() {
        let local_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[48u8; 32]));
        let remote_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[49u8; 32]));

        let local_version = sample_version(local_config.node_id);
        let remote_version = sample_version(remote_config.node_id);
        let local_auth = create_auth_init(&local_config).unwrap();
        let mut remote_auth = create_auth_init(&remote_config).unwrap();
        remote_auth.public_key[0] ^= 1;

        assert!(
            build_auth_transcript(&local_version, &remote_version, &local_auth, &remote_auth,)
                .is_err()
        );
    }

    #[test]
    fn builds_local_version_from_blockchain() {
        let blockchain = crate::test_support::sample_chain();
        let config = HandshakeConfig::new([1; 32]);

        let version = config.local_version(&blockchain).unwrap();

        assert_eq!(version.protocol_version, PROTOCOL_VERSION);
        assert_eq!(version.chain_id, CHAIN_ID);
        assert_eq!(version.node_id, [1; 32]);
        assert_eq!(version.best_height, 0);
        assert_eq!(
            version.best_hash,
            blockchain.blocks.last().unwrap().calculate_hash_bytes()
        );
    }

    #[test]
    fn rejects_different_protocol_version() {
        let local = sample_version([1; 32]);
        let mut remote = sample_version([2; 32]);
        remote.protocol_version += 1;

        assert!(validate_remote_version(&local, &remote).is_err());
    }

    #[test]
    fn rejects_different_chain_id() {
        let local = sample_version([1; 32]);
        let mut remote = sample_version([2; 32]);
        remote.chain_id += 1;

        assert!(validate_remote_version(&local, &remote).is_err());
    }

    #[test]
    fn rejects_same_node_id() {
        let local = sample_version([1; 32]);
        let remote = sample_version([1; 32]);

        assert!(validate_remote_version(&local, &remote).is_err());
    }

    #[test]
    fn accepts_compatible_remote_version() {
        let local = sample_version([1; 32]);
        let remote = sample_version([2; 32]);

        assert_eq!(validate_remote_version(&local, &remote), Ok(()));
    }
}

#[cfg(test)]
mod zero_node_id_tests {
    use super::*;

    #[test]
    fn rejects_zero_remote_node_id() {
        let local = VersionMessage {
            protocol_version: PROTOCOL_VERSION,
            chain_id: CHAIN_ID,
            node_id: [1; 32],
            timestamp: 1_700_000_000,
            best_height: 0,
            best_hash: [0; 32],
        };

        let remote = VersionMessage {
            node_id: [0; 32],
            ..local.clone()
        };

        assert!(validate_remote_version(&local, &remote).is_err());
    }
}

pub fn validate_remote_chain_tip(
    blockchain: &Blockchain,
    remote: &VersionMessage,
) -> Result<(), String> {
    if !blockchain.is_valid() {
        return Err(String::from("Local blockchain is invalid"));
    }

    let local_height = blockchain.blocks.len() - 1;

    if remote.best_height > local_height as u64 {
        return Ok(());
    }

    let height = usize::try_from(remote.best_height)
        .map_err(|_| String::from("Remote height is too large"))?;

    let local_block = blockchain
        .blocks
        .get(height)
        .ok_or_else(|| String::from("Remote block height not found locally"))?;

    if local_block.calculate_hash_bytes() != remote.best_hash {
        return Err(String::from("Peer has a different blockchain history"));
    }

    Ok(())
}

#[cfg(test)]
mod chain_tip_tests {
    use super::*;

    #[test]
    fn accepts_matching_genesis_tip() {
        let blockchain = crate::test_support::sample_chain();
        let remote = HandshakeConfig::new([2; 32])
            .local_version(&blockchain)
            .unwrap();

        assert_eq!(validate_remote_chain_tip(&blockchain, &remote), Ok(()));
    }
}

#[test]
fn rejects_mismatched_genesis_hash() {
    let blockchain = crate::test_support::sample_chain();
    let mut remote = HandshakeConfig::new([2; 32])
        .local_version(&blockchain)
        .unwrap();

    remote.best_hash = [9; 32];

    assert!(validate_remote_chain_tip(&blockchain, &remote).is_err());
}

#[test]
fn accepts_peer_with_higher_height_for_sync() {
    let blockchain = crate::test_support::sample_chain();
    let mut remote = HandshakeConfig::new([2; 32])
        .local_version(&blockchain)
        .unwrap();

    remote.best_height = 10;
    remote.best_hash = [9; 32];

    assert_eq!(validate_remote_chain_tip(&blockchain, &remote), Ok(()));
}

#[cfg(test)]
mod invalid_local_chain_tests {
    use super::*;

    #[test]
    fn rejects_invalid_local_blockchain() {
        let mut blockchain = crate::test_support::sample_chain();
        blockchain.blocks.clear();

        let remote = HandshakeConfig::new([2; 32])
            .local_version(&crate::test_support::sample_chain())
            .unwrap();

        assert!(validate_remote_chain_tip(&blockchain, &remote).is_err());
    }
}

pub fn validate_handshake(
    blockchain: &Blockchain,
    local: &VersionMessage,
    remote: &VersionMessage,
) -> Result<(), String> {
    validate_remote_version(local, remote)?;
    validate_remote_chain_tip(blockchain, remote)?;
    Ok(())
}

#[cfg(test)]
mod full_handshake_tests {
    use super::*;

    #[test]
    fn accepts_valid_handshake() {
        let blockchain = crate::test_support::sample_chain();

        let local = HandshakeConfig::new([1; 32])
            .local_version(&blockchain)
            .unwrap();

        let remote = HandshakeConfig::new([2; 32])
            .local_version(&blockchain)
            .unwrap();

        assert_eq!(validate_handshake(&blockchain, &local, &remote), Ok(()));
    }
}

#[test]
fn rejects_handshake_with_wrong_chain_tip() {
    let blockchain = crate::test_support::sample_chain();

    let local = HandshakeConfig::new([1; 32])
        .local_version(&blockchain)
        .unwrap();

    let mut remote = HandshakeConfig::new([2; 32])
        .local_version(&blockchain)
        .unwrap();

    remote.best_hash = [9; 32];

    assert!(validate_handshake(&blockchain, &local, &remote).is_err());
}
