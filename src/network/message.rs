use std::io::{self, Read};
pub const MESSAGE_VERSION: u8 = 1;
pub const MESSAGE_PING: u8 = 2;
pub const MESSAGE_PONG: u8 = 3;
pub const MESSAGE_GET_HEADERS: u8 = 4;
pub const MESSAGE_HEADERS: u8 = 5;
pub const MESSAGE_GET_BLOCKS: u8 = 6;
pub const MESSAGE_BLOCKS: u8 = 7;
pub const MESSAGE_TRANSACTION: u8 = 8;
pub const MESSAGE_GET_PEERS: u8 = 9;
pub const MESSAGE_PEERS: u8 = 10;
pub const MESSAGE_ANNOUNCE_BLOCK: u8 = 11;
pub const MESSAGE_AUTH_INIT: u8 = 12;
pub const MESSAGE_AUTH_PROOF: u8 = 13;
pub const PROTOCOL_VERSION: u32 = 3;
pub const NETWORK_MAGIC: [u8; 4] = *b"SZV3";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionMessage {
    pub protocol_version: u32,
    pub chain_id: u32,
    pub node_id: [u8; 32],
    pub timestamp: u64,
    pub best_height: u64,
    pub best_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingMessage {
    pub nonce: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PongMessage {
    pub nonce: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnounceBlockMessage {
    pub height: u64,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthInitMessage {
    pub public_key: [u8; 32],
    pub nonce: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthProofMessage {
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkMessage {
    Version(VersionMessage),
    Ping(PingMessage),
    Pong(PongMessage),
    GetHeaders(GetHeadersMessage),
    Headers(HeadersMessage),
    GetBlocks(GetBlocksMessage),
    Blocks(BlocksMessage),
    Transaction(TransactionMessage),
    GetPeers(GetPeersMessage),
    Peers(PeersMessage),
    AnnounceBlock(AnnounceBlockMessage),
    AuthInit(AuthInitMessage),
    AuthProof(AuthProofMessage),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetHeadersMessage {
    pub locator_hashes: Vec<[u8; 32]>,
    pub stop_hash: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeaderMessage {
    pub index: u64,
    pub timestamp: u64,
    pub previous_hash: [u8; 32],
    pub nonce: u64,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadersMessage {
    pub headers: Vec<BlockHeaderMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetBlocksMessage {
    pub block_hashes: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocksMessage {
    pub blocks: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionMessage {
    pub transaction: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetPeersMessage;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersMessage {
    pub addresses: Vec<String>,
}
pub const MAX_MESSAGE_SIZE: usize = 2 * 1024 * 1024;
pub const MAX_BLOCK_SIZE: usize = MAX_MESSAGE_SIZE - 8;
pub const MAX_HEADERS_PER_MESSAGE: usize = 2_000;
pub const MAX_BLOCKS_PER_MESSAGE: usize = 128;
pub const MAX_LOCATOR_HASHES: usize = 101;
pub const MAX_PEERS_PER_MESSAGE: usize = 1000;
pub const MAX_PEER_ADDRESS_LENGTH: usize = 256;
pub const FRAME_HEADER_SIZE: usize = 13;

impl NetworkMessage {
    pub fn validate_limits(&self) -> Result<(), String> {
        match self {
            Self::GetHeaders(message) => {
                if message.locator_hashes.len() > MAX_LOCATOR_HASHES {
                    return Err("too many locator hashes".into());
                }
            }
            Self::Headers(message) => {
                if message.headers.len() > MAX_HEADERS_PER_MESSAGE {
                    return Err("too many block headers".into());
                }
            }
            Self::GetBlocks(message) => {
                if message.block_hashes.len() > MAX_BLOCKS_PER_MESSAGE {
                    return Err("too many requested blocks".into());
                }
            }
            Self::Blocks(message) => {
                let total_size = message.blocks.iter().try_fold(4usize, |total, block| {
                    total.checked_add(4)?.checked_add(block.len())
                });

                if message.blocks.len() > MAX_BLOCKS_PER_MESSAGE
                    || message
                        .blocks
                        .iter()
                        .any(|block| block.len() > MAX_BLOCK_SIZE)
                    || total_size.is_none_or(|size| size > MAX_MESSAGE_SIZE)
                {
                    return Err("block message exceeds limits".into());
                }
            }
            Self::GetPeers(_) => {}
            Self::Peers(message) => {
                if message.addresses.len() > MAX_PEERS_PER_MESSAGE {
                    return Err("too many peer addresses".into());
                }
                if message
                    .addresses
                    .iter()
                    .any(|address| address.is_empty() || address.len() > MAX_PEER_ADDRESS_LENGTH)
                {
                    return Err("invalid peer address length".into());
                }
            }
            Self::Transaction(message) => {
                if message.transaction.len() > MAX_MESSAGE_SIZE {
                    return Err("transaction exceeds message limit".into());
                }
            }
            Self::Version(_)
            | Self::Ping(_)
            | Self::Pong(_)
            | Self::AnnounceBlock(_)
            | Self::AuthInit(_)
            | Self::AuthProof(_) => {}
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_transaction() {
        let message = NetworkMessage::Transaction(TransactionMessage {
            transaction: vec![0; MAX_MESSAGE_SIZE + 1],
        });

        assert!(message.validate_limits().is_err());
    }
}

#[cfg(test)]
mod block_limit_tests {
    use super::*;

    #[test]
    fn rejects_blocks_exceeding_total_size_limit() {
        let message = NetworkMessage::Blocks(BlocksMessage {
            blocks: vec![
                vec![0; MAX_MESSAGE_SIZE / 2 + 1],
                vec![0; MAX_MESSAGE_SIZE / 2 + 1],
            ],
        });

        assert!(message.validate_limits().is_err());
    }

    #[test]
    fn rejects_blocks_when_length_prefixes_exceed_size_limit() {
        let message = NetworkMessage::Blocks(BlocksMessage {
            blocks: vec![vec![0; MAX_MESSAGE_SIZE - 4]],
        });

        assert!(message.validate_limits().is_err());
    }
}

#[cfg(test)]
mod block_deserialization_limit_tests {
    use super::*;

    #[test]
    fn rejects_oversized_block_before_reading_block_data() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&((MAX_BLOCK_SIZE as u32) + 1).to_be_bytes());

        let result = NetworkMessage::deserialize_payload(MessageType::Blocks, &payload);

        assert_eq!(result.unwrap_err(), "block exceeds size limit");
    }
}

#[cfg(test)]
mod block_count_tests {
    use super::*;

    #[test]
    fn rejects_too_many_blocks() {
        let message = NetworkMessage::Blocks(BlocksMessage {
            blocks: vec![Vec::new(); MAX_BLOCKS_PER_MESSAGE + 1],
        });

        assert!(message.validate_limits().is_err());
    }
}

#[cfg(test)]
mod get_blocks_limit_tests {
    use super::*;

    #[test]
    fn rejects_too_many_requested_blocks() {
        let message = NetworkMessage::GetBlocks(GetBlocksMessage {
            block_hashes: vec![[0; 32]; MAX_BLOCKS_PER_MESSAGE + 1],
        });

        assert!(message.validate_limits().is_err());
    }
}

#[cfg(test)]
mod locator_limit_tests {
    use super::*;

    #[test]
    fn rejects_too_many_locator_hashes() {
        let message = NetworkMessage::GetHeaders(GetHeadersMessage {
            locator_hashes: vec![[0; 32]; MAX_LOCATOR_HASHES + 1],
            stop_hash: None,
        });

        assert!(message.validate_limits().is_err());
    }
}

#[cfg(test)]
mod headers_limit_tests {
    use super::*;

    #[test]
    fn rejects_too_many_headers() {
        let message = NetworkMessage::Headers(HeadersMessage {
            headers: vec![
                BlockHeaderMessage {
                    index: 0,
                    timestamp: 0,
                    previous_hash: [0; 32],
                    nonce: 0,
                    hash: [0; 32],
                };
                MAX_HEADERS_PER_MESSAGE + 1
            ],
        });

        assert!(message.validate_limits().is_err());
    }
}

#[cfg(test)]
mod peer_limit_tests {
    use super::*;

    #[test]
    fn rejects_too_many_peer_addresses() {
        let message = NetworkMessage::Peers(PeersMessage {
            addresses: vec!["127.0.0.1:8333".into(); MAX_PEERS_PER_MESSAGE + 1],
        });

        assert!(message.validate_limits().is_err());
    }

    #[test]
    fn rejects_oversized_peer_address() {
        let message = NetworkMessage::Peers(PeersMessage {
            addresses: vec!["a".repeat(MAX_PEER_ADDRESS_LENGTH + 1)],
        });

        assert!(message.validate_limits().is_err());
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    #[test]
    fn accepts_messages_at_configured_limits() {
        let blocks = NetworkMessage::Blocks(BlocksMessage {
            blocks: vec![Vec::new(); MAX_BLOCKS_PER_MESSAGE],
        });
        let headers = NetworkMessage::Headers(HeadersMessage {
            headers: vec![
                BlockHeaderMessage {
                    index: 0,
                    timestamp: 0,
                    previous_hash: [0; 32],
                    nonce: 0,
                    hash: [0; 32],
                };
                MAX_HEADERS_PER_MESSAGE
            ],
        });
        let locator = NetworkMessage::GetHeaders(GetHeadersMessage {
            locator_hashes: vec![[0; 32]; MAX_LOCATOR_HASHES],
            stop_hash: None,
        });
        let transaction = NetworkMessage::Transaction(TransactionMessage {
            transaction: vec![0; MAX_MESSAGE_SIZE],
        });

        assert!(blocks.validate_limits().is_ok());
        assert!(headers.validate_limits().is_ok());
        assert!(locator.validate_limits().is_ok());
        assert!(transaction.validate_limits().is_ok());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub message_type: u8,
    pub payload_length: u32,
}

impl FrameHeader {
    pub fn encode(&self) -> Result<[u8; FRAME_HEADER_SIZE], String> {
        if self.payload_length as usize > MAX_MESSAGE_SIZE {
            return Err("frame payload exceeds message limit".into());
        }

        let mut bytes = [0u8; FRAME_HEADER_SIZE];
        bytes[0..4].copy_from_slice(&NETWORK_MAGIC);
        bytes[4..8].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        bytes[8] = self.message_type;
        bytes[9..13].copy_from_slice(&self.payload_length.to_be_bytes());

        Ok(bytes)
    }
}

impl FrameHeader {
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != FRAME_HEADER_SIZE {
            return Err("invalid frame header length".into());
        }

        if bytes[0..4] != NETWORK_MAGIC {
            return Err("invalid network magic".into());
        }

        let version = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
        if version != PROTOCOL_VERSION {
            return Err("unsupported protocol version".into());
        }

        MessageType::from_code(bytes[8])?;
        let payload_length = u32::from_be_bytes(bytes[9..13].try_into().unwrap());

        if payload_length as usize > MAX_MESSAGE_SIZE {
            return Err("frame payload exceeds message limit".into());
        }

        Ok(Self {
            message_type: bytes[8],
            payload_length,
        })
    }
}

#[cfg(test)]
mod frame_header_tests {
    use super::*;

    #[test]
    fn frame_header_encode_decode_roundtrip() {
        let original = FrameHeader {
            message_type: 1,
            payload_length: 1024,
        };

        let encoded = original.encode().unwrap();
        let decoded = FrameHeader::decode(&encoded).unwrap();

        assert_eq!(decoded, original);
    }

    #[test]
    fn rejects_invalid_network_magic() {
        let original = FrameHeader {
            message_type: 1,
            payload_length: 0,
        };
        let mut encoded = original.encode().unwrap();
        encoded[0] ^= 0xff;
        assert!(FrameHeader::decode(&encoded).is_err());
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let original = FrameHeader {
            message_type: 1,
            payload_length: 0,
        };
        let mut encoded = original.encode().unwrap();
        encoded[4..8].copy_from_slice(&(PROTOCOL_VERSION + 1).to_be_bytes());
        assert!(FrameHeader::decode(&encoded).is_err());
    }

    #[test]
    fn rejects_oversized_frame_payload() {
        let original = FrameHeader {
            message_type: 1,
            payload_length: 0,
        };
        let mut encoded = original.encode().unwrap();
        encoded[9..13].copy_from_slice(&((MAX_MESSAGE_SIZE as u32) + 1).to_be_bytes());
        assert!(FrameHeader::decode(&encoded).is_err());
    }

    #[test]
    fn rejects_incomplete_frame_header() {
        assert!(FrameHeader::decode(&[0; FRAME_HEADER_SIZE - 1]).is_err());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Version,
    Ping,
    Pong,
    GetHeaders,
    Headers,
    GetBlocks,
    Blocks,
    Transaction,
    GetPeers,
    Peers,
    AnnounceBlock,
    AuthInit,
    AuthProof,
}

impl MessageType {
    pub fn code(self) -> u8 {
        match self {
            Self::Version => MESSAGE_VERSION,
            Self::Ping => MESSAGE_PING,
            Self::Pong => MESSAGE_PONG,
            Self::GetHeaders => MESSAGE_GET_HEADERS,
            Self::Headers => MESSAGE_HEADERS,
            Self::GetBlocks => MESSAGE_GET_BLOCKS,
            Self::Blocks => MESSAGE_BLOCKS,
            Self::Transaction => MESSAGE_TRANSACTION,
            Self::GetPeers => MESSAGE_GET_PEERS,
            Self::Peers => MESSAGE_PEERS,
            Self::AnnounceBlock => MESSAGE_ANNOUNCE_BLOCK,
            Self::AuthInit => MESSAGE_AUTH_INIT,
            Self::AuthProof => MESSAGE_AUTH_PROOF,
        }
    }

    pub fn from_code(code: u8) -> Result<Self, String> {
        match code {
            MESSAGE_VERSION => Ok(Self::Version),
            MESSAGE_PING => Ok(Self::Ping),
            MESSAGE_PONG => Ok(Self::Pong),
            MESSAGE_GET_HEADERS => Ok(Self::GetHeaders),
            MESSAGE_HEADERS => Ok(Self::Headers),
            MESSAGE_GET_BLOCKS => Ok(Self::GetBlocks),
            MESSAGE_BLOCKS => Ok(Self::Blocks),
            MESSAGE_TRANSACTION => Ok(Self::Transaction),
            MESSAGE_GET_PEERS => Ok(Self::GetPeers),
            MESSAGE_PEERS => Ok(Self::Peers),
            MESSAGE_ANNOUNCE_BLOCK => Ok(Self::AnnounceBlock),
            MESSAGE_AUTH_INIT => Ok(Self::AuthInit),
            MESSAGE_AUTH_PROOF => Ok(Self::AuthProof),
            _ => Err("unknown message type".into()),
        }
    }
}

#[cfg(test)]
mod message_type_tests {
    use super::*;

    #[test]
    fn message_types_round_trip() {
        let types = [
            MessageType::Version,
            MessageType::Ping,
            MessageType::Pong,
            MessageType::GetHeaders,
            MessageType::Headers,
            MessageType::GetBlocks,
            MessageType::Blocks,
            MessageType::Transaction,
            MessageType::GetPeers,
            MessageType::Peers,
            MessageType::AnnounceBlock,
            MessageType::AuthInit,
            MessageType::AuthProof,
        ];

        for message_type in types {
            let code = message_type.code();
            assert_eq!(MessageType::from_code(code).unwrap(), message_type);
        }
    }

    #[test]
    fn rejects_unknown_message_type() {
        assert!(MessageType::from_code(0).is_err());
        assert!(MessageType::from_code(255).is_err());
    }
}

#[cfg(test)]
mod frame_header_type_tests {
    use super::*;

    #[test]
    fn rejects_unknown_frame_message_type() {
        let mut encoded = FrameHeader {
            message_type: MESSAGE_PING,
            payload_length: 0,
        }
        .encode()
        .unwrap();

        encoded[8] = 255;

        assert!(FrameHeader::decode(&encoded).is_err());
    }
}

impl NetworkMessage {
    pub fn message_type(&self) -> MessageType {
        match self {
            Self::Version(_) => MessageType::Version,
            Self::Ping(_) => MessageType::Ping,
            Self::Pong(_) => MessageType::Pong,
            Self::GetHeaders(_) => MessageType::GetHeaders,
            Self::Headers(_) => MessageType::Headers,
            Self::GetBlocks(_) => MessageType::GetBlocks,
            Self::Blocks(_) => MessageType::Blocks,
            Self::Transaction(_) => MessageType::Transaction,
            Self::GetPeers(_) => MessageType::GetPeers,
            Self::Peers(_) => MessageType::Peers,
            Self::AnnounceBlock(_) => MessageType::AnnounceBlock,
            Self::AuthInit(_) => MessageType::AuthInit,
            Self::AuthProof(_) => MessageType::AuthProof,
        }
    }
}

#[cfg(test)]
mod network_message_type_tests {
    use super::*;

    #[test]
    fn network_messages_return_correct_types() {
        let messages = [
            (
                NetworkMessage::Version(VersionMessage {
                    protocol_version: 1,
                    chain_id: crate::blockchain::chain::CHAIN_ID,
                    node_id: [0; 32],
                    timestamp: 1700000000,
                    best_height: 0,
                    best_hash: [0; 32],
                }),
                MessageType::Version,
            ),
            (
                NetworkMessage::Ping(PingMessage { nonce: 1 }),
                MessageType::Ping,
            ),
            (
                NetworkMessage::Pong(PongMessage { nonce: 1 }),
                MessageType::Pong,
            ),
            (
                NetworkMessage::GetHeaders(GetHeadersMessage {
                    locator_hashes: vec![],
                    stop_hash: None,
                }),
                MessageType::GetHeaders,
            ),
            (
                NetworkMessage::Headers(HeadersMessage { headers: vec![] }),
                MessageType::Headers,
            ),
            (
                NetworkMessage::GetBlocks(GetBlocksMessage {
                    block_hashes: vec![],
                }),
                MessageType::GetBlocks,
            ),
            (
                NetworkMessage::Blocks(BlocksMessage { blocks: vec![] }),
                MessageType::Blocks,
            ),
            (
                NetworkMessage::Transaction(TransactionMessage {
                    transaction: vec![],
                }),
                MessageType::Transaction,
            ),
        ];

        for (message, expected_type) in messages {
            assert_eq!(message.message_type(), expected_type);
        }
    }
}

impl FrameHeader {
    pub fn for_message(message: &NetworkMessage, payload_length: usize) -> Result<Self, String> {
        message.validate_limits()?;

        let payload_length =
            u32::try_from(payload_length).map_err(|_| "payload length exceeds u32".to_string())?;

        let header = Self {
            message_type: message.message_type().code(),
            payload_length,
        };

        header.encode()?;
        Ok(header)
    }
}

#[cfg(test)]
mod frame_header_message_tests {
    use super::*;

    #[test]
    fn frame_header_uses_correct_message_type() {
        let message = NetworkMessage::Ping(PingMessage { nonce: 42 });
        let header = FrameHeader::for_message(&message, 8).unwrap();

        assert_eq!(header.message_type, MESSAGE_PING);
        assert_eq!(header.payload_length, 8);
    }
}

#[cfg(test)]
mod frame_header_payload_limit_tests {
    use super::*;

    #[test]
    fn rejects_oversized_payload_length() {
        let message = NetworkMessage::Ping(PingMessage { nonce: 42 });

        let result = FrameHeader::for_message(&message, MAX_MESSAGE_SIZE + 1);

        assert!(result.is_err());
    }
}

fn write_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn write_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn write_bytes(output: &mut Vec<u8>, value: &[u8]) -> Result<(), String> {
    let length = u32::try_from(value.len()).map_err(|_| "byte data is too large".to_string())?;

    write_u32(output, length);
    output.extend_from_slice(value);
    Ok(())
}

fn write_u8(output: &mut Vec<u8>, value: u8) {
    output.push(value);
}

fn write_hash32(output: &mut Vec<u8>, hash: &[u8; 32]) {
    output.extend_from_slice(hash);
}

impl NetworkMessage {
    pub fn serialize_payload(&self) -> Result<Vec<u8>, String> {
        self.validate_limits()?;

        let mut output = Vec::new();

        match self {
            Self::Version(message) => {
                write_u32(&mut output, message.protocol_version);
                write_u32(&mut output, message.chain_id);
                write_hash32(&mut output, &message.node_id);
                write_u64(&mut output, message.timestamp);
                write_u64(&mut output, message.best_height);
                write_hash32(&mut output, &message.best_hash);
            }
            Self::Ping(message) => {
                write_u64(&mut output, message.nonce);
            }
            Self::Pong(message) => {
                write_u64(&mut output, message.nonce);
            }
            Self::GetHeaders(message) => {
                write_u32(&mut output, message.locator_hashes.len() as u32);

                for hash in &message.locator_hashes {
                    write_hash32(&mut output, hash);
                }

                match &message.stop_hash {
                    Some(hash) => {
                        write_u8(&mut output, 1);
                        write_hash32(&mut output, hash);
                    }
                    None => write_u8(&mut output, 0),
                }
            }
            Self::Headers(message) => {
                write_u32(&mut output, message.headers.len() as u32);

                for header in &message.headers {
                    write_u64(&mut output, header.index);
                    write_u64(&mut output, header.timestamp);
                    write_hash32(&mut output, &header.previous_hash);
                    write_u64(&mut output, header.nonce);
                    write_hash32(&mut output, &header.hash);
                }
            }
            Self::GetBlocks(message) => {
                write_u32(&mut output, message.block_hashes.len() as u32);

                for hash in &message.block_hashes {
                    write_hash32(&mut output, hash);
                }
            }
            Self::Blocks(message) => {
                write_u32(&mut output, message.blocks.len() as u32);

                for block in &message.blocks {
                    write_bytes(&mut output, block)?;
                }
            }
            Self::Transaction(message) => {
                write_bytes(&mut output, &message.transaction)?;
            }
            Self::GetPeers(_) => {}
            Self::AnnounceBlock(message) => {
                write_u64(&mut output, message.height);
                write_hash32(&mut output, &message.hash);
            }
            Self::AuthInit(message) => {
                write_hash32(&mut output, &message.public_key);
                write_hash32(&mut output, &message.nonce);
            }
            Self::AuthProof(message) => {
                output.extend_from_slice(&message.signature);
            }
            Self::Peers(message) => {
                write_u32(&mut output, message.addresses.len() as u32);

                for address in &message.addresses {
                    write_bytes(&mut output, address.as_bytes())?;
                }
            }
        }

        if output.len() > MAX_MESSAGE_SIZE {
            return Err("serialized payload exceeds message limit".into());
        }

        Ok(output)
    }
}

#[cfg(test)]
mod serialize_payload_tests {
    use super::*;

    #[test]
    fn ping_payload_uses_big_endian_nonce() {
        let message = NetworkMessage::Ping(PingMessage {
            nonce: 0x0102030405060708,
        });

        let payload = message.serialize_payload().unwrap();

        assert_eq!(payload, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }
}

#[cfg(test)]
mod version_payload_tests {
    use super::*;

    #[test]
    fn version_payload_has_expected_length_and_field_order() {
        let message = NetworkMessage::Version(VersionMessage {
            protocol_version: 1,
            chain_id: crate::blockchain::chain::CHAIN_ID,
            node_id: [3; 32],
            timestamp: 1700000003,
            best_height: 4,
            best_hash: [5; 32],
        });

        let payload = message.serialize_payload().unwrap();

        assert_eq!(payload.len(), 88);
        assert_eq!(&payload[0..4], &1u32.to_be_bytes());
        assert_eq!(&payload[4..8], &2u32.to_be_bytes());
        assert_eq!(&payload[8..40], &[3; 32]);
        assert_eq!(&payload[40..48], &1700000003u64.to_be_bytes());
        assert_eq!(&payload[48..56], &4u64.to_be_bytes());
        assert_eq!(&payload[56..88], &[5; 32]);
    }
}

#[cfg(test)]
mod get_headers_payload_tests {
    use super::*;

    #[test]
    fn empty_get_headers_payload_has_count_and_none_marker() {
        let message = NetworkMessage::GetHeaders(GetHeadersMessage {
            locator_hashes: Vec::new(),
            stop_hash: None,
        });

        let payload = message.serialize_payload().unwrap();

        assert_eq!(payload, vec![0, 0, 0, 0, 0]);
    }
}

#[cfg(test)]
mod get_headers_stop_hash_tests {
    use super::*;

    #[test]
    fn get_headers_payload_serializes_stop_hash() {
        let message = NetworkMessage::GetHeaders(GetHeadersMessage {
            locator_hashes: vec![[1; 32]],
            stop_hash: Some([2; 32]),
        });

        let payload = message.serialize_payload().unwrap();

        assert_eq!(payload.len(), 69);
        assert_eq!(&payload[0..4], &1u32.to_be_bytes());
        assert_eq!(&payload[4..36], &[1; 32]);
        assert_eq!(payload[36], 1);
        assert_eq!(&payload[37..69], &[2; 32]);
    }
}

#[cfg(test)]
mod headers_payload_tests {
    use super::*;

    #[test]
    fn headers_payload_serializes_header_fields_in_order() {
        let message = NetworkMessage::Headers(HeadersMessage {
            headers: vec![BlockHeaderMessage {
                index: 1,
                timestamp: 2,
                previous_hash: [3; 32],
                nonce: 4,
                hash: [5; 32],
            }],
        });

        let payload = message.serialize_payload().unwrap();

        assert_eq!(payload.len(), 92);
        assert_eq!(&payload[0..4], &1u32.to_be_bytes());
        assert_eq!(&payload[4..12], &1u64.to_be_bytes());
        assert_eq!(&payload[12..20], &2u64.to_be_bytes());
        assert_eq!(&payload[20..52], &[3; 32]);
        assert_eq!(&payload[52..60], &4u64.to_be_bytes());
        assert_eq!(&payload[60..92], &[5; 32]);
    }
}

#[cfg(test)]
mod get_blocks_payload_tests {
    use super::*;

    #[test]
    fn get_blocks_payload_serializes_hashes_in_order() {
        let message = NetworkMessage::GetBlocks(GetBlocksMessage {
            block_hashes: vec![[7; 32]],
        });

        let payload = message.serialize_payload().unwrap();

        assert_eq!(payload.len(), 36);
        assert_eq!(&payload[0..4], &1u32.to_be_bytes());
        assert_eq!(&payload[4..36], &[7; 32]);
    }
}

#[cfg(test)]
mod blocks_payload_tests {
    use super::*;

    #[test]
    fn blocks_payload_serializes_block_lengths_and_data() {
        let message = NetworkMessage::Blocks(BlocksMessage {
            blocks: vec![vec![1, 2], vec![3]],
        });

        let payload = message.serialize_payload().unwrap();

        assert_eq!(payload.len(), 15);
        assert_eq!(&payload[0..4], &2u32.to_be_bytes());
        assert_eq!(&payload[4..8], &2u32.to_be_bytes());
        assert_eq!(&payload[8..10], &[1, 2]);
        assert_eq!(&payload[10..14], &1u32.to_be_bytes());
        assert_eq!(&payload[14..15], &[3]);
    }
}

#[cfg(test)]
mod transaction_payload_tests {
    use super::*;

    #[test]
    fn transaction_payload_serializes_length_and_data() {
        let message = NetworkMessage::Transaction(TransactionMessage {
            transaction: vec![1, 2, 3],
        });

        let payload = message.serialize_payload().unwrap();

        assert_eq!(payload.len(), 7);
        assert_eq!(&payload[0..4], &3u32.to_be_bytes());
        assert_eq!(&payload[4..7], &[1, 2, 3]);
    }
}

#[cfg(test)]
mod pong_payload_tests {
    use super::*;

    #[test]
    fn pong_payload_uses_big_endian_nonce() {
        let message = NetworkMessage::Pong(PongMessage { nonce: 123456 });

        let payload = message.serialize_payload().unwrap();

        assert_eq!(payload.len(), 8);
        assert_eq!(&payload, &123456u64.to_be_bytes());
    }
}

struct PayloadReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> PayloadReader<'a> {
    fn new(data: &'a [u8]) -> Result<Self, String> {
        if data.len() > MAX_MESSAGE_SIZE {
            return Err("payload exceeds message limit".into());
        }

        Ok(Self { data, position: 0 })
    }

    fn read_exact(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .position
            .checked_add(length)
            .ok_or("payload length overflow")?;

        if end > self.data.len() {
            return Err("truncated payload".into());
        }

        let result = &self.data[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.read_exact(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(self.read_exact(8)?.try_into().unwrap()))
    }

    fn read_hash32(&mut self) -> Result<[u8; 32], String> {
        Ok(self.read_exact(32)?.try_into().unwrap())
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, String> {
        let length = self.read_u32()? as usize;
        if length > MAX_MESSAGE_SIZE {
            return Err("byte data exceeds message limit".into());
        }
        Ok(self.read_exact(length)?.to_vec())
    }

    fn read_limited_bytes(&mut self, maximum: usize, label: &str) -> Result<Vec<u8>, String> {
        let length = self.read_u32()? as usize;
        if length > maximum {
            return Err(format!("{} exceeds size limit", label));
        }
        Ok(self.read_exact(length)?.to_vec())
    }

    fn finish(self) -> Result<(), String> {
        if !self.is_finished() {
            return Err("trailing payload data".into());
        }
        Ok(())
    }

    fn is_finished(&self) -> bool {
        self.position == self.data.len()
    }
}

fn read_limited_count(
    reader: &mut PayloadReader<'_>,
    maximum: usize,
    label: &str,
) -> Result<usize, String> {
    let count = reader.read_u32()? as usize;

    if count > maximum {
        return Err(format!("too many {}", label));
    }

    Ok(count)
}

impl NetworkMessage {
    pub fn deserialize_payload(message_type: MessageType, payload: &[u8]) -> Result<Self, String> {
        let mut reader = PayloadReader::new(payload)?;

        let message = match message_type {
            MessageType::Version => Self::Version(VersionMessage {
                protocol_version: reader.read_u32()?,
                chain_id: reader.read_u32()?,
                node_id: reader.read_hash32()?,
                timestamp: reader.read_u64()?,
                best_height: reader.read_u64()?,
                best_hash: reader.read_hash32()?,
            }),
            MessageType::Ping => Self::Ping(PingMessage {
                nonce: reader.read_u64()?,
            }),
            MessageType::Pong => Self::Pong(PongMessage {
                nonce: reader.read_u64()?,
            }),
            MessageType::GetHeaders => {
                let count = read_limited_count(&mut reader, MAX_LOCATOR_HASHES, "locator hashes")?;
                let mut locator_hashes = Vec::with_capacity(count);

                for _ in 0..count {
                    locator_hashes.push(reader.read_hash32()?);
                }

                let stop_hash = match reader.read_u8()? {
                    0 => None,
                    1 => Some(reader.read_hash32()?),
                    _ => return Err("invalid stop hash marker".into()),
                };

                Self::GetHeaders(GetHeadersMessage {
                    locator_hashes,
                    stop_hash,
                })
            }
            MessageType::GetBlocks => {
                let count =
                    read_limited_count(&mut reader, MAX_BLOCKS_PER_MESSAGE, "requested blocks")?;
                let mut block_hashes = Vec::with_capacity(count);

                for _ in 0..count {
                    block_hashes.push(reader.read_hash32()?);
                }

                Self::GetBlocks(GetBlocksMessage { block_hashes })
            }
            MessageType::Headers => {
                let count =
                    read_limited_count(&mut reader, MAX_HEADERS_PER_MESSAGE, "block headers")?;
                let mut headers = Vec::with_capacity(count);

                for _ in 0..count {
                    headers.push(BlockHeaderMessage {
                        index: reader.read_u64()?,
                        timestamp: reader.read_u64()?,
                        previous_hash: reader.read_hash32()?,
                        nonce: reader.read_u64()?,
                        hash: reader.read_hash32()?,
                    });
                }

                Self::Headers(HeadersMessage { headers })
            }
            MessageType::Blocks => {
                let count = read_limited_count(&mut reader, MAX_BLOCKS_PER_MESSAGE, "blocks")?;
                let mut blocks = Vec::with_capacity(count);

                for _ in 0..count {
                    blocks.push(reader.read_limited_bytes(MAX_BLOCK_SIZE, "block")?);
                }

                Self::Blocks(BlocksMessage { blocks })
            }
            MessageType::Transaction => Self::Transaction(TransactionMessage {
                transaction: reader.read_bytes()?,
            }),
            MessageType::GetPeers => Self::GetPeers(GetPeersMessage),
            MessageType::AnnounceBlock => Self::AnnounceBlock(AnnounceBlockMessage {
                height: reader.read_u64()?,
                hash: reader.read_hash32()?,
            }),
            MessageType::AuthInit => Self::AuthInit(AuthInitMessage {
                public_key: reader.read_hash32()?,
                nonce: reader.read_hash32()?,
            }),
            MessageType::AuthProof => Self::AuthProof(AuthProofMessage {
                signature: reader.read_exact(64)?.try_into().unwrap(),
            }),
            MessageType::Peers => {
                let count =
                    read_limited_count(&mut reader, MAX_PEERS_PER_MESSAGE, "peer addresses")?;
                let mut addresses = Vec::with_capacity(count);

                for _ in 0..count {
                    let bytes = reader.read_bytes()?;

                    if bytes.is_empty() || bytes.len() > MAX_PEER_ADDRESS_LENGTH {
                        return Err("invalid peer address length".into());
                    }

                    let address = String::from_utf8(bytes)
                        .map_err(|_| "peer address is not valid UTF-8".to_string())?;

                    addresses.push(address);
                }

                Self::Peers(PeersMessage { addresses })
            }
        };

        reader.finish()?;
        message.validate_limits()?;
        Ok(message)
    }
}

#[cfg(test)]
mod deserialize_roundtrip_tests {
    use super::*;

    #[test]
    fn all_message_variants_round_trip() {
        let messages = vec![
            NetworkMessage::Version(VersionMessage {
                protocol_version: 1,
                chain_id: crate::blockchain::chain::CHAIN_ID,
                node_id: [1; 32],
                timestamp: 1700000001,
                best_height: 100,
                best_hash: [2; 32],
            }),
            NetworkMessage::Ping(PingMessage { nonce: 12345 }),
            NetworkMessage::Pong(PongMessage { nonce: 67890 }),
            NetworkMessage::GetHeaders(GetHeadersMessage {
                locator_hashes: vec![[3; 32], [4; 32]],
                stop_hash: Some([5; 32]),
            }),
            NetworkMessage::Headers(HeadersMessage {
                headers: vec![BlockHeaderMessage {
                    index: 10,
                    timestamp: 1700000000,
                    previous_hash: [6; 32],
                    nonce: 99,
                    hash: [7; 32],
                }],
            }),
            NetworkMessage::GetBlocks(GetBlocksMessage {
                block_hashes: vec![[8; 32], [9; 32]],
            }),
            NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![vec![1, 2, 3], vec![4, 5, 6]],
            }),
            NetworkMessage::Transaction(TransactionMessage {
                transaction: vec![10, 20, 30, 40],
            }),
            NetworkMessage::GetPeers(GetPeersMessage),
            NetworkMessage::Peers(PeersMessage {
                addresses: vec!["192.168.1.10:8333".into(), "node.solzin.org:8333".into()],
            }),
            NetworkMessage::AnnounceBlock(AnnounceBlockMessage {
                height: 42,
                hash: [11; 32],
            }),
            NetworkMessage::AuthInit(AuthInitMessage {
                public_key: [12; 32],
                nonce: [13; 32],
            }),
            NetworkMessage::AuthProof(AuthProofMessage {
                signature: [14; 64],
            }),
        ];

        for message in messages {
            let frame = message.serialize_frame().unwrap();
            let decoded = NetworkMessage::deserialize_frame(&frame).unwrap();

            assert_eq!(decoded, message);
        }
    }
}

#[cfg(test)]
mod deserialize_malformed_tests {
    use super::*;

    #[test]
    fn rejects_truncated_ping_payload() {
        assert!(NetworkMessage::deserialize_payload(MessageType::Ping, &[0; 7]).is_err());
    }

    #[test]
    fn rejects_trailing_ping_data() {
        assert!(NetworkMessage::deserialize_payload(MessageType::Ping, &[0; 9]).is_err());
    }

    #[test]
    fn rejects_invalid_get_headers_stop_marker() {
        let payload = [0, 0, 0, 0, 2];

        assert!(NetworkMessage::deserialize_payload(MessageType::GetHeaders, &payload).is_err());
    }

    #[test]
    fn rejects_truncated_transaction_payload() {
        let payload = [0, 0, 0, 3, 10, 20];

        assert!(NetworkMessage::deserialize_payload(MessageType::Transaction, &payload).is_err());
    }
}

impl NetworkMessage {
    pub fn serialize_frame(&self) -> Result<Vec<u8>, String> {
        let payload = self.serialize_payload()?;

        let payload_length =
            u32::try_from(payload.len()).map_err(|_| "payload length exceeds u32".to_string())?;

        let header = FrameHeader {
            message_type: self.message_type().code(),
            payload_length,
        };

        let mut frame = header.encode()?.to_vec();
        frame.extend_from_slice(&payload);

        Ok(frame)
    }

    pub fn deserialize_frame(frame: &[u8]) -> Result<Self, String> {
        if frame.len() < FRAME_HEADER_SIZE {
            return Err("incomplete frame".to_string());
        }

        let header = FrameHeader::decode(&frame[..FRAME_HEADER_SIZE])?;

        let expected_length = FRAME_HEADER_SIZE
            .checked_add(header.payload_length as usize)
            .ok_or_else(|| "frame length overflow".to_string())?;

        if frame.len() != expected_length {
            return Err("frame length does not match header".to_string());
        }

        let message_type = MessageType::from_code(header.message_type)?;
        Self::deserialize_payload(message_type, &frame[FRAME_HEADER_SIZE..])
    }
}

#[cfg(test)]
mod serialize_frame_tests {
    use super::*;

    #[test]
    fn ping_frame_contains_header_and_payload() {
        let message = NetworkMessage::Ping(PingMessage { nonce: 12345 });

        let frame = message.serialize_frame().unwrap();

        assert_eq!(frame.len(), FRAME_HEADER_SIZE + 8);

        let header = FrameHeader::decode(&frame[..FRAME_HEADER_SIZE]).unwrap();

        assert_eq!(header.message_type, MESSAGE_PING);
        assert_eq!(header.payload_length, 8);
        assert_eq!(&frame[FRAME_HEADER_SIZE..], &12345u64.to_be_bytes());
    }
}

#[cfg(test)]
mod deserialize_frame_tests {
    use super::*;

    #[test]
    fn ping_frame_round_trip() {
        let original = NetworkMessage::Ping(PingMessage { nonce: 987654 });

        let frame = original.serialize_frame().unwrap();
        let decoded = NetworkMessage::deserialize_frame(&frame).unwrap();

        assert_eq!(decoded, original);
    }
}

#[cfg(test)]
mod malformed_frame_tests {
    use super::*;

    #[test]
    fn rejects_incomplete_frame_header() {
        assert!(NetworkMessage::deserialize_frame(&[0u8; 5]).is_err());
    }

    #[test]
    fn rejects_frame_with_trailing_bytes() {
        let message = NetworkMessage::Ping(PingMessage { nonce: 123 });
        let mut frame = message.serialize_frame().unwrap();
        frame.push(0);

        assert!(NetworkMessage::deserialize_frame(&frame).is_err());
    }

    #[test]
    fn rejects_frame_with_truncated_payload() {
        let message = NetworkMessage::Ping(PingMessage { nonce: 123 });
        let mut frame = message.serialize_frame().unwrap();
        frame.pop();

        assert!(NetworkMessage::deserialize_frame(&frame).is_err());
    }
}

pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut header_bytes = [0u8; FRAME_HEADER_SIZE];
    reader.read_exact(&mut header_bytes)?;

    let header = FrameHeader::decode(&header_bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

    let payload_length = header.payload_length as usize;
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload_length);
    frame.extend_from_slice(&header_bytes);

    frame.resize(FRAME_HEADER_SIZE + payload_length, 0);
    reader.read_exact(&mut frame[FRAME_HEADER_SIZE..])?;

    Ok(frame)
}

pub fn read_message<R: Read>(reader: &mut R) -> io::Result<NetworkMessage> {
    let frame = read_frame(reader)?;

    NetworkMessage::deserialize_frame(&frame)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(test)]
mod read_frame_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rejects_invalid_message_payload_from_stream() {
        let header = FrameHeader {
            message_type: MESSAGE_PING,
            payload_length: 0,
        };
        let frame = header.encode().unwrap();
        let mut cursor = Cursor::new(frame);

        assert_eq!(
            read_message(&mut cursor).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn reads_consecutive_messages_from_stream() {
        let first_message = NetworkMessage::Ping(PingMessage { nonce: 1 });
        let second_message = NetworkMessage::Pong(PongMessage { nonce: 2 });

        let mut bytes = first_message.serialize_frame().unwrap();
        bytes.extend_from_slice(&second_message.serialize_frame().unwrap());

        let mut cursor = Cursor::new(bytes);

        assert_eq!(read_message(&mut cursor).unwrap(), first_message);
        assert_eq!(read_message(&mut cursor).unwrap(), second_message);
    }

    #[test]
    fn reads_message_directly_from_stream() {
        let message = NetworkMessage::Ping(PingMessage { nonce: 98765 });
        let frame = message.serialize_frame().unwrap();
        let mut cursor = Cursor::new(frame);

        assert_eq!(read_message(&mut cursor).unwrap(), message);
    }

    #[test]
    fn reads_complete_frame() {
        let message = NetworkMessage::Ping(PingMessage { nonce: 12345 });
        let frame = message.serialize_frame().unwrap();
        let mut cursor = Cursor::new(frame);

        let received = read_frame(&mut cursor).unwrap();

        assert_eq!(
            NetworkMessage::deserialize_frame(&received).unwrap(),
            message
        );
    }

    #[test]
    fn rejects_incomplete_stream_header() {
        let mut cursor = Cursor::new(vec![0u8; FRAME_HEADER_SIZE - 1]);

        assert_eq!(
            read_frame(&mut cursor).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn reads_consecutive_frames_from_stream() {
        let first_message = NetworkMessage::Ping(PingMessage { nonce: 1 });
        let second_message = NetworkMessage::Pong(PongMessage { nonce: 2 });

        let first = first_message.serialize_frame().unwrap();
        let second = second_message.serialize_frame().unwrap();

        let mut bytes = first;
        bytes.extend_from_slice(&second);

        let mut cursor = Cursor::new(bytes);

        let received_first = read_frame(&mut cursor).unwrap();
        let received_second = read_frame(&mut cursor).unwrap();

        assert_eq!(
            NetworkMessage::deserialize_frame(&received_first).unwrap(),
            first_message
        );
        assert_eq!(
            NetworkMessage::deserialize_frame(&received_second).unwrap(),
            second_message
        );
    }

    #[test]
    fn rejects_invalid_stream_header() {
        let mut cursor = Cursor::new(vec![0u8; FRAME_HEADER_SIZE]);

        assert_eq!(
            read_frame(&mut cursor).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn rejects_incomplete_stream_payload() {
        let message = NetworkMessage::Ping(PingMessage { nonce: 12345 });
        let mut frame = message.serialize_frame().unwrap();
        frame.pop();

        let mut cursor = Cursor::new(frame);

        assert_eq!(
            read_frame(&mut cursor).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
