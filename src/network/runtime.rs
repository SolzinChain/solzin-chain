use std::collections::{HashMap, HashSet};
use std::io;
use std::net::ToSocketAddrs;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::blockchain::block::BlockMiningJob;
use crate::blockchain::chain::IncrementalChainValidator;

use crate::blockchain::transaction::SignedTransaction;
use crate::blockchain::{Block, Blockchain, Mempool};

use super::handshake::HandshakeConfig;
use super::listener::NodeListener;
use super::manager::NetworkManager;
use super::message::{
    AnnounceBlockMessage, MAX_BLOCK_SIZE, NetworkMessage, PongMessage, TransactionMessage,
};

pub struct NetworkPollReport {
    pub processed_messages: usize,
    pub peer_errors: Vec<(String, io::Error)>,
    pub incoming_error: Option<io::Error>,
    pub sync_completed: Vec<(String, bool)>,
}

struct MiningSession {
    job: BlockMiningJob,
    tip_hash: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MiningStepResult {
    Idle,
    InProgress,
    Stale,
    Mined { height: u64, hash: String },
}

struct SyncSession {
    candidate: Blockchain,
    validator: IncrementalChainValidator,
    headers: Vec<super::message::BlockHeaderMessage>,
    next_header: usize,
    initialized: bool,
    awaiting: SyncAwaiting,
    deadline: Instant,
}

enum SyncAwaiting {
    Headers {
        locator_hashes: Vec<[u8; 32]>,
    },
    Blocks {
        headers: Vec<super::message::BlockHeaderMessage>,
    },
}

pub struct NodeRuntime {
    blockchain: Blockchain,
    mempool: Mempool,
    network: NetworkManager,
    pending_peer_discovery: HashSet<String>,
    sync_sessions: HashMap<String, SyncSession>,
    completed_syncs: Vec<(String, bool)>,
    recent_announcements: HashMap<String, (u64, [u8; 32], Instant)>,
    last_address_cleanup: Instant,
    mining_job: Option<MiningSession>,
}

impl NodeRuntime {
    pub fn new(blockchain: Blockchain, network: NetworkManager) -> Result<Self, String> {
        let confirmed_ledger = blockchain.ledger()?;
        let mempool = Mempool::new(&confirmed_ledger);

        Ok(Self {
            blockchain,
            mempool,
            network,
            pending_peer_discovery: HashSet::new(),
            sync_sessions: HashMap::new(),
            completed_syncs: Vec::new(),
            recent_announcements: HashMap::new(),
            last_address_cleanup: Instant::now(),
            mining_job: None,
        })
    }

    pub fn blockchain(&self) -> &Blockchain {
        &self.blockchain
    }

    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    pub fn submit_local_transaction(
        &mut self,
        transaction: SignedTransaction,
    ) -> Result<usize, String> {
        let encoded = transaction.serialize_for_block();

        self.mempool.submit(transaction)?;

        let message = NetworkMessage::Transaction(TransactionMessage {
            transaction: encoded,
        });

        let mut queued = 0;
        for peer_id in self.network.peer_ids() {
            if self.network.queue_to(&peer_id, &message).is_ok() {
                queued += 1;
            }
        }

        Ok(queued)
    }

    pub fn network(&self) -> &NetworkManager {
        &self.network
    }

    pub fn start_mining(&mut self, reward_recipient: String) -> Result<(), String> {
        if self.mining_job.is_some() {
            return Err(String::from("A mining job is already active"));
        }

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| String::from("System clock is before Unix epoch"))?
            .as_secs();

        let confirmed_ledger = self.blockchain.ledger()?;
        let transactions = self.mempool.select_for_block(
            &confirmed_ledger,
            10_000,
            MAX_BLOCK_SIZE.saturating_sub(4096),
        );

        let tip_hash = self
            .blockchain
            .blocks
            .last()
            .ok_or_else(|| String::from("Blockchain cannot be empty"))?
            .hash
            .clone();

        let job = self.blockchain.prepare_mining_job(
            transactions,
            timestamp,
            reward_recipient,
            timestamp,
        )?;

        self.mining_job = Some(MiningSession { job, tip_hash });
        Ok(())
    }

    pub fn has_mining_job(&self) -> bool {
        self.mining_job.is_some()
    }

    pub fn poll_mining_step(&mut self, max_attempts: u64) -> Result<MiningStepResult, String> {
        let Some(mut session) = self.mining_job.take() else {
            return Ok(MiningStepResult::Idle);
        };

        let current_tip = self
            .blockchain
            .blocks
            .last()
            .ok_or_else(|| String::from("Blockchain cannot be empty"))?
            .hash
            .clone();

        if current_tip != session.tip_hash {
            return Ok(MiningStepResult::Stale);
        }

        if !session.job.step(max_attempts)? {
            self.mining_job = Some(session);
            return Ok(MiningStepResult::InProgress);
        }

        let block = session.job.into_block()?;
        let height = block.index;
        let hash = block.hash.clone();
        let confirmed_transactions = block.transactions.clone();

        self.blockchain.add_received_block(block)?;

        let confirmed_ledger = self.blockchain.ledger()?;
        self.mempool
            .reconcile_after_block(&confirmed_transactions, &confirmed_ledger);

        Ok(MiningStepResult::Mined { height, hash })
    }

    pub fn announce_new_block(
        &mut self,
        height: u64,
        hash: &str,
    ) -> io::Result<Vec<(String, String)>> {
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid block hash",
            ));
        }

        let mut hash_bytes = [0u8; 32];
        for (index, chunk) in hash.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let pair = std::str::from_utf8(chunk)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            hash_bytes[index] = u8::from_str_radix(pair, 16)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        }

        let message = NetworkMessage::AnnounceBlock(AnnounceBlockMessage {
            height,
            hash: hash_bytes,
        });

        let peer_ids = self.network.peer_ids();
        let mut errors = Vec::new();

        for peer_id in peer_ids {
            if let Err(error) = self.network.queue_to(&peer_id, &message) {
                errors.push((peer_id, error.to_string()));
            }
        }

        Ok(errors)
    }

    pub fn connect_peer<A: ToSocketAddrs>(
        &mut self,
        id: String,
        address: A,
        config: &HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<super::message::VersionMessage> {
        let version = self.network.connect_and_handshake(
            id.clone(),
            address,
            &self.blockchain,
            config,
            timeout,
        )?;
        self.pending_peer_discovery.insert(id);
        Ok(version)
    }

    pub fn start_connect_peer<A: ToSocketAddrs>(
        &mut self,
        id: String,
        address: A,
        config: &HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<()> {
        self.network
            .start_outbound_connect(id, address, &self.blockchain, config, timeout)
    }

    pub fn start_connect_peer_address(
        &mut self,
        id: String,
        address: &str,
        config: &HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<()> {
        self.network
            .start_outbound_connect_address(id, address, &self.blockchain, config, timeout)
    }

    pub fn accept_received_blocks(&mut self, blocks: Vec<Block>) -> Result<(), String> {
        let confirmed_transactions: Vec<SignedTransaction> = blocks
            .iter()
            .flat_map(|block| block.transactions.iter().cloned())
            .collect();

        self.blockchain.add_received_blocks(blocks)?;

        let confirmed_ledger = self.blockchain.ledger()?;
        self.mempool
            .reconcile_after_block(&confirmed_transactions, &confirmed_ledger);

        Ok(())
    }

    pub fn start_sync_peer(&mut self, peer_id: &str) -> io::Result<()> {
        if self.sync_sessions.contains_key(peer_id) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "peer synchronization is already active",
            ));
        }

        let candidate = self.blockchain.clone();
        let validator = IncrementalChainValidator::new(&candidate)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let locator_hashes = candidate
            .build_locator()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

        let request = NetworkMessage::GetHeaders(super::message::GetHeadersMessage {
            locator_hashes: locator_hashes.clone(),
            stop_hash: None,
        });
        self.network.queue_to(peer_id, &request)?;

        self.sync_sessions.insert(
            peer_id.to_owned(),
            SyncSession {
                candidate,
                validator,
                headers: Vec::new(),
                next_header: 0,
                initialized: false,
                awaiting: SyncAwaiting::Headers {
                    locator_hashes: locator_hashes.clone(),
                },
                deadline: Instant::now() + super::manager::DEFAULT_RECEIVE_TIMEOUT,
            },
        );

        Ok(())
    }

    pub fn has_sync_session(&self, peer_id: &str) -> bool {
        self.sync_sessions.contains_key(peer_id)
    }

    pub fn sync_peer(&mut self, peer_id: &str) -> io::Result<bool> {
        let replaced = self
            .network
            .sync_higher_work_chain(peer_id, &mut self.blockchain)?;

        if replaced {
            let confirmed_ledger = self
                .blockchain
                .ledger()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

            self.mempool.reconcile_after_block(&[], &confirmed_ledger);
        }

        Ok(replaced)
    }

    pub fn poll_network_once(
        &mut self,
        listener: &NodeListener,
        config: &HandshakeConfig,
        handshake_timeout: Duration,
    ) -> io::Result<NetworkPollReport> {
        listener.set_nonblocking(true)?;

        const ADDRESS_CLEANUP_INTERVAL: Duration = Duration::from_secs(60 * 60);
        let cleanup_now = Instant::now();

        if cleanup_now.duration_since(self.last_address_cleanup) >= ADDRESS_CLEANUP_INTERVAL {
            let expired = self.network.expire_stale_learned_addresses();
            self.last_address_cleanup = cleanup_now;

            if expired > 0 {
                eprintln!("Expired {expired} stale learned peer addresses.");
            }
        }

        let existing_peer_ids = self.network.peer_ids();
        let mut report = NetworkPollReport {
            processed_messages: 0,
            peer_errors: Vec::new(),
            incoming_error: None,
            sync_completed: Vec::new(),
        };

        for peer_id in self.network.peer_ids() {
            match self.try_poll_peer(&peer_id) {
                Ok(true) => report.processed_messages += 1,
                Ok(false) => {}
                Err(error) => report.peer_errors.push((peer_id, error)),
            }
        }

        if let Err(error) = self.network.start_incoming_handshake_auto_id(
            listener,
            &self.blockchain,
            config,
            handshake_timeout,
        ) {
            report.incoming_error = Some(error);
        }

        report.peer_errors.extend(
            self.network
                .poll_pending_resolutions(&self.blockchain, config),
        );

        report
            .peer_errors
            .extend(self.network.poll_pending_connects());

        report
            .peer_errors
            .extend(self.network.poll_pending_handshakes(&self.blockchain));

        let new_peer_ids: Vec<String> = self
            .network
            .peer_ids()
            .into_iter()
            .filter(|peer_id| !existing_peer_ids.contains(peer_id))
            .collect();

        let pending_ids: Vec<String> = if report.processed_messages == 0 {
            self.pending_peer_discovery
                .iter()
                .filter(|peer_id| !self.network.has_pending_send(peer_id))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        for peer_id in pending_ids {
            match self.network.request_peers_queued(&peer_id) {
                Ok(()) => {
                    self.pending_peer_discovery.remove(&peer_id);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::NotConnected => {
                    self.pending_peer_discovery.remove(&peer_id);
                }
                Err(error) => {
                    self.pending_peer_discovery.remove(&peer_id);
                    report.peer_errors.push((peer_id, error));
                }
            }
        }

        self.pending_peer_discovery.extend(new_peer_ids);

        let now = Instant::now();
        let expired_ids: Vec<String> = self
            .sync_sessions
            .iter()
            .filter(|(_, session)| session.deadline <= now)
            .map(|(peer_id, _)| peer_id.clone())
            .collect();

        for peer_id in expired_ids {
            self.sync_sessions.remove(&peer_id);
            self.network.disconnect(&peer_id);
            report.peer_errors.push((
                peer_id,
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "blockchain synchronization timed out",
                ),
            ));
        }

        let active_ids: HashSet<String> = self.network.peer_ids().into_iter().collect();
        self.sync_sessions
            .retain(|peer_id, _| active_ids.contains(peer_id));
        self.recent_announcements
            .retain(|peer_id, _| active_ids.contains(peer_id));

        report.sync_completed.append(&mut self.completed_syncs);
        Ok(report)
    }

    pub fn poll_peer(&mut self, peer_id: &str, timeout: Duration) -> io::Result<()> {
        let message = self.network.receive_from_with_timeout(peer_id, timeout)?;

        self.process_message(peer_id, message)
    }

    pub fn try_poll_peer(&mut self, peer_id: &str) -> io::Result<bool> {
        let _ = self.network.flush_pending_send(peer_id)?;

        let Some(message) = self.network.try_receive_from(peer_id)? else {
            return Ok(false);
        };

        match self.process_message_inner(peer_id, message, true) {
            Ok(()) => Ok(true),
            Err(error) => {
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                ) {
                    self.network.disconnect(peer_id);
                    self.sync_sessions.remove(peer_id);
                }
                Err(error)
            }
        }
    }

    fn handle_sync_headers(
        &mut self,
        peer_id: &str,
        received_headers: Vec<super::message::BlockHeaderMessage>,
    ) -> io::Result<()> {
        let mut session = self.sync_sessions.remove(peer_id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "received headers without a synchronization session",
            )
        })?;

        let result = (|| -> io::Result<bool> {
            let locator_hashes = match &session.awaiting {
                SyncAwaiting::Headers { locator_hashes } => locator_hashes.clone(),
                SyncAwaiting::Blocks { .. } => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received headers while waiting for blocks",
                    ));
                }
            };

            let headers = self.network.validate_headers_response(
                &session.candidate,
                None,
                &locator_hashes,
                received_headers,
            )?;

            if headers.is_empty() {
                let mut replaced = false;

                if session.initialized {
                    replaced = self
                        .blockchain
                        .try_replace_with_higher_work_chain(session.candidate.blocks.clone())
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

                    if replaced {
                        let confirmed_ledger = self
                            .blockchain
                            .ledger()
                            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                        self.mempool.reconcile_after_block(&[], &confirmed_ledger);
                    }
                }

                self.completed_syncs.push((peer_id.to_owned(), replaced));
                return Ok(true);
            }

            if !session.initialized {
                let first = &headers[0];
                let parent_position = session
                    .candidate
                    .blocks
                    .iter()
                    .position(|block| {
                        block.calculate_hash_bytes() == first.previous_hash
                            && block.index.checked_add(1) == Some(first.index)
                    })
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "synchronization headers have no common ancestor",
                        )
                    })?;

                session.candidate.blocks.truncate(parent_position + 1);
                session.validator = IncrementalChainValidator::new(&session.candidate)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                session.initialized = true;
            }

            let first_batch_end = headers.len().min(super::message::MAX_BLOCKS_PER_MESSAGE);
            let batch = headers[..first_batch_end].to_vec();
            let request = NetworkMessage::GetBlocks(super::message::GetBlocksMessage {
                block_hashes: batch.iter().map(|header| header.hash).collect(),
            });

            self.network.queue_to(peer_id, &request)?;
            session.headers = headers;
            session.next_header = 0;
            session.awaiting = SyncAwaiting::Blocks { headers: batch };
            session.deadline = Instant::now() + Duration::from_secs(150);
            Ok(false)
        })();

        match result {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.sync_sessions.insert(peer_id.to_owned(), session);
                Ok(())
            }
            Err(error) => {
                self.sync_sessions.insert(peer_id.to_owned(), session);
                Err(error)
            }
        }
    }

    fn handle_sync_blocks(
        &mut self,
        peer_id: &str,
        encoded_blocks: Vec<Vec<u8>>,
    ) -> io::Result<()> {
        let mut session = self.sync_sessions.remove(peer_id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "received blocks without a synchronization session",
            )
        })?;

        let result = (|| -> io::Result<()> {
            let expected_headers = match &session.awaiting {
                SyncAwaiting::Blocks { headers } => headers.clone(),
                SyncAwaiting::Headers { .. } => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received blocks while waiting for headers",
                    ));
                }
            };

            if encoded_blocks.len() != expected_headers.len()
                || encoded_blocks.is_empty()
                || encoded_blocks.len() > super::message::MAX_BLOCKS_PER_MESSAGE
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "received block count does not match the requested batch",
                ));
            }

            let blocks = encoded_blocks
                .iter()
                .map(|data| {
                    crate::blockchain::storage::decode_block(data)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                })
                .collect::<io::Result<Vec<_>>>()?;

            for (block, header) in blocks.iter().zip(&expected_headers) {
                if !super::manager::block_matches_header(block, header) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received block does not match its requested header",
                    ));
                }
            }

            session
                .validator
                .add_received_blocks(&mut session.candidate, blocks)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

            session.next_header += expected_headers.len();

            if session.next_header < session.headers.len() {
                let end = (session.next_header + super::message::MAX_BLOCKS_PER_MESSAGE)
                    .min(session.headers.len());
                let batch = session.headers[session.next_header..end].to_vec();
                let request = NetworkMessage::GetBlocks(super::message::GetBlocksMessage {
                    block_hashes: batch.iter().map(|header| header.hash).collect(),
                });

                self.network.queue_to(peer_id, &request)?;
                session.awaiting = SyncAwaiting::Blocks { headers: batch };
            } else {
                let locator_hashes = session
                    .validator
                    .build_locator(&session.candidate)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                let request = NetworkMessage::GetHeaders(super::message::GetHeadersMessage {
                    locator_hashes: locator_hashes.clone(),
                    stop_hash: None,
                });

                self.network.queue_to(peer_id, &request)?;
                session.headers.clear();
                session.next_header = 0;
                session.awaiting = SyncAwaiting::Headers { locator_hashes };
            }

            session.deadline = Instant::now() + Duration::from_secs(150);
            Ok(())
        })();

        self.sync_sessions.insert(peer_id.to_owned(), session);
        result
    }

    pub fn process_message(&mut self, peer_id: &str, message: NetworkMessage) -> io::Result<()> {
        self.process_message_inner(peer_id, message, false)
    }

    fn process_message_inner(
        &mut self,
        peer_id: &str,
        message: NetworkMessage,
        staged: bool,
    ) -> io::Result<()> {
        match message {
            NetworkMessage::Ping(ping) => {
                let response = NetworkMessage::Pong(PongMessage { nonce: ping.nonce });

                if staged {
                    self.network.queue_to(peer_id, &response)
                } else {
                    self.network.send_to(peer_id, &response)
                }
            }
            request @ (NetworkMessage::GetHeaders(_)
            | NetworkMessage::GetBlocks(_)
            | NetworkMessage::GetPeers(_)) => {
                if staged {
                    self.network
                        .respond_to_request_queued(peer_id, request, &self.blockchain)
                } else {
                    self.network
                        .respond_to_request(peer_id, request, &self.blockchain)
                }
            }
            NetworkMessage::Peers(message) => self
                .network
                .add_peer_addresses_from_peer(peer_id, message.addresses)
                .map(|_| ()),
            NetworkMessage::AnnounceBlock(message) => {
                let Some(tip) = self.blockchain.blocks.last() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "local blockchain has no tip",
                    ));
                };

                let local_height = tip.index;
                let local_hash_matches = tip.hash.len() == 64
                    && (0..32).all(|index| {
                        let pair = &tip.hash[index * 2..index * 2 + 2];
                        u8::from_str_radix(pair, 16).is_ok_and(|byte| byte == message.hash[index])
                    });

                let may_have_more_work = message.height > local_height
                    || (message.height == local_height && !local_hash_matches);

                let now = Instant::now();
                let cooldown = Duration::from_secs(30);

                self.recent_announcements
                    .retain(|_, (_, _, seen_at)| now.duration_since(*seen_at) < cooldown);

                let repeated = self.recent_announcements.get(peer_id).is_some_and(
                    |(height, hash, seen_at)| {
                        *height == message.height
                            && *hash == message.hash
                            && now.duration_since(*seen_at) < cooldown
                    },
                );

                if may_have_more_work && !repeated {
                    self.recent_announcements
                        .insert(peer_id.to_owned(), (message.height, message.hash, now));
                }

                if may_have_more_work && !repeated && !self.sync_sessions.contains_key(peer_id) {
                    self.start_sync_peer(peer_id)
                } else {
                    Ok(())
                }
            }
            NetworkMessage::Headers(message) => {
                if !staged {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "headers require an active synchronization session",
                    ));
                }
                self.handle_sync_headers(peer_id, message.headers)
            }
            NetworkMessage::Blocks(message) => {
                if staged {
                    self.handle_sync_blocks(peer_id, message.blocks)
                } else {
                    let blocks = message
                        .blocks
                        .iter()
                        .map(|data| {
                            crate::blockchain::storage::decode_block(data)
                                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                        })
                        .collect::<io::Result<Vec<_>>>()?;

                    self.accept_received_blocks(blocks)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                }
            }
            NetworkMessage::Transaction(message) => {
                let transaction = SignedTransaction::deserialize_for_block(&message.transaction)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

                self.mempool
                    .submit(transaction)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

                Ok(())
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported message for current runtime",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::chain::CHAIN_ID;
    use crate::blockchain::transaction::{Transaction, derive_address};
    use crate::network::message::TransactionMessage;
    use ed25519_dalek::SigningKey;

    fn runtime() -> NodeRuntime {
        NodeRuntime::new(crate::test_support::sample_chain(), NetworkManager::new()).unwrap()
    }

    fn signed_founder_transaction() -> SignedTransaction {
        let sender_key = SigningKey::from_bytes(&[11u8; 32]);
        let receiver_key = SigningKey::from_bytes(&[15u8; 32]);
        let transaction = Transaction::new(
            CHAIN_ID,
            derive_address(&sender_key.verifying_key()),
            derive_address(&receiver_key.verifying_key()),
            1_000,
            1,
            0,
        );

        SignedTransaction::new(transaction, &sender_key)
    }

    fn mined_block_with_transaction(transaction: SignedTransaction) -> Block {
        let mut chain = crate::test_support::sample_chain();
        let reward_key = SigningKey::from_bytes(&[15u8; 32]);
        let reward_address = derive_address(&reward_key.verifying_key());

        chain
            .add_block(vec![transaction], 600, reward_address)
            .unwrap();

        chain.blocks.last().unwrap().clone()
    }

    #[test]
    fn poll_network_once_handles_idle_network() {
        let mut runtime = runtime();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();

        let processed = runtime
            .poll_network_once(
                &listener,
                &HandshakeConfig::new([1; 32]),
                Duration::from_secs(1),
            )
            .unwrap();

        assert_eq!(processed.processed_messages, 0);
        assert!(processed.peer_errors.is_empty());
        assert!(processed.incoming_error.is_none());
        assert_eq!(runtime.network().peer_count(), 0);
    }

    #[test]
    fn connect_peer_performs_outbound_handshake() {
        use std::thread;
        use std::time::Instant;

        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let mut server =
                NodeRuntime::new(crate::test_support::sample_chain(), NetworkManager::new())
                    .unwrap();
            let config = HandshakeConfig::new([1; 32]);
            let deadline = Instant::now() + Duration::from_secs(5);

            while server.network().peer_count() == 0 {
                let report = server
                    .poll_network_once(&listener, &config, Duration::from_secs(5))
                    .unwrap();

                assert!(report.peer_errors.is_empty());
                assert!(report.incoming_error.is_none());
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(1));
            }

            server.network().peer_ids()
        });

        let mut client =
            NodeRuntime::new(crate::test_support::sample_chain(), NetworkManager::new()).unwrap();

        let remote = client
            .connect_peer(
                "runtime-outbound-peer".to_string(),
                address,
                &HandshakeConfig::new([2; 32]),
                Duration::from_secs(5),
            )
            .unwrap();

        assert_eq!(remote.node_id, [1; 32]);
        assert_eq!(client.network().peer_count(), 1);

        let server_peer_ids = server.join().unwrap();
        assert_eq!(server_peer_ids.len(), 1);
        assert!(server_peer_ids[0].starts_with("in:127.0.0.1:"));
    }

    #[test]
    fn start_connect_peer_performs_nonblocking_handshake() {
        use std::thread;
        use std::time::Instant;

        let server_listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let address = server_listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let mut server =
                NodeRuntime::new(crate::test_support::sample_chain(), NetworkManager::new())
                    .unwrap();
            let config =
                HandshakeConfig::new_authenticated(ed25519_dalek::SigningKey::from_bytes(&[1; 32]));
            let deadline = Instant::now() + Duration::from_secs(5);

            while server.network().peer_count() == 0 {
                let report = server
                    .poll_network_once(&server_listener, &config, Duration::from_secs(5))
                    .unwrap();

                assert!(report.peer_errors.is_empty());
                assert!(report.incoming_error.is_none());
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(1));
            }

            server.network().peer_ids()
        });

        let mut client =
            NodeRuntime::new(crate::test_support::sample_chain(), NetworkManager::new()).unwrap();
        let client_listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let config =
            HandshakeConfig::new_authenticated(ed25519_dalek::SigningKey::from_bytes(&[2; 32]));

        client
            .start_connect_peer(
                "runtime-async-outbound-peer".to_string(),
                address,
                &config,
                Duration::from_secs(5),
            )
            .unwrap();

        assert_eq!(client.network().peer_count(), 0);

        let deadline = Instant::now() + Duration::from_secs(5);
        while client.network().peer_count() == 0 {
            let report = client
                .poll_network_once(&client_listener, &config, Duration::from_secs(5))
                .unwrap();

            assert!(report.peer_errors.is_empty());
            assert!(report.incoming_error.is_none());
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }

        assert_eq!(client.network().peer_count(), 1);

        let server_peer_ids = server.join().unwrap();
        assert_eq!(server_peer_ids.len(), 1);
        assert!(server_peer_ids[0].starts_with("in:127.0.0.1:"));
    }

    #[test]
    fn poll_network_once_accepts_incoming_peer() {
        use std::thread;
        use std::time::Instant;

        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let blockchain = crate::test_support::sample_chain();
            let mut manager = NetworkManager::new();

            manager
                .connect_and_handshake(
                    "outbound-peer".to_string(),
                    address,
                    &blockchain,
                    &HandshakeConfig::new([2; 32]),
                    Duration::from_secs(5),
                )
                .unwrap();
        });

        let mut runtime = NodeRuntime::new(blockchain, NetworkManager::new()).unwrap();
        let config = HandshakeConfig::new([1; 32]);
        let deadline = Instant::now() + Duration::from_secs(5);

        while runtime.network().peer_count() == 0 {
            let report = runtime
                .poll_network_once(&listener, &config, Duration::from_secs(5))
                .unwrap();

            assert!(report.peer_errors.is_empty());
            assert!(report.incoming_error.is_none());
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }

        let peer_ids = runtime.network().peer_ids();
        assert_eq!(peer_ids.len(), 1);
        assert!(peer_ids[0].starts_with("in:127.0.0.1:"));

        client.join().unwrap();
    }

    #[test]
    fn submits_local_transaction_and_broadcasts_to_connected_peer() {
        use std::thread;
        use std::time::Instant;

        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let blockchain = crate::test_support::sample_chain();
            let mut manager = NetworkManager::new();

            manager
                .connect_and_handshake(
                    "outbound-peer".to_string(),
                    address,
                    &blockchain,
                    &HandshakeConfig::new([2; 32]),
                    Duration::from_secs(5),
                )
                .unwrap();

            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if Instant::now() >= deadline {
                    panic!("Timed out waiting for transaction");
                }

                match manager.try_receive_from("outbound-peer").unwrap() {
                    Some(response @ NetworkMessage::Transaction(_)) => break response,
                    Some(_) | None => thread::sleep(Duration::from_millis(5)),
                }
            }
        });

        let mut runtime = NodeRuntime::new(blockchain, NetworkManager::new()).unwrap();
        let config = HandshakeConfig::new([1; 32]);
        let deadline = Instant::now() + Duration::from_secs(5);

        while runtime.network().peer_count() == 0 {
            let report = runtime
                .poll_network_once(&listener, &config, Duration::from_secs(5))
                .unwrap();

            assert!(report.peer_errors.is_empty());
            assert!(report.incoming_error.is_none());
            assert!(Instant::now() < deadline);

            thread::sleep(Duration::from_millis(1));
        }

        let transaction = signed_founder_transaction();
        let expected_bytes = transaction.serialize_for_block();

        let queued = runtime.submit_local_transaction(transaction).unwrap();

        assert_eq!(queued, 1);
        assert_eq!(runtime.mempool().len(), 1);

        let report = runtime
            .poll_network_once(&listener, &config, Duration::from_secs(5))
            .unwrap();

        assert!(report.peer_errors.is_empty());
        assert!(report.incoming_error.is_none());

        let received = client.join().unwrap();

        let received_bytes = match &received {
            NetworkMessage::Transaction(message) => &message.transaction,
            other => panic!("unexpected message: {other:?}"),
        };

        assert_eq!(received_bytes, &expected_bytes);

        let mut receiver_runtime =
            NodeRuntime::new(crate::test_support::sample_chain(), NetworkManager::new()).unwrap();
        receiver_runtime
            .process_message("sender-peer", received)
            .unwrap();

        assert_eq!(receiver_runtime.mempool().len(), 1);
        assert_eq!(
            receiver_runtime
                .mempool()
                .projected_nonce(&signed_founder_transaction().transaction.sender),
            1
        );
    }

    #[test]
    fn signs_with_wallet_and_broadcasts_transaction_to_connected_peer() {
        use crate::blockchain::economics::GenesisAllocations;
        use std::thread;
        use std::time::Instant;

        const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let mut wallet = crate::wallet::import_wallet(PHRASE).unwrap();
        let account_id = *wallet.active_account_id().unwrap();
        let sender = wallet.add_address(&account_id, "", None).unwrap();

        let community_key = SigningKey::from_bytes(&[12u8; 32]);
        let games_key = SigningKey::from_bytes(&[13u8; 32]);
        let development_key = SigningKey::from_bytes(&[14u8; 32]);

        let allocations = GenesisAllocations {
            founder: sender.clone(),
            community: derive_address(&community_key.verifying_key()),
            games_rewards: derive_address(&games_key.verifying_key()),
            development: derive_address(&development_key.verifying_key()),
        };

        let blockchain = Blockchain::new_with_genesis(allocations.clone()).unwrap();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let client_allocations = allocations.clone();
        let client = thread::spawn(move || {
            let blockchain = Blockchain::new_with_genesis(client_allocations).unwrap();
            let mut manager = NetworkManager::new();
            manager
                .connect_and_handshake(
                    "outbound-peer".to_string(),
                    address,
                    &blockchain,
                    &HandshakeConfig::new([2; 32]),
                    Duration::from_secs(5),
                )
                .unwrap();
            manager
                .receive_from_with_timeout("outbound-peer", Duration::from_secs(5))
                .unwrap()
        });

        let mut runtime = NodeRuntime::new(blockchain, NetworkManager::new()).unwrap();
        let config = HandshakeConfig::new([1; 32]);
        let deadline = Instant::now() + Duration::from_secs(5);

        while runtime.network().peer_count() == 0 {
            let report = runtime
                .poll_network_once(&listener, &config, Duration::from_secs(5))
                .unwrap();
            assert!(report.peer_errors.is_empty());
            assert!(report.incoming_error.is_none());
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }

        let receiver_key = SigningKey::from_bytes(&[95u8; 32]);
        let receiver = derive_address(&receiver_key.verifying_key());
        let transaction = Transaction::new(CHAIN_ID, sender.clone(), receiver, 1_000, 1, 0);

        let signed =
            crate::wallet::sign_wallet_transaction(&wallet, &account_id, 0, "", transaction)
                .unwrap();

        assert!(signed.verify());
        let expected_bytes = signed.serialize_for_block();

        assert_eq!(runtime.submit_local_transaction(signed).unwrap(), 1);
        assert_eq!(runtime.mempool().len(), 1);

        let report = runtime
            .poll_network_once(&listener, &config, Duration::from_secs(5))
            .unwrap();
        assert!(report.peer_errors.is_empty());
        assert!(report.incoming_error.is_none());

        let received = client.join().unwrap();
        let received_bytes = match &received {
            NetworkMessage::Transaction(message) => &message.transaction,
            other => panic!("unexpected message: {other:?}"),
        };
        assert_eq!(received_bytes, &expected_bytes);

        let receiver_chain = Blockchain::new_with_genesis(allocations).unwrap();
        let mut receiver_runtime = NodeRuntime::new(receiver_chain, NetworkManager::new()).unwrap();

        receiver_runtime
            .process_message("sender-peer", received)
            .unwrap();

        assert_eq!(receiver_runtime.mempool().len(), 1);
        assert_eq!(receiver_runtime.mempool().projected_nonce(&sender), 1);
    }

    #[test]
    fn poll_network_once_queues_and_flushes_pong_response() {
        use crate::network::message::{PingMessage, PongMessage};
        use std::thread;
        use std::time::Instant;

        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (pong_tx, pong_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let client = thread::spawn(move || {
            let blockchain = crate::test_support::sample_chain();
            let mut manager = NetworkManager::new();

            manager
                .connect_and_handshake(
                    "outbound-peer".to_string(),
                    address,
                    &blockchain,
                    &HandshakeConfig::new([2; 32]),
                    Duration::from_secs(5),
                )
                .unwrap();

            manager
                .send_to(
                    "outbound-peer",
                    &NetworkMessage::Ping(PingMessage { nonce: 987654 }),
                )
                .unwrap();

            let response = loop {
                match manager
                    .receive_from_with_timeout("outbound-peer", Duration::from_secs(5))
                    .unwrap()
                {
                    NetworkMessage::Pong(message) if message.nonce == 987654 => {
                        break NetworkMessage::Pong(message);
                    }
                    NetworkMessage::GetPeers(_) => {}
                    other => panic!("unexpected message before pong: {other:?}"),
                }
            };
            pong_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            response
        });

        let mut runtime = NodeRuntime::new(blockchain, NetworkManager::new()).unwrap();
        let config = HandshakeConfig::new([1; 32]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut processed = false;

        while !processed {
            let report = runtime
                .poll_network_once(&listener, &config, Duration::from_secs(5))
                .unwrap();

            assert!(report.peer_errors.is_empty());
            assert!(report.incoming_error.is_none());
            assert!(Instant::now() < deadline);

            processed = report.processed_messages > 0;

            if !processed {
                thread::sleep(Duration::from_millis(1));
            }
        }

        let flush_report = runtime
            .poll_network_once(&listener, &config, Duration::from_secs(5))
            .unwrap();

        assert!(
            flush_report.peer_errors.is_empty(),
            "peer errors during pong flush: {:?}",
            flush_report.peer_errors
        );
        assert!(flush_report.incoming_error.is_none());

        pong_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        release_tx.send(()).unwrap();
        let response = client.join().unwrap();

        assert!(
            matches!(
                response,
                NetworkMessage::Pong(PongMessage { nonce: 987654 })
            ),
            "unexpected response: {:?}",
            response
        );
        assert_eq!(runtime.network().peer_count(), 1);
    }

    #[test]
    fn accepted_block_removes_confirmed_transaction_from_mempool() {
        let mut runtime = runtime();
        let transaction = signed_founder_transaction();
        let message = NetworkMessage::Transaction(TransactionMessage {
            transaction: transaction.serialize_for_block(),
        });

        runtime.process_message("peer-1", message).unwrap();
        assert_eq!(runtime.mempool().len(), 1);

        let block = mined_block_with_transaction(transaction);
        runtime.accept_received_blocks(vec![block]).unwrap();

        assert!(runtime.mempool().is_empty());
        assert_eq!(runtime.blockchain().blocks.len(), 2);
    }

    #[test]
    fn rejected_block_does_not_change_mempool() {
        let mut runtime = runtime();
        let transaction = signed_founder_transaction();
        let message = NetworkMessage::Transaction(TransactionMessage {
            transaction: transaction.serialize_for_block(),
        });

        runtime.process_message("peer-1", message).unwrap();
        let mut block = mined_block_with_transaction(transaction);
        block.previous_hash = "invalid".to_string();

        assert!(runtime.accept_received_blocks(vec![block]).is_err());
        assert_eq!(runtime.mempool().len(), 1);
        assert_eq!(runtime.blockchain().blocks.len(), 1);
    }

    #[test]
    fn accepts_blocks_message_and_reconciles_mempool() {
        let mut runtime = runtime();
        let transaction = signed_founder_transaction();

        runtime
            .process_message(
                "peer-1",
                NetworkMessage::Transaction(TransactionMessage {
                    transaction: transaction.serialize_for_block(),
                }),
            )
            .unwrap();

        let block = mined_block_with_transaction(transaction);
        let encoded = crate::blockchain::storage::encode_block(&block).unwrap();

        runtime
            .process_message(
                "peer-1",
                NetworkMessage::Blocks(super::super::message::BlocksMessage {
                    blocks: vec![encoded],
                }),
            )
            .unwrap();

        assert_eq!(runtime.blockchain().blocks.len(), 2);
        assert!(runtime.mempool().is_empty());
    }

    #[test]
    fn malformed_block_in_message_rejects_entire_batch() {
        let mut runtime = runtime();
        let transaction = signed_founder_transaction();

        runtime
            .process_message(
                "peer-1",
                NetworkMessage::Transaction(TransactionMessage {
                    transaction: transaction.serialize_for_block(),
                }),
            )
            .unwrap();

        let block = mined_block_with_transaction(transaction);
        let encoded = crate::blockchain::storage::encode_block(&block).unwrap();

        let result = runtime.process_message(
            "peer-1",
            NetworkMessage::Blocks(super::super::message::BlocksMessage {
                blocks: vec![encoded, vec![1, 2, 3]],
            }),
        );

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(runtime.blockchain().blocks.len(), 1);
        assert_eq!(runtime.mempool().len(), 1);
    }

    #[test]
    fn try_poll_disconnects_peer_after_unsupported_message() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::thread;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let frame = NetworkMessage::Pong(PongMessage { nonce: 7 })
                .serialize_frame()
                .unwrap();
            stream.write_all(&frame).unwrap();
        });

        let mut network = NetworkManager::new();
        network
            .connect("peer-invalid".to_string(), address)
            .unwrap();

        let mut runtime = NodeRuntime::new(crate::test_support::sample_chain(), network).unwrap();
        runtime.start_sync_peer("peer-invalid").unwrap();
        assert!(runtime.sync_sessions.contains_key("peer-invalid"));

        let mut result = None;
        for _ in 0..100 {
            match runtime.try_poll_peer("peer-invalid") {
                Err(error) => {
                    result = Some(error);
                    break;
                }
                Ok(_) => thread::sleep(Duration::from_millis(2)),
            }
        }

        assert_eq!(result.unwrap().kind(), io::ErrorKind::InvalidData);
        assert_eq!(runtime.network().peer_count(), 0);
        assert!(!runtime.sync_sessions.contains_key("peer-invalid"));

        server.join().unwrap();
    }

    #[test]
    fn submits_local_transaction_into_mempool() {
        let mut runtime = runtime();
        let transaction = signed_founder_transaction();

        let queued = runtime
            .submit_local_transaction(transaction.clone())
            .unwrap();

        assert_eq!(queued, 0);
        assert_eq!(runtime.mempool().len(), 1);
        assert_eq!(
            runtime
                .mempool()
                .projected_nonce(&transaction.transaction.sender),
            1
        );
    }

    #[test]
    fn rejects_duplicate_local_transaction() {
        let mut runtime = runtime();
        let transaction = signed_founder_transaction();

        assert_eq!(
            runtime
                .submit_local_transaction(transaction.clone())
                .unwrap(),
            0
        );

        assert!(runtime.submit_local_transaction(transaction).is_err());
        assert_eq!(runtime.mempool().len(), 1);
    }

    #[test]
    fn rejects_invalid_local_transaction_signature() {
        let mut runtime = runtime();
        let mut transaction = signed_founder_transaction();
        transaction.signature[0] ^= 1;

        assert!(runtime.submit_local_transaction(transaction).is_err());
        assert!(runtime.mempool().is_empty());
    }

    #[test]
    fn accepts_valid_transaction_into_mempool() {
        let mut runtime = runtime();
        let transaction = signed_founder_transaction();
        let message = NetworkMessage::Transaction(TransactionMessage {
            transaction: transaction.serialize_for_block(),
        });

        runtime.process_message("peer-1", message).unwrap();

        assert_eq!(runtime.mempool().len(), 1);
        assert_eq!(
            runtime
                .mempool()
                .projected_nonce(&transaction.transaction.sender),
            1
        );
    }

    #[test]
    fn receives_transaction_while_outbound_send_is_blocked() {
        use crate::network::message::PeersMessage;
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let transaction = signed_founder_transaction();
        let frame = NetworkMessage::Transaction(TransactionMessage {
            transaction: transaction.serialize_for_block(),
        })
        .serialize_frame()
        .unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            socket2::SockRef::from(&stream)
                .set_recv_buffer_size(4096)
                .unwrap();
            stream.write_all(&frame).unwrap();
            ready_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });

        let mut network = NetworkManager::new();
        network.connect("peer-1".to_string(), address).unwrap();
        let mut runtime = NodeRuntime::new(crate::test_support::sample_chain(), network).unwrap();

        runtime
            .network
            .get_peer_mut("peer-1")
            .unwrap()
            .set_send_buffer_size_for_test(4096)
            .unwrap();

        let large_message = NetworkMessage::Peers(PeersMessage {
            addresses: vec!["a".repeat(256); 1000],
        });
        runtime.network.queue_to("peer-1", &large_message).unwrap();

        assert!(!runtime.network.flush_pending_send("peer-1").unwrap());
        assert!(
            runtime
                .network
                .get_peer_mut("peer-1")
                .unwrap()
                .has_pending_send()
        );

        ready_rx.recv().unwrap();

        assert!(runtime.try_poll_peer("peer-1").unwrap());
        assert_eq!(runtime.mempool().len(), 1);
        assert!(
            runtime
                .network
                .get_peer_mut("peer-1")
                .unwrap()
                .has_pending_send()
        );

        release_tx.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn rejects_malformed_transaction_message() {
        let mut runtime = runtime();
        let message = NetworkMessage::Transaction(TransactionMessage {
            transaction: vec![1, 2, 3],
        });

        let result = runtime.process_message("peer-1", message);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(runtime.mempool().is_empty());
    }

    #[test]
    fn rejects_unsupported_message() {
        let mut runtime = runtime();

        let result =
            runtime.process_message("peer-1", NetworkMessage::Pong(PongMessage { nonce: 7 }));

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(runtime.mempool().is_empty());
    }

    #[test]
    fn sync_peer_replaces_chain_and_removes_confirmed_mempool_transaction() {
        use crate::network::message::{
            BlocksMessage, HeadersMessage, NetworkMessage, read_message,
        };
        use std::io::Write;
        use std::net::TcpListener;
        use std::thread;

        let transaction = signed_founder_transaction();
        let mut source = crate::test_support::sample_chain();
        let reward_key = SigningKey::from_bytes(&[15u8; 32]);
        let reward_address =
            crate::blockchain::transaction::derive_address(&reward_key.verifying_key());

        source
            .add_block(vec![transaction.clone()], 600, reward_address.clone())
            .unwrap();
        source.add_block(Vec::new(), 1200, reward_address).unwrap();

        let genesis_hash = source.blocks[0].calculate_hash_bytes();
        let headers = source.headers_after_locator(&[genesis_hash], None).unwrap();
        let expected_hashes: Vec<[u8; 32]> = headers.iter().map(|header| header.hash).collect();
        let encoded_blocks: Vec<Vec<u8>> = source.blocks[1..]
            .iter()
            .map(crate::blockchain::storage::encode_block)
            .collect::<Result<_, _>>()
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetHeaders(request) => {
                    assert!(request.locator_hashes.contains(&genesis_hash));
                    assert_eq!(request.stop_hash, None);
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage { headers })
                .serialize_frame()
                .unwrap();
            stream.write_all(&response).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetBlocks(request) => {
                    assert_eq!(request.block_hashes, expected_hashes);
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: encoded_blocks,
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetHeaders(_) => {}
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: Vec::new(),
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut network = NetworkManager::new();
        network
            .connect("peer-runtime-sync".to_string(), address)
            .unwrap();

        let mut runtime = NodeRuntime::new(crate::test_support::sample_chain(), network).unwrap();

        runtime
            .process_message(
                "peer-runtime-sync",
                NetworkMessage::Transaction(TransactionMessage {
                    transaction: transaction.serialize_for_block(),
                }),
            )
            .unwrap();

        assert_eq!(runtime.mempool().len(), 1);

        let replaced = runtime.sync_peer("peer-runtime-sync").unwrap();

        assert!(replaced);
        assert_eq!(runtime.blockchain().blocks.len(), 3);
        assert!(runtime.blockchain().is_valid());
        assert!(runtime.mempool().is_empty());

        server.join().unwrap();
    }

    #[test]
    fn failed_sync_headers_processing_preserves_session() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(300));
        });

        let mut network = NetworkManager::new();
        network
            .connect("peer-sync-error".to_string(), address)
            .unwrap();

        let mut runtime = NodeRuntime::new(crate::test_support::sample_chain(), network).unwrap();

        runtime.start_sync_peer("peer-sync-error").unwrap();

        let invalid_header = super::super::message::BlockHeaderMessage {
            index: 99,
            timestamp: 600,
            previous_hash: [0; 32],
            nonce: 0,
            hash: [0; 32],
        };

        assert!(
            runtime
                .handle_sync_headers("peer-sync-error", vec![invalid_header])
                .is_err()
        );
        assert!(runtime.sync_sessions.contains_key("peer-sync-error"));

        server.join().unwrap();
    }

    #[test]
    fn failed_sync_blocks_processing_preserves_session() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(300));
        });

        let mut network = NetworkManager::new();
        network
            .connect("peer-sync-block-error".to_string(), address)
            .unwrap();

        let mut runtime = NodeRuntime::new(crate::test_support::sample_chain(), network).unwrap();

        runtime.start_sync_peer("peer-sync-block-error").unwrap();

        runtime
            .sync_sessions
            .get_mut("peer-sync-block-error")
            .unwrap()
            .awaiting = SyncAwaiting::Blocks {
            headers: vec![super::super::message::BlockHeaderMessage {
                index: 1,
                timestamp: 600,
                previous_hash: [1; 32],
                nonce: 0,
                hash: [2; 32],
            }],
        };

        assert!(
            runtime
                .handle_sync_blocks("peer-sync-block-error", vec![vec![0]])
                .is_err()
        );
        assert!(runtime.sync_sessions.contains_key("peer-sync-block-error"));

        server.join().unwrap();
    }

    #[test]
    fn incremental_sync_replaces_chain_and_removes_confirmed_mempool_transaction() {
        use crate::network::message::{
            BlocksMessage, HeadersMessage, NetworkMessage, read_message,
        };
        use std::io::Write;
        use std::net::TcpListener;
        use std::thread;

        let transaction = signed_founder_transaction();
        let mut source = crate::test_support::sample_chain();
        let reward_key = SigningKey::from_bytes(&[15u8; 32]);
        let reward_address =
            crate::blockchain::transaction::derive_address(&reward_key.verifying_key());

        source
            .add_block(vec![transaction.clone()], 600, reward_address.clone())
            .unwrap();
        source.add_block(Vec::new(), 1200, reward_address).unwrap();

        let genesis_hash = source.blocks[0].calculate_hash_bytes();
        let headers = source.headers_after_locator(&[genesis_hash], None).unwrap();
        let expected_hashes: Vec<[u8; 32]> = headers.iter().map(|header| header.hash).collect();
        let encoded_blocks: Vec<Vec<u8>> = source.blocks[1..]
            .iter()
            .map(crate::blockchain::storage::encode_block)
            .collect::<Result<_, _>>()
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetHeaders(request) => {
                    assert!(request.locator_hashes.contains(&genesis_hash));
                    assert_eq!(request.stop_hash, None);
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage { headers })
                .serialize_frame()
                .unwrap();
            stream.write_all(&response).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetBlocks(request) => {
                    assert_eq!(request.block_hashes, expected_hashes);
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: encoded_blocks,
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetHeaders(_) => {}
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: Vec::new(),
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut network = NetworkManager::new();
        network
            .connect("peer-runtime-sync".to_string(), address)
            .unwrap();

        let mut runtime = NodeRuntime::new(crate::test_support::sample_chain(), network).unwrap();

        runtime
            .process_message(
                "peer-runtime-sync",
                NetworkMessage::Transaction(TransactionMessage {
                    transaction: transaction.serialize_for_block(),
                }),
            )
            .unwrap();

        assert_eq!(runtime.mempool().len(), 1);

        runtime.start_sync_peer("peer-runtime-sync").unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !runtime.sync_sessions.is_empty() && std::time::Instant::now() < deadline {
            runtime.try_poll_peer("peer-runtime-sync").unwrap();
            thread::sleep(Duration::from_millis(1));
        }

        assert!(
            runtime.sync_sessions.is_empty(),
            "incremental sync did not finish"
        );
        assert_eq!(
            runtime.completed_syncs,
            vec![("peer-runtime-sync".to_string(), true)]
        );
        assert_eq!(runtime.blockchain().blocks.len(), 3);
        assert!(runtime.blockchain().is_valid());
        assert!(runtime.mempool().is_empty());

        server.join().unwrap();
    }

    #[test]
    fn higher_block_announcement_starts_incremental_sync() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
        });

        let mut network = NetworkManager::new();
        network
            .connect("announcement-peer".to_string(), address)
            .unwrap();

        let mut runtime = NodeRuntime::new(crate::test_support::sample_chain(), network).unwrap();

        runtime
            .process_message(
                "announcement-peer",
                NetworkMessage::AnnounceBlock(AnnounceBlockMessage {
                    height: 1,
                    hash: [9; 32],
                }),
            )
            .unwrap();

        assert!(runtime.sync_sessions.contains_key("announcement-peer"));

        drop(runtime);
        server.join().unwrap();
    }

    #[test]
    fn repeated_block_announcement_does_not_restart_sync_but_new_announcement_does() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
        });

        let mut network = NetworkManager::new();
        network
            .connect("announcement-peer".to_string(), address)
            .unwrap();
        let mut runtime = NodeRuntime::new(crate::test_support::sample_chain(), network).unwrap();

        let repeated = NetworkMessage::AnnounceBlock(AnnounceBlockMessage {
            height: 1,
            hash: [9; 32],
        });

        runtime
            .process_message("announcement-peer", repeated.clone())
            .unwrap();
        assert!(runtime.sync_sessions.contains_key("announcement-peer"));

        runtime.sync_sessions.remove("announcement-peer");
        runtime
            .network
            .flush_pending_send("announcement-peer")
            .unwrap();
        runtime
            .process_message("announcement-peer", repeated)
            .unwrap();
        assert!(!runtime.sync_sessions.contains_key("announcement-peer"));

        runtime
            .process_message(
                "announcement-peer",
                NetworkMessage::AnnounceBlock(AnnounceBlockMessage {
                    height: 2,
                    hash: [10; 32],
                }),
            )
            .unwrap();
        assert!(runtime.sync_sessions.contains_key("announcement-peer"));

        drop(runtime);
        server.join().unwrap();
    }

    #[test]
    fn announces_mined_block_to_connected_peer() {
        use std::thread;

        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let blockchain = crate::test_support::sample_chain();
            let mut manager = NetworkManager::new();

            manager
                .connect_and_handshake(
                    "announcement-peer".to_string(),
                    address,
                    &blockchain,
                    &HandshakeConfig::new([2; 32]),
                    Duration::from_secs(5),
                )
                .unwrap();

            let deadline = Instant::now() + Duration::from_secs(5);

            loop {
                assert!(
                    Instant::now() < deadline,
                    "Timed out waiting for block announcement"
                );

                match manager.try_receive_from("announcement-peer").unwrap() {
                    Some(message @ NetworkMessage::AnnounceBlock(_)) => break message,
                    Some(_) | None => thread::sleep(Duration::from_millis(5)),
                }
            }
        });

        let mut runtime = NodeRuntime::new(blockchain, NetworkManager::new()).unwrap();
        let config = HandshakeConfig::new([1; 32]);
        let deadline = Instant::now() + Duration::from_secs(5);

        while runtime.network().peer_count() == 0 {
            let report = runtime
                .poll_network_once(&listener, &config, Duration::from_secs(5))
                .unwrap();

            assert!(report.peer_errors.is_empty());
            assert!(report.incoming_error.is_none());
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }

        let expected_hash = [7u8; 32];
        let hash_text = "07".repeat(32);

        assert!(
            runtime
                .announce_new_block(1, &hash_text)
                .unwrap()
                .is_empty()
        );

        let report = runtime
            .poll_network_once(&listener, &config, Duration::from_secs(5))
            .unwrap();

        assert!(report.peer_errors.is_empty());
        assert!(report.incoming_error.is_none());

        let received = client.join().unwrap();

        assert_eq!(
            received,
            NetworkMessage::AnnounceBlock(AnnounceBlockMessage {
                height: 1,
                hash: expected_hash,
            })
        );
    }

    #[test]
    fn matching_tip_announcement_does_not_start_sync() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
        });

        let mut network = NetworkManager::new();
        network
            .connect("announcement-peer".to_string(), address)
            .unwrap();

        let mut runtime = NodeRuntime::new(crate::test_support::sample_chain(), network).unwrap();

        let tip = runtime.blockchain().blocks.last().unwrap();
        let height = tip.index;
        let hash = tip.calculate_hash_bytes();

        runtime
            .process_message(
                "announcement-peer",
                NetworkMessage::AnnounceBlock(AnnounceBlockMessage { height, hash }),
            )
            .unwrap();

        assert!(!runtime.sync_sessions.contains_key("announcement-peer"));

        drop(runtime);
        server.join().unwrap();
    }
}
