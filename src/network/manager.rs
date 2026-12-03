use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::identity_store::IdentityStore;
use super::listener::NodeListener;
use super::peer::Peer;
use super::security::TokenBucket;
use crate::blockchain::time::MAX_FUTURE_BLOCK_TIME_SECS;

fn hash_bytes_match_hex(bytes: &[u8; 32], hex: &str) -> bool {
    if hex.len() != 64 {
        return false;
    }

    let encoded = hex.as_bytes();

    for (index, byte) in bytes.iter().enumerate() {
        let high = b"0123456789abcdef"[(byte >> 4) as usize];
        let low = b"0123456789abcdef"[(byte & 0x0f) as usize];

        if encoded[index * 2] != high || encoded[index * 2 + 1] != low {
            return false;
        }
    }

    true
}

pub(crate) fn block_matches_header(
    block: &crate::blockchain::Block,
    header: &super::message::BlockHeaderMessage,
) -> bool {
    block.index == header.index
        && block.timestamp == header.timestamp
        && block.nonce == header.nonce
        && hash_bytes_match_hex(&header.previous_hash, &block.previous_hash)
        && block.calculate_hash_bytes() == header.hash
}

pub const MAX_ACTIVE_PEERS: usize = 32;
const DNS_WORKERS: usize = 2;
const DNS_QUEUE_CAPACITY: usize = 64;

struct DnsResolveRequest {
    id: String,
    generation: u64,
    address: String,
    deadline: Instant,
    result_sender: mpsc::SyncSender<DnsResolveResult>,
}

struct DnsResolveResult {
    id: String,
    generation: u64,
    result: Result<Vec<SocketAddr>, String>,
}

fn shared_dns_request_sender() -> mpsc::SyncSender<DnsResolveRequest> {
    static DNS_REQUEST_SENDER: OnceLock<mpsc::SyncSender<DnsResolveRequest>> = OnceLock::new();

    DNS_REQUEST_SENDER
        .get_or_init(|| {
            let (request_sender, request_receiver) =
                mpsc::sync_channel::<DnsResolveRequest>(DNS_QUEUE_CAPACITY);
            let shared_receiver = Arc::new(Mutex::new(request_receiver));

            for _ in 0..DNS_WORKERS {
                let request_receiver = Arc::clone(&shared_receiver);

                thread::spawn(move || {
                    loop {
                        let request = match request_receiver.lock() {
                            Ok(receiver) => receiver.recv(),
                            Err(_) => return,
                        };

                        let Ok(request) = request else {
                            return;
                        };

                        let DnsResolveRequest {
                            id,
                            generation,
                            address,
                            deadline,
                            result_sender,
                        } = request;

                        if Instant::now() >= deadline {
                            continue;
                        }

                        let result = address
                            .as_str()
                            .to_socket_addrs()
                            .map(|addresses| addresses.collect::<Vec<_>>())
                            .map_err(|error| error.to_string());

                        match result_sender.try_send(DnsResolveResult {
                            id,
                            generation,
                            result,
                        }) {
                            Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
                            Err(mpsc::TrySendError::Disconnected(_)) => {}
                        }
                    }
                });
            }

            request_sender
        })
        .clone()
}
pub const MAX_PEERS_PER_IP: usize = 3;
const MAX_LEARNED_ADDRESSES_PER_SOURCE: usize = 50;
const MAX_LEARNED_SOURCES_PER_ADDRESS: usize = 16;
const LEARNED_ADDRESS_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
pub const MIN_TIME_OFFSET_SAMPLES: usize = 5;
pub const MAX_PEER_TIME_OFFSET_SECS: i64 = 70 * 60;

pub const DEFAULT_RECEIVE_TIMEOUT: Duration = Duration::from_secs(150);

const IP_BUCKET_CAPACITY: u64 = 300;
const IP_BUCKET_REFILL_PER_SECOND: u64 = 50;
const MAX_TRACKED_IPS: usize = 4096;
const IP_STATE_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const IP_BAN_DURATIONS: [Duration; 5] = [
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
    Duration::from_secs(6 * 60 * 60),
    Duration::from_secs(24 * 60 * 60),
];

struct IpRateState {
    bucket: TokenBucket,
    last_seen: Instant,
    violation_strikes: u8,
    banned_until: Option<Instant>,
}

impl IpRateState {
    fn new() -> Self {
        Self {
            bucket: TokenBucket::new(IP_BUCKET_CAPACITY, IP_BUCKET_REFILL_PER_SECOND),
            last_seen: Instant::now(),
            violation_strikes: 0,
            banned_until: None,
        }
    }

    fn ban_remaining(&self, now: Instant) -> Option<Duration> {
        self.banned_until
            .filter(|until| *until > now)
            .map(|until| until.saturating_duration_since(now))
    }

    fn record_violation(&mut self, now: Instant) -> Duration {
        if let Some(remaining) = self.ban_remaining(now) {
            return remaining;
        }

        self.violation_strikes = self.violation_strikes.saturating_add(1).min(5);
        let duration = IP_BAN_DURATIONS[usize::from(self.violation_strikes - 1)];
        self.banned_until = now.checked_add(duration);
        duration
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ipv6) => ipv6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ipv6)),
        other => other,
    }
}

fn is_publicly_advertisable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            let private = o[0] == 10
                || o[0] == 172 && (16..=31).contains(&o[1])
                || o[0] == 192 && o[1] == 168;
            let special = o[0] == 0
                || o[0] == 100 && (64..=127).contains(&o[1])
                || o[0] == 127
                || o[0] == 169 && o[1] == 254
                || o[0] == 192 && o[1] == 0 && o[2] == 0
                || o[0] == 192 && o[1] == 0 && o[2] == 2
                || o[0] == 192 && o[1] == 88 && o[2] == 99
                || o[0] == 198 && (o[1] == 18 || o[1] == 19)
                || o[0] == 198 && o[1] == 51 && o[2] == 100
                || o[0] == 203 && o[1] == 0 && o[2] == 113
                || o[0] >= 224;
            !private && !special
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let global_unicast = s[0] & 0xe000 == 0x2000;
            let special = s[0] == 0x2001 && (s[1] & 0xfe00 == 0 || s[1] == 0x0db8)
                || s[0] == 0x2002
                || s[0] == 0x3fff && s[1] & 0xf000 == 0;
            global_unicast && !special
        }
    }
}

fn normalize_peer_address(address: &str) -> Option<String> {
    if address.is_empty() || address.len() > super::message::MAX_PEER_ADDRESS_LENGTH {
        return None;
    }

    let socket_address = address.parse::<SocketAddr>().ok()?;
    if socket_address.port() == 0 {
        return None;
    }

    let ip = normalize_ip(socket_address.ip());
    let reserved = match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            octets[0] == 169 && octets[1] == 254
                || octets[0] == 192 && octets[1] == 0 && octets[2] == 2
                || octets[0] == 198 && octets[1] == 51 && octets[2] == 100
                || octets[0] == 203 && octets[1] == 0 && octets[2] == 113
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            segments[0] & 0xffc0 == 0xfe80 || segments[0] == 0x2001 && segments[1] == 0x0db8
        }
    };

    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || reserved {
        return None;
    }

    Some(SocketAddr::new(ip, socket_address.port()).to_string())
}

fn calculate_adjusted_time(local_now: u64, offsets: impl IntoIterator<Item = i64>) -> u64 {
    let mut offsets: Vec<i64> = offsets.into_iter().collect();

    if offsets.len() < MIN_TIME_OFFSET_SAMPLES {
        return local_now;
    }

    offsets.sort_unstable();

    let middle = offsets.len() / 2;
    let median_offset = if offsets.len().is_multiple_of(2) {
        (i128::from(offsets[middle - 1]) + i128::from(offsets[middle])) / 2
    } else {
        i128::from(offsets[middle])
    };

    let adjusted = i128::from(local_now) + median_offset;
    adjusted.clamp(0, i128::from(u64::MAX)) as u64
}

struct PendingResolution {
    generation: u64,
    deadline: Instant,
}

struct PendingConnect {
    id: String,
    socket: Socket,
    ip: IpAddr,
    config: super::handshake::HandshakeConfig,
    local_version: super::message::VersionMessage,
    started_at: u64,
    deadline: Instant,
}

struct PendingHandshake {
    id: String,
    peer: Peer,
    ip: IpAddr,
    config: super::handshake::HandshakeConfig,
    local_version: super::message::VersionMessage,
    remote_version: Option<super::message::VersionMessage>,
    local_auth: Option<super::message::AuthInitMessage>,
    remote_auth: Option<super::message::AuthInitMessage>,
    transcript: Option<Vec<u8>>,
    local_proof_sent: bool,
    started_at: u64,
    deadline: Instant,
}

pub struct NetworkManager {
    peers: HashMap<String, Peer>,
    pending_handshakes: HashMap<String, PendingHandshake>,
    pending_connects: HashMap<String, PendingConnect>,
    dns_request_sender: mpsc::SyncSender<DnsResolveRequest>,
    dns_result_sender: mpsc::SyncSender<DnsResolveResult>,
    dns_result_receiver: mpsc::Receiver<DnsResolveResult>,
    pending_resolutions: HashMap<String, PendingResolution>,
    next_dns_generation: u64,
    address_book: HashMap<String, String>,
    learned_address_sources: HashMap<String, HashSet<IpAddr>>,
    learned_address_seen_at: HashMap<String, Instant>,
    peer_time_offsets: HashMap<String, i64>,
    peer_node_ids: HashMap<String, [u8; 32]>,
    identity_store: Option<IdentityStore>,
    peer_ips: HashMap<String, IpAddr>,
    ip_connection_counts: HashMap<IpAddr, usize>,
    ip_rate_limits: HashMap<IpAddr, IpRateState>,
}

impl NetworkManager {
    pub fn expire_stale_learned_addresses(&mut self) -> usize {
        let now = Instant::now();
        let mut protected_ips: HashSet<IpAddr> = self.peer_ips.values().copied().collect();

        protected_ips.extend(self.pending_connects.values().map(|pending| pending.ip));
        protected_ips.extend(self.pending_handshakes.values().map(|pending| pending.ip));

        protected_ips.extend(self.peers.values().filter_map(|peer| {
            peer.remote_addr()
                .ok()
                .map(|address| normalize_ip(address.ip()))
        }));

        let expired: Vec<String> = self
            .learned_address_seen_at
            .iter()
            .filter_map(|(address, seen_at)| {
                let stale = now.duration_since(*seen_at) >= LEARNED_ADDRESS_RETENTION;
                let protected = address
                    .parse::<SocketAddr>()
                    .ok()
                    .is_some_and(|socket| protected_ips.contains(&normalize_ip(socket.ip())));

                (stale && !protected).then_some(address.clone())
            })
            .collect();

        for address in &expired {
            self.address_book.remove(address);
            self.learned_address_sources.remove(address);
            self.learned_address_seen_at.remove(address);
        }

        expired.len()
    }

    fn remove_peer(&mut self, id: &str) -> Option<Peer> {
        self.peer_time_offsets.remove(id);
        self.peer_node_ids.remove(id);
        let peer = self.peers.remove(id);
        let ip = self.peer_ips.remove(id).or_else(|| {
            peer.as_ref()
                .and_then(|peer| peer.remote_addr().ok())
                .map(|address| normalize_ip(address.ip()))
        });

        if let Some(ip) = ip {
            let remove_entry = if let Some(count) = self.ip_connection_counts.get_mut(&ip) {
                *count = count.saturating_sub(1);
                *count == 0
            } else {
                false
            };

            if remove_entry {
                self.ip_connection_counts.remove(&ip);
            }
        }

        peer
    }

    fn check_ip_ban(&self, ip: IpAddr) -> io::Result<()> {
        let now = Instant::now();
        if let Some(remaining) = self
            .ip_rate_limits
            .get(&ip)
            .and_then(|state| state.ban_remaining(now))
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "IP temporarily banned for {} seconds",
                    remaining.as_secs().max(1)
                ),
            ));
        }
        Ok(())
    }

    fn disconnect_peers_for_ip(&mut self, ip: IpAddr) {
        let mut ids: HashSet<String> = self
            .peer_ips
            .iter()
            .filter_map(|(id, peer_ip)| (*peer_ip == ip).then_some(id.clone()))
            .collect();

        ids.extend(self.peers.iter().filter_map(|(id, peer)| {
            peer.remote_addr()
                .ok()
                .map(|address| normalize_ip(address.ip()))
                .filter(|peer_ip| *peer_ip == ip)
                .map(|_| id.clone())
        }));

        for id in ids {
            self.remove_peer(&id);
        }

        self.pending_handshakes
            .retain(|_, pending| pending.ip != ip);
        self.pending_connects.retain(|_, pending| pending.ip != ip);
    }

    fn record_ip_violation(&mut self, ip: IpAddr) -> Option<Duration> {
        let now = Instant::now();
        let duration = self.ip_rate_limits.get_mut(&ip).map(|state| {
            state.last_seen = now;
            state.record_violation(now)
        });

        self.disconnect_peers_for_ip(ip);
        duration
    }

    fn ensure_ip_rate_state(&mut self, ip: IpAddr) -> io::Result<()> {
        let now = Instant::now();

        if let Some(state) = self.ip_rate_limits.get_mut(&ip) {
            state.last_seen = now;
            return Ok(());
        }

        if self.ip_rate_limits.len() >= MAX_TRACKED_IPS {
            let mut active_ips: HashSet<IpAddr> = self
                .ip_connection_counts
                .iter()
                .filter_map(|(ip, count)| (*count > 0).then_some(*ip))
                .collect();
            active_ips.extend(self.pending_handshakes.values().map(|pending| pending.ip));
            active_ips.extend(self.pending_connects.values().map(|pending| pending.ip));

            self.ip_rate_limits.retain(|tracked_ip, state| {
                active_ips.contains(tracked_ip)
                    || state.ban_remaining(now).is_some()
                    || now.saturating_duration_since(state.last_seen) < IP_STATE_RETENTION
            });
        }

        if self.ip_rate_limits.len() >= MAX_TRACKED_IPS {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "IP rate-limit state capacity reached",
            ));
        }

        self.ip_rate_limits.insert(ip, IpRateState::new());
        Ok(())
    }

    fn validate_peer_ip(&self, ip: IpAddr) -> io::Result<()> {
        let active = self.ip_connection_counts.get(&ip).copied().unwrap_or(0);
        let pending = self
            .pending_handshakes
            .values()
            .filter(|handshake| handshake.ip == ip)
            .count();
        let connecting = self
            .pending_connects
            .values()
            .filter(|connection| connection.ip == ip)
            .count();

        if active.saturating_add(pending).saturating_add(connecting) >= MAX_PEERS_PER_IP {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "maximum connections per IP reached",
            ));
        }

        Ok(())
    }

    fn connect_peer_with_admission<A: ToSocketAddrs>(
        &mut self,
        id: &str,
        address: A,
    ) -> io::Result<(Peer, IpAddr)> {
        self.validate_new_peer(id)?;

        let addresses: Vec<SocketAddr> = address.to_socket_addrs()?.collect();
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no socket addresses resolved",
            ));
        }

        let mut last_error = None;

        for socket_address in addresses {
            let ip = normalize_ip(socket_address.ip());

            let admission = self
                .check_ip_ban(ip)
                .and_then(|()| self.validate_peer_ip(ip))
                .and_then(|()| self.ensure_ip_rate_state(ip));

            if let Err(error) = admission {
                last_error = Some(error);
                continue;
            }

            match Peer::connect(socket_address) {
                Ok(peer) => {
                    let connected_ip = normalize_ip(peer.remote_addr()?.ip());
                    if connected_ip != ip {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "connected peer IP differs from admitted address",
                        ));
                    }
                    return Ok((peer, ip));
                }
                Err(error) => last_error = Some(error),
            }
        }

        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no eligible peer address available",
            )
        }))
    }

    fn validate_remote_node_id(&self, id: &str, node_id: &[u8; 32]) -> io::Result<()> {
        if self
            .peer_node_ids
            .iter()
            .any(|(peer_id, existing)| peer_id != id && existing == node_id)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "remote node ID is already connected",
            ));
        }
        Ok(())
    }

    fn register_peer_with_node_id(
        &mut self,
        id: String,
        peer: Peer,
        node_id: [u8; 32],
    ) -> io::Result<()> {
        self.validate_remote_node_id(&id, &node_id)?;
        self.register_peer(id.clone(), peer)?;
        self.peer_node_ids.insert(id, node_id);
        Ok(())
    }

    fn register_peer(&mut self, id: String, peer: Peer) -> io::Result<()> {
        self.validate_new_peer(&id)?;
        let ip = normalize_ip(peer.remote_addr()?.ip());
        self.check_ip_ban(ip)?;
        self.validate_peer_ip(ip)?;

        let count = self
            .ip_connection_counts
            .get(&ip)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| io::Error::other("IP connection count overflow"))?;

        self.ensure_ip_rate_state(ip)?;
        self.ip_connection_counts.insert(ip, count);
        self.peer_ips.insert(id.clone(), ip);
        self.peers.insert(id, peer);
        Ok(())
    }

    fn validate_new_peer(&self, id: &str) -> io::Result<()> {
        if self.peers.contains_key(id)
            || self.pending_handshakes.contains_key(id)
            || self.pending_connects.contains_key(id)
            || self.pending_resolutions.contains_key(id)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "peer id already connected or pending",
            ));
        }

        if self.peers.len()
            + self.pending_handshakes.len()
            + self.pending_connects.len()
            + self.pending_resolutions.len()
            >= MAX_ACTIVE_PEERS
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "maximum active peer count reached",
            ));
        }

        Ok(())
    }

    pub fn new_with_identity_store(path: impl AsRef<std::path::Path>) -> io::Result<Self> {
        let identity_store = IdentityStore::load(path)?;
        let mut manager = Self::new();
        manager.identity_store = Some(identity_store);
        Ok(manager)
    }

    pub fn new() -> Self {
        let (result_sender, result_receiver) =
            mpsc::sync_channel::<DnsResolveResult>(DNS_QUEUE_CAPACITY);
        let request_sender = shared_dns_request_sender();

        Self {
            peers: HashMap::new(),
            pending_handshakes: HashMap::new(),
            pending_connects: HashMap::new(),
            dns_request_sender: request_sender,
            dns_result_sender: result_sender,
            dns_result_receiver: result_receiver,
            pending_resolutions: HashMap::new(),
            next_dns_generation: 1,
            address_book: HashMap::new(),
            learned_address_sources: HashMap::new(),
            learned_address_seen_at: HashMap::new(),
            peer_time_offsets: HashMap::new(),
            peer_node_ids: HashMap::new(),
            identity_store: None,
            peer_ips: HashMap::new(),
            ip_connection_counts: HashMap::new(),
            ip_rate_limits: HashMap::new(),
        }
    }

    pub fn connect<A: ToSocketAddrs>(&mut self, id: String, address: A) -> io::Result<()> {
        let (peer, _) = self.connect_peer_with_admission(&id, address)?;
        self.register_peer(id, peer)
    }

    pub fn start_outbound_connect<A: ToSocketAddrs>(
        &mut self,
        id: String,
        address: A,
        blockchain: &crate::blockchain::Blockchain,
        config: &super::handshake::HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<()> {
        self.validate_new_peer(&id)?;

        let addresses: Vec<SocketAddr> = address.to_socket_addrs()?.collect();
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no socket addresses resolved",
            ));
        }

        let local_version = config
            .local_version(blockchain)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| io::Error::other(error.to_string()))?
            .as_secs();
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "connection timeout is too large",
            )
        })?;

        let mut last_error = None;

        for address in addresses {
            let ip = normalize_ip(address.ip());
            let admission = self
                .check_ip_ban(ip)
                .and_then(|()| self.validate_peer_ip(ip))
                .and_then(|()| self.ensure_ip_rate_state(ip));

            if let Err(error) = admission {
                last_error = Some(error);
                continue;
            }

            let domain = if address.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            };

            let socket = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
                Ok(socket) => socket,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };

            if let Err(error) = socket.set_nonblocking(true) {
                last_error = Some(error);
                continue;
            }

            let connect_result = socket.connect(&SockAddr::from(address));
            let pending = match connect_result {
                Ok(()) => true,
                Err(ref error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::Interrupted
                        || matches!(
                            error.raw_os_error(),
                            Some(libc::EINPROGRESS) | Some(libc::EALREADY)
                        ) =>
                {
                    true
                }
                Err(error) => {
                    last_error = Some(error);
                    false
                }
            };

            if !pending {
                continue;
            }

            self.pending_connects.insert(
                id.clone(),
                PendingConnect {
                    id,
                    socket,
                    ip,
                    config: config.clone(),
                    local_version,
                    started_at,
                    deadline,
                },
            );
            return Ok(());
        }

        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no eligible peer address available",
            )
        }))
    }

    pub fn start_outbound_connect_address(
        &mut self,
        id: String,
        address: &str,
        blockchain: &crate::blockchain::Blockchain,
        config: &super::handshake::HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<()> {
        if let Ok(socket_address) = address.parse::<SocketAddr>() {
            return self.start_outbound_connect(id, socket_address, blockchain, config, timeout);
        }

        self.validate_new_peer(&id)?;

        if address.is_empty() || address.len() > 300 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid peer address",
            ));
        }

        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "connection timeout is too large",
            )
        })?;

        let generation = self.next_dns_generation;
        let next_generation = generation.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::Other, "DNS request generation exhausted")
        })?;

        self.dns_request_sender
            .try_send(DnsResolveRequest {
                id: id.clone(),
                generation,
                address: address.to_string(),
                deadline,
                result_sender: self.dns_result_sender.clone(),
            })
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => {
                    io::Error::new(io::ErrorKind::WouldBlock, "DNS resolution queue is full")
                }
                mpsc::TrySendError::Disconnected(_) => {
                    io::Error::new(io::ErrorKind::BrokenPipe, "DNS workers are unavailable")
                }
            })?;

        self.next_dns_generation = next_generation;
        self.pending_resolutions.insert(
            id,
            PendingResolution {
                generation,
                deadline,
            },
        );

        Ok(())
    }

    pub fn poll_pending_resolutions(
        &mut self,
        blockchain: &crate::blockchain::Blockchain,
        config: &super::handshake::HandshakeConfig,
    ) -> Vec<(String, io::Error)> {
        let mut errors = Vec::new();

        loop {
            let result = match self.dns_result_receiver.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) | Err(mpsc::TryRecvError::Disconnected) => break,
            };

            let Some(pending) = self.pending_resolutions.get(&result.id) else {
                continue;
            };

            if pending.generation != result.generation {
                continue;
            }

            let deadline = pending.deadline;
            self.pending_resolutions.remove(&result.id);

            if Instant::now() >= deadline {
                errors.push((
                    result.id,
                    io::Error::new(io::ErrorKind::TimedOut, "peer DNS resolution timed out"),
                ));
                continue;
            }

            let addresses = match result.result {
                Ok(addresses) if !addresses.is_empty() => addresses,
                Ok(_) => {
                    errors.push((
                        result.id,
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "DNS returned no socket addresses",
                        ),
                    ));
                    continue;
                }
                Err(message) => {
                    errors.push((
                        result.id,
                        io::Error::new(io::ErrorKind::AddrNotAvailable, message),
                    ));
                    continue;
                }
            };

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                errors.push((
                    result.id,
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "peer connection timed out during DNS resolution",
                    ),
                ));
                continue;
            }

            if let Err(error) = self.start_outbound_connect(
                result.id.clone(),
                addresses.as_slice(),
                blockchain,
                config,
                remaining,
            ) {
                errors.push((result.id, error));
            }
        }

        let now = Instant::now();
        let expired: Vec<String> = self
            .pending_resolutions
            .iter()
            .filter_map(|(id, pending)| (now >= pending.deadline).then_some(id.clone()))
            .collect();

        for id in expired {
            self.pending_resolutions.remove(&id);
            errors.push((
                id,
                io::Error::new(io::ErrorKind::TimedOut, "peer DNS resolution timed out"),
            ));
        }

        errors
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn peer_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.peers.keys().cloned().collect();
        ids.sort_unstable();
        ids
    }

    pub fn adjusted_time(&self) -> io::Result<u64> {
        let local_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| io::Error::other(error.to_string()))?
            .as_secs();

        Ok(calculate_adjusted_time(
            local_now,
            self.peer_time_offsets.values().copied(),
        ))
    }

    pub fn add_peer_address(&mut self, id: String, address: String) -> bool {
        if id.is_empty()
            || id.len() > super::message::MAX_PEER_ADDRESS_LENGTH
            || self.address_book.contains_key(&id)
        {
            return false;
        }

        let Some(normalized_address) = normalize_peer_address(&address) else {
            return false;
        };

        if self
            .address_book
            .values()
            .any(|existing| existing == &normalized_address)
            || self.address_book.len() >= 1000
        {
            return false;
        }

        self.address_book.insert(id, normalized_address);
        true
    }

    fn add_peer_address_from(&mut self, source_ip: IpAddr, address: String) -> bool {
        let source_ip = normalize_ip(source_ip);
        let Some(normalized_address) = normalize_peer_address(&address) else {
            return false;
        };

        let already_known = self
            .address_book
            .values()
            .any(|existing| existing == &normalized_address);

        let source_already_known = self
            .learned_address_sources
            .get(&normalized_address)
            .is_some_and(|sources| sources.contains(&source_ip));

        if !source_already_known {
            let address_source_count = self
                .learned_address_sources
                .get(&normalized_address)
                .map_or(0, HashSet::len);

            if address_source_count >= MAX_LEARNED_SOURCES_PER_ADDRESS {
                return false;
            }

            let source_count = self
                .learned_address_sources
                .values()
                .filter(|sources| sources.contains(&source_ip))
                .count();

            if source_count >= MAX_LEARNED_ADDRESSES_PER_SOURCE {
                return false;
            }
        }

        if !already_known {
            if self.address_book.len() >= 1000 {
                return false;
            }
            self.address_book
                .insert(normalized_address.clone(), normalized_address.clone());
        }

        self.learned_address_sources
            .entry(normalized_address.clone())
            .or_default()
            .insert(source_ip);

        if !already_known
            || self
                .learned_address_seen_at
                .contains_key(&normalized_address)
        {
            self.learned_address_seen_at
                .insert(normalized_address, Instant::now());
        }

        true
    }

    pub fn remove_peer_address(&mut self, id: &str) -> bool {
        if let Some(address) = self.address_book.remove(id) {
            self.learned_address_sources.remove(&address);
            true
        } else {
            false
        }
    }

    pub fn peer_addresses(&self) -> Vec<String> {
        self.address_book.values().cloned().collect()
    }

    pub fn address_count(&self) -> usize {
        self.address_book.len()
    }

    pub fn disconnect(&mut self, id: &str) -> bool {
        self.remove_peer(id).is_some()
    }

    #[cfg(test)]
    pub(crate) fn get_peer_mut(&mut self, id: &str) -> Option<&mut Peer> {
        self.peers.get_mut(id)
    }

    pub fn queue_to(
        &mut self,
        id: &str,
        message: &super::message::NetworkMessage,
    ) -> io::Result<()> {
        let result = match self.peers.get_mut(id) {
            Some(peer) => peer.queue_message(message),
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "peer not found",
            )),
        };

        if result
            .as_ref()
            .is_err_and(|error| error.kind() != io::ErrorKind::WouldBlock)
        {
            self.remove_peer(id);
        }

        result
    }

    pub fn has_pending_send(&self, id: &str) -> bool {
        self.peers
            .get(id)
            .is_some_and(|peer| peer.has_pending_send())
    }

    pub fn has_pending_connection(&self, id: &str) -> bool {
        self.pending_connects.contains_key(id)
            || self.pending_handshakes.contains_key(id)
            || self.pending_resolutions.contains_key(id)
    }

    pub fn flush_pending_send(&mut self, id: &str) -> io::Result<bool> {
        let result = match self.peers.get_mut(id) {
            Some(peer) => peer.try_flush_pending_send(),
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "peer not found",
            )),
        };

        if result.is_err() {
            self.remove_peer(id);
        }

        result
    }

    pub fn send_to(
        &mut self,
        id: &str,
        message: &super::message::NetworkMessage,
    ) -> io::Result<()> {
        let result = match self.peers.get_mut(id) {
            Some(peer) => peer.send(message),
            None => {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "peer not found",
                ));
            }
        };

        if result.is_err() {
            self.remove_peer(id);
        }

        result
    }

    pub fn receive_from(&mut self, id: &str) -> io::Result<super::message::NetworkMessage> {
        self.receive_from_with_timeout(id, DEFAULT_RECEIVE_TIMEOUT)
    }

    pub fn receive_from_with_timeout(
        &mut self,
        id: &str,
        timeout: Duration,
    ) -> io::Result<super::message::NetworkMessage> {
        let ip = match self.peer_ips.get(id).copied() {
            Some(ip) => ip,
            None => {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "peer IP not registered",
                ));
            }
        };

        let missing_ip_rate_state = !self.ip_rate_limits.contains_key(&ip);

        let result = match self.ip_rate_limits.get_mut(&ip) {
            Some(state) => {
                state.last_seen = Instant::now();
                match self.peers.get_mut(id) {
                    Some(peer) => peer.receive_with_ip_bucket(timeout, &mut state.bucket),
                    None => Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "peer not found",
                    )),
                }
            }
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "peer IP rate state not registered",
            )),
        };

        if let Err(error) = &result {
            if super::security::is_message_rate_limit_error(error) {
                self.record_ip_violation(ip);
            } else if missing_ip_rate_state {
                self.disconnect_peers_for_ip(ip);
            } else {
                self.remove_peer(id);
            }
        }
        result
    }

    pub fn try_receive_from(
        &mut self,
        id: &str,
    ) -> io::Result<Option<super::message::NetworkMessage>> {
        let ip = match self.peer_ips.get(id).copied() {
            Some(ip) => ip,
            None => {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "peer IP not registered",
                ));
            }
        };

        if !self.ip_rate_limits.contains_key(&ip) {
            self.disconnect_peers_for_ip(ip);
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "peer IP rate state not registered",
            ));
        }

        let result = {
            let state = self.ip_rate_limits.get_mut(&ip).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "peer IP rate state not registered",
                )
            })?;

            state.last_seen = Instant::now();

            match self.peers.get_mut(id) {
                Some(peer) => peer.try_receive_with_ip_bucket(&mut state.bucket),
                None => Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "peer not found",
                )),
            }
        };

        if let Err(error) = &result {
            if super::security::is_message_rate_limit_error(error) {
                self.record_ip_violation(ip);
            } else {
                self.remove_peer(id);
            }
        }

        result
    }

    pub fn respond_to_request(
        &mut self,
        id: &str,
        request: super::message::NetworkMessage,
        blockchain: &crate::blockchain::Blockchain,
    ) -> io::Result<()> {
        self.respond_to_request_inner(id, request, blockchain, false)
    }

    pub fn respond_to_request_queued(
        &mut self,
        id: &str,
        request: super::message::NetworkMessage,
        blockchain: &crate::blockchain::Blockchain,
    ) -> io::Result<()> {
        self.respond_to_request_inner(id, request, blockchain, true)
    }

    fn send_response(
        &mut self,
        id: &str,
        response: &super::message::NetworkMessage,
        queued: bool,
    ) -> io::Result<()> {
        if queued {
            self.queue_to(id, response)
        } else {
            self.send_to(id, response)
        }
    }

    fn respond_to_request_inner(
        &mut self,
        id: &str,
        request: super::message::NetworkMessage,
        blockchain: &crate::blockchain::Blockchain,
        queued: bool,
    ) -> io::Result<()> {
        if let Err(error) = request.validate_limits() {
            self.remove_peer(id);
            return Err(io::Error::new(io::ErrorKind::InvalidData, error));
        }

        let result = (|| -> io::Result<()> {
            match request {
                super::message::NetworkMessage::GetHeaders(request) => {
                    let headers = blockchain
                        .headers_after_locator(&request.locator_hashes, request.stop_hash)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

                    let response =
                        super::message::NetworkMessage::Headers(super::message::HeadersMessage {
                            headers,
                        });
                    self.send_response(id, &response, queued)
                }
                super::message::NetworkMessage::GetBlocks(request) => {
                    let mut blocks = Vec::with_capacity(request.block_hashes.len());
                    let mut total_size = 4usize;

                    for requested_hash in request.block_hashes {
                        let block = blockchain
                            .blocks
                            .iter()
                            .find(|block| block.calculate_hash_bytes() == requested_hash)
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "requested block hash not found",
                                )
                            })?;

                        let encoded = crate::blockchain::storage::encode_block(block)
                            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

                        total_size = total_size
                            .checked_add(4)
                            .and_then(|size| size.checked_add(encoded.len()))
                            .filter(|size| *size <= super::message::MAX_MESSAGE_SIZE)
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "block response exceeds message size limit",
                                )
                            })?;

                        blocks.push(encoded);
                    }

                    let response =
                        super::message::NetworkMessage::Blocks(super::message::BlocksMessage {
                            blocks,
                        });
                    self.send_response(id, &response, queued)
                }
                super::message::NetworkMessage::GetPeers(_) => {
                    let addresses = self
                        .peer_addresses()
                        .into_iter()
                        .filter(|address| {
                            address
                                .parse::<SocketAddr>()
                                .map(|socket_address| {
                                    is_publicly_advertisable_ip(normalize_ip(socket_address.ip()))
                                })
                                .unwrap_or(false)
                        })
                        .collect();

                    let response =
                        super::message::NetworkMessage::Peers(super::message::PeersMessage {
                            addresses,
                        });
                    self.send_response(id, &response, queued)
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported request message",
                )),
            }
        })();

        if result
            .as_ref()
            .is_err_and(|error| error.kind() != io::ErrorKind::WouldBlock)
        {
            self.remove_peer(id);
        }

        result
    }

    pub fn handle_get_headers(
        &mut self,
        id: &str,
        blockchain: &crate::blockchain::Blockchain,
    ) -> io::Result<()> {
        let request = self.receive_from(id)?;

        let headers = match request {
            super::message::NetworkMessage::GetHeaders(request) => {
                match blockchain.headers_after_locator(&request.locator_hashes, request.stop_hash) {
                    Ok(headers) => headers,
                    Err(error) => {
                        self.remove_peer(id);
                        return Err(io::Error::new(io::ErrorKind::InvalidData, error));
                    }
                }
            }
            _ => {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected GetHeaders message",
                ));
            }
        };

        let response =
            super::message::NetworkMessage::Headers(super::message::HeadersMessage { headers });

        self.send_to(id, &response)
    }
    pub fn handle_get_blocks(
        &mut self,
        id: &str,
        blockchain: &crate::blockchain::Blockchain,
    ) -> io::Result<()> {
        let request = self.receive_from(id)?;

        let block_hashes = match request {
            super::message::NetworkMessage::GetBlocks(request) => request.block_hashes,
            _ => {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected GetBlocks message",
                ));
            }
        };

        let mut blocks = Vec::with_capacity(block_hashes.len());
        let mut total_response_size = 4usize;

        for requested_hash in block_hashes {
            let Some(block) = blockchain
                .blocks
                .iter()
                .find(|block| block.calculate_hash_bytes() == requested_hash)
            else {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "requested block hash not found",
                ));
            };

            let encoded = match crate::blockchain::storage::encode_block(block) {
                Ok(encoded) => encoded,
                Err(error) => {
                    self.remove_peer(id);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, error));
                }
            };

            let Some(next_size) = total_response_size
                .checked_add(4)
                .and_then(|size| size.checked_add(encoded.len()))
            else {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "block response size overflow",
                ));
            };

            if next_size > super::message::MAX_MESSAGE_SIZE {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "block response exceeds message size limit",
                ));
            }

            total_response_size = next_size;
            blocks.push(encoded);
        }

        let response =
            super::message::NetworkMessage::Blocks(super::message::BlocksMessage { blocks });

        self.send_to(id, &response)
    }
    pub fn request_headers(
        &mut self,
        id: &str,
        blockchain: &crate::blockchain::Blockchain,
        stop_hash: Option<[u8; 32]>,
    ) -> io::Result<Vec<super::message::BlockHeaderMessage>> {
        let locator_hashes = blockchain
            .build_locator()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

        self.request_headers_with_locator(id, blockchain, stop_hash, locator_hashes)
    }

    pub(crate) fn validate_headers_response(
        &self,
        blockchain: &crate::blockchain::Blockchain,
        stop_hash: Option<[u8; 32]>,
        requested_locator_hashes: &[[u8; 32]],
        headers: Vec<super::message::BlockHeaderMessage>,
    ) -> io::Result<Vec<super::message::BlockHeaderMessage>> {
        if headers.len() > super::message::MAX_HEADERS_PER_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many received headers",
            ));
        }

        if headers.is_empty() {
            return Ok(headers);
        }

        let max_future_timestamp = self
            .adjusted_time()?
            .saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);

        let first = &headers[0];
        let parent_position = blockchain
            .blocks
            .iter()
            .position(|block| {
                block.calculate_hash_bytes() == first.previous_hash
                    && requested_locator_hashes.contains(&first.previous_hash)
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "first header does not connect to the local chain",
                )
            })?;

        let parent = &blockchain.blocks[parent_position];

        if parent.index.checked_add(1) != Some(first.index) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "first header has invalid height",
            ));
        }

        let history_start =
            (parent_position + 1).saturating_sub(crate::blockchain::chain::MEDIAN_TIME_PAST_WINDOW);
        let mut timestamp_history: Vec<u64> = blockchain.blocks[history_start..=parent_position]
            .iter()
            .map(|block| block.timestamp)
            .collect();

        let mut sorted_timestamps = timestamp_history.clone();
        sorted_timestamps.sort_unstable();
        let median_time = sorted_timestamps[sorted_timestamps.len() / 2];

        if first.timestamp > max_future_timestamp {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "first header timestamp is too far in the future",
            ));
        }

        if first.timestamp <= median_time {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "first header timestamp is not greater than median time past",
            ));
        }

        timestamp_history.push(first.timestamp);
        if timestamp_history.len() > crate::blockchain::chain::MEDIAN_TIME_PAST_WINDOW {
            timestamp_history.remove(0);
        }

        let mut seen_hashes = HashSet::with_capacity(headers.len());
        let mut previous = first;

        if !seen_hashes.insert(first.hash) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate header hash",
            ));
        }

        if stop_hash == Some(first.hash) && headers.len() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "headers continue beyond the requested stop hash",
            ));
        }

        for header in headers.iter().skip(1) {
            if previous.index.checked_add(1) != Some(header.index)
                || header.previous_hash != previous.hash
                || !seen_hashes.insert(header.hash)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "received headers are not a valid sequence",
                ));
            }

            let mut sorted_timestamps = timestamp_history.clone();
            sorted_timestamps.sort_unstable();
            let median_time = sorted_timestamps[sorted_timestamps.len() / 2];

            if header.timestamp > max_future_timestamp {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "header timestamp is too far in the future",
                ));
            }

            if header.timestamp <= median_time {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "header timestamp is not greater than median time past",
                ));
            }

            timestamp_history.push(header.timestamp);
            if timestamp_history.len() > crate::blockchain::chain::MEDIAN_TIME_PAST_WINDOW {
                timestamp_history.remove(0);
            }

            if stop_hash == Some(header.hash) && header != headers.last().unwrap() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "headers continue beyond the requested stop hash",
                ));
            }

            previous = header;
        }

        Ok(headers)
    }

    fn request_headers_with_locator(
        &mut self,
        id: &str,
        blockchain: &crate::blockchain::Blockchain,
        stop_hash: Option<[u8; 32]>,
        locator_hashes: Vec<[u8; 32]>,
    ) -> io::Result<Vec<super::message::BlockHeaderMessage>> {
        let requested_locator_hashes = locator_hashes.clone();
        let request =
            super::message::NetworkMessage::GetHeaders(super::message::GetHeadersMessage {
                locator_hashes,
                stop_hash,
            });

        self.send_to(id, &request)?;

        let result = (|| {
            let response = self.receive_from(id)?;
            let headers = match response {
                super::message::NetworkMessage::Headers(message) => message.headers,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected Headers message",
                    ));
                }
            };

            self.validate_headers_response(
                blockchain,
                stop_hash,
                &requested_locator_hashes,
                headers,
            )
        })();

        if result.is_err() {
            self.remove_peer(id);
        }

        result
    }

    pub fn request_blocks(
        &mut self,
        id: &str,
        blockchain: &mut crate::blockchain::Blockchain,
        block_hashes: Vec<[u8; 32]>,
    ) -> io::Result<()> {
        let result = (|| {
            let blocks = self.fetch_blocks(id, block_hashes)?;
            blockchain
                .add_received_blocks(blocks)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        })();

        if result.is_err() {
            self.remove_peer(id);
        }

        result
    }

    fn fetch_blocks(
        &mut self,
        id: &str,
        block_hashes: Vec<[u8; 32]>,
    ) -> io::Result<Vec<crate::blockchain::Block>> {
        if block_hashes.is_empty() || block_hashes.len() > super::message::MAX_BLOCKS_PER_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid number of requested blocks",
            ));
        }

        let mut unique_hashes = HashSet::with_capacity(block_hashes.len());
        if block_hashes.iter().any(|hash| !unique_hashes.insert(*hash)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate requested block hash",
            ));
        }

        let request = super::message::NetworkMessage::GetBlocks(super::message::GetBlocksMessage {
            block_hashes: block_hashes.clone(),
        });

        self.send_to(id, &request)?;

        let result = (|| {
            let response = self.receive_from(id)?;

            let encoded_blocks = match response {
                super::message::NetworkMessage::Blocks(message) => message.blocks,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected Blocks message",
                    ));
                }
            };

            if encoded_blocks.len() != block_hashes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incomplete block response",
                ));
            }

            let mut blocks = Vec::with_capacity(encoded_blocks.len());
            let max_future_timestamp = self
                .adjusted_time()?
                .saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);

            for (encoded, expected_hash) in encoded_blocks.iter().zip(&block_hashes) {
                let block = crate::blockchain::storage::decode_block(encoded)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

                if block.calculate_hash_bytes() != *expected_hash {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received block hash does not match requested hash",
                    ));
                }

                if block.timestamp > max_future_timestamp {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received block timestamp is too far in the future",
                    ));
                }

                blocks.push(block);
            }

            Ok(blocks)
        })();

        if result.is_err() {
            self.remove_peer(id);
        }

        result
    }

    fn fetch_blocks_matching_headers(
        &mut self,
        id: &str,
        headers: &[super::message::BlockHeaderMessage],
    ) -> io::Result<Vec<crate::blockchain::Block>> {
        if headers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty header list",
            ));
        }

        let block_hashes: Vec<[u8; 32]> = headers.iter().map(|header| header.hash).collect();

        let result = (|| {
            let blocks = self.fetch_blocks(id, block_hashes)?;

            for (block, header) in blocks.iter().zip(headers) {
                if !block_matches_header(block, header) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received block does not match its header",
                    ));
                }
            }

            Ok(blocks)
        })();

        if result.is_err() {
            self.remove_peer(id);
        }

        result
    }

    pub fn sync_higher_work_chain(
        &mut self,
        id: &str,
        blockchain: &mut crate::blockchain::Blockchain,
    ) -> io::Result<bool> {
        let result = (|| {
            let mut headers = self.request_headers(id, blockchain, None)?;

            if headers.is_empty() {
                return Ok(false);
            }

            let first_header = &headers[0];

            let ancestor_position = blockchain
                .blocks
                .iter()
                .position(|block| {
                    block.calculate_hash_bytes() == first_header.previous_hash
                        && block.index.checked_add(1) == Some(first_header.index)
                })
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "no common ancestor for received headers",
                    )
                })?;

            let mut candidate = crate::blockchain::Blockchain {
                blocks: blockchain.blocks[..=ancestor_position].to_vec(),
            };

            let mut validator =
                crate::blockchain::chain::IncrementalChainValidator::new(&candidate)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

            loop {
                let previous_len = candidate.blocks.len();

                for header_batch in headers.chunks(super::message::MAX_BLOCKS_PER_MESSAGE) {
                    let blocks = self.fetch_blocks_matching_headers(id, header_batch)?;

                    validator
                        .add_received_blocks(&mut candidate, blocks)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                }

                if candidate.blocks.len() <= previous_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "header synchronization made no progress",
                    ));
                }

                let locator = validator
                    .build_locator(&candidate)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

                headers = self.request_headers_with_locator(id, &candidate, None, locator)?;

                if headers.is_empty() {
                    break;
                }
            }

            blockchain
                .try_replace_with_higher_work_chain(candidate.blocks)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        })();

        if result.is_err() {
            self.remove_peer(id);
        }

        result
    }

    pub fn handle_get_peers(&mut self, id: &str) -> io::Result<()> {
        let request = self.receive_from(id)?;

        match request {
            super::message::NetworkMessage::GetPeers(_) => {}
            _ => {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected GetPeers message",
                ));
            }
        }

        let addresses = self
            .peer_addresses()
            .into_iter()
            .filter(|address| {
                address
                    .parse::<SocketAddr>()
                    .map(|socket_address| {
                        is_publicly_advertisable_ip(normalize_ip(socket_address.ip()))
                    })
                    .unwrap_or(false)
            })
            .collect();

        let response =
            super::message::NetworkMessage::Peers(super::message::PeersMessage { addresses });

        self.send_to(id, &response)
    }

    pub fn request_peers_queued(&mut self, id: &str) -> io::Result<()> {
        let request = super::message::NetworkMessage::GetPeers(super::message::GetPeersMessage {});
        self.queue_to(id, &request)
    }

    pub fn add_peer_addresses_from_peer(
        &mut self,
        id: &str,
        addresses: Vec<String>,
    ) -> io::Result<usize> {
        let Some(source_ip) = self.peer_ips.get(id).copied() else {
            self.remove_peer(id);
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "peer IP metadata unavailable",
            ));
        };

        let mut added = 0;
        for address in addresses {
            if self.add_peer_address_from(source_ip, address) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub fn request_peers(&mut self, id: &str) -> io::Result<()> {
        let Some(source_ip) = self.peer_ips.get(id).copied() else {
            self.remove_peer(id);
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "peer IP metadata unavailable",
            ));
        };
        let source_ip = normalize_ip(source_ip);
        let request = super::message::NetworkMessage::GetPeers(super::message::GetPeersMessage {});
        self.send_to(id, &request)?;

        let response = self.receive_from(id)?;
        let addresses = match response {
            super::message::NetworkMessage::Peers(message) => message.addresses,
            _ => {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected Peers message",
                ));
            }
        };

        for address in addresses {
            self.add_peer_address_from(source_ip, address);
        }
        Ok(())
    }

    pub fn ping_peer(&mut self, id: &str, nonce: u64) -> io::Result<()> {
        self.ping_peer_with_timeout(id, nonce, Duration::from_secs(5))
    }

    pub fn ping_peer_with_timeout(
        &mut self,
        id: &str,
        nonce: u64,
        timeout: Duration,
    ) -> io::Result<()> {
        let ping = super::message::NetworkMessage::Ping(super::message::PingMessage { nonce });

        let ip = match self.peer_ips.get(id).copied() {
            Some(ip) => ip,
            None => {
                self.remove_peer(id);
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "peer IP not registered",
                ));
            }
        };

        let missing_ip_rate_state = !self.ip_rate_limits.contains_key(&ip);

        let result = match self.ip_rate_limits.get_mut(&ip) {
            Some(state) => {
                state.last_seen = Instant::now();
                match self.peers.get_mut(id) {
                    Some(peer) => (|| {
                        peer.send(&ping)?;
                        let response = peer.receive_with_ip_bucket(timeout, &mut state.bucket)?;
                        match response {
                            super::message::NetworkMessage::Pong(pong) if pong.nonce == nonce => {
                                Ok(())
                            }
                            _ => Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid pong response",
                            )),
                        }
                    })(),
                    None => Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "peer not found",
                    )),
                }
            }
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "peer IP rate state not registered",
            )),
        };

        if let Err(error) = &result {
            if super::security::is_message_rate_limit_error(error) {
                self.record_ip_violation(ip);
            } else if missing_ip_rate_state {
                self.disconnect_peers_for_ip(ip);
            } else {
                self.remove_peer(id);
            }
        }
        result
    }
}

impl Default for NetworkManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn hostname_connect_is_queued_without_blocking() {
        let blockchain = crate::test_support::sample_chain();
        let mut manager = NetworkManager::new();

        manager
            .start_outbound_connect_address(
                "dns-peer".to_string(),
                "node.invalid:18444",
                &blockchain,
                &super::super::handshake::HandshakeConfig::new([7; 32]),
                Duration::from_secs(5),
            )
            .unwrap();

        assert!(manager.has_pending_connection("dns-peer"));
        assert_eq!(manager.peer_count(), 0);
        assert!(!manager.pending_connects.contains_key("dns-peer"));
    }

    #[test]
    fn hostname_resolution_timeout_cleans_pending_request() {
        let blockchain = crate::test_support::sample_chain();
        let config = super::super::handshake::HandshakeConfig::new([7; 32]);
        let mut manager = NetworkManager::new();

        manager
            .start_outbound_connect_address(
                "expired-dns-peer".to_string(),
                "node.invalid:18444",
                &blockchain,
                &config,
                Duration::ZERO,
            )
            .unwrap();

        let errors = manager.poll_pending_resolutions(&blockchain, &config);

        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, "expired-dns-peer");
        assert_eq!(errors[0].1.kind(), io::ErrorKind::TimedOut);
        assert!(!manager.has_pending_connection("expired-dns-peer"));
        assert_eq!(manager.peer_count(), 0);
    }

    #[test]
    fn expired_dns_request_is_skipped_by_worker() {
        let blockchain = crate::test_support::sample_chain();
        let config = super::super::handshake::HandshakeConfig::new([7; 32]);
        let mut manager = NetworkManager::new();

        manager
            .start_outbound_connect_address(
                "expired-queued-peer".to_string(),
                "localhost:18444",
                &blockchain,
                &config,
                Duration::ZERO,
            )
            .unwrap();

        thread::sleep(Duration::from_millis(20));

        assert!(matches!(
            manager.dns_result_receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        let errors = manager.poll_pending_resolutions(&blockchain, &config);

        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, "expired-queued-peer");
        assert_eq!(errors[0].1.kind(), io::ErrorKind::TimedOut);
        assert!(!manager.has_pending_connection("expired-queued-peer"));
        assert_eq!(manager.peer_count(), 0);
    }

    #[test]
    fn hostname_resolution_starts_nonblocking_tcp_connection() {
        let blockchain = crate::test_support::sample_chain();
        let config = super::super::handshake::HandshakeConfig::new([7; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut manager = NetworkManager::new();

        manager
            .start_outbound_connect_address(
                "localhost-peer".to_string(),
                &format!("localhost:{port}"),
                &blockchain,
                &config,
                Duration::from_secs(5),
            )
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);

        while !manager.pending_handshakes.contains_key("localhost-peer")
            && Instant::now() < deadline
        {
            let resolution_errors = manager.poll_pending_resolutions(&blockchain, &config);
            assert!(resolution_errors.is_empty(), "{resolution_errors:?}");

            let connect_errors = manager.poll_pending_connects();
            assert!(connect_errors.is_empty(), "{connect_errors:?}");

            thread::sleep(Duration::from_millis(5));
        }

        assert!(
            manager.pending_handshakes.contains_key("localhost-peer"),
            "DNS resolution did not lead to a pending handshake"
        );
        assert_eq!(manager.peer_count(), 0);
    }

    #[test]
    fn shared_dns_pool_routes_results_to_the_requesting_manager() {
        let blockchain = crate::test_support::sample_chain();
        let config = super::super::handshake::HandshakeConfig::new([7; 32]);

        let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let first_port = first_listener.local_addr().unwrap().port();
        let second_port = second_listener.local_addr().unwrap().port();

        let mut first = NetworkManager::new();
        let mut second = NetworkManager::new();

        first
            .start_outbound_connect_address(
                "first-dns-peer".to_string(),
                &format!("localhost:{first_port}"),
                &blockchain,
                &config,
                Duration::from_secs(5),
            )
            .unwrap();

        second
            .start_outbound_connect_address(
                "second-dns-peer".to_string(),
                &format!("localhost:{second_port}"),
                &blockchain,
                &config,
                Duration::from_secs(5),
            )
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);

        while (!first.pending_handshakes.contains_key("first-dns-peer")
            || !second.pending_handshakes.contains_key("second-dns-peer"))
            && Instant::now() < deadline
        {
            let first_errors = first.poll_pending_resolutions(&blockchain, &config);
            let second_errors = second.poll_pending_resolutions(&blockchain, &config);
            assert!(first_errors.is_empty(), "{first_errors:?}");
            assert!(second_errors.is_empty(), "{second_errors:?}");

            let first_errors = first.poll_pending_connects();
            let second_errors = second.poll_pending_connects();
            assert!(first_errors.is_empty(), "{first_errors:?}");
            assert!(second_errors.is_empty(), "{second_errors:?}");

            thread::sleep(Duration::from_millis(5));
        }

        assert!(first.pending_handshakes.contains_key("first-dns-peer"));
        assert!(second.pending_handshakes.contains_key("second-dns-peer"));
        assert!(!first.has_pending_connection("second-dns-peer"));
        assert!(!second.has_pending_connection("first-dns-peer"));
    }

    #[test]
    fn connects_and_counts_peers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        assert_eq!(manager.peer_count(), 1);
        assert!(manager.get_peer_mut("peer-1").is_some());
        assert!(manager.get_peer_mut("missing-peer").is_none());

        manager
            .peer_time_offsets
            .insert(String::from("peer-1"), 120);
        assert!(manager.disconnect("peer-1"));

        assert_eq!(manager.peer_count(), 0);
        assert!(!manager.peer_time_offsets.contains_key("peer-1"));
        assert!(!manager.disconnect("peer-1"));

        server.join().unwrap();
    }

    #[test]
    fn peer_ids_returns_sorted_active_peers_and_updates_after_disconnect() {
        let mut manager = NetworkManager::new();
        assert!(manager.peer_ids().is_empty());

        let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let first_address = first_listener.local_addr().unwrap();
        let first_server = thread::spawn(move || {
            let (_stream, _) = first_listener.accept().unwrap();
        });

        let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let second_address = second_listener.local_addr().unwrap();
        let second_server = thread::spawn(move || {
            let (_stream, _) = second_listener.accept().unwrap();
        });

        manager.connect("peer-z".into(), second_address).unwrap();
        manager.connect("peer-a".into(), first_address).unwrap();

        assert_eq!(
            manager.peer_ids(),
            vec!["peer-a".to_string(), "peer-z".to_string()]
        );

        assert!(manager.disconnect("peer-a"));
        assert_eq!(manager.peer_ids(), vec!["peer-z".to_string()]);

        drop(manager);
        first_server.join().unwrap();
        second_server.join().unwrap();
    }

    #[test]
    fn rejects_duplicate_peer_id_without_replacing_connection() {
        let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let first_address = first_listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream, _) = first_listener.accept().unwrap();
        });

        let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let second_address = second_listener.local_addr().unwrap();
        drop(second_listener);

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".into(), first_address).unwrap();

        let error = manager
            .connect("peer-1".into(), second_address)
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(manager.peer_count(), 1);
        assert!(manager.get_peer_mut("peer-1").is_some());

        drop(manager);
        server.join().unwrap();
    }

    #[test]
    fn rejects_connections_above_maximum_active_peers() {
        let mut manager = NetworkManager::new();
        let mut servers = Vec::new();

        for index in 0..MAX_ACTIVE_PEERS {
            let listener = TcpListener::bind((
                std::net::Ipv4Addr::new(127, 0, 0, ((index / MAX_PEERS_PER_IP) + 1) as u8),
                0,
            ))
            .unwrap();
            let address = listener.local_addr().unwrap();
            servers.push(thread::spawn(move || {
                let (_stream, _) = listener.accept().unwrap();
            }));

            manager.connect(format!("peer-{index}"), address).unwrap();
        }

        assert_eq!(manager.peer_count(), MAX_ACTIVE_PEERS);

        let extra_listener = TcpListener::bind((
            std::net::Ipv4Addr::new(
                127,
                0,
                0,
                (MAX_ACTIVE_PEERS.div_ceil(MAX_PEERS_PER_IP) + 1) as u8,
            ),
            0,
        ))
        .unwrap();
        let extra_address = extra_listener.local_addr().unwrap();
        drop(extra_listener);

        let error = manager
            .connect("peer-extra".into(), extra_address)
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(manager.peer_count(), MAX_ACTIVE_PEERS);

        drop(manager);
        for server in servers {
            server.join().unwrap();
        }
    }

    #[test]
    fn enforces_per_ip_connection_limit_and_releases_slot() {
        let mut manager = NetworkManager::new();
        let mut servers = Vec::new();

        for index in 0..MAX_PEERS_PER_IP {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();

            servers.push(thread::spawn(move || {
                let (_stream, _) = listener.accept().unwrap();
            }));

            manager.connect(format!("peer-{index}"), address).unwrap();
        }

        let loopback = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(
            manager.ip_connection_counts.get(&loopback),
            Some(&MAX_PEERS_PER_IP)
        );

        let error = manager
            .connect("peer-rejected".into(), "127.0.0.1:1")
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(manager.peer_count(), MAX_PEERS_PER_IP);

        assert!(manager.disconnect("peer-0"));
        assert_eq!(
            manager.ip_connection_counts.get(&loopback),
            Some(&(MAX_PEERS_PER_IP - 1))
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        servers.push(thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
        }));

        manager.connect("peer-replacement".into(), address).unwrap();

        assert_eq!(manager.peer_count(), MAX_PEERS_PER_IP);
        assert_eq!(
            manager.ip_connection_counts.get(&loopback),
            Some(&MAX_PEERS_PER_IP)
        );

        drop(manager);
        for server in servers {
            server.join().unwrap();
        }
    }
}

#[cfg(test)]
mod address_book_tests {
    use super::*;

    #[test]
    fn adds_and_lists_peer_addresses() {
        let mut manager = NetworkManager::new();

        assert!(manager.add_peer_address("peer-1".into(), "192.168.1.10:8333".into(),));

        assert_eq!(manager.address_count(), 1);
        assert_eq!(
            manager.peer_addresses(),
            vec!["192.168.1.10:8333".to_string()]
        );
    }

    #[test]
    fn rejects_invalid_peer_addresses() {
        let mut manager = NetworkManager::new();

        assert!(!manager.add_peer_address("".into(), "192.168.1.10:8333".into()));
        assert!(!manager.add_peer_address("peer-1".into(), "".into()));
        assert!(!manager.add_peer_address(
            "peer-2".into(),
            "a".repeat(super::super::message::MAX_PEER_ADDRESS_LENGTH + 1),
        ));

        assert_eq!(manager.address_count(), 0);
    }

    #[test]
    fn rejects_duplicate_peer_ids_without_overwriting() {
        let mut manager = NetworkManager::new();

        assert!(manager.add_peer_address("peer-1".into(), "192.168.1.10:8333".into(),));

        assert!(!manager.add_peer_address("peer-1".into(), "192.168.1.10:8333".into(),));

        assert_eq!(
            manager.peer_addresses(),
            vec!["192.168.1.10:8333".to_string()]
        );
    }

    #[test]
    fn rejects_duplicate_addresses_with_different_peer_ids() {
        let mut manager = NetworkManager::new();

        assert!(manager.add_peer_address("peer-1".into(), "192.168.1.10:8333".into()));
        assert!(!manager.add_peer_address("peer-2".into(), "192.168.1.10:8333".into()));

        assert_eq!(manager.address_count(), 1);
    }

    #[test]
    fn enforces_maximum_address_book_size() {
        let mut manager = NetworkManager::new();

        for i in 0..1000 {
            assert!(
                manager
                    .add_peer_address(format!("peer-{i}"), format!("192.168.1.10:{}", 1000 + i),)
            );
        }

        assert_eq!(manager.address_count(), 1000);

        assert!(!manager.add_peer_address("peer-overflow".into(), "192.168.1.10:9000".into(),));

        assert_eq!(manager.address_count(), 1000);
    }

    #[test]
    fn rejects_invalid_socket_addresses() {
        let mut manager = NetworkManager::new();

        assert!(!manager.add_peer_address("peer-zero".into(), "192.168.1.10:0".into(),));

        assert!(!manager.add_peer_address("peer-invalid".into(), "not-an-ip:8333".into(),));

        assert!(!manager.add_peer_address("peer-malformed".into(), "192.168.1.10".into(),));

        assert_eq!(manager.address_count(), 0);
    }

    #[test]
    fn rejects_non_routable_special_ip_addresses() {
        let mut manager = NetworkManager::new();

        assert!(!manager.add_peer_address("peer-loopback".into(), "127.0.0.1:8333".into()));
        assert!(!manager.add_peer_address("peer-unspecified".into(), "0.0.0.0:8333".into()));
        assert!(!manager.add_peer_address("peer-multicast".into(), "224.0.0.1:8333".into()));
        assert!(!manager.add_peer_address("peer-ipv6-loopback".into(), "[::1]:8333".into()));
        assert!(!manager.add_peer_address("peer-ipv6-unspecified".into(), "[::]:8333".into()));
        assert!(!manager.add_peer_address("peer-ipv6-multicast".into(), "[ff02::1]:8333".into()));

        assert_eq!(manager.address_count(), 0);
    }

    #[test]
    fn rejects_link_local_and_documentation_addresses() {
        let mut manager = NetworkManager::new();

        assert!(!manager.add_peer_address("peer-link-local".into(), "169.254.1.1:8333".into()));
        assert!(!manager.add_peer_address("peer-doc-1".into(), "192.0.2.1:8333".into()));
        assert!(!manager.add_peer_address("peer-doc-2".into(), "198.51.100.1:8333".into()));
        assert!(!manager.add_peer_address("peer-doc-3".into(), "203.0.113.1:8333".into()));
        assert!(!manager.add_peer_address("peer-ipv6-link-local".into(), "[fe80::1]:8333".into()));
        assert!(!manager.add_peer_address("peer-ipv6-doc".into(), "[2001:db8::1]:8333".into()));

        assert_eq!(manager.address_count(), 0);
    }

    #[test]
    fn rejects_ipv4_mapped_ipv6_special_addresses() {
        let mut manager = NetworkManager::new();

        assert!(
            !manager.add_peer_address("mapped-loopback".into(), "[::ffff:127.0.0.1]:8333".into(),)
        );
        assert!(
            !manager.add_peer_address("mapped-unspecified".into(), "[::ffff:0.0.0.0]:8333".into(),)
        );
        assert!(
            !manager.add_peer_address("mapped-multicast".into(), "[::ffff:224.0.0.1]:8333".into(),)
        );

        assert_eq!(manager.address_count(), 0);
    }

    #[test]
    fn rejects_duplicate_ipv6_addresses_with_different_formats() {
        let mut manager = NetworkManager::new();

        assert!(manager.add_peer_address("peer-1".into(), "[2001:4860:0:0:0:0:0:1]:8333".into(),));
        assert!(!manager.add_peer_address("peer-2".into(), "[2001:4860::1]:8333".into(),));

        assert_eq!(manager.address_count(), 1);
    }

    #[test]
    fn rejects_peer_ids_exceeding_maximum_length() {
        let mut manager = NetworkManager::new();

        assert!(!manager.add_peer_address(
            "p".repeat(super::super::message::MAX_PEER_ADDRESS_LENGTH + 1),
            "192.168.1.10:8333".into(),
        ));

        assert_eq!(manager.address_count(), 0);
    }

    #[test]
    fn accepts_valid_ipv6_peer_address() {
        let mut manager = NetworkManager::new();

        assert!(manager.add_peer_address("peer-ipv6".into(), "[fd00::1]:8333".into(),));

        assert_eq!(manager.address_count(), 1);
    }

    #[test]
    fn expires_stale_learned_addresses_and_removes_source_metadata() {
        let mut manager = NetworkManager::new();
        let source = IpAddr::V4("198.51.100.10".parse().unwrap());
        let address = "192.168.1.10:8333";

        assert!(manager.add_peer_address_from(source, address.into()));
        manager.learned_address_seen_at.insert(
            address.into(),
            Instant::now() - LEARNED_ADDRESS_RETENTION - Duration::from_secs(1),
        );

        assert_eq!(manager.expire_stale_learned_addresses(), 1);
        assert_eq!(manager.address_count(), 0);
        assert!(!manager.learned_address_sources.contains_key(address));
        assert!(!manager.learned_address_seen_at.contains_key(address));
    }

    #[test]
    fn preserves_fresh_learned_and_manual_addresses() {
        let mut manager = NetworkManager::new();
        let source = IpAddr::V4("198.51.100.10".parse().unwrap());
        let learned = "192.168.1.10:8333";
        let manual = "192.168.1.11:8333";

        assert!(manager.add_peer_address_from(source, learned.into()));
        assert!(manager.add_peer_address("manual-peer".into(), manual.into()));
        manager.learned_address_seen_at.insert(
            learned.into(),
            Instant::now() - LEARNED_ADDRESS_RETENTION + Duration::from_secs(1),
        );

        assert_eq!(manager.expire_stale_learned_addresses(), 0);
        assert_eq!(manager.address_count(), 2);
        assert!(manager.address_book.values().any(|value| value == manual));
    }

    #[test]
    fn preserves_stale_learned_address_for_active_peer_ip() {
        let mut manager = NetworkManager::new();
        let source = IpAddr::V4("198.51.100.10".parse().unwrap());
        let address = "192.168.1.10:8333";
        let active_ip = "192.168.1.10".parse().unwrap();

        assert!(manager.add_peer_address_from(source, address.into()));
        manager.learned_address_seen_at.insert(
            address.into(),
            Instant::now() - LEARNED_ADDRESS_RETENTION - Duration::from_secs(1),
        );
        manager.peer_ips.insert("active-peer".into(), active_ip);

        assert_eq!(manager.expire_stale_learned_addresses(), 0);
        assert_eq!(manager.address_count(), 1);
        assert!(manager.learned_address_sources.contains_key(address));
    }

    #[test]
    fn repeated_learned_address_refreshes_observation_time() {
        let mut manager = NetworkManager::new();
        let source = IpAddr::V4("198.51.100.10".parse().unwrap());
        let address = "192.168.1.10:8333";

        assert!(manager.add_peer_address_from(source, address.into()));
        let old_time = Instant::now() - Duration::from_secs(60);
        manager
            .learned_address_seen_at
            .insert(address.into(), old_time);

        assert!(manager.add_peer_address_from(source, address.into()));
        assert!(manager.learned_address_seen_at.get(address).unwrap() > &old_time);
    }

    #[test]
    fn learned_address_source_tracking_is_idempotent() {
        let mut manager = NetworkManager::new();
        let source = IpAddr::V4("198.51.100.10".parse().unwrap());

        assert!(manager.add_peer_address_from(source, "192.168.1.10:8333".into()));
        assert!(manager.add_peer_address_from(source, "192.168.1.10:8333".into()));

        assert_eq!(manager.address_count(), 1);
        assert_eq!(
            manager
                .learned_address_sources
                .get("192.168.1.10:8333")
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn learned_address_source_limit_is_enforced() {
        let mut manager = NetworkManager::new();
        let address = "192.168.1.10:8333";

        let sources: Vec<IpAddr> = (1..=17)
            .map(|last| IpAddr::V4(format!("11.0.0.{last}").parse().unwrap()))
            .collect();

        for source in sources.iter().take(MAX_LEARNED_SOURCES_PER_ADDRESS) {
            assert!(manager.add_peer_address_from(*source, address.into()));
        }

        assert!(
            !manager
                .add_peer_address_from(sources[MAX_LEARNED_SOURCES_PER_ADDRESS], address.into())
        );

        assert!(manager.add_peer_address_from(sources[0], address.into()));

        assert_eq!(manager.address_count(), 1);
        assert_eq!(
            manager.learned_address_sources.get(address).unwrap().len(),
            MAX_LEARNED_SOURCES_PER_ADDRESS
        );
    }

    #[test]
    fn learned_address_source_quota_is_enforced_across_addresses() {
        let mut manager = NetworkManager::new();
        let source = IpAddr::V4("198.51.100.10".parse().unwrap());

        for port in 10000..(10000 + MAX_LEARNED_ADDRESSES_PER_SOURCE as u16) {
            assert!(manager.add_peer_address_from(source, format!("192.168.1.10:{port}")));
        }

        assert!(!manager.add_peer_address_from(source, "192.168.1.11:8333".into()));
        assert_eq!(manager.address_count(), MAX_LEARNED_ADDRESSES_PER_SOURCE);
    }

    #[test]
    fn independent_sources_can_introduce_the_same_address() {
        let mut manager = NetworkManager::new();
        let first = IpAddr::V4("198.51.100.10".parse().unwrap());
        let second = IpAddr::V4("198.51.100.11".parse().unwrap());

        assert!(manager.add_peer_address_from(first, "192.168.1.10:8333".into()));
        assert!(manager.add_peer_address_from(second, "192.168.1.10:8333".into()));

        assert_eq!(manager.address_count(), 1);
        assert_eq!(
            manager
                .learned_address_sources
                .get("192.168.1.10:8333")
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn removing_address_clears_its_learned_sources() {
        let mut manager = NetworkManager::new();
        let source = IpAddr::V4("198.51.100.10".parse().unwrap());

        assert!(manager.add_peer_address_from(source, "192.168.1.10:8333".into()));
        assert!(manager.remove_peer_address("192.168.1.10:8333"));

        assert!(
            !manager
                .learned_address_sources
                .contains_key("192.168.1.10:8333")
        );
        assert_eq!(manager.address_count(), 0);
    }

    #[test]
    fn removes_peer_addresses() {
        let mut manager = NetworkManager::new();

        assert!(manager.add_peer_address("peer-1".into(), "192.168.1.10:8333".into(),));

        assert!(manager.remove_peer_address("peer-1"));
        assert!(!manager.remove_peer_address("peer-1"));
        assert_eq!(manager.address_count(), 0);
    }
}

#[cfg(test)]
mod peer_discovery_tests {
    use super::*;
    use crate::network::message::{GetPeersMessage, NetworkMessage, PeersMessage, read_message};
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn serves_peer_addresses_to_remote_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let request = NetworkMessage::GetPeers(GetPeersMessage {});
            stream
                .write_all(&request.serialize_frame().unwrap())
                .unwrap();

            let response = read_message(&mut stream).unwrap();
            assert_eq!(
                response,
                NetworkMessage::Peers(PeersMessage {
                    addresses: vec!["8.8.8.8:8333".to_string()],
                })
            );
        });

        let mut manager = NetworkManager::new();
        manager.add_peer_address("peer-private".into(), "192.168.1.10:8333".into());
        manager.add_peer_address("peer-public".into(), "8.8.8.8:8333".into());
        manager.connect("peer-1".into(), address).unwrap();

        manager.handle_get_peers("peer-1").unwrap();
        assert_eq!(manager.peer_count(), 1);

        server.join().unwrap();
    }

    #[test]
    fn filters_private_addresses_but_serves_public_ipv4_and_ipv6() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let request = NetworkMessage::GetPeers(GetPeersMessage {});
            stream
                .write_all(&request.serialize_frame().unwrap())
                .unwrap();

            let response = read_message(&mut stream).unwrap();
            let mut actual = match response {
                NetworkMessage::Peers(message) => message.addresses,
                other => panic!("unexpected response: {other:?}"),
            };

            let mut expected = vec![
                "8.8.8.8:8333".to_string(),
                "[2001:4860:4860::8888]:8333".to_string(),
            ];

            actual.sort();
            expected.sort();
            assert_eq!(actual, expected);
        });

        let mut manager = NetworkManager::new();
        for (id, peer_address) in [
            ("private-v4", "192.168.1.10:8333"),
            ("local-v6", "[fd12:3456:789a::1]:8333"),
            ("public-v4", "8.8.8.8:8333"),
            ("public-v6", "[2001:4860:4860::8888]:8333"),
        ] {
            assert!(manager.add_peer_address(id.into(), peer_address.into()));
        }

        manager.connect("peer-1".into(), address).unwrap();
        manager.handle_get_peers("peer-1").unwrap();

        assert_eq!(manager.address_count(), 4);
        server.join().unwrap();
    }

    #[test]
    fn rejects_invalid_addresses_received_from_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_message(&mut stream).unwrap();
            assert_eq!(request, NetworkMessage::GetPeers(GetPeersMessage {}));

            let response = NetworkMessage::Peers(PeersMessage {
                addresses: vec![
                    "not-an-ip:8333".to_string(),
                    "192.168.1.30:0".to_string(),
                    "192.168.1.40:8333".to_string(),
                ],
            });

            stream
                .write_all(&response.serialize_frame().unwrap())
                .unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".into(), address).unwrap();

        manager.request_peers("peer-1").unwrap();

        assert_eq!(manager.address_count(), 1);
        assert_eq!(
            manager.peer_addresses(),
            vec!["192.168.1.40:8333".to_string()]
        );

        server.join().unwrap();
    }

    #[test]
    fn advertisement_filter_rejects_special_ipv4_ranges() {
        let rejected = [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ];

        for address in rejected {
            let ip = address.parse::<IpAddr>().unwrap();
            assert!(!is_publicly_advertisable_ip(ip), "accepted {address}");
        }

        for address in ["1.1.1.1", "8.8.8.8", "9.9.9.9"] {
            let ip = address.parse::<IpAddr>().unwrap();
            assert!(is_publicly_advertisable_ip(ip), "rejected {address}");
        }
    }

    #[test]
    fn advertisement_filter_rejects_special_ipv6_ranges() {
        let rejected = [
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
        ];

        for address in rejected {
            let ip = address.parse::<IpAddr>().unwrap();
            assert!(!is_publicly_advertisable_ip(ip), "accepted {address}");
        }

        for address in ["2001:4860:4860::8888", "2606:4700:4700::1111"] {
            let ip = address.parse::<IpAddr>().unwrap();
            assert!(is_publicly_advertisable_ip(ip), "rejected {address}");
        }
    }

    #[test]
    fn requests_and_stores_peer_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let request = read_message(&mut stream).unwrap();
            assert_eq!(request, NetworkMessage::GetPeers(GetPeersMessage {}));

            let response = NetworkMessage::Peers(PeersMessage {
                addresses: vec!["192.168.1.20:8333".to_string()],
            });
            stream
                .write_all(&response.serialize_frame().unwrap())
                .unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".into(), address).unwrap();

        manager.request_peers("peer-1").unwrap();

        assert_eq!(manager.address_count(), 1);
        assert_eq!(
            manager.peer_addresses(),
            vec!["192.168.1.20:8333".to_string()]
        );

        server.join().unwrap();
    }
}

#[cfg(test)]
mod send_tests {
    use super::*;
    use crate::network::message::{NetworkMessage, PingMessage, read_message};
    use std::io;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn sends_message_to_peer_by_id() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let message = read_message(&mut stream).unwrap();
            assert_eq!(message, NetworkMessage::Ping(PingMessage { nonce: 42 }));
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        manager
            .send_to("peer-1", &NetworkMessage::Ping(PingMessage { nonce: 42 }))
            .unwrap();

        server.join().unwrap();
    }

    #[test]
    fn send_failure_removes_peer_and_time_offset() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            release_rx.recv().unwrap();
            socket2::SockRef::from(&stream)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();
        manager.peer_time_offsets.insert("peer-1".to_string(), 123);

        release_tx.send(()).unwrap();
        server.join().unwrap();
        thread::sleep(Duration::from_millis(50));

        let message = NetworkMessage::Ping(PingMessage { nonce: 42 });
        let mut send_failed = false;

        for _ in 0..100 {
            match manager.send_to("peer-1", &message) {
                Ok(()) => thread::sleep(Duration::from_millis(10)),
                Err(error) => {
                    assert_ne!(error.kind(), io::ErrorKind::NotConnected);
                    send_failed = true;
                    break;
                }
            }
        }

        assert!(send_failed, "TCP send did not report the reset connection");
        assert_eq!(manager.peer_count(), 0);
        assert!(!manager.peer_time_offsets.contains_key("peer-1"));
    }
}

#[cfg(test)]
mod missing_peer_tests {
    use super::*;
    use crate::network::message::{NetworkMessage, PingMessage};

    #[test]
    fn send_to_missing_peer_cleans_stale_metadata() {
        let mut manager = NetworkManager::new();
        let ip = "127.0.0.1".parse().unwrap();

        manager.peer_ips.insert("missing-peer".to_string(), ip);
        manager.ip_connection_counts.insert(ip, 1);
        manager
            .peer_time_offsets
            .insert("missing-peer".to_string(), 50);

        let result = manager.send_to(
            "missing-peer",
            &NetworkMessage::Ping(PingMessage { nonce: 42 }),
        );

        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::NotConnected);
        assert!(!manager.peer_ips.contains_key("missing-peer"));
        assert!(!manager.ip_connection_counts.contains_key(&ip));
        assert!(!manager.peer_time_offsets.contains_key("missing-peer"));
    }
}

#[cfg(test)]
mod receive_tests {
    use super::*;
    use crate::network::message::{NetworkMessage, PingMessage, PongMessage, read_message};
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn try_receive_rate_limit_disconnects_all_peers_sharing_the_ip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let frame = NetworkMessage::Ping(PingMessage { nonce: 99 })
            .serialize_frame()
            .unwrap();

        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            let (_second, _) = listener.accept().unwrap();
            first.write_all(&frame).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();
        manager.connect("peer-2".to_string(), address).unwrap();

        let ip = manager.peer_ips["peer-1"];
        assert_eq!(manager.peer_ips["peer-2"], ip);

        let ip_bucket = &mut manager.ip_rate_limits.get_mut(&ip).unwrap().bucket;
        *ip_bucket = TokenBucket::new(1, 1);
        assert!(ip_bucket.try_consume(1));

        server.join().unwrap();

        let error = manager.try_receive_from("peer-1").unwrap_err();
        assert!(super::super::security::is_message_rate_limit_error(&error));
        assert_eq!(manager.peer_count(), 0);
        assert!(manager.peer_ips.is_empty());
        assert!(manager.peer_time_offsets.is_empty());
        assert!(!manager.ip_connection_counts.contains_key(&ip));
        assert_eq!(
            manager.ip_rate_limits.get(&ip).unwrap().violation_strikes,
            1
        );
        assert!(
            manager
                .ip_rate_limits
                .get(&ip)
                .unwrap()
                .ban_remaining(Instant::now())
                .is_some()
        );
    }

    #[test]
    fn receives_message_from_peer_by_id() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Pong(PongMessage { nonce: 42 })
                .serialize_frame()
                .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        manager
            .send_to("peer-1", &NetworkMessage::Ping(PingMessage { nonce: 42 }))
            .unwrap();

        let response = manager.receive_from("peer-1").unwrap();

        assert_eq!(response, NetworkMessage::Pong(PongMessage { nonce: 42 }));

        server.join().unwrap();
    }

    #[test]
    fn try_receive_returns_none_without_removing_idle_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(150));
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let result = manager.try_receive_from("peer-1").unwrap();

        assert!(result.is_none());
        assert_eq!(manager.peer_count(), 1);

        server.join().unwrap();
    }

    #[test]
    fn try_receive_preserves_partial_header_until_message_is_complete() {
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (continue_tx, continue_rx) = mpsc::channel();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let frame = NetworkMessage::Ping(PingMessage { nonce: 77 })
                .serialize_frame()
                .unwrap();

            stream.write_all(&frame[..5]).unwrap();
            ready_tx.send(()).unwrap();
            continue_rx.recv().unwrap();
            stream.write_all(&frame[5..]).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        ready_rx.recv().unwrap();

        let partial = manager.try_receive_from("peer-1").unwrap();
        assert!(partial.is_none());
        assert_eq!(manager.peer_count(), 1);

        continue_tx.send(()).unwrap();

        let mut received = None;
        for _ in 0..100 {
            if let Some(message) = manager.try_receive_from("peer-1").unwrap() {
                received = Some(message);
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        assert_eq!(
            received,
            Some(NetworkMessage::Ping(PingMessage { nonce: 77 }))
        );
        assert_eq!(manager.peer_count(), 1);

        server.join().unwrap();
    }

    #[test]
    fn try_receive_preserves_partial_payload_until_message_is_complete() {
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (continue_tx, continue_rx) = mpsc::channel();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let frame = NetworkMessage::Ping(PingMessage { nonce: 88 })
                .serialize_frame()
                .unwrap();

            let split = super::super::message::FRAME_HEADER_SIZE + 2;
            stream.write_all(&frame[..split]).unwrap();
            ready_tx.send(()).unwrap();
            continue_rx.recv().unwrap();
            stream.write_all(&frame[split..]).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        ready_rx.recv().unwrap();

        let partial = manager.try_receive_from("peer-1").unwrap();
        assert!(partial.is_none());
        assert_eq!(manager.peer_count(), 1);

        continue_tx.send(()).unwrap();

        let mut received = None;
        for _ in 0..100 {
            if let Some(message) = manager.try_receive_from("peer-1").unwrap() {
                received = Some(message);
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        assert_eq!(
            received,
            Some(NetworkMessage::Ping(PingMessage { nonce: 88 }))
        );
        assert_eq!(manager.peer_count(), 1);

        server.join().unwrap();
    }

    #[test]
    fn try_receive_disconnects_peer_with_invalid_network_magic() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut header = [0u8; super::super::message::FRAME_HEADER_SIZE];
            header[..4].copy_from_slice(b"BAD!");
            stream.write_all(&header).unwrap();
            thread::sleep(Duration::from_millis(100));
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let mut result = None;
        for _ in 0..100 {
            match manager.try_receive_from("peer-1") {
                Err(error) => {
                    result = Some(error);
                    break;
                }
                Ok(_) => thread::sleep(Duration::from_millis(2)),
            }
        }

        assert_eq!(result.unwrap().kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }

    #[test]
    fn receive_from_with_timeout_removes_peer_after_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(200));
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let result = manager.receive_from_with_timeout("peer-1", Duration::from_millis(30));

        assert!(matches!(
            result.unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }

    #[test]
    fn receive_from_removes_peer_after_disconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        server.join().unwrap();

        let result = manager.receive_from("peer-1");

        assert!(result.is_err());
        assert_eq!(manager.peer_count(), 0);
    }
}

#[cfg(test)]
mod ping_tests {
    use super::*;
    use crate::network::message::{NetworkMessage, PongMessage, read_message};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn ping_peer_rejects_wrong_pong_nonce() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Pong(PongMessage { nonce: 99 })
                .serialize_frame()
                .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let result = manager.ping_peer("peer-1", 42);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);
        server.join().unwrap();
    }

    #[test]
    fn ping_peer_removes_connection_after_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let first = read_message(&mut stream).unwrap();
            assert_eq!(
                first,
                NetworkMessage::Ping(crate::network::message::PingMessage { nonce: 42 })
            );

            thread::sleep(std::time::Duration::from_millis(100));

            let mut byte = [0u8; 1];
            assert_eq!(stream.read(&mut byte).unwrap(), 0);
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let result =
            manager.ping_peer_with_timeout("peer-1", 42, std::time::Duration::from_millis(30));

        assert!(matches!(
            result.unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }

    #[test]
    fn ping_peer_accepts_matching_pong() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let message = read_message(&mut stream).unwrap();

            assert_eq!(
                message,
                NetworkMessage::Ping(crate::network::message::PingMessage { nonce: 42 })
            );

            let response = NetworkMessage::Pong(PongMessage { nonce: 42 })
                .serialize_frame()
                .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        manager.ping_peer("peer-1", 42).unwrap();

        server.join().unwrap();
    }
}

impl NetworkManager {
    pub fn accept_and_handshake(
        &mut self,
        listener: &NodeListener,
        id: String,
        blockchain: &crate::blockchain::Blockchain,
        config: &super::handshake::HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<super::message::VersionMessage> {
        self.validate_new_peer(&id)?;
        let (peer, remote_address) = listener.accept()?;
        self.finish_incoming_handshake(id, peer, remote_address, blockchain, config, timeout)
    }

    pub fn try_accept_and_handshake(
        &mut self,
        listener: &NodeListener,
        id: String,
        blockchain: &crate::blockchain::Blockchain,
        config: &super::handshake::HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<Option<super::message::VersionMessage>> {
        self.validate_new_peer(&id)?;

        let Some((peer, remote_address)) = listener.try_accept()? else {
            return Ok(None);
        };

        self.finish_incoming_handshake(id, peer, remote_address, blockchain, config, timeout)
            .map(Some)
    }

    pub fn try_accept_and_handshake_auto_id(
        &mut self,
        listener: &NodeListener,
        blockchain: &crate::blockchain::Blockchain,
        config: &super::handshake::HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<Option<(String, super::message::VersionMessage)>> {
        let Some((peer, remote_address)) = listener.try_accept()? else {
            return Ok(None);
        };

        let id = format!("in:{}", remote_address);
        self.validate_new_peer(&id)?;

        let version = self.finish_incoming_handshake(
            id.clone(),
            peer,
            remote_address,
            blockchain,
            config,
            timeout,
        )?;

        Ok(Some((id, version)))
    }

    pub fn start_incoming_handshake_auto_id(
        &mut self,
        listener: &NodeListener,
        blockchain: &crate::blockchain::Blockchain,
        config: &super::handshake::HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<Option<String>> {
        let Some((mut peer, remote_address)) = listener.try_accept()? else {
            return Ok(None);
        };

        let actual_address = peer.remote_addr()?;
        if actual_address != remote_address {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incoming peer address mismatch",
            ));
        }

        let id = format!("in:{}", remote_address);
        self.validate_new_peer(&id)?;

        let ip = normalize_ip(actual_address.ip());
        self.check_ip_ban(ip)?;
        self.validate_peer_ip(ip)?;
        self.ensure_ip_rate_state(ip)?;

        let local_version = config
            .local_version(blockchain)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| io::Error::other(error.to_string()))?
            .as_secs();

        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "handshake timeout is too large",
            )
        })?;

        peer.queue_message(&super::message::NetworkMessage::Version(
            local_version.clone(),
        ))?;

        self.pending_handshakes.insert(
            id.clone(),
            PendingHandshake {
                id: id.clone(),
                peer,
                ip,
                config: config.clone(),
                local_version,
                remote_version: None,
                local_auth: None,
                remote_auth: None,
                transcript: None,
                local_proof_sent: false,
                started_at,
                deadline,
            },
        );

        Ok(Some(id))
    }

    pub fn poll_pending_connects(&mut self) -> Vec<(String, io::Error)> {
        let ids: Vec<String> = self.pending_connects.keys().cloned().collect();
        let mut errors = Vec::new();

        for id in ids {
            let expired = self
                .pending_connects
                .get(&id)
                .is_some_and(|pending| Instant::now() >= pending.deadline);

            if expired {
                self.pending_connects.remove(&id);
                errors.push((
                    id,
                    io::Error::new(io::ErrorKind::TimedOut, "outbound connection timed out"),
                ));
                continue;
            }

            let poll_result = {
                let Some(pending) = self.pending_connects.get(&id) else {
                    continue;
                };

                let mut descriptor = libc::pollfd {
                    fd: pending.socket.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };

                let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
                (result, descriptor.revents)
            };

            if poll_result.0 < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                self.pending_connects.remove(&id);
                errors.push((id, error));
                continue;
            }

            if poll_result.0 == 0 {
                continue;
            }

            let socket_error = match self.pending_connects.get(&id) {
                Some(pending) => pending.socket.take_error(),
                None => continue,
            };

            match socket_error {
                Ok(Some(error)) => {
                    self.pending_connects.remove(&id);
                    errors.push((id, error));
                    continue;
                }
                Err(error) => {
                    self.pending_connects.remove(&id);
                    errors.push((id, error));
                    continue;
                }
                Ok(None) => {}
            }

            if poll_result.1 & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                || poll_result.1 & libc::POLLOUT == 0
            {
                self.pending_connects.remove(&id);
                errors.push((
                    id,
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        "outbound socket did not become writable",
                    ),
                ));
                continue;
            }

            let Some(pending) = self.pending_connects.remove(&id) else {
                continue;
            };

            if pending.id != id {
                errors.push((
                    id,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "pending connection identity mismatch",
                    ),
                ));
                continue;
            }

            let stream: TcpStream = pending.socket.into();
            let mut peer = match Peer::from_incoming_stream(stream) {
                Ok(peer) => peer,
                Err(error) => {
                    errors.push((id, error));
                    continue;
                }
            };

            let remote_ip = match peer.remote_addr() {
                Ok(address) => normalize_ip(address.ip()),
                Err(error) => {
                    errors.push((id, error));
                    continue;
                }
            };

            if remote_ip != pending.ip {
                errors.push((
                    id,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "outbound peer IP address mismatch",
                    ),
                ));
                continue;
            }

            if let Err(error) = peer.queue_message(&super::message::NetworkMessage::Version(
                pending.local_version.clone(),
            )) {
                errors.push((id, error));
                continue;
            }

            self.pending_handshakes.insert(
                id.clone(),
                PendingHandshake {
                    id,
                    peer,
                    ip: pending.ip,
                    config: pending.config,
                    local_version: pending.local_version,
                    remote_version: None,
                    local_auth: None,
                    remote_auth: None,
                    transcript: None,
                    local_proof_sent: false,
                    started_at: pending.started_at,
                    deadline: pending.deadline,
                },
            );
        }

        errors
    }

    pub fn poll_pending_handshakes(
        &mut self,
        blockchain: &crate::blockchain::Blockchain,
    ) -> Vec<(String, io::Error)> {
        let ids: Vec<String> = self.pending_handshakes.keys().cloned().collect();
        let mut errors = Vec::new();

        for id in ids {
            let expired = self
                .pending_handshakes
                .get(&id)
                .is_some_and(|pending| Instant::now() >= pending.deadline);

            if expired {
                self.pending_handshakes.remove(&id);
                errors.push((
                    id,
                    io::Error::new(io::ErrorKind::TimedOut, "peer handshake timed out"),
                ));
                continue;
            }

            let flush_result = match self.pending_handshakes.get_mut(&id) {
                Some(pending) => pending.peer.try_flush_pending_send(),
                None => continue,
            };

            match flush_result {
                Ok(false) => continue,
                Err(error) => {
                    self.pending_handshakes.remove(&id);
                    errors.push((id, error));
                    continue;
                }
                Ok(true) => {
                    if let Some(pending) = self.pending_handshakes.get_mut(&id) {
                        if pending.transcript.is_some() && !pending.local_proof_sent {
                            pending.local_proof_sent = true;
                        }
                    }
                }
            }

            let receive_result: io::Result<Option<super::message::NetworkMessage>> = {
                let (pending_handshakes, ip_rate_limits) =
                    (&mut self.pending_handshakes, &mut self.ip_rate_limits);

                let Some(pending) = pending_handshakes.get_mut(&id) else {
                    continue;
                };

                match ip_rate_limits.get_mut(&pending.ip) {
                    Some(state) => {
                        state.last_seen = Instant::now();
                        pending.peer.try_receive_with_ip_bucket(&mut state.bucket)
                    }
                    None => Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "pending handshake IP rate state missing",
                    )),
                }
            };

            let message = match receive_result {
                Ok(None) => continue,
                Ok(Some(message)) => message,
                Err(error) => {
                    let ip = self.pending_handshakes.get(&id).map(|pending| pending.ip);
                    self.pending_handshakes.remove(&id);

                    if super::security::is_message_rate_limit_error(&error)
                        && let Some(ip) = ip
                    {
                        self.record_ip_violation(ip);
                    }

                    errors.push((id, error));
                    continue;
                }
            };

            let stage = self.pending_handshakes.get(&id).map(|pending| {
                (
                    pending.config.is_authenticated(),
                    pending.local_version.clone(),
                    pending.remote_version.clone(),
                    pending.local_auth.clone(),
                    pending.remote_auth.clone(),
                    pending.transcript.clone(),
                    pending.local_proof_sent,
                    pending.started_at,
                )
            });

            let Some((
                authenticated,
                local_version,
                remote_version,
                local_auth,
                remote_auth,
                transcript,
                local_proof_sent,
                started_at,
            )) = stage
            else {
                continue;
            };

            let fail = |message: &'static str| io::Error::new(io::ErrorKind::InvalidData, message);

            if remote_version.is_none() {
                let super::message::NetworkMessage::Version(remote) = message else {
                    self.pending_handshakes.remove(&id);
                    errors.push((id, fail("expected Version message during handshake")));
                    continue;
                };

                if let Err(error) =
                    super::handshake::validate_handshake(blockchain, &local_version, &remote)
                {
                    self.pending_handshakes.remove(&id);
                    errors.push((id, io::Error::new(io::ErrorKind::InvalidData, error)));
                    continue;
                }

                if authenticated {
                    let auth = match super::handshake::create_auth_init(
                        &self.pending_handshakes[&id].config,
                    ) {
                        Ok(auth) => auth,
                        Err(error) => {
                            self.pending_handshakes.remove(&id);
                            errors.push((id, io::Error::other(error)));
                            continue;
                        }
                    };

                    let queue_result = self
                        .pending_handshakes
                        .get_mut(&id)
                        .expect("pending handshake exists")
                        .peer
                        .queue_message(&super::message::NetworkMessage::AuthInit(auth.clone()));

                    if let Err(error) = queue_result {
                        self.pending_handshakes.remove(&id);
                        errors.push((id, error));
                        continue;
                    }

                    if let Some(pending) = self.pending_handshakes.get_mut(&id) {
                        pending.remote_version = Some(remote);
                        pending.local_auth = Some(auth);
                    }
                    continue;
                }

                let completed_at = match SystemTime::now().duration_since(UNIX_EPOCH) {
                    Ok(duration) => duration.as_secs(),
                    Err(error) => {
                        self.pending_handshakes.remove(&id);
                        errors.push((id, io::Error::other(error.to_string())));
                        continue;
                    }
                };

                let midpoint =
                    started_at.saturating_add(completed_at.saturating_sub(started_at) / 2);
                let offset = i128::from(remote.timestamp) - i128::from(midpoint);

                if let Some(pending) = self.pending_handshakes.remove(&id) {
                    if let Err(error) = self.register_peer_with_node_id(
                        pending.id.clone(),
                        pending.peer,
                        remote.node_id,
                    ) {
                        errors.push((id, error));
                        continue;
                    }
                }

                if offset.abs() <= i128::from(MAX_PEER_TIME_OFFSET_SECS) {
                    self.peer_time_offsets.insert(id, offset as i64);
                }
                continue;
            }

            let Some(remote_version) = remote_version else {
                continue;
            };

            if remote_auth.is_none() {
                let super::message::NetworkMessage::AuthInit(remote) = message else {
                    self.pending_handshakes.remove(&id);
                    errors.push((id, fail("expected AuthInit message during authentication")));
                    continue;
                };

                let Some(local_auth) = local_auth else {
                    self.pending_handshakes.remove(&id);
                    errors.push((id, fail("local authentication state is missing")));
                    continue;
                };

                let transcript = match super::handshake::build_auth_transcript(
                    &local_version,
                    &remote_version,
                    &local_auth,
                    &remote,
                ) {
                    Ok(transcript) => transcript,
                    Err(error) => {
                        self.pending_handshakes.remove(&id);
                        errors.push((id, io::Error::new(io::ErrorKind::InvalidData, error)));
                        continue;
                    }
                };

                let proof = match self.pending_handshakes[&id].config.signing_key() {
                    Some(_) => match super::handshake::sign_auth_transcript(
                        &self.pending_handshakes[&id].config,
                        &transcript,
                    ) {
                        Ok(proof) => proof,
                        Err(error) => {
                            self.pending_handshakes.remove(&id);
                            errors.push((id, io::Error::other(error)));
                            continue;
                        }
                    },
                    None => {
                        self.pending_handshakes.remove(&id);
                        errors.push((id, fail("local signing key is missing")));
                        continue;
                    }
                };

                let queue_result = self
                    .pending_handshakes
                    .get_mut(&id)
                    .expect("pending handshake exists")
                    .peer
                    .queue_message(&super::message::NetworkMessage::AuthProof(proof));

                if let Err(error) = queue_result {
                    self.pending_handshakes.remove(&id);
                    errors.push((id, error));
                    continue;
                }

                if let Some(pending) = self.pending_handshakes.get_mut(&id) {
                    pending.remote_auth = Some(remote);
                    pending.transcript = Some(transcript);
                    pending.local_proof_sent = false;
                }
                continue;
            }

            if !local_proof_sent {
                continue;
            }

            let super::message::NetworkMessage::AuthProof(proof) = message else {
                self.pending_handshakes.remove(&id);
                errors.push((id, fail("expected AuthProof message during authentication")));
                continue;
            };

            let Some(remote_auth) = remote_auth else {
                self.pending_handshakes.remove(&id);
                errors.push((id, fail("remote authentication state is missing")));
                continue;
            };

            let Some(transcript) = transcript else {
                self.pending_handshakes.remove(&id);
                errors.push((id, fail("authentication transcript is missing")));
                continue;
            };

            if let Err(error) = super::handshake::verify_auth_proof(
                &remote_version,
                &remote_auth,
                &transcript,
                &proof,
            ) {
                self.pending_handshakes.remove(&id);
                errors.push((id, io::Error::new(io::ErrorKind::InvalidData, error)));
                continue;
            }

            if let Some(identity_store) = self.identity_store.as_mut() {
                if let Err(error) =
                    identity_store.verify_or_insert(remote_version.node_id, remote_auth.public_key)
                {
                    self.pending_handshakes.remove(&id);
                    errors.push((id, error));
                    continue;
                }
            }

            let completed_at = match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(duration) => duration.as_secs(),
                Err(error) => {
                    self.pending_handshakes.remove(&id);
                    errors.push((id, io::Error::other(error.to_string())));
                    continue;
                }
            };

            let midpoint = started_at.saturating_add(completed_at.saturating_sub(started_at) / 2);
            let offset = i128::from(remote_version.timestamp) - i128::from(midpoint);

            if let Some(pending) = self.pending_handshakes.remove(&id) {
                if let Err(error) = self.register_peer_with_node_id(
                    pending.id.clone(),
                    pending.peer,
                    remote_version.node_id,
                ) {
                    errors.push((id, error));
                    continue;
                }
            }

            if offset.abs() <= i128::from(MAX_PEER_TIME_OFFSET_SECS) {
                self.peer_time_offsets.insert(id, offset as i64);
            }
        }

        errors
    }

    fn finish_incoming_handshake(
        &mut self,
        id: String,
        mut peer: Peer,
        remote_address: SocketAddr,
        blockchain: &crate::blockchain::Blockchain,
        config: &super::handshake::HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<super::message::VersionMessage> {
        let actual_address = peer.remote_addr()?;

        if actual_address != remote_address {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incoming peer address mismatch",
            ));
        }

        let ip = normalize_ip(actual_address.ip());
        self.check_ip_ban(ip)?;
        self.validate_peer_ip(ip)?;
        self.ensure_ip_rate_state(ip)?;

        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| io::Error::other(error.to_string()))?
            .as_secs();

        let handshake_result = {
            let ip_state = self.ip_rate_limits.get_mut(&ip).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "IP rate state not registered")
            })?;
            ip_state.last_seen = Instant::now();
            peer.handshake_with_ip_bucket(blockchain, config, timeout, &mut ip_state.bucket)
        };

        let remote_version = match handshake_result {
            Ok(version) => version,
            Err(error) => {
                if super::security::is_message_rate_limit_error(&error) {
                    self.record_ip_violation(ip);
                }
                return Err(error);
            }
        };

        let completed_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| io::Error::other(error.to_string()))?
            .as_secs();

        let midpoint = started_at.saturating_add(completed_at.saturating_sub(started_at) / 2);
        let offset = i128::from(remote_version.timestamp) - i128::from(midpoint);

        self.register_peer_with_node_id(id.clone(), peer, remote_version.node_id)?;

        if offset.abs() <= i128::from(MAX_PEER_TIME_OFFSET_SECS) {
            self.peer_time_offsets.insert(id, offset as i64);
        }

        Ok(remote_version)
    }

    pub fn connect_and_handshake<A: ToSocketAddrs>(
        &mut self,
        id: String,
        address: A,
        blockchain: &crate::blockchain::Blockchain,
        config: &super::handshake::HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<super::message::VersionMessage> {
        let (mut peer, ip) = self.connect_peer_with_admission(&id, address)?;

        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| io::Error::other(error.to_string()))?
            .as_secs();

        let handshake_result = {
            let ip_state = self.ip_rate_limits.get_mut(&ip).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "IP rate state not registered")
            })?;
            ip_state.last_seen = Instant::now();
            peer.handshake_with_ip_bucket(blockchain, config, timeout, &mut ip_state.bucket)
        };

        let remote_version = match handshake_result {
            Ok(version) => version,
            Err(error) => {
                if super::security::is_message_rate_limit_error(&error) {
                    self.record_ip_violation(ip);
                }
                return Err(error);
            }
        };

        let completed_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| io::Error::other(error.to_string()))?
            .as_secs();

        let midpoint = started_at.saturating_add(completed_at.saturating_sub(started_at) / 2);
        let offset = i128::from(remote_version.timestamp) - i128::from(midpoint);

        self.register_peer_with_node_id(id.clone(), peer, remote_version.node_id)?;

        if offset.abs() <= i128::from(MAX_PEER_TIME_OFFSET_SECS) {
            self.peer_time_offsets.insert(id, offset as i64);
        }

        Ok(remote_version)
    }
}

#[cfg(test)]
mod connect_handshake_tests {
    use super::*;
    use crate::network::handshake::HandshakeConfig;
    use crate::network::message::{NetworkMessage, read_message};
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn registers_peer_after_successful_handshake() {
        let blockchain = crate::test_support::sample_chain();
        let client_config = HandshakeConfig::new([1; 32]);
        let server_config = HandshakeConfig::new([2; 32])
            .local_version(&blockchain)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();
            let response = NetworkMessage::Version(server_config)
                .serialize_frame()
                .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        let remote = manager
            .connect_and_handshake(
                "peer-1".to_string(),
                address,
                &blockchain,
                &client_config,
                Duration::from_secs(2),
            )
            .unwrap();

        assert_eq!(remote.node_id, [2; 32]);
        assert_eq!(manager.peer_count(), 1);
        assert!(manager.peer_time_offsets.contains_key("peer-1"));
        server.join().unwrap();
    }

    #[test]
    fn accepts_peer_but_ignores_excessive_time_offset() {
        let blockchain = crate::test_support::sample_chain();
        let client_config = HandshakeConfig::new([1; 32]);
        let mut server_config = HandshakeConfig::new([2; 32])
            .local_version(&blockchain)
            .unwrap();

        server_config.timestamp = server_config
            .timestamp
            .saturating_add(MAX_PEER_TIME_OFFSET_SECS as u64)
            .saturating_add(1);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();
            let response = NetworkMessage::Version(server_config)
                .serialize_frame()
                .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager
            .connect_and_handshake(
                "peer-time-test".to_string(),
                address,
                &blockchain,
                &client_config,
                Duration::from_secs(2),
            )
            .unwrap();

        assert_eq!(manager.peer_count(), 1);
        assert!(!manager.peer_time_offsets.contains_key("peer-time-test"));

        server.join().unwrap();
    }

    #[test]
    fn connect_and_handshake_rejects_duplicate_peer_id() {
        let blockchain = crate::test_support::sample_chain();
        let client_config = HandshakeConfig::new([1; 32]);
        let server_config = HandshakeConfig::new([2; 32])
            .local_version(&blockchain)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();
            let response = NetworkMessage::Version(server_config)
                .serialize_frame()
                .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager
            .connect_and_handshake(
                "peer-1".to_string(),
                address,
                &blockchain,
                &client_config,
                Duration::from_secs(2),
            )
            .unwrap();

        let unused_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let unused_address = unused_listener.local_addr().unwrap();
        drop(unused_listener);

        let result = manager.connect_and_handshake(
            "peer-1".to_string(),
            unused_address,
            &blockchain,
            &client_config,
            Duration::from_secs(2),
        );

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(manager.peer_count(), 1);

        drop(manager);
        server.join().unwrap();
    }

    #[test]
    fn connect_and_handshake_rejects_connections_above_limit() {
        let mut manager = NetworkManager::new();
        let mut servers = Vec::new();

        for index in 0..MAX_ACTIVE_PEERS {
            let listener = TcpListener::bind((
                std::net::Ipv4Addr::new(127, 0, 0, ((index / MAX_PEERS_PER_IP) + 1) as u8),
                0,
            ))
            .unwrap();
            let address = listener.local_addr().unwrap();

            servers.push(thread::spawn(move || {
                let _ = listener.accept().unwrap();
            }));

            manager.connect(format!("peer-{index}"), address).unwrap();
        }

        assert_eq!(manager.peer_count(), MAX_ACTIVE_PEERS);

        let unused_listener = TcpListener::bind((
            std::net::Ipv4Addr::new(
                127,
                0,
                0,
                (MAX_ACTIVE_PEERS.div_ceil(MAX_PEERS_PER_IP) + 1) as u8,
            ),
            0,
        ))
        .unwrap();
        let unused_address = unused_listener.local_addr().unwrap();
        drop(unused_listener);

        let blockchain = crate::test_support::sample_chain();
        let config = HandshakeConfig::new([1; 32]);

        let result = manager.connect_and_handshake(
            "extra-peer".to_string(),
            unused_address,
            &blockchain,
            &config,
            Duration::from_secs(2),
        );

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(manager.peer_count(), MAX_ACTIVE_PEERS);

        drop(manager);
        for server in servers {
            server.join().unwrap();
        }
    }
}

#[cfg(test)]
mod get_headers_tests {
    use super::*;
    use crate::network::message::{
        GetHeadersMessage, HeadersMessage, NetworkMessage, read_message,
    };
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    fn sample_miner_address() -> String {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        derive_address(&key.verifying_key())
    }

    #[test]
    fn serves_headers_requested_by_peer() {
        let mut blockchain = crate::test_support::sample_chain();
        blockchain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let genesis_hash = blockchain.blocks[0].calculate_hash_bytes();
        let expected_hash = blockchain.blocks[1].calculate_hash_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let request = NetworkMessage::GetHeaders(GetHeadersMessage {
                locator_hashes: vec![genesis_hash],
                stop_hash: None,
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&request).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::Headers(HeadersMessage { headers }) => {
                    assert_eq!(headers.len(), 1);
                    assert_eq!(headers[0].hash, expected_hash);
                }
                other => panic!("unexpected response: {:?}", other),
            }
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        manager.handle_get_headers("peer-1", &blockchain).unwrap();

        server.join().unwrap();
    }

    #[test]
    fn removes_peer_when_local_blockchain_is_invalid() {
        let mut blockchain = crate::test_support::sample_chain();
        blockchain.blocks.clear();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = NetworkMessage::GetHeaders(GetHeadersMessage {
                locator_hashes: vec![],
                stop_hash: None,
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&request).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let error = manager
            .handle_get_headers("peer-1", &blockchain)
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);
        server.join().unwrap();
    }

    #[test]
    fn rejects_non_get_headers_message() {
        use crate::network::message::PingMessage;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let ping = NetworkMessage::Ping(PingMessage { nonce: 42 })
                .serialize_frame()
                .unwrap();
            stream.write_all(&ping).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let error = manager
            .handle_get_headers("peer-1", &crate::test_support::sample_chain())
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);
        server.join().unwrap();
    }
}

#[cfg(test)]
mod request_headers_tests {
    use super::*;
    use crate::network::message::{
        BlockHeaderMessage, HeadersMessage, NetworkMessage, read_message,
    };
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    fn sample_miner_address() -> String {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        derive_address(&key.verifying_key())
    }

    #[test]
    fn rejects_headers_too_far_in_the_future() {
        let local_chain = crate::test_support::sample_chain();
        let genesis_hash = local_chain.blocks[0].calculate_hash_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: vec![BlockHeaderMessage {
                    index: 1,
                    timestamp: u64::MAX,
                    previous_hash: genesis_hash,
                    nonce: 0,
                    hash: [9u8; 32],
                }],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-future".to_string(), address).unwrap();

        let result = manager.request_headers("peer-future", &local_chain, None);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);
        server.join().unwrap();
    }

    #[test]
    fn requests_and_accepts_valid_headers() {
        let mut source = crate::test_support::sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let genesis_hash = source.blocks[0].calculate_hash_bytes();
        let expected_headers = source.headers_after_locator(&[genesis_hash], None).unwrap();
        let expected_headers_for_server = expected_headers.clone();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetHeaders(request) => {
                    assert_eq!(request.locator_hashes, vec![genesis_hash]);
                    assert_eq!(request.stop_hash, None);
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: expected_headers_for_server,
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let local_chain = crate::test_support::sample_chain();
        let headers = manager
            .request_headers("peer-1", &local_chain, None)
            .unwrap();

        assert_eq!(headers, expected_headers);
        assert_eq!(manager.peer_count(), 1);
        server.join().unwrap();
    }

    #[test]
    fn rejects_headers_after_requested_stop_hash() {
        let local_chain = crate::test_support::sample_chain();
        let genesis_hash = local_chain.blocks[0].calculate_hash_bytes();
        let stop_hash = [2u8; 32];

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetHeaders(request) => {
                    assert_eq!(request.stop_hash, Some(stop_hash));
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: vec![
                    BlockHeaderMessage {
                        index: 1,
                        timestamp: 600,
                        previous_hash: genesis_hash,
                        nonce: 0,
                        hash: [1u8; 32],
                    },
                    BlockHeaderMessage {
                        index: 2,
                        timestamp: 1200,
                        previous_hash: [1u8; 32],
                        nonce: 0,
                        hash: stop_hash,
                    },
                    BlockHeaderMessage {
                        index: 3,
                        timestamp: 1800,
                        previous_hash: stop_hash,
                        nonce: 0,
                        hash: [3u8; 32],
                    },
                ],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let result = manager.request_headers("peer-1", &local_chain, Some(stop_hash));

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);
        server.join().unwrap();
    }

    #[test]
    fn rejects_headers_connected_to_local_block_outside_locator() {
        let mut local_chain = crate::test_support::sample_chain();

        for height in 1..=12 {
            local_chain
                .add_block(Vec::new(), height * 600, sample_miner_address())
                .unwrap();
        }

        let parent_hash = local_chain.blocks[1].calculate_hash_bytes();
        let locator = local_chain.build_locator().unwrap();
        assert!(!locator.contains(&parent_hash));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetHeaders(request) => {
                    assert!(!request.locator_hashes.contains(&parent_hash));
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: vec![BlockHeaderMessage {
                    index: 2,
                    timestamp: 1200,
                    previous_hash: parent_hash,
                    nonce: 0,
                    hash: [8; 32],
                }],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let result = manager.request_headers("peer-1", &local_chain, None);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);
        server.join().unwrap();
    }

    #[test]
    fn rejects_headers_not_connected_to_local_chain() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: vec![BlockHeaderMessage {
                    index: 1,
                    timestamp: 600,
                    previous_hash: [9; 32],
                    nonce: 0,
                    hash: [8; 32],
                }],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let local_chain = crate::test_support::sample_chain();
        let result = manager.request_headers("peer-1", &local_chain, None);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);
        server.join().unwrap();
    }

    #[test]
    fn accepts_non_monotonic_headers_above_median_time_past() {
        let mut local_chain = crate::test_support::sample_chain();
        for height in 1..=10 {
            local_chain
                .add_block(Vec::new(), height * 600, sample_miner_address())
                .unwrap();
        }

        let parent_hash = local_chain.blocks.last().unwrap().calculate_hash_bytes();
        let headers = vec![
            BlockHeaderMessage {
                index: 11,
                timestamp: 6600,
                previous_hash: parent_hash,
                nonce: 0,
                hash: [11; 32],
            },
            BlockHeaderMessage {
                index: 12,
                timestamp: 4000,
                previous_hash: [11; 32],
                nonce: 0,
                hash: [12; 32],
            },
        ];

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();
            let response = NetworkMessage::Headers(HeadersMessage { headers })
                .serialize_frame()
                .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let result = manager.request_headers("peer-1", &local_chain, None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), 2);

        server.join().unwrap();
    }

    #[test]
    fn rejects_header_timestamp_equal_to_median_time_past() {
        let mut local_chain = crate::test_support::sample_chain();
        for height in 1..=10 {
            local_chain
                .add_block(Vec::new(), height * 600, sample_miner_address())
                .unwrap();
        }

        let parent_hash = local_chain.blocks.last().unwrap().calculate_hash_bytes();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();
            let response = NetworkMessage::Headers(HeadersMessage {
                headers: vec![BlockHeaderMessage {
                    index: 11,
                    timestamp: 3000,
                    previous_hash: parent_hash,
                    nonce: 0,
                    hash: [13; 32],
                }],
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let result = manager.request_headers("peer-1", &local_chain, None);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }
}

#[cfg(test)]
mod get_blocks_tests {
    use super::*;
    use crate::network::message::{BlocksMessage, GetBlocksMessage, NetworkMessage, read_message};
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    fn sample_miner_address() -> String {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        derive_address(&key.verifying_key())
    }

    #[test]
    fn serves_blocks_requested_by_peer() {
        let mut blockchain = crate::test_support::sample_chain();
        blockchain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let expected_hash = blockchain.blocks[1].calculate_hash_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let request = NetworkMessage::GetBlocks(GetBlocksMessage {
                block_hashes: vec![expected_hash],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&request).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::Blocks(BlocksMessage { blocks }) => {
                    assert_eq!(blocks.len(), 1);

                    let decoded = crate::blockchain::storage::decode_block(&blocks[0]).unwrap();

                    assert_eq!(decoded.calculate_hash_bytes(), expected_hash);
                }
                other => panic!("unexpected response: {:?}", other),
            }
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        manager.handle_get_blocks("peer-1", &blockchain).unwrap();

        server.join().unwrap();
    }

    #[test]
    fn removes_peer_when_block_encoding_fails() {
        let mut blockchain = crate::test_support::sample_chain();
        blockchain.blocks[0].previous_hash = "x".repeat(1_000_001);
        let genesis_hash = blockchain.blocks[0].calculate_hash_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = NetworkMessage::GetBlocks(GetBlocksMessage {
                block_hashes: vec![genesis_hash],
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&request).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let error = manager
            .handle_get_blocks("peer-1", &blockchain)
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);
        server.join().unwrap();
    }

    #[test]
    fn rejects_aggregate_block_response_over_message_limit() {
        let mut blockchain = crate::test_support::sample_chain();
        blockchain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        blockchain
            .add_block(Vec::new(), 1200, sample_miner_address())
            .unwrap();

        for block in &mut blockchain.blocks {
            block.previous_hash = "x".repeat(800_000);
        }

        let hashes = blockchain
            .blocks
            .iter()
            .map(|block| block.calculate_hash_bytes())
            .collect();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = NetworkMessage::GetBlocks(GetBlocksMessage {
                block_hashes: hashes,
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&request).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let error = manager
            .handle_get_blocks("peer-1", &blockchain)
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);
        server.join().unwrap();
    }

    #[test]
    fn rejects_unknown_requested_block_hash() {
        let blockchain = crate::test_support::sample_chain();
        let unknown_hash = [9u8; 32];

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let request = NetworkMessage::GetBlocks(GetBlocksMessage {
                block_hashes: vec![unknown_hash],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&request).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let error = manager
            .handle_get_blocks("peer-1", &blockchain)
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }
}

#[cfg(test)]
mod request_blocks_tests {
    use super::*;
    use crate::network::message::{BlocksMessage, NetworkMessage, read_message};
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn rejects_duplicate_requested_block_hashes() {
        let mut manager = NetworkManager::new();
        let mut blockchain = crate::test_support::sample_chain();
        let duplicate_hash = [7u8; 32];

        let result = manager.request_blocks(
            "peer-1",
            &mut blockchain,
            vec![duplicate_hash, duplicate_hash],
        );

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(blockchain.blocks.len(), 1);
        assert_eq!(manager.peer_count(), 0);
    }

    #[test]
    fn rejects_block_too_far_in_the_future_without_changing_chain() {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let miner = derive_address(&key.verifying_key());

        let mut source = crate::test_support::sample_chain();
        source.add_block(Vec::new(), 600, miner).unwrap();

        source.blocks[1].timestamp = u64::MAX;
        source.blocks[1].hash = source.blocks[1].calculate_hash();

        let expected_hash = source.blocks[1].calculate_hash_bytes();
        let encoded = crate::blockchain::storage::encode_block(&source.blocks[1]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![encoded],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-future".to_string(), address).unwrap();

        let mut local_chain = crate::test_support::sample_chain();
        let result = manager.request_blocks("peer-future", &mut local_chain, vec![expected_hash]);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(local_chain.blocks.len(), 1);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }

    #[test]
    fn rejects_tampered_block_without_changing_chain() {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let miner = derive_address(&key.verifying_key());

        let mut source = crate::test_support::sample_chain();
        source.add_block(Vec::new(), 600, miner).unwrap();

        let expected_hash = source.blocks[1].calculate_hash_bytes();
        let mut encoded = crate::blockchain::storage::encode_block(&source.blocks[1]).unwrap();

        *encoded.last_mut().unwrap() ^= 1;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![encoded],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let mut local_chain = crate::test_support::sample_chain();

        let result = manager.request_blocks("peer-1", &mut local_chain, vec![expected_hash]);

        assert!(result.is_err());
        assert_eq!(local_chain.blocks.len(), 1);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }

    #[test]
    fn rejects_incomplete_block_response_without_changing_chain() {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let miner = derive_address(&key.verifying_key());

        let mut source = crate::test_support::sample_chain();
        source.add_block(Vec::new(), 600, miner.clone()).unwrap();
        source.add_block(Vec::new(), 1200, miner).unwrap();

        let first_hash = source.blocks[1].calculate_hash_bytes();
        let second_hash = source.blocks[2].calculate_hash_bytes();
        let encoded = crate::blockchain::storage::encode_block(&source.blocks[1]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![encoded],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let mut local_chain = crate::test_support::sample_chain();

        let result =
            manager.request_blocks("peer-1", &mut local_chain, vec![first_hash, second_hash]);

        assert!(result.is_err());
        assert_eq!(local_chain.blocks.len(), 1);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }

    #[test]
    fn rejects_out_of_order_blocks_without_changing_chain() {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let miner = derive_address(&key.verifying_key());

        let mut source = crate::test_support::sample_chain();
        source.add_block(Vec::new(), 600, miner.clone()).unwrap();
        source.add_block(Vec::new(), 1200, miner).unwrap();

        let first_hash = source.blocks[1].calculate_hash_bytes();
        let second_hash = source.blocks[2].calculate_hash_bytes();

        let first = crate::blockchain::storage::encode_block(&source.blocks[1]).unwrap();
        let second = crate::blockchain::storage::encode_block(&source.blocks[2]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![second, first],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let mut local_chain = crate::test_support::sample_chain();

        let result =
            manager.request_blocks("peer-1", &mut local_chain, vec![first_hash, second_hash]);

        assert!(result.is_err());
        assert_eq!(local_chain.blocks.len(), 1);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }

    #[test]
    fn requests_and_accepts_valid_blocks() {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let miner = derive_address(&key.verifying_key());

        let mut source = crate::test_support::sample_chain();
        source.add_block(Vec::new(), 600, miner).unwrap();

        let expected_hash = source.blocks[1].calculate_hash_bytes();
        let encoded = crate::blockchain::storage::encode_block(&source.blocks[1]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetBlocks(request) => {
                    assert_eq!(request.block_hashes, vec![expected_hash]);
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![encoded],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let mut local_chain = crate::test_support::sample_chain();

        manager
            .request_blocks("peer-1", &mut local_chain, vec![expected_hash])
            .unwrap();

        assert_eq!(local_chain.blocks.len(), 2);
        assert_eq!(local_chain.blocks[1].calculate_hash_bytes(), expected_hash);

        server.join().unwrap();
    }
}

#[cfg(test)]
mod get_blocks_invalid_tests {
    use super::*;
    use crate::network::message::{NetworkMessage, PingMessage};
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn rejects_non_get_blocks_message() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let ping = NetworkMessage::Ping(PingMessage { nonce: 42 })
                .serialize_frame()
                .unwrap();

            stream.write_all(&ping).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();

        let error = manager
            .handle_get_blocks("peer-1", &crate::test_support::sample_chain())
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }
}

#[cfg(test)]
mod adjusted_time_tests {
    use super::*;

    #[test]
    fn uses_local_time_when_fewer_than_five_offsets_exist() {
        assert_eq!(calculate_adjusted_time(1000, [10, 20, 30, 40]), 1000);
    }

    #[test]
    fn uses_median_offset_with_odd_sample_count() {
        assert_eq!(calculate_adjusted_time(1000, [100, -10, 20, 30, 40]), 1030);
    }

    #[test]
    fn uses_average_of_middle_offsets_with_even_sample_count() {
        assert_eq!(
            calculate_adjusted_time(1000, [10, 20, 30, 40, 50, 60]),
            1035
        );
    }

    #[test]
    fn clamps_adjusted_time_to_zero() {
        assert_eq!(
            calculate_adjusted_time(10, [-100, -100, -100, -100, -100]),
            0
        );
    }

    #[test]
    fn clamps_adjusted_time_to_u64_max() {
        assert_eq!(calculate_adjusted_time(u64::MAX, [1, 1, 1, 1, 1]), u64::MAX);
    }
}

#[cfg(test)]
mod ip_ban_tests {
    use super::*;

    #[test]
    fn escalates_through_all_five_ban_stages() {
        let durations = [
            Duration::from_secs(5 * 60),
            Duration::from_secs(15 * 60),
            Duration::from_secs(60 * 60),
            Duration::from_secs(6 * 60 * 60),
            Duration::from_secs(24 * 60 * 60),
        ];

        let mut state = IpRateState::new();
        let mut now = Instant::now();

        for (index, expected) in durations.iter().enumerate() {
            assert_eq!(state.record_violation(now), *expected);
            assert_eq!(state.violation_strikes, (index + 1) as u8);
            assert_eq!(state.ban_remaining(now), Some(*expected));

            now = state.banned_until.unwrap();
            assert_eq!(state.ban_remaining(now), None);
        }

        assert_eq!(state.record_violation(now), durations[4]);
        assert_eq!(state.violation_strikes, 5);
    }

    #[test]
    fn repeated_violation_during_active_ban_does_not_escalate_or_extend() {
        let mut state = IpRateState::new();
        let now = Instant::now();

        let first_ban = state.record_violation(now);
        let strikes = state.violation_strikes;
        let original_expiry = state.banned_until.unwrap();
        let later = now + Duration::from_secs(30);

        let remaining = state.record_violation(later);

        assert_eq!(remaining, first_ban - Duration::from_secs(30));
        assert_eq!(state.violation_strikes, strikes);
        assert_eq!(state.banned_until, Some(original_expiry));
    }

    #[test]
    fn expired_ban_allows_next_escalation_stage() {
        let mut state = IpRateState::new();
        let now = Instant::now();

        assert_eq!(state.record_violation(now), Duration::from_secs(5 * 60));

        let expiry = state.banned_until.unwrap();
        assert_eq!(state.record_violation(expiry), Duration::from_secs(15 * 60));
        assert_eq!(state.violation_strikes, 2);
    }
}

#[cfg(test)]
mod ip_ban_admission_tests {
    use super::*;
    use crate::network::handshake::HandshakeConfig;

    fn test_ip() -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10))
    }

    #[test]
    fn rejects_ip_during_active_ban() {
        let mut manager = NetworkManager::new();
        let ip = test_ip();
        let mut state = IpRateState::new();
        state.banned_until = Some(Instant::now() + Duration::from_secs(60));
        manager.ip_rate_limits.insert(ip, state);

        let result = manager.check_ip_ban(ip);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn preserves_stale_address_for_pending_handshake_ip() {
        let mut manager = NetworkManager::new();
        let source = IpAddr::V4("198.51.100.10".parse().unwrap());
        let address = "192.168.1.10:8333";
        let ip = IpAddr::V4("192.168.1.10".parse().unwrap());

        assert!(manager.add_peer_address_from(source, address.into()));

        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.try_accept().unwrap().unwrap();
        let blockchain = crate::test_support::sample_chain();
        let config = HandshakeConfig::new([1; 32]);
        let local_version = config.local_version(&blockchain).unwrap();

        manager.pending_handshakes.insert(
            "pending-handshake".into(),
            PendingHandshake {
                id: "pending-handshake".into(),
                peer,
                ip,
                config: config.clone(),
                local_version,
                remote_version: None,
                local_auth: None,
                remote_auth: None,
                transcript: None,
                local_proof_sent: false,
                started_at: 1,
                deadline: Instant::now() + Duration::from_secs(30),
            },
        );

        manager.learned_address_seen_at.insert(
            address.into(),
            Instant::now() - LEARNED_ADDRESS_RETENTION - Duration::from_secs(1),
        );

        assert_eq!(manager.expire_stale_learned_addresses(), 0);
        assert!(manager.address_book.values().any(|value| value == address));
        drop(client);
    }

    #[test]
    fn preserves_stale_address_for_pending_connect_ip() {
        let mut manager = NetworkManager::new();
        let source = IpAddr::V4("198.51.100.10".parse().unwrap());
        let address = "192.168.1.10:8333";
        let ip = IpAddr::V4("192.168.1.10".parse().unwrap());

        assert!(manager.add_peer_address_from(source, address.into()));

        let blockchain = crate::test_support::sample_chain();
        let config = HandshakeConfig::new([1; 32]);
        let local_version = config.local_version(&blockchain).unwrap();
        let socket = Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();

        manager.pending_connects.insert(
            "pending-connect".into(),
            PendingConnect {
                id: "pending-connect".into(),
                socket,
                ip,
                config: config.clone(),
                local_version,
                started_at: 1,
                deadline: Instant::now() + Duration::from_secs(30),
            },
        );

        manager.learned_address_seen_at.insert(
            address.into(),
            Instant::now() - LEARNED_ADDRESS_RETENTION - Duration::from_secs(1),
        );

        assert_eq!(manager.expire_stale_learned_addresses(), 0);
        assert!(manager.address_book.values().any(|value| value == address));
    }

    #[test]
    fn violation_removes_pending_handshakes_sharing_the_ip() {
        let mut manager = NetworkManager::new();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

        manager.ip_rate_limits.insert(ip, IpRateState::new());

        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, remote_address) = listener.try_accept().unwrap().unwrap();
        assert_eq!(remote_address.ip(), ip);

        let id = "pending-test-peer".to_string();
        let blockchain = crate::test_support::sample_chain();
        let config = HandshakeConfig::new([1; 32]);
        let local_version = config.local_version(&blockchain).unwrap();

        manager.pending_handshakes.insert(
            id.clone(),
            PendingHandshake {
                id: id.clone(),
                peer,
                ip,
                config: config.clone(),
                local_version,
                remote_version: None,
                local_auth: None,
                remote_auth: None,
                transcript: None,
                local_proof_sent: false,
                started_at: 1,
                deadline: Instant::now() + Duration::from_secs(30),
            },
        );

        assert_eq!(manager.pending_handshakes.len(), 1);
        assert_eq!(
            manager.record_ip_violation(ip),
            Some(Duration::from_secs(5 * 60))
        );
        assert!(manager.pending_handshakes.is_empty());
        assert!(!manager.peer_ips.contains_key(&id));
        assert!(!manager.ip_connection_counts.contains_key(&ip));

        use std::io::Read;
        let mut response = [0u8; 1];
        assert_eq!(client.read(&mut response).unwrap(), 0);
    }

    #[test]
    fn violation_disconnects_all_peers_sharing_the_ip() {
        let mut manager = NetworkManager::new();
        let ip = test_ip();

        manager.ip_rate_limits.insert(ip, IpRateState::new());

        for id in ["peer-a", "peer-b", "peer-c"] {
            manager.peer_ips.insert(id.to_string(), ip);
            manager.peer_time_offsets.insert(id.to_string(), 10);
        }

        manager.ip_connection_counts.insert(ip, 3);

        assert_eq!(
            manager.record_ip_violation(ip),
            Some(Duration::from_secs(5 * 60))
        );

        assert!(manager.peer_ips.is_empty());
        assert!(manager.peer_time_offsets.is_empty());
        assert!(!manager.ip_connection_counts.contains_key(&ip));
        assert_eq!(
            manager.ip_rate_limits.get(&ip).unwrap().violation_strikes,
            1
        );
    }

    #[test]
    fn allows_ip_after_ban_expires() {
        let mut manager = NetworkManager::new();
        let ip = test_ip();
        let mut state = IpRateState::new();
        state.banned_until = Instant::now().checked_sub(Duration::from_secs(1));
        manager.ip_rate_limits.insert(ip, state);

        assert!(manager.check_ip_ban(ip).is_ok());
    }
}

#[cfg(test)]
mod ip_rate_state_cleanup_tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn test_ip(index: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(
            u32::from(Ipv4Addr::new(10, 0, 0, 0)) + index,
        ))
    }

    #[test]
    fn cleanup_preserves_active_ips_and_removes_expired_ips() {
        let mut manager = NetworkManager::new();
        let now = Instant::now();
        let expired = now
            .checked_sub(IP_STATE_RETENTION + Duration::from_secs(1))
            .unwrap();

        for index in 0..MAX_TRACKED_IPS as u32 {
            let ip = test_ip(index);
            let mut state = IpRateState::new();
            state.last_seen = expired;
            manager.ip_rate_limits.insert(ip, state);
        }

        let active_ip = test_ip(0);
        manager.ip_connection_counts.insert(active_ip, 1);

        let new_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
        manager.ensure_ip_rate_state(new_ip).unwrap();

        assert!(manager.ip_rate_limits.contains_key(&active_ip));
        assert!(!manager.ip_rate_limits.contains_key(&test_ip(1)));
        assert!(manager.ip_rate_limits.contains_key(&new_ip));
        assert_eq!(manager.ip_rate_limits.len(), 2);
    }

    #[test]
    fn cleanup_preserves_banned_ip_even_when_last_seen_is_expired() {
        let mut manager = NetworkManager::new();
        let now = Instant::now();
        let expired = now
            .checked_sub(IP_STATE_RETENTION + Duration::from_secs(1))
            .unwrap();

        for index in 0..MAX_TRACKED_IPS as u32 {
            let ip = test_ip(index);
            let mut state = IpRateState::new();
            state.last_seen = expired;

            if index == 1 {
                state.violation_strikes = 1;
                state.banned_until = now.checked_add(Duration::from_secs(300));
            }

            manager.ip_rate_limits.insert(ip, state);
        }

        let active_ip = test_ip(0);
        manager.ip_connection_counts.insert(active_ip, 1);

        let new_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));
        manager.ensure_ip_rate_state(new_ip).unwrap();

        assert!(manager.ip_rate_limits.contains_key(&active_ip));
        assert!(manager.ip_rate_limits.contains_key(&test_ip(1)));
        assert!(!manager.ip_rate_limits.contains_key(&test_ip(2)));
        assert!(manager.ip_rate_limits.contains_key(&new_ip));
        assert_eq!(manager.ip_rate_limits.len(), 3);
    }

    #[test]
    fn rejects_new_ip_when_capacity_is_full_without_expired_entries() {
        let mut manager = NetworkManager::new();

        for index in 0..MAX_TRACKED_IPS as u32 {
            manager
                .ip_rate_limits
                .insert(test_ip(index), IpRateState::new());
        }

        let new_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
        let result = manager.ensure_ip_rate_state(new_ip);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(manager.ip_rate_limits.len(), MAX_TRACKED_IPS);
        assert!(!manager.ip_rate_limits.contains_key(&new_ip));
    }
}

#[cfg(test)]
mod peer_time_cleanup_tests {
    use super::*;

    #[test]
    fn removing_peer_also_removes_its_time_offset() {
        let mut manager = NetworkManager::new();
        manager
            .peer_time_offsets
            .insert(String::from("peer-1"), 120);
        manager
            .peer_time_offsets
            .insert(String::from("peer-2"), -30);

        manager.remove_peer("peer-1");

        assert!(!manager.peer_time_offsets.contains_key("peer-1"));
        assert_eq!(manager.peer_time_offsets.get("peer-2"), Some(&-30));
    }

    #[test]
    fn removing_peer_also_removes_its_node_id() {
        let mut manager = NetworkManager::new();
        manager
            .peer_node_ids
            .insert(String::from("peer-1"), [7; 32]);
        manager
            .peer_node_ids
            .insert(String::from("peer-2"), [8; 32]);

        manager.remove_peer("peer-1");

        assert!(!manager.peer_node_ids.contains_key("peer-1"));
        assert_eq!(manager.peer_node_ids.get("peer-2"), Some(&[8; 32]));
    }

    #[test]
    fn rejects_duplicate_remote_node_id() {
        let mut manager = NetworkManager::new();
        manager
            .peer_node_ids
            .insert(String::from("peer-1"), [7; 32]);

        let result = manager.validate_remote_node_id("peer-2", &[7; 32]);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert!(manager.validate_remote_node_id("peer-2", &[8; 32]).is_ok());
    }
}

#[cfg(test)]
mod block_header_matching_tests {
    use super::*;
    use crate::blockchain::transaction::derive_address;
    use ed25519_dalek::SigningKey;

    fn sample_block_and_header() -> (
        crate::blockchain::Block,
        crate::network::message::BlockHeaderMessage,
    ) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let miner = derive_address(&key.verifying_key());

        let mut blockchain = crate::test_support::sample_chain();
        blockchain.add_block(Vec::new(), 600, miner).unwrap();

        let block = blockchain.blocks[1].clone();
        let header = crate::network::message::BlockHeaderMessage {
            index: block.index,
            timestamp: block.timestamp,
            previous_hash: blockchain.blocks[0].calculate_hash_bytes(),
            nonce: block.nonce,
            hash: block.calculate_hash_bytes(),
        };

        (block, header)
    }

    #[test]
    fn fetches_block_matching_requested_header() {
        use crate::network::message::{BlocksMessage, NetworkMessage, read_message};
        use std::io::Write;
        use std::net::TcpListener;
        use std::thread;

        let (block, header) = sample_block_and_header();
        let encoded = crate::blockchain::storage::encode_block(&block).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![encoded],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-header".to_string(), address).unwrap();

        let blocks = manager
            .fetch_blocks_matching_headers("peer-header", &[header])
            .unwrap();

        assert_eq!(blocks.len(), 1);
        assert_eq!(
            blocks[0].calculate_hash_bytes(),
            block.calculate_hash_bytes()
        );
        assert_eq!(manager.peer_count(), 1);

        server.join().unwrap();
    }

    #[test]
    fn rejects_block_that_does_not_match_requested_header() {
        use crate::network::message::{BlocksMessage, NetworkMessage, read_message};
        use std::io::Write;
        use std::net::TcpListener;
        use std::thread;

        let (block, mut header) = sample_block_and_header();
        header.timestamp += 1;

        let encoded = crate::blockchain::storage::encode_block(&block).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![encoded],
            })
            .serialize_frame()
            .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-header".to_string(), address).unwrap();

        let result = manager.fetch_blocks_matching_headers("peer-header", &[header]);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }

    #[test]
    fn accepts_block_matching_header() {
        let (block, header) = sample_block_and_header();

        assert!(block_matches_header(&block, &header));
    }

    #[test]
    fn rejects_block_with_any_header_field_mismatch() {
        let (block, header) = sample_block_and_header();

        let mut altered = header.clone();
        altered.index += 1;
        assert!(!block_matches_header(&block, &altered));

        let mut altered = header.clone();
        altered.timestamp += 1;
        assert!(!block_matches_header(&block, &altered));

        let mut altered = header.clone();
        altered.previous_hash[0] ^= 1;
        assert!(!block_matches_header(&block, &altered));

        let mut altered = header.clone();
        altered.nonce += 1;
        assert!(!block_matches_header(&block, &altered));

        let mut altered = header;
        altered.hash[0] ^= 1;
        assert!(!block_matches_header(&block, &altered));
    }
}

#[cfg(test)]
mod higher_work_sync_tests {
    use super::*;
    use crate::network::message::{BlocksMessage, HeadersMessage, NetworkMessage, read_message};
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    fn sample_miner_address() -> String {
        use crate::blockchain::transaction::derive_address;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        derive_address(&key.verifying_key())
    }

    #[test]
    fn replaces_local_chain_with_valid_higher_work_peer_chain() {
        let mut source = crate::test_support::sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        source
            .add_block(Vec::new(), 1200, sample_miner_address())
            .unwrap();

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
                NetworkMessage::GetHeaders(request) => {
                    assert!(
                        request
                            .locator_hashes
                            .contains(&expected_hashes.last().copied().unwrap())
                    );
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: Vec::new(),
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-sync".to_string(), address).unwrap();

        let mut local_chain = crate::test_support::sample_chain();
        let replaced = manager
            .sync_higher_work_chain("peer-sync", &mut local_chain)
            .unwrap();

        assert!(replaced);
        assert_eq!(local_chain.blocks.len(), 3);
        assert!(local_chain.is_valid());
        assert!(local_chain.cumulative_work().unwrap() > primitive_types::U512::zero());
        assert_eq!(manager.peer_count(), 1);

        server.join().unwrap();
    }

    #[test]
    fn rejects_header_mismatch_without_changing_local_chain() {
        let mut source = crate::test_support::sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let genesis_hash = source.blocks[0].calculate_hash_bytes();
        let mut headers = source.headers_after_locator(&[genesis_hash], None).unwrap();
        headers[0].timestamp += 1;

        let expected_hash = source.blocks[1].calculate_hash_bytes();
        let encoded_block = crate::blockchain::storage::encode_block(&source.blocks[1]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Headers(HeadersMessage { headers })
                .serialize_frame()
                .unwrap();
            stream.write_all(&response).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetBlocks(request) => {
                    assert_eq!(request.block_hashes, vec![expected_hash]);
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![encoded_block],
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager
            .connect("peer-bad-header".to_string(), address)
            .unwrap();

        let mut local_chain = crate::test_support::sample_chain();
        let original_hashes: Vec<[u8; 32]> = local_chain
            .blocks
            .iter()
            .map(|block| block.calculate_hash_bytes())
            .collect();

        let result = manager.sync_higher_work_chain("peer-bad-header", &mut local_chain);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        let current_hashes: Vec<[u8; 32]> = local_chain
            .blocks
            .iter()
            .map(|block| block.calculate_hash_bytes())
            .collect();
        assert_eq!(current_hashes, original_hashes);
        assert_eq!(manager.peer_count(), 0);

        server.join().unwrap();
    }

    #[test]
    fn rejects_valid_peer_chain_with_lower_cumulative_work() {
        let mut source = crate::test_support::sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let mut local_chain = crate::test_support::sample_chain();
        local_chain
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();
        local_chain
            .add_block(Vec::new(), 1200, sample_miner_address())
            .unwrap();

        let genesis_hash = source.blocks[0].calculate_hash_bytes();
        let headers = source.headers_after_locator(&[genesis_hash], None).unwrap();

        let expected_hash = headers[0].hash;
        let encoded_block = crate::blockchain::storage::encode_block(&source.blocks[1]).unwrap();

        let original_hashes: Vec<[u8; 32]> = local_chain
            .blocks
            .iter()
            .map(|block| block.calculate_hash_bytes())
            .collect();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Headers(HeadersMessage { headers })
                .serialize_frame()
                .unwrap();
            stream.write_all(&response).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetBlocks(request) => {
                    assert_eq!(request.block_hashes, vec![expected_hash]);
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![encoded_block],
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetHeaders(request) => {
                    assert!(request.locator_hashes.contains(&expected_hash));
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: Vec::new(),
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager
            .connect("peer-lower-work".to_string(), address)
            .unwrap();

        let replaced = manager
            .sync_higher_work_chain("peer-lower-work", &mut local_chain)
            .unwrap();

        assert!(!replaced);

        let current_hashes: Vec<[u8; 32]> = local_chain
            .blocks
            .iter()
            .map(|block| block.calculate_hash_bytes())
            .collect();

        assert_eq!(current_hashes, original_hashes);
        assert_eq!(local_chain.blocks.len(), 3);
        assert_eq!(manager.peer_count(), 1);

        server.join().unwrap();
    }

    #[test]
    fn rejects_valid_peer_chain_with_equal_cumulative_work() {
        let mut source = crate::test_support::sample_chain();
        source
            .add_block(Vec::new(), 600, sample_miner_address())
            .unwrap();

        let mut local_chain = crate::test_support::sample_chain();
        local_chain
            .add_block(Vec::new(), 601, sample_miner_address())
            .unwrap();

        let genesis_hash = source.blocks[0].calculate_hash_bytes();
        let headers = source.headers_after_locator(&[genesis_hash], None).unwrap();

        let expected_hash = headers[0].hash;
        let encoded_block = crate::blockchain::storage::encode_block(&source.blocks[1]).unwrap();

        let original_hashes: Vec<[u8; 32]> = local_chain
            .blocks
            .iter()
            .map(|block| block.calculate_hash_bytes())
            .collect();

        assert_eq!(
            source.cumulative_work().unwrap(),
            local_chain.cumulative_work().unwrap()
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Headers(HeadersMessage { headers })
                .serialize_frame()
                .unwrap();
            stream.write_all(&response).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetBlocks(request) => {
                    assert_eq!(request.block_hashes, vec![expected_hash]);
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Blocks(BlocksMessage {
                blocks: vec![encoded_block],
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();

            match read_message(&mut stream).unwrap() {
                NetworkMessage::GetHeaders(request) => {
                    assert!(request.locator_hashes.contains(&expected_hash));
                }
                other => panic!("unexpected request: {:?}", other),
            }

            let response = NetworkMessage::Headers(HeadersMessage {
                headers: Vec::new(),
            })
            .serialize_frame()
            .unwrap();
            stream.write_all(&response).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager
            .connect("peer-equal-work".to_string(), address)
            .unwrap();

        let replaced = manager
            .sync_higher_work_chain("peer-equal-work", &mut local_chain)
            .unwrap();

        assert!(!replaced);

        let current_hashes: Vec<[u8; 32]> = local_chain
            .blocks
            .iter()
            .map(|block| block.calculate_hash_bytes())
            .collect();

        assert_eq!(current_hashes, original_hashes);
        assert_eq!(local_chain.blocks.len(), 2);
        assert_eq!(manager.peer_count(), 1);

        server.join().unwrap();
    }
}

#[cfg(test)]
mod rate_state_regression_tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn connections_from_same_ip_share_one_rate_limit_bucket() {
        use crate::network::message::{NetworkMessage, PingMessage};
        use std::io::Write;
        use std::net::TcpListener;
        use std::thread;

        let listener_one = TcpListener::bind("127.0.0.1:0").unwrap();
        let address_one = listener_one.local_addr().unwrap();
        let server_one = thread::spawn(move || {
            let (mut stream, _) = listener_one.accept().unwrap();
            let frame = NetworkMessage::Ping(PingMessage { nonce: 101 })
                .serialize_frame()
                .unwrap();
            stream.write_all(&frame).unwrap();
        });

        let listener_two = TcpListener::bind("127.0.0.1:0").unwrap();
        let address_two = listener_two.local_addr().unwrap();
        let server_two = thread::spawn(move || {
            let (mut stream, _) = listener_two.accept().unwrap();
            let frame = NetworkMessage::Ping(PingMessage { nonce: 202 })
                .serialize_frame()
                .unwrap();
            stream.write_all(&frame).unwrap();
        });

        let mut manager = NetworkManager::new();
        manager
            .connect("peer-one".to_string(), address_one)
            .unwrap();
        manager
            .connect("peer-two".to_string(), address_two)
            .unwrap();

        let ip_one = *manager.peer_ips.get("peer-one").unwrap();
        let ip_two = *manager.peer_ips.get("peer-two").unwrap();
        assert_eq!(ip_one, ip_two);
        assert_eq!(manager.ip_connection_counts.get(&ip_one), Some(&2));

        manager.ip_rate_limits.get_mut(&ip_one).unwrap().bucket = TokenBucket::new(2, 1);

        assert!(matches!(
            manager.receive_from_with_timeout("peer-one", Duration::from_secs(2)),
            Ok(NetworkMessage::Ping(PingMessage { nonce: 101 }))
        ));

        assert!(
            manager
                .receive_from_with_timeout("peer-two", Duration::from_secs(2))
                .is_err()
        );

        assert_eq!(manager.peer_count(), 0);
        assert!(!manager.peers.contains_key("peer-one"));
        assert!(!manager.peers.contains_key("peer-two"));
        assert!(!manager.ip_connection_counts.contains_key(&ip_one));

        server_one.join().unwrap();
        server_two.join().unwrap();
    }

    #[test]
    fn violation_disconnects_peers_even_when_ip_metadata_is_missing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream_one, _) = listener.accept().unwrap();
            let (_stream_two, _) = listener.accept().unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();
        manager.connect("peer-2".to_string(), address).unwrap();

        let ip = manager.peer_ips["peer-1"];
        manager.peer_time_offsets.insert("peer-1".to_string(), 10);
        manager.peer_time_offsets.insert("peer-2".to_string(), 20);
        manager.peer_ips.remove("peer-1");

        manager.record_ip_violation(ip);

        assert_eq!(manager.peer_count(), 0);
        assert!(manager.peers.is_empty());
        assert!(manager.peer_ips.is_empty());
        assert!(manager.peer_time_offsets.is_empty());
        assert!(!manager.ip_connection_counts.contains_key(&ip));

        drop(manager);
        server.join().unwrap();
    }

    #[test]
    fn failed_registration_does_not_increment_ip_connection_count() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut manager = NetworkManager::new();
        for index in 0..MAX_TRACKED_IPS as u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(
                u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0)) + index,
            ));
            manager.ip_rate_limits.insert(ip, IpRateState::new());
        }

        let result = manager.connect("peer-capacity".to_string(), address);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(manager.peer_count(), 0);
        assert!(!manager.peer_ips.contains_key("peer-capacity"));
        assert!(
            !manager
                .ip_connection_counts
                .contains_key(&IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        );
    }

    #[test]
    fn remove_peer_cleans_metadata_when_peer_is_missing() {
        let mut manager = NetworkManager::new();
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

        manager.peer_ips.insert("orphan".to_string(), ip);
        manager.ip_connection_counts.insert(ip, 1);
        manager.peer_time_offsets.insert("orphan".to_string(), 50);

        assert!(manager.remove_peer("orphan").is_none());
        assert!(!manager.peer_ips.contains_key("orphan"));
        assert!(!manager.ip_connection_counts.contains_key(&ip));
        assert!(!manager.peer_time_offsets.contains_key("orphan"));
    }

    #[test]
    fn receive_with_missing_peer_ip_removes_peer_and_repairs_count() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream_one, _) = listener.accept().unwrap();
            let (_stream_two, _) = listener.accept().unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();
        manager.connect("peer-2".to_string(), address).unwrap();

        let ip = manager.peer_ips["peer-1"];
        manager.peer_time_offsets.insert("peer-1".to_string(), 50);
        manager.peer_ips.remove("peer-1");

        let result = manager.receive_from_with_timeout("peer-1", Duration::from_millis(30));

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert_eq!(manager.peer_count(), 1);
        assert!(manager.get_peer_mut("peer-1").is_none());
        assert!(manager.get_peer_mut("peer-2").is_some());
        assert!(!manager.peer_time_offsets.contains_key("peer-1"));
        assert_eq!(manager.ip_connection_counts.get(&ip), Some(&1));

        drop(manager);
        server.join().unwrap();
    }

    #[test]
    fn ping_with_missing_peer_ip_removes_peer_and_repairs_count() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream_one, _) = listener.accept().unwrap();
            let (_stream_two, _) = listener.accept().unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();
        manager.connect("peer-2".to_string(), address).unwrap();

        let ip = manager.peer_ips["peer-1"];
        manager.peer_time_offsets.insert("peer-1".to_string(), 50);
        manager.peer_ips.remove("peer-1");

        let result = manager.ping_peer_with_timeout("peer-1", 42, Duration::from_millis(30));

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert_eq!(manager.peer_count(), 1);
        assert!(manager.get_peer_mut("peer-1").is_none());
        assert!(manager.get_peer_mut("peer-2").is_some());
        assert!(!manager.peer_time_offsets.contains_key("peer-1"));
        assert_eq!(manager.ip_connection_counts.get(&ip), Some(&1));

        drop(manager);
        server.join().unwrap();
    }

    #[test]
    fn receive_with_missing_ip_state_removes_peer_without_recreating_state() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream_one, _) = listener.accept().unwrap();
            let (_stream_two, _) = listener.accept().unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();
        manager.connect("peer-2".to_string(), address).unwrap();

        let ip = manager.peer_ips["peer-1"];
        assert_eq!(manager.peer_ips["peer-2"], ip);
        assert_eq!(manager.ip_connection_counts[&ip], 2);

        manager.ip_rate_limits.remove(&ip);

        let result = manager.receive_from_with_timeout("peer-1", Duration::from_millis(30));

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert_eq!(manager.peer_count(), 0);
        assert!(!manager.peer_ips.contains_key("peer-1"));
        assert!(!manager.peer_ips.contains_key("peer-2"));
        assert!(!manager.ip_connection_counts.contains_key(&ip));
        assert!(!manager.ip_rate_limits.contains_key(&ip));

        server.join().unwrap();
    }
    #[test]
    fn ping_with_missing_ip_state_removes_peer_without_recreating_state() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream_one, _) = listener.accept().unwrap();
            let (_stream_two, _) = listener.accept().unwrap();
        });

        let mut manager = NetworkManager::new();
        manager.connect("peer-1".to_string(), address).unwrap();
        manager.connect("peer-2".to_string(), address).unwrap();

        let ip = manager.peer_ips["peer-1"];
        assert_eq!(manager.peer_ips["peer-2"], ip);
        assert_eq!(manager.ip_connection_counts[&ip], 2);

        manager.ip_rate_limits.remove(&ip);

        let result = manager.ping_peer_with_timeout("peer-1", 42, Duration::from_millis(30));

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert_eq!(manager.peer_count(), 0);
        assert!(!manager.peer_ips.contains_key("peer-1"));
        assert!(!manager.peer_ips.contains_key("peer-2"));
        assert!(!manager.ip_connection_counts.contains_key(&ip));
        assert!(!manager.ip_rate_limits.contains_key(&ip));

        drop(manager);
        server.join().unwrap();
    }
}

#[cfg(test)]
mod incoming_handshake_tests {
    use super::*;
    use crate::network::handshake::HandshakeConfig;
    use crate::network::listener::NodeListener;
    use std::thread;

    #[test]
    fn staged_incoming_handshake_expires_and_cleans_pending_peer() {
        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();

        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut manager = NetworkManager::new();

        let id = manager
            .start_incoming_handshake_auto_id(
                &listener,
                &blockchain,
                &HandshakeConfig::new([1; 32]),
                Duration::ZERO,
            )
            .unwrap()
            .unwrap();

        assert!(manager.pending_handshakes.contains_key(&id));
        assert_eq!(manager.peer_count(), 0);

        let errors = manager.poll_pending_handshakes(&blockchain);

        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, id);
        assert_eq!(errors[0].1.kind(), io::ErrorKind::TimedOut);
        assert!(!manager.pending_handshakes.contains_key(&id));
        assert_eq!(manager.peer_count(), 0);

        drop(client);
    }

    #[test]
    fn staged_incoming_handshake_registers_peer_after_validation() {
        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let blockchain = crate::test_support::sample_chain();
            let mut manager = NetworkManager::new();
            let remote = manager
                .connect_and_handshake(
                    "outbound-peer".to_string(),
                    address,
                    &blockchain,
                    &HandshakeConfig::new([2; 32]),
                    Duration::from_secs(5),
                )
                .unwrap();

            assert_eq!(remote.node_id, [1; 32]);
            assert_eq!(manager.peer_count(), 1);
        });

        let mut manager = NetworkManager::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        let id = loop {
            if let Some(id) = manager
                .start_incoming_handshake_auto_id(
                    &listener,
                    &blockchain,
                    &HandshakeConfig::new([1; 32]),
                    Duration::from_secs(5),
                )
                .unwrap()
            {
                assert_eq!(manager.peer_count(), 0);
                break id;
            }

            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        };

        assert!(id.starts_with("in:127.0.0.1:"));
        assert!(manager.pending_handshakes.contains_key(&id));
        assert_eq!(manager.peer_count(), 0);

        loop {
            let errors = manager.poll_pending_handshakes(&blockchain);
            assert!(errors.is_empty(), "staged handshake failed: {errors:?}");

            if manager.peer_count() == 1 {
                break;
            }

            assert!(Instant::now() < deadline, "staged handshake timed out");
            thread::sleep(Duration::from_millis(1));
        }

        assert!(manager.peer_ids().contains(&id));
        assert!(!manager.pending_handshakes.contains_key(&id));
        assert!(manager.peer_time_offsets.contains_key(&id));

        client.join().unwrap();
    }

    #[test]
    fn authenticated_handshake_persists_remote_identity() {
        use ed25519_dalek::SigningKey;
        use std::time::{SystemTime, UNIX_EPOCH};

        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "solzin-identity-manager-{}-{unique}.dat",
            std::process::id()
        ));

        let remote_key = SigningKey::from_bytes(&[82; 32]);
        let remote_config = HandshakeConfig::new_authenticated(remote_key);
        let remote_node_id = remote_config.node_id;
        let remote_public_key = remote_config
            .signing_key()
            .unwrap()
            .verifying_key()
            .to_bytes();

        let client = thread::spawn(move || {
            let blockchain = crate::test_support::sample_chain();
            let mut client_manager = NetworkManager::new();
            client_manager
                .connect_and_handshake(
                    "authenticated-client".to_string(),
                    address,
                    &blockchain,
                    &remote_config,
                    Duration::from_secs(5),
                )
                .unwrap();
        });

        let local_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[81; 32]));
        let mut manager = NetworkManager::new_with_identity_store(&path).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);

        let id = loop {
            if let Some(id) = manager
                .start_incoming_handshake_auto_id(
                    &listener,
                    &blockchain,
                    &local_config,
                    Duration::from_secs(5),
                )
                .unwrap()
            {
                break id;
            }

            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        };

        loop {
            let errors = manager.poll_pending_handshakes(&blockchain);
            assert!(
                errors.is_empty(),
                "authenticated handshake failed: {errors:?}"
            );

            if manager.peer_count() == 1 {
                break;
            }

            assert!(
                Instant::now() < deadline,
                "authenticated handshake timed out"
            );
            thread::sleep(Duration::from_millis(1));
        }

        assert!(manager.peer_ids().contains(&id));

        let store = manager.identity_store.as_ref().unwrap();
        assert_eq!(store.get(&remote_node_id), Some(&remote_public_key));

        client.join().unwrap();

        drop(manager);
        let reloaded = super::super::identity_store::IdentityStore::load(&path).unwrap();
        assert_eq!(reloaded.get(&remote_node_id), Some(&remote_public_key));

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn auto_id_accept_returns_none_when_no_connection_is_pending() {
        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut manager = NetworkManager::new();

        let result = manager
            .try_accept_and_handshake_auto_id(
                &listener,
                &blockchain,
                &HandshakeConfig::new([1; 32]),
                Duration::from_secs(1),
            )
            .unwrap();

        assert!(result.is_none());
        assert_eq!(manager.peer_count(), 0);
    }

    #[test]
    fn try_accept_returns_none_when_no_connection_is_pending() {
        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();

        let mut manager = NetworkManager::new();

        let result = manager
            .try_accept_and_handshake(
                &listener,
                "inbound-peer".to_string(),
                &blockchain,
                &HandshakeConfig::new([1; 32]),
                Duration::from_secs(1),
            )
            .unwrap();

        assert!(result.is_none());
        assert_eq!(manager.peer_count(), 0);
    }

    #[test]
    fn try_accept_registers_peer_after_successful_handshake() {
        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let blockchain = crate::test_support::sample_chain();
            let mut manager = NetworkManager::new();

            let remote = manager
                .connect_and_handshake(
                    "outbound-peer".to_string(),
                    address,
                    &blockchain,
                    &HandshakeConfig::new([2; 32]),
                    Duration::from_secs(5),
                )
                .unwrap();

            assert_eq!(remote.node_id, [1; 32]);
            assert_eq!(manager.peer_count(), 1);
        });

        let mut manager = NetworkManager::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);

        let remote = loop {
            if let Some(remote) = manager
                .try_accept_and_handshake(
                    &listener,
                    "inbound-peer".to_string(),
                    &blockchain,
                    &HandshakeConfig::new([1; 32]),
                    Duration::from_secs(5),
                )
                .unwrap()
            {
                break remote;
            }

            assert!(
                std::time::Instant::now() < deadline,
                "incoming connection was not accepted"
            );
            thread::sleep(Duration::from_millis(1));
        };

        assert_eq!(remote.node_id, [2; 32]);
        assert_eq!(manager.peer_count(), 1);
        assert!(manager.peer_time_offsets.contains_key("inbound-peer"));

        client.join().unwrap();
    }

    #[test]
    fn auto_id_accept_registers_peer_with_remote_address_id() {
        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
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

        let mut manager = NetworkManager::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);

        let (id, remote) = loop {
            if let Some(result) = manager
                .try_accept_and_handshake_auto_id(
                    &listener,
                    &blockchain,
                    &HandshakeConfig::new([1; 32]),
                    Duration::from_secs(5),
                )
                .unwrap()
            {
                break result;
            }

            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        };

        assert_eq!(remote.node_id, [2; 32]);
        assert!(id.starts_with("in:127.0.0.1:"));
        assert!(manager.peer_ids().contains(&id));
        assert!(manager.peer_time_offsets.contains_key(&id));
        assert_eq!(manager.peer_count(), 1);

        client.join().unwrap();
    }

    #[test]
    fn accepts_and_registers_peer_after_successful_handshake() {
        let blockchain = crate::test_support::sample_chain();
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let blockchain = crate::test_support::sample_chain();
            let mut manager = NetworkManager::new();

            let remote = manager
                .connect_and_handshake(
                    "outbound-peer".to_string(),
                    address,
                    &blockchain,
                    &HandshakeConfig::new([2; 32]),
                    Duration::from_secs(5),
                )
                .unwrap();

            assert_eq!(remote.node_id, [1; 32]);
            assert_eq!(manager.peer_count(), 1);
        });

        let mut manager = NetworkManager::new();

        let remote = manager
            .accept_and_handshake(
                &listener,
                "inbound-peer".to_string(),
                &blockchain,
                &HandshakeConfig::new([1; 32]),
                Duration::from_secs(5),
            )
            .unwrap();

        assert_eq!(remote.node_id, [2; 32]);
        assert_eq!(manager.peer_count(), 1);
        assert!(manager.peer_time_offsets.contains_key("inbound-peer"));

        client.join().unwrap();
    }
}
