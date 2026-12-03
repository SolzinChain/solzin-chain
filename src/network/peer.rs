use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use super::handshake::{
    HandshakeConfig, build_auth_transcript, create_auth_init, sign_auth_transcript,
    validate_handshake, verify_auth_proof,
};
#[cfg(test)]
use super::message::read_message;

use super::message::{FRAME_HEADER_SIZE, FrameHeader, NetworkMessage, VersionMessage};
use super::security::{TokenBucket, message_cost, try_consume_both};
use crate::blockchain::Blockchain;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const HEADER_RECEIVE_TIMEOUT: Duration = Duration::from_secs(10);
const PAYLOAD_BASE_TIMEOUT: Duration = Duration::from_secs(10);
const MIN_RECEIVE_RATE_BYTES_PER_SEC: u64 = 16 * 1024;
const MAX_MESSAGE_RECEIVE_TIMEOUT: Duration = Duration::from_secs(150);

struct DeadlineReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl std::io::Read for DeadlineReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Message receive deadline exceeded",
            ));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        let mut stream = self.stream;
        stream.read(buffer)
    }
}

struct DeadlineWriter<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Write for DeadlineWriter<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Message send deadline exceeded",
            ));
        }

        self.stream.set_write_timeout(Some(remaining))?;
        let mut stream = self.stream;
        stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Message send deadline exceeded",
            ));
        }

        self.stream.set_write_timeout(Some(remaining))?;
        let mut stream = self.stream;
        stream.flush()
    }
}

fn read_message_with_deadline(
    stream: &TcpStream,
    overall_deadline: Instant,
    peer_bucket: &mut TokenBucket,
    ip_bucket: &mut TokenBucket,
) -> io::Result<NetworkMessage> {
    let header_deadline = Instant::now()
        .checked_add(HEADER_RECEIVE_TIMEOUT)
        .unwrap_or(overall_deadline)
        .min(overall_deadline);

    let mut header_bytes = [0u8; FRAME_HEADER_SIZE];
    {
        let mut reader = DeadlineReader {
            stream,
            deadline: header_deadline,
        };
        reader.read_exact(&mut header_bytes)?;
    }

    let header = FrameHeader::decode(&header_bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

    let cost = message_cost(header.message_type, header.payload_length)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Unknown message cost"))?;

    if !try_consume_both(peer_bucket, ip_bucket, cost) {
        return Err(super::security::message_rate_limit_error());
    }

    let payload_length = header.payload_length as usize;
    let rate_seconds = (payload_length as u64).div_ceil(MIN_RECEIVE_RATE_BYTES_PER_SEC);
    let payload_timeout = PAYLOAD_BASE_TIMEOUT
        .saturating_add(Duration::from_secs(rate_seconds))
        .min(MAX_MESSAGE_RECEIVE_TIMEOUT);

    let payload_deadline = Instant::now()
        .checked_add(payload_timeout)
        .unwrap_or(overall_deadline)
        .min(overall_deadline);

    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload_length);
    frame.extend_from_slice(&header_bytes);
    frame.resize(FRAME_HEADER_SIZE + payload_length, 0);

    {
        let mut reader = DeadlineReader {
            stream,
            deadline: payload_deadline,
        };
        reader.read_exact(&mut frame[FRAME_HEADER_SIZE..])?;
    }

    NetworkMessage::deserialize_frame(&frame)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub struct Peer {
    stream: TcpStream,
    receive_bucket: TokenBucket,
    receive_buffer: Vec<u8>,
    receive_expected_length: Option<usize>,
    receive_started_at: Option<Instant>,
    receive_deadline: Option<Instant>,
    pending_send_buffer: Option<Vec<u8>>,
    pending_send_offset: usize,
}

fn write_pending_frame<W: Write>(
    writer: &mut W,
    frame: &[u8],
    offset: &mut usize,
) -> io::Result<bool> {
    while *offset < frame.len() {
        match writer.write(&frame[*offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Peer closed while sending message",
                ));
            }
            Ok(count) => *offset += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

impl Peer {
    pub(crate) fn has_pending_send(&self) -> bool {
        self.pending_send_buffer.is_some()
    }

    #[cfg(test)]
    pub(crate) fn set_send_buffer_size_for_test(&self, size: usize) -> io::Result<()> {
        socket2::SockRef::from(&self.stream).set_send_buffer_size(size)
    }

    pub(crate) fn from_incoming_stream(stream: TcpStream) -> io::Result<Self> {
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(SEND_TIMEOUT))?;
        Ok(Self {
            stream,
            receive_bucket: TokenBucket::new(120, 20),
            receive_buffer: Vec::new(),
            receive_expected_length: None,
            receive_started_at: None,
            receive_deadline: None,
            pending_send_buffer: None,
            pending_send_offset: 0,
        })
    }

    pub fn connect<A: ToSocketAddrs>(address: A) -> io::Result<Self> {
        let addresses: Vec<SocketAddr> = address.to_socket_addrs()?.collect();
        Self::connect_to_addresses(&addresses)
    }

    fn connect_to_addresses(addresses: &[SocketAddr]) -> io::Result<Self> {
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no socket addresses resolved",
            ));
        }

        let deadline = Instant::now().checked_add(CONNECT_TIMEOUT).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid connection timeout")
        })?;
        let mut last_error = None;

        for address in addresses {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(last_error.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "connection timed out")
                }));
            }

            match TcpStream::connect_timeout(address, remaining) {
                Ok(stream) => {
                    stream.set_write_timeout(Some(SEND_TIMEOUT))?;
                    return Ok(Self {
                        stream,
                        receive_bucket: TokenBucket::new(120, 20),
                        receive_buffer: Vec::new(),
                        receive_expected_length: None,
                        receive_started_at: None,
                        receive_deadline: None,
                        pending_send_buffer: None,
                        pending_send_offset: 0,
                    });
                }
                Err(error) => last_error = Some(error),
            }
        }

        Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "connection failed")
        }))
    }

    pub(crate) fn queue_message(&mut self, message: &NetworkMessage) -> io::Result<()> {
        if self.pending_send_buffer.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "A message is already pending transmission",
            ));
        }

        let frame = message
            .serialize_frame()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

        self.pending_send_buffer = Some(frame);
        self.pending_send_offset = 0;
        Ok(())
    }

    pub(crate) fn try_flush_pending_send(&mut self) -> io::Result<bool> {
        if self.pending_send_buffer.is_none() {
            return Ok(true);
        }

        self.stream.set_nonblocking(true)?;
        let result = (|| {
            let frame = self.pending_send_buffer.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Missing pending send buffer")
            })?;

            write_pending_frame(&mut self.stream, frame, &mut self.pending_send_offset)
        })();
        let restore = self.stream.set_nonblocking(false);

        match (result, restore) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error),
            (Ok(complete), Ok(())) => {
                if complete {
                    self.pending_send_buffer = None;
                    self.pending_send_offset = 0;
                }
                Ok(complete)
            }
        }
    }

    pub fn send(&mut self, message: &NetworkMessage) -> io::Result<()> {
        let deadline = Instant::now()
            .checked_add(SEND_TIMEOUT)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid send timeout"))?;
        self.send_with_deadline(message, deadline)
    }

    fn send_with_deadline(
        &mut self,
        message: &NetworkMessage,
        deadline: Instant,
    ) -> io::Result<()> {
        let frame = message
            .serialize_frame()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

        let previous_timeout = self.stream.write_timeout()?;
        let result = {
            let mut writer = DeadlineWriter {
                stream: &self.stream,
                deadline,
            };
            writer.write_all(&frame).and_then(|_| writer.flush())
        };

        let restore = self.stream.set_write_timeout(previous_timeout);

        match (result, restore) {
            (Err(error), _) => {
                let _ = self.stream.shutdown(Shutdown::Both);
                Err(error)
            }
            (Ok(()), Err(error)) => {
                let _ = self.stream.shutdown(Shutdown::Both);
                Err(error)
            }
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    #[cfg(test)]
    pub fn receive_with_timeout(&mut self, timeout: Duration) -> io::Result<NetworkMessage> {
        let mut ip_bucket = TokenBucket::new(300, 50);
        self.receive_with_ip_bucket(timeout, &mut ip_bucket)
    }

    pub(crate) fn receive_with_ip_bucket(
        &mut self,
        timeout: Duration,
        ip_bucket: &mut TokenBucket,
    ) -> io::Result<NetworkMessage> {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid receive timeout")
        })?;
        self.receive_until_deadline(deadline, ip_bucket)
    }

    fn receive_until_deadline(
        &mut self,
        deadline: Instant,
        ip_bucket: &mut TokenBucket,
    ) -> io::Result<NetworkMessage> {
        let previous_timeout = self.stream.read_timeout()?;
        let result =
            read_message_with_deadline(&self.stream, deadline, &mut self.receive_bucket, ip_bucket);

        let restore = self.stream.set_read_timeout(previous_timeout);

        match (result, restore) {
            (Err(error), _) => {
                let _ = self.stream.shutdown(Shutdown::Both);
                Err(error)
            }
            (Ok(_), Err(error)) => {
                let _ = self.stream.shutdown(Shutdown::Both);
                Err(error)
            }
            (Ok(message), Ok(())) => Ok(message),
        }
    }

    pub(crate) fn try_receive_with_ip_bucket(
        &mut self,
        ip_bucket: &mut TokenBucket,
    ) -> io::Result<Option<NetworkMessage>> {
        self.stream.set_nonblocking(true)?;
        let result = self.try_receive_nonblocking(ip_bucket);
        let restore = self.stream.set_nonblocking(false);

        match (result, restore) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error),
            (Ok(message), Ok(())) => Ok(message),
        }
    }

    fn try_receive_nonblocking(
        &mut self,
        ip_bucket: &mut TokenBucket,
    ) -> io::Result<Option<NetworkMessage>> {
        if self.receive_expected_length.is_none() {
            if let Some(started_at) = self.receive_started_at
                && started_at.elapsed() >= HEADER_RECEIVE_TIMEOUT
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Message header receive deadline exceeded",
                ));
            }

            let remaining = FRAME_HEADER_SIZE - self.receive_buffer.len();
            let mut bytes = [0u8; FRAME_HEADER_SIZE];
            let result = self.stream.read(&mut bytes[..remaining]);

            let count = match result {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Peer disconnected during message header",
                    ));
                }
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(None);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    return Ok(None);
                }
                Err(error) => return Err(error),
            };

            if self.receive_started_at.is_none() {
                self.receive_started_at = Some(Instant::now());
            }

            self.receive_buffer.extend_from_slice(&bytes[..count]);

            if self.receive_buffer.len() < FRAME_HEADER_SIZE {
                return Ok(None);
            }

            let header = FrameHeader::decode(&self.receive_buffer)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

            let cost =
                message_cost(header.message_type, header.payload_length).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Unknown message cost")
                })?;

            if !try_consume_both(&mut self.receive_bucket, ip_bucket, cost) {
                return Err(super::security::message_rate_limit_error());
            }

            let payload_length = header.payload_length as usize;
            let rate_seconds = (payload_length as u64).div_ceil(MIN_RECEIVE_RATE_BYTES_PER_SEC);
            let payload_timeout = PAYLOAD_BASE_TIMEOUT
                .saturating_add(Duration::from_secs(rate_seconds))
                .min(MAX_MESSAGE_RECEIVE_TIMEOUT);

            self.receive_expected_length = Some(FRAME_HEADER_SIZE + payload_length);
            self.receive_deadline = Instant::now().checked_add(payload_timeout);
            self.receive_buffer.reserve(payload_length);
        }

        let expected = self.receive_expected_length.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Missing expected frame length")
        })?;

        if self.receive_buffer.len() < expected {
            let deadline = self.receive_deadline.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Missing payload deadline")
            })?;

            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Message payload receive deadline exceeded",
                ));
            }

            let remaining = expected - self.receive_buffer.len();
            let mut bytes = [0u8; 8192];
            let read_length = remaining.min(bytes.len());

            let count = match self.stream.read(&mut bytes[..read_length]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Peer disconnected during message payload",
                    ));
                }
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(None);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    return Ok(None);
                }
                Err(error) => return Err(error),
            };

            self.receive_buffer.extend_from_slice(&bytes[..count]);

            if self.receive_buffer.len() < expected {
                return Ok(None);
            }
        }

        let frame = std::mem::take(&mut self.receive_buffer);
        self.receive_expected_length = None;
        self.receive_started_at = None;
        self.receive_deadline = None;

        NetworkMessage::deserialize_frame(&frame)
            .map(Some)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    pub fn remote_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    #[cfg(test)]
    pub fn handshake(
        &mut self,
        blockchain: &Blockchain,
        config: &HandshakeConfig,
        timeout: Duration,
    ) -> io::Result<VersionMessage> {
        let mut ip_bucket = TokenBucket::new(300, 50);
        self.handshake_with_ip_bucket(blockchain, config, timeout, &mut ip_bucket)
    }

    pub(crate) fn handshake_with_ip_bucket(
        &mut self,
        blockchain: &Blockchain,
        config: &HandshakeConfig,
        timeout: Duration,
        ip_bucket: &mut TokenBucket,
    ) -> io::Result<VersionMessage> {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid handshake timeout")
        })?;

        let local_version = config
            .local_version(blockchain)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        self.send_with_deadline(&NetworkMessage::Version(local_version.clone()), deadline)?;

        let remote_version = match self.receive_until_deadline(deadline, ip_bucket)? {
            NetworkMessage::Version(version) => version,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Expected Version message",
                ));
            }
        };

        validate_handshake(blockchain, &local_version, &remote_version)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        if config.is_authenticated() {
            let local_auth = create_auth_init(config)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

            self.send_with_deadline(&NetworkMessage::AuthInit(local_auth.clone()), deadline)?;

            let remote_auth = match self.receive_until_deadline(deadline, ip_bucket)? {
                NetworkMessage::AuthInit(message) => message,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Expected AuthInit message",
                    ));
                }
            };

            let transcript =
                build_auth_transcript(&local_version, &remote_version, &local_auth, &remote_auth)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

            let local_proof = sign_auth_transcript(config, &transcript)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

            self.send_with_deadline(&NetworkMessage::AuthProof(local_proof), deadline)?;

            let remote_proof = match self.receive_until_deadline(deadline, ip_bucket)? {
                NetworkMessage::AuthProof(proof) => proof,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Expected AuthProof message",
                    ));
                }
            };

            verify_auth_proof(&remote_version, &remote_auth, &transcript, &remote_proof)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        }

        Ok(remote_version)
    }
}

#[cfg(test)]
mod tests {
    use super::super::message::{PingMessage, PongMessage};
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn remote_addr_returns_actual_tcp_peer_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
        });

        let peer = Peer::connect(address).unwrap();

        assert_eq!(peer.remote_addr().unwrap(), address);

        server.join().unwrap();
    }

    #[test]
    fn sends_and_receives_message_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let received = read_message(&mut stream).unwrap();

            assert_eq!(received, NetworkMessage::Ping(PingMessage { nonce: 42 }));

            let response = NetworkMessage::Pong(PongMessage { nonce: 42 })
                .serialize_frame()
                .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut peer = Peer::connect(address).unwrap();

        peer.send(&NetworkMessage::Ping(PingMessage { nonce: 42 }))
            .unwrap();

        let response = peer.receive_with_timeout(Duration::from_secs(2)).unwrap();

        assert_eq!(response, NetworkMessage::Pong(PongMessage { nonce: 42 }));

        server.join().unwrap();
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn receive_returns_timeout_when_peer_does_not_respond() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(100));
        });

        let mut peer = Peer::connect(address).unwrap();
        let result = peer.receive_with_timeout(Duration::from_millis(30));

        assert!(matches!(
            result.unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));

        server.join().unwrap();
    }

    #[test]
    fn receive_enforces_total_deadline_against_slow_trickle() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let frame = NetworkMessage::Ping(super::super::message::PingMessage { nonce: 42 })
                .serialize_frame()
                .unwrap();

            for byte in frame {
                if std::io::Write::write_all(&mut stream, &[byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(40));
            }
        });

        let mut peer = Peer::connect(address).unwrap();
        let started = Instant::now();
        let result = peer.receive_with_timeout(Duration::from_millis(100));
        let elapsed = started.elapsed();

        assert!(matches!(
            result.unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(elapsed < Duration::from_millis(400));
        server.join().unwrap();
    }

    #[test]
    fn receive_enforces_overall_deadline_during_slow_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let frame = NetworkMessage::Ping(super::super::message::PingMessage { nonce: 42 })
                .serialize_frame()
                .unwrap();
            stream.write_all(&frame[..FRAME_HEADER_SIZE]).unwrap();
            for byte in &frame[FRAME_HEADER_SIZE..] {
                if std::io::Write::write_all(&mut stream, &[*byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(40));
            }
        });

        let mut peer = Peer::connect(address).unwrap();
        let started = Instant::now();
        let result = peer.receive_with_timeout(Duration::from_millis(100));
        let elapsed = started.elapsed();

        assert!(matches!(
            result.unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(elapsed < Duration::from_millis(400));
        server.join().unwrap();
    }
}

#[cfg(test)]
mod handshake_tcp_tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn handshake_with_zero_timeout_does_not_send_version() {
        let blockchain = crate::test_support::sample_chain();
        let client_config = HandshakeConfig::new([1; 32]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();

            let result = read_message(&mut stream);
            assert!(result.is_err(), "Version message must not be sent");
        });

        let mut peer = Peer::connect(address).unwrap();
        let result = peer.handshake(&blockchain, &client_config, Duration::ZERO);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        server.join().unwrap();
    }

    #[test]
    fn handshake_uses_one_deadline_for_send_and_receive() {
        let blockchain = crate::test_support::sample_chain();
        let client_config = HandshakeConfig::new([1; 32]);
        let server_config = HandshakeConfig::new([2; 32]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server_version = server_config.local_version(&blockchain).unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let received = read_message(&mut stream).unwrap();
            assert!(matches!(received, NetworkMessage::Version(_)));

            thread::sleep(Duration::from_millis(250));

            let response = NetworkMessage::Version(server_version)
                .serialize_frame()
                .unwrap();
            let _ = stream.write_all(&response);
        });

        let mut peer = Peer::connect(address).unwrap();
        let started = Instant::now();
        let result = peer.handshake(&blockchain, &client_config, Duration::from_millis(100));
        let elapsed = started.elapsed();

        assert!(matches!(
            result.unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(elapsed < Duration::from_millis(400));
        server.join().unwrap();
    }

    #[test]
    fn completes_authenticated_handshake_between_tcp_peers() {
        use ed25519_dalek::SigningKey;

        let blockchain = crate::test_support::sample_chain();
        let client_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[51u8; 32]));
        let server_config = HandshakeConfig::new_authenticated(SigningKey::from_bytes(&[52u8; 32]));

        let expected_server_id = server_config.node_id;
        let expected_client_id = client_config.node_id;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server_blockchain = blockchain.clone();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut peer = Peer::from_incoming_stream(stream).unwrap();
            let mut ip_bucket = TokenBucket::new(300, 50);

            peer.handshake_with_ip_bucket(
                &server_blockchain,
                &server_config,
                Duration::from_secs(3),
                &mut ip_bucket,
            )
            .unwrap()
        });

        let mut client = Peer::connect(address).unwrap();
        let mut client_ip_bucket = TokenBucket::new(300, 50);

        let remote = client
            .handshake_with_ip_bucket(
                &blockchain,
                &client_config,
                Duration::from_secs(3),
                &mut client_ip_bucket,
            )
            .unwrap();

        assert_eq!(remote.node_id, expected_server_id);

        let server_remote = server.join().unwrap();
        assert_eq!(server_remote.node_id, expected_client_id);
    }

    #[test]
    fn completes_handshake_over_tcp() {
        let blockchain = crate::test_support::sample_chain();
        let client_config = HandshakeConfig::new([1; 32]);
        let server_config = HandshakeConfig::new([2; 32]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server_version = server_config.local_version(&blockchain).unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let received = read_message(&mut stream).unwrap();
            assert!(matches!(received, NetworkMessage::Version(_)));

            let response = NetworkMessage::Version(server_version)
                .serialize_frame()
                .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut peer = Peer::connect(address).unwrap();

        let remote = peer
            .handshake(&blockchain, &client_config, Duration::from_secs(2))
            .unwrap();

        assert_eq!(remote.node_id, [2; 32]);
        server.join().unwrap();
    }
}

#[cfg(test)]
mod handshake_rejection_tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn rejects_incompatible_protocol_version_over_tcp() {
        let blockchain = crate::test_support::sample_chain();
        let client_config = HandshakeConfig::new([1; 32]);

        let mut remote_version = HandshakeConfig::new([2; 32])
            .local_version(&blockchain)
            .unwrap();
        remote_version.protocol_version += 1;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Version(remote_version)
                .serialize_frame()
                .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut peer = Peer::connect(address).unwrap();
        let result = peer.handshake(&blockchain, &client_config, Duration::from_secs(2));

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
    }
}

#[cfg(test)]
mod handshake_node_id_tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn rejects_zero_node_id_over_tcp() {
        let blockchain = crate::test_support::sample_chain();
        let client_config = HandshakeConfig::new([1; 32]);

        let mut remote_version = HandshakeConfig::new([2; 32])
            .local_version(&blockchain)
            .unwrap();
        remote_version.node_id = [0; 32];

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_message(&mut stream).unwrap();

            let response = NetworkMessage::Version(remote_version)
                .serialize_frame()
                .unwrap();

            stream.write_all(&response).unwrap();
        });

        let mut peer = Peer::connect(address).unwrap();
        let result = peer.handshake(&blockchain, &client_config, Duration::from_secs(2));

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn rejects_empty_address_list() {
        let result = Peer::connect_to_addresses(&[]);
        assert!(matches!(
            result,
            Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable
        ));
    }

    #[test]
    fn returns_error_when_connection_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        assert!(Peer::connect(address).is_err());
    }
}

#[cfg(test)]
mod send_timeout_tests {
    use super::DeadlineWriter;
    use socket2::SockRef;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    #[test]
    fn rejects_write_after_deadline_expires() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();

        let mut writer = DeadlineWriter {
            stream: &stream,
            deadline: Instant::now(),
        };

        let error = writer.write(&[1]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn stops_writing_when_blocked_socket_reaches_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();

        SockRef::from(&stream).set_send_buffer_size(4096).unwrap();
        SockRef::from(&server).set_recv_buffer_size(4096).unwrap();

        let timeout = Duration::from_millis(250);
        let start = Instant::now();
        let deadline = start.checked_add(timeout).unwrap();
        let payload = [0u8; 64 * 1024];

        let mut writer = DeadlineWriter {
            stream: &stream,
            deadline,
        };

        loop {
            match writer.write(&payload) {
                Ok(written) => assert!(written > 0),
                Err(error) => {
                    assert!(
                        matches!(
                            error.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ),
                        "unexpected write error: {error}"
                    );
                    assert!(start.elapsed() >= Duration::from_millis(150));
                    assert!(start.elapsed() < Duration::from_secs(2));
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod staged_send_tests {
    use super::super::message::PingMessage;
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn queued_message_is_sent_once_and_blocks_second_message() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut peer = Peer::from_incoming_stream(server).unwrap();

        let message = NetworkMessage::Ping(PingMessage { nonce: 123456 });
        let expected = message.serialize_frame().unwrap();

        peer.queue_message(&message).unwrap();

        assert_eq!(
            peer.queue_message(&message).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        assert!(peer.try_flush_pending_send().unwrap());
        assert!(peer.pending_send_buffer.is_none());
        assert_eq!(peer.pending_send_offset, 0);

        let mut received = vec![0u8; expected.len()];
        let mut client = client;
        client.read_exact(&mut received).unwrap();

        assert_eq!(received, expected);
        assert!(peer.try_flush_pending_send().unwrap());
    }

    #[test]
    fn flushing_without_pending_message_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut peer = Peer::from_incoming_stream(server).unwrap();

        assert!(peer.try_flush_pending_send().unwrap());
        assert!(peer.pending_send_buffer.is_none());
        assert_eq!(peer.pending_send_offset, 0);
    }
}

#[cfg(test)]
mod staged_partial_send_tests {
    use super::*;
    use std::io;

    struct ControlledWriter {
        output: Vec<u8>,
        stage: u8,
        first_write_limit: usize,
    }

    impl Write for ControlledWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            match self.stage {
                0 => {
                    let count = self.first_write_limit.min(bytes.len());
                    self.output.extend_from_slice(&bytes[..count]);
                    self.stage = 1;
                    Ok(count)
                }
                1 => {
                    self.stage = 2;
                    Err(io::ErrorKind::WouldBlock.into())
                }
                _ => {
                    self.output.extend_from_slice(bytes);
                    Ok(bytes.len())
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn resumes_partial_send_from_saved_offset() {
        let frame = b"solzin-staged-network-message";
        let mut writer = ControlledWriter {
            output: Vec::new(),
            stage: 0,
            first_write_limit: 7,
        };
        let mut offset = 0;

        assert!(!write_pending_frame(&mut writer, frame, &mut offset).unwrap());
        assert_eq!(offset, 7);
        assert_eq!(writer.output, frame[..7]);

        assert!(write_pending_frame(&mut writer, frame, &mut offset).unwrap());
        assert_eq!(offset, frame.len());
        assert_eq!(writer.output, frame);
    }
}
