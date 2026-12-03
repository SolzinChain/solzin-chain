use std::io;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};

use super::peer::Peer;

pub struct NodeListener {
    listener: TcpListener,
}

impl NodeListener {
    pub fn bind<A: ToSocketAddrs>(address: A) -> io::Result<Self> {
        let listener = TcpListener::bind(address)?;
        Ok(Self { listener })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.listener.set_nonblocking(nonblocking)
    }

    pub fn try_accept(&self) -> io::Result<Option<(Peer, SocketAddr)>> {
        match self.listener.accept() {
            Ok((stream, address)) => {
                let peer = Peer::from_incoming_stream(stream)?;
                Ok(Some((peer, address)))
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn accept(&self) -> io::Result<(Peer, SocketAddr)> {
        let (stream, address) = self.listener.accept()?;
        let peer = Peer::from_incoming_stream(stream)?;
        Ok((peer, address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;
    use std::thread;

    #[test]
    fn nonblocking_listener_returns_pending_connections() {
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();

        assert!(listener.try_accept().unwrap().is_none());

        let address = listener.local_addr().unwrap();
        let client = thread::spawn(move || TcpStream::connect(address).unwrap());

        let accepted = (0..100)
            .find_map(|_| match listener.try_accept().unwrap() {
                Some(connection) => Some(connection),
                None => {
                    thread::sleep(std::time::Duration::from_millis(1));
                    None
                }
            })
            .expect("incoming connection was not accepted");

        let (peer, remote_address) = accepted;
        assert_eq!(peer.remote_addr().unwrap(), remote_address);

        drop(peer);
        drop(client.join().unwrap());
    }

    #[test]
    fn accepts_incoming_tcp_connection() {
        let listener = NodeListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let client = thread::spawn(move || TcpStream::connect(address).unwrap());

        let (peer, remote_address) = listener.accept().unwrap();

        assert_eq!(peer.remote_addr().unwrap(), remote_address);
        assert_eq!(remote_address.ip().to_string(), "127.0.0.1");

        drop(peer);
        drop(client.join().unwrap());
    }
}
