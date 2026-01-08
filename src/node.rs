use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use std::sync::Arc;
use std::time::Instant;

use rand::random;
use ed25519_dalek::Signer;

use crate::crypto::Identity;
use crate::protocol::Message;
use crate::net::{send, recv};

#[derive(Debug, Clone)]
pub struct Peer {
    pub id: [u8; 32],
    pub addr: String,
    pub connected_at: Instant,
}

pub struct Node {
    identity: Identity,
    listener: TcpListener,
    pub peers: Arc<Mutex<Vec<Peer>>>,
}

impl Node {
    pub async fn new(addr: &str) -> Self {
        let listener = TcpListener::bind(addr).await.unwrap();
        let identity = Identity::generate();

        println!("Node ID: {:x?}", identity.node_id);

        Self {
            identity,
            listener,
            peers: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Accept incoming TCP connections
    pub async fn run(self: Arc<Self>) {
        loop {
            let (stream, addr) = self.listener.accept().await.unwrap();
            println!("Incoming connection from {}", addr);

            let node = self.clone();
            tokio::spawn(async move {
                node.handle_incoming(stream).await;
            });
        }
    }

    /// Handle initial handshake
    async fn handle_incoming(self: Arc<Self>, mut stream: TcpStream) {
        let Some(msg) = recv(&mut stream).await else {
            return;
        };

        match msg {
            Message::Hello { pubkey, nonce, signature } => {
                let ok = Identity::verify(
                    &pubkey,
                    &nonce.to_be_bytes(),
                    &signature,
                );

                if !ok {
                    println!("Invalid handshake");
                    return;
                }

                println!("Handshake OK");

                // Send HelloAck
                let nonce_b: u64 = random();
                let sig = self.identity
                    .keypair
                    .sign(&nonce_b.to_be_bytes())
                    .to_bytes()
                    .to_vec();

                let ack = Message::HelloAck {
                    nonce: nonce_b,
                    signature: sig,
                };

                if send(&mut stream, &ack).await.is_err() {
                    return;
                }

                let peer_id: [u8; 32] = pubkey[..32].try_into().unwrap();
                let addr = stream.peer_addr().unwrap().to_string();

                self.add_peer(Peer {
                    id: peer_id,
                    addr,
                    connected_at: Instant::now(),
                }).await;

                self.spawn_peer_loop(peer_id, stream);
            }
            _ => {}
        }
    }

    /// Spawn async read loop for a peer
    fn spawn_peer_loop(self: Arc<Self>, peer_id: [u8; 32], mut stream: TcpStream) {
        let node = self.clone();

        tokio::spawn(async move {
            loop {
                match recv(&mut stream).await {
                    Some(msg) => {
                        if node.handle_peer_message(&peer_id, msg).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        println!("Peer disconnected {:x?}", peer_id);
                        break;
                    }
                }
            }

            node.remove_peer(&peer_id).await;
        });
    }

    /// Handle messages AFTER handshake
    async fn handle_peer_message(
        &self,
        peer_id: &[u8; 32],
        msg: Message,
    ) -> Result<(), ()> {
        match msg {
            Message::Ping => {
                println!("Ping from {:x?}", peer_id);
            }
            Message::Pong => {
                println!("Pong from {:x?}", peer_id);
            }
            _ => {}
        }
        Ok(())
    }

    /// Outgoing connection
    pub async fn connect_to(self: Arc<Self>, addr: &str) -> std::io::Result<()> {
        let mut stream = TcpStream::connect(addr).await?;

        let nonce: u64 = random();
        let sig = self.identity.sign(&nonce.to_be_bytes());

        let hello = Message::Hello {
            pubkey: self.identity.keypair.public.as_bytes().to_vec(),
            nonce,
            signature: sig.to_bytes().to_vec(),
        };

        send(&mut stream, &hello).await?;

        if let Some(Message::HelloAck { .. }) = recv(&mut stream).await {
            let peer_id = self.identity.node_id;
            self.spawn_peer_loop(peer_id, stream);
        }

        Ok(())
    }

    async fn add_peer(&self, peer: Peer) {
        let mut peers = self.peers.lock().await;
        println!("Adding peer {}", peer.addr);
        peers.push(peer);
    }

    async fn remove_peer(&self, peer_id: &[u8; 32]) {
        let mut peers = self.peers.lock().await;
        peers.retain(|p| &p.id != peer_id);
        println!("Removed peer {:x?}", peer_id);
    }

    pub async fn list_peers(&self) {
        let peers = self.peers.lock().await;
        println!("Connected peers: {}", peers.len());
        for p in peers.iter() {
            println!("{:x?} @ {}", p.id, p.addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio::runtime::Runtime;

    #[tokio::test]
    async fn test_add_remove_list_peers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let identity = Identity::generate();

        let node = Node {
            identity,
            listener,
            peers: Arc::new(Mutex::new(Vec::new())),
        };

        let peer = Peer {
            id: [1u8; 32],
            addr: "127.0.0.1:1234".to_string(),
            connected_at: std::time::Instant::now(),
        };

        // Add
        node.add_peer(peer.clone()).await;

        let peers = node.peers.lock().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].addr, "127.0.0.1:1234");

        drop(peers); // release lock

        // Remove
        node.remove_peer(&[1u8; 32]).await;
        let peers = node.peers.lock().await;
        assert!(peers.is_empty());
    }
}