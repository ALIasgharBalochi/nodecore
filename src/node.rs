use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::{sleep, Duration};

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
    pub last_seen: Instant,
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

    /// Start node: accept connections + health loop
    pub async fn run(self: Arc<Self>) {
        self.spawn_health_loop();

        loop {
            let (stream, addr) = self.listener.accept().await.unwrap();
            println!("Incoming connection from {}", addr);

            let node = self.clone();
            tokio::spawn(async move {
                node.handle_incoming(stream).await;
            });
        }
    }

    /// Initial handshake (incoming)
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
                    last_seen: Instant::now(),
                }).await;

                self.spawn_peer_loop(peer_id, stream);
            }
            _ => {}
        }
    }

    /// Per-peer async read loop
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

    /// Handle messages after handshake
    async fn handle_peer_message(
        &self,
        peer_id: &[u8; 32],
        msg: Message,
    ) -> Result<(), ()> {
        match msg {
            Message::Ping => {
                println!("Ping from {:x?}", peer_id);
                self.mark_peer_seen(peer_id).await;
            }
            Message::Pong => {
                println!("Pong from {:x?}", peer_id);
                self.mark_peer_seen(peer_id).await;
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

    async fn mark_peer_seen(&self, peer_id: &[u8; 32]) {
        let mut peers = self.peers.lock().await;
        if let Some(peer) = peers.iter_mut().find(|p| &p.id == peer_id) {
            peer.last_seen = Instant::now();
        }
    }

    /// Periodic health checker
    fn spawn_health_loop(self: &Arc<Self>) {
        let node = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(5)).await;
                node.check_peer_health().await;
            }
        });
    }

    async fn check_peer_health(&self) {
        let peers = self.peers.lock().await;
        for peer in peers.iter() {
            let idle = peer.last_seen.elapsed().as_secs();
            if idle > 15 {
                println!("⚠️ Peer {} seems unresponsive", peer.addr);
            }
        }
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
    use tokio::sync::Mutex;
    use std::sync::Arc;
    use tokio::time::{sleep, Duration};
    use crate::protocol::Message;

    // helper برای ساخت node بدون port conflict
    async fn create_test_node() -> Arc<Node> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let identity = Identity::generate();
        Arc::new(Node {
            identity,
            listener,
            peers: Arc::new(Mutex::new(Vec::new())),
        })
    }

    #[tokio::test]
    async fn test_add_remove_peers_basic() {
        let node = create_test_node().await;

        let peer = Peer {
            id: [1u8; 32],
            addr: "127.0.0.1:9000".to_string(),
            connected_at: Instant::now(),
            last_seen: Instant::now(),
        };

        // اضافه کردن peer
        node.add_peer(peer.clone()).await;

        let peers = node.peers.lock().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].addr, "127.0.0.1:9000");
        drop(peers); // آزاد کردن lock

        // حذف peer
        node.remove_peer(&[1u8; 32]).await;

        let peers = node.peers.lock().await;
        assert!(peers.is_empty());
    }

    #[tokio::test]
    async fn test_multiple_peers() {
        let node = create_test_node().await;

        for i in 0..5 {
            let mut id = [0u8; 32];
            id[0] = i as u8;
            let port = 7000 + i;
            node.add_peer(Peer {
                id,
                addr: format!("127.0.0.1:{}", port),
                connected_at: Instant::now(),
                last_seen: Instant::now(),
            }).await;
        }

        let peers = node.peers.lock().await;
        assert_eq!(peers.len(), 5);
    }

    #[tokio::test]
    async fn test_handshake_between_nodes() {
        // Node A
        let node_a = create_test_node().await;
        let a_addr = node_a.listener.local_addr().unwrap();
        let node_a_clone = node_a.clone();
        tokio::spawn(async move { node_a_clone.run().await });

        sleep(Duration::from_millis(50)).await; // اجازه بده run شروع بشه

        // Node B
        let node_b = create_test_node().await;
        let node_b_clone = node_b.clone();
        node_b_clone.connect_to(&format!("127.0.0.1:{}", a_addr.port())).await.unwrap();

        sleep(Duration::from_millis(100)).await; // اجازه بده handshake انجام بشه

        // چک peers
        let peers_a = node_a.peers.lock().await;
        assert_eq!(peers_a.len(), 1, "Node A باید یک peer داشته باشه");
        let peers_b = node_b.peers.lock().await;
        assert_eq!(peers_b.len(), 0, "Node B هنوز peer ثبت نکرده (connect_to فقط spawn loop)");

        // چک ping message update last_seen
        let peer_id = peers_a[0].id;
        let peer_before = peers_a[0].last_seen;
        drop(peers_a);

        node_a.handle_peer_message(&peer_id, Message::Ping).await.unwrap();

        let peers_after = node_a.peers.lock().await;
        assert!(peers_after[0].last_seen > peer_before);
    }

    #[tokio::test]
    async fn test_health_loop_detection() {
        let node = create_test_node().await;

        // اضافه کردن peer با last_seen قدیمی
        let old_peer = Peer {
            id: [42u8; 32],
            addr: "127.0.0.1:9999".to_string(),
            connected_at: Instant::now(),
            last_seen: Instant::now() - Duration::from_secs(20),
        };
        node.add_peer(old_peer).await;

        node.check_peer_health().await; // باید پیام warning چاپ کنه
    }
}