use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use rand::random;
use ed25519_dalek::{Signer};
use std::sync::Arc;
use crate::crypto::Identity;
use crate::protocol::Message;
use crate::net::{send, recv};


pub struct Node {
    identity: Identity,
    listener: TcpListener,
    peers: Arc<Mutex<Vec<String>>> 
}

impl Node {
    pub async fn new(addr: &str) -> Self {
        let listener = TcpListener::bind(addr).await.unwrap();
        let identity = Identity::generate();

        println!("Node ID: {:x?}", identity.node_id);

        Self { identity, listener,peers: Arc::new(Mutex::new(Vec::new())) }
    }

    pub async fn run(self: Arc<Self>) {
        loop {
            let (stream, addr) = self.listener.accept().await.unwrap();
            println!("Incoming connectoin from {}",addr);

            let node = self.clone();
            tokio::spawn(async move {
                node.handle_peer(stream).await;
            });
        }
    }
    pub async fn handle_peer(&self, mut stream: TcpStream) {
        if let Some(msg) = recv(&mut stream).await {
            match msg {
                Message::Hello { pubkey, nonce, signature } => {
                    let ok = Identity::verify(
                        &pubkey,
                        &nonce.to_be_bytes(),
                        &signature,
                    );

                    if ok {
                        println!("Handshake OK");
                        let nonce_b: u64 = rand::random();
                        let signature = self.identity.keypair.sign(&nonce_b.to_be_bytes()).to_bytes().to_vec(); 
                        let message = Message::HelloAck { nonce: nonce_b, signature };
                        send(&mut stream, &message).await;
                    } else {
                        println!("Invalid handshake");
                    }
                }
                Message::Ping => {
                    send(&mut stream, &Message::Pong).await;
                }
                _ => {}
            }
        }
    }
    pub async fn connect_to(&self, addr:&str) {
        let mut stream = TcpStream::connect(addr).await.unwrap();

        let nonce: u64 = random();
        let sig = self.identity.sign(&nonce.to_be_bytes());

        let hello = Message::Hello { 
            pubkey: self.identity.keypair.public.as_bytes().to_vec(), 
            nonce, 
            signature: sig.to_bytes().to_vec() 
        };

        send(&mut stream, &hello).await;
        println!("send hello to {}", addr);
    }
}
