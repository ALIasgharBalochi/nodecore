use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug)]
pub enum Message {
    Hello {
        pubkey: Vec<u8>,
        nonce:u64,
        signature: Vec<u8>
    },
    HelloAck{
        nonce: u64,
        signature: Vec<u8>
    },
    Ping,
    Pong,
}