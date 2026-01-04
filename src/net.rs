use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use crate::protocol::Message;

pub async fn send(stream: &mut TcpStream, msg: &Message) {
    let data = bincode::serialize(msg).unwrap();
    let len = data.len() as u32;

    stream.write_u32(len).await.unwrap();
    stream.write_all(&data).await.unwrap();
}

pub async fn recv(stream: &mut TcpStream) -> Option<Message> {
    let len = stream.read_u32().await.ok()? as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.ok()?;

    bincode::deserialize(&buf).ok()
}