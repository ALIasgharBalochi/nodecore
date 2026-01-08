use node::Node;
use std::sync::Arc;
use tokio::time::{sleep, Duration};

#[tokio::test]
async fn test_handshake_between_nodes() {
    let node1 = Arc::new(Node::new("127.0.0.1:7000").await);
    let node1_clone = node1.clone();
    tokio::spawn(async move { node1_clone.run().await });

    sleep(Duration::from_millis(100)).await; 

    let node2 = Arc::new(Node::new("127.0.0.1:7001").await);
    node2.connect_to("127.0.0.1:7000").await.unwrap();

    sleep(Duration::from_millis(200)).await; 

    let peers = node1.peers.lock().await;
    assert_eq!(peers.len(), 1);
}
