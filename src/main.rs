mod crypto;
mod protocol;
mod node;
mod net;

use std::env;
use std::sync::Arc;
use node::Node;

#[tokio::main]
async fn main() {
    let port = env::args().nth(1).unwrap_or("7000".into());
    let addr = format!("127.0.0.1:{}", port);

    let node = Node::new(&addr).await;
    println!("Node running on {}", addr);

    // 👇 فقط listener رو spawn کن
    let node_ref = Arc::new(node);

    let listener_node = node_ref.clone();
    tokio::spawn(async move {
        listener_node.run().await;
    });

    if port == "7001" {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        node_ref.connect_to("127.0.0.1:7000").await;
    }

    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}
