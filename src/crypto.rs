extern crate rand;
extern crate ed25519_dalek;

use ed25519_dalek::{Keypair, Signature, Signer, Verifier, PublicKey};
use rand::rngs::OsRng;
use sha2::{Sha256, Digest};

pub struct Identity {
    pub keypair: Keypair,
    pub node_id: [u8; 32],
}

impl Identity {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let keypair = Keypair::generate(&mut rng);

        let mut hasher = Sha256::new();
        hasher.update(keypair.public.as_bytes());
        let node_id = hasher.finalize().into();

        Self { keypair, node_id }
    }

    pub fn sign(&self, data: &[u8]) -> Signature {
        self.keypair.sign(data)
    }

    pub fn verify(pubkey_bytes: &[u8], data: &[u8], sig_bytes: &[u8]) -> bool {
        let pubkey = PublicKey::from_bytes(pubkey_bytes);
        let sig = Signature::from_bytes(sig_bytes);

        if pubkey.is_err() || sig.is_err() {
            return false;
        }

        pubkey.unwrap().verify(data, &sig.unwrap()).is_ok()
    }
}