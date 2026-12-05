//! A node's own credential, issued by the orchestrator when the node joins
//! and presented on every later call to the node registry.
//!
//! It reads `bn1.<node id>.<secret>`: the node it names and 32 random bytes,
//! base64url. The orchestrator keeps only the SHA-256 of the secret, which
//! needs no slower hash for a value with that much entropy.

use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Digest as _;

const PREFIX: &str = "bn1.";
const SECRET_BYTES: usize = 32;

pub struct NodeCredential<'a> {
    pub node_id: &'a str,
    pub secret: &'a str,
}

/// A fresh credential for `node_id`.
pub fn issue(node_id: &str) -> Result<String, crate::datakey::Error> {
    let mut secret = [0u8; SECRET_BYTES];
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| crate::datakey::Error::Entropy)?;
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret);
    Ok(format!("{PREFIX}{node_id}.{secret}"))
}

/// `presented` as a credential, or `None` when it is not one: a join token.
pub fn parse(presented: &str) -> Option<NodeCredential<'_>> {
    let (node_id, secret) = presented.strip_prefix(PREFIX)?.rsplit_once('.')?;
    (!node_id.is_empty() && !secret.is_empty()).then_some(NodeCredential { node_id, secret })
}

/// What the orchestrator stores in place of `secret`.
pub fn digest(secret: &str) -> Vec<u8> {
    sha2::Sha256::digest(secret.as_bytes()).to_vec()
}

/// The key orchestrator calls to the node holding `secret` are signed with
/// ([`crate::nodecall`]).
pub fn call_key(secret: &str) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    ring::hmac::sign(&key, b"burrow node call v1")
        .as_ref()
        .try_into()
        .expect("HMAC-SHA256 is 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_issued_credential_names_its_node() {
        let issued = issue("node_a.b").unwrap();
        let parsed = parse(&issued).unwrap();
        assert_eq!(parsed.node_id, "node_a.b");
        assert_eq!(parsed.secret.len(), 43);
        assert_ne!(issue("node_a.b").unwrap(), issued);
    }

    #[test]
    fn a_join_token_is_no_credential() {
        assert!(parse("join-token").is_none());
        assert!(parse("bn1.node").is_none());
        assert!(parse("bn1..secret").is_none());
    }
}
