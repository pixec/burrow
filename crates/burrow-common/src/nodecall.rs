//! Tokens the orchestrator presents on a call to a node's API.
//!
//! Each node has a call key of its own, derived from the credential it was
//! issued ([`crate::nodecred::call_key`]), which never goes over the wire.
//! The orchestrator signs each call with the key of the node it goes to,
//! HMAC-SHA256 over that node's id and an expiry minutes out, so a node
//! holds no key that another node accepts, and a token taken from one stops
//! working soon after.
//!
//! It reads `bo1.<expiry ms>.<node id>.<tag>`, the tag base64url.

use base64::Engine as _;
use ring::hmac;

const PREFIX: &str = "bo1.";
pub const TTL_MS: i64 = 5 * 60 * 1000;
/// Node clocks are not the orchestrator's, so expiry is judged this loosely.
const SKEW_MS: i64 = 30 * 1000;

#[derive(Clone)]
pub struct Key(hmac::Key);

impl Key {
    pub fn new(secret: &[u8]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, secret))
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("not a node call token")]
    Malformed,
    #[error("the token's signature does not verify")]
    Signature,
    #[error("the token is for node {0}")]
    OtherNode(String),
    #[error("the token expired")]
    Expired,
}

/// A token for one call to `node_id`.
pub fn mint(key: &Key, node_id: &str, now_ms: i64) -> String {
    let claims = format!("{PREFIX}{}.{node_id}", now_ms + TTL_MS);
    let tag = hmac::sign(&key.0, claims.as_bytes());
    format!(
        "{claims}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref())
    )
}

/// Accepts `token` when one of `keys` signed it for `node_id` and it has not
/// expired.
pub fn verify(keys: &[Key], node_id: &str, token: &str, now_ms: i64) -> Result<(), Refused> {
    let (claims, tag) = token.rsplit_once('.').ok_or(Refused::Malformed)?;
    let (expiry, named) = claims
        .strip_prefix(PREFIX)
        .and_then(|rest| rest.split_once('.'))
        .ok_or(Refused::Malformed)?;
    let expiry: i64 = expiry.parse().map_err(|_| Refused::Malformed)?;
    let tag = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(tag)
        .map_err(|_| Refused::Malformed)?;
    if !keys
        .iter()
        .any(|key| hmac::verify(&key.0, claims.as_bytes(), &tag).is_ok())
    {
        return Err(Refused::Signature);
    }
    if named != node_id {
        return Err(Refused::OtherNode(named.to_string()));
    }
    if now_ms > expiry + SKEW_MS {
        return Err(Refused::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn keys() -> Vec<Key> {
        vec![Key::new(b"node-token")]
    }

    #[test]
    fn a_token_is_accepted_by_its_node() {
        let token = mint(&Key::new(b"node-token"), "node_a.b", NOW);
        assert_eq!(verify(&keys(), "node_a.b", &token, NOW), Ok(()));
        assert_eq!(verify(&keys(), "node_a.b", &token, NOW + TTL_MS), Ok(()));
    }

    #[test]
    fn any_configured_key_verifies_so_keys_can_be_rotated() {
        let token = mint(&Key::new(b"new"), "node_a", NOW);
        let keys = [Key::new(b"old"), Key::new(b"new")];
        assert_eq!(verify(&keys, "node_a", &token, NOW), Ok(()));
    }

    #[test]
    fn another_node_refuses_it() {
        let token = mint(&Key::new(b"node-token"), "node_a", NOW);
        assert_eq!(
            verify(&keys(), "node_b", &token, NOW),
            Err(Refused::OtherNode("node_a".into()))
        );
    }

    /// What node A holds signs nothing node B accepts, even a token that
    /// names B.
    #[test]
    fn a_nodes_own_key_cannot_call_another_node() {
        let a = Key::new(&crate::nodecred::call_key("secret-a"));
        let b = [Key::new(&crate::nodecred::call_key("secret-b"))];
        for named in ["node_a", "node_b"] {
            let token = mint(&a, named, NOW);
            assert_eq!(verify(&b, "node_b", &token, NOW), Err(Refused::Signature));
        }
    }

    #[test]
    fn an_expired_token_is_refused_past_the_skew() {
        let token = mint(&Key::new(b"node-token"), "node_a", NOW);
        let expiry = NOW + TTL_MS;
        assert_eq!(verify(&keys(), "node_a", &token, expiry + SKEW_MS), Ok(()));
        assert_eq!(
            verify(&keys(), "node_a", &token, expiry + SKEW_MS + 1),
            Err(Refused::Expired)
        );
    }

    #[test]
    fn a_tampered_token_is_refused() {
        let token = mint(&Key::new(b"node-token"), "node_a", NOW);
        let retargeted = token.replacen("node_a", "node_b", 1);
        assert_eq!(
            verify(&keys(), "node_b", &retargeted, NOW),
            Err(Refused::Signature)
        );
        let extended = token.replacen(&(NOW + TTL_MS).to_string(), &(NOW * 2).to_string(), 1);
        assert_eq!(
            verify(&keys(), "node_a", &extended, NOW),
            Err(Refused::Signature)
        );
        let (claims, _) = token.rsplit_once('.').unwrap();
        let forged = format!("{claims}.AAAA");
        assert_eq!(
            verify(&keys(), "node_a", &forged, NOW),
            Err(Refused::Signature)
        );
    }

    #[test]
    fn another_key_or_garbage_is_refused() {
        let token = mint(&Key::new(b"other"), "node_a", NOW);
        assert_eq!(
            verify(&keys(), "node_a", &token, NOW),
            Err(Refused::Signature)
        );
        assert_eq!(
            verify(&keys(), "node_a", "node-token", NOW),
            Err(Refused::Malformed)
        );
        assert_eq!(
            verify(&keys(), "node_a", "bo1.soon.node_a.AAAA", NOW),
            Err(Refused::Malformed)
        );
    }
}
