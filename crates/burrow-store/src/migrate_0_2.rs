//! Node credentials from releases before call keys were kept. Removed in
//! the release after this one.

use super::{Db, Result, Store};

impl Store {
    /// Records `node_id`'s credential with no call key, as releases before
    /// call keys wrote it.
    pub async fn insert_keyless_node_credential(
        &self,
        node_id: &str,
        digest: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        on_pool!(self, pool => sqlx::query(
            "INSERT INTO node_credentials (node_id, digest, pending, issued_at_ms)
             VALUES ($1, $2, NULL, $3)",
        )
        .bind(node_id)
        .bind(digest)
        .bind(now_ms)
        .execute(pool)
        .await
        .map(drop))?;
        Ok(())
    }

    /// Gives `node_id`'s credential its sealed call key while it is still
    /// `digest` and holds none. False otherwise.
    pub async fn set_node_call_key(
        &self,
        node_id: &str,
        digest: &[u8],
        call_key: &[u8],
    ) -> Result<bool> {
        let done = on_pool!(self, pool => sqlx::query(
            "UPDATE node_credentials SET call_key=$3
             WHERE node_id=$1 AND digest=$2 AND call_key IS NULL",
        )
        .bind(node_id)
        .bind(digest)
        .bind(call_key)
        .execute(pool)
        .await
        .map(|done| done.rows_affected()))?;
        Ok(done == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_keyless_credential_counts_once_it_has_a_call_key() {
        let store = Store::open_in_memory().await.unwrap();
        store
            .insert_keyless_node_credential("n1", b"one", 1)
            .await
            .unwrap();
        assert!(store.node_credential("n1").await.unwrap().is_none());
        assert!(store.node_call_keys().await.unwrap().is_empty());
        assert!(!store.set_node_call_key("n1", b"evil", b"k0").await.unwrap());
        assert!(store.set_node_call_key("n1", b"one", b"k1").await.unwrap());
        assert!(!store.set_node_call_key("n1", b"one", b"k2").await.unwrap());
        assert_eq!(
            store.node_credential("n1").await.unwrap().unwrap().digest,
            b"one"
        );
        assert_eq!(
            store.node_call_keys().await.unwrap(),
            [("n1".to_string(), b"k1".to_vec())]
        );
    }
}
