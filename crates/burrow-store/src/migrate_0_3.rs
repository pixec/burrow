//! The snapshots 0.3 took, whose lone captured memory layer may still be
//! sealed under their source sandbox's key. Removed in the release after
//! this one.

use super::{Db, Result, Store};

/// A snapshot taken by 0.3 that still has its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFrom03 {
    pub id: String,
    /// The node it was taken on, empty when its row predates the record.
    pub node_id: String,
    pub is_resealed: bool,
}

impl Store {
    /// Every snapshot taken by 0.3 that still has its row.
    pub async fn snapshots_from_0_3(&self) -> Result<Vec<SnapshotFrom03>> {
        let rows: Vec<(String, String, i64)> = on_pool!(self, pool => sqlx::query_as(
            "SELECT m.id, s.node_id, m.is_resealed FROM snapshots_from_0_3 m
             JOIN snapshots s ON s.id = m.id ORDER BY m.id",
        )
        .fetch_all(pool)
        .await)?;
        Ok(rows
            .into_iter()
            .map(|(id, node_id, is_resealed)| SnapshotFrom03 {
                id,
                node_id,
                is_resealed: is_resealed != 0,
            })
            .collect())
    }

    /// Records that snapshot `id`, taken by 0.3, is sealed under its own key.
    pub async fn mark_resealed(&self, id: &str) -> Result<()> {
        on_pool!(self, pool => sqlx::query(
            "UPDATE snapshots_from_0_3 SET is_resealed=1 WHERE id=$1",
        )
        .bind(id)
        .execute(pool)
        .await
        .map(drop))?;
        Ok(())
    }

    /// Lists snapshot `id` as taken by 0.3, as the migration to 0.4 lists
    /// every snapshot with a row.
    pub async fn insert_snapshot_from_0_3(&self, id: &str) -> Result<()> {
        on_pool!(self, pool => sqlx::query("INSERT INTO snapshots_from_0_3 (id) VALUES ($1)")
            .bind(id)
            .execute(pool)
            .await
            .map(drop))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_snapshot_from_0_3_lists_while_it_has_its_row() {
        let store = Store::open_in_memory().await.unwrap();
        store
            .insert_snapshot_of("snap_old", "n1", "", 1)
            .await
            .unwrap();
        store
            .insert_snapshot_of("snap_new", "n1", "", 2)
            .await
            .unwrap();
        store.insert_snapshot_from_0_3("snap_old").await.unwrap();
        store.insert_snapshot_from_0_3("snap_gone").await.unwrap();
        let listed = store.snapshots_from_0_3().await.unwrap();
        assert_eq!(
            listed,
            [SnapshotFrom03 {
                id: "snap_old".into(),
                node_id: "n1".into(),
                is_resealed: false,
            }]
        );
        store.mark_resealed("snap_old").await.unwrap();
        assert!(store.snapshots_from_0_3().await.unwrap()[0].is_resealed);
        store.remove_snapshot("snap_old").await.unwrap();
        assert!(store.snapshots_from_0_3().await.unwrap().is_empty());
    }
}
