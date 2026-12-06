//! Node leases and the slots things placed on a node hold there.
//!
//! A lease gives a node to one lessee. A slot is taken in the transaction
//! that checks the node's lease and caps, so two replicas placing on one node
//! at once cannot both pass the check: on Postgres the transaction first takes
//! an advisory lock named by the node, and SQLite's write transaction already
//! excludes every other writer.

use super::{BeginWrite, Db, Result, Store};

pub const GRANTED: &str = "granted";
pub const RELEASED: &str = "released";
pub const RELEASE_REFUSED: &str = "release_refused";

/// A lease as stored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaseRow {
    pub node_id: String,
    pub lessee: String,
    pub started_at_ms: i64,
    pub min_release_at_ms: i64,
    pub released_at_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaseEventRow {
    pub id: i64,
    pub at_ms: i64,
    pub node_id: String,
    pub lessee: String,
    pub kind: String,
    pub reason: String,
    pub actor: String,
}

#[derive(Debug, Clone, Default)]
pub struct LeaseEventFilter {
    pub node_id: String,
    pub lessee: String,
    pub from_ms: i64,
    pub to_ms: i64,
    pub limit: u32,
}

/// One slot in use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlotRow {
    pub holder: String,
    pub node_id: String,
    pub class: String,
    pub lessee: String,
    pub at_ms: i64,
}

/// A start or move waiting for a slot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PendingPlacementRow {
    pub sandbox_id: String,
    pub lessee: String,
    /// The node it was on when asked, empty for one no node holds.
    pub source: String,
    /// Where it was asked to go: a node, empty for anywhere it may, and the
    /// labels that node must carry, as JSON.
    pub node_id: String,
    pub node_labels: String,
    pub is_cpuset_dropped: bool,
    /// Why it waits, as the last attempt was told.
    pub reason: String,
    pub requested_at_ms: i64,
    pub attempted_at_ms: i64,
}

type PendingRaw = (
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    i64,
    i64,
);

fn pending_row(r: PendingRaw) -> PendingPlacementRow {
    PendingPlacementRow {
        sandbox_id: r.0,
        lessee: r.1,
        source: r.2,
        node_id: r.3,
        node_labels: r.4,
        is_cpuset_dropped: r.5 != 0,
        reason: r.6,
        requested_at_ms: r.7,
        attempted_at_ms: r.8,
    }
}

/// What a node allows: whether it takes only a leaseholder's sandboxes, and
/// its caps, each a class and the most it holds. An empty class caps every
/// slot on the node together.
#[derive(Debug, Clone, Default)]
pub struct NodeRules {
    pub is_lease_required: bool,
    pub caps: Vec<(String, u32)>,
    /// Slots the node holds for things no row records, such as warm builds,
    /// by class.
    pub unrecorded: Vec<(String, u32)>,
}

/// A slot asked for.
#[derive(Debug, Clone, Default)]
pub struct SlotClaim {
    pub holder: String,
    pub node_id: String,
    pub class: String,
    pub lessee: String,
    pub at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claimed {
    Taken,
    /// The node is leased to someone else, or to no one while the claim
    /// names a lessee, or requires a lease the claim does not hold. The
    /// node's leaseholder, if any.
    NotLeased(Option<String>),
    /// The cap on `class` is reached.
    Full {
        class: String,
        used: u32,
        max: u32,
    },
    /// The node lacks the capacity a placement asked for.
    NoRoom,
    /// The row a placement would write ahead exists already.
    Exists,
}

/// What a placement takes on its node with its slot: capacity, in
/// thousandths of a CPU and MiB, and the row written ahead of asking the
/// node to build the sandbox, which is written on the slot's node.
#[derive(Debug, Clone, Default)]
pub struct Placing {
    pub capacity: Option<(u64, u64)>,
    pub ahead: Option<super::PlacementRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Granted {
    Granted,
    /// Leased already, to this lessee.
    Leased(String),
    /// The node holds sandboxes or snapshots: this many.
    Occupied(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Released {
    Released,
    /// No lease on the node held by that lessee.
    NotLeased,
    /// Refused, for this reason, which is recorded.
    Refused(String),
}

type LeaseRaw = (String, String, i64, i64, i64);

fn lease_row(r: LeaseRaw) -> LeaseRow {
    LeaseRow {
        node_id: r.0,
        lessee: r.1,
        started_at_ms: r.2,
        min_release_at_ms: r.3,
        released_at_ms: r.4,
    }
}

/// Serialises everything that reads and changes one node's lease or slots.
/// A no-op on SQLite, whose write transaction is already exclusive.
macro_rules! lock_node {
    ($store:expr, $tx:expr, $node:expr) => {
        if $store.is_postgres() {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
                .bind(format!("node:{}", $node))
                .execute(&mut *$tx)
                .await?;
        }
    };
}

impl Store {
    /// Leases `node_id` to `lessee` until at least `min_release_at_ms`,
    /// unless it is leased already or holds anything placed, a snapshot or a
    /// slot.
    pub async fn grant_lease(
        &self,
        node_id: &str,
        lessee: &str,
        now_ms: i64,
        min_release_at_ms: i64,
        actor: &str,
    ) -> Result<Granted> {
        let granted = on_pool!(self, pool => {
            let mut tx = pool.begin_write().await?;
            lock_node!(self, tx, node_id);
            let held: Option<(String,)> = sqlx::query_as(
                "SELECT lessee FROM node_leases WHERE node_id=$1 AND released_at=0",
            )
            .bind(node_id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some((holder,)) = held {
                tx.rollback().await?;
                return Ok(Granted::Leased(holder));
            }
            let (occupied,): (i64,) = sqlx::query_as(
                "SELECT (SELECT COUNT(*) FROM (SELECT id FROM placements WHERE node_id=$1
                         UNION SELECT holder FROM node_slots WHERE node_id=$1) AS held)
                      + (SELECT COUNT(*) FROM snapshots WHERE node_id=$1 AND lessee <> $2)
                      + (SELECT COUNT(*) FROM volumes WHERE node_id=$1 AND lessee <> $2)",
            )
            .bind(node_id)
            .bind(lessee)
            .fetch_one(&mut *tx)
            .await?;
            if occupied > 0 {
                tx.rollback().await?;
                return Ok(Granted::Occupied(occupied as u32));
            }
            sqlx::query(
                "INSERT INTO node_leases (node_id, lessee, started_at, min_release_at)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(node_id)
            .bind(lessee)
            .bind(now_ms)
            .bind(min_release_at_ms)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO lease_events (at, node_id, lessee, kind, actor)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(now_ms)
            .bind(node_id)
            .bind(lessee)
            .bind(GRANTED)
            .bind(actor)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Granted::Granted
        });
        Ok(granted)
    }

    /// Ends `lessee`'s lease on `node_id`, unless it is too early or the
    /// lessee still has a slot or a snapshot there. A refusal is recorded
    /// with its reason.
    pub async fn release_lease(
        &self,
        node_id: &str,
        lessee: &str,
        now_ms: i64,
        actor: &str,
    ) -> Result<Released> {
        let released = on_pool!(self, pool => {
            let mut tx = pool.begin_write().await?;
            lock_node!(self, tx, node_id);
            let held: Option<(i64,)> = sqlx::query_as(
                "SELECT min_release_at FROM node_leases
                 WHERE node_id=$1 AND lessee=$2 AND released_at=0",
            )
            .bind(node_id)
            .bind(lessee)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((min_release_at,)) = held else {
                tx.rollback().await?;
                return Ok(Released::NotLeased);
            };
            let (slots,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM node_slots WHERE node_id=$1 AND lessee=$2",
            )
            .bind(node_id)
            .bind(lessee)
            .fetch_one(&mut *tx)
            .await?;
            let (snapshots,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM snapshots WHERE node_id=$1 AND lessee=$2",
            )
            .bind(node_id)
            .bind(lessee)
            .fetch_one(&mut *tx)
            .await?;
            let (volumes,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM volumes WHERE node_id=$1 AND lessee=$2",
            )
            .bind(node_id)
            .bind(lessee)
            .fetch_one(&mut *tx)
            .await?;
            let refusal = if now_ms < min_release_at {
                Some(format!(
                    "the lease runs until at least {}",
                    rfc3339(min_release_at)
                ))
            } else if slots > 0 {
                Some(format!(
                    "{slots} sandbox(es) or build(s) of the lessee are still on the node"
                ))
            } else if snapshots > 0 {
                Some(format!(
                    "{snapshots} snapshot(s) of the lessee's sandboxes are still on the node"
                ))
            } else if volumes > 0 {
                Some(format!("{volumes} volume(s) of the lessee are still on the node"))
            } else {
                None
            };
            let (kind, reason) = match &refusal {
                Some(reason) => (RELEASE_REFUSED, reason.as_str()),
                None => (RELEASED, ""),
            };
            if refusal.is_none() {
                sqlx::query(
                    "UPDATE node_leases SET released_at=$3
                     WHERE node_id=$1 AND lessee=$2 AND released_at=0",
                )
                .bind(node_id)
                .bind(lessee)
                .bind(now_ms)
                .execute(&mut *tx)
                .await?;
            }
            sqlx::query(
                "INSERT INTO lease_events (at, node_id, lessee, kind, reason, actor)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(now_ms)
            .bind(node_id)
            .bind(lessee)
            .bind(kind)
            .bind(reason)
            .bind(actor)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            match refusal {
                Some(reason) => Released::Refused(reason),
                None => Released::Released,
            }
        });
        Ok(released)
    }

    /// Every lease that holds.
    pub async fn active_leases(&self) -> Result<Vec<LeaseRow>> {
        let rows: Vec<LeaseRaw> = on_pool!(self, pool => sqlx::query_as(
            "SELECT node_id, lessee, started_at, min_release_at, released_at
             FROM node_leases WHERE released_at=0 ORDER BY node_id",
        )
        .fetch_all(pool)
        .await)?;
        Ok(rows.into_iter().map(lease_row).collect())
    }

    pub async fn list_lease_events(&self, filter: &LeaseEventFilter) -> Result<Vec<LeaseEventRow>> {
        let limit = match filter.limit {
            0 => 1000,
            limit => i64::from(limit.min(10_000)),
        };
        let rows: Vec<(i64, i64, String, String, String, String, String)> = on_pool!(self, pool => sqlx::query_as(
                "SELECT id, at, node_id, lessee, kind, reason, actor FROM lease_events
                 WHERE ($1 = '' OR node_id = $1) AND ($2 = '' OR lessee = $2)
                   AND ($3 = 0 OR at >= $3) AND ($4 = 0 OR at < $4)
                 ORDER BY id DESC LIMIT $5",
            )
            .bind(&filter.node_id)
            .bind(&filter.lessee)
            .bind(filter.from_ms)
            .bind(filter.to_ms)
            .bind(limit)
            .fetch_all(pool)
            .await)?;
        Ok(rows
            .into_iter()
            .map(|r| LeaseEventRow {
                id: r.0,
                at_ms: r.1,
                node_id: r.2,
                lessee: r.3,
                kind: r.4,
                reason: r.5,
                actor: r.6,
            })
            .collect())
    }

    /// Takes a slot on a node for `claim.holder`, if the node's lease and
    /// caps allow it, checked and taken in one transaction. A holder that has
    /// the slot already keeps it.
    pub async fn claim_slot(&self, claim: &SlotClaim, rules: &NodeRules) -> Result<Claimed> {
        self.place_on_node(claim, rules, None).await
    }

    /// [`claim_slot`](Self::claim_slot), taking with the slot, in the same
    /// transaction, the capacity `placing` asks for and the placement row
    /// written ahead of asking the node to build it. Nothing is taken unless
    /// all of it is.
    pub async fn place_on_node(
        &self,
        claim: &SlotClaim,
        rules: &NodeRules,
        placing: Option<&Placing>,
    ) -> Result<Claimed> {
        let claimed = on_pool!(self, pool => {
            let mut tx = pool.begin_write().await?;
            lock_node!(self, tx, &claim.node_id);
            if let Some((cpu_millis, mem_mib)) = placing.and_then(|placing| placing.capacity) {
                let reserved = sqlx::query(
                    "UPDATE nodes SET reserved_cpu_millis = reserved_cpu_millis + $2,
                                      reserved_mem_mib = reserved_mem_mib + $3
                     WHERE id=$1
                       AND (cpu_capacity_millis = 0
                            OR committed_cpu_millis + reserved_cpu_millis + $2
                               <= cpu_capacity_millis)
                       AND (is_reported = 0 OR free_mem_mib - reserved_mem_mib >= $3)",
                )
                .bind(&claim.node_id)
                .bind(cpu_millis as i64)
                .bind(mem_mib as i64)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if reserved == 0 {
                    tx.rollback().await?;
                    return Ok(Claimed::NoRoom);
                }
            }
            let (holder, has): (Option<String>, i64) = sqlx::query_as(
                "SELECT (SELECT lessee FROM node_leases WHERE node_id=$1 AND released_at=0),
                        (SELECT COUNT(*) FROM node_slots WHERE holder=$2 AND node_id=$1)",
            )
            .bind(&claim.node_id)
            .bind(&claim.holder)
            .fetch_one(&mut *tx)
            .await?;
            let is_allowed = match &holder {
                Some(lessee) => *lessee == claim.lessee,
                None => claim.lessee.is_empty() && !rules.is_lease_required,
            };
            if !is_allowed {
                tx.rollback().await?;
                return Ok(Claimed::NotLeased(holder));
            }
            if has == 0 {
                // A sandbox no node holds, its own written off, takes its
                // slot here with it. A row written ahead is for a sandbox
                // with none.
                if placing.is_none() {
                    sqlx::query(
                        "DELETE FROM node_slots WHERE holder=$1 AND node_id<>$2
                           AND EXISTS (SELECT 1 FROM placements WHERE id=$1 AND node_id='')",
                    )
                    .bind(&claim.holder)
                    .bind(&claim.node_id)
                    .execute(&mut *tx)
                    .await?;
                }
                if !rules.caps.is_empty() {
                    let counts: Vec<(String, i64)> = sqlx::query_as(
                        "SELECT class, COUNT(*) FROM node_slots WHERE node_id=$1 GROUP BY class",
                    )
                    .bind(&claim.node_id)
                    .fetch_all(&mut *tx)
                    .await?;
                    if let Some(full) = full(&counts, rules, &claim.class) {
                        tx.rollback().await?;
                        return Ok(full);
                    }
                }
                sqlx::query(
                    "INSERT INTO node_slots (holder, node_id, class, lessee, at_ms)
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(&claim.holder)
                .bind(&claim.node_id)
                .bind(&claim.class)
                .bind(&claim.lessee)
                .bind(claim.at_ms)
                .execute(&mut *tx)
                .await?;
            }
            if let Some(row) = placing.and_then(|placing| placing.ahead.as_ref()) {
                let inserted = sqlx::query(
                    "INSERT INTO placements
                       (id, node_id, record, version, generation, pending_since_ms, missed,
                        report_hash, usage_at_ms)
                     VALUES ($1, $2, $3, 1, $4, $5, 0, 0, 0)
                     ON CONFLICT (id) DO NOTHING",
                )
                .bind(&row.id)
                .bind(&claim.node_id)
                .bind(&row.record)
                .bind(row.generation)
                .bind(row.pending_since_ms)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if inserted == 0 {
                    tx.rollback().await?;
                    return Ok(Claimed::Exists);
                }
            }
            tx.commit().await?;
            Claimed::Taken
        });
        Ok(claimed)
    }

    /// Records a placement waiting for a slot, replacing any the sandbox had.
    pub async fn put_pending(&self, row: &PendingPlacementRow) -> Result<()> {
        on_pool!(self, pool => sqlx::query(
            "INSERT INTO pending_placements (sandbox_id, lessee, source, node_id, node_labels,
                is_cpuset_dropped, reason, requested_at, attempted_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (sandbox_id) DO UPDATE SET lessee=excluded.lessee,
                source=excluded.source, node_id=excluded.node_id,
                node_labels=excluded.node_labels, is_cpuset_dropped=excluded.is_cpuset_dropped,
                reason=excluded.reason, requested_at=excluded.requested_at,
                attempted_at=excluded.attempted_at",
        )
        .bind(&row.sandbox_id)
        .bind(&row.lessee)
        .bind(&row.source)
        .bind(&row.node_id)
        .bind(&row.node_labels)
        .bind(i64::from(row.is_cpuset_dropped))
        .bind(&row.reason)
        .bind(row.requested_at_ms)
        .bind(row.attempted_at_ms)
        .execute(pool)
        .await
        .map(drop))?;
        Ok(())
    }

    /// Notes another attempt at a pending placement and why it still waits,
    /// unless it was cancelled meanwhile.
    pub async fn touch_pending(&self, sandbox_id: &str, reason: &str, at_ms: i64) -> Result<()> {
        on_pool!(self, pool => sqlx::query(
            "UPDATE pending_placements SET reason=$2, attempted_at=$3 WHERE sandbox_id=$1",
        )
        .bind(sandbox_id)
        .bind(reason)
        .bind(at_ms)
        .execute(pool)
        .await
        .map(drop))?;
        Ok(())
    }

    /// Drops a pending placement, returning it if there was one.
    pub async fn remove_pending(&self, sandbox_id: &str) -> Result<Option<PendingPlacementRow>> {
        let row: Option<PendingRaw> = on_pool!(self, pool => sqlx::query_as(
            "DELETE FROM pending_placements WHERE sandbox_id=$1
             RETURNING sandbox_id, lessee, source, node_id, node_labels, is_cpuset_dropped,
                reason, requested_at, attempted_at",
        )
        .bind(sandbox_id)
        .fetch_optional(pool)
        .await)?;
        Ok(row.map(pending_row))
    }

    /// Every pending placement, oldest first.
    pub async fn list_pending(&self) -> Result<Vec<PendingPlacementRow>> {
        let rows: Vec<PendingRaw> = on_pool!(self, pool => sqlx::query_as(
            "SELECT sandbox_id, lessee, source, node_id, node_labels, is_cpuset_dropped, reason,
                requested_at, attempted_at
             FROM pending_placements ORDER BY requested_at, sandbox_id",
        )
        .fetch_all(pool)
        .await)?;
        Ok(rows.into_iter().map(pending_row).collect())
    }

    /// What frees or adds room: the slots taken and the leases held. A change
    /// in either is what a pending placement waits for.
    pub async fn room_fingerprint(&self) -> Result<(i64, i64)> {
        Ok(on_pool!(self, pool => sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM node_slots),
                    (SELECT COUNT(*) FROM node_leases WHERE released_at=0)",
        )
        .fetch_one(pool)
        .await)?)
    }

    /// Frees `holder`'s slot on `node_id`.
    pub async fn release_slot(&self, holder: &str, node_id: &str) -> Result<()> {
        on_pool!(self, pool => sqlx::query("DELETE FROM node_slots WHERE holder=$1 AND node_id=$2")
            .bind(holder)
            .bind(node_id)
            .execute(pool)
            .await
            .map(drop))?;
        Ok(())
    }

    /// Frees every slot `holder` has, on any node.
    pub async fn release_slots(&self, holder: &str) -> Result<()> {
        on_pool!(self, pool => sqlx::query("DELETE FROM node_slots WHERE holder=$1")
            .bind(holder)
            .execute(pool)
            .await
            .map(drop))?;
        Ok(())
    }

    /// Every slot in use, on one node or on all of them.
    pub async fn list_slots(&self, node_id: Option<&str>) -> Result<Vec<SlotRow>> {
        let rows: Vec<(String, String, String, String, i64)> = on_pool!(self, pool => sqlx::query_as(
                "SELECT holder, node_id, class, lessee, at_ms FROM node_slots
                 WHERE ($1 = '' OR node_id = $1) ORDER BY node_id, holder",
            )
            .bind(node_id.unwrap_or_default())
            .fetch_all(pool)
            .await)?;
        Ok(rows
            .into_iter()
            .map(|r| SlotRow {
                holder: r.0,
                node_id: r.1,
                class: r.2,
                lessee: r.3,
                at_ms: r.4,
            })
            .collect())
    }

    /// Records the lessee of the sandbox a snapshot is of, with the row
    /// written ahead of asking `node_id` to take it. False when one exists.
    pub async fn insert_snapshot_of(
        &self,
        id: &str,
        node_id: &str,
        lessee: &str,
        at_ms: i64,
    ) -> Result<bool> {
        let done = on_pool!(self, pool => sqlx::query(
            "INSERT INTO snapshots (id, node_id, lessee, at_ms) VALUES ($1, $2, $3, $4)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(id)
        .bind(node_id)
        .bind(lessee)
        .bind(at_ms)
        .execute(pool)
        .await
        .map(|done| done.rows_affected()))?;
        Ok(done == 1)
    }

    /// Records a volume's lessee with the row written ahead of asking
    /// `node_id` to make it. False when one exists.
    pub async fn insert_volume_of(
        &self,
        name: &str,
        node_id: &str,
        lessee: &str,
        at_ms: i64,
    ) -> Result<bool> {
        let done = on_pool!(self, pool => sqlx::query(
            "INSERT INTO volumes (name, node_id, lessee, at_ms) VALUES ($1, $2, $3, $4)
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(name)
        .bind(node_id)
        .bind(lessee)
        .bind(at_ms)
        .execute(pool)
        .await
        .map(|done| done.rows_affected()))?;
        Ok(done == 1)
    }

    /// Each recorded snapshot's lessee, by id.
    pub async fn snapshot_lessees(&self) -> Result<std::collections::HashMap<String, String>> {
        let rows: Vec<(String, String)> = on_pool!(self, pool => sqlx::query_as(
            "SELECT id, lessee FROM snapshots",
        )
        .fetch_all(pool)
        .await)?;
        Ok(rows.into_iter().collect())
    }

    /// Each recorded volume's lessee, by name.
    pub async fn volume_lessees(&self) -> Result<std::collections::HashMap<String, String>> {
        let rows: Vec<(String, String)> = on_pool!(self, pool => sqlx::query_as(
            "SELECT name, lessee FROM volumes",
        )
        .fetch_all(pool)
        .await)?;
        Ok(rows.into_iter().collect())
    }

    /// The node and lessee a snapshot's row records, `None` without a row.
    pub async fn snapshot_holding(&self, id: &str) -> Result<Option<(String, String)>> {
        Ok(on_pool!(self, pool => sqlx::query_as(
            "SELECT node_id, lessee FROM snapshots WHERE id=$1",
        )
        .bind(id)
        .fetch_optional(pool)
        .await)?)
    }
}

/// The cap `class` would pass with one more slot, if any.
fn full(counts: &[(String, i64)], rules: &NodeRules, class: &str) -> Option<Claimed> {
    let count = |of: &str| -> u32 {
        let recorded: i64 = counts
            .iter()
            .filter(|(held, _)| of.is_empty() || held == of)
            .map(|(_, n)| *n)
            .sum();
        let unrecorded: u32 = rules
            .unrecorded
            .iter()
            .filter(|(held, _)| of.is_empty() || held == of)
            .map(|(_, n)| *n)
            .sum();
        recorded as u32 + unrecorded
    };
    rules
        .caps
        .iter()
        .filter(|(capped, _)| capped.is_empty() || capped == class)
        .find_map(|(capped, max)| {
            let used = count(capped);
            (used >= *max).then(|| Claimed::Full {
                class: capped.clone(),
                used,
                max: *max,
            })
        })
}

fn rfc3339(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(holder: &str, node: &str, class: &str, lessee: &str) -> SlotClaim {
        SlotClaim {
            holder: holder.into(),
            node_id: node.into(),
            class: class.into(),
            lessee: lessee.into(),
            at_ms: 1,
        }
    }

    fn capped(caps: &[(&str, u32)]) -> NodeRules {
        NodeRules {
            caps: caps.iter().map(|(c, n)| (c.to_string(), *n)).collect(),
            ..Default::default()
        }
    }

    async fn node_with_room(store: &Store, id: &str, cpu_millis: u64, mem_mib: u64) {
        let node = crate::NodeRow {
            id: id.into(),
            info: vec![1],
            status: vec![1],
            cpu_capacity_millis: cpu_millis,
            ..Default::default()
        };
        store
            .register_node(&node, None, 4096)
            .await
            .unwrap()
            .unwrap();
        let beat = crate::NodeReport {
            node: crate::NodeRow {
                free_mem_mib: mem_mib,
                ..node
            },
            seq: 1,
            ..Default::default()
        };
        store
            .reconcile_node(&beat, |_| None, |_, _| None)
            .await
            .unwrap();
    }

    fn placing(id: &str) -> Placing {
        Placing {
            capacity: Some((1000, 512)),
            ahead: Some(crate::PlacementRow {
                id: id.into(),
                record: vec![1],
                generation: 1,
                pending_since_ms: 1,
                ..Default::default()
            }),
        }
    }

    async fn reserved(store: &Store, node: &str) -> (i64, i64) {
        let row = store
            .list_nodes()
            .await
            .unwrap()
            .into_iter()
            .find(|row| row.id == node)
            .unwrap();
        (row.reserved_cpu_millis, row.reserved_mem_mib)
    }

    #[tokio::test]
    async fn a_placement_takes_its_slot_capacity_and_row_or_nothing() {
        let store = Store::open_in_memory().await.unwrap();
        node_with_room(&store, "n", 2000, 4096).await;
        let rules = capped(&[("", 2)]);
        let place = |holder: &'static str| {
            let store = &store;
            let rules = &rules;
            async move {
                store
                    .place_on_node(&claim(holder, "n", "fc", ""), rules, Some(&placing(holder)))
                    .await
                    .unwrap()
            }
        };
        assert_eq!(place("a").await, Claimed::Taken);
        let row = store.get_placement("a").await.unwrap().unwrap();
        assert_eq!((row.node_id.as_str(), row.pending_since_ms), ("n", 1));
        assert_eq!(reserved(&store, "n").await, (1000, 512));

        // The row exists: neither the slot nor the capacity is taken.
        let again = Placing {
            ahead: Some(crate::PlacementRow {
                id: "a".into(),
                ..Default::default()
            }),
            ..placing("a")
        };
        assert_eq!(
            store
                .place_on_node(&claim("b", "n", "fc", ""), &rules, Some(&again))
                .await
                .unwrap(),
            Claimed::Exists
        );
        assert_eq!(store.list_slots(Some("n")).await.unwrap().len(), 1);
        assert_eq!(reserved(&store, "n").await, (1000, 512));

        assert_eq!(place("b").await, Claimed::Taken);
        // The cap is reached and the cpu is spent: refused for room first,
        // and nothing is left behind.
        assert_eq!(place("c").await, Claimed::NoRoom);
        assert!(store.get_placement("c").await.unwrap().is_none());
        store.release_capacity("n", 1000, 512).await.unwrap();
        assert_eq!(
            place("c").await,
            Claimed::Full {
                class: String::new(),
                used: 2,
                max: 2
            }
        );
        assert!(store.get_placement("c").await.unwrap().is_none());
        assert_eq!(reserved(&store, "n").await, (1000, 512));
        assert_eq!(store.list_slots(Some("n")).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_leased_node_takes_only_its_lessee() {
        let store = Store::open_in_memory().await.unwrap();
        let rules = NodeRules::default();
        assert_eq!(
            store
                .grant_lease("mac", "acme", 10, 100, "op")
                .await
                .unwrap(),
            Granted::Granted
        );
        assert_eq!(
            store
                .grant_lease("mac", "other", 10, 100, "op")
                .await
                .unwrap(),
            Granted::Leased("acme".into())
        );
        assert_eq!(
            store
                .claim_slot(&claim("a", "mac", "vz", ""), &rules)
                .await
                .unwrap(),
            Claimed::NotLeased(Some("acme".into()))
        );
        assert_eq!(
            store
                .claim_slot(&claim("a", "mac", "vz", "other"), &rules)
                .await
                .unwrap(),
            Claimed::NotLeased(Some("acme".into()))
        );
        assert_eq!(
            store
                .claim_slot(&claim("a", "mac", "vz", "acme"), &rules)
                .await
                .unwrap(),
            Claimed::Taken
        );
        assert_eq!(
            store
                .claim_slot(&claim("b", "free", "vz", "acme"), &rules)
                .await
                .unwrap(),
            Claimed::NotLeased(None)
        );
        let required = NodeRules {
            is_lease_required: true,
            ..Default::default()
        };
        assert_eq!(
            store
                .claim_slot(&claim("c", "free", "vz", ""), &required)
                .await
                .unwrap(),
            Claimed::NotLeased(None)
        );
        assert_eq!(
            store
                .claim_slot(&claim("c", "free", "fc", ""), &rules)
                .await
                .unwrap(),
            Claimed::Taken
        );
    }

    #[tokio::test]
    async fn a_lease_is_refused_on_an_occupied_node() {
        let store = Store::open_in_memory().await.unwrap();
        store
            .claim_slot(&claim("a", "n1", "fc", ""), &NodeRules::default())
            .await
            .unwrap();
        assert_eq!(
            store.grant_lease("n1", "acme", 1, 1, "").await.unwrap(),
            Granted::Occupied(1)
        );
        store
            .insert_placement(&crate::PlacementRow {
                id: "a".into(),
                node_id: "n1".into(),
                generation: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            store.grant_lease("n1", "acme", 1, 1, "").await.unwrap(),
            Granted::Occupied(1)
        );
        store.remove_placement("a").await.unwrap();
        store
            .insert_snapshot_of("s", "n1", "other", 1)
            .await
            .unwrap();
        assert_eq!(
            store.grant_lease("n1", "acme", 1, 1, "").await.unwrap(),
            Granted::Occupied(1)
        );
    }

    #[tokio::test]
    async fn a_release_waits_for_its_time_its_sandboxes_and_its_snapshots() {
        let store = Store::open_in_memory().await.unwrap();
        store
            .grant_lease("mac", "acme", 10, 100, "op")
            .await
            .unwrap();
        assert_eq!(
            store
                .release_lease("mac", "other", 200, "op")
                .await
                .unwrap(),
            Released::NotLeased
        );
        assert!(matches!(
            store.release_lease("mac", "acme", 50, "op").await.unwrap(),
            Released::Refused(why) if why.contains("1970-01-01T00:00:00Z")
        ));
        store
            .claim_slot(&claim("a", "mac", "vz", "acme"), &NodeRules::default())
            .await
            .unwrap();
        assert!(matches!(
            store.release_lease("mac", "acme", 200, "op").await.unwrap(),
            Released::Refused(why) if why.contains("sandbox")
        ));
        store.release_slot("a", "mac").await.unwrap();
        store
            .insert_snapshot_of("s", "mac", "acme", 1)
            .await
            .unwrap();
        assert!(matches!(
            store.release_lease("mac", "acme", 200, "op").await.unwrap(),
            Released::Refused(why) if why.contains("snapshot")
        ));
        store.remove_snapshot("s").await.unwrap();
        assert_eq!(
            store.release_lease("mac", "acme", 200, "op").await.unwrap(),
            Released::Released
        );
        assert!(store.active_leases().await.unwrap().is_empty());
        let kinds: Vec<_> = store
            .list_lease_events(&LeaseEventFilter::default())
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.kind, e.actor))
            .collect();
        assert_eq!(kinds.len(), 5);
        assert_eq!(kinds[0], (RELEASED.to_string(), "op".to_string()));
        assert_eq!(kinds[4], (GRANTED.to_string(), "op".to_string()));
        assert_eq!(
            store
                .grant_lease("mac", "other", 300, 300, "")
                .await
                .unwrap(),
            Granted::Granted
        );
    }

    #[tokio::test]
    async fn a_lessees_volume_keeps_its_lease_and_blocks_another() {
        let store = Store::open_in_memory().await.unwrap();
        store
            .insert_volume_of("other", "n1", "globex", 1)
            .await
            .unwrap();
        assert_eq!(
            store.grant_lease("n1", "acme", 1, 1, "").await.unwrap(),
            Granted::Occupied(1)
        );
        store.remove_volume("other").await.unwrap();
        store.grant_lease("n1", "acme", 1, 1, "").await.unwrap();
        store
            .insert_volume_of("data", "n1", "acme", 1)
            .await
            .unwrap();
        assert!(matches!(
            store.release_lease("n1", "acme", 2, "").await.unwrap(),
            Released::Refused(why) if why.contains("volume")
        ));
        assert_eq!(store.volume_lessees().await.unwrap()["data"], "acme");
        store.remove_volume("data").await.unwrap();
        assert_eq!(
            store.release_lease("n1", "acme", 2, "").await.unwrap(),
            Released::Released
        );
    }

    /// A sandbox recovered from a written-off node takes its slot with it,
    /// in the transaction that takes the new one; a sandbox still placed
    /// keeps its slot on its node while it moves.
    #[tokio::test]
    async fn a_recovered_sandbox_moves_its_slot_off_its_dead_node() {
        let store = Store::open_in_memory().await.unwrap();
        let rules = NodeRules::default();
        for (id, node) in [("lost", ""), ("moving", "n1")] {
            store
                .insert_placement(&crate::PlacementRow {
                    id: id.into(),
                    node_id: node.into(),
                    generation: 1,
                    ..Default::default()
                })
                .await
                .unwrap();
            store
                .claim_slot(&claim(id, "n1", "fc", ""), &rules)
                .await
                .unwrap();
            store
                .claim_slot(&claim(id, "n2", "fc", ""), &rules)
                .await
                .unwrap();
        }
        let mut held: Vec<_> = store
            .list_slots(None)
            .await
            .unwrap()
            .into_iter()
            .map(|slot| (slot.holder, slot.node_id))
            .collect();
        held.sort();
        assert_eq!(
            held,
            [
                ("lost".to_string(), "n2".to_string()),
                ("moving".to_string(), "n1".to_string()),
                ("moving".to_string(), "n2".to_string()),
            ]
        );
    }

    /// A pending placement is kept until it is placed or cancelled, and a
    /// sandbox's removal cancels it.
    #[tokio::test]
    async fn a_pending_placement_lives_until_placed_or_removed() {
        let store = Store::open_in_memory().await.unwrap();
        let row = PendingPlacementRow {
            sandbox_id: "sbx_a".into(),
            lessee: "acme".into(),
            node_labels: "{}".into(),
            reason: "no slot free".into(),
            requested_at_ms: 1,
            ..Default::default()
        };
        store.put_pending(&row).await.unwrap();
        store.touch_pending("sbx_a", "still full", 5).await.unwrap();
        let listed = store.list_pending().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            (listed[0].reason.as_str(), listed[0].attempted_at_ms),
            ("still full", 5)
        );
        assert!(store.remove_pending("sbx_a").await.unwrap().is_some());
        assert!(store.remove_pending("sbx_a").await.unwrap().is_none());

        store
            .insert_placement(&crate::PlacementRow {
                id: "sbx_a".into(),
                generation: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        store.put_pending(&row).await.unwrap();
        store.remove_placement("sbx_a").await.unwrap();
        assert!(store.list_pending().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn caps_count_per_class_and_in_total() {
        let store = Store::open_in_memory().await.unwrap();
        let rules = capped(&[("vz", 2), ("", 3)]);
        for holder in ["a", "b"] {
            assert_eq!(
                store
                    .claim_slot(&claim(holder, "n", "vz", ""), &rules)
                    .await
                    .unwrap(),
                Claimed::Taken
            );
        }
        assert_eq!(
            store
                .claim_slot(&claim("a", "n", "vz", ""), &rules)
                .await
                .unwrap(),
            Claimed::Taken
        );
        assert_eq!(
            store
                .claim_slot(&claim("c", "n", "vz", ""), &rules)
                .await
                .unwrap(),
            Claimed::Full {
                class: "vz".into(),
                used: 2,
                max: 2
            }
        );
        assert_eq!(
            store
                .claim_slot(&claim("c", "n", "fc", ""), &rules)
                .await
                .unwrap(),
            Claimed::Taken
        );
        assert_eq!(
            store
                .claim_slot(&claim("d", "n", "fc", ""), &rules)
                .await
                .unwrap(),
            Claimed::Full {
                class: "".into(),
                used: 3,
                max: 3
            }
        );
        let warm = NodeRules {
            unrecorded: vec![("fc".into(), 1)],
            ..capped(&[("fc", 2)])
        };
        assert_eq!(
            store
                .claim_slot(&claim("e", "m", "fc", ""), &warm)
                .await
                .unwrap(),
            Claimed::Taken
        );
        assert!(matches!(
            store
                .claim_slot(&claim("f", "m", "fc", ""), &warm)
                .await
                .unwrap(),
            Claimed::Full { used: 2, .. }
        ));
    }

    /// Writers on separate connections racing for the last two slots: two
    /// win, whatever the interleaving.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn racing_claims_never_pass_a_cap() {
        let dir = std::env::temp_dir().join(format!("burrow-slots-{}", std::process::id()));
        let path = dir.join("race.db");
        let _ = std::fs::remove_dir_all(&dir);
        let mut stores = Vec::new();
        for _ in 0..4 {
            stores.push(Store::open(&path).await.unwrap());
        }
        stores[0]
            .grant_lease("mac", "acme", 1, 1, "")
            .await
            .unwrap();
        let rules = capped(&[("vz", 2)]);
        let claims: Vec<_> = (0..16)
            .map(|i| {
                let store = stores[i % stores.len()].clone();
                let rules = rules.clone();
                tokio::spawn(async move {
                    store
                        .claim_slot(&claim(&format!("s{i}"), "mac", "vz", "acme"), &rules)
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut taken = 0;
        for claim in claims {
            if claim.await.unwrap() == Claimed::Taken {
                taken += 1;
            }
        }
        assert_eq!(taken, 2);
        assert_eq!(stores[0].list_slots(Some("mac")).await.unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
