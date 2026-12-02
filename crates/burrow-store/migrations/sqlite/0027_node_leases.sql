-- A node leased to one lessee. Only lessee sandboxes are placed on a leased
-- node, and a lessee's sandboxes go nowhere else. released_at is 0 while the
-- lease holds; a node has at most one such lease.
CREATE TABLE node_leases (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id        TEXT NOT NULL,
    lessee         TEXT NOT NULL,
    started_at     INTEGER NOT NULL,
    min_release_at INTEGER NOT NULL,
    released_at    INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX node_leases_held ON node_leases (node_id) WHERE released_at = 0;
CREATE INDEX node_leases_lessee ON node_leases (lessee);
-- Leases granted and released, and releases refused with the reason. actor
-- is a digest of the operator token that asked, empty without one.
CREATE TABLE lease_events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    lessee  TEXT NOT NULL,
    kind    TEXT NOT NULL,
    reason  TEXT NOT NULL DEFAULT '',
    actor   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX lease_events_by_time ON lease_events (at);
-- A slot each thing placed on a node holds there: a sandbox in any state, a
-- move's target from the moment the move starts, a build. class is the
-- hypervisor it runs under. A row is taken in the transaction that checks
-- the node's lease and caps, and freed once its holder has left the node.
CREATE TABLE node_slots (
    holder  TEXT NOT NULL,
    node_id TEXT NOT NULL,
    class   TEXT NOT NULL,
    lessee  TEXT NOT NULL,
    at_ms   INTEGER NOT NULL,
    PRIMARY KEY (holder, node_id)
);
CREATE INDEX node_slots_by_node ON node_slots (node_id);
-- The lessee of the sandbox a snapshot was taken of, empty for none. A
-- lessee's snapshots keep its lease on their node.
ALTER TABLE snapshots ADD COLUMN lessee TEXT NOT NULL DEFAULT '';
