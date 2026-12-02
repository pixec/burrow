-- A start or move refused for want of a slot, kept until the leader places
-- it once a slot frees, or it is cancelled. source is the node the sandbox
-- was on when asked, empty for one no node holds; node_id and node_labels
-- are where it was asked to go.
CREATE TABLE pending_placements (
    sandbox_id        TEXT PRIMARY KEY,
    lessee            TEXT NOT NULL,
    source            TEXT NOT NULL,
    node_id           TEXT NOT NULL,
    node_labels       TEXT NOT NULL,
    is_cpuset_dropped INTEGER NOT NULL,
    reason            TEXT NOT NULL,
    requested_at      INTEGER NOT NULL,
    attempted_at      INTEGER NOT NULL
);
