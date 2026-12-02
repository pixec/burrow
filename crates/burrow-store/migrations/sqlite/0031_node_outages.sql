-- Each stretch a node spent written off: from its last heartbeat before the
-- write-off until it registered again, open while it has not. The ledger
-- bills no time inside one.
CREATE TABLE node_outages (
    node_id   TEXT NOT NULL,
    from_ms   INTEGER NOT NULL,
    to_ms     INTEGER,
    PRIMARY KEY (node_id, from_ms)
);
