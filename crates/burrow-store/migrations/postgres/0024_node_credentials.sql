-- Each node's own credential, issued when it joins with the fleet's join
-- token. Only digests are kept. `pending` is a replacement the node has been
-- sent and has not used yet; the current one is good until it does.
CREATE TABLE node_credentials (
    node_id      TEXT PRIMARY KEY,
    digest       BYTEA NOT NULL,
    pending      BYTEA,
    issued_at_ms BIGINT NOT NULL
);
-- What a sandbox's memory may still be sealed under besides its own key: the
-- snapshot it was created from, the sandbox it was forked from, and theirs.
CREATE TABLE key_lineage (
    sandbox_id TEXT NOT NULL,
    kind       TEXT NOT NULL,
    id         TEXT NOT NULL,
    PRIMARY KEY (sandbox_id, kind, id)
);
-- The node a snapshot was taken on, and the node holding a volume or taking
-- it up. Empty for rows written before these columns.
ALTER TABLE snapshots ADD COLUMN node_id TEXT NOT NULL DEFAULT '';
ALTER TABLE volumes ADD COLUMN node_id TEXT NOT NULL DEFAULT '';
