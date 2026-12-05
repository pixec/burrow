-- Which node's prefix in the object store holds the latest stored state of
-- each sandbox, snapshot and volume, with what a snapshot or volume was as
-- uploaded. No row means the state, if any, is in the layout before node
-- prefixes.
CREATE TABLE stored_on (
    kind    TEXT NOT NULL,
    id      TEXT NOT NULL,
    node_id TEXT NOT NULL,
    record  BYTEA NOT NULL,
    PRIMARY KEY (kind, id)
);
