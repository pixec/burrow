-- Which node's prefix in the object store holds the latest stored state of
-- each sandbox, snapshot and volume, with what a snapshot or volume was as
-- uploaded. No row, or an empty node, means the state, if any, is in the
-- layout before node prefixes. claim_nodes lists, space-separated, the
-- nodes a sandbox was handed to for an adopt since its state was last
-- recorded: any may have resumed it, so their manifests outrank the stored
-- state.
CREATE TABLE stored_on (
    kind       TEXT NOT NULL,
    id         TEXT NOT NULL,
    node_id    TEXT NOT NULL,
    record     BYTEA NOT NULL,
    claim_nodes TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (kind, id)
);
