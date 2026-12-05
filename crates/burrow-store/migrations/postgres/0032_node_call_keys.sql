-- The key the orchestrator signs its calls to each node with, derived from
-- the node's credential and sealed under the cluster data key. Null for a
-- credential issued before this column until its node next presents it.
ALTER TABLE node_credentials ADD COLUMN call_key BYTEA;
