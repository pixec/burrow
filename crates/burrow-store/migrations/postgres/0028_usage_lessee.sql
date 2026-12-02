-- The lessee a sandbox runs for, carried by its events into the usage
-- ledger, so which sandboxes ran on which node for which lessee, and when,
-- is one query. Empty for a sandbox without one.
ALTER TABLE events ADD COLUMN lessee TEXT NOT NULL DEFAULT '';
ALTER TABLE usage_open ADD COLUMN lessee TEXT NOT NULL DEFAULT '';
ALTER TABLE usage_intervals ADD COLUMN lessee TEXT NOT NULL DEFAULT '';
CREATE INDEX usage_by_lessee ON usage_intervals (lessee, started_at);
