-- The release each orchestrator replica runs, and whether it leads, for the
-- cluster's status and the check before an upgrade.
ALTER TABLE replicas ADD COLUMN version TEXT NOT NULL DEFAULT '';
ALTER TABLE replicas ADD COLUMN is_leader INTEGER NOT NULL DEFAULT 0;
