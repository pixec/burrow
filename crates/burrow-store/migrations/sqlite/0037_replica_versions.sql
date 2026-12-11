-- The release each orchestrator replica runs, and whether it leads, for the
-- cluster's status and the check before an upgrade.
ALTER TABLE replicas ADD COLUMN version TEXT NOT NULL DEFAULT '';
ALTER TABLE replicas ADD COLUMN is_leader INTEGER NOT NULL DEFAULT 0;
-- Rows from replicas that stopped before this release carry no version; a
-- replica still running writes its row again within seconds.
DELETE FROM replicas;
