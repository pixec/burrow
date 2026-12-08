-- Temporary, for 0.4; the next release drops it. The snapshots that exist
-- as the store moves to 0.4, all taken by 0.3, which kept a lone captured
-- memory layer sealed under its source sandbox's key. Each node re-seals
-- those it holds under their own keys and marks them here.
CREATE TABLE snapshots_from_0_3 (
    id          TEXT PRIMARY KEY,
    is_resealed INTEGER NOT NULL DEFAULT 0
);
INSERT INTO snapshots_from_0_3 (id) SELECT id FROM snapshots;
