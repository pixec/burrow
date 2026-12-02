-- The lessee a volume belongs to, empty for none. A lessee's volumes keep
-- its lease on their node, and only its sandboxes mount them.
ALTER TABLE volumes ADD COLUMN lessee TEXT NOT NULL DEFAULT '';
