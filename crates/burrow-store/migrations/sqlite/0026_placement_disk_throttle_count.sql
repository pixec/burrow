-- Times each sandbox's disk limits held its drives' requests back,
-- written with the other usage totals a heartbeat reports.
ALTER TABLE placements ADD COLUMN disk_throttled INTEGER NOT NULL DEFAULT 0;
