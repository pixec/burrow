-- Times each sandbox's bandwidth limits held its traffic back, written
-- with the other usage totals a heartbeat reports.
ALTER TABLE placements ADD COLUMN egress_throttled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE placements ADD COLUMN ingress_throttled INTEGER NOT NULL DEFAULT 0;
