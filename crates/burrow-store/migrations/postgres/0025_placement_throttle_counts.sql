-- Times each sandbox's bandwidth limits held its traffic back, written
-- with the other usage totals a heartbeat reports.
ALTER TABLE placements ADD COLUMN egress_throttled BIGINT NOT NULL DEFAULT 0;
ALTER TABLE placements ADD COLUMN ingress_throttled BIGINT NOT NULL DEFAULT 0;
