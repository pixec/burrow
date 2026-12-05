-- Each pool's CPU baseline, pinned when the pool is first seen: the CPU
-- every new guest on the pool's nodes is shown. A pool is the nodes of one
-- CPU vendor with one value of the pool label, `label=value`, or all of the
-- vendor's nodes, ''. `cpu` is the encoded CpuFingerprint.
CREATE TABLE cpu_baselines (
    vendor        TEXT NOT NULL,
    pool          TEXT NOT NULL,
    cpu           BLOB NOT NULL,
    pinned_at_ms  INTEGER NOT NULL,
    PRIMARY KEY (vendor, pool)
);
