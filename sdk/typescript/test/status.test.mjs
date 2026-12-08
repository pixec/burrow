// Node readiness, the cluster's status and the check before an upgrade.

import assert from "node:assert/strict";
import { test } from "node:test";

import { fakeBurrow } from "./helpers.mjs";

function answering(responses) {
  return {
    async unary(method) {
      return responses[method];
    },
    retain() {
      return this;
    },
    close() {},
  };
}

test("a node reports its readiness and version", async () => {
  const burrow = fakeBurrow(
    answering({
      ListNodes: {
        nodes: [
          {
            info: { id: "n1", version: "0.4.0" },
            status: { readiness: [{ name: "recovery", reason: "12 sandboxes left" }] },
            isHealthy: true,
          },
        ],
      },
    }),
  );
  const [node] = await burrow.nodes();
  assert.equal(node.ready, false);
  assert.deepEqual(node.notReadyReasons, ["recovery: 12 sandboxes left"]);
  assert.equal(node.version, "0.4.0");
});

test("the cluster status and the upgrade check carry migrations and blockers", async () => {
  const burrow = fakeBurrow(
    answering({
      GetClusterStatus: {
        version: "0.4.0",
        nodes: [
          {
            id: "n1",
            version: "0.4.0",
            isHealthy: true,
            isReady: true,
            migrations: [
              {
                name: "reseal-0.3-snapshots",
                scope: "node",
                remaining: "2",
                detail: "2 snapshots left to reseal",
              },
            ],
          },
        ],
        replicas: [{ id: "r1", version: "0.4.0", isLeader: true, isSelf: true }],
      },
      UpgradeCheck: {
        version: "0.4.0",
        blockers: [
          { subject: "node-3", problem: "2 snapshots left to reseal", action: "keep it running" },
        ],
      },
    }),
  );
  const status = await burrow.clusterStatus();
  assert.equal(status.nodes[0].migrations[0].remaining, 2);
  assert.equal(status.nodes[0].migrations[0].done, false);
  assert.equal(status.replicas[0].leader, true);
  assert.equal(status.migrated, false);
  const check = await burrow.upgradeCheck();
  assert.equal(check.ready, false);
  assert.equal(check.blockers[0].subject, "node-3");
});
