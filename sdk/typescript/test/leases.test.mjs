// Leases, slot caps and the lessee a sandbox runs for.

import assert from "node:assert/strict";
import { test } from "node:test";

import { Sandbox, toSandboxInfo } from "../dist/sandbox.js";
import { TemplateBuilder } from "../dist/template.js";
import { fakeBurrow } from "./helpers.mjs";

/** A transport answering each method from `responses`, keeping the requests. */
function recorded(responses) {
  const requests = {};
  return {
    requests,
    transport: {
      async unary(method, request) {
        requests[method] = request;
        return responses[method];
      },
      retain() {
        return this;
      },
      close() {},
    },
  };
}

const lease = {
  nodeId: "mac-1",
  lessee: "acme",
  startedAtUnixMs: "1000",
  minReleaseAtUnixMs: "86401000",
  slots: [{ class: "vz", used: 1, max: 2 }],
};

test("a lease is granted, listed and released", async () => {
  const { requests, transport } = recorded({
    LeaseNode: lease,
    ListLeases: { leases: [lease] },
    ReleaseNode: {},
  });
  const burrow = fakeBurrow(transport);
  const granted = await burrow.leaseNode("mac-1", "acme", { minDurationSecs: 86_400 });
  assert.equal(requests.LeaseNode.minDurationSecs, 86_400);
  assert.deepEqual(granted.slots, [{ class: "vz", used: 1, max: 2 }]);
  assert.equal(granted.minReleaseAt.getTime(), 86_401_000);

  const [listed] = await burrow.leases({ lessee: "acme" });
  assert.equal(requests.ListLeases.lessee, "acme");
  assert.equal(listed.nodeId, "mac-1");

  await burrow.releaseNode("mac-1", "acme");
  assert.deepEqual(requests.ReleaseNode, { nodeId: "mac-1", lessee: "acme" });
});

test("lease events name their kind and reason", async () => {
  const { transport } = recorded({
    ListLeaseEvents: {
      events: [
        {
          id: "2",
          atUnixMs: "5000",
          nodeId: "mac-1",
          lessee: "acme",
          kind: "LEASE_EVENT_KIND_RELEASE_REFUSED",
          reason: "1 sandbox(es) or build(s) of the lessee are still on the node",
          actor: "ab12",
        },
      ],
    },
  });
  const [event] = await fakeBurrow(transport).leaseEvents({ nodeId: "mac-1" });
  assert.equal(event.kind, "release_refused");
  assert.match(event.reason, /still on the node/);
  assert.equal(event.actor, "ab12");
});

test("a create names its lessee and how long to wait for a slot", () => {
  const request = Sandbox.createRequest({ template: "macos", lessee: "acme", waitForSlotSecs: 300 });
  assert.equal(request.lessee, "acme");
  assert.equal(request.waitForSlotSecs, 300);
  assert.equal(toSandboxInfo({ id: "s", lessee: "acme" }).lessee, "acme");
  assert.equal(toSandboxInfo({ id: "s" }).lessee, "");
});

test("a build names its lessee", () => {
  const request = new TemplateBuilder().fromTemplate("macos").toRequest("macos-dev", { lessee: "acme" });
  assert.equal(request.lessee, "acme");
});

test("a listing and the usage ledger filter by lessee", async () => {
  const { requests, transport } = recorded({
    ListSandboxes: { sandboxes: [{ id: "sbx_1", lessee: "acme" }] },
    QueryUsage: { intervals: [{ sandboxId: "sbx_1", nodeId: "mac-1", lessee: "acme" }] },
  });
  const burrow = fakeBurrow(transport);
  burrow.sandboxes.transport = transport;
  const [listed] = await burrow.sandboxes.list({ lessee: "acme" }).toArray();
  assert.equal(requests.ListSandboxes.lessee, "acme");
  assert.equal(listed.info.lessee, "acme");

  const report = await burrow.usage({ lessee: "acme" });
  assert.equal(requests.QueryUsage.lessee, "acme");
  assert.equal(report.intervals[0].lessee, "acme");
  await burrow.usage({ groupBy: "lessee" });
  assert.equal(requests.QueryUsage.groupBy, "USAGE_GROUP_LESSEE");
});

test("a node reports its lease rule and caps", async () => {
  const { transport } = recorded({
    ListNodes: {
      nodes: [{ info: { id: "mac-1", isLeaseRequired: true, maxSandboxesByHypervisor: { vz: 2 } } }],
    },
  });
  const [node] = await fakeBurrow(transport).nodes();
  assert.equal(node.leaseRequired, true);
  assert.equal(node.maxSandboxes, 0);
  assert.deepEqual(node.maxSandboxesByHypervisor, { vz: 2 });
});

test("a volume names its lessee", async () => {
  const { requests, transport } = recorded({ CreateVolume: { name: "data", nodeId: "n1", lessee: "acme" } });
  const burrow = fakeBurrow(transport);
  burrow.volumes.transport = transport;
  const volume = await burrow.volumes.create("data", { lessee: "acme" });
  assert.equal(requests.CreateVolume.lessee, "acme");
  assert.equal(volume.lessee, "acme");
});

test("a snapshot names its lessee", async () => {
  const { requests, transport } = recorded({ ListSnapshots: { snapshots: [{ id: "snap_1", lessee: "acme" }] } });
  const burrow = fakeBurrow(transport);
  burrow.snapshots.transport = transport;
  const [snapshot] = await burrow.snapshots.list({ lessee: "acme" });
  assert.equal(requests.ListSnapshots.lessee, "acme");
  assert.equal(snapshot.lessee, "acme");
});

test("a sandbox waiting for a slot says so", () => {
  const info = toSandboxInfo({ id: "s", isPlacementPending: true, stateReason: "waiting for a slot to move" });
  assert.equal(info.placementPending, true);
  assert.match(info.stateReason, /waiting for a slot/);
});
