// A membership change sends the whole set, in the forms create takes.

import assert from "node:assert/strict";
import { test } from "node:test";

import { fakeSandbox } from "./helpers.mjs";

test("updateNetworks sends the whole set and reads it back", async () => {
  const sent = [];
  const transport = {
    async unary(method, request) {
      sent.push({ method, request });
      return {
        id: "sbx_test",
        state: "SANDBOX_STATE_RUNNING",
        policy: { networks: request.networks },
      };
    },
  };
  const sandbox = fakeSandbox(transport);
  const info = await sandbox.updateNetworks(
    ["ops", { network: "team", ingressPorts: [8080], allowEgress: false }],
    { alias: "web" },
  );
  assert.equal(sent[0].method, "UpdateNetworks");
  assert.equal(sent[0].request.sandboxId, "sbx_test");
  assert.deepEqual(sent[0].request.networks, [
    { network: "ops", ingressPorts: [], isEgressAllowed: true, isIngressAllowed: true, alias: "web" },
    { network: "team", ingressPorts: [8080], isEgressAllowed: false, isIngressAllowed: true, alias: "web" },
  ]);
  assert.deepEqual(
    info.policy.networks.map((m) => [m.network, m.ingressPorts, m.allowEgress]),
    [
      ["ops", [], true],
      ["team", [8080], false],
    ],
  );

  await sandbox.updateNetworks([]);
  assert.deepEqual(sent[1].request.networks, []);
});
