// Display tokens, as they are asked for and handed back.

import assert from "node:assert/strict";
import { test } from "node:test";

import { fakeSandbox } from "./helpers.mjs";

test("a display token names its one op and comes back with its endpoint", async () => {
  const calls = [];
  const transport = {
    async unary(method, request, timeoutMs) {
      calls.push({ method, request, timeoutMs });
      return {
        endpoint: "https://node-a:7073",
        token: "t",
        nodeId: "node_a",
        sandboxId: "sbx_test",
        expiresAtUnixMs: "1800000000000",
      };
    },
  };
  const sandbox = fakeSandbox(transport);
  const grant = await sandbox.displayAccess();
  assert.equal(calls[0].method, "IssueAccess");
  assert.deepEqual(calls[0].request, { sandboxId: "sbx_test", ops: ["display:control"], ttlSecs: 0 });
  assert.equal(grant.endpoint, "https://node-a:7073");
  assert.equal(grant.token, "t");
  assert.equal(grant.viewOnly, false);
  assert.equal(grant.expiresAt.getTime(), 1_800_000_000_000);

  const view = await sandbox.displayAccess({ viewOnly: true, ttlSecs: 60 });
  assert.deepEqual(calls[1].request.ops, ["display:view"]);
  assert.equal(calls[1].request.ttlSecs, 60);
  assert.equal(view.viewOnly, true);
});
