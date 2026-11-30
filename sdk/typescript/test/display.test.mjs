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

/** A sandbox whose node answers display calls, noting each token's ops. */
function onNode(responses) {
  const calls = [];
  const transport = {
    direct(sandboxId, ops) {
      return {
        async unary(method, request, timeoutMs) {
          calls.push({ method, request, ops, timeoutMs });
          return responses[method];
        },
      };
    },
  };
  return { sandbox: fakeSandbox(transport), calls };
}

test("screenshots and settling go to the node on a view token", async () => {
  const shot = { png: Buffer.from("PNG"), width: 640, height: 480 };
  const { sandbox, calls } = onNode({
    Screenshot: shot,
    WaitForSettle: { waitedMs: 700, screenshot: shot },
  });
  const region = { x: 10, y: 20, width: 640, height: 480 };
  const got = await sandbox.screenshot({ region });
  assert.equal(got.png.toString(), "PNG");
  assert.deepEqual(calls[0].ops, ["display:view"]);
  assert.deepEqual(calls[0].request, { sandboxId: "sbx_test", region });

  const settled = await sandbox.waitForSettle({ quietMs: 1000, settleTimeoutMs: 5000, screenshot: true });
  assert.equal(settled.width, 640);
  assert.equal(calls[1].request.quietMs, 1000);
  assert.equal(calls[1].request.timeoutMs, 5000);
  assert.equal(calls[1].timeoutMs, 35_000);
});

test("a recording writes a file on a token that may write one", async () => {
  const { sandbox, calls } = onNode({
    StartRecording: { recordingId: "rec_1", path: "/tmp/session.mp4" },
    StopRecording: { path: "/tmp/session.mp4", bytes: "1024", durationMs: "2000", frames: 40 },
  });
  const recording = await sandbox.startRecording({ path: "/tmp/session.mp4", maxFps: 15 });
  assert.deepEqual(recording, { id: "rec_1", path: "/tmp/session.mp4" });
  assert.deepEqual(calls[0].ops, ["display:view", "files:write"]);
  assert.equal(calls[0].request.maxFps, 15);
  const summary = await sandbox.stopRecording(recording);
  assert.equal(calls[1].request.recordingId, "rec_1");
  assert.deepEqual(summary, { path: "/tmp/session.mp4", bytes: 1024, durationMs: 2000, frames: 40 });
});
