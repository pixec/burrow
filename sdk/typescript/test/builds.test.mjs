// Builds: the tag and build a listing names, and the build a sandbox records.

import assert from "node:assert/strict";
import { test } from "node:test";

import { toSandboxInfo } from "../dist/sandbox.js";
import { TemplateBuilder, toTemplateInfo } from "../dist/template.js";
import { fakeBurrow } from "./helpers.mjs";

const digest = `sha256:${"ab".repeat(32)}`;

test("a listing names the tag and the build it resolves to", () => {
  const info = toTemplateInfo({ name: "t", tag: "v1", digest, status: "ready" });
  assert.deepEqual([info.tag, info.digest, info.status], ["v1", digest, "ready"]);
  assert.equal(toSandboxInfo({ id: "s", buildDigest: digest }).buildDigest, digest);
});

test("a disk import names the disk, its node and the TPM", () => {
  const request = new TemplateBuilder().fromDisk("win.raw", "node_a", { tpm: true }).toRequest("win11", {});
  assert.deepEqual(
    [request.from, request.fromDisk, request.nodeId, request.isTpm],
    ["", "win.raw", "node_a", true],
  );
});

test("a disk import asks for a display and a sandbox reports it", () => {
  const request = new TemplateBuilder()
    .fromDisk("win.raw", "node_a", { display: { width: 1280, height: 800 } })
    .toRequest("win22", {});
  assert.deepEqual(request.display, { width: 1280, height: 800 });
  assert.equal(new TemplateBuilder().fromDisk("win.raw", "node_a").toRequest("win22", {}).display, undefined);
  assert.deepEqual(toSandboxInfo({ id: "s", display: { width: 1920, height: 1080 } }).display, {
    width: 1920,
    height: 1080,
  });
  assert.equal(toSandboxInfo({ id: "s" }).display, null);
});

test("an image build asks for a display", () => {
  const request = new TemplateBuilder()
    .fromImage("debian:12")
    .withDisplay({ width: 1024, height: 768 })
    .toRequest("desk", {});
  assert.deepEqual([request.fromImage, request.display], ["debian:12", { width: 1024, height: 768 }]);
});

test("a build asks for the labels its node must carry", () => {
  const builder = new TemplateBuilder().fromTemplate("node").runCmd("npm ci");
  assert.deepEqual(builder.toRequest("app", { nodeLabels: { role: "build" } }).nodeLabels, { role: "build" });
  assert.deepEqual(builder.toRequest("app", {}).nodeLabels, {});
});

test("a build names its registry secrets once each", () => {
  const builder = new TemplateBuilder().fromImage("ghcr.io/acme/app:1", { registrySecret: "ghcr" });
  const request = builder.toRequest("app", { lessee: "acme", registrySecrets: ["ghcr", "quay"] });
  assert.deepEqual(request.registrySecrets, ["ghcr", "quay"]);
  assert.equal(request.lessee, "acme");
  assert.deepEqual(builder.fromTemplate("base").toRequest("app", {}).registrySecrets, []);
});

test("a registry secret is stored as a registry credential", async () => {
  const calls = [];
  const burrow = fakeBurrow({
    unary: async (method, request) => {
      calls.push([method, request]);
      return {};
    },
  });
  await burrow.setRegistrySecret(
    "ghcr",
    { registry: "ghcr.io", username: "bot", password: "tok" },
    { lessee: "acme" },
  );
  const [method, request] = calls[0];
  assert.equal(method, "SetSecret");
  assert.equal(request.isRegistryCredential, true);
  assert.equal(request.lessee, "acme");
  assert.deepEqual(JSON.parse(request.value), { registry: "ghcr.io", username: "bot", password: "tok" });
});
