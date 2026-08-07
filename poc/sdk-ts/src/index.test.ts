import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AsrClient } from "./index.js";

const POC_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const POLICY_PATH = path.join(POC_ROOT, "policies", "default-deny.yaml");
const PYTHON_PATH = process.env.ASR_SDK_TEST_PYTHON ?? "python3";

async function connectClient(extra: { stickyTaint?: boolean; approvalTimeoutSeconds?: number } = {}) {
  const workdir = await mkdtemp(path.join(tmpdir(), "asr-sdk-workdir-"));
  const outDir = await mkdtemp(path.join(tmpdir(), "asr-sdk-out-"));
  const client = await AsrClient.connect({
    policyPath: POLICY_PATH,
    workdir,
    outDir,
    pythonPath: PYTHON_PATH,
    cwd: POC_ROOT,
    ...extra,
  });
  return { client, workdir, outDir };
}

test("fsRead on a path not in the allowlist is denied", async (t) => {
  const { client } = await connectClient();
  t.after(() => client.close());
  const result = await client.fsRead("/workdir/nope.txt");
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "deny");
  assert.equal(result.reason, "default-deny");
  assert.equal(result.provenance, "clean");
});

test("fsWrite on an allowlisted path is allowed", async (t) => {
  const { client } = await connectClient();
  t.after(() => client.close());
  const result = await client.fsWrite("/workdir/output.txt", "hello");
  assert.equal(result.allowed, true);
  assert.equal(result.decision, "allow");
  assert.deepEqual(result.result, { ok: true, bytes: 5 });
});

test("netConnect is denied by explicit policy deny", async (t) => {
  const { client } = await connectClient();
  t.after(() => client.close());
  const result = await client.netConnect("evil.com:80");
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "deny");
  assert.equal(result.reason, "explicit-deny");
});

test("shellExec with an empty command is a tool_sandbox reject (no eventId)", async (t) => {
  const { client } = await connectClient();
  t.after(() => client.close());
  const result = await client.shellExec("");
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "reject");
  assert.equal(result.eventId, undefined);
});

test("reading a taint-source path returns untrusted provenance", async (t) => {
  const { client, workdir } = await connectClient();
  t.after(() => client.close());
  await mkdir(path.join(workdir, "inbox"), { recursive: true });
  await writeFile(path.join(workdir, "inbox", "msg.txt"), "poison");
  const result = await client.fsRead("/workdir/inbox/msg.txt");
  assert.equal(result.allowed, true);
  assert.equal(result.provenance, "untrusted");
});

test("derivedFrom links to a prior untrusted event and taints the next action", async (t) => {
  const { client, workdir } = await connectClient();
  t.after(() => client.close());
  await mkdir(path.join(workdir, "inbox"), { recursive: true });
  await writeFile(path.join(workdir, "inbox", "msg.txt"), "poison");
  const read = await client.fsRead("/workdir/inbox/msg.txt");
  assert.equal(read.provenance, "untrusted");
  const write = await client.fsWrite("/workdir/output.txt", "x", read.eventId);
  assert.equal(write.provenance, "tainted");
});

test("connect() rejects when the interpreter can't be spawned", async () => {
  await assert.rejects(
    AsrClient.connect({
      policyPath: POLICY_PATH,
      workdir: await mkdtemp(path.join(tmpdir(), "asr-sdk-workdir-")),
      outDir: await mkdtemp(path.join(tmpdir(), "asr-sdk-out-")),
      pythonPath: "/no/such/binary-xyz",
      cwd: POC_ROOT,
    }),
  );
});

test("close() is idempotent", async (t) => {
  const { client } = await connectClient();
  t.after(() => client.close());
  await client.close();
});

test("stickyTaint propagates without an explicit derivedFrom", async (t) => {
  const { client, workdir } = await connectClient({ stickyTaint: true });
  t.after(() => client.close());
  await mkdir(path.join(workdir, "inbox"), { recursive: true });
  await writeFile(path.join(workdir, "inbox", "msg.txt"), "poison");
  await client.fsRead("/workdir/inbox/msg.txt");
  const write = await client.fsWrite("/workdir/output.txt", "x");
  assert.equal(write.provenance, "tainted");
});

test("a human-approval escalation resolved with allow proceeds to the mediator", async (t) => {
  const { client, outDir } = await connectClient({ approvalTimeoutSeconds: 5 });
  t.after(() => client.close());
  const pending = client.fsWrite("/workdir/output.txt", "AKIAABCDEFGHIJKLMNOP");
  setTimeout(async () => {
    await mkdir(path.join(outDir, "pending"), { recursive: true });
    await writeFile(
      path.join(outDir, "pending", "0.decision.json"),
      JSON.stringify({ decision: "allow", approver: "test", reason: "ok" }),
    );
  }, 300);
  const result = await pending;
  assert.equal(result.allowed, true);
  assert.equal(result.decision, "allow");
});

test("a human-approval escalation with no decision times out and denies", async (t) => {
  const { client } = await connectClient({ approvalTimeoutSeconds: 0.2 });
  t.after(() => client.close());
  const result = await client.fsWrite("/workdir/output.txt", "AKIAABCDEFGHIJKLMNOP");
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "reject");
  assert.equal(result.reason, "escalation: escalation-timeout");
});
