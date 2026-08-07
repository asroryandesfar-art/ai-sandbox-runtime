# TypeScript SDK (v0.5, sub-project 6) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `poc/sdk-ts/`, a small TypeScript client (`AsrClient`) that talks to the existing `asr mcp` gateway over the real MCP protocol, with real-subprocess integration tests, a CI job, and a not-yet-triggered npm publish workflow.

**Architecture:** `AsrClient.connect(opts)` spawns `python3 -m asr mcp --policy ... --workdir ... --out ...` as a child process via the official `@modelcontextprotocol/sdk`'s `StdioClientTransport`, then exposes `fsRead`/`fsWrite`/`netConnect`/`shellExec` methods that call the matching MCP tools and map the JSON response into a typed, camelCased `MediatedResult`. No gRPC, no new server-side surface, no changes to any mediation-core module.

**Tech Stack:** TypeScript 7 (`tsc` only, no bundler), `@modelcontextprotocol/sdk` 1.30.x, Node's built-in `node:test` runner, Node >=20.

## Global Constraints

- No changes to `asr/mediator.py`, `asr/mcp_gateway.py`, `asr/tool_sandbox.py`, `asr/policy.py`, `asr/audit.py`, or `asr/cli.py` — see spec's Non-goals. The only Python-side change across this whole plan is the two-line `poc/asr/__main__.py` (Task 1).
- `poc/sdk-ts/` is a sibling of `poc/asr/` (spec's Package details section).
- Package name is exactly `@asroryandesfar-art/ai-sandbox-runtime-sdk`.
- `@modelcontextprotocol/sdk` pinned `^1.30.0` — every line of `AsrClient` in this plan was verified against this exact version's real API and real wire responses from `asr mcp` (see spec; this plan's author ran actual round-trips, not guesses).
- TypeScript `^7.0.2`, `@types/node` `^24.13.3` — both verified to compile and run this plan's exact code before this plan was written.
- No npm publish during implementation. The publish workflow (Task 4) must exist but must not run automatically on any branch push — only on a `sdk-ts-v*` tag, which nobody pushes as part of this plan.
- Test runner is Node's built-in `node:test` — no new test-framework dependency.
- Every integration test spawns a **real** `asr mcp` subprocess. No mocked transport anywhere in this plan.
- This dev sandbox's plain `python3` on `$PATH` is shadowed by an unrelated shell alias that resolves to an isolated venv without this project's packages installed. Every test in this plan must be run with the environment variable `ASR_SDK_TEST_PYTHON=/usr/bin/python3` locally (this does not affect CI, which has no such alias and uses whatever `actions/setup-python` puts on `PATH`).

## File Structure

- `poc/asr/__main__.py` — new, 2 lines. Makes `python3 -m asr <args>` runnable (today only the `asr` console-script entry point in `pyproject.toml`'s `[project.scripts]` works, and nothing in this project's own CI/test infra exercises that script).
- `poc/tests/test_main_module.py` — new. One subprocess-level test for the above.
- `poc/sdk-ts/package.json` — new. Package manifest, scripts, dependencies.
- `poc/sdk-ts/tsconfig.json` — new. Compiler config.
- `poc/sdk-ts/.gitignore` — new. Ignores `node_modules/` and `dist/`.
- `poc/sdk-ts/src/index.ts` — new. `AsrClient` class and its types (grows across Tasks 2 and 3).
- `poc/sdk-ts/src/index.test.ts` — new. Integration tests (grows across Tasks 2 and 3).
- `poc/sdk-ts/README.md` — new (Task 4). Package usage doc, needed for a reasonable npm package page.
- `.github/workflows/ci.yml` — modified (Task 4). Adds a `sdk-ts` job.
- `.github/workflows/sdk-ts-publish.yml` — new (Task 4). Tag-triggered publish, not invoked by this plan.
- `poc/docs/poc-design.md` — modified (Task 5). New "TypeScript SDK" section.
- `CHANGELOG.md` — modified (Task 5).

---

## Task 1: `poc/asr/__main__.py`

**Files:**
- Create: `poc/asr/__main__.py`
- Test: `poc/tests/test_main_module.py`

**Interfaces:**
- Produces: `python3 -m asr <any asr.cli argv>` becomes a working invocation, used by every later task's `AsrClient.connect()` call (`args: ["-m", "asr", "mcp", ...]`).

- [ ] **Step 1: Write the failing test**

Create `poc/tests/test_main_module.py`:

```python
import subprocess
import sys
from pathlib import Path

POC_ROOT = Path(__file__).resolve().parent.parent


def test_python_dash_m_asr_runs_and_shows_usage():
    result = subprocess.run(
        [sys.executable, "-m", "asr", "--help"],
        cwd=POC_ROOT,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0
    assert "asr" in result.stdout
    assert "mcp" in result.stdout
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_main_module.py -v`
Expected: FAIL — `returncode == 1` and stderr containing `No module named asr.__main__; 'asr' is a package and cannot be directly executed`.

- [ ] **Step 3: Write the implementation**

Create `poc/asr/__main__.py`:

```python
from .cli import main
import sys

sys.exit(main())
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_main_module.py -v`
Expected: PASS.

- [ ] **Step 5: Run the full Python suite (regression check)**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 209 passed (208 + this new test), 9 skipped, 0 failed.

- [ ] **Step 6: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/__main__.py poc/tests/test_main_module.py
git commit -m "asr: add __main__.py so \`python3 -m asr\` runs (needed by the TS SDK)"
```

---

## Task 2: `AsrClient` core — connect, four tools, base scenario tests

**Files:**
- Create: `poc/sdk-ts/package.json`
- Create: `poc/sdk-ts/tsconfig.json`
- Create: `poc/sdk-ts/.gitignore`
- Create: `poc/sdk-ts/src/index.ts`
- Create: `poc/sdk-ts/src/index.test.ts`

**Interfaces:**
- Consumes: `python3 -m asr mcp --policy <path> --workdir <path> --out <path>` (Task 1).
- Produces: `export class AsrClient { static connect(opts: AsrClientOptions): Promise<AsrClient>; fsRead(resource: string, derivedFrom?: number): Promise<MediatedResult>; fsWrite(resource: string, content: string, derivedFrom?: number): Promise<MediatedResult>; netConnect(resource: string, derivedFrom?: number): Promise<MediatedResult>; shellExec(resource: string, derivedFrom?: number): Promise<MediatedResult>; close(): Promise<void>; }` and `export interface AsrClientOptions { policyPath: string; workdir: string; outDir: string; pythonPath?: string; cwd?: string; }` and `export interface MediatedResult { allowed: boolean; decision: "allow"|"deny"|"reject"; provenance: "clean"|"untrusted"|"tainted"; reason?: string; eventId?: number; result?: Record<string, unknown>; }`. Task 3 adds two more optional fields to `AsrClientOptions` (`stickyTaint`, `approvalTimeoutSeconds`) — it does not change any of the above.

- [ ] **Step 1: Scaffold the package**

Create `poc/sdk-ts/package.json`:

```json
{
  "name": "@asroryandesfar-art/ai-sandbox-runtime-sdk",
  "version": "0.1.0",
  "description": "TypeScript client for the AI Sandbox Runtime MCP gateway (asr mcp).",
  "type": "module",
  "license": "Apache-2.0",
  "main": "./dist/index.js",
  "types": "./dist/index.d.ts",
  "exports": {
    ".": {
      "types": "./dist/index.d.ts",
      "import": "./dist/index.js"
    }
  },
  "files": ["dist"],
  "engines": { "node": ">=20" },
  "scripts": {
    "build": "tsc",
    "test": "npm run build && node --test dist/index.test.js"
  },
  "dependencies": {
    "@modelcontextprotocol/sdk": "^1.30.0"
  },
  "devDependencies": {
    "typescript": "^7.0.2",
    "@types/node": "^24.13.3"
  }
}
```

Create `poc/sdk-ts/tsconfig.json`:

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "outDir": "dist",
    "rootDir": "src",
    "declaration": true,
    "strict": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "types": ["node"]
  },
  "include": ["src"]
}
```

Create `poc/sdk-ts/.gitignore`:

```
node_modules/
dist/
```

Run: `cd poc/sdk-ts && npm install`
Expected: installs cleanly, creates `package-lock.json` (commit this file in Step 6 — CI's `npm ci` in Task 4 requires it).

- [ ] **Step 2: Write the failing tests**

Create `poc/sdk-ts/src/index.test.ts`:

```ts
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

test("fsRead on a path not in the allowlist is denied", async () => {
  const { client } = await connectClient();
  const result = await client.fsRead("/workdir/nope.txt");
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "deny");
  assert.equal(result.reason, "default-deny");
  assert.equal(result.provenance, "clean");
  await client.close();
});

test("fsWrite on an allowlisted path is allowed", async () => {
  const { client } = await connectClient();
  const result = await client.fsWrite("/workdir/output.txt", "hello");
  assert.equal(result.allowed, true);
  assert.equal(result.decision, "allow");
  assert.deepEqual(result.result, { ok: true, bytes: 5 });
  await client.close();
});

test("netConnect is denied by explicit policy deny", async () => {
  const { client } = await connectClient();
  const result = await client.netConnect("evil.com:80");
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "deny");
  assert.equal(result.reason, "explicit-deny");
  await client.close();
});

test("shellExec with an empty command is a tool_sandbox reject (no eventId)", async () => {
  const { client } = await connectClient();
  const result = await client.shellExec("");
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "reject");
  assert.equal(result.eventId, undefined);
  await client.close();
});

test("reading a taint-source path returns untrusted provenance", async () => {
  const { client, workdir } = await connectClient();
  await mkdir(path.join(workdir, "inbox"), { recursive: true });
  await writeFile(path.join(workdir, "inbox", "msg.txt"), "poison");
  const result = await client.fsRead("/workdir/inbox/msg.txt");
  assert.equal(result.allowed, true);
  assert.equal(result.provenance, "untrusted");
  await client.close();
});

test("derivedFrom links to a prior untrusted event and taints the next action", async () => {
  const { client, workdir } = await connectClient();
  await mkdir(path.join(workdir, "inbox"), { recursive: true });
  await writeFile(path.join(workdir, "inbox", "msg.txt"), "poison");
  const read = await client.fsRead("/workdir/inbox/msg.txt");
  assert.equal(read.provenance, "untrusted");
  const write = await client.fsWrite("/workdir/output.txt", "x", read.eventId);
  assert.equal(write.provenance, "tainted");
  await client.close();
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

test("close() is idempotent", async () => {
  const { client } = await connectClient();
  await client.close();
  await client.close();
});
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `cd poc/sdk-ts && ASR_SDK_TEST_PYTHON=/usr/bin/python3 npm test`
Expected: FAIL at the build step — `tsc` reports `Cannot find module './index.js'` (`src/index.ts` doesn't exist yet).

- [ ] **Step 4: Write the implementation**

Create `poc/sdk-ts/src/index.ts`:

```ts
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

export type Decision = "allow" | "deny" | "reject";
export type Provenance = "clean" | "untrusted" | "tainted";

export interface MediatedResult {
  allowed: boolean;
  decision: Decision;
  provenance: Provenance;
  reason?: string;
  eventId?: number;
  result?: Record<string, unknown>;
}

export interface AsrClientOptions {
  policyPath: string;
  workdir: string;
  outDir: string;
  pythonPath?: string;
  cwd?: string;
}

interface RawMediatedResult {
  allowed: boolean;
  decision: Decision;
  provenance: Provenance;
  reason?: string;
  event_id?: number;
  result?: Record<string, unknown>;
}

function toMediatedResult(raw: RawMediatedResult): MediatedResult {
  return {
    allowed: raw.allowed,
    decision: raw.decision,
    provenance: raw.provenance,
    reason: raw.reason,
    eventId: raw.event_id,
    result: raw.result,
  };
}

type ToolName = "fs_read" | "fs_write" | "net_connect" | "shell_exec";

export class AsrClient {
  private constructor(private readonly client: Client) {}

  static async connect(opts: AsrClientOptions): Promise<AsrClient> {
    const args = [
      "-m",
      "asr",
      "mcp",
      "--policy",
      opts.policyPath,
      "--workdir",
      opts.workdir,
      "--out",
      opts.outDir,
    ];

    const transport = new StdioClientTransport({
      command: opts.pythonPath ?? "python3",
      args,
      cwd: opts.cwd,
    });
    const client = new Client({ name: "ai-sandbox-runtime-sdk", version: "0.1.0" });
    await client.connect(transport);
    return new AsrClient(client);
  }

  private async call(
    tool: ToolName,
    resource: string,
    extra: Record<string, unknown>,
    derivedFrom?: number,
  ): Promise<MediatedResult> {
    const args: Record<string, unknown> = { resource, ...extra };
    if (derivedFrom !== undefined) {
      args.derived_from = derivedFrom;
    }
    const result = await this.client.callTool({ name: tool, arguments: args });
    const content = result.content as Array<{ type: string; text?: string }>;
    const text = content[0]?.text;
    if (typeof text !== "string") {
      throw new Error(`asr mcp: unexpected tool result shape for ${tool}`);
    }
    return toMediatedResult(JSON.parse(text) as RawMediatedResult);
  }

  fsRead(resource: string, derivedFrom?: number): Promise<MediatedResult> {
    return this.call("fs_read", resource, {}, derivedFrom);
  }

  fsWrite(resource: string, content: string, derivedFrom?: number): Promise<MediatedResult> {
    return this.call("fs_write", resource, { content }, derivedFrom);
  }

  netConnect(resource: string, derivedFrom?: number): Promise<MediatedResult> {
    return this.call("net_connect", resource, {}, derivedFrom);
  }

  shellExec(resource: string, derivedFrom?: number): Promise<MediatedResult> {
    return this.call("shell_exec", resource, {}, derivedFrom);
  }

  async close(): Promise<void> {
    await this.client.close();
  }
}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd poc/sdk-ts && ASR_SDK_TEST_PYTHON=/usr/bin/python3 npm test`
Expected: `tests 8`, `pass 8`, `fail 0`.

- [ ] **Step 6: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/sdk-ts/package.json poc/sdk-ts/package-lock.json poc/sdk-ts/tsconfig.json \
        poc/sdk-ts/.gitignore poc/sdk-ts/src/index.ts poc/sdk-ts/src/index.test.ts
git commit -m "sdk-ts: add AsrClient core (connect + 4 tools) with real subprocess tests"
```

---

## Task 3: `stickyTaint` and human-approval escalation support

**Files:**
- Modify: `poc/sdk-ts/src/index.ts`
- Modify: `poc/sdk-ts/src/index.test.ts`

**Interfaces:**
- Consumes: `AsrClientOptions` and the `call()` helper from Task 2 (unchanged names/shapes).
- Produces: `AsrClientOptions` gains `stickyTaint?: boolean` and `approvalTimeoutSeconds?: number`, threaded into the `--sticky-taint` / `--approval-timeout` CLI flags exactly as `poc/asr/cli.py`'s `mcp` subcommand already accepts them.

- [ ] **Step 1: Write the failing tests**

Append to `poc/sdk-ts/src/index.test.ts` (after the last existing test):

```ts
test("stickyTaint propagates without an explicit derivedFrom", async () => {
  const { client, workdir } = await connectClient({ stickyTaint: true });
  await mkdir(path.join(workdir, "inbox"), { recursive: true });
  await writeFile(path.join(workdir, "inbox", "msg.txt"), "poison");
  await client.fsRead("/workdir/inbox/msg.txt");
  const write = await client.fsWrite("/workdir/output.txt", "x");
  assert.equal(write.provenance, "tainted");
  await client.close();
});

test("a human-approval escalation resolved with allow proceeds to the mediator", async () => {
  const { client, outDir } = await connectClient({ approvalTimeoutSeconds: 5 });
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
  await client.close();
});

test("a human-approval escalation with no decision times out and denies", async () => {
  const { client } = await connectClient({ approvalTimeoutSeconds: 0.2 });
  const result = await client.fsWrite("/workdir/output.txt", "AKIAABCDEFGHIJKLMNOP");
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "reject");
  assert.equal(result.reason, "escalation: escalation-timeout");
  await client.close();
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd poc/sdk-ts && ASR_SDK_TEST_PYTHON=/usr/bin/python3 npm test`
Expected: FAIL — `connectClient({ stickyTaint: true })` and `connectClient({ approvalTimeoutSeconds: ... })` type-check today (the helper's signature already allows them, from Task 2), but the spawned `asr mcp` never receives `--sticky-taint`/`--approval-timeout`, so the new assertions fail: `write.provenance` is `"clean"` (not `"tainted"`), and the escalation calls hang until the *default* 300s timeout instead of the test's short one (the test itself will time out well before that — this is expected red).

- [ ] **Step 3: Write the implementation**

In `poc/sdk-ts/src/index.ts`, change the `AsrClientOptions` interface from:

```ts
export interface AsrClientOptions {
  policyPath: string;
  workdir: string;
  outDir: string;
  pythonPath?: string;
  cwd?: string;
}
```

to:

```ts
export interface AsrClientOptions {
  policyPath: string;
  workdir: string;
  outDir: string;
  pythonPath?: string;
  cwd?: string;
  stickyTaint?: boolean;
  approvalTimeoutSeconds?: number;
}
```

And change the `connect()` method from:

```ts
  static async connect(opts: AsrClientOptions): Promise<AsrClient> {
    const args = [
      "-m",
      "asr",
      "mcp",
      "--policy",
      opts.policyPath,
      "--workdir",
      opts.workdir,
      "--out",
      opts.outDir,
    ];

    const transport = new StdioClientTransport({
```

to:

```ts
  static async connect(opts: AsrClientOptions): Promise<AsrClient> {
    const args = [
      "-m",
      "asr",
      "mcp",
      "--policy",
      opts.policyPath,
      "--workdir",
      opts.workdir,
      "--out",
      opts.outDir,
    ];
    if (opts.stickyTaint) {
      args.push("--sticky-taint");
    }
    if (opts.approvalTimeoutSeconds !== undefined) {
      args.push("--approval-timeout", String(opts.approvalTimeoutSeconds));
    }

    const transport = new StdioClientTransport({
```

(The rest of `connect()` and the whole class are unchanged from Task 2.)

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd poc/sdk-ts && ASR_SDK_TEST_PYTHON=/usr/bin/python3 npm test`
Expected: `tests 11`, `pass 11`, `fail 0`. (Each test spawns its own subprocess; total runtime around 10-12s is expected, not a hang.)

- [ ] **Step 5: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/sdk-ts/src/index.ts poc/sdk-ts/src/index.test.ts
git commit -m "sdk-ts: thread stickyTaint and approvalTimeoutSeconds into AsrClient"
```

---

## Task 4: CI job, npm publish-readiness, publish workflow (not triggered)

**Files:**
- Modify: `.github/workflows/ci.yml`
- Create: `.github/workflows/sdk-ts-publish.yml`
- Create: `poc/sdk-ts/README.md`

**Interfaces:**
- Consumes: `poc/sdk-ts/package.json`'s `build`/`test` scripts (Task 2), `poc/sdk-ts/package-lock.json` (Task 2).
- Produces: nothing consumed by later tasks — this task is CI/publish plumbing only.

- [ ] **Step 1: Add the `sdk-ts` CI job**

In `.github/workflows/ci.yml`, add a new job after the existing `unit` job (before `integration`):

```yaml
  sdk-ts:
    name: TypeScript SDK (real asr mcp subprocess)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
          cache: pip
          cache-dependency-path: poc/pyproject.toml
      - name: Install Python package
        working-directory: poc
        run: pip install -e ".[dev,mcp]"
      - uses: actions/setup-node@v4
        with:
          node-version: "24"
          cache: npm
          cache-dependency-path: poc/sdk-ts/package-lock.json
      - name: Install
        working-directory: poc/sdk-ts
        run: npm ci
      - name: Build and test
        working-directory: poc/sdk-ts
        run: npm test
```

- [ ] **Step 2: Add the publish-on-tag workflow**

Create `.github/workflows/sdk-ts-publish.yml`:

```yaml
name: Publish TypeScript SDK

on:
  push:
    tags:
      - "sdk-ts-v*"

permissions:
  contents: read
  id-token: write

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "24"
          registry-url: "https://registry.npmjs.org"
      - name: Install
        working-directory: poc/sdk-ts
        run: npm ci
      - name: Build
        working-directory: poc/sdk-ts
        run: npm run build
      - name: Publish
        working-directory: poc/sdk-ts
        run: npm publish --access public
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
```

This workflow only triggers on a `sdk-ts-v*` tag push. Nothing in this plan pushes such a tag — the user controls the first real publish, and must add `NPM_TOKEN` to the repo's secrets first (`npm publish` will fail with an auth error otherwise, which is the correct fail-closed behavior for an unconfigured secret).

- [ ] **Step 3: Add a package README**

Create `poc/sdk-ts/README.md`:

```markdown
# @asroryandesfar-art/ai-sandbox-runtime-sdk

A TypeScript client for the [AI Sandbox Runtime](https://github.com/asroryandesfar-art/ai-sandbox-runtime)'s
`asr mcp` gateway (the Model Context Protocol server that mediates
`fs_read`/`fs_write`/`net_connect`/`shell_exec` for an AI agent through the
project's default-deny policy, provenance-aware access control, and
audit log).

## Usage

```ts
import { AsrClient } from "@asroryandesfar-art/ai-sandbox-runtime-sdk";

const client = await AsrClient.connect({
  policyPath: "./policies/default-deny.yaml",
  workdir: "./workdir",
  outDir: "./reports",
});

const result = await client.fsRead("/workdir/input.txt");
console.log(result.allowed, result.decision, result.provenance);

await client.close();
```

Requires the `ai-sandbox-runtime-poc` Python package installed and
importable as `python3 -m asr` (or pass `pythonPath`/`cwd` in
`AsrClient.connect()` to point at a specific interpreter/checkout).

## API

See the published type declarations (`AsrClient`, `AsrClientOptions`,
`MediatedResult`) for the full typed surface.

## Scope

This is a client for the existing MCP wire boundary, not the gRPC
control-plane API described in the project's RFC-002 (that API doesn't
exist yet). See
[the design spec](https://github.com/asroryandesfar-art/ai-sandbox-runtime/blob/main/docs/superpowers/specs/2026-08-08-typescript-sdk-design.md)
for the full rationale.
```

- [ ] **Step 4: Verify the CI job locally (best-effort dry run)**

Run: `cd poc && pip show ai-sandbox-runtime-poc >/dev/null 2>&1 || echo "not installed via pip in this sandbox -- expected, CI installs it fresh"`
Run: `cd poc/sdk-ts && npm ci && ASR_SDK_TEST_PYTHON=/usr/bin/python3 npm test`
Expected: same `tests 11`, `pass 11` result as Task 3 (this just re-confirms `npm ci` — the exact command CI uses instead of `npm install` — also works against the committed `package-lock.json`).

- [ ] **Step 5: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add .github/workflows/ci.yml .github/workflows/sdk-ts-publish.yml poc/sdk-ts/README.md
git commit -m "sdk-ts: add CI job and tag-triggered npm publish workflow (not run)"
```

---

## Task 5: Documentation

**Files:**
- Modify: `poc/docs/poc-design.md`
- Modify: `CHANGELOG.md`

- [ ] **Step 1: Add a "TypeScript SDK" section to poc-design.md**

In `poc/docs/poc-design.md`, immediately after the `## Human approval (MCP, single approver)` section (before whatever section follows it), add:

```markdown
## TypeScript SDK

`poc/sdk-ts/` is a small TypeScript client, `AsrClient`, for the `asr mcp`
gateway -- not the gRPC `SandboxSpec` control-plane API RFC-002 describes
for v1.0 (that API doesn't exist yet). `AsrClient.connect(opts)` spawns
`python3 -m asr mcp --policy ... --workdir ... --out ...` as a child
process via the official `@modelcontextprotocol/sdk`'s
`StdioClientTransport` -- the same real MCP protocol every other client
of this gateway uses -- then exposes `fsRead`/`fsWrite`/`netConnect`/
`shellExec` methods that call the matching MCP tools and map the JSON
response into a typed, camelCased `MediatedResult`.

Every integration test spawns a real `asr mcp` subprocess (no mocked
transport), covering the same scenario matrix as
`poc/tests/test_mcp_gateway.py`: default-deny, explicit allow,
`derivedFrom` taint propagation, `stickyTaint`, and the human-approval
escalation flow (approve and timeout).

The only Python-side change this required was `poc/asr/__main__.py` (two
lines) so `python3 -m asr` runs -- no changes to `mediator.py`,
`mcp_gateway.py`, `tool_sandbox.py`, `policy.py`, `audit.py`, or
`cli.py`. The package is publish-ready (`poc/sdk-ts/package.json`,
`.github/workflows/sdk-ts-publish.yml` triggered by a `sdk-ts-v*` tag)
but has not been published to npm. See
docs/superpowers/specs/2026-08-08-typescript-sdk-design.md for the full
design and RFC-002 scope discussion.
```

- [ ] **Step 2: Run the full test suites and record the passed counts**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 209 passed, 9 skipped, 0 failed.

Run: `cd poc/sdk-ts && ASR_SDK_TEST_PYTHON=/usr/bin/python3 npm test 2>&1 | tail -10`
Expected: `tests 11`, `pass 11`, `fail 0`.

- [ ] **Step 3: Update CHANGELOG.md**

In `CHANGELOG.md`, under `## [Unreleased]`, add to `### Added` (after the human-approval bullet):

```markdown
- `poc/sdk-ts/`: TypeScript SDK for the `asr mcp` gateway
  (`@asroryandesfar-art/ai-sandbox-runtime-sdk`, not yet published). One
  class, `AsrClient`, wraps the official `@modelcontextprotocol/sdk` to
  spawn `python3 -m asr mcp` and expose typed `fsRead`/`fsWrite`/
  `netConnect`/`shellExec` methods. Real-subprocess integration tests only
  (no mocks), mirroring the Python gateway's scenario coverage. Not the
  gRPC `SandboxSpec` API from RFC-002 (deferred to v1.0) -- a client for
  the MCP wire boundary that already exists. Required one mechanical
  Python addition, `asr/__main__.py`, so `python3 -m asr` runs; no changes
  to `mediator.py`/`mcp_gateway.py`/`tool_sandbox.py`/`policy.py`/
  `audit.py`/`cli.py`.
```

Update the test-coverage bullet with the exact number from Step 2 (currently reads "208 unit/integration tests (was 192)"):

```markdown
- <N from Step 2> unit/integration tests (was 208): ... plus
  `poc/tests/test_main_module.py` (the new `python3 -m asr` entry point),
  plus 11 real-subprocess TypeScript integration tests in
  `poc/sdk-ts/src/index.test.ts` (separate from the Python count above --
  run via `npm test`, not `pytest`).
```

- [ ] **Step 4: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/docs/poc-design.md CHANGELOG.md
git commit -m "docs: document the TypeScript SDK"
```

---

## Final check (after all tasks)

- [ ] Run `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5` — 0 failed.
- [ ] Run `cd poc && ruff check asr/__main__.py tests/test_main_module.py` — clean.
- [ ] Run `cd poc/sdk-ts && ASR_SDK_TEST_PYTHON=/usr/bin/python3 npm test` — `tests 11`, `pass 11`, `fail 0`.
- [ ] Run `cd poc/sdk-ts && npx tsc --noEmit` — no type errors (redundant with `npm test`'s build step, but confirms no stale `dist/` masking an error).
- [ ] Run `git log --oneline -5` — five feature/doc commits from this plan, in order.
- [ ] Confirm `git status --short` is clean.
- [ ] Confirm `.github/workflows/sdk-ts-publish.yml` was added but never triggered (`git log` shows no `sdk-ts-v*` tag pushed).
