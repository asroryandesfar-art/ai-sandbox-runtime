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
