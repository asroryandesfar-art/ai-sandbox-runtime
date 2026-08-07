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
  stickyTaint?: boolean;
  approvalTimeoutSeconds?: number;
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
    if (opts.stickyTaint) {
      args.push("--sticky-taint");
    }
    if (opts.approvalTimeoutSeconds !== undefined) {
      args.push("--approval-timeout", String(opts.approvalTimeoutSeconds));
    }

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
