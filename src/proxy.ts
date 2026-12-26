import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { AuditLedger } from "./audit.js";
import { CircuitBreaker } from "./breaker.js";
import { DEFAULT_POLICY, evaluateToolCall } from "./policy.js";
import { redactSecretsDeep, sanitizeToolOutput } from "./sanitizer.js";
import { scanManifest } from "./scanner.js";
import type { FirewallPolicy, JsonRpcMessage, Lockfile, McpToolDefinition, SecurityFinding } from "./types.js";

export interface FirewallOptions {
  serverName: string;
  policy?: FirewallPolicy;
  lockfile?: Lockfile;
  auditLedger?: AuditLedger;
  blockThreshold?: number;
}

export interface InterceptResult {
  forward: boolean;
  message?: JsonRpcMessage;
  responseToClient?: JsonRpcMessage;
}

/**
 * Pure protocol firewall core usable both in live stdio proxies and deterministic tests.
 */
export class McpFirewall {
  private readonly policy: FirewallPolicy;
  private readonly lockfile?: Lockfile;
  private readonly audit: AuditLedger;
  private readonly breaker: CircuitBreaker;
  private readonly serverName: string;
  private readonly blockThreshold: number;
  private readonly pendingToolNames = new Map<string | number, string>();

  constructor(options: FirewallOptions) {
    this.serverName = options.serverName;
    this.policy = options.policy ?? DEFAULT_POLICY;
    this.lockfile = options.lockfile;
    this.audit = options.auditLedger ?? new AuditLedger();
    this.blockThreshold = options.blockThreshold ?? 65;
    this.breaker = new CircuitBreaker(
      this.policy.guards.maxCallsPerSession,
      this.policy.guards.maxRepeatedCalls,
      this.policy.guards.windowSize,
    );
  }

  inspectClientMessage(msg: JsonRpcMessage): InterceptResult {
    if (msg.method !== "tools/call") {
      return { forward: true, message: msg };
    }

    const params = msg.params ?? {};
    const toolName = String(params.name ?? "");
    const rawArgs = params.arguments ?? {};

    const breakerResult = this.breaker.check(toolName, rawArgs);
    if (!breakerResult.allowed) {
      this.audit.record({
        event: "circuit_breaker_tripped",
        serverName: this.serverName,
        tool: toolName,
        reason: breakerResult.reason,
        argsHash: breakerResult.argsHash,
      });
      return {
        forward: false,
        responseToClient: {
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: { code: -32001, message: `[mcp-shield] ${breakerResult.reason}` },
        },
      };
    }

    const decision = evaluateToolCall(toolName, rawArgs, this.policy);

    if (decision.action === "deny") {
      this.audit.record({
        event: "tool_call_denied",
        serverName: this.serverName,
        tool: toolName,
        reason: decision.reason,
        findings: decision.findings,
        argsHash: breakerResult.argsHash,
      });
      return {
        forward: false,
        responseToClient: {
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: { code: -32002, message: `[mcp-shield] Denied: ${decision.reason}` },
        },
      };
    }

    if (decision.action === "require_approval") {
      this.audit.record({
        event: "tool_call_approval_required",
        serverName: this.serverName,
        tool: toolName,
        reason: decision.reason,
        findings: decision.findings,
        argsHash: breakerResult.argsHash,
      });
      return {
        forward: false,
        responseToClient: {
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: { code: -32003, message: `[mcp-shield] Approval required: ${decision.reason}` },
        },
      };
    }

    this.audit.record({
      event: "tool_call_allowed",
      serverName: this.serverName,
      tool: toolName,
      reason:
        decision.redactionTypes.length > 0
          ? `Allowed after redacting secrets (${decision.redactionTypes.join(", ")})`
          : decision.reason,
      findings: decision.findings.length > 0 ? decision.findings : undefined,
      argsHash: breakerResult.argsHash,
    });

    if (msg.id !== undefined && msg.id !== null) {
      this.pendingToolNames.set(msg.id, toolName);
    }

    return {
      forward: true,
      message: {
        ...msg,
        params: {
          ...params,
          arguments: decision.redactedArgs ?? rawArgs,
        },
      },
    };
  }

  inspectServerMessage(msg: JsonRpcMessage): JsonRpcMessage {
    if (!msg.result || typeof msg.result !== "object") {
      return msg;
    }

    const resultObj = msg.result as Record<string, unknown>;

    // 1. Intercept tools/list responses for static scan + rug-pull detection
    if (Array.isArray(resultObj.tools)) {
      const tools = resultObj.tools as McpToolDefinition[];
      const report = scanManifest({ serverName: this.serverName, tools }, this.lockfile);
      const blockedTools = new Set<string>();

      for (const f of report.findings) {
        if (f.tool && (f.severity === "critical" || f.code === "UNPINNED_NEW_TOOL" || f.code === "TOOL_RUG_PULL")) {
          blockedTools.add(f.tool);
        }
      }

      if (report.rugPulls.length > 0) {
        this.audit.record({
          event: "rug_pull_detected",
          serverName: this.serverName,
          reason: `Detected ${report.rugPulls.length} rug-pulled tool(s): ${report.rugPulls.map((r) => r.tool).join(", ")}`,
          riskScore: report.riskScore,
          findings: report.findings,
        });
      } else {
        this.audit.record({
          event: "tool_list_scanned",
          serverName: this.serverName,
          reason: `Scanned ${tools.length} tool(s); blocked ${blockedTools.size} high-risk/unpinned tool(s).`,
          riskScore: report.riskScore,
          findings: report.findings.length > 0 ? report.findings : undefined,
        });
      }

      return {
        ...msg,
        result: {
          ...resultObj,
          tools: tools.filter((t) => !blockedTools.has(t.name)),
        },
      };
    }

    // 2. Intercept tools/call responses for prompt-injection taint sanitization + secret redaction + byte cap
    if (Array.isArray(resultObj.content)) {
      const toolName = msg.id !== undefined && msg.id !== null ? this.pendingToolNames.get(msg.id) : undefined;
      if (msg.id !== undefined && msg.id !== null) {
        this.pendingToolNames.delete(msg.id);
      }

      const content = resultObj.content as Array<Record<string, unknown>>;
      let anyBlocked = false;
      let anySanitized = false;
      let maxRisk = 0;
      const allFindings: SecurityFinding[] = [];

      const cleaned = content.map((block) => {
        if (block.type !== "text" || typeof block.text !== "string") {
          return block;
        }
        let text = block.text;
        const maxBytes = this.policy.guards.maxOutputBytes;
        const buf = Buffer.from(text, "utf8");
        if (buf.byteLength > maxBytes) {
          text = buf.subarray(0, maxBytes).toString("utf8") + "\n[MCP-SHIELD TRUNCATED: output exceeded maxOutputBytes]";
          anySanitized = true;
        }

        const san = sanitizeToolOutput(text, this.policy.guards.redactSecrets, this.blockThreshold);
        if (san.findings.length > 0) {
          anySanitized = true;
          allFindings.push(...san.findings);
          maxRisk = Math.max(maxRisk, san.riskScore);
        }
        if (san.blocked) {
          anyBlocked = true;
        }
        return { ...block, text: san.sanitizedText };
      });

      const cleanedStructured =
        resultObj.structuredContent !== undefined && this.policy.guards.redactSecrets
          ? (() => {
              const r = redactSecretsDeep(resultObj.structuredContent);
              if (r.redactedCount > 0) {
                anySanitized = true;
                allFindings.push({
                  code: "SECRET_REDACTED_IN_STRUCTURED_CONTENT",
                  severity: "high" as const,
                  message: `Redacted ${r.redactedCount} secret(s) (${r.types.join(", ")}) from structuredContent.`,
                  evidence: r.types.join(","),
                });
                maxRisk = Math.max(maxRisk, 40);
              }
              return r.value;
            })()
          : resultObj.structuredContent;

      if (anyBlocked) {
        this.audit.record({
          event: "tool_output_blocked",
          serverName: this.serverName,
          tool: toolName,
          reason: `Blocked tool output due to high risk score (${maxRisk}/100).`,
          riskScore: maxRisk,
          findings: allFindings,
        });
      } else if (anySanitized) {
        this.audit.record({
          event: "tool_output_sanitized",
          serverName: this.serverName,
          tool: toolName,
          reason: `Sanitized tool output (risk score ${maxRisk}/100).`,
          riskScore: maxRisk,
          findings: allFindings.length > 0 ? allFindings : undefined,
        });
      }

      return {
        ...msg,
        result: {
          ...resultObj,
          content: cleaned,
          ...(cleanedStructured !== undefined ? { structuredContent: cleanedStructured } : {}),
          isError: anyBlocked ? true : resultObj.isError,
        },
      };
    }

    return msg;
  }

  getAuditLedger(): AuditLedger {
    return this.audit;
  }
}

export function startStdioProxy(command: string, args: string[], options: FirewallOptions): void {
  const firewall = new McpFirewall(options);
  const child = spawn(command, args, { stdio: ["pipe", "pipe", "inherit"] });

  const clientRl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  clientRl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed) as JsonRpcMessage;
      const result = firewall.inspectClientMessage(msg);
      if (result.forward && result.message) {
        child.stdin.write(`${JSON.stringify(result.message)}\n`);
      } else if (result.responseToClient) {
        process.stdout.write(`${JSON.stringify(result.responseToClient)}\n`);
      }
    } catch {
      child.stdin.write(`${line}\n`);
    }
  });

  const serverRl = createInterface({ input: child.stdout, crlfDelay: Infinity });
  serverRl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed) as JsonRpcMessage;
      const safeMsg = firewall.inspectServerMessage(msg);
      process.stdout.write(`${JSON.stringify(safeMsg)}\n`);
    } catch {
      process.stdout.write(`${line}\n`);
    }
  });

  child.on("exit", (code) => process.exit(code ?? 0));
  clientRl.on("close", () => {
    if (!child.stdin.destroyed) {
      child.stdin.end();
    }
  });
}
