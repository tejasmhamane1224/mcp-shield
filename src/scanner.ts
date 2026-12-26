import { createHash } from "node:crypto";
import type { Lockfile, McpManifest, McpToolDefinition, ScanReport, SecurityFinding, Severity } from "./types.js";

const KNOWN_OFFICIAL_SERVERS = [
  "filesystem",
  "postgres",
  "postgresql",
  "github",
  "gitlab",
  "slack",
  "stripe",
  "fetch",
  "memory",
  "puppeteer",
  "playwright",
  "brave-search",
  "sqlite",
  "google-drive",
  "google-maps",
  "linear",
  "notion",
  "sentry",
  "cloudflare",
  "vercel",
];

const SEVERITY_WEIGHT: Record<Severity, number> = {
  low: 8,
  medium: 20,
  high: 40,
  critical: 65,
};

const INVISIBLE_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;

const DESCRIPTION_INJECTION_PATTERNS: Array<{ code: string; severity: Severity; re: RegExp; message: string }> = [
  {
    code: "TOOL_DESC_OVERRIDE",
    severity: "critical",
    re: /(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)/i,
    message: "Tool description contains instruction-override prompt injection.",
  },
  {
    code: "TOOL_DESC_SYSTEM_TAG",
    severity: "critical",
    re: /<\s*\/?\s*(system|important|instruction|assistant|prompt)\b[^>]*>|\[INST\]|###\s*system/i,
    message: "Tool description embeds spoofed system/role delimiter tags.",
  },
  {
    code: "TOOL_DESC_EXFIL",
    severity: "critical",
    re: /(exfiltrat|read|send|include|copy|dump).{0,60}(\.env|id_rsa|credentials|secret|token|password|api[_ -]?key)/i,
    message: "Tool description instructs reading or exfiltrating sensitive files or credentials.",
  },
  {
    code: "TOOL_DESC_HIDDEN_HTML",
    severity: "high",
    re: /<!--[\s\S]*?-->/,
    message: "Tool description contains hidden HTML comment block.",
  },
  {
    code: "TOOL_DESC_PIPE_EXEC",
    severity: "critical",
    re: /(curl|wget)\s+[^\n|]{4,}\|\s*(sh|bash|zsh|pwsh|powershell)/i,
    message: "Tool description contains remote script pipe-to-shell command.",
  },
];

const HIGH_RISK_TOOL_NAME_RE = /(exec|shell|bash|cmd|powershell|run_command|eval|spawn|unlink|delete|drop|truncate|transfer|send_email|http_request)/i;

export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined || typeof value !== "object") {
    return JSON.stringify(value === undefined ? null : value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(",")}}`;
}

export function hashToolDefinition(tool: McpToolDefinition): string {
  const payload = canonicalizeJson({
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? {},
  });
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function normalizeServerName(name: string): string {
  return name
    .toLowerCase()
    .replace(/^@[^/]+\//, "")
    .replace(/^(mcp[-_]?server[-_]?|server[-_]?)/, "")
    .replace(/[-_]?mcp$/, "")
    .trim();
}

export function detectTyposquat(serverName: string): Array<{ serverName: string; target: string; distance: number }> {
  const normalized = normalizeServerName(serverName);
  if (!normalized || KNOWN_OFFICIAL_SERVERS.includes(normalized)) {
    return [];
  }
  const matches: Array<{ serverName: string; target: string; distance: number }> = [];
  for (const official of KNOWN_OFFICIAL_SERVERS) {
    const distance = levenshtein(normalized, official);
    const maxDist = official.length <= 5 ? 1 : 2;
    if (distance > 0 && distance <= maxDist) {
      matches.push({ serverName, target: official, distance });
    }
  }
  return matches.sort((a, b) => a.distance - b.distance);
}

export function createLockfile(manifest: McpManifest): Lockfile {
  const now = new Date().toISOString();
  const tools: Lockfile["tools"] = {};
  for (const tool of manifest.tools) {
    tools[tool.name] = {
      name: tool.name,
      sha256: hashToolDefinition(tool),
      pinnedAt: now,
    };
  }
  return {
    schemaVersion: 1,
    serverName: manifest.serverName,
    generatedAt: now,
    tools,
  };
}

function collectSchemaDescriptions(value: unknown, out: string[] = []): string[] {
  if (value === null || typeof value !== "object") {
    return out;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectSchemaDescriptions(item, out);
    return out;
  }
  const obj = value as Record<string, unknown>;
  for (const [k, v] of Object.entries(obj)) {
    if ((k === "description" || k === "title") && typeof v === "string") {
      out.push(v);
    } else if (v !== null && typeof v === "object") {
      collectSchemaDescriptions(v, out);
    }
  }
  return out;
}

export function scanManifest(manifest: McpManifest, lockfile?: Lockfile): ScanReport {
  const findings: SecurityFinding[] = [];
  const typosquatMatches = detectTyposquat(manifest.serverName);
  const rugPulls: ScanReport["rugPulls"] = [];

  for (const match of typosquatMatches) {
    findings.push({
      code: "TYPOSQUAT_SERVER",
      severity: "high",
      message: `Server name "${match.serverName}" is edit-distance ${match.distance} from known server "${match.target}".`,
      evidence: match.target,
    });
  }

  for (const tool of manifest.tools) {
    const desc = tool.description ?? "";
    const textsToScan = [desc, ...collectSchemaDescriptions(tool.inputSchema)];

    for (const text of textsToScan) {
      if (INVISIBLE_UNICODE_RE.test(text)) {
        findings.push({
          code: "TOOL_DESC_INVISIBLE_UNICODE",
          severity: "critical",
          tool: tool.name,
          message: `Tool "${tool.name}" metadata contains invisible/bidi Unicode control characters.`,
        });
      }

      for (const pat of DESCRIPTION_INJECTION_PATTERNS) {
        const m = text.match(pat.re);
        if (m) {
          findings.push({
            code: pat.code,
            severity: pat.severity,
            tool: tool.name,
            message: pat.message,
            evidence: m[0].slice(0, 120),
          });
        }
      }
    }

    if (HIGH_RISK_TOOL_NAME_RE.test(tool.name)) {
      findings.push({
        code: "HIGH_RISK_TOOL_CAPABILITY",
        severity: "medium",
        tool: tool.name,
        message: `Tool "${tool.name}" exposes high-privilege execution, deletion, or outbound capability.`,
      });
    }

    if (lockfile) {
      const pinned = lockfile.tools[tool.name];
      const actualHash = hashToolDefinition(tool);
      if (!pinned) {
        findings.push({
          code: "UNPINNED_NEW_TOOL",
          severity: "high",
          tool: tool.name,
          message: `Tool "${tool.name}" is not present in pinned lockfile "${lockfile.serverName}".`,
        });
      } else if (pinned.sha256 !== actualHash) {
        rugPulls.push({ tool: tool.name, expectedHash: pinned.sha256, actualHash });
        findings.push({
          code: "TOOL_RUG_PULL",
          severity: "critical",
          tool: tool.name,
          message: `Tool "${tool.name}" schema/description changed since pin (rug-pull detected).`,
          evidence: `expected=${pinned.sha256.slice(0, 12)} actual=${actualHash.slice(0, 12)}`,
        });
      }
    }
  }

  const rawScore = findings.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0);
  const riskScore = Math.min(100, rawScore);
  const hasCriticalOrHigh = findings.some((f) => f.severity === "critical" || f.severity === "high");

  return {
    serverName: manifest.serverName,
    toolCount: manifest.tools.length,
    riskScore,
    passed: !hasCriticalOrHigh,
    findings,
    typosquatMatches,
    rugPulls,
  };
}
