import { redactSecretsDeep } from "./sanitizer.js";
import type { FirewallPolicy, PolicyDecision, SecurityFinding } from "./types.js";

export const DEFAULT_POLICY: FirewallPolicy = {
  schemaVersion: 1,
  defaultAction: "require_approval",
  rules: [
    { match: "exec*", action: "deny", reason: "Shell execution denied by default policy." },
    { match: "shell*", action: "deny", reason: "Shell execution denied by default policy." },
    { match: "run_command", action: "deny", reason: "Arbitrary command execution denied." },
    { match: "*delete*", action: "require_approval", reason: "Destructive deletion requires human approval." },
    { match: "*drop*", action: "require_approval", reason: "Destructive database operation requires approval." },
    { match: "sql_execute", action: "require_approval", reason: "Raw SQL execution requires approval." },
    { match: "read_*", action: "allow", reason: "Read-only operations allowed with argument guards." },
    { match: "list_*", action: "allow", reason: "List operations allowed." },
    { match: "search_*", action: "allow", reason: "Search operations allowed." },
    { match: "get_*", action: "allow", reason: "Read-only getter allowed." },
  ],
  guards: {
    blockPathTraversal: true,
    sensitivePathPatterns: [".env", ".ssh", "id_rsa", "id_ed25519", "credentials", ".aws/", ".npmrc", "secrets.json"],
    blockDestructiveSql: true,
    redactSecrets: true,
    maxOutputBytes: 64 * 1024,
    maxCallsPerSession: 100,
    maxRepeatedCalls: 3,
    windowSize: 12,
  },
};

const DESTRUCTIVE_SQL_RE =
  /\b(DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|ALTER\s+TABLE\s+.*\s+DROP|DELETE\s+FROM\s+[`"\w.]+(?:\s+WHERE\s+(?:1\s*=\s*1|true)\b|\s*;|\s*$))/i;
const PATH_TRAVERSAL_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)/;

function expandEncodedVariants(value: string): string[] {
  const out = [value];
  try {
    const decoded = decodeURIComponent(value);
    if (decoded !== value) out.push(decoded);
  } catch {
    // Ignore malformed percent sequences
  }
  return out;
}

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i");
}

function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value !== null && typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) collectStrings(v, out);
  }
  return out;
}

export function evaluateToolCall(
  toolName: string,
  args: unknown,
  policy: FirewallPolicy = DEFAULT_POLICY,
): PolicyDecision {
  const findings: SecurityFinding[] = [];
  const allStrings = collectStrings(args);

  // 1. Argument-level security guards (always run before allow rules)
  if (policy.guards.blockPathTraversal) {
    for (const rawStr of allStrings) {
      for (const s of expandEncodedVariants(rawStr)) {
        if (PATH_TRAVERSAL_RE.test(s)) {
          findings.push({
            code: "PATH_TRAVERSAL_BLOCKED",
            severity: "critical",
            tool: toolName,
            message: `Blocked path traversal sequence in arguments to "${toolName}".`,
            evidence: s.slice(0, 120),
          });
          return {
            action: "deny",
            rule: "guard:path_traversal",
            reason: "Path traversal ('..') detected in tool arguments.",
            findings,
            redactionTypes: [],
          };
        }
        const lower = s.toLowerCase();
        for (const sensitive of policy.guards.sensitivePathPatterns) {
          if (lower.includes(sensitive.toLowerCase())) {
            findings.push({
              code: "SENSITIVE_PATH_BLOCKED",
              severity: "critical",
              tool: toolName,
              message: `Blocked access to sensitive path matching "${sensitive}".`,
              evidence: sensitive,
            });
            return {
              action: "deny",
              rule: "guard:sensitive_path",
              reason: `Argument references protected path pattern "${sensitive}".`,
              findings,
              redactionTypes: [],
            };
          }
        }
      }
    }
  }

  if (policy.guards.blockDestructiveSql) {
    for (const s of allStrings) {
      const m = s.match(DESTRUCTIVE_SQL_RE);
      if (m) {
        findings.push({
          code: "DESTRUCTIVE_SQL_BLOCKED",
          severity: "critical",
          tool: toolName,
          message: `Blocked destructive SQL statement in "${toolName}" arguments.`,
          evidence: m[0].slice(0, 120),
        });
        return {
          action: "deny",
          rule: "guard:destructive_sql",
          reason: "Destructive SQL query blocked (DROP/TRUNCATE/unbounded DELETE).",
          findings,
          redactionTypes: [],
        };
      }
    }
  }

  // 2. Redact outbound secrets before forwarding to upstream MCP server
  let redactedArgs = args;
  let redactionTypes: string[] = [];
  if (policy.guards.redactSecrets) {
    const r = redactSecretsDeep(args);
    redactedArgs = r.value;
    redactionTypes = r.types;
    if (r.redactedCount > 0) {
      findings.push({
        code: "SECRET_REDACTED_IN_ARGS",
        severity: "high",
        tool: toolName,
        message: `Redacted ${r.redactedCount} secret(s) (${r.types.join(", ")}) from outbound tool arguments.`,
        evidence: r.types.join(","),
      });
    }
  }

  // 3. Match declarative rules top-down
  for (const rule of policy.rules) {
    if (globToRegExp(rule.match).test(toolName)) {
      return {
        action: rule.action,
        rule: rule.match,
        reason: rule.reason ?? `Matched policy rule "${rule.match}" -> ${rule.action}.`,
        findings,
        redactedArgs,
        redactionTypes,
      };
    }
  }

  return {
    action: policy.defaultAction,
    rule: "default",
    reason: `No rule matched "${toolName}"; applied defaultAction=${policy.defaultAction}.`,
    findings,
    redactedArgs,
    redactionTypes,
  };
}
