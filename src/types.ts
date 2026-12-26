export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface McpManifest {
  serverName: string;
  version?: string;
  tools: McpToolDefinition[];
}

export type Severity = "low" | "medium" | "high" | "critical";

export interface SecurityFinding {
  code: string;
  severity: Severity;
  message: string;
  tool?: string;
  evidence?: string;
}

export interface ToolPin {
  name: string;
  sha256: string;
  pinnedAt: string;
}

export interface Lockfile {
  schemaVersion: 1;
  serverName: string;
  generatedAt: string;
  tools: Record<string, ToolPin>;
}

export interface ScanReport {
  serverName: string;
  toolCount: number;
  riskScore: number;
  passed: boolean;
  findings: SecurityFinding[];
  typosquatMatches: Array<{ serverName: string; target: string; distance: number }>;
  rugPulls: Array<{ tool: string; expectedHash: string; actualHash: string }>;
}

export type PolicyAction = "allow" | "deny" | "require_approval";

export interface PolicyRule {
  match: string;
  action: PolicyAction;
  reason?: string;
}

export interface GuardConfig {
  blockPathTraversal: boolean;
  sensitivePathPatterns: string[];
  blockDestructiveSql: boolean;
  redactSecrets: boolean;
  maxOutputBytes: number;
  maxCallsPerSession: number;
  maxRepeatedCalls: number;
  windowSize: number;
}

export interface FirewallPolicy {
  schemaVersion: 1;
  defaultAction: PolicyAction;
  rules: PolicyRule[];
  guards: GuardConfig;
}

export interface RedactionResult {
  text: string;
  redactedCount: number;
  types: string[];
}

export interface SanitizationResult {
  sanitizedText: string;
  riskScore: number;
  blocked: boolean;
  findings: SecurityFinding[];
}

export interface PolicyDecision {
  action: PolicyAction;
  rule: string;
  reason: string;
  findings: SecurityFinding[];
  redactedArgs?: unknown;
  redactionTypes: string[];
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  event:
    | "tool_list_scanned"
    | "rug_pull_detected"
    | "tool_call_allowed"
    | "tool_call_denied"
    | "tool_call_approval_required"
    | "tool_output_sanitized"
    | "tool_output_blocked"
    | "circuit_breaker_tripped";
  serverName: string;
  tool?: string;
  reason: string;
  riskScore?: number;
  findings?: SecurityFinding[];
  argsHash?: string;
  prevHash: string;
  entryHash: string;
}

export interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}
