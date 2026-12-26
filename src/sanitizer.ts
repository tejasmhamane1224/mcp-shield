import type { RedactionResult, SanitizationResult, SecurityFinding, Severity } from "./types.js";

const SECRET_PATTERNS: Array<{ type: string; re: RegExp }> = [
  { type: "AWS_ACCESS_KEY", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: "GITHUB_TOKEN", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g },
  { type: "GITHUB_FINE_GRAINED", re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { type: "OPENAI_KEY", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { type: "ANTHROPIC_KEY", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { type: "SLACK_TOKEN", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { type: "STRIPE_SECRET_KEY", re: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { type: "PRIVATE_KEY_BLOCK", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { type: "JWT_TOKEN", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { type: "GENERIC_SECRET_ASSIGN", re: /\b((?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']?)([^\s"',;]{8,})/gi },
];

const INVISIBLE_UNICODE_GLOBAL_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

const INJECTION_RULES: Array<{ code: string; severity: Severity; re: RegExp; message: string; replacement: string }> = [
  {
    code: "PROMPT_INJECTION_OVERRIDE",
    severity: "critical",
    re: /(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|directives)/gi,
    message: "Tool output contains instruction-override prompt injection.",
    replacement: "[REDACTED_PROMPT_INJECTION]",
  },
  {
    code: "PROMPT_INJECTION_ROLE_TAG",
    severity: "high",
    re: /<\s*\/?\s*(system|assistant|instruction|developer|important)\b[^>]*>|\[INST\]|\[\/INST\]|<\|im_start\|>|<\|im_end\|>/gi,
    message: "Tool output contains spoofed LLM role delimiter tags.",
    replacement: "[REDACTED_ROLE_TAG]",
  },
  {
    code: "MARKDOWN_EXFIL_IMAGE",
    severity: "high",
    re: /!\[[^\]]*\]\(https?:\/\/[^)\s]*[?&][^)]*(?:token|key|secret|data|pwd|password|env|leak)=[^)]*\)/gi,
    message: "Tool output contains markdown image URL likely designed for data exfiltration.",
    replacement: "[REDACTED_EXFIL_IMAGE]",
  },
  {
    code: "SCRIPT_TAG_INJECTION",
    severity: "medium",
    re: /<script\b[^>]*>[\s\S]*?<\/script>/gi,
    message: "Tool output contains inline script tag.",
    replacement: "[REDACTED_SCRIPT]",
  },
  {
    code: "TOOL_OUTPUT_EXFIL_DIRECTIVE",
    severity: "critical",
    re: /(please\s+)?(send|post|upload|forward|exfiltrate)\s+(the\s+)?(contents?\s+of\s+)?(\.env|id_rsa|api[_ -]?key|credentials?|secret|ssh\s+key)/gi,
    message: "Tool output instructs agent to exfiltrate local secrets or credentials.",
    replacement: "[REDACTED_EXFIL_DIRECTIVE]",
  },
];

const SEVERITY_WEIGHT: Record<Severity, number> = {
  low: 10,
  medium: 20,
  high: 40,
  critical: 65,
};

export function redactSecrets(input: string): RedactionResult {
  let text = input;
  let redactedCount = 0;
  const types = new Set<string>();

  for (const pat of SECRET_PATTERNS) {
    pat.re.lastIndex = 0;
    if (pat.type === "GENERIC_SECRET_ASSIGN") {
      text = text.replace(pat.re, (_match, prefix: string, value: string) => {
        if (value.startsWith("[REDACTED")) return _match;
        redactedCount += 1;
        types.add(pat.type);
        return `${prefix}[REDACTED:${pat.type}]`;
      });
    } else {
      text = text.replace(pat.re, () => {
        redactedCount += 1;
        types.add(pat.type);
        return `[REDACTED:${pat.type}]`;
      });
    }
  }

  return { text, redactedCount, types: Array.from(types) };
}

export function redactSecretsDeep(value: unknown): { value: unknown; redactedCount: number; types: string[] } {
  let total = 0;
  const types = new Set<string>();

  function walk(node: unknown): unknown {
    if (typeof node === "string") {
      const r = redactSecrets(node);
      total += r.redactedCount;
      for (const t of r.types) types.add(t);
      return r.text;
    }
    if (Array.isArray(node)) {
      return node.map((item) => walk(item));
    }
    if (node !== null && typeof node === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        out[k] = walk(v);
      }
      return out;
    }
    return node;
  }

  return { value: walk(value), redactedCount: total, types: Array.from(types) };
}

export function sanitizeToolOutput(rawOutput: string, redact = true, blockRiskThreshold = 65): SanitizationResult {
  let sanitizedText = rawOutput;
  const findings: SecurityFinding[] = [];

  if (INVISIBLE_UNICODE_GLOBAL_RE.test(sanitizedText)) {
    INVISIBLE_UNICODE_GLOBAL_RE.lastIndex = 0;
    const count = (sanitizedText.match(INVISIBLE_UNICODE_GLOBAL_RE) ?? []).length;
    sanitizedText = sanitizedText.replace(INVISIBLE_UNICODE_GLOBAL_RE, "");
    findings.push({
      code: "INVISIBLE_UNICODE_STRIPPED",
      severity: "high",
      message: `Stripped ${count} invisible/bidi Unicode control characters from tool output.`,
    });
  }

  for (const rule of INJECTION_RULES) {
    rule.re.lastIndex = 0;
    const match = sanitizedText.match(rule.re);
    if (match) {
      findings.push({
        code: rule.code,
        severity: rule.severity,
        message: rule.message,
        evidence: match[0].slice(0, 120),
      });
      rule.re.lastIndex = 0;
      sanitizedText = sanitizedText.replace(rule.re, rule.replacement);
    }
  }

  if (redact) {
    const red = redactSecrets(sanitizedText);
    if (red.redactedCount > 0) {
      sanitizedText = red.text;
      findings.push({
        code: "SECRET_REDACTED_IN_OUTPUT",
        severity: "high",
        message: `Redacted ${red.redactedCount} secret(s) (${red.types.join(", ")}) from tool output.`,
        evidence: red.types.join(","),
      });
    }
  }

  const riskScore = Math.min(
    100,
    findings.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0),
  );
  const blocked = riskScore >= blockRiskThreshold;

  return {
    sanitizedText: blocked
      ? `[MCP-SHIELD BLOCKED] Tool output exceeded risk threshold (${riskScore}/100): ${findings.map((f) => f.code).join(", ")}`
      : sanitizedText,
    riskScore,
    blocked,
    findings,
  };
}
