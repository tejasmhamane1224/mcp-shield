# mcp-shield

Zero-dependency runtime firewall, rug-pull scanner, indirect prompt-injection sanitizer, circuit breaker, and SHA-256 hash-chained audit proxy for **Model Context Protocol (MCP)** servers.

## Why It Exists
Teams connecting AI agents to MCP servers hit four production failures that prompts cannot fix:
1. **Tool-description rug pulls & typosquatting** (`mcp-server-postgress` or silently mutated tool schemas after install).
2. **Indirect prompt injection via tool outputs** (poisoned emails, web pages, PR comments, or invisible Unicode hijacking tool control flow).
3. **Secret leakage & destructive tool calls** (`.env` / SSH reads, `DROP TABLE`, outbound shell exec, raw API keys entering LLM context).
4. **Runaway agent loops & black-box audits** (infinite repeated tool calls burning API spend with no tamper-evident trail).

## Architecture
- `src/scanner.ts` — Canonical SHA-256 tool schema pinning (`mcp-shield.lock.json`), rug-pull drift detection, Levenshtein typosquat detector, and hidden tool-description injection scanner.
- `src/policy.ts` — Declarative glob policy engine (`allow` / `deny` / `require_approval`) + pre-rule guards for path traversal (`..`), sensitive paths (`.env`, `.ssh`, `.aws/`), and destructive SQL.
- `src/sanitizer.ts` — Invisible/bidi Unicode stripper, indirect prompt-injection neutralizer, markdown image exfil blocker, and deep secret redactor (AWS, OpenAI, Anthropic, GitHub, Stripe, JWT, private keys).
- `src/breaker.ts` — Per-session call budget and sliding-window `(tool, canonicalArgs)` hash cycle detector.
- `src/audit.ts` — Append-only SHA-256 hash-chained JSONL audit ledger with cryptographic chain verifier (`verify-audit`).
- `src/proxy.ts` — Live JSON-RPC 2.0 `stdio` firewall proxy wrapping any upstream MCP server command.

## Quick Start
```bash
npm install
npm run build
npm test
npm run demo
```

## CLI Usage
```bash
# Pin an approved MCP tool manifest (prevents rug pulls)
node dist/src/cli.js pin manifest.json --out mcp-shield.lock.json

# Statically scan a manifest against a lockfile
node dist/src/cli.js scan manifest.json --lock mcp-shield.lock.json

# Wrap any live stdio MCP server with the runtime firewall
node dist/src/cli.js proxy --policy examples/default-policy.json --lock mcp-shield.lock.json --audit audit.jsonl -- npx some-mcp-server

# Cryptographically verify the append-only audit chain
node dist/src/cli.js verify-audit audit.jsonl
```

## License
MIT
