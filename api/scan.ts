import { createLockfile, scanManifest } from "../src/scanner.js";
import type { Lockfile, McpManifest } from "../src/types.js";

export default function handler(
  req: { method?: string; body?: unknown },
  res: { status: (code: number) => { json: (body: unknown) => void } },
): void {
  if (req.method !== "POST") {
    res.status(405).json({ error: "Method not allowed. Use POST." });
    return;
  }
  try {
    const body = (typeof req.body === "string" ? JSON.parse(req.body) : req.body) as {
      manifest?: McpManifest;
      lockfile?: Lockfile;
    };
    if (!body?.manifest || !Array.isArray(body.manifest.tools)) {
      res.status(400).json({ error: "Provide JSON body with { manifest: { serverName, tools: [...] }, lockfile? }" });
      return;
    }
    const report = scanManifest(body.manifest, body.lockfile);
    const suggestedLockfile = createLockfile(body.manifest);
    res.status(200).json({ report, suggestedLockfile });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Invalid JSON payload." });
  }
}
