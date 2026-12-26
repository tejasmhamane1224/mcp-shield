import { sanitizeToolOutput } from "../src/sanitizer.js";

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
      text?: string;
      redactSecrets?: boolean;
      blockThreshold?: number;
    };
    if (typeof body?.text !== "string") {
      res.status(400).json({ error: "Provide JSON body with { text: string }" });
      return;
    }
    const result = sanitizeToolOutput(body.text, body.redactSecrets ?? true, body.blockThreshold ?? 65);
    res.status(200).json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Invalid JSON payload." });
  }
}
