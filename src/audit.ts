import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalizeJson } from "./scanner.js";
import type { AuditEntry } from "./types.js";

const GENESIS_HASH = "0".repeat(64);

function computeEntryHash(entry: Omit<AuditEntry, "entryHash">): string {
  return createHash("sha256").update(canonicalizeJson(entry), "utf8").digest("hex");
}

export class AuditLedger {
  private seq = 0;
  private lastHash = GENESIS_HASH;
  private readonly entries: AuditEntry[] = [];

  constructor(private readonly filePath?: string) {
    if (filePath) {
      mkdirSync(dirname(filePath), { recursive: true });
      if (existsSync(filePath)) {
        const lines = readFileSync(filePath, "utf8")
          .split(/\r?\n/)
          .filter((l) => l.trim().length > 0);
        for (const line of lines) {
          const parsed = JSON.parse(line) as AuditEntry;
          this.entries.push(parsed);
          this.seq = parsed.seq;
          this.lastHash = parsed.entryHash;
        }
      }
    }
  }

  record(payload: Omit<AuditEntry, "seq" | "timestamp" | "prevHash" | "entryHash">): AuditEntry {
    const base: Omit<AuditEntry, "entryHash"> = {
      seq: this.seq + 1,
      timestamp: new Date().toISOString(),
      prevHash: this.lastHash,
      ...payload,
    };
    const entryHash = computeEntryHash(base);
    const entry: AuditEntry = { ...base, entryHash };

    this.seq = entry.seq;
    this.lastHash = entryHash;
    this.entries.push(entry);

    if (this.filePath) {
      appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, "utf8");
    }

    return entry;
  }

  getEntries(): readonly AuditEntry[] {
    return this.entries;
  }
}

export interface AuditVerificationResult {
  valid: boolean;
  entryCount: number;
  brokenAtSeq?: number;
  error?: string;
}

export function verifyAuditEntries(entries: readonly AuditEntry[]): AuditVerificationResult {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry.seq !== i + 1) {
      return {
        valid: false,
        entryCount: entries.length,
        brokenAtSeq: entry.seq,
        error: `Sequence mismatch at index ${i}: expected seq ${i + 1}, got ${entry.seq}.`,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        entryCount: entries.length,
        brokenAtSeq: entry.seq,
        error: `Broken hash chain at seq ${entry.seq}: prevHash mismatch.`,
      };
    }
    const { entryHash, ...rest } = entry;
    const recomputed = computeEntryHash(rest);
    if (recomputed !== entryHash) {
      return {
        valid: false,
        entryCount: entries.length,
        brokenAtSeq: entry.seq,
        error: `Tampered payload detected at seq ${entry.seq}: entryHash mismatch.`,
      };
    }
    expectedPrev = entryHash;
  }
  return { valid: true, entryCount: entries.length };
}

export function verifyAuditFile(filePath: string): AuditVerificationResult {
  const lines = readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);
  const entries = lines.map((line) => JSON.parse(line) as AuditEntry);
  return verifyAuditEntries(entries);
}
