import { createHash } from "node:crypto";
import { canonicalizeJson } from "./scanner.js";

export interface BreakerCheckResult {
  allowed: boolean;
  reason: string;
  argsHash: string;
  totalCalls: number;
  repeatCount: number;
}

export class CircuitBreaker {
  private totalCalls = 0;
  private readonly recentHashes: string[] = [];
  private trippedReason: string | null = null;

  constructor(
    private readonly maxCallsPerSession: number = 100,
    private readonly maxRepeatedCalls: number = 3,
    private readonly windowSize: number = 12,
  ) {}

  computeArgsHash(toolName: string, args: unknown): string {
    return createHash("sha256")
      .update(`${toolName}:${canonicalizeJson(args ?? {})}`, "utf8")
      .digest("hex");
  }

  check(toolName: string, args: unknown): BreakerCheckResult {
    const argsHash = this.computeArgsHash(toolName, args);

    if (this.trippedReason) {
      return {
        allowed: false,
        reason: `Circuit breaker open: ${this.trippedReason}`,
        argsHash,
        totalCalls: this.totalCalls,
        repeatCount: this.recentHashes.filter((h) => h === argsHash).length,
      };
    }

    this.totalCalls += 1;
    if (this.totalCalls > this.maxCallsPerSession) {
      this.trippedReason = `session call budget exceeded (${this.maxCallsPerSession} max calls)`;
      return {
        allowed: false,
        reason: `Circuit breaker tripped: ${this.trippedReason}`,
        argsHash,
        totalCalls: this.totalCalls,
        repeatCount: 0,
      };
    }

    this.recentHashes.push(argsHash);
    if (this.recentHashes.length > this.windowSize) {
      this.recentHashes.shift();
    }

    const repeatCount = this.recentHashes.filter((h) => h === argsHash).length;
    if (repeatCount >= this.maxRepeatedCalls) {
      this.trippedReason = `runaway loop detected (${repeatCount} identical calls to "${toolName}" in last ${this.windowSize})`;
      return {
        allowed: false,
        reason: `Circuit breaker tripped: ${this.trippedReason}`,
        argsHash,
        totalCalls: this.totalCalls,
        repeatCount,
      };
    }

    return {
      allowed: true,
      reason: "within limits",
      argsHash,
      totalCalls: this.totalCalls,
      repeatCount,
    };
  }

  reset(): void {
    this.totalCalls = 0;
    this.recentHashes.length = 0;
    this.trippedReason = null;
  }

  isTripped(): boolean {
    return this.trippedReason !== null;
  }
}
