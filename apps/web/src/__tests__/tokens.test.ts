import { describe, expect, it } from "vitest";
import { getSeverityToken } from "@shadeguard/ui/tokens";

describe("severity tokens", () => {
  it("returns expected token for critical severity", () => {
    const token = getSeverityToken("critical");
    expect(token.label).toBe("Critical");
    expect(token.barColor).toBe("#ef4444");
  });

  it("falls back to info for unknown severities", () => {
    const token = getSeverityToken("unknown");
    expect(token.label).toBe("Info");
  });
});
