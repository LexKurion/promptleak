import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanPaths, scanText } from "../src/index.ts";

test("detects common secrets, PII, and configured rules without returning matched values", () => {
  const findings = scanText("mail a.person@example.com\nOPENAI_API_KEY=AKIA1234567890ABCDEF\ncall 415-555-0123\ncustomer 123-45-6789 CUST-12345", "prompt.txt", {
    rules: [{ name: "internal-id", pattern: "CUST-[0-9]{5}" }]
  });
  assert.deepEqual(findings.map(item => item.category), ["email", "environment-secret", "aws-access-key", "phone-number", "us-ssn", "internal-id"]);
  assert.ok(findings.every(item => item.redacted));
  assert.equal(JSON.stringify(findings).includes("a.person@example.com"), false);
});

test("detects source fragments and sensitive environment references", () => {
  const findings = scanText("const apiKey = process.env.OPENAI_API_KEY;\nfunction runTask() { return true; }");
  assert.ok(findings.some(finding => finding.category === "sensitive-environment-reference"));
  assert.ok(findings.some(finding => finding.category === "source-code"));
});

test("scans a file and recursively scans directories while skipping generated folders", async () => {
  const dir = await mkdtemp(join(tmpdir(), "promptleak-"));
  try {
    await mkdir(join(dir, "node_modules"));
    await writeFile(join(dir, "prompt.txt"), "key: sk-abcdefghijklmnopqrstuvwxyz123456");
    await writeFile(join(dir, "node_modules", "ignored.txt"), "x@y.example");
    const result = await scanPaths([dir]);
    assert.equal(result.scannedFiles, 1);
    assert.equal(result.findings[0]?.category, "api-key");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
