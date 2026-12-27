import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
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

test("--json before a path still scans the path", async () => {
  const dir = await mkdtemp(join(tmpdir(), "promptleak-"));
  try {
    await writeFile(join(dir, "leak.txt"), `token ghp_${"A".repeat(36)}`);
    const bin = new URL("../bin/promptleak.ts", import.meta.url).pathname;
    const run = spawnSync(process.execPath, [bin, "--json", dir], { input: "", encoding: "utf8" });
    assert.equal(run.status, 1);
    assert.equal(JSON.parse(run.stdout).findings[0].category, "github-token");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("detects quoted JSON secret keys and encrypted or PGP key headers", () => {
  const categories = (text: string) => scanText(text).map(f => f.category);
  assert.deepEqual(categories('  "OPENAI_API_KEY": "abcdefgh12345678",'), ["environment-secret"]);
  assert.deepEqual(categories('{"env":{"API_KEY":"abcdefgh12345678"}}'), ["environment-secret"]);
  assert.deepEqual(categories("-----BEGIN ENCRYPTED PRIVATE KEY-----"), ["private-key"]);
  assert.deepEqual(categories("-----BEGIN PGP PRIVATE KEY BLOCK-----"), ["private-key"]);
});

test("ordinary text and placeholders stay clean", () => {
  assert.deepEqual(scanText([
    "token count = 1200",
    "API_KEY=${OPENAI_API_KEY}",
    'PASSWORD="$DB_PASSWORD"',
    '  "API_KEY": "${API_KEY}",',
    '  "max_token": 100000,',
    '  "token_count": "123456789",'
  ].join("\n")), []);
});

test("stays fast on large blank and dotted input", () => {
  for (const text of ["\n".repeat(200_000), "a.".repeat(100_000)]) {
    const start = performance.now();
    scanText(text);
    assert.ok(performance.now() - start < 1500);
  }
});
