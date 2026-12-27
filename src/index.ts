import { readFile, readdir } from "node:fs/promises";
import { join, resolve } from "node:path";

export type Severity = "low" | "medium" | "high";
export interface Rule { name: string; pattern: string; severity?: Severity; flags?: string }
export interface Policy { ignore?: string[]; rules?: Rule[] }
export interface Finding {
  file: string;
  line: number;
  column: number;
  category: string;
  severity: Severity;
  redacted: true;
}
export interface ScanResult { scannedFiles: number; findings: Finding[] }

const defaults: Array<{ category: string; pattern: RegExp; severity: Severity }> = [
  { category: "private-key", pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g, severity: "high" },
  { category: "aws-access-key", pattern: /\bAKIA[0-9A-Z]{16}\b/g, severity: "high" },
  { category: "github-token", pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/g, severity: "high" },
  { category: "api-key", pattern: /\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,})\b/g, severity: "high" },
  { category: "email", pattern: /\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,}\b/gi, severity: "medium" },
  { category: "phone-number", pattern: /\b(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s][2-9]\d{2}[-.\s]\d{4}\b/g, severity: "medium" },
  { category: "us-ssn", pattern: /\b\d{3}-\d{2}-\d{4}\b/g, severity: "high" },
  { category: "environment-secret", pattern: /^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:API[_-]?KEY|SECRET(?:[_-]?(?:ACCESS[_-]?)?KEY)?|TOKEN|PASSWORD|PRIVATE[_-]?KEY|DATABASE_URL)\s*[:=]\s*(?:"(?!your_|changeme|example|<|\$\{?[A-Za-z_])[^"\n]{6,}"|'(?!your_|changeme|example|<|\$\{?[A-Za-z_])[^'\n]{6,}'|(?!your_|changeme|example|<|\$\{?[A-Za-z_])[^\s"'#`]{6,})/gim, severity: "high" },
  // Quoted keys (JSON and similar); only quoted values, so numeric settings stay clean.
  { category: "environment-secret", pattern: /["'][A-Z0-9_]*(?:API[_-]?KEY|SECRET(?:[_-]?(?:ACCESS[_-]?)?KEY)?|TOKEN|PASSWORD|PRIVATE[_-]?KEY|DATABASE_URL)["'][ \t]*:[ \t]*(?:"(?!your_|changeme|example|<|\$\{?[A-Za-z_])[^"\n]{6,}"|'(?!your_|changeme|example|<|\$\{?[A-Za-z_])[^'\n]{6,}')/gi, severity: "high" },
  { category: "sensitive-environment-reference", pattern: /\bprocess\.env\.(?:[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Z0-9_]*)\b/g, severity: "medium" },
  { category: "source-code", pattern: /^[ \t]*(?:function\s+\w+\s*\(|(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|import\s+.+\s+from\s+['"]|SELECT\s+.+\s+FROM\s+\w+)/gm, severity: "low" }
];

function lineAndColumn(text: string, offset: number): { line: number; column: number } {
  const prefix = text.slice(0, offset);
  const line = prefix.split("\n").length;
  return { line, column: offset - prefix.lastIndexOf("\n") };
}

export function scanText(text: string, file = "<stdin>", policy: Policy = {}): Finding[] {
  const ignored = new Set(policy.ignore ?? []);
  const findings: Finding[] = [];
  const addMatches = (category: string, regex: RegExp, severity: Severity) => {
    regex.lastIndex = 0;
    for (const match of text.matchAll(regex)) {
      const location = lineAndColumn(text, match.index ?? 0);
      findings.push({ file, ...location, category, severity, redacted: true });
    }
  };
  for (const rule of defaults) {
    if (!ignored.has(rule.category)) addMatches(rule.category, rule.pattern, rule.severity);
  }
  for (const rule of policy.rules ?? []) {
    if (ignored.has(rule.name)) continue;
    let pattern: RegExp;
    try {
      pattern = new RegExp(rule.pattern, rule.flags ?? "g");
    } catch (error) {
      throw new Error(`Invalid policy rule "${rule.name}": ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!pattern.global) pattern = new RegExp(pattern.source, `${pattern.flags}g`);
    addMatches(rule.name, pattern, rule.severity ?? "medium");
  }
  return findings.sort((a, b) => a.line - b.line || a.column - b.column || a.category.localeCompare(b.category));
}

async function listFiles(path: string, ignored: Set<string>): Promise<string[]> {
  const absolute = resolve(path);
  const entries = await readdir(absolute, { withFileTypes: true });
  const result: string[] = [];
  for (const entry of entries) {
    if (ignored.has(entry.name) || entry.name === ".git" || entry.name === "node_modules") continue;
    const child = join(absolute, entry.name);
    if (entry.isDirectory()) result.push(...await listFiles(child, ignored));
    else if (entry.isFile()) result.push(child);
  }
  return result;
}

export async function scanPaths(paths: string[], policy: Policy = {}): Promise<ScanResult> {
  const files = paths.length ? (await Promise.all(paths.map(async path => {
    try {
      const entries = await readdir(path, { withFileTypes: true });
      return entries ? await listFiles(path, new Set(policy.ignore ?? [])) : [path];
    } catch {
      return [path];
    }
  }))).flat() : [];
  const findings: Finding[] = [];
  for (const file of files) {
    const text = await readFile(file, "utf8");
    findings.push(...scanText(text, file, policy));
  }
  return { scannedFiles: files.length, findings };
}
