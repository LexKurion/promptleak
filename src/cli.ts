import { flagValue, loadJsonConfig, parseFlags, writeJson } from "./core.ts";
import { scanPaths, scanText, type Policy } from "./index.ts";

async function stdinText(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString("utf8");
}

export async function main(args = process.argv.slice(2)): Promise<void> {
  const { positional, flags } = parseFlags(args);
  if (positional[0] === "help" || flags.has("help")) {
    process.stdout.write("Usage: promptleak [scan] [file|directory ...] [--policy policy.json] [--json]\n");
    return;
  }
  if (positional[0] === "scan") positional.shift();
  const policyPath = flagValue(flags, "policy");
  const policy = loadJsonConfig<Policy>(policyPath, {});
  const paths = positional.filter(path => path !== "-");
  const readStdin = positional.length === 0 || positional.includes("-");
  const fileResult = paths.length ? await scanPaths(paths, policy) : { scannedFiles: 0, findings: [] };
  const stdinFindings = readStdin ? scanText(await stdinText(), "<stdin>", policy) : [];
  const result = {
    scannedFiles: fileResult.scannedFiles + (readStdin ? 1 : 0),
    findings: [...fileResult.findings, ...stdinFindings]
  };
  if (flags.has("json")) writeJson(result);
  else {
    for (const finding of result.findings) {
      process.stdout.write(`${finding.file}:${finding.line}:${finding.column}: ${finding.severity} ${finding.category} [REDACTED]\n`);
    }
    process.stdout.write(`Scanned ${result.scannedFiles} file(s); ${result.findings.length} finding(s).\n`);
  }
  if (result.findings.length) process.exitCode = 1;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(error => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 2;
  });
}
