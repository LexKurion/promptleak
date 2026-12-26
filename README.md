# PromptLeak

Finds likely credentials, personal identifiers, secret environment assignments/references, and source-code fragments in prompts, logs, and MCP transcripts. Scans stdin, files, and recursively traversed directories. Matched text is never included in findings.

## Install

```sh
npm install
npm run build
```

Run directly after building: `node bin/promptleak.ts [paths...]`. The installed command is `promptleak`.

## Usage

```sh
cat transcript.jsonl | node bin/promptleak.ts --json
promptleak prompts/ agent.log --policy promptleak-policy.json
```

Exit code is `1` when a finding exists, `0` when clean, and `2` for an input or configuration error. `--json` emits `{ "scannedFiles": number, "findings": [...] }` with file, line, column, category, severity, and a redaction marker.

## Configuration

Policies are JSON files with category suppressions and custom regular-expression rules:

```json
{
  "ignore": ["source-code"],
  "rules": [{ "name": "internal-token", "pattern": "LX-[A-Z0-9]{24}", "severity": "high" }]
}
```

## Roadmap

- SARIF output and editor integrations
- Organization-managed policy bundles
- Entropy-based credential detection with tunable thresholds
