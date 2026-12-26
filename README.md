<p align="center">
  <img src="https://raw.githubusercontent.com/LexKurion/.github/main/assets/icons/promptleak.svg" width="76" height="76" alt="PromptLeak icon" />
</p>

<h1 align="center">PromptLeak</h1>

<p align="center">Local scanner for credentials, PII, and secret references in prompts, logs & MCP transcripts.</p>

<p align="center">
  <a href="https://github.com/LexKurion/promptleak/actions/workflows/ci.yml"><img src="https://github.com/LexKurion/promptleak/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://www.npmjs.com/package/@lexkurion/promptleak"><img src="https://img.shields.io/npm/v/@lexkurion/promptleak?style=flat-square&color=0ea5e9" alt="npm" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Node-%3E%3D22.18-1d4ed8?style=flat-square&logo=node.js&logoColor=white" alt="Node >=22.18" />
  <img src="https://img.shields.io/badge/Dependencies-0%20runtime-0f172a?style=flat-square" alt="Zero Dependencies" />
  <a href="https://github.com/sponsors/lexkurion"><img src="https://img.shields.io/badge/Sponsor-LexKurion-ea4aaa?style=flat-square&logo=githubsponsors&logoColor=white" alt="Sponsor LexKurion" /></a>
</p>

---

<p align="center">
  <img src="./assets/demo.svg" width="820" alt="PromptLeak secret scanner demo" />
</p>

> Try zero-server in your browser: **[Prompt Leak Scanner](https://www.lexkurion.com/prompt-leak-scanner.html)** · **[.env Redactor & Diff](https://www.lexkurion.com/env-redactor-diff.html)** · Live inside VS Code & Cursor: **[LexKurion AI Guard](https://marketplace.visualstudio.com/items?itemName=lexkurion.lexkurion-ai-guard)**

### Run instantly with `npx`

```bash
npx -y @lexkurion/promptleak .
```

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

---

## Part of the LexKurion Open-Source Suite

Built by **[LexKurion Technology](https://lexkurion.com)** — zero-dependency, MIT-licensed production infrastructure.

- Browse all 12 tools: **[github.com/LexKurion](https://github.com/LexKurion)** · **[lexkurion.com/open-source.html](https://lexkurion.com/open-source.html)**
- Back ongoing maintenance: **[GitHub Sponsors](https://github.com/sponsors/lexkurion)**
