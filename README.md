# agentsecrets

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-green.svg)](#installation)

**Context-aware, zero-dependency secret scanner for AI coding-agent configuration files.**

`agentsecrets` targets the blind spot left by regex and entropy scanners inside repository-committed coding-agent configurations—such as `.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `.codex/config.toml`, `.gemini/settings.local.json`, and 15+ additional agent config paths.

Instead of relying solely on provider key prefixes (`AKIA...`, `ghp_...`, `sk-...`), `agentsecrets` parses config ASTs (JSON, JSONC, TOML, JSONL) and tokenizes embedded shell allowlists with POSIX `shlex` to extract **positional CLI passwords**, **inline environment assignments**, **URL userinfo credentials**, **custom HTTP authorization headers**, and **known provider tokens**, while filtering placeholders and scoring local-dev defaults (`localhost`, `postgres`, `root`, `123456`) into deterministic confidence tiers.

📄 **Technical Paper:** [Executive Research Paper (PDF)](docs/EXECUTIVE_TECH_REPORT.pdf) · [Markdown](docs/EXECUTIVE_TECH_REPORT.md)

---

## Why `agentsecrets`?

In a 1,000-repository public GitHub study (`600` unbiased + `400` targeted repositories, `622` blind-adjudicated findings), **Gitleaks v8.30.1** missed **100%** of positional `cmd_flag_p` (`37/37`) and `cmd_flag_mysql_p` (`11/11`) exposures and achieved `41.35%` finding recall overall—while `agentsecrets` recovered `95.78%` offline (`--min-confidence high`) and reached **`95.65%` precision / `94.22%` F1** (`0.97%` repo FPR across 1,000 repositories) with its optional privacy-preserving Stage-2 triage (`--decider --decider-threshold 0.7`, `ROC-AUC = 0.9837`).

---

## Installation

```bash
pip install git+https://github.com/ALzaio/agentsecrets.git
```

Or install locally in editable mode:

```bash
git clone https://github.com/ALzaio/agentsecrets.git
cd agentsecrets
pip install -e .
```

Verify installation:

```bash
agentsecrets --version
# agentsecrets 0.2.0
```

---

## CLI Usage

```bash
# Scan a directory or single config file (exit 0 clean, 1 findings, 2 error)
agentsecrets scan . --min-confidence high

# Emit SARIF v2.1.0 for GitHub Code Scanning
agentsecrets scan . --min-confidence high --sarif > agentsecrets.sarif

# Scan git commit history completely in memory (zero disk checkouts)
agentsecrets scan . --git-history --min-confidence medium

# Scan git-staged agent files in memory via `git show :path`
agentsecrets pre-commit --repo .

# Install local `.git/hooks/pre-commit`
agentsecrets install-hook --repo .

# Check or apply recommended `.gitignore` entries
agentsecrets gitignore --repo . --apply

# Create and use a redacted sha256 baseline (never stores raw secrets)
agentsecrets baseline . --out .agentsecrets-baseline.json
agentsecrets scan . --baseline .agentsecrets-baseline.json
```

### Optional Privacy-Preserving Stage-2 Triage (`--decider`)

```bash
OPENROUTER_API_KEY=... agentsecrets scan . --decider --decider-threshold 0.7
```

- Uses `perplexity/pplx-decider-v1.3:free` over OpenRouter's `/api/alpha/decisions` endpoint (batched 8 findings per request; refuses non-`:free` models unless `AGENTSECRETS_ALLOW_PAID=1`).
- **Privacy-safe by construction:** `_serialize_finding_safe()` transmits only masked previews (`ab***`), redacted context lines, rule metadata, and 6 structural `FindingFeatures` (`length`, `char_classes`, `entropy`, `targets_localhost`, `is_common_default`, `has_placeholder_stem`). **Raw secret bytes never leave the host.**

---

## GitHub Actions Integration

Add `ALzaio/agentsecrets@v0.2.0` to `.github/workflows/agentsecrets.yml` to surface findings directly in **GitHub Security → Code Scanning**:

```yaml
name: Agent Secrets Scan
on: [push, pull_request]

jobs:
  agentsecrets:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: ALzaio/agentsecrets@v0.2.0
        with:
          min-confidence: high
          sarif-file: agentsecrets.sarif
          fail-on-findings: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agentsecrets.sarif
```

---

## `pre-commit` Hook Integration

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/ALzaio/agentsecrets
    rev: v0.2.0
    hooks:
      - id: agentsecrets
```

---

## Supported Target Files

- **Claude Code / Desktop:** `.claude/settings.json`, `.claude/settings.local.json`, `.claude.json`, `claude_desktop_config.json`
- **MCP:** `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp_config.json`, `.roo/mcp.json`, `.cline/mcp_settings.json`, `.amazonq/mcp.json`, `.github/copilot/mcp.json`
- **Codex / Gemini / Other Agents:** `.codex/config.toml`, `.codex/config.json`, `.codex/settings.json`, `.gemini/settings.json`, `.gemini/settings.local.json`, `.continue/config.json`, `.zed/settings.json`, `.opencode/config.json`, `opencode.json`
- **Transcripts (opt-in via `--include-transcripts`):** `.jsonl` logs under `.claude/`, `.codex/`, and `.gemini/`

---

## Privacy & Redaction Guarantees

- **Zero raw secrets stored or emitted:** `Finding` objects, text, JSON, SARIF, and baseline files never store raw secret values.
- **Masked previews & context sanitization:** Secrets are masked as `ab***` (`***` if length `< 4`), and every secret on a compound command line is redacted from `context`.
- **Zero live probing:** `agentsecrets` never validates or probes credentials against external services.

---

## Evaluation Summary

Full methodology, charts, and ablations are in [docs/EXECUTIVE_TECH_REPORT.pdf](docs/EXECUTIVE_TECH_REPORT.pdf).

| Benchmark / Study | Mode / Tool | Precision | Recall | F1 | Clean / Repo FPR |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`bench_sealed`** (30 repos, 31 secrets) | `Gitleaks v8.30.1` | 100.00% | 19.35% | — | 0.00% |
| `bench_sealed` (30 repos, 31 secrets) | **`agentsecrets` (`low`)** | **100.00%** | **96.77%** | — | **0.00%** |
| **`holdout_v2_50`** (unseen blind, 50 cases) | `Gitleaks v8.30.1` | 100.00% | 40.00% | 57.14% | 0.00% |
| `holdout_v2_50` (unseen blind, 50 cases) | **`agentsecrets --min-confidence high`** | **100.00%** | **96.00%** | **97.96%** | **0.00%** |
| `holdout_v2_50` (unseen blind, 50 cases) | **`agentsecrets --decider`** (`P >= 0.5`) | **100.00%** | **96.00%** | **97.96%** | **0.00%** |
| **1,000-Repo Study** (622 findings, 237 true leaks) | `Gitleaks v8.30.1 (stdin)` | 59.76% | 41.35% | 48.88% | — |
| 1,000-Repo Study (622 findings, 237 true leaks) | `agentsecrets --min-confidence high` | 72.76% | 95.78% | 82.70% | 3.88% repo FPR |
| 1,000-Repo Study (622 findings, 237 true leaks) | **`agentsecrets --decider`** (`P >= 0.5`) | **87.84%** | **94.51%** | **91.06%** | **1.94% repo FPR** |
| 1,000-Repo Study (622 findings, 237 true leaks) | **`agentsecrets --decider`** (`P >= 0.7`) | **95.65%** | **92.83%** | **94.22%** | **0.97% repo FPR** |

---

## License

[MIT](LICENSE)
