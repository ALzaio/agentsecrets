# agentsecrets

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-green.svg)](#installation)

**Context-aware, zero-dependency secret scanner for AI coding-agent configuration files.**

`agentsecrets` targets the blind spot left by regex and entropy scanners inside repository-committed coding-agent configurations—such as `.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `.codex/config.toml`, `.gemini/settings.local.json`, and 15+ additional agent config paths.

Instead of relying solely on provider key prefixes (`AKIA...`, `ghp_...`, `sk-...`), `agentsecrets` parses config ASTs (JSON, JSONC, TOML, JSONL) and tokenizes embedded shell allowlists with POSIX `shlex` to extract **positional CLI passwords**, **inline environment assignments**, **URL userinfo credentials**, **custom HTTP authorization headers**, and **known provider tokens**, while filtering placeholders and scoring local-dev defaults (`localhost`, `postgres`, `root`, `123456`) into deterministic confidence tiers.

Technical Note: [Technical Paper (PDF)](docs/EXECUTIVE_TECH_REPORT.pdf) · [Markdown](docs/EXECUTIVE_TECH_REPORT.md)

---

## Empirical Summary & Honest Scope

Across two in-memory public GitHub audits (`1,000` repositories in the primary study and `120` fresh repositories with an explicit `50`-file negative-file miss check):

- **1,000-repository audit (`629` pooled union findings across `177` repositories):** `agentsecrets` accounted for **`98.89%`** (`622/629`) of pooled detections (`176/177` repositories), compared to `26.07%` overlap (`164/629`, or `27.19%` upper-bound union share including `7` `Gitleaks`-only hits). Among the `458` findings detected only by `agentsecrets`, `152` were non-local CLI/URL credentials, `19` non-local HTTP auth headers, `6` known provider keys, and `281` `localhost`/default credentials.
- **Fresh 120-repository audit (`25` pooled union findings across `7` repositories):** `agentsecrets` captured `25/25` pooled detections (`19` non-local CLI/URL credentials, `1` OpenAI key, `4` `localhost`/defaults, `1` overlap), while `Gitleaks` captured `1/25` (`4.00%`).
- **Observed misses of `agentsecrets` (known limitations):**
  - Missed `7` findings caught by `Gitleaks` in `1` repository during the 1,000-repo study (`5` `curl-auth-header`, `1` `curl-auth-user`, `1` `generic-api-key`).
  - Flagged `3/50` (`6.0%`) negative targeted files in an independent miss probe (`2` high-entropy command literals and `1` non-standard flag).
  - Missed `sqlcmd -P` inside `.gemini/settings.local.json` (`tools.allowed`) in our unseen blind holdout check.
- **Stage-2 `--decider` caveat:** On `579` unique groups (`622` findings), `--decider` (`perplexity/pplx-decider-v1.3:free` on redacted inputs) achieved `ROC-AUC = 0.9837` against an AI reviewer's redacted-context labels; because both used redacted context and structural features, this reflects **inter-model agreement (partially circular)** pending human validation, rather than live-verified ground truth.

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

Add `ALzaio/agentsecrets@v0.2.0` to `.github/workflows/agentsecrets.yml` to surface findings directly in **GitHub Security -> Code Scanning**:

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

## Pooled Detection & Preliminary Sanity Checks

Full methodology, negative-file miss audit, and caveats are documented in [docs/EXECUTIVE_TECH_REPORT.pdf](docs/EXECUTIVE_TECH_REPORT.pdf).

| Evaluation Set | Scope & Ground Truth | Mode / Tool | Key Result |
| :--- | :--- | :--- | :--- |
| **1,000-Repo Study** (`629` union findings) | Real public GitHub (`agentsecrets` union `Gitleaks`) | `Gitleaks v8.30.1 (stdin)` | `26.07%` overlap (`27.19%` upper-bound share) |
| 1,000-Repo Study (`629` union findings) | Real public GitHub (`agentsecrets` union `Gitleaks`) | `agentsecrets` (`low`) | `98.89%` share (`7` `Gitleaks`-only misses) |
| **120-Repo Honest Audit** (`25` union findings) | Real public GitHub + `50`-file negative audit | `Gitleaks v8.30.1 (stdin)` | `4.00%` share (`1/25`) |
| 120-Repo Honest Audit (`25` union findings) | Real public GitHub + `50`-file negative audit | `agentsecrets` (`low`) | `100.00%` share (`25/25`; `3/50` neg-probe flags) |
| **Unseen `holdout_v2_50`** (synthetic) | `25` real-format / `25` dev-benign | `Gitleaks` vs. `agentsecrets` (`high`) | `40.00%` vs. `96.00%` recall (`0.00%` FPR) |

---

## License

[MIT](LICENSE)
