# `agentsecrets v0.2.0`: Positional and Contextual Secret Detection in AI Coding-Agent Configurations

**A 1,000-Repository Empirical Study, Blind Holdout Evaluation, and Privacy-Preserving Decision-Model Ablation**

**Author / Affiliation:** Security Lab · `agentsecrets v0.2.0`  
**Date:** December 2026

---

## Abstract

AI coding assistants routinely persist shell command allowlists, Model Context Protocol (MCP) server environment maps, database connection strings, and remote authorization headers inside repository-adjacent configuration files (`.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp_config.json`, `.codex/config.toml`, and `.gemini/settings.local.json`). Unlike application source code, these files frequently embed positional command-line passwords (`PGPASSWORD=...`, `sshpass -p ...`, `mysql -p...`, `redis-cli -a ...`), unprefixed URL userinfo, and generic HTTP bearer headers that lack vendor key prefixes and exhibit moderate Shannon entropy. Consequently, conventional secret scanners incur substantial recall deficits while naive keyword heuristics flood security queues with local development defaults (`localhost`, `postgres:postgres`, `${ENV_VAR}`).

We present `agentsecrets v0.2.0`, a zero-dependency Python 3.11+ static scanner combining structural JSON/JSONC/TOML/JSONL abstract syntax tree (AST) extraction, POSIX `shlex` shell command tokenization, five contextual rule families, deterministic confidence scoring, SARIF v2.1.0 reporting, in-memory `--git-history` scanning, and an optional redacted-only Stage-2 decision gate (`--decider` backed by `perplexity/pplx-decider-v1.3:free`). Across controlled benchmarks (`bench_dev`, `bench_sealed`), `agentsecrets` improves secret recall by **+400.0% relative lift** on `bench_sealed` (`96.77%` vs. `19.35%` for `Gitleaks v8.30.1` and `12.90%` for `TruffleHog v3.100.1`) with `0.00%` clean false-positive rate (FPR). On an unseen post-freeze blind holdout (`holdout_v2_50`, `post_hoc_tuning = false`), both `--min-confidence high` and `--decider` achieve **`96.00%` recall, `100.00%` precision, `97.96%` F1, and `0.00%` FPR** (`Gitleaks`: `40.00%` recall). In a zero-disk-write empirical study of **1,000 public GitHub repositories** (`622` blind-adjudicated findings across `579` unique groups), unbiased Arm 1 (`600` repositories) establishes a real-world true-leak prevalence of **`1.67%` (`10/600` repositories)**, where offline `high` achieves `100.00%` recall and precision compared to `70.00%` repository recall for `Gitleaks`. Across all `1,000` repositories, Stage-2 `--decider` achieves **`ROC-AUC = 0.9837`**, removes **`91.95%`** of raw false positives (`354/385`) and **`63.53%`** of `high`-tier false positives (`54/85`), and reaches **`95.65%` precision and `94.22%` F1** (`2.60%` finding FPR; `0.97%` repo FPR) at threshold `P >= 0.7` without ever transmitting raw secret bytes.

**Index Terms**—Secret detection, AI coding agents, Model Context Protocol, positional CLI parsing, static analysis, privacy-preserving triage, empirical security.

---

## 1. Introduction

Interactive AI coding assistants—including Claude Code, Cursor, Windsurf, OpenAI Codex CLI, Google Gemini CLI, and VS Code / GitHub Copilot MCP integrations—execute shell diagnostics and invoke external Model Context Protocol (MCP) tools on a developer's behalf. To streamline repeated approvals and configure local tool servers, these clients write structured permission allowlists and server definitions into predictable project-scoped configuration files. When developers commit those files to version control, ephemeral session tokens, database credentials, and remote API keys are exposed alongside repository source code.

Existing credential-hygiene ecosystems address adjacent surfaces while leaving repository-committed agent configurations largely unguarded. Transcript cleaners (such as `shhh` and `agent-sweep`) target local home-directory session logs and explicitly exclude `settings.json` and `settings.local.json`. Conversely, general-purpose secret scanners such as `Gitleaks v8.30.1` [2] and `TruffleHog v3.100.1` [3] rely heavily on vendor-specific token prefixes (e.g., `AKIA`, `ghp_`, `sk-ant-`) and character-level Shannon entropy. In agent permission allowlists, however, credentials appear predominantly inside positional shell invocations (`sshpass -p <pw>`, `mysql -u root -p<pw>`), inline environment assignments (`PGPASSWORD=<pw> psql ...`), database connection strings (`postgres://user:pass@host/db`), and generic HTTP `Authorization: Bearer` headers.

To quantify and close this blind spot, we developed `agentsecrets v0.2.0` and evaluated it across controlled benchmarks, a strictly post-freeze blind holdout, and a 1,000-repository public GitHub study. This paper makes four contributions:

1. **Structural & Positional Detection Engine:** We design a zero-dependency Python 3.11+ AST and POSIX `shlex` scanner spanning 22 agent configuration path patterns, five contextual rule families, deterministic confidence scoring (`low`, `medium`, `high`), SARIF v2.1.0 export [4], and in-memory `--git-history` auditing.
2. **Controlled & Unseen Holdout Validation:** We demonstrate `100.00%` secret recall on `bench_dev` (`70` repos, `57` secrets) and `96.77%` secret recall on `bench_sealed` (`30` repos, `31` secrets; `+400.0%` relative lift over `Gitleaks`), while generalizing to an unseen blind holdout (`holdout_v2_50`) at `96.00%` recall, `100.00%` precision, and `97.96%` F1 (`0.00%` FPR).
3. **1,000-Repository Empirical Measurement:** Using a strict zero-disk-write protocol (`561.66 s` runtime, `0` fetch errors), we measure an unbiased ecosystem leak prevalence of **`1.67%`** (`10/600` repositories in Arm 1) and show across `1,000` repositories (`622` blind-adjudicated findings) that `Gitleaks v8.30.1` misses `100%` of positional `cmd_flag_p` (`37/37`) and `cmd_flag_mysql_p` (`11/11`) hits, achieving only `41.35%` finding recall (`43.84%` repo recall).
4. **Privacy-Preserving Stage-2 Triage Ablation:** We evaluate a redacted-only decision gate (`--decider` via `perplexity/pplx-decider-v1.3:free`) that transmits only `ab***` previews, masked context, and six structural features—achieving `ROC-AUC = 0.9837`, cutting raw false positives by `91.95%` and `high`-tier false positives by `63.53%`, and reaching `95.65%` finding precision (`94.22%` F1) at `P >= 0.7`.

---

## 2. Background and Threat Model

### 2.1 Credential Exposure Mechanics in Agent Configurations

When an AI coding agent requests permission to run a diagnostic command or connect to an external MCP tool server [5], the client frequently records the invocation verbatim. In Claude Code, approved shell commands are stored inside `.claude/settings.local.json` under `permissions.allow` (for example, `"Bash(PGPASSWORD=... psql -h ...)"`). Similarly, MCP-compatible clients store server `env` dictionaries, remote SSE/HTTP `headers`, and authenticated URLs inside `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp_config.json`, `.codex/config.toml`, and `.gemini/settings.local.json`.

Prior-art defenses fail across this surface for two complementary reasons:

- **Transcript Scrubbers Exclude Settings Files:** Local log cleaners operate on `~/.claude/projects` or `~/.codex/sessions` JSONL histories and explicitly skip `settings.json` and `settings.local.json` so they do not break tool permissions.
- **Regex/Entropy Scanners Miss Contextual Idioms:** Traditional scanners expect high-entropy vendor-prefixed strings in source files [1]. Inside agent configs, secrets are often short or human-chosen (`12–20` characters), lack vendor prefixes, and derive their sensitivity from syntactic position (e.g., following `-p`, `-a`, or `PGPASSWORD=`).

### 2.2 Five Recurring Failure Modes

Empirical inspection of real-world agent configurations reveals five structural failure modes for regex/entropy scanners:

1. **Positional CLI Password Flags:** Tools such as `sshpass -p <pw>`, `mysql -u root -p<pw>`, `sqlcmd -P <pw>`, `redis-cli -a <pw>`, `docker login -p <pw>`, `helm registry login -p <pw>`, `7z -p<pw>`, `smbclient -U user%<pw>`, and `curl --oauth2-bearer <tok>` place arbitrary-entropy credentials in positional `argv` slots.
2. **Inline Shell Environment Assignments:** Compound shell strings inside JSON permission arrays embed `PGPASSWORD=...`, `MYSQL_PWD=...`, `SSHPASS=...`, or `API_KEY=...` inline before a binary name, invisible to top-level JSON key-value extractors.
3. **Database and Broker URL Userinfo:** Connection URIs (`postgres://user:pass@host/db`, `mongodb+srv://...`, `rediss://...`, `amqps://...`, `https://token@host`) expose unprefixed passwords when the host is remote rather than loopback.
4. **Generic HTTP Authorization Headers:** Remote MCP `headers` blocks and `curl -H "Authorization: Bearer <token>"` entries carry unprefixed tokens (`Bearer`, `ApiKey`, `X-API-Key`, `Private-Token`) that evade provider-specific regexes.
5. **Local Development Default Noise:** Conversely, naive keyword patterns (`PASSWORD=`, `postgres://`) generate massive false-positive volume on `localhost`, `127.0.0.1`, `host.docker.internal`, default credentials (`postgres:postgres`, `guest:guest`, `root:root`), and environment-variable references (`${VAR}`).

### 2.3 Threat Model and Scope

Our threat model considers accidental credential disclosure by developers committing AI agent configuration files to public or shared Git repositories (`HEAD` snapshots and commit history). We assume non-adversarial developers operating standard agent clients; intentionally obfuscated or encrypted secrets are out of scope. All empirical measurements in this study enforce strict non-exploitation: zero active credential probes, zero workspace writes for third-party repositories, and zero disclosure of raw secret strings or repository identities.

---

## 3. System Architecture: `agentsecrets v0.2.0`

`agentsecrets v0.2.0` is implemented exclusively in the **Python 3.11+ standard library** (`0` external runtime dependencies; `44/44` unit tests passing in `2.66 s`) across seven modules (`finder.py`, `parse.py`, `rules.py`, `sarif.py`, `git_scan.py`, `decider.py`, and `cli.py`). Figure 1 illustrates the end-to-end detection and triage pipeline.

```
[Stage 0: finder.py] -> [Stage 1: parse.py + rules.py] -> [Offline Confidence & Redaction]
        |                                                            |
        v                                                            +--> (Default Offline) --> [SARIF / JSON / Hook]
 (22 config patterns;                                                |
  SKIP_DIRS pruning)                                                 +--> [Stage 2: decider.py] --> [SARIF / JSON]
                                                                          (_serialize_finding_safe(), ab***, 6 features)
```

*(See Figure 1 in the rendered PDF / HTML report for the vector architecture diagram.)*

1. **Stage 0 — Discovery (`finder.py`):** Discovers `22` agent configuration path patterns (`17` multi-segment paths across Claude Code, Cursor, VS Code, Windsurf, OpenAI Codex, Gemini CLI, Continue, Roo, Cline, Zed, Amazon Q, GitHub Copilot MCP, and OpenCode, plus `5` standalone filenames: `.claude.json`, `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `opencode.json`). Optional `--include-transcripts` extends scanning to `.jsonl` transcripts while pruning `SKIP_DIRS` (`.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `dist`, `build`).
2. **Stage 1 — Structural AST & POSIX Shell Parsing (`parse.py`):** Employs a custom line-tracking JSON/JSONC parser, stdlib `tomllib` [6] for TOML, and JSONL walkers to extract typed `ExtractedItem` records (`command`, `env`, `header`, `url`, `value`). Permission allowlist wrappers such as `Bash(...)` and `Shell(...)` are unwrapped and split across compound shell operators (`&&`, `||`, `;`, `|`, `&`, `\n`) via POSIX `shlex` [6], with a fault-tolerant quote-balancing fallback for truncated allowlist entries.
3. **Five Rule Families (`rules.py`):**
   - *Family 1 — Positional CLI Flags:* Context-sensitive `argv` scanning after stripping command wrappers (`sudo`, `env`, `nice`, `timeout`, `sh -c`), covering `mysql`/`mariadb` (`-p`/`-p<val>`), `sshpass`/`7z`/`unzip`/`smbclient`/`htpasswd` (`-p`), `sqlcmd`/`mosquitto_*` (`-P`), container `login` (`docker`, `podman`, `helm`, `oras`, `skopeo`), `redis-cli`/`redis-benchmark` (`-a`/`--pass`), `curl`/`wget`/`http` (`-u user:pass`), and universal flags (`--password`, `--oauth2-bearer`, `--api-key`, `--secret`, while ignoring `*-file`, `*-env`, `--no-*`).
   - *Family 2 — Sensitive Environment Variables:* Extracts inline `VAR=VAL` and structured `env` maps (`PASSWORD`, `PASSWD`, `MYSQL_PWD`, `SSHPASS`, `API_KEY`, `CONNECTION_STRING`, `SECRET`, `TOKEN`, `PAT`), excluding benign metadata suffixes (`_FILE`, `_PATH`, `_HOST`, `_PORT`, `_HEADER`, `_LENGTH`, `_TTL`, `PUBLIC_KEY`).
   - *Family 3 — URL Userinfo Credentials:* Parses `scheme://user:pass@host` and `https://token@<git_or_pkg_host>`, filtering benign usernames (`git`, `postgres`, `root`, `anonymous`) and placeholders.
   - *Family 4 — HTTP Auth Headers:* Inspects CLI `-H`/`--header` flags and structured MCP `headers` blocks (`Authorization: Bearer|Basic|Token|ApiKey ...`, `X-API-Key`, `X-Auth-Token`, `Private-Token`).
   - *Family 5 — Provider Known-Key Patterns:* Evaluates `22` prefix/format detectors (`known_key_aws`, `known_key_github`, `known_key_gitlab`, `known_key_anthropic`, `known_key_openai`, `known_key_google`, `known_key_stripe`, `known_key_slack`, `known_key_slack_webhook`, `known_key_discord_webhook`, `known_key_huggingface`, `known_key_sendgrid`, `known_key_npm`, `known_key_pypi`, `known_key_pem`, `known_key_jwt`, `known_key_tavily`, `known_key_groq`, `known_key_perplexity`, `known_key_linear`, `known_key_digitalocean`, and `known_key_databricks`).
4. **Offline Confidence Scoring & Redaction (`rules.py`):** Eliminates `${VAR}`, `$env:VAR`, `<placeholder>`, repeated characters, and sentinel tokens (`NOT_SET`, `replace_me`, `mock_*`). Remaining candidates are assigned deterministic tiers (`low` for common defaults like `postgres`/`123456`/`guest` or low-complexity `localhost` strings; `medium` for `sk_test_`/`rk_test_` or short local credentials; `high` for non-default remote/high-complexity credentials) and emitted as redacted `Finding` objects (`preview = ab***` or `***` if length `< 4`, `sha256`, masked `context`) alongside six `FindingFeatures` (`length`, `char_classes`, `entropy`, `targets_localhost`, `is_common_default`, `has_placeholder_stem`).
5. **Privacy-Preserving Stage-2 Gate (`decider.py`) & Integrations (`sarif.py`, `git_scan.py`, `cli.py`):** When `--decider` is enabled, `_serialize_finding_safe()` strips all raw secret material and transmits **only** `{file, rule_id, secret_type, preview, context, confidence, confidence_reason, features}` in batches of `8` to OpenRouter's Decisions API (`perplexity/pplx-decider-v1.3:free`, default threshold `0.5`, configurable via `--decider-threshold`), with optional SHA-1-keyed local caching. Enterprise integrations include OASIS SARIF v2.1.0 [4] (`partialFingerprints.secretSha256`), `--baseline` suppression, in-memory `--git-history` blob scanning (`git log --raw` + `git cat-file -p`), `pre-commit` staged-blob hooks, `gitignore` guardrails, and `action.yml`.

---

## 4. Controlled and Blind Out-of-Sample Evaluation

We evaluated `agentsecrets v0.2.0` (`results/v02_evaluation.json`) across two controlled repository suites (`bench_dev` and `bench_sealed`) against `Gitleaks v8.30.1` and `TruffleHog v3.100.1`, plus two discrimination benchmarks (`synthetic_gray_zone_40` and an unseen blind holdout `holdout_v2_50`) against `Gitleaks v8.30.1`.

### 4.1 Controlled Repository Suites (`bench_dev` and `bench_sealed`)

**Table 1: Controlled repository benchmark performance on `bench_dev` (70 repositories, 57 secrets) and `bench_sealed` (30 repositories, 31 secrets).**

| Dataset | Repos (Pos / Clean) | Expected Secrets | Tool | Repo Recall | Clean FPR | Secret Recall | Matched Secrets | Relative Lift vs. Best Baseline |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| `bench_dev` | 70 (42 / 28) | 57 | `TruffleHog v3.100.1` | 33.33% | 0.00% | 28.07% | 16 / 57 | — |
| `bench_dev` | 70 (42 / 28) | 57 | `Gitleaks v8.30.1` | 40.48% | 0.00% | 35.09% | 20 / 57 | baseline |
| `bench_dev` | 70 (42 / 28) | 57 | **`agentsecrets v0.2.0`** | **100.00%** | **0.00%** | **100.00%** | **57 / 57** | **+185.0%** (+64.91 pp) |
| `bench_sealed` | 30 (18 / 12) | 31 | `TruffleHog v3.100.1` | 22.22% | 0.00% | 12.90% | 4 / 31 | — |
| `bench_sealed` | 30 (18 / 12) | 31 | `Gitleaks v8.30.1` | 33.33% | 0.00% | 19.35% | 6 / 31 | baseline |
| `bench_sealed` | 30 (18 / 12) | 31 | **`agentsecrets v0.2.0`** | **100.00%** | **0.00%** | **96.77%** | **30 / 31** | **+400.0%** (+77.42 pp) |

On `bench_dev`, `agentsecrets` recovered all `57/57` expected secrets (`100.00%` repo and secret recall, `0.00%` clean FPR), capturing `32` secrets across `21` positive repositories missed by both `Gitleaks` and `TruffleHog`. On `bench_sealed`, `agentsecrets` achieved `96.77%` secret recall (`30/31`) and `100.00%` repository recall (`18/18`), recovering `22` secrets across `10` repositories missed by both baselines (`+400.0%` relative lift over `Gitleaks`) with `0.00%` clean FPR.

### 4.2 Gray-Zone Discrimination and Unseen Blind Holdout (`holdout_v2_50`)

To evaluate separation between genuine secrets and realistic local development defaults without overfitting, we tested `synthetic_gray_zone_40` (`40` cases: `20` real, `20` benign/dev) and an unseen blind holdout `holdout_v2_50` (`50` cases: `25` real, `25` benign/dev) authored strictly **after** `v0.2.0` rules were frozen (`post_hoc_tuning = false`).

**Table 2: Discrimination and unseen blind holdout performance on `synthetic_gray_zone_40` (40 cases) and `holdout_v2_50` (50 unseen cases).**

| Dataset | Mode / Scanner | TP / FP / TN / FN | Recall | FPR | Precision | F1 | Accuracy | ROC-AUC | Avg Latency |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `gray_zone_40` | `Gitleaks v8.30.1` (stdin) | 7 / 0 / 20 / 13 | 35.00% | 0.00% | 100.00% | 51.85% | 67.50% | — | 362.80 ms |
| `gray_zone_40` | `agentsecrets --min-confidence low` | 20 / 11 / 9 / 0 | 100.00% | 55.00% | 64.52% | 78.43% | 72.50% | — | 0.15 ms |
| `gray_zone_40` | `agentsecrets --min-confidence high` | 20 / 1 / 19 / 0 | 100.00% | 5.00% | 95.24% | 97.56% | 97.50% | — | 0.12 ms |
| `gray_zone_40` | **`agentsecrets --decider` (`P>=0.5`)** | **20 / 0 / 20 / 0** | **100.00%** | **0.00%** | **100.00%** | **100.00%** | **100.00%** | **1.0000** | 92.92 ms |
| `holdout_v2_50` | `Gitleaks v8.30.1` (stdin) | 10 / 0 / 25 / 15 | 40.00% | 0.00% | 100.00% | 57.14% | 70.00% | — | 357.53 ms |
| `holdout_v2_50` | `agentsecrets --min-confidence low` | 24 / 6 / 19 / 1 | 96.00% | 24.00% | 80.00% | 87.27% | 86.00% | — | 0.15 ms |
| `holdout_v2_50` | **`agentsecrets --min-confidence high`** | **24 / 0 / 25 / 1** | **96.00%** | **0.00%** | **100.00%** | **97.96%** | **98.00%** | — | **0.13 ms** |
| `holdout_v2_50` | **`agentsecrets --decider` (`P>=0.5`)** | **24 / 0 / 25 / 1** | **96.00%** | **0.00%** | **100.00%** | **97.96%** | **98.00%** | **0.9752** | 70.59 ms |

*Transparent False-Negative Note:* On `holdout_v2_50`, both `--min-confidence high` and `--decider` achieved `96.00%` recall (`24/25`), `100.00%` precision, and `0.00%` FPR (`25/25` benign defaults suppressed), compared to `40.00%` recall for `Gitleaks` (`15` FNs spanning `curl --oauth2-bearer`, `helm registry login`, `smbclient`, `7z`, `pip` URL userinfo, `.codex/config.toml` Anthropic keys, remote MCP Bearer headers, and cloud DB URLs). The **sole unseen FN** (`rs_07_sqlcmd_sa_password`) was an uppercase `sqlcmd -P` credential nested under `.gemini/settings.local.json` (`tools.allowed`) in the frozen pre-evaluation rule set. We preserved the `96.00%` score unaltered (`post_hoc_tuning = false`) before subsequently adding `sqlcmd`/`mosquitto` `-P` support (`_DASH_UPPER_P_CMDS`) in `rules.py`.

---

## 5. Large-Scale Empirical Study (`N = 1,000` Public Repositories)

### 5.1 Experimental Protocol and Blind Adjudication

We scanned **1,000 unique public GitHub repositories** strictly in memory (`561.66 s` total runtime, `0` fetch errors, `0` rate-limit errors, `994/1,000` valid JSON files, `1,920,271` bytes, `26,369` extracted AST items) across two complementary arms:

- **Arm 1 — Unbiased Sample (`600` repositories):** Sampled solely by agent configuration path without secret keywords (`400` `.claude/settings.local.json`, `100` `.mcp.json`, `100` `.cursor/mcp.json`; `598/600` valid JSON, `570,628` bytes, `7,992` AST items).
- **Arm 2 — Keyword-Targeted Sample (`400` repositories):** Sampled across `11` secret-bearing queries (`PGPASSWORD`, `mysql`, `sshpass`, `Authorization`, `postgres://`, `password`, `Bearer`, `mongodb`, `redis`, `API_KEY`, `TOKEN`; `340` `.claude/settings.local.json`, `30` `.mcp.json`, `30` `.cursor/mcp.json`; `396/400` valid JSON, `1,349,643` bytes, `18,377` AST items).

All `622` joined findings deduplicated into **`579` unique adjudication groups** (`220` `true_leak`, `359` `dev_or_benign`) and were adjudicated **blind** using only redacted previews (`ab***`), masked context, rule metadata, and structural features—strictly before unblinding against `Gitleaks v8.30.1` or `pplx-decider-v1.3:free`.

### 5.2 Arm 1 Unbiased Ecosystem Prevalence (`1.67%`)

In Arm 1, `agentsecrets` surfaced `32` findings across `13` repositories (`27` `true_leak`, `5` `dev_or_benign`). Blind adjudication confirmed **`10 / 600` repositories (`1.67%`) leak at least one genuine credential** in `HEAD` alone—roughly **1 in 60 public agent-configured repositories**.

**Table 3: Arm 1 unbiased ecosystem sample (`N = 600` repositories, `32` findings: `27` `true_leak`, `5` `dev_or_benign`, `10` positive repositories).**

| Method | Finding TP / FP / FN | Finding P / R / F1 | Repo TP / FP / FN | Repo P / R / F1 | Alert Rate |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `Gitleaks v8.30.1` (overlap-labeled) | 22 / 0 / 5 | 100.00% / 81.48% / 89.80% | 7 / 0 / 3 | 100.00% / 70.00% / 82.35% | 1.17% |
| `agentsecrets --min-confidence low` | 27 / 5 / 0 | 84.38% / 100.00% / 91.53% | 10 / 3 / 0 | 76.92% / 100.00% / 86.96% | 2.17% |
| **`agentsecrets --min-confidence high`** | **27 / 0 / 0** | **100.00% / 100.00% / 100.00%** | **10 / 0 / 0** | **100.00% / 100.00% / 100.00%** | **1.67%** |
| `agentsecrets --decider` (`P>=0.5`) | 26 / 0 / 1 | 100.00% / 96.30% / 98.11% | 9 / 0 / 1 | 100.00% / 90.00% / 94.74% | 1.50% |
| `agentsecrets --decider` (`P>=0.7`) | 26 / 0 / 1 | 100.00% / 96.30% / 98.11% | 9 / 0 / 1 | 100.00% / 90.00% / 94.74% | 1.50% |

In Arm 1, `Gitleaks v8.30.1` missed `30.00%` of true-leak repositories (`3/10`)—including an Anthropic `sk-ant-...` key (`known_key_anthropic`), `2/3` `http_auth_header` bearer tokens, and `url_credentials`—whereas `agentsecrets --min-confidence high` achieved `100.00%` precision and recall at both finding and repository levels.

### 5.3 Combined 1,000-Repository & Arm 2 Results and Gitleaks Fairness Bounds

Across the combined `1,000`-repository corpus (`622` findings: `237` `true_leak`, `385` `dev_or_benign`; `73` positive repositories, `927` clean or benign-only repositories; including Arm 2's `590` findings with `210` `true_leak`, `380` `dev_or_benign`, `63` positive repos), Table 4 reports finding-level and repository-level metrics.

**Table 4: Combined (`N = 1,000` repositories, `622` findings) and Arm 2 (`N = 400` repositories, `590` findings) evaluation.**

| Level & Method | Combined TP / FP / TN / FN | Combined P | Combined R | Combined F1 | Combined FPR | Arm 2 P / R / F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Finding:** `Gitleaks v8.30.1` (overlap) | 98 / 66 / 319 / 139 | 59.76% | 41.35% | 48.88% | 17.14% | 53.52% / 36.19% / 43.18% |
| **Finding:** `agentsecrets (low)` | 237 / 385 / 0 / 0 | 38.10% | **100.00%** | 55.18% | 100.00% | 35.59% / 100.00% / 52.50% |
| **Finding:** `agentsecrets (high)` | 227 / 85 / 300 / 10 | 72.76% | 95.78% | 82.70% | 22.08% | 70.18% / 95.24% / 80.81% |
| **Finding:** `--decider` (`P>=0.5`) | 224 / 31 / 354 / 13 | 87.84% | 94.51% | 91.06% | 8.05% | 86.46% / 94.29% / 90.21% |
| **Finding:** `hybrid_high_AND_decider` | 221 / 24 / 361 / 16 | 90.20% | 93.25% | 91.70% | 6.23% | 89.04% / 92.86% / 90.91% |
| **Finding:** `--decider` (`P>=0.7`) | **220 / 10 / 375 / 17** | **95.65%** | 92.83% | **94.22%** | **2.60%** | **95.10% / 92.38% / 93.72%** |
| **Repo:** `Gitleaks v8.30.1` (overlap) | 32 / 21 / 906 / 41 | 60.38% | 43.84% | 50.79% | 2.27% | 54.35% / 39.68% / 45.87% |
| **Repo:** `agentsecrets (low)` | 73 / 103 / 824 / 0 | 41.48% | **100.00%** | 58.63% | 11.11% | 38.65% / 100.00% / 55.75% |
| **Repo:** `agentsecrets (high)` | 70 / 36 / 891 / 3 | 66.04% | 95.89% | 78.21% | 3.88% | 62.50% / 95.24% / 75.47% |
| **Repo:** `--decider` (`P>=0.5`) | 68 / 18 / 909 / 5 | 79.07% | 93.15% | 85.53% | 1.94% | 76.62% / 93.65% / 84.29% |
| **Repo:** `hybrid_high_AND_decider` | 66 / 15 / 912 / 7 | 81.48% | 90.41% | 85.71% | 1.62% | 79.17% / 90.48% / 84.44% |
| **Repo:** `--decider` (`P>=0.7`) | **63 / 9 / 918 / 10** | **87.50%** | 86.30% | **86.90%** | **0.97%** | **85.71% / 85.71% / 85.71%** |

*Gitleaks Fairness Bounds:* Across `1,000` repositories, `Gitleaks v8.30.1` emitted `186` raw hits across `54` repositories, of which **`7` hits** (`curl-auth-header`: `5`, `curl-auth-user`: `1`, `generic-api-key`: `1`) across **`1` repository** in Arm 2 (`0` in Arm 1) were unmatched by `agentsecrets`. Even under the **optimistic upper bound** assuming all `7` unmatched hits are genuine secrets, `Gitleaks` reaches `43.03%` finding recall (`61.40%` P, `50.60%` F1) and `44.59%` repo recall (`61.11%` P, `51.56%` F1); under the **pessimistic lower bound** (all `7` false positives), `Gitleaks` obtains `41.35%` finding recall (`57.31%` P, `48.04%` F1) and `43.84%` repo recall (`59.26%` P, `50.39%` F1).

### 5.4 Breakdown by Configuration File Type and Rule Family

**Table 5: Breakdown of findings across agent configuration file types (`N = 1,000` repositories).**

| Agent Configuration File | Repos (Arm 1 / Arm 2) | Findings | `true_leak` | `dev_or_benign` | True-Leak Rate | `high` Offline | `--decider` (`P>=0.5`) | `Gitleaks` Caught |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `.claude/settings.local.json` | 740 (400 / 340) | 603 | 228 | 375 | 37.81% | 294 | 245 | 158 |
| `.mcp.json` | 130 (100 / 30) | 10 | 4 | 6 | 40.00% | 10 | 5 | 3 |
| `.cursor/mcp.json` | 130 (100 / 30) | 9 | 5 | 4 | 55.56% | 8 | 5 | 3 |
| **Total** | **1,000 (600 / 400)** | **622** | **237** | **385** | **38.10%** | **312** | **255** | **164** |

**Table 6: Breakdown of findings by rule family across the 1,000-repository corpus (`622` findings).**

| Rule ID | Total | `true_leak` | `dev_or_benign` | True-Leak Rate | `high` Offline | `--decider` (`P>=0.5`) | `Gitleaks` Caught |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `url_credentials` | 191 | 48 | 143 | 25.13% | 48 | 48 | 9 |
| `env_var_password` | 168 | 40 | 128 | 23.81% | 62 | 52 | 14 |
| `http_auth_header` | 104 | 63 | 41 | 60.58% | 59 | 56 | 59 |
| `known_key_jwt` | 61 | 22 | 39 | 36.07% | 61 | 32 | 61 |
| `cmd_flag_p` (`sshpass`, etc.) | 37 | 33 | 4 | **89.19%** | 34 | 34 | **0** |
| `env_var_api_key` | 12 | 8 | 4 | 66.67% | 10 | 7 | 7 |
| `cmd_flag_mysql_p` | 11 | 6 | 5 | 54.55% | 7 | 7 | **0** |
| `known_key_openai` | 11 | 5 | 6 | 45.45% | 11 | 5 | 9 |
| `env_var_token` | 8 | 2 | 6 | 25.00% | 4 | 3 | 1 |
| `env_var_secret` | 4 | 2 | 2 | 50.00% | 4 | 1 | 1 |
| `cmd_flag_basic_auth` | 3 | 2 | 1 | 66.67% | 2 | 2 | 2 |
| `cmd_flag_password` | 2 | 1 | 1 | 50.00% | 1 | 1 | **0** |
| `cmd_flag_token` | 2 | 0 | 2 | 0.00% | 2 | 0 | **0** |
| `known_key_google` | 2 | 2 | 0 | 100.00% | 2 | 2 | **0** |
| `known_key_anthropic` / `discord_webhook` / `github` | 3 (1 ea.) | 3 | 0 | 100.00% | 3 | 3 | 1 (`github` only) |
| Other (`cmd_flag_api_key`, `cmd_flag_redis_auth`, `env_var_connection_string`) | 3 (1 ea.) | 0 | 3 | 0.00% | 2 | 2 | **0** |

Dominant benign categories among the `385` `dev_or_benign` findings were `localhost_dev_credential` (`186`), `default_credential` (`97`), `placeholder_or_dev` (`43`), `placeholder_token` (`15`), `localhost_dev_db` (`10`), `env_var_reference` (`7`), and `local_docker_dev_db` (`7`). Dominant true-leak categories among the `237` `true_leak` findings were `bearer_or_api_token` (`63`), `remote_db_url_password` (`48`), `remote_or_nondefault_password` (`42`), `non_default_password` (`40`), and `jwt_token` (`22`). Crucially, `Gitleaks v8.30.1` missed `100%` of `cmd_flag_p` (`37/37`) and `cmd_flag_mysql_p` (`11/11`), `182/191` `url_credentials` hits, and `154/168` `env_var_password` hits.

---

## 6. Ablation Study: Privacy-Preserving Decision-Model Triage

To isolate the marginal value of Stage-2 redacted triage, we ablated `agentsecrets v0.2.0` **with vs. without** `perplexity/pplx-decider-v1.3:free` across all `622` findings (`579` unique groups) and `1,000` repositories.

**Table 7: Stage-2 decision-model threshold sweep (`P >= 0.3`, `0.5`, `0.7`) and hybrid routing ablations across `622` findings (`1,000` repos) and `579` unique groups.**

| Ablation Variant | Finding P | Finding R | Finding F1 | Finding FPR | Repo P | Repo R | Repo F1 | Repo FPR | Group (579) P / R / F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `agentsecrets (low)` (no decider) | 38.10% | **100.00%** | 55.18% | 100.00% | 41.48% | **100.00%** | 58.63% | 11.11% | 38.00% / 100.00% / 55.07% |
| `agentsecrets (high)` (no decider) | 72.76% | 95.78% | 82.70% | 22.08% | 66.04% | 95.89% | 78.21% | 3.88% | 71.77% / 95.91% / 82.10% |
| `hybrid_grayzone_decider` | 71.43% | 97.05% | 82.29% | 23.90% | 64.86% | 98.63% | 78.26% | 4.21% | 70.30% / 96.82% / 81.45% |
| `decider_threshold_0.3` | 77.63% | 96.62% | 86.09% | 17.14% | 70.59% | 98.63% | 82.29% | 3.24% | — |
| `decider_threshold_0.5` (default) | 87.84% | 94.51% | 91.06% | 8.05% | 79.07% | 93.15% | 85.53% | 1.94% | 87.34% / 94.09% / 90.59% |
| `hybrid_high_AND_decider` | 90.20% | 93.25% | 91.70% | 6.23% | 81.48% | 90.41% | 85.71% | 1.62% | 89.91% / 93.18% / 91.52% |
| **`decider_threshold_0.7`** | **95.65%** | 92.83% | **94.22%** | **2.60%** | **87.50%** | 86.30% | **86.90%** | **0.97%** | — |

Key quantitative findings from the ablation:

1. **Strong Discrimination (`ROC-AUC = 0.9837`):** Across `622` findings, `pplx-decider-v1.3:free` achieves `ROC-AUC = 0.9837` (`1.0000` in Arm 1, `0.9824` in Arm 2, and `0.9824` across `579` unique groups). At the default threshold (`P >= 0.5`), it removes **`91.95%`** of raw Stage-1 false positives (`354/385`: `385 -> 31`) and **`63.53%`** of remaining `high`-tier false positives (`54/85`: `85 -> 31`), raising finding precision by **`+15.08 pp`** (`72.76% -> 87.84%`, `F1 = 91.06%`) while retaining `94.51%` (`224/237`) of true leaks.
2. **Why Stage-2 Outperforms Offline Heuristics Alone:** Deterministic `known_key_*` rules intentionally bypass localhost and stem downgrades to avoid missing live tokens on local dev machines. Consequently, offline `high` flagged all `61/61` `known_key_jwt` items (`39` benign local dev JWTs) and `11/11` `known_key_openai` hits (`6` mock/test hits). Using only masked `ab***` previews, redacted context, and six numeric/boolean `FindingFeatures`, `--decider` suppressed `known_key_jwt` alerts from `61 -> 32` and `known_key_openai` from `11 -> 5`.
3. **Repository-Level Lift & Threshold Sweep:** At `P >= 0.5`, `--decider` removes `82.52%` of raw false-positive repositories (`103 -> 18`) and `50.00%` of `high`-tier false-positive repositories (`36 -> 18`), boosting repo precision by `+13.03 pp` (`66.04% -> 79.07%`) at `93.15%` recall. Raising the threshold to `P >= 0.7` delivers **`95.65%` finding precision, `94.22%` F1, and only `10` false positives across `1,000` repositories** (`2.60%` finding FPR; `0.97%` repo FPR).
4. **Full Triage Beats Gray-Zone-Only Routing:** Skipping `--decider` on offline `high` items (`hybrid_grayzone_decider`) saves `50.16%` of API calls (`312/622`) but retains all `85` `high`-tier false positives (`71.43%` finding precision vs. `87.84%`). Conversely, `hybrid_high_AND_decider` removes `71.76%` of `high`-tier false positives (`61/85`, `90.20%` precision).

---

## 7. Engineering Recommendations for Vendors and Platforms

### 7.1 For AI Coding-Agent Vendors

1. **Pre-Write Secret Scrubbing:** Before writing approved commands or MCP configurations to `.claude/settings.local.json`, `.gemini/settings.local.json`, or `.mcp.json`, inspect `argv` slots and headers for positional credentials (`PGPASSWORD=`, `sshpass -p`, `mysql -p`, `curl -u`, `Authorization: Bearer`, URL `user:pass@`) and prompt developers to substitute `${ENV_VAR}` placeholders.
2. **Default `.gitignore` Guardrails:** Automatically append `.claude/settings.local.json`, `.gemini/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, and `.codex/config.toml` to `.gitignore` during client initialization (matching `agentsecrets gitignore`).
3. **Parameterized Permission Templates:** Persist canonicalized allowlist patterns (e.g., `Bash(psql -h *)`) instead of verbatim shell invocations containing session credentials.

### 7.2 For Secret-Scanning Maintainers and Enterprise AppSec Teams

1. **Adopt Positional `shlex` & Agent-Config Rules:** Integrate agent configuration path discovery and positional CLI extraction into `Gitleaks`, `TruffleHog`, and GitHub Secret Scanning push protection to close the `30%–56%` repository-recall gap observed in our study.
2. **Deploy Tiered CI/CD Gates:** Enforce offline `agentsecrets pre-commit --min-confidence high` on developer workstations (`0.13 ms/file`, zero network calls, `100%` precision on Arm 1 and `holdout_v2_50`), and run `agentsecrets --format sarif --decider --decider-threshold 0.7` in pull-request CI with `partialFingerprints.secretSha256` and `--baseline` suppression (`95.65%` finding precision, `0.97%` repo FPR).
3. **Audit Commit History Prior to Open-Sourcing:** Execute `agentsecrets scan --git-history` in memory to detect legacy exposures in prior commits before making internal repositories public.

---

## 8. Ethics, Privacy Controls, and Threats to Validity

### 8.1 Ethics and Privacy Controls

- **Zero Disk Writes:** All files fetched during the 1,000-repository GitHub study were processed strictly in memory and discarded immediately (`third_party_disk_writes = 0`).
- **Zero Raw Secrets and Zero Repo Attribution:** No raw secret string and no third-party `owner/repo` slug are stored in any evaluation artifact or report; only SHA-256 hashes, `ab***` previews, and aggregated rule/file counts are retained.
- **Zero Active Probing or Unsolicited Contact:** No credential-validation requests were issued to external services, and no unsolicited issues or pull requests were opened against third-party repositories.

### 8.2 Threats to Validity and Limitations

1. **`HEAD`-Only Snapshot Scope:** The 1,000-repository study scanned `HEAD` snapshots only; enabling `--git-history` would capture additional historical exposures.
2. **Gitleaks `stdin` Mode & Unmatched Hits:** To preserve zero disk writes, `Gitleaks v8.30.1` ran via `--no-git` `stdin`. We explicitly bounded the `7` unmatched Gitleaks-only hits across `1` repository in Section 5.3 (`41.35%–43.03%` finding recall).
3. **Evolving CLI & Schema Coverage:** As illustrated by the single pre-freeze unseen FN (`sqlcmd -P` in `holdout_v2_50`), emerging agent configuration schemas and specialized CLI flags require continuous rule maintenance.
4. **Targeted Enrichment vs. Ecosystem Prevalence:** Arm 2 (`400` repositories) intentionally oversampled keyword-bearing configurations to stress-test rule diversity; unbiased ecosystem prevalence (`1.67%`) is derived strictly from Arm 1 (`600` repositories).

---

## References

[1] M. Meli, M. R. McNiece, and B. Reaves, "How Bad Can It Git? Characterizing Secret Leakage in Public GitHub Repositories," in *Proc. Network and Distributed System Security Symposium (NDSS)*, 2019.

[2] Z. Rice et al., "Gitleaks (v8.30.1): Detect and Prevent Hardcoded Secrets in Git Repositories," Open-Source Secret Scanner, 2025.

[3] Truffle Security, "TruffleHog (v3.100.1): Find, Verify, and Analyze Leaked Credentials," Open-Source Secret Scanner, 2025.

[4] OASIS Open, "Static Analysis Results Interchange Format (SARIF) Version 2.1.0," OASIS Standard, March 2020 (Errata 01, August 2023).

[5] Anthropic, "Model Context Protocol (MCP) Specification and Client Configuration Formats," Technical Documentation, 2024–2026.

[6] Python Software Foundation, "`shlex` — Simple Lexical Analysis and `tomllib` — Parse TOML Files," Python 3.11+ Standard Library Documentation.
