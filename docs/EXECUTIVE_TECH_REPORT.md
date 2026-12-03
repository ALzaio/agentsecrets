# Positional Secret Detection in AI Coding-Agent Configurations: An Empirical Audit of Public Repositories and Triage Trade-Offs

**Technical Note — `agentsecrets v0.2.0`**  
**Author / Affiliation:** Security Lab  
**Date:** December 2026

---

## Abstract

AI coding assistants persist approved shell invocations, Model Context Protocol (MCP) server environments, database URIs, and authorization headers inside project-scoped configuration files (`.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `.codex/config.toml`, `.gemini/settings.local.json`). Unlike application source code, these files often embed unprefixed passwords in positional CLI flags (`sshpass -p`, `mysql -p`) or inline assignments (`PGPASSWORD=...`) alongside frequent local development defaults (`localhost`, `postgres:postgres`). We describe `agentsecrets v0.2.0`, a zero-dependency Python 3.11+ static scanner combining structural parsing, POSIX `shlex` tokenization, five contextual rule families, deterministic confidence tiering, and an optional redacted-only Stage-2 filter (`--decider`). Across two in-memory public GitHub audits comparing `agentsecrets` with `Gitleaks v8.30.1` via pooled detection share over `agentsecrets ∪ Gitleaks`—a 1,000-repository study (`629` union findings; `agentsecrets` `98.89%`, `Gitleaks` `26.07%` overlap / `27.19%` upper bound) and a 120-repository audit (`25` union findings; `agentsecrets` `25/25`, `Gitleaks` `1/25`)—we document observed false negatives (`7` `Gitleaks`-only hits, `3/50` suspected misses in a negative-file audit, `1` holdout miss), disclose partial circularity in AI-labeled triage (`ROC-AUC = 0.9837` pending human review), and present a 50-case blinded human-audit protocol (`HUMAN_AUDIT_50`).

**Index Terms**—Secret detection, AI coding agents, Model Context Protocol, positional CLI parsing, static analysis, triage evaluation.

---

## 1. Introduction and Scope

Interactive AI coding agents record approved shell commands and MCP server definitions in repository-adjacent files so developers are not repeatedly prompted for tool permissions. When committed to Git repositories, those files can expose session tokens, database credentials, and remote API keys. Existing credential-hygiene tools cover this surface unevenly: local session-log scrubbers skip `settings.json` and `settings.local.json` to preserve client configuration, while general-purpose scanners such as `Gitleaks v8.30.1` [2] and `TruffleHog v3.100.1` [3] focus primarily on vendor key prefixes (`AKIA`, `ghp_`, `sk-ant-`) and high character-level Shannon entropy [1]. Conversely, naive keyword matching (`PASSWORD=`, `postgres://`) flags large quantities of benign local development defaults.

This technical note documents `agentsecrets v0.2.0`, an open-source static scanner built to inspect structured agent configuration files, and presents an empirical audit of its behavior on public GitHub repositories. To avoid overstating capabilities in the absence of live credential verification or full manual annotation of negative files, we frame our real-world evaluation around four principles:

1. **Non-circular pooled detection share:** On real-world repositories without exhaustive ground truth, we report each tool's share of the pooled union (`|tool_hits| / |agentsecrets ∪ Gitleaks|`) alongside objective structural buckets rather than claiming real-world recall.
2. **Explicit false-negative auditing:** We report every finding missed by `agentsecrets` but flagged by `Gitleaks`, conduct a targeted 50-file negative-file miss probe in a fresh 120-repository audit, and document our unseen synthetic holdout miss.
3. **Disclosure of AI adjudication circularity:** In the 1,000-repository study, `579` unique groups (`622` findings) were labeled by an AI reviewer inspecting the same redacted previews (`ab***`), masked context, and structural features seen by `--decider`. We therefore interpret Stage-2 triage metrics as inter-model agreement on redacted inputs pending independent human review (`HUMAN_AUDIT_50`).
4. **Strict non-exploitation:** All public repository scans ran strictly in memory with zero disk writes for third-party content, zero raw secrets or `owner/repo` slugs stored, and zero live credential checks.

---

## 2. System Design Summary (`agentsecrets v0.2.0`)

`agentsecrets v0.2.0` uses only the Python 3.11+ standard library (`0` external runtime dependencies; `44/44` unit tests passing in `2.66 s`) across seven modules (`finder.py`, `parse.py`, `rules.py`, `sarif.py`, `git_scan.py`, `decider.py`, `cli.py`):

- **Discovery (`finder.py`):** Locates `22` agent configuration patterns (`17` multi-segment paths for Claude Code, Cursor, VS Code, Windsurf, OpenAI Codex, Gemini CLI, Continue, Roo, Cline, Zed, Amazon Q, GitHub Copilot MCP, and OpenCode, plus `5` standalone filenames such as `.mcp.json` and `.claude.json`), with optional `.jsonl` transcript scanning and `SKIP_DIRS` pruning.
- **Structural AST & POSIX Shell Parsing (`parse.py`):** Extracts typed `ExtractedItem` records (`command`, `env`, `header`, `url`, `value`) via a line-tracking JSON/JSONC parser, stdlib `tomllib` [6], and JSONL walkers. Permission wrappers (`Bash(...)`, `Shell(...)`) are unwrapped and split on compound shell operators (`&&`, `||`, `;`, `|`, `&`, `\n`) using POSIX `shlex` [6] with a quote-balancing fallback for truncated allowlist entries.
- **Five Contextual Rule Families (`rules.py`):** (1) *Positional CLI flags* (`sshpass -p`, `mysql -p`, `sqlcmd -P`, `redis-cli -a`, `docker`/`helm` `login -p`, `curl -u`, and `--password`/`--oauth2-bearer`/`--api-key`/`--secret`, ignoring `*-file`/`*-env`/`--no-*`); (2) *Sensitive environment variables* (`PASSWORD`, `PGPASSWORD`, `MYSQL_PWD`, `SSHPASS`, `API_KEY`, `TOKEN`, `SECRET`, excluding metadata suffixes like `_FILE`/`_HOST`); (3) *URL userinfo credentials*; (4) *HTTP authorization headers* (`Bearer`, `Basic`, `ApiKey`, `X-API-Key`, `Private-Token`); and (5) *22 provider key patterns* (`known_key_aws`, `known_key_github`, `known_key_anthropic`, `known_key_openai`, `known_key_jwt`, etc.).
- **Deterministic Confidence Tiering & Redaction (`rules.py`):** Suppresses `${VAR}`, `$env:VAR`, `<placeholder>`, repeated characters, and sentinels (`NOT_SET`, `replace_me`, `mock_*`). Remaining hits are tiered (`low` for common defaults like `postgres`/`guest` or low-complexity `localhost` credentials; `medium` for `sk_test_`/`rk_test_` or short local credentials; `high` otherwise) and emitted as redacted `Finding` objects (`preview = ab***`, `sha256`, masked `context`) with six `FindingFeatures` (`length`, `char_classes`, `entropy`, `targets_localhost`, `is_common_default`, `has_placeholder_stem`).
- **Optional Stage-2 Filter & CI Outputs (`decider.py`, `sarif.py`, `git_scan.py`):** When `--decider` is enabled, `_serialize_finding_safe()` strips all raw secret bytes and transmits only redacted previews, masked context, rule metadata, and `FindingFeatures` in batches of `8` to `perplexity/pplx-decider-v1.3:free` (default gate `P >= 0.5`). Supporting workflows include OASIS SARIF v2.1.0 [4] (`secretSha256`), `--baseline` suppression, in-memory `--git-history` auditing, `pre-commit` hooks, and `.gitignore` guardrails.

---

## 3. Real-World Repository Audits (Non-Circular Comparison)

We evaluate `agentsecrets v0.2.0` alongside `Gitleaks v8.30.1` (`--no-git` `stdin` mode) across two independent, in-memory public GitHub studies totaling `1,120` repositories (`0` fetch errors, `0` rate-limit errors):

1. **1,000-Repository Study (`large_study_1000.json`, `561.66 s`):** Comprises **Arm 1** (`600` repositories sampled solely by path without secret keywords: `400` `.claude/settings.local.json`, `100` `.mcp.json`, `100` `.cursor/mcp.json`; `598/600` valid JSON, `7,992` AST items) and **Arm 2** (`400` repositories sampled with `11` keyword queries such as `PGPASSWORD`, `mysql`, `sshpass`, `Authorization`, `postgres://`, `Bearer`; `396/400` valid JSON, `18,377` AST items).
2. **Fresh 120-Repository Honest Audit (`honest_audit_120.json`, `89.28 s`):** Sampled after the 1,000-repo study using **Arm A** (`60` unbiased repositories from search page `7` to avoid overlap with Arm 1: `40` `.claude/settings.local.json`, `10` `.mcp.json`, `10` `.cursor/mcp.json`; `60/60` valid JSON, `927` AST items) and **Arm B** (`60` targeted `.claude/settings.local.json` files across `6` queries: `curl`, `aws`, `export`, `base64`, `token`, `secret`; `60/60` valid JSON, `2,026` AST items).

Because unflagged repository files could still harbor undetected secrets, Table 1 reports **pooled detection share** (`tool_hits / |agentsecrets ∪ Gitleaks|`) and **objective structural buckets** derived deterministically from rule IDs and target host/default flags without any AI labeling.

**Table 1: Pooled detection share (`agentsecrets ∪ Gitleaks`) and objective structural buckets across the 1,000-repository study and the fresh 120-repository audit.**

| Study & Arm (Repos Scanned) | Union Findings (`Both` / `AS-Only` / `GL-Only`) | Union Repos (`Both` / `AS-Only` / `GL-Only`) | `agentsecrets` Finding Share | `Gitleaks` Finding Share (Overlap / Upper) | `AS-Only` Non-Local CLI/URL | `AS-Only` Non-Local HTTP / Known Key | `AS-Only` Localhost / Default |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1,000-Repo Study — Arm 1 Unbiased (`600`)** | `32` (`22` / `10` / `0`) | `13` (`7` / `6` / `0`) | `32 / 32` (`100.00%`) | `68.75%` / `68.75%` | `5` | `2` / `1` | `2` |
| **1,000-Repo Study — Arm 2 Targeted (`400`)** | `597` (`142` / `448` / `7`) | `164` (`46` / `117` / `1`) | `590 / 597` (`98.83%`) | `23.79%` / `24.96%` | `147` | `17` / `5` | `279` |
| **1,000-Repo Study — Combined (`1,000`)** | **`629` (`164` / `458` / `7`)** | **`177` (`53` / `123` / `1`)** | **`622 / 629` (`98.89%`)** | **`26.07%` / `27.19%`** | **`152`** | **`19` / `6`** | **`281`** |
| **120-Repo Audit — Arm A Unbiased (`60`)** | `2` (`0` / `2` / `0`) | `2` (`0` / `2` / `0`) | `2 / 2` (`100.00%`) | `0.00%` / `0.00%` | `2` | `0` / `0` | `0` |
| **120-Repo Audit — Arm B Targeted (`60`)** | `23` (`1` / `22` / `0`) | `5` (`1` / `4` / `0`) | `23 / 23` (`100.00%`) | `4.35%` / `4.35%` | `17` | `0` / `1` | `4` |
| **120-Repo Audit — Combined (`120`)** | **`25` (`1` / `24` / `0`)** | **`7` (`1` / `6` / `0`)** | **`25 / 25` (`100.00%`)** | **`4.00%` / `4.00%`** | **`19`** | **`0` / `1`** | **`4`** |

*(See Figure 1 in the rendered PDF for the Venn overlap and structural bucket comparison.)*

Three empirical observations emerge without relying on any AI labels:

- **Coverage gap in positional and URL credentials:** In the 1,000-repo union of `629` findings, `agentsecrets` captured `98.89%` (`622/629`; `176/177 = 99.44%` of union repos), whereas `Gitleaks` overlapped on `164/629` (`26.07%`; `26.37%` of `agentsecrets` hits) and reached `171/629` (`27.19%`) including its `7` unmatched hits (`186` raw Gitleaks hits across `54` repos). Across the `458` `agentsecrets`-only hits, `177` (`38.65%`) were non-local credentials (`152` positional CLI/env/URL, `19` non-local HTTP auth headers, `6` known provider keys), while `281` (`61.35%`) targeted `localhost` or common defaults. Notably, `Gitleaks` missed all `37/37` `cmd_flag_p` (`sshpass -p`, etc.) and `11/11` `cmd_flag_mysql_p` hits, plus `182/191` `url_credentials` hits.
- **Replication on fresh 120 repositories:** In `honest_audit_120.json`, `agentsecrets` accounted for all `25/25` union findings across `7/7` repositories (`Gitleaks`: `1/25 = 4.00%` finding share; `1/7 = 14.29%` repo share), with `19` `agentsecrets`-only non-local CLI/URL hits and `1` `known_key_openai` hit (`SILICONFLOW_API_KEY`). Note that `18` of Arm B's `23` findings (`15` non-local `AUTH_TOKEN` entries + `3` `127.0.0.1` entries) clustered inside repeated command allowlists of a single repository, underscoring why repository-level counts (`7` repos) must be reported alongside finding counts (`25` findings).
- **Unbiased baseline prevalence:** Without keyword filtering, Arm 1 (`600` repos) surfaced findings in `13/600` (`2.17%`) repositories (`10/600 = 1.67%` non-local/non-default under redacted review), and Arm A (`60` repos) surfaced `2/60` (`3.33%`) non-local findings (`PGPASSWORD=...` and a remote PostgreSQL URI, both missed by `Gitleaks`).
- **Configuration-surface concentration:** Across the `1,000`-repository study, `.claude/settings.local.json` (`740` files) accounted for `603/622` findings, `.mcp.json` (`130` files) for `10`, and `.cursor/mcp.json` (`130` files) for `9`. In `honest_audit_120.json`, all `25` findings appeared in `.claude/settings.local.json` (`100` files), with `0` across `20` `.mcp.json` / `.cursor/mcp.json` files.

---

## 4. Observed Blind Spots and False Negatives of `agentsecrets`

To document where `agentsecrets` fails rather than treating `agentsecrets ∪ Gitleaks` as complete, we audited misses across three complementary sources (Table 2):

1. **`Gitleaks`-only misses in the 1,000-repo study (`7` hits in `1` Arm 2 repo):** `Gitleaks` emitted `7` hits unmatched by `agentsecrets`, all in a single targeted repository (`0` in Arm 1): `curl-auth-header` (`5`), `curl-auth-user` (`1`), and `generic-api-key` (`1`). These reflect edge cases where `Gitleaks` regex patterns matched multi-flag `curl` or generic key syntax not matched by the frozen `agentsecrets` rule set.
2. **Negative-file miss audit in `honest_audit_120.json` (`3/50` files, `6.0%`):** Among the `55` targeted Arm B files where `agentsecrets` returned zero findings, we audited up to `50` files in memory using independent regex and entropy probes covering URL query-parameter secrets, `libpq` `password=` key-value strings, piped `stdin` secrets (`echo ... | docker login`), `Authorization: Basic` base64 headers, `sqlcmd -P`, non-standard CLI flags (`--auth`, `--secret-key`, `-k`), and high-entropy command tokens. Probes found `0` missed query-parameter, `libpq`, piped `stdin`, `Basic` base64, or `Gitleaks` hits, but surfaced **`3` suspected misses across `3/50` files (`6.0%`)**:
   - Two high-entropy command literals (`len=46, char_classes=3, H=4.66` and `len=54, char_classes=4, H=4.47`), where an unkeyed positional token or opaque argument string had no recognized flag/variable name.
   - One non-standard flag probe (`len=11, char_classes=1, H=2.66`, `flag_probe`).
   Because raw strings were discarded, these `3` items are *suspected* blind spots rather than confirmed live secrets, illustrating that purely positional/named-key rules cannot detect arbitrary unkeyed tokens.
3. **Unseen synthetic holdout miss (`holdout_v2_50`):** In the strictly post-freeze `holdout_v2_50` check (`post_hoc_tuning = false`), `agentsecrets` missed `1/25` (`rs_07_sqlcmd_sa_password`): an uppercase `sqlcmd -P` password inside `.gemini/settings.local.json` (`tools.allowed`). Support for `sqlcmd`/`mosquitto` `-P` (`_DASH_UPPER_P_CMDS`) was added after freezing and recording the `24/25` (`96.0%`) result.

**Table 2: Summary of observed `agentsecrets` misses and negative-file probe results.**

| Audit Source | Scope Inspected | Observed / Suspected Misses | Breakdown / Root Cause |
| :--- | :--- | :---: | :--- |
| **1,000-Repo Study (`Gitleaks`-only)** | `1,000` repos (`629` union hits) | `7` hits (`1` Arm 2 repo) | `curl-auth-header` (`5`), `curl-auth-user` (`1`), `generic-api-key` (`1`) |
| **120-Repo Negative-File Audit** | `50` negative Arm B files | `3 / 50` files (`6.0%`) | `2` high-entropy command tokens (`len=46, 54`), `1` non-standard flag (`len=11`); `0` query/libpq/stdin/Basic |
| **Unseen Holdout (`holdout_v2_50`)** | `25` synthetic real-secret cases | `1 / 25` (`4.0%`) | `sqlcmd -P` inside `.gemini/settings.local.json` (`tools.allowed`), patched post-freeze |

---

## 5. AI-Adjudicated Triage Ablation & Circularity Disclosure

### 5.1 Explicit Circularity Caveat

In the 1,000-repository study, all `622` `agentsecrets` findings (`579` unique groups) were assigned `true_leak` (`237` findings; `220` groups) or `dev_or_benign` (`385` findings; `359` groups) labels by **an AI reviewer operating on the exact same redacted previews (`ab***`), masked context, rule metadata, and `FindingFeatures` transmitted to `--decider` (`perplexity/pplx-decider-v1.3:free`)**. No raw secrets were inspected and no live credential validation was performed. Consequently, the classification metrics in Table 3 and Figure 2 (**`ROC-AUC = 0.9837` across `622` findings; `0.9824` across `579` unique groups**) measure **inter-model agreement on redacted metadata (partially circular)** rather than verified human ground truth.

### 5.2 Triage Trade-Offs Under AI Redacted Labels

Table 3 summarizes agreement with the AI redacted labels across offline confidence tiers and `--decider` thresholds (`P >= 0.3, 0.5, 0.7`) on `622` findings, `1,000` repositories, and `579` deduplicated groups.

**Table 3: Inter-model agreement (`--decider` vs. AI redacted adjudication; partially circular) across the 1,000-repository corpus.**

| Variant | Finding TP / FP / FN | Finding Prec. / Agreement-R / F1 | Finding FPR | Repo Prec. / Agreement-R / F1 | Repo FPR | Group (`579`) P / R / F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `agentsecrets (low)` | `237 / 385 / 0` | `38.10%` / `100.00%` / `55.18%` | `100.00%` | `41.48%` / `100.00%` / `58.63%` | `11.11%` | `38.00% / 100.00% / 55.07%` |
| `agentsecrets (high)` | `227 / 85 / 10` | `72.76%` / `95.78%` / `82.70%` | `22.08%` | `66.04%` / `95.89%` / `78.21%` | `3.88%` | `71.77% / 95.91% / 82.10%` |
| `hybrid_grayzone_decider` | `230 / 92 / 7` | `71.43%` / `97.05%` / `82.29%` | `23.90%` | `64.86%` / `98.63%` / `78.26%` | `4.21%` | `70.30% / 96.82% / 81.45%` |
| `--decider (P >= 0.3)` | `229 / 66 / 8` | `77.63%` / `96.62%` / `86.09%` | `17.14%` | `70.59%` / `98.63%` / `82.29%` | `3.24%` | — |
| `--decider (P >= 0.5)` | `224 / 31 / 13` | `87.84%` / `94.51%` / `91.06%` | `8.05%` | `79.07%` / `93.15%` / `85.53%` | `1.94%` | `87.34% / 94.09% / 90.59%` |
| `hybrid_high_AND_decider` | `221 / 24 / 16` | `90.20%` / `93.25%` / `91.70%` | `6.23%` | `81.48%` / `90.41%` / `85.71%` | `1.62%` | `89.91% / 93.18% / 91.52%` |
| `--decider (P >= 0.7)` | `220 / 10 / 17` | `95.65%` / `92.83%` / `94.22%` | `2.60%` | `87.50%` / `86.30%` / `86.90%` | `0.97%` | — |

*(See Figure 2 in the rendered PDF for the threshold trade-off curve.)*

Mechanistically, offline `high` rules intentionally exempt `known_key_*` hits from localhost downgrades so local dev tokens are not silently dropped; consequently, offline `high` flagged all `61/61` `known_key_jwt` items (`39` labeled benign local dev JWTs) and `11/11` `known_key_openai` items (`6` labeled mock/test). At `P >= 0.5`, `--decider` suppressed `known_key_jwt` alerts from `61` to `32` and `known_key_openai` from `11` to `5`, reducing `high`-tier false-positive agreement discrepancies by `63.53%` (`85 -> 31`) while retaining `94.51%` (`224/237`) of AI-labeled leaks. In `honest_audit_120.json`, `--decider (P >= 0.5)` similarly matched offline `high` (`21/25` flagged; `4` `localhost`/`127.0.0.1` findings suppressed with `P <= 0.0981`), whereas `P >= 0.7` suppressed `15` `high`-tier non-local `AUTH_TOKEN` findings (`P = 0.6326–0.6855`), showing that stricter thresholds can trade recall on ambiguous environment tokens (`de***`).

### 5.3 Blinded Human-Review Worksheet (`HUMAN_AUDIT_50`)

To replace AI-labeled circularity with independent human ground truth, we constructed a blinded 50-case review worksheet (`HUMAN_AUDIT_50`) sampled across four strata (`42` from the 1,000-repo study and `8` from the 120-repo audit; shuffled order, redacted `ab***` previews and masked context only):

- `15` cases caught by both `agentsecrets` and `Gitleaks`;
- `15` `agentsecrets`-only non-local findings;
- `10` cases where offline `high` and `--decider (P >= 0.5)` disagreed; and
- `10` `localhost`, default, or borderline findings.

Independent human annotation of `HUMAN_AUDIT_50` (including `unclear` counts where redacted previews are insufficient) is the required next step before treating precision/F1 estimates as externally validated.

---

## 6. Preliminary Synthetic Sanity Checks (Author-Constructed)

Prior to real-world scanning, we verified parser and rule logic on four author-constructed synthetic datasets (`v02_evaluation.json`). Because these fixtures were written by the authors to cover known configuration patterns, **they serve only as sanity checks and are not evidence of real-world performance**:

**Table 4: Author-constructed synthetic sanity checks (`v02_evaluation.json`).**

| Dataset (Composition) | Baseline (`Gitleaks v8.30.1`) | `agentsecrets (--min-confidence high)` | `agentsecrets (--decider, P>=0.5)` |
| :--- | :---: | :---: | :---: |
| `bench_dev` (`70` repos: `42` pos / `28` clean, `57` secrets) | `20/57` (`35.09%` secret rec., `0.0%` FPR) | `57/57` (`100.0%` secret rec., `0.0%` FPR) | — |
| `bench_sealed` (`30` repos: `18` pos / `12` clean, `31` secrets) | `6/31` (`19.35%` secret rec., `0.0%` FPR) | `30/31` (`96.77%` secret rec., `0.0%` FPR) | — |
| `gray_zone_40` (`40` cases: `20` real / `20` dev) | `35.0%` R / `100.0%` P / `51.85%` F1 | `100.0%` R / `95.24%` P / `97.56%` F1 (`1` FP) | `100.0%` R / `100.0%` P / `100.0%` F1 |
| `holdout_v2_50` (`50` cases: `25` real / `25` dev, frozen) | `40.0%` R / `100.0%` P / `57.14%` F1 | `96.0%` R / `100.0%` P / `97.96%` F1 (`1` FN) | `96.0%` R / `100.0%` P / `97.96%` F1 (`1` FN) |

*(Note: `TruffleHog v3.100.1` recovered `16/57` (`28.07%`) on `bench_dev` and `4/31` (`12.90%`) on `bench_sealed`, both at `0.0%` clean FPR. On `holdout_v2_50`, `--min-confidence high` ran in `0.13 ms/file` vs. `357.53 ms` for `Gitleaks` stdin and `70.59 ms` for `--decider`.)*

---

## 7. Limitations, Privacy Controls, and Engineering Takeaways

### 7.1 Privacy and Zero-Harm Controls
- **In-memory processing only:** Third-party repository files were fetched via API into Python RAM, scanned in memory, and discarded immediately (`0` disk writes).
- **No secret or repository attribution:** No raw secret bytes and no third-party `owner/repo` slugs are stored; only SHA-256 digests, `ab***` previews, and aggregated metrics are retained.
- **No active probing:** No external credential checks, GitHub issues, or pull requests were issued.

### 7.2 Key Limitations
- **`HEAD`-only snapshot scope:** Both public audits inspected `HEAD` snapshots only; historical leaks in prior commits were not measured.
- **`Gitleaks` `stdin` mode:** `Gitleaks v8.30.1` ran in `--no-git` `stdin` mode to preserve zero disk writes, which may differ slightly from full git-history mode.
- **Repository clustering:** Public findings can cluster in single repositories (e.g., `18/23` Arm B findings in `honest_audit_120.json` from `1` repository).
- **Incomplete real-world ground truth:** Precision and F1 under AI redacted labels remain partially circular pending `HUMAN_AUDIT_50`, and true recall on public repositories remains unknown due to unkeyed tokens (`3/50` suspected misses in Section 4).

### 7.3 Engineering Takeaways
- **For coding-agent vendors:** Scrub positional CLI credentials (`PGPASSWORD=`, `sshpass -p`, `mysql -p`, `Authorization: Bearer`, URL `user:pass@`) before writing allowlists, prompt for `${ENV_VAR}` substitution, and include `.claude/settings.local.json`, `.gemini/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, and `.codex/config.toml` in default `.gitignore` templates.
- **For AppSec teams:** Pair offline `agentsecrets pre-commit --min-confidence high` locally (`0.13 ms/file`, zero network egress) with SARIF v2.1.0 CI checks (`secretSha256`, `--baseline`) and `--git-history` sweeps prior to open-sourcing repositories.

---

## References

[1] M. Meli, M. R. McNiece, and B. Reaves, "How Bad Can It Git? Characterizing Secret Leakage in Public GitHub Repositories," in *Proc. NDSS*, 2019.  
[2] Z. Rice et al., "Gitleaks (v8.30.1): Detect and Prevent Hardcoded Secrets in Git Repositories," 2025.  
[3] Truffle Security, "TruffleHog (v3.100.1): Find, Verify, and Analyze Leaked Credentials," 2025.  
[4] OASIS Open, "Static Analysis Results Interchange Format (SARIF) Version 2.1.0," OASIS Standard, 2020 (Errata 01, 2023).  
[5] Anthropic, "Model Context Protocol (MCP) Specification and Client Configuration Formats," 2024–2026.  
[6] Python Software Foundation, "`shlex` and `tomllib` — Python 3.11+ Standard Library Documentation."
