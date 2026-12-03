"""Fast in-memory git history scanner for agent config files."""

from __future__ import annotations

import subprocess
from dataclasses import replace
from pathlib import Path

from .finder import is_agent_config_path
from .rules import Finding, _rule_priority, _validate_min_confidence, scan_content


def _run_git(repo: Path, git_args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotePath=false", *git_args],
        capture_output=True,
        check=False,
    )


def scan_git_history(
    repo: Path,
    *,
    include_transcripts: bool = False,
    max_commits: int | None = None,
    min_confidence: str = "low",
) -> list[Finding]:
    """Scan git history blobs matching agent config paths completely in memory.

    Deduplicates findings across commit history by ``(rel_path, sha256)`` while
    preserving the earliest-encountered (newest in log order) short commit SHA.
    """
    _validate_min_confidence(min_confidence)
    repo_path = Path(repo)

    log_args = ["log", "--all", "--format=COMMIT:%h", "--raw", "--no-abbrev"]
    if max_commits is not None:
        if max_commits < 1:
            raise ValueError(f"max_commits must be >= 1, got {max_commits}")
        log_args.extend(["-n", str(max_commits)])

    log_res = _run_git(repo_path, log_args)
    if log_res.returncode != 0:
        err = log_res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Failed to read git log in {repo_path}: {err}")

    stdout = log_res.stdout.decode("utf-8", errors="replace")
    unique_targets: dict[tuple[str, str], str] = {}
    current_commit: str | None = None

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("COMMIT:"):
            current_commit = line[7:].strip()
            continue
        if not line.startswith(":") or current_commit is None:
            continue

        tab_parts = line.split("\t")
        if len(tab_parts) < 2:
            continue
        meta = tab_parts[0].split()
        if len(meta) < 5:
            continue

        new_mode = meta[1]
        new_sha = meta[3]
        status = meta[4]
        rel_path = tab_parts[-1].replace("\\", "/")

        # Skip deleted entries and submodule gitlinks
        if status.startswith("D") or new_mode in {"000000", "160000"} or set(new_sha) == {"0"}:
            continue

        if not is_agent_config_path(rel_path, include_transcripts=include_transcripts):
            continue

        key = (new_sha, rel_path)
        if key not in unique_targets:
            unique_targets[key] = current_commit

    if not unique_targets:
        return []

    blob_cache: dict[str, str] = {}
    deduped: dict[tuple[str, str], Finding] = {}

    for (blob_sha, rel_path), commit_sha in unique_targets.items():
        content = blob_cache.get(blob_sha)
        if content is None:
            cat_res = _run_git(repo_path, ["cat-file", "-p", blob_sha])
            if cat_res.returncode != 0:
                continue
            content = cat_res.stdout.decode("utf-8", errors="replace")
            blob_cache[blob_sha] = content

        findings = scan_content(rel_path, content, min_confidence=min_confidence)
        for f in findings:
            with_commit = replace(f, commit=commit_sha)
            hist_key = (with_commit.file, with_commit.sha256)
            prev = deduped.get(hist_key)
            if prev is None or _rule_priority(with_commit.rule_id) > _rule_priority(prev.rule_id):
                deduped[hist_key] = with_commit

    return sorted(deduped.values(), key=lambda f: (f.file, f.line, f.rule_id, f.sha256))
