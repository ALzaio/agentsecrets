"""Command-line interface for agentsecrets."""

from __future__ import annotations

import argparse
import json
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .decider import DEFAULT_DECIDER_MODEL, filter_findings_with_decider
from .finder import is_agent_config_path
from .git_scan import scan_git_history
from .rules import Finding, scan_content, scan_directory
from .sarif import format_findings_sarif

RECOMMENDED_GITIGNORE_ENTRIES: tuple[str, ...] = (
    ".claude/settings.local.json",
    ".mcp.json",
    ".cursor/mcp.json",
    ".gemini/settings.local.json",
    ".codex/config.toml",
)

_HOOK_SCRIPT = """#!/bin/sh
# Installed by agentsecrets
if command -v agentsecrets >/dev/null 2>&1; then
    exec agentsecrets pre-commit
else
    exec python -m agentsecrets pre-commit
fi
"""


def _finding_to_dict(f: Finding) -> dict[str, Any]:
    item: dict[str, Any] = {
        "file": f.file,
        "line": f.line,
        "secret_type": f.secret_type,
        "rule_id": f.rule_id,
        "sha256": f.sha256,
        "preview": f.preview,
        "context": f.context,
        "confidence": f.confidence,
        "confidence_reason": f.confidence_reason,
    }
    if f.commit is not None:
        item["commit"] = f.commit
    if f.decider_prob is not None:
        item["decider_prob"] = f.decider_prob
    return item


def _format_findings_text(findings: list[Finding]) -> str:
    if not findings:
        return "No secrets detected in agent config files."
    lines: list[str] = []
    for f in findings:
        extras = ""
        if f.commit is not None:
            extras += f" commit={f.commit}"
        if f.decider_prob is not None:
            extras += f" decider_prob={f.decider_prob:.4f}"
        lines.append(
            f"{f.file}:{f.line}: [{f.rule_id}] ({f.confidence}) {f.secret_type} "
            f"preview={f.preview} sha256={f.sha256[:12]}{extras}"
        )
        lines.append(f"    context: {f.context}")
    noun = "finding" if len(findings) == 1 else "findings"
    lines.append(f"Found {len(findings)} {noun}.")
    return "\n".join(lines)


def _format_findings_json(findings: list[Finding]) -> str:
    payload = {
        "count": len(findings),
        "findings": [_finding_to_dict(f) for f in findings],
    }
    return json.dumps(payload, indent=2)


def _resolve_output_format(args: argparse.Namespace) -> str:
    if getattr(args, "sarif", False):
        return "sarif"
    if getattr(args, "json", False):
        return "json"
    return getattr(args, "format", None) or "text"


def _load_baseline_sha256(baseline_path: Path) -> set[str]:
    if not baseline_path.exists():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid baseline JSON structure in {baseline_path}")
    hashes: set[str] = set()
    raw_ignore = data.get("ignore_sha256", [])
    if isinstance(raw_ignore, list):
        for h in raw_ignore:
            if isinstance(h, str) and h:
                hashes.add(h)
    raw_entries = data.get("entries", [])
    if isinstance(raw_entries, list):
        for entry in raw_entries:
            if isinstance(entry, dict) and isinstance(entry.get("sha256"), str) and entry["sha256"]:
                hashes.add(entry["sha256"])
    return hashes


def _apply_filters_and_output(findings: list[Finding], args: argparse.Namespace) -> int:
    if getattr(args, "baseline", None):
        try:
            ignore_hashes = _load_baseline_sha256(Path(args.baseline))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Error loading baseline: {exc}", file=sys.stderr)
            return 2
        findings = [f for f in findings if f.sha256 not in ignore_hashes]

    if getattr(args, "decider", False) and findings:
        try:
            findings = filter_findings_with_decider(
                findings,
                model=args.decider_model,
                threshold=args.decider_threshold,
            )
        except (ValueError, RuntimeError) as exc:
            print(f"Error running decider: {exc}", file=sys.stderr)
            return 2

    out_fmt = _resolve_output_format(args)
    if out_fmt == "sarif":
        print(format_findings_sarif(findings))
    elif out_fmt == "json":
        print(_format_findings_json(findings))
    else:
        print(_format_findings_text(findings))

    return 1 if findings else 0


def _collect_scan_findings(
    target: Path,
    *,
    include_transcripts: bool,
    min_confidence: str,
    git_history: bool,
    max_commits: int | None,
) -> list[Finding]:
    if not target.exists():
        raise FileNotFoundError(f"path does not exist: {target}")

    if git_history:
        if target.is_file():
            raise ValueError("--git-history requires a git repository directory, not a file")
        return scan_git_history(
            target,
            include_transcripts=include_transcripts,
            max_commits=max_commits,
            min_confidence=min_confidence,
        )

    if target.is_file():
        content = target.read_text(encoding="utf-8", errors="replace")
        return scan_content(target.as_posix(), content, min_confidence=min_confidence)

    return scan_directory(
        target,
        include_transcripts=include_transcripts,
        min_confidence=min_confidence,
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    try:
        findings = _collect_scan_findings(
            target,
            include_transcripts=args.include_transcripts,
            min_confidence=args.min_confidence,
            git_history=args.git_history,
            max_commits=args.max_commits,
        )
    except (FileNotFoundError, OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    return _apply_filters_and_output(findings, args)


def _run_git(repo: Path, git_args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotePath=false", *git_args],
        capture_output=True,
        check=False,
    )


def _cmd_pre_commit(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    diff_res = _run_git(repo, ["diff", "--cached", "--name-only", "--diff-filter=ACM"])
    if diff_res.returncode != 0:
        err = diff_res.stderr.decode("utf-8", errors="replace").strip()
        print(f"Error running git diff --cached: {err}", file=sys.stderr)
        return 2

    staged_raw = diff_res.stdout.decode("utf-8", errors="replace")
    staged_paths = [line.strip() for line in staged_raw.splitlines() if line.strip()]
    agent_paths = [p for p in staged_paths if is_agent_config_path(p)]

    all_findings: list[Finding] = []
    for rel_path in agent_paths:
        show_res = _run_git(repo, ["show", f":{rel_path}"])
        if show_res.returncode != 0:
            err = show_res.stderr.decode("utf-8", errors="replace").strip()
            print(f"Warning: could not read staged {rel_path}: {err}", file=sys.stderr)
            continue
        content = show_res.stdout.decode("utf-8", errors="replace")
        all_findings.extend(
            scan_content(
                rel_path.replace("\\", "/"),
                content,
                min_confidence=args.min_confidence,
            )
        )

    return _apply_filters_and_output(all_findings, args)


def _cmd_baseline(args: argparse.Namespace) -> int:
    target = Path(args.path)
    try:
        findings = _collect_scan_findings(
            target,
            include_transcripts=args.include_transcripts,
            min_confidence=args.min_confidence,
            git_history=args.git_history,
            max_commits=args.max_commits,
        )
    except (FileNotFoundError, OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    ignore_sha256 = sorted({f.sha256 for f in findings})
    entries = [
        {
            "file": f.file,
            "rule_id": f.rule_id,
            "preview": f.preview,
            "sha256": f.sha256,
        }
        for f in findings
    ]
    payload = {
        "version": 1,
        "ignore_sha256": ignore_sha256,
        "entries": entries,
    }
    out_path = Path(args.out)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"Error writing baseline {out_path}: {exc}", file=sys.stderr)
        return 2

    print(f"Wrote baseline with {len(entries)} entries ({len(ignore_sha256)} hashes) to {out_path}")
    return 0


def _resolve_git_dir(repo: Path) -> Path | None:
    res = _run_git(repo, ["rev-parse", "--git-dir"])
    if res.returncode != 0:
        return None
    git_dir_str = res.stdout.decode("utf-8", errors="replace").strip()
    if not git_dir_str:
        return None
    git_dir = Path(git_dir_str)
    if not git_dir.is_absolute():
        git_dir = repo / git_dir
    return git_dir


def _cmd_install_hook(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    git_dir = _resolve_git_dir(repo)
    if git_dir is None or not git_dir.exists():
        print(f"Error: not a git repository: {repo}", file=sys.stderr)
        return 2

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    if hook_path.exists() and not args.force:
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if "agentsecrets pre-commit" in existing:
            print(f"Pre-commit hook already installed at {hook_path}")
            return 0
        print(
            f"Error: existing pre-commit hook found at {hook_path}. "
            "Use --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    hook_path.write_text(_HOOK_SCRIPT, encoding="utf-8", newline="\n")
    try:
        current_mode = hook_path.stat().st_mode
        hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass

    print(f"Installed agentsecrets pre-commit hook at {hook_path}")
    return 0


def _is_entry_ignored(entry: str, gitignore_lines: list[str]) -> bool:
    entry_norm = entry.strip().lstrip("/")
    parent_dir = entry_norm.split("/", 1)[0] if "/" in entry_norm else None

    for raw_line in gitignore_lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        cleaned = line.lstrip("/")
        if cleaned == entry_norm:
            return True
        if parent_dir and cleaned.rstrip("/") == parent_dir and line.endswith("/"):
            return True
    return False


def _cmd_gitignore(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    if not repo.exists():
        print(f"Error: repo path does not exist: {repo}", file=sys.stderr)
        return 2

    gitignore_path = repo / ".gitignore"
    existing_text = ""
    if gitignore_path.exists():
        existing_text = gitignore_path.read_text(encoding="utf-8", errors="replace")

    lines = existing_text.splitlines()
    missing = [
        entry
        for entry in RECOMMENDED_GITIGNORE_ENTRIES
        if not _is_entry_ignored(entry, lines)
    ]

    if not missing:
        print("All recommended agent config entries are already in .gitignore.")
        return 0

    if args.apply:
        prefix = ""
        if existing_text and not existing_text.endswith("\n"):
            prefix = "\n"
        if existing_text.strip():
            prefix += "\n"
        block = "# Coding agent configs (may contain secrets)\n" + "\n".join(missing) + "\n"
        gitignore_path.write_text(existing_text + prefix + block, encoding="utf-8")
        print(f"Added {len(missing)} entries to {gitignore_path}:")
        for entry in missing:
            print(f"  + {entry}")
        return 0

    print("Recommended entries missing from .gitignore:")
    for entry in missing:
        print(f"  {entry}")
    print("Run with --apply to add them automatically.")
    return 0


def _add_output_and_filter_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument("--json", action="store_true", help="Output findings as JSON.")
    subparser.add_argument("--sarif", action="store_true", help="Shortcut for --format sarif.")
    subparser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default=None,
        help="Output format (default: text).",
    )
    subparser.add_argument(
        "--min-confidence",
        choices=("low", "medium", "high"),
        default="low",
        help="Minimum confidence threshold to report (default: low).",
    )
    subparser.add_argument(
        "--baseline",
        default=None,
        help="Path to a baseline JSON file of ignored sha256 hashes.",
    )
    subparser.add_argument(
        "--decider",
        action="store_true",
        help="Filter findings through the Stage-2 OpenRouter Decisions API gate.",
    )
    subparser.add_argument(
        "--decider-model",
        default=DEFAULT_DECIDER_MODEL,
        help=f"OpenRouter decision model (default: {DEFAULT_DECIDER_MODEL}).",
    )
    subparser.add_argument(
        "--decider-threshold",
        type=float,
        default=0.5,
        help="Minimum decider probability to retain a finding (default: 0.5).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentsecrets",
        description="Detect secrets in coding agent configuration files.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser(
        "scan",
        help="Scan a directory or single config file for exposed secrets.",
    )
    scan_p.add_argument("path", help="Directory or file path to scan.")
    scan_p.add_argument(
        "--include-transcripts",
        action="store_true",
        help="Also scan .jsonl transcripts inside .claude/, .codex/, and .gemini/.",
    )
    scan_p.add_argument(
        "--git-history",
        action="store_true",
        help="Scan git commit history in memory for agent config secrets.",
    )
    scan_p.add_argument(
        "--max-commits",
        type=int,
        default=None,
        help="Limit git history scan to the most recent N commits.",
    )
    _add_output_and_filter_args(scan_p)
    scan_p.set_defaults(func=_cmd_scan)

    pre_p = subparsers.add_parser(
        "pre-commit",
        help="Scan git-staged agent config files in memory.",
    )
    pre_p.add_argument("--repo", default=".", help="Path to git repository (default: '.').")
    _add_output_and_filter_args(pre_p)
    pre_p.set_defaults(func=_cmd_pre_commit)

    base_p = subparsers.add_parser(
        "baseline",
        help="Generate a redacted baseline JSON file of existing finding hashes.",
    )
    base_p.add_argument("path", help="Directory or file path to scan for baseline.")
    base_p.add_argument(
        "--out",
        default=".agentsecrets-baseline.json",
        help="Output baseline JSON path (default: .agentsecrets-baseline.json).",
    )
    base_p.add_argument(
        "--git-history",
        action="store_true",
        help="Scan git commit history when building the baseline.",
    )
    base_p.add_argument(
        "--include-transcripts",
        action="store_true",
        help="Include .jsonl transcripts inside .claude/, .codex/, and .gemini/.",
    )
    base_p.add_argument(
        "--max-commits",
        type=int,
        default=None,
        help="Limit git history scan to the most recent N commits.",
    )
    base_p.add_argument(
        "--min-confidence",
        choices=("low", "medium", "high"),
        default="low",
        help="Minimum confidence threshold to include in baseline (default: low).",
    )
    base_p.set_defaults(func=_cmd_baseline)

    hook_p = subparsers.add_parser(
        "install-hook",
        help="Install agentsecrets as a git pre-commit hook.",
    )
    hook_p.add_argument("--repo", default=".", help="Path to git repository (default: '.').")
    hook_p.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing pre-commit hook.",
    )
    hook_p.set_defaults(func=_cmd_install_hook)

    gi_p = subparsers.add_parser(
        "gitignore",
        help="Check or update .gitignore for agent config files.",
    )
    gi_p.add_argument("--repo", default=".", help="Path to repository (default: '.').")
    gi_p.add_argument(
        "--apply",
        action="store_true",
        help="Append missing recommended entries to .gitignore.",
    )
    gi_p.set_defaults(func=_cmd_gitignore)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    # Ensure stdout/stderr handle UTF-8 cleanly across Windows consoles
    for stream in (sys.stdout, sys.stderr):
        reconfig = getattr(stream, "reconfigure", None)
        if callable(reconfig):
            try:
                reconfig(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
