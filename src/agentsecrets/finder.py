"""Discover coding agent configuration files and transcripts."""

from __future__ import annotations

import os
from pathlib import Path

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        "dist",
        "build",
    }
)

# Relative subpaths (must match directory/file boundary)
_MULTI_SEGMENT_CONFIGS: tuple[str, ...] = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".windsurf/mcp_config.json",
    ".codex/config.toml",
    ".codex/config.json",
    ".codex/settings.json",
    ".gemini/settings.json",
    ".gemini/settings.local.json",
    ".continue/config.json",
    ".roo/mcp.json",
    ".cline/mcp_settings.json",
    ".zed/settings.json",
    ".amazonq/mcp.json",
    ".github/copilot/mcp.json",
    ".opencode/config.json",
)

# Standalone config filenames (matched at repo root or any non-skipped subdir)
_SINGLE_FILE_CONFIGS: frozenset[str] = frozenset(
    {
        ".claude.json",
        ".mcp.json",
        "mcp.json",
        "claude_desktop_config.json",
        "opencode.json",
    }
)

AGENT_CONFIG_PATTERNS: tuple[str, ...] = (
    *_MULTI_SEGMENT_CONFIGS,
    ".claude.json",
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    "opencode.json",
)

_TRANSCRIPT_AGENT_DIRS: frozenset[str] = frozenset({".claude", ".codex", ".gemini"})


def _normalize_rel_path(rel_path: str) -> str:
    """Normalize a relative path to clean forward-slash form."""
    norm = rel_path.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    return norm


def is_agent_config_path(rel_path: str, include_transcripts: bool = False) -> bool:
    """Return True if a forward- or backslash-delimited relative path is an agent config.

    Respects ``SKIP_DIRS`` at every path segment so this helper is reusable for
    both ``pre-commit`` staged path filtering and remote repository tree filtering.
    """
    norm = _normalize_rel_path(rel_path)
    if not norm or norm == ".":
        return False

    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts:
        return False

    # Ignore anything inside skipped directories
    if any(part in SKIP_DIRS for part in parts):
        return False

    basename = parts[-1]
    if basename in _SINGLE_FILE_CONFIGS:
        return True

    for pattern in _MULTI_SEGMENT_CONFIGS:
        if norm == pattern or norm.endswith("/" + pattern):
            return True

    if include_transcripts and basename.lower().endswith(".jsonl"):
        if any(parent in _TRANSCRIPT_AGENT_DIRS for parent in parts[:-1]):
            return True

    return False


def find_agent_files(root: Path, include_transcripts: bool = False) -> list[Path]:
    """Walk ``root`` and return sorted paths to discovered agent config files."""
    root_path = Path(root)
    if not root_path.exists() or not root_path.is_dir():
        return []

    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        # Prune skipped directories in-place before descending
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            full_path = Path(dirpath) / fname
            try:
                rel = os.path.relpath(full_path, root_path)
            except ValueError:
                continue
            if is_agent_config_path(rel, include_transcripts=include_transcripts):
                found.append(full_path)

    found.sort(key=lambda p: p.as_posix())
    return found
