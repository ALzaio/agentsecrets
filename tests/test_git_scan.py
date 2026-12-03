"""Unit tests for agentsecrets.git_scan."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from agentsecrets import scan_directory, scan_git_history


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def test_git_scan_catches_deleted_secret_and_deduplicates(tmp_path: Path) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@example.com")
    _git(tmp_path, "config", "user.name", "Test User")

    deleted_secret = "glpat-" + "FakeGitHistorySecret123456"
    mcp_file = tmp_path / ".mcp.json"

    # Commit 1: secret introduced
    mcp_file.write_text(
        json.dumps({"mcpServers": {"gl": {"env": {"GITLAB_TOKEN": deleted_secret}}}}),
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".mcp.json")
    _git(tmp_path, "commit", "-m", "add gitlab token")

    # Commit 2: file modified while keeping the exact same secret -> new blob, same (file, sha256)
    mcp_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "gl": {"env": {"GITLAB_TOKEN": deleted_secret, "MODE": "prod"}},
                }
            }
        ),
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".mcp.json")
    _git(tmp_path, "commit", "-m", "modify config keep token")

    # Commit 3: secret removed so HEAD is completely clean
    mcp_file.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
    _git(tmp_path, "add", ".mcp.json")
    _git(tmp_path, "commit", "-m", "remove token")

    # Working tree scan finds nothing
    assert scan_directory(tmp_path) == []

    # History scan catches the deleted secret and deduplicates across commits 1 and 2
    hist_findings = scan_git_history(tmp_path)
    assert len(hist_findings) == 1
    f = hist_findings[0]
    assert f.file == ".mcp.json"
    assert f.rule_id == "known_key_gitlab"
    assert f.commit is not None and len(f.commit) >= 4
    assert deleted_secret not in f.preview
    assert deleted_secret not in f.context

    # max_commits=1 only inspects latest clean commit
    assert scan_git_history(tmp_path, max_commits=1) == []


def test_git_scan_respects_include_transcripts(tmp_path: Path) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@example.com")
    _git(tmp_path, "config", "user.name", "Test User")

    tx_secret = "FakeGitHistoryTxSecret99"
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "session.jsonl").write_text(
        json.dumps({"command": f"sshpass -p {tx_secret} ssh host"}) + "\n",
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".claude/session.jsonl")
    _git(tmp_path, "commit", "-m", "add transcript")

    assert scan_git_history(tmp_path, include_transcripts=False) == []
    tx_findings = scan_git_history(tmp_path, include_transcripts=True)
    assert len(tx_findings) == 1
    assert tx_findings[0].file == ".claude/session.jsonl"
    assert tx_secret not in tx_findings[0].preview
    assert tx_secret not in tx_findings[0].context
