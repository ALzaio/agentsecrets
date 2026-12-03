"""Unit tests for agentsecrets.finder."""

from __future__ import annotations

from pathlib import Path

from agentsecrets.finder import find_agent_files, is_agent_config_path


def test_is_agent_config_path_positive() -> None:
    expected_true = [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude.json",
        ".mcp.json",
        "mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".windsurf/mcp_config.json",
        "claude_desktop_config.json",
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
        "opencode.json",
        # Subdirectory and Windows separators
        "packages/web/.claude/settings.local.json",
        "packages/web/.continue/config.json",
        "services/api/opencode.json",
        r".claude\settings.local.json",
        "./.mcp.json",
    ]
    for path in expected_true:
        assert is_agent_config_path(path) is True, f"Expected True for {path}"


def test_is_agent_config_path_negative_and_skipped_dirs() -> None:
    expected_false = [
        "",
        ".",
        "README.md",
        "src/foo_mcp.json",
        "settings.json",
        "config.toml",
        ".git/hooks/pre-commit",
        "node_modules/pkg/.mcp.json",
        ".venv/lib/.claude/settings.json",
        "venv/.cursor/mcp.json",
        "dist/.mcp.json",
        "build/.codex/config.toml",
        "__pycache__/mcp.json",
        ".tox/.gemini/settings.json",
        # Transcripts excluded by default
        ".claude/projects/demo/session.jsonl",
        ".codex/sessions/rollout.jsonl",
        ".gemini/tmp/chat.jsonl",
        # Non-agent jsonl never included
        "logs/events.jsonl",
    ]
    for path in expected_false:
        assert is_agent_config_path(path, include_transcripts=False) is False, f"Expected False for {path}"


def test_is_agent_config_path_transcripts() -> None:
    assert is_agent_config_path(".claude/projects/demo/session.jsonl", include_transcripts=True) is True
    assert is_agent_config_path(r".codex\sessions\rollout.jsonl", include_transcripts=True) is True
    assert is_agent_config_path(".gemini/chats/chat1.jsonl", include_transcripts=True) is True
    assert is_agent_config_path("logs/events.jsonl", include_transcripts=True) is False
    assert is_agent_config_path("node_modules/.claude/session.jsonl", include_transcripts=True) is False


def test_find_agent_files_skips_ignored_dirs(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.local.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".claude" / "session.jsonl").write_text('{"type": "x"}\n', encoding="utf-8")

    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text("", encoding="utf-8")

    (tmp_path / ".mcp.json").write_text("{}", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")

    # Should be skipped
    for ignored in (".git", "node_modules", ".venv", "build", "dist"):
        d = tmp_path / ignored / ".claude"
        d.mkdir(parents=True)
        (d / "settings.local.json").write_text("{}", encoding="utf-8")

    default_files = find_agent_files(tmp_path, include_transcripts=False)
    rels_default = [p.relative_to(tmp_path).as_posix() for p in default_files]
    assert rels_default == [
        ".claude/settings.local.json",
        ".codex/config.toml",
        ".mcp.json",
    ]

    with_transcripts = find_agent_files(tmp_path, include_transcripts=True)
    rels_tx = [p.relative_to(tmp_path).as_posix() for p in with_transcripts]
    assert rels_tx == [
        ".claude/session.jsonl",
        ".claude/settings.local.json",
        ".codex/config.toml",
        ".mcp.json",
    ]


def test_find_agent_files_missing_root(tmp_path: Path) -> None:
    assert find_agent_files(tmp_path / "does-not-exist") == []
