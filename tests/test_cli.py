"""Unit tests for agentsecrets.cli."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from agentsecrets import __version__
from agentsecrets.cli import RECOMMENDED_GITIGNORE_ENTRIES, main


def test_cli_scan_directory_and_single_file_redaction(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_secret = "CliFakeSecret987!"
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    cfg = claude_dir / "settings.local.json"
    cfg.write_text(
        json.dumps({"permissions": {"allow": [f"Bash(mysql -u root -p{fake_secret} db:*)"]}}),
        encoding="utf-8",
    )

    # Text scan on directory -> exit 1
    rc = main(["scan", str(tmp_path)])
    assert rc == 1
    out_text = capsys.readouterr().out
    assert "cmd_flag_mysql_p" in out_text
    assert "Cl***" in out_text
    assert fake_secret not in out_text

    # JSON scan on single file -> exit 1
    rc_json = main(["scan", str(cfg), "--json"])
    assert rc_json == 1
    out_json = capsys.readouterr().out
    assert fake_secret not in out_json
    parsed = json.loads(out_json)
    assert parsed["count"] == 1
    assert parsed["findings"][0]["preview"] == "Cl***"


def test_cli_scan_clean_and_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(docker run -p 8080:80 nginx)"]}}),
        encoding="utf-8",
    )
    assert main(["scan", str(tmp_path)]) == 0
    capsys.readouterr()

    assert main(["scan", str(tmp_path / "missing")]) == 2
    capsys.readouterr()


def test_cli_scan_include_transcripts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fake_tx = "TxCliFakeSecret42"
    gemini_dir = tmp_path / ".gemini"
    gemini_dir.mkdir()
    (gemini_dir / "chat.jsonl").write_text(
        json.dumps({"command": f"redis-cli -a {fake_tx}"}) + "\n",
        encoding="utf-8",
    )

    assert main(["scan", str(tmp_path)]) == 0
    capsys.readouterr()

    assert main(["scan", str(tmp_path), "--include-transcripts", "--json"]) == 1
    out = capsys.readouterr().out
    assert fake_tx not in out
    assert json.loads(out)["count"] == 1


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def test_cli_pre_commit_in_memory_staged_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@example.com")
    _git(tmp_path, "config", "user.name", "Test User")

    fake_staged = "StagedFakeSecret77!"
    mcp_file = tmp_path / ".mcp.json"
    mcp_file.write_text(
        json.dumps({"mcpServers": {"db": {"env": {"DB_PASSWORD": fake_staged}}}}),
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".mcp.json")

    # Overwrite working tree with clean content WITHOUT re-staging:
    # pre-commit MUST inspect the staged index blob (`git show :.mcp.json`), not working tree!
    mcp_file.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")

    rc = main(["pre-commit", "--repo", str(tmp_path), "--json"])
    assert rc == 1
    out = capsys.readouterr().out
    assert fake_staged not in out
    payload = json.loads(out)
    assert payload["count"] == 1
    assert payload["findings"][0]["file"] == ".mcp.json"

    # Now stage the clean file -> should pass with exit 0
    _git(tmp_path, "add", ".mcp.json")
    assert main(["pre-commit", "--repo", str(tmp_path)]) == 0
    capsys.readouterr()


def test_cli_install_hook(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _git(tmp_path, "init")
    hook = tmp_path / ".git" / "hooks" / "pre-commit"

    # Fresh install succeeds
    assert main(["install-hook", "--repo", str(tmp_path)]) == 0
    capsys.readouterr()
    assert hook.exists()
    assert "agentsecrets pre-commit" in hook.read_text(encoding="utf-8")

    # Idempotent if already our hook
    assert main(["install-hook", "--repo", str(tmp_path)]) == 0
    capsys.readouterr()

    # Custom hook refuses overwrite without --force
    hook.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
    assert main(["install-hook", "--repo", str(tmp_path)]) == 1
    capsys.readouterr()
    assert "echo custom" in hook.read_text(encoding="utf-8")

    # --force overwrites
    assert main(["install-hook", "--repo", str(tmp_path), "--force"]) == 0
    capsys.readouterr()
    assert "agentsecrets pre-commit" in hook.read_text(encoding="utf-8")


def test_cli_gitignore_suggest_and_apply(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gi = tmp_path / ".gitignore"
    gi.write_text("*.pyc\n.mcp.json\n", encoding="utf-8")

    # Suggest mode does not modify file
    assert main(["gitignore", "--repo", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert ".claude/settings.local.json" in out
    assert gi.read_text(encoding="utf-8") == "*.pyc\n.mcp.json\n"

    # Apply mode appends missing entries
    assert main(["gitignore", "--repo", str(tmp_path), "--apply"]) == 0
    capsys.readouterr()
    updated = gi.read_text(encoding="utf-8")
    for entry in RECOMMENDED_GITIGNORE_ENTRIES:
        assert entry in updated

    # Re-running --apply is idempotent
    assert main(["gitignore", "--repo", str(tmp_path), "--apply"]) == 0
    out2 = capsys.readouterr().out
    assert "already in .gitignore" in out2
    assert gi.read_text(encoding="utf-8") == updated


def test_cli_version_sarif_min_confidence_and_json_fields(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    assert __version__ in capsys.readouterr().out

    low_secret = "admin123"
    high_secret = "sk-proj-" + "FakeCliHighConfidenceKey123456"
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "svc": {
                        "env": {
                            "DEFAULT_PASS": low_secret,
                            "OPENAI_API_KEY": high_secret,
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    # JSON output includes confidence fields and omits features
    assert main(["scan", str(tmp_path), "--format", "json"]) == 1
    json_out = capsys.readouterr().out
    parsed_json = json.loads(json_out)
    assert parsed_json["count"] == 2
    for item in parsed_json["findings"]:
        assert "confidence" in item
        assert "confidence_reason" in item
        assert "features" not in item

    # --min-confidence high filters out low_secret
    assert main(["scan", str(tmp_path), "--min-confidence", "high", "--json"]) == 1
    high_json = json.loads(capsys.readouterr().out)
    assert high_json["count"] == 1
    assert high_json["findings"][0]["rule_id"] == "known_key_openai"

    # --sarif shortcut produces valid SARIF 2.1.0 with zero raw secrets
    assert main(["scan", str(tmp_path), "--sarif"]) == 1
    sarif_out = capsys.readouterr().out
    assert high_secret not in sarif_out
    assert low_secret not in sarif_out
    sarif = json.loads(sarif_out)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2


def test_cli_baseline_suppresses_known_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    s1 = "BaselinedSecret99!"
    s2 = "NewAddedSecret88!"
    mcp = tmp_path / ".mcp.json"
    mcp.write_text(
        json.dumps({"mcpServers": {"db": {"env": {"DB_PASSWORD": s1}}}}),
        encoding="utf-8",
    )
    baseline_file = tmp_path / ".agentsecrets-baseline.json"

    assert main(["baseline", str(tmp_path), "--out", str(baseline_file)]) == 0
    capsys.readouterr()
    assert baseline_file.exists()
    baseline_text = baseline_file.read_text(encoding="utf-8")
    assert s1 not in baseline_text
    baseline_data = json.loads(baseline_text)
    assert baseline_data["version"] == 1
    assert len(baseline_data["ignore_sha256"]) == 1

    # Scanning with baseline suppresses s1 -> exit 0
    assert main(["scan", str(tmp_path), "--baseline", str(baseline_file)]) == 0
    capsys.readouterr()

    # Adding a new secret s2 -> only s2 is reported
    mcp.write_text(
        json.dumps({"mcpServers": {"db": {"env": {"DB_PASSWORD": s1, "API_SECRET": s2}}}}),
        encoding="utf-8",
    )
    assert main(["scan", str(tmp_path), "--baseline", str(baseline_file), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["findings"][0]["preview"] == "Ne***"

    # pre-commit also honors --baseline and --sarif
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@example.com")
    _git(tmp_path, "config", "user.name", "Test User")
    _git(tmp_path, "add", ".mcp.json")
    assert (
        main(
            [
                "pre-commit",
                "--repo",
                str(tmp_path),
                "--baseline",
                str(baseline_file),
                "--sarif",
            ]
        )
        == 1
    )
    pre_sarif = json.loads(capsys.readouterr().out)
    assert len(pre_sarif["runs"][0]["results"]) == 1


def test_cli_scan_git_history_and_decider(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@example.com")
    _git(tmp_path, "config", "user.name", "Test User")

    old_secret = "tvly-" + "FakeCliGitHistTavily1234567"
    mcp = tmp_path / ".mcp.json"
    mcp.write_text(
        json.dumps({"mcpServers": {"t": {"env": {"TAVILY_API_KEY": old_secret}}}}),
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".mcp.json")
    _git(tmp_path, "commit", "-m", "add tavily")

    mcp.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
    _git(tmp_path, "add", ".mcp.json")
    _git(tmp_path, "commit", "-m", "clean")

    monkeypatch.setenv("OPENROUTER_API_KEY", "or-cli-test")
    monkeypatch.delenv("AGENTSECRETS_DECIDER_CACHE", raising=False)

    class _Resp:
        def read(self) -> bytes:
            return json.dumps(
                {"answers": {"q0": {"probabilities": {"true": 0.95, "false": 0.05}}}}
            ).encode("utf-8")

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    with patch("urllib.request.urlopen", return_value=_Resp()):
        rc = main(["scan", str(tmp_path), "--git-history", "--decider", "--json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["count"] == 1
    assert out["findings"][0]["commit"]
    assert out["findings"][0]["decider_prob"] == 0.95
