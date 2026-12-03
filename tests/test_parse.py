"""Unit tests for agentsecrets.parse."""

from __future__ import annotations

from agentsecrets.parse import extract_items, split_shell_commands


def test_split_shell_commands_compound_and_posix() -> None:
    cmds = split_shell_commands("PGPASSWORD=abc psql -h db && mysql -u root -pXYZ; redis-cli -a secret | cat")
    assert cmds == [
        ["PGPASSWORD=abc", "psql", "-h", "db"],
        ["mysql", "-u", "root", "-pXYZ"],
        ["redis-cli", "-a", "secret"],
        ["cat"],
    ]


def test_split_shell_commands_newlines_and_quotes() -> None:
    cmds = split_shell_commands('echo "a && b"\nsshpass -p "p@ss;123" ssh user@host || true')
    assert cmds == [
        ["echo", "a && b"],
        ["sshpass", "-p", "p@ss;123", "ssh", "user@host"],
        ["true"],
    ]


def test_split_shell_commands_unclosed_quote_fallback() -> None:
    # Should never raise ValueError on truncated allowlists
    cmds = split_shell_commands('curl -H "Authorization: Bearer tok_fake_123 && echo ok')
    assert len(cmds) == 1
    assert cmds[0][0] == "curl"
    assert cmds[0][1] == "-H"
    assert "Authorization: Bearer tok_fake_123" in cmds[0][2]

    cmds2 = split_shell_commands("mysql -u root -p'fake_pw")
    assert cmds2 == [["mysql", "-u", "root", "-pfake_pw"]]


def test_split_shell_commands_windows_paths_posix_mode() -> None:
    # Posix=True must treat single/double quotes consistently even with Windows paths
    cmds = split_shell_commands('"C:/Program Files/tool.exe" --token "tok_12345"')
    assert cmds == [["C:/Program Files/tool.exe", "--token", "tok_12345"]]


def test_extract_claude_permissions_hooks_and_lines() -> None:
    content = """{
  "permissions": {
    "allow": [
      "Bash(mysql -u root -pFakePass1:*)" ,
      "Bash(curl https://example.com *)",
      "WebFetch(https://user:FakePass2@example.com/api:*)"
    ],
    "ask": [
      "Bash(sshpass -p FakePass3 ssh host)"
    ]
  },
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "curl -H 'Authorization: Bearer FakeTok123' https://hook.local"
          }
        ]
      }
    ]
  }
}
"""
    items = extract_items(".claude/settings.local.json", content)
    cmds = {it.key_path: (it.kind, it.line, it.value) for it in items}

    assert cmds["permissions.allow[0]"] == ("command", 4, "mysql -u root -pFakePass1")
    assert cmds["permissions.allow[1]"] == ("command", 5, "curl https://example.com")
    assert cmds["permissions.allow[2]"] == ("url", 6, "https://user:FakePass2@example.com/api")
    assert cmds["permissions.ask[0]"] == ("command", 9, "sshpass -p FakePass3 ssh host")
    assert cmds["hooks.PreToolUse[0].hooks[0].command"] == (
        "command",
        18,
        "curl -H 'Authorization: Bearer FakeTok123' https://hook.local",
    )


def test_extract_jsonc_with_comments_and_trailing_commas() -> None:
    content = """{
  // MCP config with comment
  "mcpServers": {
    "db": {
      "command": "npx",
      "args": ["-y", "pg-mcp", "--password", "FakePgPass"],
      "env": {
        "API_KEY": "FakeKey999", // trailing comma below
      },
    },
  },
}
"""
    items = extract_items(".vscode/mcp.json", content)
    by_path = {it.key_path: it for it in items}
    assert by_path["mcpServers.db.command"].kind == "command"
    assert by_path["mcpServers.db.command"].line == 5
    assert "FakePgPass" in by_path["mcpServers.db.command"].value
    assert by_path["mcpServers.db.env.API_KEY"].kind == "env"
    assert by_path["mcpServers.db.env.API_KEY"].line == 8
    assert by_path["mcpServers.db.env.API_KEY"].value == "FakeKey999"


def test_extract_toml_codex_config() -> None:
    toml_content = """
model = "o3"

[mcp_servers.postgres]
command = "npx"
args = ["-y", "server-postgres", "postgresql://admin:FakeDbPass@db.local/app"]
url = "https://mcp.local/sse"

[mcp_servers.postgres.env]
SERVICE_TOKEN = "FakeSvcTok123"

[mcp_servers.postgres.headers]
Authorization = "Bearer FakeBearer999"

[mcp_servers.http_svc]
url = "https://codex-tools.internal/mcp"
http_headers = { "X-API-Key" = "FakeHttpHdrKey" }
"""
    items = extract_items(".codex/config.toml", toml_content)
    kinds = {(it.kind, it.name, it.value) for it in items}
    assert ("env", "SERVICE_TOKEN", "FakeSvcTok123") in kinds
    assert ("header", "Authorization", "Bearer FakeBearer999") in kinds
    assert ("header", "X-API-Key", "FakeHttpHdrKey") in kinds
    assert ("url", "url", "https://mcp.local/sse") in kinds
    assert any(it.kind == "command" and "postgresql://admin:FakeDbPass@db.local/app" in it.value for it in items)


def test_extract_jsonl_transcript() -> None:
    jsonl = (
        '{"type":"assistant","content":[{"type":"tool_use","name":"Bash","input":{"command":"mysql -u root -pFakeTx1"}}]}\n'
        '{"type":"function_call","name":"shell","arguments":"{\\"command\\": \\"redis-cli -a FakeTx2\\"}"}\n'
    )
    items = extract_items(".claude/session.jsonl", jsonl)
    cmds = [(it.line, it.value) for it in items if it.kind == "command"]
    assert (1, "mysql -u root -pFakeTx1") in cmds
    assert (2, "redis-cli -a FakeTx2") in cmds
