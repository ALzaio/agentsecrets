"""Unit tests for agentsecrets.sarif."""

from __future__ import annotations

import json

from agentsecrets import __version__, findings_to_sarif, format_findings_sarif, scan_content


def test_sarif_schema_levels_and_redaction() -> None:
    high_secret = "sk-proj-" + "FakeOpenAiSarifSecret123456"
    low_secret = "admin123"
    cfg = f'''{{
  "mcpServers": {{
    "svc": {{
      "env": {{
        "OPENAI_API_KEY": "{high_secret}",
        "DEFAULT_PASS": "{low_secret}"
      }}
    }}
  }}
}}'''
    findings = scan_content(".mcp.json", cfg)
    assert len(findings) == 2

    sarif = findings_to_sarif(findings)
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "agentsecrets"
    assert driver["version"] == __version__
    rule_ids = {r["id"] for r in driver["rules"]}
    assert rule_ids == {"known_key_openai", "env_var_password"}

    results = run["results"]
    assert len(results) == 2
    by_rule = {r["ruleId"]: r for r in results}
    assert by_rule["known_key_openai"]["level"] == "error"
    assert by_rule["env_var_password"]["level"] == "warning"

    loc = by_rule["known_key_openai"]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == ".mcp.json"
    assert loc["region"]["startLine"] >= 1
    assert "secretSha256" in by_rule["known_key_openai"]["partialFingerprints"]

    serialized = format_findings_sarif(findings)
    parsed = json.loads(serialized)
    assert parsed["version"] == "2.1.0"
    assert high_secret not in serialized
    assert low_secret not in serialized
