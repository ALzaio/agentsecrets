"""SARIF v2.1.0 exporter for agentsecrets findings."""

from __future__ import annotations

import json
from typing import Any

from .rules import Finding

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"


def _tool_version() -> str:
    from . import __version__

    return __version__


def _sarif_level(confidence: str) -> str:
    return "error" if confidence == "high" else "warning"


def findings_to_sarif(findings: list[Finding]) -> dict[str, Any]:
    """Convert redacted ``Finding`` objects into a valid SARIF v2.1.0 dictionary."""
    rule_descriptions: dict[str, str] = {}
    for f in findings:
        if f.rule_id not in rule_descriptions:
            rule_descriptions[f.rule_id] = f"Exposed {f.secret_type} detected by {f.rule_id}"

    rules = [
        {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": desc},
        }
        for rule_id, desc in sorted(rule_descriptions.items())
    ]

    results: list[dict[str, Any]] = []
    for f in findings:
        props: dict[str, Any] = {
            "confidence": f.confidence,
            "confidence_reason": f.confidence_reason,
            "secret_type": f.secret_type,
        }
        if f.commit is not None:
            props["commit"] = f.commit
        if f.decider_prob is not None:
            props["decider_prob"] = f.decider_prob

        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.confidence),
                "message": {
                    "text": (
                        f"Exposed {f.secret_type} ({f.rule_id}, confidence={f.confidence}): "
                        f"preview={f.preview}; context: {f.context}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {
                    "secretSha256": f.sha256,
                },
                "properties": props,
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentsecrets",
                        "version": _tool_version(),
                        "informationUri": "https://github.com/ALzaio/agentsecrets",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def format_findings_sarif(findings: list[Finding]) -> str:
    """Serialize ``findings`` as formatted SARIF v2.1.0 JSON."""
    return json.dumps(findings_to_sarif(findings), indent=2)
