"""Unit tests for agentsecrets.decider (mocked HTTP, zero raw secret leakage)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from agentsecrets.decider import filter_findings_with_decider
from agentsecrets.rules import scan_content


class _FakeHttpResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._data = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_decider_batching_threshold_and_zero_raw_secret_leakage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-test-key")
    monkeypatch.delenv("AGENTSECRETS_DECIDER_CACHE", raising=False)

    # Create 10 distinct findings -> should batch into 8 + 2 HTTP POSTs
    raw_secrets = [f"UniqueRawSecretValue_{idx}_XyZ!" for idx in range(10)]
    env_entries = {f"SECRET_KEY_{idx}": val for idx, val in enumerate(raw_secrets)}
    cfg = json.dumps({"mcpServers": {"svc": {"env": env_entries}}}, indent=2)
    findings = scan_content(".mcp.json", cfg)
    assert len(findings) == 10

    captured_requests: list[dict[str, Any]] = []

    def fake_urlopen(req: Any, timeout: float = 30.0) -> _FakeHttpResponse:
        raw_body = req.data.decode("utf-8")
        # STRICT PRIVACY ASSERTION: raw secrets must NEVER appear in the HTTP payload or headers
        for secret in raw_secrets:
            assert secret not in raw_body, f"Raw secret leaked to decider HTTP payload: {secret}"
        for h_val in req.headers.values():
            for secret in raw_secrets:
                assert secret not in str(h_val)

        parsed = json.loads(raw_body)
        captured_requests.append(parsed)
        qids = list(parsed["questions"].keys())
        answers: dict[str, Any] = {}
        # Alternate keeping even qids (0.88) and dropping odd qids (0.22)
        for slot, qid in enumerate(qids):
            p_true = 0.88 if slot % 2 == 0 else 0.22
            answers[qid] = {
                "answer": p_true >= 0.5,
                "probabilities": {"true": p_true, "false": round(1.0 - p_true, 2)},
            }
        return _FakeHttpResponse({"answers": answers})

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        kept = filter_findings_with_decider(findings, threshold=0.5, batch_size=8)

    assert len(captured_requests) == 2
    assert list(captured_requests[0]["questions"].keys()) == [f"q{i}" for i in range(8)]
    assert list(captured_requests[1]["questions"].keys()) == ["q0", "q1"]
    assert len(kept) == 5
    assert all(f.decider_prob == 0.88 for f in kept)


def test_decider_rejects_paid_model_without_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-test-key")
    monkeypatch.delenv("AGENTSECRETS_ALLOW_PAID", raising=False)
    findings = scan_content(".mcp.json", '{"mcpServers":{"a":{"env":{"API_KEY":"RealKey9988!"}}}}')

    with pytest.raises(ValueError, match="AGENTSECRETS_ALLOW_PAID=1"):
        filter_findings_with_decider(findings, model="openai/gpt-4o-mini")


def test_decider_key_file_and_disk_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = tmp_path / "or_key.txt"
    key_file.write_text("  or-file-key-123  \n", encoding="utf-8")
    cache_dir = tmp_path / "decider_cache"

    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY_FILE", str(key_file))
    monkeypatch.setenv("AGENTSECRETS_DECIDER_CACHE", str(cache_dir))

    findings = scan_content(".mcp.json", '{"mcpServers":{"a":{"env":{"API_KEY":"CacheableKey9988!"}}}}')
    call_count = 0

    def fake_urlopen(req: Any, timeout: float = 30.0) -> _FakeHttpResponse:
        nonlocal call_count
        call_count += 1
        assert req.get_header("Authorization") == "Bearer or-file-key-123"
        return _FakeHttpResponse({"answers": {"q0": {"probabilities": {"true": 0.91234}}}})

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        first = filter_findings_with_decider(findings)
        second = filter_findings_with_decider(findings)

    assert call_count == 1
    assert len(first) == 1 and first[0].decider_prob == 0.9123
    assert len(second) == 1 and second[0].decider_prob == 0.9123


def test_decider_parses_noul_and_real_secret_choice_schemas(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agentsecrets.decider import _extract_true_probability

    assert _extract_true_probability({"type": "noul", "noul": 0.77}) == 0.77
    assert _extract_true_probability(
        {"type": "choice", "probabilities": {"real_secret": 0.91, "dev_or_benign": 0.09}}
    ) == 0.91
    assert _extract_true_probability(
        {"type": "choice", "probabilities": {"dev_or_benign": 0.85}}
    ) == pytest.approx(0.15)
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-test-key")
    monkeypatch.delenv("AGENTSECRETS_DECIDER_CACHE", raising=False)
    findings = scan_content(".mcp.json", '{"mcpServers":{"a":{"env":{"API_KEY":"NoulKey9988!"}}}}')
    with patch(
        "urllib.request.urlopen",
        return_value=_FakeHttpResponse({"answers": {"q0": {"type": "noul", "noul": 0.82}}}),
    ):
        kept = filter_findings_with_decider(findings, threshold=0.5)
    assert len(kept) == 1 and kept[0].decider_prob == 0.82
