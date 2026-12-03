"""Privacy-safe Stage-2 decider gate via OpenRouter Decisions API (pure stdlib)."""

from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from .rules import Finding

DEFAULT_DECIDER_URL = "https://openrouter.ai/api/alpha/decisions"
DEFAULT_DECIDER_MODEL = "perplexity/pplx-decider-v1.3:free"


def _resolve_api_key(api_key: str | None) -> str:
    if api_key is not None and api_key.strip():
        return api_key.strip()
    env_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if env_key:
        return env_key
    key_file = os.environ.get("OPENROUTER_API_KEY_FILE", "").strip()
    if key_file:
        try:
            content = Path(key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise RuntimeError(f"Failed to read OPENROUTER_API_KEY_FILE {key_file!r}: {exc}") from exc
        if content:
            return content
    raise ValueError(
        "Missing OpenRouter API key: set OPENROUTER_API_KEY or OPENROUTER_API_KEY_FILE."
    )


def _resolve_endpoint(endpoint: str | None) -> str:
    if endpoint is not None and endpoint.strip():
        return endpoint.strip()
    env_url = os.environ.get("AGENTSECRETS_DECIDER_URL", "").strip()
    return env_url or DEFAULT_DECIDER_URL


def _resolve_cache_dir() -> Path | None:
    raw = os.environ.get("AGENTSECRETS_DECIDER_CACHE", "").strip()
    if not raw or raw == "0" or raw.lower() in {"false", "no", "off"}:
        return None
    if raw in {"1", "true", "yes", "on"}:
        return Path.home() / ".cache" / "agentsecrets" / "decider"
    return Path(raw)


def _serialize_finding_safe(finding: Finding) -> dict[str, Any]:
    """Extract ONLY redacted metadata and numeric/boolean features (never raw secrets)."""
    payload: dict[str, Any] = {
        "file": finding.file,
        "rule_id": finding.rule_id,
        "secret_type": finding.secret_type,
        "preview": finding.preview,
        "context": finding.context,
        "confidence": finding.confidence,
        "confidence_reason": finding.confidence_reason,
    }
    if finding.features is not None:
        payload["features"] = asdict(finding.features)
    return payload


def _cache_key(model: str, safe_finding: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"schema": "choice_v2", "model": model, "finding": safe_finding},
        sort_keys=True,
    )
    return hashlib.sha1(canonical.encode("utf-8")).hexdigest()


def _read_cache(cache_dir: Path, key: str) -> float | None:
    path = cache_dir / f"{key}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        prob = data.get("prob")
        if isinstance(prob, (int, float)) and not isinstance(prob, bool):
            return float(prob)
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return None
    return None


def _write_cache(cache_dir: Path, key: str, prob: float) -> None:
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        path = cache_dir / f"{key}.json"
        path.write_text(json.dumps({"prob": prob}), encoding="utf-8")
    except OSError:
        pass


def _clamp_prob(val: float) -> float:
    if val < 0.0:
        return 0.0
    if val > 1.0:
        return 1.0
    return float(val)


def _extract_true_probability(answer_obj: Any) -> float:
    """Parse P(real_secret == True) from an OpenRouter Decisions API answer item."""
    if isinstance(answer_obj, bool):
        return 1.0 if answer_obj else 0.0
    if isinstance(answer_obj, (int, float)):
        return _clamp_prob(float(answer_obj))
    if not isinstance(answer_obj, dict):
        return 0.5

    for direct_key in ("noul", "prob_true", "p_true"):
        if direct_key in answer_obj and isinstance(answer_obj[direct_key], (int, float)):
            return _clamp_prob(float(answer_obj[direct_key]))

    for dist_key in ("probabilities", "distribution", "scores"):
        dist = answer_obj.get(dist_key)
        if isinstance(dist, dict):
            for t_key in ("real_secret", "true", True, "True", "yes"):
                if t_key in dist and isinstance(dist[t_key], (int, float)):
                    return _clamp_prob(float(dist[t_key]))
            for f_key in ("dev_or_benign", "false", False, "False", "no"):
                if f_key in dist and isinstance(dist[f_key], (int, float)):
                    return _clamp_prob(1.0 - float(dist[f_key]))

    ans_val = answer_obj.get("answer", answer_obj.get("value"))
    for p_key in ("probability", "confidence", "score", "p"):
        if p_key in answer_obj and isinstance(answer_obj[p_key], (int, float)):
            p = _clamp_prob(float(answer_obj[p_key]))
            if ans_val is False or (isinstance(ans_val, str) and ans_val.lower() == "false"):
                if p > 0.5:
                    return _clamp_prob(1.0 - p)
            return p

    if isinstance(ans_val, bool):
        return 1.0 if ans_val else 0.0
    if isinstance(ans_val, str):
        if ans_val.lower() == "true":
            return 1.0
        if ans_val.lower() == "false":
            return 0.0
    return 0.5


def _post_decisions_batch(
    *,
    endpoint: str,
    api_key: str,
    model: str,
    batch_items: list[tuple[int, Finding, dict[str, Any]]],
    timeout: float = 30.0,
) -> dict[int, float]:
    state_entries: dict[str, dict[str, Any]] = {}
    questions: dict[str, dict[str, Any]] = {}
    qid_to_idx: dict[str, int] = {}

    for slot, (orig_idx, finding, safe_dict) in enumerate(batch_items):
        qid = f"q{slot}"
        qid_to_idx[qid] = orig_idx
        state_entries[qid] = safe_dict
        questions[qid] = {
            "type": "choice",
            "instructions": (
                f"Evaluate candidate {qid} (rule={finding.rule_id}, type={finding.secret_type}, "
                f"file={finding.file}, heuristic_confidence={finding.confidence}, "
                f"reason={finding.confidence_reason}): is this a real exposed secret rather than "
                f"a placeholder, mock/example value, or benign non-secret configuration?"
            ),
            "criteria": {
                "real_secret": "Real credential, API key, token, or non-trivial secret requiring rotation.",
                "dev_or_benign": "Local dev default (e.g. localhost/postgres/123456), placeholder, mock/test dummy, or benign config.",
            },
        }

    body = {
        "model": model,
        "state": json.dumps(state_entries, ensure_ascii=False),
        "questions": questions,
    }
    data_bytes = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=data_bytes,
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "agentsecrets/0.2.0",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_resp = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        raise RuntimeError(f"Decider HTTP {exc.code}: {detail or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Decider network error: {exc.reason}") from exc

    try:
        parsed = json.loads(raw_resp)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON from decider endpoint: {exc}") from exc

    answers = parsed.get("answers")
    if not isinstance(answers, dict):
        answers = parsed.get("decisions", {})
    if not isinstance(answers, dict):
        raise RuntimeError("Decider response missing 'answers' object.")

    results: dict[int, float] = {}
    for qid, orig_idx in qid_to_idx.items():
        results[orig_idx] = _extract_true_probability(answers.get(qid))
    return results


def filter_findings_with_decider(
    findings: list[Finding],
    *,
    model: str = DEFAULT_DECIDER_MODEL,
    threshold: float = 0.5,
    batch_size: int = 8,
    endpoint: str | None = None,
    api_key: str | None = None,
) -> list[Finding]:
    """Filter redacted findings using OpenRouter's Decisions API.

    Strictly operates on redacted ``Finding`` fields and numeric/boolean
    ``FindingFeatures`` — never reads or transmits raw secrets.
    """
    if not model.endswith(":free") and os.environ.get("AGENTSECRETS_ALLOW_PAID") != "1":
        raise ValueError(
            f"Refusing non-free decider model {model!r}; set AGENTSECRETS_ALLOW_PAID=1 to allow paid models."
        )
    if batch_size < 1:
        raise ValueError(f"batch_size must be >= 1, got {batch_size}")
    if not 0.0 <= threshold <= 1.0:
        raise ValueError(f"threshold must be in [0.0, 1.0], got {threshold}")

    if not findings:
        return []

    cache_dir = _resolve_cache_dir()
    probs: dict[int, float] = {}
    uncached: list[tuple[int, Finding, dict[str, Any], str | None]] = []

    for idx, finding in enumerate(findings):
        safe_dict = _serialize_finding_safe(finding)
        c_key: str | None = None
        if cache_dir is not None:
            c_key = _cache_key(model, safe_dict)
            cached_prob = _read_cache(cache_dir, c_key)
            if cached_prob is not None:
                probs[idx] = cached_prob
                continue
        uncached.append((idx, finding, safe_dict, c_key))

    if uncached:
        resolved_key = _resolve_api_key(api_key)
        resolved_url = _resolve_endpoint(endpoint)
        for start in range(0, len(uncached), batch_size):
            chunk = uncached[start : start + batch_size]
            batch_payload = [(idx, f, s) for idx, f, s, _ in chunk]
            batch_probs = _post_decisions_batch(
                endpoint=resolved_url,
                api_key=resolved_key,
                model=model,
                batch_items=batch_payload,
            )
            for idx, _, _, c_key in chunk:
                prob = batch_probs[idx]
                probs[idx] = prob
                if cache_dir is not None and c_key is not None:
                    _write_cache(cache_dir, c_key, prob)

    kept: list[Finding] = []
    for idx, finding in enumerate(findings):
        prob = probs[idx]
        if prob >= threshold:
            kept.append(replace(finding, decider_prob=round(prob, 4)))
    return kept
