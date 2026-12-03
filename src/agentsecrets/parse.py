"""Parse coding agent config files, transcripts, and shell commands."""

from __future__ import annotations

import bisect
import json
import re
import shlex
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ExtractedItem:
    """A single extracted candidate string from an agent config or transcript."""

    kind: str  # "command", "env", "header", "url", "value"
    file: str
    line: int
    key_path: str
    name: str | None
    value: str


_URL_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "url",
        "uri",
        "baseurl",
        "base_url",
        "serverurl",
        "server_url",
        "sseurl",
        "sse_url",
        "endpoint",
        "connectionstring",
        "connection_string",
    }
)

_ALLOWLIST_COMMAND_KEYS: frozenset[str] = frozenset(
    {
        "allow",
        "ask",
        "deny",
        "commands",
        "allowed_commands",
        "approved_commands",
        "command_allowlist",
    }
)

_TRANSCRIPT_COMMAND_KEYS: frozenset[str] = frozenset(
    {
        "command",
        "cmd",
        "commandline",
        "command_line",
        "shell_command",
    }
)


class _LineIndex:
    """Fast 1-based line number lookup for character offsets."""

    def __init__(self, text: str) -> None:
        self._newlines = [i for i, ch in enumerate(text) if ch == "\n"]

    def line_of(self, offset: int) -> int:
        return bisect.bisect_left(self._newlines, offset) + 1


@dataclass
class _JsonNode:
    kind: str  # "dict", "list", "scalar"
    line: int
    value: Any
    entries: list[tuple[str, int, _JsonNode]] | None = None
    items: list[_JsonNode] | None = None


def _skip_ws(text: str, idx: int) -> int:
    n = len(text)
    while idx < n and text[idx] in " \t\r\n":
        idx += 1
    return idx


def _parse_json_node(
    text: str, idx: int, decoder: json.JSONDecoder, lines: _LineIndex
) -> tuple[_JsonNode, int]:
    idx = _skip_ws(text, idx)
    n = len(text)
    if idx >= n:
        raise ValueError("Unexpected end of JSON")

    ch = text[idx]
    node_line = lines.line_of(idx)

    if ch == "{":
        idx += 1
        entries: list[tuple[str, int, _JsonNode]] = []
        raw_dict: dict[str, Any] = {}
        idx = _skip_ws(text, idx)
        if idx < n and text[idx] == "}":
            return _JsonNode(kind="dict", line=node_line, value=raw_dict, entries=entries), idx + 1
        while idx < n:
            idx = _skip_ws(text, idx)
            key_line = lines.line_of(idx)
            key, idx = decoder.raw_decode(text, idx)
            if not isinstance(key, str):
                raise ValueError("JSON object key must be string")
            idx = _skip_ws(text, idx)
            if idx >= n or text[idx] != ":":
                raise ValueError("Expected ':' in JSON object")
            idx += 1
            val_node, idx = _parse_json_node(text, idx, decoder, lines)
            entries.append((key, key_line, val_node))
            raw_dict[key] = val_node.value
            idx = _skip_ws(text, idx)
            if idx < n and text[idx] == ",":
                idx += 1
                continue
            if idx < n and text[idx] == "}":
                idx += 1
                return _JsonNode(kind="dict", line=node_line, value=raw_dict, entries=entries), idx
            raise ValueError("Expected ',' or '}' in JSON object")
        raise ValueError("Unterminated JSON object")

    if ch == "[":
        idx += 1
        items: list[_JsonNode] = []
        raw_list: list[Any] = []
        idx = _skip_ws(text, idx)
        if idx < n and text[idx] == "]":
            return _JsonNode(kind="list", line=node_line, value=raw_list, items=items), idx + 1
        while idx < n:
            elem_node, idx = _parse_json_node(text, idx, decoder, lines)
            items.append(elem_node)
            raw_list.append(elem_node.value)
            idx = _skip_ws(text, idx)
            if idx < n and text[idx] == ",":
                idx += 1
                continue
            if idx < n and text[idx] == "]":
                idx += 1
                return _JsonNode(kind="list", line=node_line, value=raw_list, items=items), idx
            raise ValueError("Expected ',' or ']' in JSON array")
        raise ValueError("Unterminated JSON array")

    val, end_idx = decoder.raw_decode(text, idx)
    return _JsonNode(kind="scalar", line=node_line, value=val), end_idx


def _strip_jsonc(text: str) -> str:
    """Strip //, /* ... */ comments and trailing commas while preserving line numbers."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_str = False
    escape = False

    # Pass 1: strip comments, preserving newlines so line offsets stay exact
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
        else:
            out.append(ch)
            i += 1

    # Pass 2: strip trailing commas before } or ] outside strings
    cleaned = "".join(out)
    out2 = list(cleaned)
    in_str = False
    escape = False
    for idx, ch in enumerate(cleaned):
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == ",":
            j = idx + 1
            while j < len(cleaned) and cleaned[j] in " \t\r\n":
                j += 1
            if j < len(cleaned) and cleaned[j] in "}]":
                out2[idx] = " "
    return "".join(out2)


def _parse_json_tree(content: str) -> _JsonNode | None:
    """Parse JSON (or JSONC fallback) into a line-annotated node tree."""
    text = content.lstrip("\ufeff")
    # Preserve leading line count if BOM stripped (BOM is on line 1, zero newlines)
    decoder = json.JSONDecoder()
    lines = _LineIndex(text)
    try:
        node, end_idx = _parse_json_node(text, 0, decoder, lines)
        if _skip_ws(text, end_idx) == len(text):
            return node
    except (ValueError, json.JSONDecodeError):
        pass

    stripped = _strip_jsonc(text)
    try:
        node, end_idx = _parse_json_node(stripped, 0, decoder, _LineIndex(stripped))
        if _skip_ws(stripped, end_idx) == len(stripped):
            return node
    except (ValueError, json.JSONDecodeError):
        pass
    return None


def _unwrap_permission_rule(raw: str) -> tuple[str, str] | None:
    """Unwrap Claude permission rules like ``Bash(cmd:*)`` or ``WebFetch(url)``."""
    s = raw.strip()
    if s.startswith("Bash(") and s.endswith(")"):
        inner = s[5:-1].strip()
        if inner.endswith(":*"):
            inner = inner[:-2].rstrip()
        elif inner.endswith("*"):
            inner = inner[:-1].rstrip()
        if inner:
            return ("command", inner)
        return ("value", "")
    if s.startswith("WebFetch(") and s.endswith(")"):
        inner = s[9:-1].strip()
        if inner.endswith(":*"):
            inner = inner[:-2].rstrip()
        elif inner.endswith("*"):
            inner = inner[:-1].rstrip()
        if "://" in inner:
            return ("url", inner)
        return ("value", inner)
    return None


def _join_command_args(cmd: str, args: list[str]) -> str:
    tokens = [cmd, *args]
    return " ".join(shlex.quote(tok) if tok != "" else "''" for tok in tokens)


def _walk_json_node(
    node: _JsonNode,
    file_label: str,
    key_path: str,
    items: list[ExtractedItem],
    *,
    in_hooks: bool = False,
) -> None:
    if node.kind == "dict" and node.entries is not None:
        entry_map = {k: (k_line, v_node) for k, k_line, v_node in node.entries}
        handled_keys: set[str] = set()

        # Check MCP / hook command + args pair
        if "command" in entry_map:
            _, cmd_node = entry_map["command"]
            if cmd_node.kind == "scalar" and isinstance(cmd_node.value, str):
                args_list: list[str] = []
                has_str_args = False
                if "args" in entry_map:
                    _, args_node = entry_map["args"]
                    if args_node.kind == "list" and args_node.items is not None:
                        args_list = [
                            item.value
                            for item in args_node.items
                            if item.kind == "scalar" and isinstance(item.value, str)
                        ]
                        has_str_args = True
                        handled_keys.add("args")

                handled_keys.add("command")
                if args_list:
                    combined = _join_command_args(cmd_node.value, args_list)
                    items.append(
                        ExtractedItem(
                            kind="command",
                            file=file_label,
                            line=cmd_node.line,
                            key_path=f"{key_path}.command" if key_path else "command",
                            name=None,
                            value=combined,
                        )
                    )
                else:
                    # Single command string (e.g. hooks command or shell command)
                    items.append(
                        ExtractedItem(
                            kind="command",
                            file=file_label,
                            line=cmd_node.line,
                            key_path=f"{key_path}.command" if key_path else "command",
                            name=None,
                            value=cmd_node.value,
                        )
                    )
                    if has_str_args:
                        # Still walk non-string args if any existed
                        pass

        for key, _k_line, val_node in node.entries:
            if key in handled_keys:
                continue
            child_path = f"{key_path}.{key}" if key_path else key
            key_lower = key.lower()

            # Claude permissions.{allow,ask,deny}
            if key_lower == "permissions" and val_node.kind == "dict" and val_node.entries is not None:
                for perm_bucket, _b_line, bucket_node in val_node.entries:
                    bucket_path = f"{child_path}.{perm_bucket}"
                    if bucket_node.kind == "list" and bucket_node.items is not None:
                        for idx, elem in enumerate(bucket_node.items):
                            elem_path = f"{bucket_path}[{idx}]"
                            if elem.kind == "scalar" and isinstance(elem.value, str):
                                unwrapped = _unwrap_permission_rule(elem.value)
                                if unwrapped is not None:
                                    u_kind, u_val = unwrapped
                                    if u_val:
                                        items.append(
                                            ExtractedItem(
                                                kind=u_kind,
                                                file=file_label,
                                                line=elem.line,
                                                key_path=elem_path,
                                                name=None,
                                                value=u_val,
                                            )
                                        )
                                else:
                                    items.append(
                                        ExtractedItem(
                                            kind="value",
                                            file=file_label,
                                            line=elem.line,
                                            key_path=elem_path,
                                            name=None,
                                            value=elem.value,
                                        )
                                    )
                            else:
                                _walk_json_node(elem, file_label, elem_path, items, in_hooks=in_hooks)
                    else:
                        _walk_json_node(bucket_node, file_label, bucket_path, items, in_hooks=in_hooks)
                continue

            # Structured env dict
            if key_lower == "env" and val_node.kind == "dict" and val_node.entries is not None:
                for env_k, _ek_line, env_v_node in val_node.entries:
                    env_path = f"{child_path}.{env_k}"
                    if env_v_node.kind == "scalar" and isinstance(env_v_node.value, str):
                        items.append(
                            ExtractedItem(
                                kind="env",
                                file=file_label,
                                line=env_v_node.line,
                                key_path=env_path,
                                name=env_k,
                                value=env_v_node.value,
                            )
                        )
                    else:
                        _walk_json_node(env_v_node, file_label, env_path, items, in_hooks=in_hooks)
                continue

            # Structured headers dict
            if key_lower in {"headers", "http_headers"} and val_node.kind == "dict" and val_node.entries is not None:
                for hdr_k, _hk_line, hdr_v_node in val_node.entries:
                    hdr_path = f"{child_path}.{hdr_k}"
                    if hdr_v_node.kind == "scalar" and isinstance(hdr_v_node.value, str):
                        items.append(
                            ExtractedItem(
                                kind="header",
                                file=file_label,
                                line=hdr_v_node.line,
                                key_path=hdr_path,
                                name=hdr_k,
                                value=hdr_v_node.value,
                            )
                        )
                    else:
                        _walk_json_node(hdr_v_node, file_label, hdr_path, items, in_hooks=in_hooks)
                continue

            # Hooks subtree
            if key_lower == "hooks":
                _walk_json_node(val_node, file_label, child_path, items, in_hooks=True)
                continue

            # URL fields
            if key_lower in _URL_FIELD_NAMES and val_node.kind == "scalar" and isinstance(val_node.value, str):
                items.append(
                    ExtractedItem(
                        kind="url",
                        file=file_label,
                        line=val_node.line,
                        key_path=child_path,
                        name=key,
                        value=val_node.value,
                    )
                )
                continue

            if val_node.kind == "scalar" and isinstance(val_node.value, str):
                kind = "command" if (in_hooks and key_lower == "command") else "value"
                items.append(
                    ExtractedItem(
                        kind=kind,
                        file=file_label,
                        line=val_node.line,
                        key_path=child_path,
                        name=key,
                        value=val_node.value,
                    )
                )
            else:
                _walk_json_node(val_node, file_label, child_path, items, in_hooks=in_hooks)

    elif node.kind == "list" and node.items is not None:
        for idx, elem in enumerate(node.items):
            elem_path = f"{key_path}[{idx}]"
            if elem.kind == "scalar" and isinstance(elem.value, str):
                items.append(
                    ExtractedItem(
                        kind="value",
                        file=file_label,
                        line=elem.line,
                        key_path=elem_path,
                        name=None,
                        value=elem.value,
                    )
                )
            else:
                _walk_json_node(elem, file_label, elem_path, items, in_hooks=in_hooks)


class _TextLineFinder:
    """Locate 1-based line numbers for TOML or fallback text values."""

    def __init__(self, content: str) -> None:
        self._lines = content.splitlines()
        self._cursor = 0

    def find(self, key: str | None, value: str) -> int:
        # Search forward from cursor first so duplicate entries map sequentially,
        # then fall back to searching from line 0.
        snippet = value.splitlines()[0] if value else ""
        for start in (self._cursor, 0):
            for idx in range(start, len(self._lines)):
                line_text = self._lines[idx]
                if snippet and snippet in line_text:
                    if key is None or key in line_text or "=" in line_text:
                        self._cursor = idx + 1
                        return idx + 1
        if key:
            for start in (self._cursor, 0):
                for idx in range(start, len(self._lines)):
                    if key in self._lines[idx]:
                        self._cursor = idx + 1
                        return idx + 1
        return 1


def _walk_toml_obj(
    obj: Any,
    file_label: str,
    key_path: str,
    finder: _TextLineFinder,
    items: list[ExtractedItem],
) -> None:
    if isinstance(obj, dict):
        handled: set[str] = set()
        if "command" in obj and isinstance(obj["command"], str):
            cmd_str = obj["command"]
            args_list: list[str] = []
            if "args" in obj and isinstance(obj["args"], list):
                args_list = [a for a in obj["args"] if isinstance(a, str)]
                handled.add("args")
            handled.add("command")
            line = finder.find("command", cmd_str)
            val = _join_command_args(cmd_str, args_list) if args_list else cmd_str
            items.append(
                ExtractedItem(
                    kind="command",
                    file=file_label,
                    line=line,
                    key_path=f"{key_path}.command" if key_path else "command",
                    name=None,
                    value=val,
                )
            )

        for key, val in obj.items():
            if key in handled:
                continue
            child_path = f"{key_path}.{key}" if key_path else key
            key_lower = key.lower()

            if key_lower == "env" and isinstance(val, dict):
                for env_k, env_v in val.items():
                    if isinstance(env_v, str):
                        items.append(
                            ExtractedItem(
                                kind="env",
                                file=file_label,
                                line=finder.find(env_k, env_v),
                                key_path=f"{child_path}.{env_k}",
                                name=env_k,
                                value=env_v,
                            )
                        )
                    else:
                        _walk_toml_obj(env_v, file_label, f"{child_path}.{env_k}", finder, items)
                continue

            if key_lower in {"headers", "http_headers"} and isinstance(val, dict):
                for hdr_k, hdr_v in val.items():
                    if isinstance(hdr_v, str):
                        items.append(
                            ExtractedItem(
                                kind="header",
                                file=file_label,
                                line=finder.find(hdr_k, hdr_v),
                                key_path=f"{child_path}.{hdr_k}",
                                name=hdr_k,
                                value=hdr_v,
                            )
                        )
                    else:
                        _walk_toml_obj(hdr_v, file_label, f"{child_path}.{hdr_k}", finder, items)
                continue

            if key_lower in _ALLOWLIST_COMMAND_KEYS and isinstance(val, list):
                for idx, elem in enumerate(val):
                    if isinstance(elem, str):
                        unwrapped = _unwrap_permission_rule(elem)
                        if unwrapped is not None:
                            u_kind, u_val = unwrapped
                            if u_val:
                                items.append(
                                    ExtractedItem(
                                        kind=u_kind,
                                        file=file_label,
                                        line=finder.find(None, elem),
                                        key_path=f"{child_path}[{idx}]",
                                        name=None,
                                        value=u_val,
                                    )
                                )
                        else:
                            items.append(
                                ExtractedItem(
                                    kind="command",
                                    file=file_label,
                                    line=finder.find(None, elem),
                                    key_path=f"{child_path}[{idx}]",
                                    name=None,
                                    value=elem,
                                )
                            )
                    else:
                        _walk_toml_obj(elem, file_label, f"{child_path}[{idx}]", finder, items)
                continue

            if key_lower in _URL_FIELD_NAMES and isinstance(val, str):
                items.append(
                    ExtractedItem(
                        kind="url",
                        file=file_label,
                        line=finder.find(key, val),
                        key_path=child_path,
                        name=key,
                        value=val,
                    )
                )
                continue

            if isinstance(val, str):
                items.append(
                    ExtractedItem(
                        kind="value",
                        file=file_label,
                        line=finder.find(key, val),
                        key_path=child_path,
                        name=key,
                        value=val,
                    )
                )
            else:
                _walk_toml_obj(val, file_label, child_path, finder, items)

    elif isinstance(obj, list):
        for idx, elem in enumerate(obj):
            elem_path = f"{key_path}[{idx}]"
            if isinstance(elem, str):
                items.append(
                    ExtractedItem(
                        kind="value",
                        file=file_label,
                        line=finder.find(None, elem),
                        key_path=elem_path,
                        name=None,
                        value=elem,
                    )
                )
            else:
                _walk_toml_obj(elem, file_label, elem_path, finder, items)


def _walk_jsonl_obj(
    obj: Any,
    file_label: str,
    lineno: int,
    key_path: str,
    items: list[ExtractedItem],
) -> None:
    if isinstance(obj, dict):
        handled: set[str] = set()
        if "command" in obj and isinstance(obj["command"], str):
            args_list: list[str] = []
            if "args" in obj and isinstance(obj["args"], list):
                args_list = [a for a in obj["args"] if isinstance(a, str)]
                handled.add("args")
            handled.add("command")
            val = _join_command_args(obj["command"], args_list) if args_list else obj["command"]
            items.append(
                ExtractedItem(
                    kind="command",
                    file=file_label,
                    line=lineno,
                    key_path=f"{key_path}.command" if key_path else "command",
                    name=None,
                    value=val,
                )
            )

        for key, val in obj.items():
            if key in handled:
                continue
            child_path = f"{key_path}.{key}" if key_path else key
            key_lower = key.lower()

            if key_lower == "env" and isinstance(val, dict):
                for env_k, env_v in val.items():
                    if isinstance(env_v, str):
                        items.append(
                            ExtractedItem(
                                kind="env",
                                file=file_label,
                                line=lineno,
                                key_path=f"{child_path}.{env_k}",
                                name=env_k,
                                value=env_v,
                            )
                        )
                    else:
                        _walk_jsonl_obj(env_v, file_label, lineno, f"{child_path}.{env_k}", items)
                continue

            if key_lower in {"headers", "http_headers"} and isinstance(val, dict):
                for hdr_k, hdr_v in val.items():
                    if isinstance(hdr_v, str):
                        items.append(
                            ExtractedItem(
                                kind="header",
                                file=file_label,
                                line=lineno,
                                key_path=f"{child_path}.{hdr_k}",
                                name=hdr_k,
                                value=hdr_v,
                            )
                        )
                    else:
                        _walk_jsonl_obj(hdr_v, file_label, lineno, f"{child_path}.{hdr_k}", items)
                continue

            if key_lower in _TRANSCRIPT_COMMAND_KEYS and isinstance(val, str):
                items.append(
                    ExtractedItem(
                        kind="command",
                        file=file_label,
                        line=lineno,
                        key_path=child_path,
                        name=key,
                        value=val,
                    )
                )
                continue

            if key_lower in _URL_FIELD_NAMES and isinstance(val, str):
                items.append(
                    ExtractedItem(
                        kind="url",
                        file=file_label,
                        line=lineno,
                        key_path=child_path,
                        name=key,
                        value=val,
                    )
                )
                continue

            # OpenAI/Codex tool calls often store JSON-encoded arguments as a string
            if key_lower == "arguments" and isinstance(val, str):
                stripped = val.strip()
                if stripped.startswith("{"):
                    try:
                        parsed_args = json.loads(stripped)
                    except json.JSONDecodeError:
                        parsed_args = None
                    if parsed_args is not None:
                        _walk_jsonl_obj(parsed_args, file_label, lineno, child_path, items)
                        continue

            if isinstance(val, str):
                items.append(
                    ExtractedItem(
                        kind="value",
                        file=file_label,
                        line=lineno,
                        key_path=child_path,
                        name=key,
                        value=val,
                    )
                )
            else:
                _walk_jsonl_obj(val, file_label, lineno, child_path, items)

    elif isinstance(obj, list):
        for idx, elem in enumerate(obj):
            elem_path = f"{key_path}[{idx}]"
            if isinstance(elem, str):
                items.append(
                    ExtractedItem(
                        kind="value",
                        file=file_label,
                        line=lineno,
                        key_path=elem_path,
                        name=None,
                        value=elem,
                    )
                )
            else:
                _walk_jsonl_obj(elem, file_label, lineno, elem_path, items)


_BASH_RULE_RE = re.compile(r'"(Bash\([^"]*\))"')


def _fallback_line_extract(file_label: str, content: str) -> list[ExtractedItem]:
    """Best-effort fallback when JSON/TOML parsing fails."""
    items: list[ExtractedItem] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        matched_bash = False
        for m in _BASH_RULE_RE.finditer(line):
            unwrapped = _unwrap_permission_rule(m.group(1))
            if unwrapped and unwrapped[1]:
                items.append(
                    ExtractedItem(
                        kind=unwrapped[0],
                        file=file_label,
                        line=lineno,
                        key_path="fallback",
                        name=None,
                        value=unwrapped[1],
                    )
                )
                matched_bash = True
        if not matched_bash:
            items.append(
                ExtractedItem(
                    kind="value",
                    file=file_label,
                    line=lineno,
                    key_path="fallback",
                    name=None,
                    value=stripped,
                )
            )
    return items


def extract_items(path_label: str, content: str) -> list[ExtractedItem]:
    """Extract inspectable items from JSON, TOML, or JSONL agent config content."""
    norm_name = Path(path_label.replace("\\", "/")).name.lower()
    items: list[ExtractedItem] = []

    if norm_name.endswith(".jsonl"):
        for lineno, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                items.append(
                    ExtractedItem(
                        kind="value",
                        file=path_label,
                        line=lineno,
                        key_path=f"line[{lineno}]",
                        name=None,
                        value=stripped,
                    )
                )
                continue
            _walk_jsonl_obj(obj, path_label, lineno, "", items)
        return items

    if norm_name.endswith(".toml"):
        try:
            obj = tomllib.loads(content)
        except tomllib.TOMLDecodeError:
            return _fallback_line_extract(path_label, content)
        finder = _TextLineFinder(content)
        _walk_toml_obj(obj, path_label, "", finder, items)
        return items

    # Default: JSON (with JSONC fallback)
    tree = _parse_json_tree(content)
    if tree is not None:
        _walk_json_node(tree, path_label, "", items)
        return items

    # If file wasn't JSON (or badly malformed), try TOML only if it looks like TOML
    if "=" in content and not content.lstrip().startswith(("{", "[")):
        try:
            obj = tomllib.loads(content)
            finder = _TextLineFinder(content)
            _walk_toml_obj(obj, path_label, "", finder, items)
            return items
        except tomllib.TOMLDecodeError:
            pass

    return _fallback_line_extract(path_label, content)


_SHELL_OPERATORS = frozenset(";&|\n")


def _split_tokens_into_commands(tokens: list[str]) -> list[list[str]]:
    """Group flat shell token list into individual command argv lists."""
    commands: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok and all(ch in _SHELL_OPERATORS for ch in tok):
            if current:
                commands.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        commands.append(current)
    return commands


def _permissive_shell_split(cmd: str) -> list[list[str]]:
    """Fault-tolerant POSIX-style shell tokenizer that never fails on unclosed quotes."""
    commands: list[list[str]] = []
    current_cmd: list[str] = []
    buf: list[str] = []
    has_token = False
    in_single = False
    in_double = False
    escape = False
    n = len(cmd)
    i = 0

    def flush_token() -> None:
        nonlocal buf, has_token
        if has_token or buf:
            current_cmd.append("".join(buf))
            buf = []
            has_token = False

    def flush_cmd() -> None:
        nonlocal current_cmd
        flush_token()
        if current_cmd:
            commands.append(current_cmd)
            current_cmd = []

    while i < n:
        ch = cmd[i]
        if escape:
            buf.append(ch)
            has_token = True
            escape = False
            i += 1
            continue

        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            has_token = True
            i += 1
            continue

        if in_double:
            if ch == '"':
                in_double = False
            elif ch == "\\" and i + 1 < n and cmd[i + 1] in ('"', "\\", "$", "`", "\n"):
                escape = True
            else:
                buf.append(ch)
            has_token = True
            i += 1
            continue

        if ch == "\\":
            escape = True
            has_token = True
            i += 1
        elif ch == "'":
            in_single = True
            has_token = True
            i += 1
        elif ch == '"':
            in_double = True
            has_token = True
            i += 1
        elif ch in " \t\r":
            flush_token()
            i += 1
        elif ch in ";\n|&":
            flush_cmd()
            # Consume multi-char operators like && or ||
            if ch in "|&" and i + 1 < n and cmd[i + 1] == ch:
                i += 2
            else:
                i += 1
        else:
            buf.append(ch)
            has_token = True
            i += 1

    flush_cmd()
    return commands


def split_shell_commands(cmd: str) -> list[list[str]]:
    """Split a compound shell command string into individual argv lists.

    Always parses with POSIX rules (even on Windows) and splits on shell
    control operators (``&&``, ``||``, ``;``, ``|``, ``&``, ``\\n``).
    Falls back to a permissive quote-stripping tokenizer on ``ValueError``
    (e.g. unclosed quotes in truncated allowlist entries).
    """
    if not cmd or not cmd.strip():
        return []

    # First verify posix shlex.split does not encounter unclosed quotes;
    # use shlex with punctuation_chars=';&|\n' for compound operator splitting.
    try:
        # shlex.split(cmd, posix=True) validates quote balance quickly
        shlex.split(cmd, posix=True)
        lexer = shlex.shlex(cmd, posix=True, punctuation_chars=";&|\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
        return _split_tokens_into_commands(tokens)
    except ValueError:
        return _permissive_shell_split(cmd)
