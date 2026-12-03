"""Context-aware secret detection rules, placeholder filtering, and redaction."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path

from .finder import find_agent_files
from .parse import ExtractedItem, extract_items, split_shell_commands


@dataclass(frozen=True)
class FindingFeatures:
    """Numeric/boolean summary of a finding (never stores raw secret values)."""

    length: int
    char_classes: int
    entropy: float
    targets_localhost: bool
    is_common_default: bool
    has_placeholder_stem: bool


@dataclass(frozen=True)
class Finding:
    """A redacted secret detection result (never stores raw secret values)."""

    file: str
    line: int
    secret_type: str
    rule_id: str
    sha256: str
    preview: str
    context: str
    confidence: str = "high"
    confidence_reason: str = "contextual_secret"
    commit: str | None = None
    decider_prob: float | None = None
    features: FindingFeatures | None = None


def mask_secret(raw: str) -> str:
    """Return a masked preview: first 2 chars + '***' if len >= 4 else '***'."""
    if len(raw) >= 4:
        return raw[:2] + "***"
    return "***"


def sha256_secret(raw: str) -> str:
    """Return lowercase hex SHA-256 digest of the UTF-8 raw secret."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


_EXACT_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "changeme",
        "change_me",
        "replace_me",
        "replaceme",
        "your_api_key",
        "your_apikey",
        "your_key",
        "your_secret",
        "your_token",
        "your_password",
        "your_pass",
        "placeholder",
        "example",
        "redacted",
        "masked",
        "hidden",
        "omitted",
        "xxx",
        "none",
        "null",
        "nil",
        "undefined",
        "empty",
        "true",
        "false",
        "yes",
        "no",
        "todo",
        "fixme",
        "tbd",
        "test",
        "dummy",
        "sample",
        "fake",
        "mock",
        "password",
        "passwd",
        "pass",
        "secret",
        "token",
        "api_key",
        "apikey",
        "key",
        "na",
        "n/a",
        "disabled",
        "unset",
        "unconfigured",
        "not_applicable",
        "not_set",
        "not_configured",
        "not_provided",
        "unused",
    }
)

_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),
    re.compile(r"^\$[0-9]+$"),
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^\$\([^)]*\)$"),
    re.compile(r"^\$env:[A-Za-z_][A-Za-z0-9_.]*$", re.IGNORECASE),
    re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$"),
    re.compile(r"^<[^>]+>$"),
    re.compile(r"^\{\{[^}]+\}\}$"),
    re.compile(r"^\[[^\]]+\]$"),
    re.compile(r"^\*+$"),
    re.compile(r"^[A-Za-z0-9_-]*\*+$"),
)

_PLACEHOLDER_SHAPES: tuple[re.Pattern[str], ...] = (
    re.compile(r"^your[-_][a-z0-9_-]+$"),
    re.compile(r"^(?:insert|enter|put)[-_][a-z0-9_-]+[-_]here$"),
    re.compile(
        r"^(?:my|example|dummy|sample|placeholder|fake|mock)[-_]"
        r"(?:api[-_]?key|key|token|secret|pass|password|value|credential)s?$"
    ),
    re.compile(r"^x{3,}$"),
    re.compile(r"^\*{2,}$"),
)

_KNOWN_KEY_PREFIXES: tuple[str, ...] = (
    "github_pat_",
    "lin_api_",
    "sk-proj-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "sk-ant-",
    "glpat-",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
    "pypi-",
    "tvly-",
    "pplx-",
    "AKIA",
    "AIza",
    "dapi",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "gsk_",
    "npm_",
    "hf_",
    "SG.",
    "sk-",
)

_ALPHA_LOWER_PHRASE_RE = re.compile(r"^[a-z]+(?:[-_][a-z]+)+$")
_ALPHA_UPPER_PHRASE_RE = re.compile(r"^[A-Z]+(?:[-_][A-Z]+)+$")

_SENTINEL_PHRASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^(?:not|no|un|non)[-_]"
        r"(?:set|configured|provided|available|applicable|required|needed|used|enabled|present|specified|defined)"
        r"(?:[-_][a-z]+)*$"
    ),
    re.compile(
        r"^(?:replace|change|insert|enter|put|fill|set|update|supply|add|provide|todo|fixme)[-_][a-z_-]+$"
    ),
    re.compile(r"^[a-z_-]+[-_](?:later|before[-_]deploy|in[-_]prod|here)$"),
    re.compile(
        r"(?:^|[-_])(?:do[-_]not[-_]use|test(?:ing)?[-_]only|for[-_](?:ci|test|testing|dev|local))(?:$|[-_])"
    ),
)

_PREFIX_MOCK_BODY_RE = re.compile(r"^(?:mock|dummy|placeholder|fake|example|sample|test)[-_][a-z0-9_-]*$")
_LOW_ENTROPY_BODY_RE = re.compile(r"^[a-z_-]+[01x]*$")


def is_placeholder(val: str, min_len: int = 4) -> bool:
    """Return True if ``val`` is empty, too short, a variable ref, or a placeholder."""
    if not val:
        return True
    s = val.strip()
    if len(s) < min_len:
        return True

    for pat in _PLACEHOLDER_PATTERNS:
        if pat.match(s):
            return True

    if s.startswith("*") and s.endswith("*"):
        return True

    # Repeated single character (e.g., "aaaa", "0000", "xxxx")
    if len(set(s)) == 1:
        return True

    norm = s.lower()
    norm_underscored = re.sub(r"[-_\s]+", "_", norm)
    if norm in _EXACT_PLACEHOLDERS or norm_underscored in _EXACT_PLACEHOLDERS:
        return True

    for shape in _PLACEHOLDER_SHAPES:
        if shape.match(norm):
            return True

    if _ALPHA_LOWER_PHRASE_RE.fullmatch(s) or _ALPHA_UPPER_PHRASE_RE.fullmatch(s):
        for pat in _SENTINEL_PHRASE_PATTERNS:
            if pat.search(norm):
                return True

    # Provider prefix followed by repeated-char or placeholder body (e.g., ghp_xxxx..., sk-proj-YOUR_TOKEN_HERE)
    for pfx in _KNOWN_KEY_PREFIXES:
        if s.startswith(pfx) and len(s) > len(pfx):
            body = s[len(pfx) :]
            if len(set(body)) == 1 or is_placeholder(body, min_len=4):
                return True
            if _PREFIX_MOCK_BODY_RE.match(body) and _LOW_ENTROPY_BODY_RE.fullmatch(body):
                return True

    return False


# ---------------------------------------------------------------------------
# Provider Known-Key Regexes (Rule Family 5)
# ---------------------------------------------------------------------------

_KNOWN_KEY_RULES: tuple[tuple[str, str, re.Pattern[str], str | None], ...] = (
    ("known_key_aws", "aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "AKIA"),
    (
        "known_key_github",
        "github_token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        None,
    ),
    (
        "known_key_anthropic",
        "anthropic_api_key",
        re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"),
        "sk-ant-",
    ),
    (
        "known_key_openai",
        "openai_api_key",
        re.compile(r"\b(sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,})\b"),
        "sk-",
    ),
    (
        "known_key_google",
        "google_api_key",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        "AIza",
    ),
    (
        "known_key_stripe",
        "stripe_api_key",
        re.compile(r"\b([sr]k_(?:live|test)_[A-Za-z0-9]{16,})\b"),
        None,
    ),
    (
        "known_key_slack",
        "slack_token",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
        None,
    ),
    (
        "known_key_huggingface",
        "huggingface_token",
        re.compile(r"\b(hf_[A-Za-z0-9]{20,})\b"),
        "hf_",
    ),
    (
        "known_key_sendgrid",
        "sendgrid_api_key",
        re.compile(r"\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b"),
        "SG.",
    ),
    (
        "known_key_npm",
        "npm_token",
        re.compile(r"\b(npm_[A-Za-z0-9]{20,})\b"),
        "npm_",
    ),
    (
        "known_key_pypi",
        "pypi_token",
        re.compile(r"\b(pypi-[A-Za-z0-9_-]{20,})\b"),
        "pypi-",
    ),
    (
        "known_key_pem",
        "private_key",
        re.compile(r"(-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----)"),
        None,
    ),
    (
        "known_key_jwt",
        "jwt_token",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        None,
    ),
    (
        "known_key_gitlab",
        "gitlab_token",
        re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b"),
        "glpat-",
    ),
    (
        "known_key_tavily",
        "tavily_api_key",
        re.compile(r"\b(tvly-[A-Za-z0-9_-]{20,})\b"),
        "tvly-",
    ),
    (
        "known_key_groq",
        "groq_api_key",
        re.compile(r"\b(gsk_[A-Za-z0-9]{24,})\b"),
        "gsk_",
    ),
    (
        "known_key_perplexity",
        "perplexity_api_key",
        re.compile(r"\b(pplx-[A-Za-z0-9]{24,})\b"),
        "pplx-",
    ),
    (
        "known_key_linear",
        "linear_api_key",
        re.compile(r"\b(lin_api_[A-Za-z0-9]{24,})\b"),
        "lin_api_",
    ),
    (
        "known_key_digitalocean",
        "digitalocean_token",
        re.compile(r"\b(do[po]_v1_[a-f0-9]{64})\b"),
        None,
    ),
    (
        "known_key_databricks",
        "databricks_token",
        re.compile(r"\b(dapi[a-f0-9]{32})\b"),
        "dapi",
    ),
    (
        "known_key_slack_webhook",
        "slack_webhook_url",
        re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,})"),
        None,
    ),
    (
        "known_key_discord_webhook",
        "discord_webhook_url",
        re.compile(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{15,}/[A-Za-z0-9_-]{30,})"),
        None,
    ),
)


# ---------------------------------------------------------------------------
# URL Credentials (Rule Family 3)
# ---------------------------------------------------------------------------

_URL_USER_PASS_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]{1,20})://([^/\s:@\"'<>]*):([^/\s@\"'<>]+)@([^\s/\"'<>]+)"
)

_URL_TOKEN_HOST_RE = re.compile(
    r"(https?)://([^/\s:@\"'<>]+)@(github\.com|gitlab\.com|bitbucket\.org|dev\.azure\.com|pypi\.org|registry\.npmjs\.org)\b"
)

_BENIGN_GIT_USERNAMES: frozenset[str] = frozenset(
    {
        "git",
        "ssh",
        "root",
        "admin",
        "user",
        "ubuntu",
        "ec2-user",
        "deploy",
        "anonymous",
        "ftp",
        "postgres",
        "mysql",
        "redis",
        "x-access-token",
    }
)


# ---------------------------------------------------------------------------
# Auth Headers (Rule Family 4)
# ---------------------------------------------------------------------------

_AUTH_HEADER_VALUE_RE = re.compile(
    r"^(Bearer|Basic|Token|ApiKey|Api-Key|Digest|Bot|PAT)\s+(\S+)",
    re.IGNORECASE,
)

_DIRECT_AUTH_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "private-token",
        "x-access-token",
        "x-secret-key",
        "x-api-token",
        "x-client-secret",
    }
)


# ---------------------------------------------------------------------------
# Sensitive Env Vars (Rule Family 2)
# ---------------------------------------------------------------------------

_ENV_BENIGN_EXACT: frozenset[str] = frozenset(
    {
        "PWD",
        "OLDPWD",
        "MAX_TOKENS",
        "TOKEN_LIMIT",
        "PUBLIC_KEY",
        "SSH_PUBLIC_KEY",
        "PGPASSFILE",
        "PRIMARY_KEY",
        "FOREIGN_KEY",
        "SORT_KEY",
        "PARTITION_KEY",
        "CACHE_KEY",
        "LOG_KEY",
    }
)

_ENV_BENIGN_SUFFIXES: tuple[str, ...] = (
    "_FILE",
    "_PATH",
    "_DIR",
    "_HEADER",
    "_NAME",
    "_TYPE",
    "_COUNT",
    "_LENGTH",
    "_MIN_LENGTH",
    "_MAX_LENGTH",
    "_LIMIT",
    "_EXPIRY",
    "_TTL",
    "_TIMEOUT",
    "_ENABLED",
    "_DISABLE",
    "_DISABLED",
    "_MODE",
    "_ALGO",
    "_ALGORITHM",
    "_HOST",
    "_PORT",
    "_USER",
    "_USERNAME",
    "_EMAIL",
    "_PREFIX",
    "_SUFFIX",
    "_FORMAT",
    "_ISSUER",
    "_AUDIENCE",
    "_REALM",
    "_ENV",
    "_VAR",
    "_ENV_VAR",
    "_SOURCE",
    "_PROVIDER",
    "_BACKEND",
    "_POLICY",
    "_STRATEGY",
    "_SCHEME",
    "_DRIVER",
    "_ADAPTER",
    "_STORE",
    "_MANAGER",
    "_VAULT",
    "_REF",
    "_KEY_ID",
    "_SECRET_ID",
    "_VERSION",
    "_ROTATION",
    "_SCOPE",
    "_ROLE",
)

_ENV_PAT_RE = re.compile(r"(?:^|_)PAT(?:$|_)")
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)


def _has_url_creds(val: str) -> bool:
    return bool(_URL_USER_PASS_RE.search(val) or _URL_TOKEN_HOST_RE.search(val))


def _classify_env_var(name: str, val: str) -> tuple[str, str] | None:
    """Return ``(rule_id, secret_type)`` if env var name is sensitive, else None."""
    k = name.strip().upper()
    if not k:
        return None

    if k in _ENV_BENIGN_EXACT or k.startswith("PUBLIC_KEY_"):
        return None
    if any(k.endswith(suffix) for suffix in _ENV_BENIGN_SUFFIXES):
        return None

    if k.endswith("_URL"):
        # Exclude *_URL unless URL carries creds (caught by url_credentials)
        # or key explicitly denotes a secret/API key URL (not OAuth endpoint URLs).
        if _has_url_creds(val):
            return None
        if not ("SECRET" in k or "API_KEY" in k or "APIKEY" in k):
            return None

    if k in {"DATABASE_URL", "DB_URL", "REDIS_URL", "MONGO_URL", "MONGODB_URL", "AMQP_URL", "POSTGRES_URL"}:
        return None

    if "PASSWORD" in k or "PASSWD" in k or k in {"MYSQL_PWD", "SSHPASS"} or k.endswith(("_PWD", "_PASS")):
        return ("env_var_password", "password")
    if "CONNECTION_STRING" in k:
        return ("env_var_connection_string", "connection_string")
    if "PRIVATE_KEY" in k or "SIGNING_KEY" in k or "ENCRYPTION_KEY" in k or "MASTER_KEY" in k:
        return ("env_var_secret", "secret")
    if "API_KEY" in k or "APIKEY" in k or "ACCESS_KEY" in k or "AUTH_KEY" in k or "SERVICE_ROLE_KEY" in k:
        return ("env_var_api_key", "api_key")
    if "SECRET" in k or "CREDENTIAL" in k:
        return ("env_var_secret", "secret")
    if "TOKEN" in k or "BEARER" in k or _ENV_PAT_RE.search(k):
        return ("env_var_token", "token")
    if k.endswith("_KEY"):
        return ("env_var_api_key", "api_key")

    return None


# ---------------------------------------------------------------------------
# Positional CLI Flag Rules (Rule Family 1)
# ---------------------------------------------------------------------------

_MYSQL_CMDS: frozenset[str] = frozenset(
    {"mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump"}
)

_DASH_P_CMDS: frozenset[str] = frozenset(
    {
        "sshpass",
        "7z",
        "7za",
        "7zz",
        "unzip",
        "zip",
        "rar",
        "unrar",
        "smbclient",
        "htpasswd",
        "psexec",
        "evil-winrm",
        "xfreerdp",
        "xfreerdp3",
        "rdesktop",
    }
)

_DASH_UPPER_P_CMDS: frozenset[str] = frozenset(
    {
        "sqlcmd",
        "mosquitto_pub",
        "mosquitto_sub",
    }
)

_REGISTRY_LOGIN_CMDS: frozenset[str] = frozenset(
    {"docker", "podman", "helm", "oras", "skopeo"}
)

_REDIS_CMDS: frozenset[str] = frozenset({"redis-cli", "redis-benchmark"})

_BASIC_AUTH_CMDS: frozenset[str] = frozenset(
    {"curl", "wget", "http", "https", "xh", "smbclient"}
)

_UNIVERSAL_CRED_FLAGS: dict[str, tuple[str, str]] = {
    "--password": ("cmd_flag_password", "password"),
    "--passwd": ("cmd_flag_password", "password"),
    "--pass": ("cmd_flag_password", "password"),
    "--auth-password": ("cmd_flag_password", "password"),
    "--db-password": ("cmd_flag_password", "database_password"),
    "--admin-password": ("cmd_flag_password", "password"),
    "--http-password": ("cmd_flag_password", "password"),
    "--proxy-password": ("cmd_flag_password", "password"),
    "--ftp-password": ("cmd_flag_password", "password"),
    "--token": ("cmd_flag_token", "token"),
    "--access-token": ("cmd_flag_token", "token"),
    "--auth-token": ("cmd_flag_token", "token"),
    "--oauth2-bearer": ("cmd_flag_token", "token"),
    "--bearer-token": ("cmd_flag_token", "token"),
    "--jwt-token": ("cmd_flag_token", "token"),
    "--private-token": ("cmd_flag_token", "token"),
    "--api-token": ("cmd_flag_token", "token"),
    "--api-key": ("cmd_flag_api_key", "api_key"),
    "--apikey": ("cmd_flag_api_key", "api_key"),
    "--secret": ("cmd_flag_secret", "secret"),
    "--client-secret": ("cmd_flag_secret", "secret"),
}

_IGNORED_FLAG_SUFFIXES: tuple[str, ...] = (
    "-file",
    "-stdin",
    "-prompt",
    "-env",
    "-header",
    "-name",
    "-length",
    "-dir",
    "-path",
    "-type",
    "-format",
)

_IGNORED_EXACT_FLAGS: frozenset[str] = frozenset({"--ask-pass", "--with-token"})

_UNIVERSAL_CRED_FLAG_SUFFIXES: tuple[tuple[str, tuple[str, str]], ...] = (
    ("-password", ("cmd_flag_password", "password")),
    ("-passwd", ("cmd_flag_password", "password")),
    ("-pass", ("cmd_flag_password", "password")),
    ("-token", ("cmd_flag_token", "token")),
    ("-api-key", ("cmd_flag_api_key", "api_key")),
    ("-apikey", ("cmd_flag_api_key", "api_key")),
    ("-secret", ("cmd_flag_secret", "secret")),
)

_IGNORED_FLAG_PREFIXES: tuple[str, ...] = ("--no-", "--without-", "--disable-", "--enable-")


def _match_universal_cred_flag(flag_lower: str) -> tuple[str, str] | None:
    if (
        flag_lower in _IGNORED_EXACT_FLAGS
        or flag_lower.startswith(_IGNORED_FLAG_PREFIXES)
        or any(flag_lower.endswith(s) for s in _IGNORED_FLAG_SUFFIXES)
    ):
        return None
    if flag_lower in _UNIVERSAL_CRED_FLAGS:
        return _UNIVERSAL_CRED_FLAGS[flag_lower]
    for suffix, target in _UNIVERSAL_CRED_FLAG_SUFFIXES:
        if flag_lower.endswith(suffix):
            return target
    return None

_SHELL_CMDS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh"})

_WRAPPER_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-r", "-t", "-C", "-T", "-U", "--user", "--group", "--host"}),
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u"}),
    "timeout": frozenset({"-k", "-s", "--kill-after", "--signal"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
}

_CONTAINER_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-H", "--host", "--context", "--config", "-l", "--log-level", "-n", "--namespace", "--kubeconfig"}
)


def _normalize_cmd_name(token: str) -> str:
    name = Path(token.replace("\\", "/")).name.lower()
    for ext in (".exe", ".cmd", ".bat"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name


def _looks_like_cli_flag(token: str) -> bool:
    if token.startswith("--"):
        return True
    if re.fullmatch(r"-[A-Za-z0-9]$", token):
        return True
    return False


def _find_subcommand(args: list[str]) -> str | None:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _CONTAINER_GLOBAL_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok.lower()
    return None


def _build_context(raw_context: str, secrets_to_mask: list[str], max_len: int = 160) -> str:
    ctx = " ".join(raw_context.split())
    for raw in sorted(set(secrets_to_mask), key=len, reverse=True):
        if raw:
            ctx = ctx.replace(raw, mask_secret(raw))
    if len(ctx) > max_len:
        ctx = ctx[: max_len - 3] + "..."
    return ctx


_COMMON_DEFAULT_CREDENTIALS: frozenset[str] = frozenset(
    {
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "root",
        "rootroot",
        "admin",
        "administrator",
        "admin123",
        "vagrant",
        "docker",
        "guest",
        "minioadmin",
        "user",
        "ubuntu",
        "alpine",
        "redis",
        "mongo",
        "mongodb",
        "clickhouse",
        "supabase",
        "default",
        "1234",
        "12345",
        "123456",
        "1234567",
        "12345678",
        "123456789",
        "1234567890",
        "password123",
        "pass123",
        "pass1234",
        "qwerty",
        "letmein",
        "welcome",
    }
)

_PLACEHOLDER_STEM_WORDS: frozenset[str] = frozenset(
    {
        "mock",
        "dummy",
        "placeholder",
        "fake",
        "example",
        "todo",
        "fixme",
        "sandbox",
        "localdev",
        "devpass",
        "testpass",
    }
)

_LOW_CONFIDENCE_AFFIXES: tuple[str, ...] = ("local", "dev", "test", "dummy", "mock")

_LOCALHOST_RE = re.compile(
    r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal|::1)",
    re.IGNORECASE,
)

_CONFIDENCE_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2}


def _validate_min_confidence(min_confidence: str) -> int:
    if min_confidence not in _CONFIDENCE_RANK:
        raise ValueError(
            f"Invalid min_confidence {min_confidence!r}; expected 'low', 'medium', or 'high'."
        )
    return _CONFIDENCE_RANK[min_confidence]


def _char_classes(s: str) -> int:
    has_lower = any(c.islower() for c in s)
    has_upper = any(c.isupper() for c in s)
    has_digit = any(c.isdigit() for c in s)
    has_sym = any(not c.isalnum() for c in s)
    return int(has_lower) + int(has_upper) + int(has_digit) + int(has_sym)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _has_placeholder_stem(raw: str, char_classes: int) -> bool:
    low = raw.lower()
    words = {w for w in re.split(r"[-_]+", low) if w}
    if words & _PLACEHOLDER_STEM_WORDS:
        return True
    if char_classes < 3 and (
        low.startswith(_LOW_CONFIDENCE_AFFIXES) or low.endswith(_LOW_CONFIDENCE_AFFIXES)
    ):
        return True
    return False


def _compute_confidence(
    rule_id: str, raw: str, raw_context: str
) -> tuple[str, str, FindingFeatures]:
    is_common_default = raw.strip().lower() in _COMMON_DEFAULT_CREDENTIALS
    classes = _char_classes(raw)
    entropy = round(_shannon_entropy(raw), 4)
    targets_localhost = bool(_LOCALHOST_RE.search(raw_context))
    has_stem = _has_placeholder_stem(raw, classes)

    if is_common_default:
        confidence, reason = "low", "common_default_credential"
    elif not rule_id.startswith("known_key_") and targets_localhost and (
        classes < 3 or entropy < 3.3 or has_stem
    ):
        confidence, reason = "low", "localhost_low_complexity"
    elif not rule_id.startswith("known_key_") and has_stem and classes < 3 and entropy < 3.5:
        confidence, reason = "low", "dev_or_mock_stem"
    elif raw.startswith(("sk_test_", "rk_test_")):
        confidence, reason = "medium", "test_mode_provider_key"
    elif not rule_id.startswith("known_key_") and (
        targets_localhost or (len(raw) < 8 and classes < 3)
    ):
        confidence, reason = "medium", "local_or_short_credential"
    else:
        confidence, reason = "high", "high_confidence_secret"

    features = FindingFeatures(
        length=len(raw),
        char_classes=classes,
        entropy=entropy,
        targets_localhost=targets_localhost,
        is_common_default=is_common_default,
        has_placeholder_stem=has_stem,
    )
    return confidence, reason, features


def _make_finding(
    *,
    file: str,
    line: int,
    secret_type: str,
    rule_id: str,
    raw: str,
    raw_context: str,
    extra_masks: list[str] | None = None,
) -> tuple[Finding, str]:
    masks = [raw]
    if extra_masks:
        masks.extend(extra_masks)
    confidence, reason, features = _compute_confidence(rule_id, raw, raw_context)
    finding = Finding(
        file=file,
        line=line,
        secret_type=secret_type,
        rule_id=rule_id,
        sha256=sha256_secret(raw),
        preview=mask_secret(raw),
        context=_build_context(raw_context, masks),
        confidence=confidence,
        confidence_reason=reason,
        features=features,
    )
    return (finding, raw)


def _scan_known_keys(
    file_label: str, line: int, text: str, raw_context: str
) -> list[tuple[Finding, str]]:
    findings: list[tuple[Finding, str]] = []
    for rule_id, secret_type, pattern, prefix in _KNOWN_KEY_RULES:
        for match in pattern.finditer(text):
            raw = match.group(1)
            if is_placeholder(raw, min_len=4):
                continue
            if prefix and raw.startswith(prefix):
                body = raw[len(prefix) :]
                if body and len(set(body)) == 1:
                    continue
            findings.append(
                _make_finding(
                    file=file_label,
                    line=line,
                    secret_type=secret_type,
                    rule_id=rule_id,
                    raw=raw,
                    raw_context=raw_context,
                )
            )
    return findings


def _scan_urls(
    file_label: str, line: int, text: str, raw_context: str
) -> list[tuple[Finding, str]]:
    findings: list[tuple[Finding, str]] = []
    for match in _URL_USER_PASS_RE.finditer(text):
        password = match.group(3)
        if is_placeholder(password, min_len=4):
            continue
        findings.append(
            _make_finding(
                file=file_label,
                line=line,
                secret_type="url_credentials",
                rule_id="url_credentials",
                raw=password,
                raw_context=raw_context,
            )
        )

    for match in _URL_TOKEN_HOST_RE.finditer(text):
        token = match.group(2)
        if token.lower() in _BENIGN_GIT_USERNAMES:
            continue
        if is_placeholder(token, min_len=4):
            continue
        is_known = any(pat.search(token) for _, _, pat, _ in _KNOWN_KEY_RULES)
        if is_known or len(token) >= 16:
            findings.append(
                _make_finding(
                    file=file_label,
                    line=line,
                    secret_type="url_credentials",
                    rule_id="url_credentials",
                    raw=token,
                    raw_context=raw_context,
                )
            )
    return findings


def _scan_auth_header(
    file_label: str,
    line: int,
    header_name: str,
    header_val: str,
    raw_context: str,
) -> list[tuple[Finding, str]]:
    h_lower = header_name.strip().lower()
    val = header_val.strip()
    if not val:
        return []

    if h_lower == "authorization":
        m = _AUTH_HEADER_VALUE_RE.match(val)
        if m:
            cred = m.group(2)
            if not is_placeholder(cred, min_len=4):
                return [
                    _make_finding(
                        file=file_label,
                        line=line,
                        secret_type="auth_header",
                        rule_id="http_auth_header",
                        raw=cred,
                        raw_context=raw_context,
                    )
                ]
            return []
        if not is_placeholder(val, min_len=6):
            return [
                _make_finding(
                    file=file_label,
                    line=line,
                    secret_type="auth_header",
                    rule_id="http_auth_header",
                    raw=val,
                    raw_context=raw_context,
                )
            ]
        return []

    if h_lower in _DIRECT_AUTH_HEADER_NAMES:
        if not is_placeholder(val, min_len=4):
            return [
                _make_finding(
                    file=file_label,
                    line=line,
                    secret_type="auth_header",
                    rule_id="http_auth_header",
                    raw=val,
                    raw_context=raw_context,
                )
            ]
    return []


def _scan_env_assignment(
    file_label: str,
    line: int,
    name: str,
    val: str,
    raw_context: str,
) -> list[tuple[Finding, str]]:
    findings: list[tuple[Finding, str]] = []
    classified = _classify_env_var(name, val)
    if classified is not None:
        rule_id, secret_type = classified
        min_len = 4 if rule_id == "env_var_password" else 6
        if not is_placeholder(val, min_len=min_len):
            findings.append(
                _make_finding(
                    file=file_label,
                    line=line,
                    secret_type=secret_type,
                    rule_id=rule_id,
                    raw=val,
                    raw_context=raw_context,
                )
            )
    findings.extend(_scan_urls(file_label, line, val, raw_context))
    findings.extend(_scan_known_keys(file_label, line, val, raw_context))
    return findings


def _scan_single_argv(
    file_label: str,
    line: int,
    argv: list[str],
    raw_context: str,
    depth: int = 0,
) -> list[tuple[Finding, str]]:
    if not argv or depth > 3:
        return []

    findings: list[tuple[Finding, str]] = []
    idx = 0

    # Unwrap leading env assignments and wrapper binaries (env, sudo, timeout, etc.)
    while idx < len(argv):
        tok = argv[idx]
        norm_tok = _normalize_cmd_name(tok)

        if norm_tok == "export":
            idx += 1
            while idx < len(argv):
                m = _ENV_ASSIGN_RE.match(argv[idx])
                if m:
                    findings.extend(_scan_env_assignment(file_label, line, m.group(1), m.group(2), raw_context))
                idx += 1
            return findings

        m_env = _ENV_ASSIGN_RE.match(tok)
        if m_env:
            findings.extend(_scan_env_assignment(file_label, line, m_env.group(1), m_env.group(2), raw_context))
            idx += 1
            continue

        if norm_tok in _WRAPPER_VALUE_FLAGS or norm_tok in {"command", "exec", "nohup", "time"}:
            val_flags = _WRAPPER_VALUE_FLAGS.get(norm_tok, frozenset())
            idx += 1
            if norm_tok == "timeout" and idx < len(argv) and not argv[idx].startswith("-"):
                # timeout <duration> <cmd>
                idx += 1
                continue
            while idx < len(argv):
                sub_tok = argv[idx]
                if sub_tok in val_flags:
                    idx += 2
                    continue
                if sub_tok.startswith("-"):
                    idx += 1
                    continue
                if norm_tok == "env":
                    m_sub = _ENV_ASSIGN_RE.match(sub_tok)
                    if m_sub:
                        findings.extend(
                            _scan_env_assignment(file_label, line, m_sub.group(1), m_sub.group(2), raw_context)
                        )
                        idx += 1
                        continue
                break
            continue

        break

    if idx >= len(argv):
        return findings

    cmd_name = _normalize_cmd_name(argv[idx])
    args = argv[idx + 1 :]
    subcmd = _find_subcommand(args) if cmd_name in _REGISTRY_LOGIN_CMDS else None

    # Check shell -c "<script>" recursion
    if cmd_name in _SHELL_CMDS:
        for i, arg in enumerate(args):
            if re.fullmatch(r"-[a-z]*c[a-z]*", arg) and i + 1 < len(args):
                for inner_argv in split_shell_commands(args[i + 1]):
                    findings.extend(
                        _scan_single_argv(file_label, line, inner_argv, raw_context, depth=depth + 1)
                    )
                break

    allow_dash_p_space = (cmd_name in _DASH_P_CMDS) or (
        cmd_name in _REGISTRY_LOGIN_CMDS and subcmd == "login"
    )
    allow_dash_p_attached = allow_dash_p_space or (cmd_name in _MYSQL_CMDS)

    i = 0
    while i < len(args):
        arg = args[i]

        # Known keys & URLs inside any command argument
        findings.extend(_scan_urls(file_label, line, arg, raw_context))
        findings.extend(_scan_known_keys(file_label, line, arg, raw_context))

        # Container -e KEY=VALUE / --env KEY=VALUE
        if cmd_name in {"docker", "podman"} and arg in {"-e", "--env"} and i + 1 < len(args):
            m_env = _ENV_ASSIGN_RE.match(args[i + 1])
            if m_env:
                findings.extend(
                    _scan_env_assignment(file_label, line, m_env.group(1), m_env.group(2), raw_context)
                )
            i += 2
            continue
        if cmd_name in {"docker", "podman"} and arg.startswith("--env="):
            m_env = _ENV_ASSIGN_RE.match(arg[6:])
            if m_env:
                findings.extend(
                    _scan_env_assignment(file_label, line, m_env.group(1), m_env.group(2), raw_context)
                )
            i += 1
            continue

        # Auth headers via -H / --header
        if arg in {"-H", "--header"} and i + 1 < len(args):
            hdr = args[i + 1]
            if ":" in hdr:
                h_name, h_val = hdr.split(":", 1)
                findings.extend(_scan_auth_header(file_label, line, h_name, h_val, raw_context))
            i += 2
            continue
        if arg.startswith("--header="):
            hdr = arg[9:]
            if ":" in hdr:
                h_name, h_val = hdr.split(":", 1)
                findings.extend(_scan_auth_header(file_label, line, h_name, h_val, raw_context))
            i += 1
            continue
        if arg.startswith("-H") and len(arg) > 2 and ":" in arg[2:]:
            h_name, h_val = arg[2:].split(":", 1)
            findings.extend(_scan_auth_header(file_label, line, h_name, h_val, raw_context))
            i += 1
            continue

        # Command-aware -P (uppercase password flag for sqlcmd, mosquitto_pub/sub)
        if cmd_name in _DASH_UPPER_P_CMDS:
            if arg == "-P" and i + 1 < len(args):
                pw = args[i + 1]
                if not _looks_like_cli_flag(pw) and not is_placeholder(pw, min_len=4):
                    findings.append(
                        _make_finding(
                            file=file_label,
                            line=line,
                            secret_type="password",
                            rule_id="cmd_flag_p",
                            raw=pw,
                            raw_context=raw_context,
                        )
                    )
                i += 2
                continue
            if arg.startswith("-P") and len(arg) > 2 and not arg.startswith("--"):
                pw = arg[2:]
                if not is_placeholder(pw, min_len=4):
                    findings.append(
                        _make_finding(
                            file=file_label,
                            line=line,
                            secret_type="password",
                            rule_id="cmd_flag_p",
                            raw=pw,
                            raw_context=raw_context,
                        )
                    )
                i += 1
                continue

        # Command-aware -p
        if arg == "-p":
            if allow_dash_p_space and i + 1 < len(args):
                pw = args[i + 1]
                if not _looks_like_cli_flag(pw) and not is_placeholder(pw, min_len=4):
                    rule_id = (
                        "cmd_flag_registry_login_p"
                        if cmd_name in _REGISTRY_LOGIN_CMDS
                        else "cmd_flag_p"
                    )
                    findings.append(
                        _make_finding(
                            file=file_label,
                            line=line,
                            secret_type="password",
                            rule_id=rule_id,
                            raw=pw,
                            raw_context=raw_context,
                        )
                    )
                i += 2
                continue
            i += 1
            continue

        if arg.startswith("-p") and len(arg) > 2 and not arg.startswith("--"):
            if allow_dash_p_attached:
                pw = arg[2:]
                if not is_placeholder(pw, min_len=4):
                    if cmd_name in _MYSQL_CMDS:
                        rule_id = "cmd_flag_mysql_p"
                        stype = "database_password"
                    elif cmd_name in _REGISTRY_LOGIN_CMDS:
                        rule_id = "cmd_flag_registry_login_p"
                        stype = "password"
                    else:
                        rule_id = "cmd_flag_p"
                        stype = "password"
                    findings.append(
                        _make_finding(
                            file=file_label,
                            line=line,
                            secret_type=stype,
                            rule_id=rule_id,
                            raw=pw,
                            raw_context=raw_context,
                        )
                    )
            i += 1
            continue

        # Redis -a / --pass
        if cmd_name in _REDIS_CMDS:
            if arg in {"-a", "--pass"} and i + 1 < len(args):
                pw = args[i + 1]
                if not _looks_like_cli_flag(pw) and not is_placeholder(pw, min_len=4):
                    findings.append(
                        _make_finding(
                            file=file_label,
                            line=line,
                            secret_type="database_password",
                            rule_id="cmd_flag_redis_auth",
                            raw=pw,
                            raw_context=raw_context,
                        )
                    )
                i += 2
                continue
            if arg.startswith("-a") and len(arg) > 2 and not arg.startswith("--"):
                pw = arg[2:]
                if not is_placeholder(pw, min_len=4):
                    findings.append(
                        _make_finding(
                            file=file_label,
                            line=line,
                            secret_type="database_password",
                            rule_id="cmd_flag_redis_auth",
                            raw=pw,
                            raw_context=raw_context,
                        )
                    )
                i += 1
                continue
            if arg.startswith("--pass="):
                pw = arg[7:]
                if not is_placeholder(pw, min_len=4):
                    findings.append(
                        _make_finding(
                            file=file_label,
                            line=line,
                            secret_type="database_password",
                            rule_id="cmd_flag_redis_auth",
                            raw=pw,
                            raw_context=raw_context,
                        )
                    )
                i += 1
                continue

        # Basic auth -u user:pass / --user / --proxy-user (and smbclient -U user%pass)
        if cmd_name in _BASIC_AUTH_CMDS:
            cred_pair: str | None = None
            step = 1
            if arg in {"-u", "--user", "--proxy-user"} and i + 1 < len(args):
                cred_pair = args[i + 1]
                step = 2
            elif arg.startswith("--user="):
                cred_pair = arg[7:]
            elif arg.startswith("--proxy-user="):
                cred_pair = arg[13:]
            elif arg.startswith("-u") and len(arg) > 2 and not arg.startswith("--"):
                cred_pair = arg[2:]
            elif cmd_name == "smbclient" and arg in {"-U", "--user"} and i + 1 < len(args):
                cred_pair = args[i + 1]
                step = 2
            elif cmd_name == "smbclient" and arg.startswith("-U") and len(arg) > 2:
                cred_pair = arg[2:]

            if cred_pair is not None:
                sep = "%" if (cmd_name == "smbclient" and "%" in cred_pair) else ":"
                if sep in cred_pair:
                    _, pw = cred_pair.split(sep, 1)
                    if pw and not is_placeholder(pw, min_len=4):
                        findings.append(
                            _make_finding(
                                file=file_label,
                                line=line,
                                secret_type="password",
                                rule_id="cmd_flag_basic_auth",
                                raw=pw,
                                raw_context=raw_context,
                            )
                        )
                i += step
                continue

        # Universal explicit credential flags (--flag=val and --flag val)
        if arg.startswith("--"):
            if "=" in arg:
                flag_name, flag_val = arg.split("=", 1)
                matched = _match_universal_cred_flag(flag_name.lower())
                if matched is not None:
                    rule_id, stype = matched
                    if not is_placeholder(flag_val, min_len=4):
                        findings.append(
                            _make_finding(
                                file=file_label,
                                line=line,
                                secret_type=stype,
                                rule_id=rule_id,
                                raw=flag_val,
                                raw_context=raw_context,
                            )
                        )
                i += 1
                continue

            matched = _match_universal_cred_flag(arg.lower())
            if matched is not None and i + 1 < len(args):
                flag_val = args[i + 1]
                if not _looks_like_cli_flag(flag_val):
                    rule_id, stype = matched
                    if not is_placeholder(flag_val, min_len=4):
                        findings.append(
                            _make_finding(
                                file=file_label,
                                line=line,
                                secret_type=stype,
                                rule_id=rule_id,
                                raw=flag_val,
                                raw_context=raw_context,
                            )
                        )
                    i += 2
                    continue

        i += 1

    return findings


def _scan_command(item: ExtractedItem) -> list[tuple[Finding, str]]:
    findings: list[tuple[Finding, str]] = []
    # Scan full command text for known keys/URLs in case splitting alters odd URLs,
    # plus per-command argv analysis.
    findings.extend(_scan_urls(item.file, item.line, item.value, item.value))
    findings.extend(_scan_known_keys(item.file, item.line, item.value, item.value))
    for argv in split_shell_commands(item.value):
        findings.extend(_scan_single_argv(item.file, item.line, argv, item.value))
    return findings


def _rule_priority(rule_id: str) -> int:
    if rule_id.startswith("known_key_"):
        return 3
    if rule_id.startswith("cmd_flag_") or rule_id in {"url_credentials", "http_auth_header"}:
        return 2
    if rule_id.startswith("env_var_"):
        return 1
    return 0


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    best: dict[tuple[str, int, str], Finding] = {}
    for f in findings:
        key = (f.file, f.line, f.sha256)
        prev = best.get(key)
        if prev is None or _rule_priority(f.rule_id) > _rule_priority(prev.rule_id):
            best[key] = f
    return sorted(best.values(), key=lambda f: (f.file, f.line, f.rule_id, f.sha256))


def scan_content(path_label: str, content: str, min_confidence: str = "low") -> list[Finding]:
    """Scan a single agent config or transcript text in memory and return redacted findings."""
    min_rank = _validate_min_confidence(min_confidence)
    items = extract_items(path_label, content)
    raw_pairs: list[tuple[Finding, str]] = []

    for item in items:
        if item.kind == "command":
            raw_pairs.extend(_scan_command(item))
        elif item.kind == "env" and item.name is not None:
            ctx = f"{item.name}={item.value}"
            raw_pairs.extend(_scan_env_assignment(item.file, item.line, item.name, item.value, ctx))
        elif item.kind == "header" and item.name is not None:
            ctx = f"{item.name}: {item.value}"
            raw_pairs.extend(_scan_auth_header(item.file, item.line, item.name, item.value, ctx))
            raw_pairs.extend(_scan_known_keys(item.file, item.line, item.value, ctx))
            raw_pairs.extend(_scan_urls(item.file, item.line, item.value, ctx))
        elif item.kind == "url":
            ctx = f"{item.name}: {item.value}" if item.name else item.value
            raw_pairs.extend(_scan_urls(item.file, item.line, item.value, ctx))
            raw_pairs.extend(_scan_known_keys(item.file, item.line, item.value, ctx))
        else:
            ctx = f"{item.name}: {item.value}" if item.name else item.value
            raw_pairs.extend(_scan_urls(item.file, item.line, item.value, ctx))
            raw_pairs.extend(_scan_known_keys(item.file, item.line, item.value, ctx))

    if not raw_pairs:
        return []

    # Ensure every detected secret is masked out of every finding's context
    # (e.g. when multiple secrets share the same compound command or line).
    all_raw = sorted({raw for _, raw in raw_pairs if raw}, key=len, reverse=True)
    sanitized: list[Finding] = []
    for finding, _ in raw_pairs:
        ctx = finding.context
        for raw in all_raw:
            if raw in ctx:
                ctx = ctx.replace(raw, mask_secret(raw))
        if ctx != finding.context:
            finding = replace(finding, context=ctx)
        sanitized.append(finding)

    deduped = _deduplicate_findings(sanitized)
    if min_rank == 0:
        return deduped
    return [f for f in deduped if _CONFIDENCE_RANK[f.confidence] >= min_rank]


def scan_directory(
    root: Path, include_transcripts: bool = False, min_confidence: str = "low"
) -> list[Finding]:
    """Discover agent config files under ``root`` and scan them in memory."""
    _validate_min_confidence(min_confidence)
    root_path = Path(root)
    files = find_agent_files(root_path, include_transcripts=include_transcripts)
    all_findings: list[Finding] = []

    for fpath in files:
        try:
            rel_label = fpath.relative_to(root_path).as_posix()
        except ValueError:
            rel_label = fpath.as_posix()
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        all_findings.extend(scan_content(rel_label, content, min_confidence=min_confidence))

    return _deduplicate_findings(all_findings)
