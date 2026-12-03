"""Unit tests for agentsecrets.rules (all secrets are fake test values)."""

from __future__ import annotations

from pathlib import Path

from agentsecrets.rules import (
    FindingFeatures,
    is_placeholder,
    mask_secret,
    scan_content,
    scan_directory,
    sha256_secret,
)


def _assert_redacted(findings: list, *raw_secrets: str) -> None:
    for f in findings:
        for raw in raw_secrets:
            assert raw not in f.preview, f"Raw secret leaked in preview: {f}"
            assert raw not in f.context, f"Raw secret leaked in context: {f}"
            assert raw not in f.rule_id
            assert raw not in f.secret_type


def test_mask_and_sha256() -> None:
    assert mask_secret("FakeSecret123") == "Fa***"
    assert mask_secret("abcd") == "ab***"
    assert mask_secret("abc") == "***"
    assert len(sha256_secret("FakeSecret123")) == 64


def test_is_placeholder_filters_and_allows() -> None:
    placeholders = [
        "",
        "abc",
        "$PGPASSWORD",
        "${API_KEY}",
        "%SECRET_KEY%",
        "$env:OPENAI_API_KEY",
        "$(cat /etc/pass)",
        "<your-password>",
        "{{SECRET}}",
        "[REDACTED]",
        "*",
        "****",
        "sk-*",
        "changeme",
        "your_api_key",
        "your_password",
        "placeholder",
        "example",
        "redacted",
        "masked",
        "xxx",
        "none",
        "null",
        "true",
        "false",
        "todo",
        "fixme",
        "test",
        "dummy",
        "sample",
        "aaaa",
        "0000",
    ]
    for p in placeholders:
        assert is_placeholder(p, min_len=4) is True, f"Expected placeholder: {p!r}"

    # Real-looking secrets that contain placeholder substrings must NOT be filtered
    real_values = [
        "test_live_9876",
        "sampleProd991!",
        "my_example_9981",
        "P@ss*1234",
        "S3cr3tPass!",
    ]
    for v in real_values:
        assert is_placeholder(v, min_len=4) is False, f"False placeholder filter on: {v!r}"

    assert is_placeholder("12345", min_len=6) is True
    assert is_placeholder("12345", min_len=4) is False


def test_cmd_flag_mysql_and_decoy_ports() -> None:
    fake_pw = "MySqlFake99!"
    cfg = f'''{{
  "permissions": {{
    "allow": [
      "Bash(mysql -u root -p{fake_pw} mydb:*)",
      "Bash(mysql -u root -p mydb)",
      "Bash(mysql -u root -P 3306 mydb)",
      "Bash(docker run -p 8080:80 nginx:latest)",
      "Bash(psql -h localhost -p 5432 -U postgres)",
      "Bash(ssh -p 2222 user@example.com)",
      "Bash(mkdir -p src/app)",
      "Bash(uvicorn app:app -p 8000)",
      "Bash(redis-cli -h localhost -p 6379)"
    ]
  }}
}}'''
    findings = scan_content(".claude/settings.local.json", cfg)
    assert len(findings) == 1
    assert findings[0].rule_id == "cmd_flag_mysql_p"
    assert findings[0].preview == "My***"
    _assert_redacted(findings, fake_pw)


def test_cmd_flag_dash_p_tools_and_registry_login() -> None:
    pw1 = "SshFakePass1"
    pw2 = "ZipFakePass2"
    pw3 = "DockerRegPass3"
    pw4 = "RedisFakePass4"
    pw5 = "SmbFakePass5"
    cfg = f'''{{
  "permissions": {{
    "allow": [
      "Bash(sshpass -p {pw1} ssh user@host)",
      "Bash(7z x -p{pw2} archive.7z)",
      "Bash(docker --context prod login -u bot -p {pw3} ghcr.io)",
      "Bash(redis-cli -p 6379 -a {pw4})",
      "Bash(smbclient //srv/share -U corp\\\\user%{pw5})"
    ]
  }}
}}'''
    findings = scan_content(".claude/settings.local.json", cfg)
    assert len(findings) == 5
    rule_ids = {f.rule_id for f in findings}
    assert "cmd_flag_p" in rule_ids
    assert "cmd_flag_registry_login_p" in rule_ids
    assert "cmd_flag_redis_auth" in rule_ids
    assert "cmd_flag_basic_auth" in rule_ids
    _assert_redacted(findings, pw1, pw2, pw3, pw4, pw5)


def test_universal_flags_and_ignored_flag_decoys() -> None:
    fake_tok = "CliTokFake7788"
    fake_api = "ApiKeyFake5566"
    fake_basic = "BasicFakePass9"
    cfg = f'''{{
  "permissions": {{
    "allow": [
      "Bash(mycli --token={fake_tok} --api-key {fake_api})",
      "Bash(curl -u admin:{fake_basic} https://api.example.com)",
      "Bash(curl -u admin: https://api.example.com)",
      "Bash(mycli --password-file /etc/pw --password-stdin --password-prompt)",
      "Bash(ssh --ask-pass host)",
      "Bash(mycli --api-key-header X-API-Key --token-name MY_TOK --password-length 16)"
    ]
  }}
}}'''
    findings = scan_content(".claude/settings.local.json", cfg)
    assert len(findings) == 3
    assert {f.rule_id for f in findings} == {
        "cmd_flag_token",
        "cmd_flag_api_key",
        "cmd_flag_basic_auth",
    }
    _assert_redacted(findings, fake_tok, fake_api, fake_basic)


def test_env_var_rules_and_benign_exclusions() -> None:
    s1 = "PgFakePass88!"
    s2 = "McpFakeSecret99!"
    s3 = "DockerEnvFake77!"
    cfg = f'''{{
  "permissions": {{
    "allow": [
      "Bash(PGPASSWORD={s1} psql -h localhost)",
      "Bash(docker run -e APP_SECRET={s3} -p 8080:80 app:latest)",
      "Bash(PGPASSWORD=$PGPASSWORD psql -h localhost)"
    ]
  }},
  "mcpServers": {{
    "svc": {{
      "command": "node",
      "args": ["server.js"],
      "env": {{
        "SERVICE_SECRET": "{s2}",
        "PWD": "/home/user/project",
        "PASSWORD_MIN_LENGTH": "12",
        "MAX_TOKENS": "4096",
        "API_KEY_HEADER": "X-API-Key",
        "SECRET_FILE": "/run/secrets/key",
        "PUBLIC_KEY": "ssh-ed25519-public-key-value",
        "DATABASE_URL": "postgres://localhost:5432/mydb",
        "OAUTH_TOKEN_URL": "https://auth.example.com/oauth/token",
        "SHORT_TOKEN": "12345",
        "PLACEHOLDER_KEY": "${{REAL_API_KEY}}"
      }}
    }}
  }}
}}'''
    findings = scan_content(".mcp.json", cfg)
    assert len(findings) == 3
    _assert_redacted(findings, s1, s2, s3)


def test_compound_command_cross_redacts_all_secrets_in_context() -> None:
    s1 = "CompoundFakeOne1!"
    s2 = "CompoundFakeTwo2!"
    cfg = f'''{{
  "permissions": {{
    "allow": [
      "Bash(PGPASSWORD={s1} psql && mysql -u root -p{s2})"
    ]
  }}
}}'''
    findings = scan_content(".claude/settings.local.json", cfg)
    assert len(findings) == 2
    _assert_redacted(findings, s1, s2)


def test_url_credentials_and_clean_urls() -> None:
    p1 = "DbUrlFakePass1"
    p2 = "RedisUrlFakePass2"
    tok = "ghp_FakeGitUrlToken1234567890abcd"
    cfg = f'''{{
  "mcpServers": {{
    "pg": {{
      "command": "npx",
      "args": ["-y", "pg-mcp", "postgresql://admin:{p1}@db.local:5432/app"]
    }},
    "cache": {{
      "url": "redis://:{p2}@redis.local:6379/0"
    }},
    "clean": {{
      "url": "https://git@github.com/org/repo.git"
    }},
    "placeholder": {{
      "url": "postgresql://user:${{DB_PASS}}@localhost/db"
    }}
  }},
  "permissions": {{
    "allow": [
      "Bash(git clone https://{tok}@github.com/org/private.git)"
    ]
  }}
}}'''
    findings = scan_content(".mcp.json", cfg)
    assert len(findings) == 3
    _assert_redacted(findings, p1, p2, tok)


def test_http_auth_headers_shell_and_mcp() -> None:
    h1 = "FakeBearerShell123"
    h2 = "FakeMcpApiKey456"
    cfg = f'''{{
  "permissions": {{
    "allow": [
      "Bash(curl -H 'Authorization: Bearer {h1}' -H 'Content-Type: application/json' https://api.local)",
      "Bash(curl -H 'Authorization: Bearer ${{MY_TOKEN}}' https://api.local)",
      "Bash(docker -H tcp://localhost:2375 ps)"
    ]
  }},
  "mcpServers": {{
    "remote": {{
      "url": "https://mcp.example.com/sse",
      "headers": {{
        "X-API-Key": "{h2}",
        "Accept": "application/json"
      }}
    }}
  }}
}}'''
    findings = scan_content(".cursor/mcp.json", cfg)
    assert len(findings) == 2
    assert all(f.rule_id == "http_auth_header" for f in findings)
    _assert_redacted(findings, h1, h2)


def test_known_provider_keys_and_dedup_priority() -> None:
    # Construct synthetic provider-shaped fake tokens dynamically so static scanners don't trip
    aws_k = "AKIA" + "1234567890ABCDEF"
    gh_k = "ghp_" + "AbCdEfGhIjKlMnOpQrSt1234"
    ant_k = "sk-ant-" + "api03-FakeAnthropicKey1234567890"
    oai_k = "sk-proj-" + "FakeOpenAiKey1234567890abcdef"
    goog_k = "AIza" + "SyFakeGoogleApiKey1234567890abcdef1"  # 4 + 35 = 39 chars
    stripe_k = "sk_live_" + "FakeStripeKey1234567890"
    slack_k = "xoxb-" + "1234567890-1234567890-FakeSlack"
    hf_k = "hf_" + "FakeHuggingFaceToken123456"
    sg_k = "SG." + "FakeSendGridPart1234." + "FakeSendGridSecret5678"
    npm_k = "npm_" + "FakeNpmToken1234567890abcd"
    pypi_k = "pypi-" + "FakePypiToken1234567890abcd"
    jwt_k = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FakeSignature123456"
    pem_k = "-----BEGIN RSA " + "PRIVATE KEY-----"

    cfg = f'''{{
  "mcpServers": {{
    "keys": {{
      "env": {{
        "AWS_ACCESS_KEY_ID": "{aws_k}",
        "GITHUB_TOKEN": "{gh_k}",
        "ANTHROPIC_API_KEY": "{ant_k}",
        "OPENAI_API_KEY": "{oai_k}",
        "GOOGLE_API_KEY": "{goog_k}",
        "STRIPE_SECRET": "{stripe_k}",
        "SLACK_BOT_TOKEN": "{slack_k}",
        "HF_TOKEN": "{hf_k}",
        "SENDGRID_API_KEY": "{sg_k}",
        "NPM_TOKEN": "{npm_k}",
        "PYPI_TOKEN": "{pypi_k}",
        "JWT_TOKEN": "{jwt_k}",
        "TLS_PRIVATE_KEY": "{pem_k}"
      }}
    }}
  }}
}}'''
    findings = scan_content(".mcp.json", cfg)
    assert len(findings) == 13
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {
        "known_key_aws",
        "known_key_github",
        "known_key_anthropic",
        "known_key_openai",
        "known_key_google",
        "known_key_stripe",
        "known_key_slack",
        "known_key_huggingface",
        "known_key_sendgrid",
        "known_key_npm",
        "known_key_pypi",
        "known_key_jwt",
        "known_key_pem",
    }
    _assert_redacted(
        findings,
        aws_k,
        gh_k,
        ant_k,
        oai_k,
        goog_k,
        stripe_k,
        slack_k,
        hf_k,
        sg_k,
        npm_k,
        pypi_k,
        jwt_k,
        pem_k,
    )


def test_scan_directory_toml_and_transcripts(tmp_path: Path) -> None:
    fake_toml_secret = "CodexFakeSecret99"
    fake_tx_secret = "TranscriptFakePass88"

    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        f'[mcp_servers.api.env]\nAPI_SECRET = "{fake_toml_secret}"\n',
        encoding="utf-8",
    )
    (tmp_path / ".codex" / "rollout.jsonl").write_text(
        f'{{"type": "tool_use", "command": "sshpass -p {fake_tx_secret} ssh host"}}\n',
        encoding="utf-8",
    )

    f_default = scan_directory(tmp_path, include_transcripts=False)
    assert len(f_default) == 1
    assert f_default[0].file == ".codex/config.toml"
    _assert_redacted(f_default, fake_toml_secret, fake_tx_secret)

    f_tx = scan_directory(tmp_path, include_transcripts=True)
    assert len(f_tx) == 2
    assert {f.file for f in f_tx} == {".codex/config.toml", ".codex/rollout.jsonl"}
    _assert_redacted(f_tx, fake_toml_secret, fake_tx_secret)


def test_dev_edge_cases_flags_env_and_known_placeholders() -> None:
    sql_pw = "FakeSqlPass99!"
    mqtt_pw = "FakeMqttPass88!"
    ssh_pw = "FakeSshEnv77!"
    ftp_pw = "FakeRclonePass66!"
    toml_tok = "FakeCodexHttpTok55"

    cfg = f'''{{
  "permissions": {{
    "allow": [
      "Bash(sqlcmd -S sql.internal -U sa -P {sql_pw} -Q \\"SELECT 1\\")",
      "Bash(mosquitto_pub -h mqtt.internal -p 1883 -u iot -P {mqtt_pw} -t topic -m ok)",
      "Bash(SSHPASS={ssh_pw} sshpass -e ssh deploy@10.0.0.5)",
      "Bash(rclone copy /data remote:bkt --ftp-pass={ftp_pw})",
      "Bash(GH_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx gh pr list)",
      "Bash(OPENAI_API_KEY=sk-proj-YOUR_TOKEN_HERE python run.py)"
    ]
  }},
  "env": {{
    "TOKEN_ISSUER": "auth.internal",
    "OAUTH_AUDIENCE": "api.internal"
  }}
}}'''
    findings = scan_content(".claude/settings.local.json", cfg)
    assert len(findings) == 4
    _assert_redacted(findings, sql_pw, mqtt_pw, ssh_pw, ftp_pw)

    toml_cfg = f'''
[mcp_servers.http_svc]
url = "https://codex-tools.internal/mcp"
http_headers = {{ "Authorization" = "Bearer {toml_tok}" }}
'''
    toml_findings = scan_content(".codex/config.toml", toml_cfg)
    assert len(toml_findings) == 1
    assert toml_findings[0].rule_id == "http_auth_header"
    _assert_redacted(toml_findings, toml_tok)


def test_v02_provider_keys_and_cli_flags() -> None:
    gl_k = "glpat-" + "FakeGitLabToken1234567890"
    tv_k = "tvly-" + "FakeTavilyApiKey1234567890"
    gq_k = "gsk_" + "FakeGroqApiKey1234567890abcd"
    px_k = "pplx-" + "FakePerplexityKey1234567890ab"
    ln_k = "lin_api_" + "FakeLinearApiKey1234567890ab"
    do_k = "dop_v1_" + "0123456789abcdef" * 4
    db_k = "dapi" + "abcdef0123456789" * 2
    sl_hook = "https://hooks.slack.com/services/T12345678/B12345678/FakeSlackWebhook123456"
    dc_hook = "https://discord.com/api/webhooks/123456789012345678/FakeDiscordWebhookToken1234567890abcd"
    flag_tok1 = "Oauth2BearerFakeToken123"
    flag_tok2 = "BearerFlagFakeToken456"
    flag_tok3 = "JwtFlagFakeToken789"
    flag_tok4 = "PrivFlagFakeToken012"
    flag_tok5 = "ApiTokFlagFakeToken345"

    cfg = f'''{{
  "mcpServers": {{
    "providers": {{
      "env": {{
        "GITLAB_TOKEN": "{gl_k}",
        "TAVILY_API_KEY": "{tv_k}",
        "GROQ_API_KEY": "{gq_k}",
        "PERPLEXITY_API_KEY": "{px_k}",
        "LINEAR_API_KEY": "{ln_k}",
        "DO_TOKEN": "{do_k}",
        "DATABRICKS_TOKEN": "{db_k}",
        "SLACK_WEBHOOK_SECRET_URL": "{sl_hook}",
        "DISCORD_WEBHOOK_SECRET_URL": "{dc_hook}"
      }}
    }}
  }},
  "permissions": {{
    "allow": [
      "Bash(curl --oauth2-bearer {flag_tok1} https://api.example.com)",
      "Bash(mycli --bearer-token {flag_tok2} --jwt-token={flag_tok3})",
      "Bash(gitlab-cli --private-token {flag_tok4} --api-token={flag_tok5})"
    ]
  }}
}}'''
    findings = scan_content(".mcp.json", cfg)
    assert len(findings) == 14
    rule_ids = {f.rule_id for f in findings}
    assert {
        "known_key_gitlab",
        "known_key_tavily",
        "known_key_groq",
        "known_key_perplexity",
        "known_key_linear",
        "known_key_digitalocean",
        "known_key_databricks",
        "known_key_slack_webhook",
        "known_key_discord_webhook",
        "cmd_flag_token",
    }.issubset(rule_ids)
    _assert_redacted(
        findings,
        gl_k,
        tv_k,
        gq_k,
        px_k,
        ln_k,
        do_k,
        db_k,
        sl_hook,
        dc_hook,
        flag_tok1,
        flag_tok2,
        flag_tok3,
        flag_tok4,
        flag_tok5,
    )


def test_v02_principled_sentinels_and_benign_env_suffixes() -> None:
    sentinels = [
        "disabled",
        "unset",
        "unconfigured",
        "not_applicable",
        "not_set",
        "not_configured",
        "not_provided",
        "unused",
        "not_configured_yet",
        "NOT_SET_IN_DEV",
        "replace_with_real_token",
        "insert_api_key_here",
        "fill_secret_later",
        "do_not_use_in_prod",
        "for_local_testing",
        "testing_only_key",
        "sk-proj-mock_key_000",
        "ghp_test_token_xxxx",
        "sk-ant-dummy-secret",
    ]
    for s in sentinels:
        assert is_placeholder(s, min_len=4) is True, f"Expected sentinel placeholder: {s!r}"

    # Existing real-looking values must continue to pass as non-placeholders
    for real in ("test_live_9876", "sampleProd991!", "my_example_9981"):
        assert is_placeholder(real, min_len=4) is False, f"False sentinel filter on: {real!r}"

    # Benign config-metadata env suffixes should produce 0 findings
    cfg = '''{
  "mcpServers": {
    "cfg": {
      "env": {
        "API_KEY_ENV": "OPENAI_API_KEY",
        "TOKEN_VAR": "GH_TOKEN",
        "SECRET_ENV_VAR": "MY_SECRET",
        "TOKEN_SOURCE": "vault",
        "AUTH_PROVIDER": "github",
        "SECRET_BACKEND": "aws_secrets_manager",
        "TOKEN_POLICY": "strict",
        "KEY_STRATEGY": "rotate",
        "AUTH_SCHEME": "bearer",
        "SECRET_DRIVER": "env",
        "KEY_ADAPTER": "kms",
        "TOKEN_STORE": "keychain",
        "SECRET_MANAGER": "gcp",
        "TOKEN_VAULT": "prod-vault",
        "API_KEY_REF": "projects/1/secrets/key",
        "KMS_KEY_ID": "key-12345678",
        "APP_SECRET_ID": "sec-12345678",
        "KEY_VERSION": "v2026",
        "SECRET_ROTATION": "30d",
        "TOKEN_SCOPE": "read:user",
        "TOKEN_ROLE": "reader"
      }
    }
  }
}'''
    assert scan_content(".mcp.json", cfg) == []


def test_v02_confidence_tiers_features_and_min_confidence(tmp_path: Path) -> None:
    stripe_test = "sk_test_" + "FakeStripeTest12345678"
    prod_secret = "ProdSecretKey99!@#"
    prod_tok = "CompoundHighToken88!@"
    local_complex = "LocalComplex99!"
    local_simple = "localpass"
    stem_low = "devpass_local"

    cfg = f'''{{
  "mcpServers": {{
    "db": {{
      "env": {{
        "DEFAULT_PASS": "admin123",
        "STEM_PASS": "{stem_low}",
        "STRIPE_TEST_KEY": "{stripe_test}",
        "PROD_SECRET": "{prod_secret}"
      }}
    }}
  }},
  "permissions": {{
    "allow": [
      "Bash(psql postgresql://user:{local_simple}@localhost:5432/app)",
      "Bash(psql postgresql://user:{local_complex}@127.0.0.1:5432/app)",
      "Bash(PGPASSWORD=postgres psql -h db.internal && mycli --token={prod_tok})"
    ]
  }}
}}'''
    all_findings = scan_content(".mcp.json", cfg, min_confidence="low")
    by_reason = {f.confidence_reason: f for f in all_findings}

    assert by_reason["common_default_credential"].confidence == "low"
    assert isinstance(by_reason["common_default_credential"].features, FindingFeatures)
    assert by_reason["common_default_credential"].features.is_common_default is True

    assert by_reason["localhost_low_complexity"].confidence == "low"
    assert by_reason["localhost_low_complexity"].features.targets_localhost is True

    assert by_reason["dev_or_mock_stem"].confidence == "low"
    assert by_reason["dev_or_mock_stem"].features.has_placeholder_stem is True

    assert by_reason["test_mode_provider_key"].confidence == "medium"
    assert by_reason["local_or_short_credential"].confidence == "medium"
    assert by_reason["high_confidence_secret"].confidence == "high"

    med_up = scan_content(".mcp.json", cfg, min_confidence="medium")
    assert all(f.confidence in {"medium", "high"} for f in med_up)
    assert len(med_up) == 4

    high_only = scan_content(".mcp.json", cfg, min_confidence="high")
    assert all(f.confidence == "high" for f in high_only)
    assert len(high_only) == 2
    # Cross-redaction still masks the low-confidence secret in the compound command context
    _assert_redacted(high_only, prod_secret, prod_tok, "postgres")

    (tmp_path / ".mcp.json").write_text(cfg, encoding="utf-8")
    dir_high = scan_directory(tmp_path, min_confidence="high")
    assert len(dir_high) == 2
    assert all(f.confidence == "high" for f in dir_high)
