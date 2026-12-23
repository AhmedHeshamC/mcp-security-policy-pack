#!/usr/bin/env python3
"""
Extreme-Prejudice Adversarial QA Suite for owasp-mcp-security-policies.

Tortures every bundled policy, JSON schema, CLI validator, and README link with hostile
and edge-case payloads to guarantee fail-closed behavior with zero unhandled exceptions.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI = REPO_ROOT / "validator" / "mcp_policy_check.py"
POLICIES_DIR = REPO_ROOT / "policies"

UK_SPELLINGS = re.compile(r"\b(?:colour|realise|favour|behaviour|organise|apologising|cancelling|centre|grey|whilst)\b", re.I)
FORBIDDEN_BRAND_LEAKS = re.compile(r"clearlinepress|clearline\s+press|ccdev|elendil|hasheema\.md|afternic|sedo", re.I)


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(CLI), *args], capture_output=True, text=True)


def assert_eq(actual, expected, msg: str) -> None:
    if actual != expected:
        raise AssertionError(f"{msg}: expected {expected!r}, got {actual!r}")


def test_bundled_policies_pass() -> None:
    policy_files = [p for p in sorted(POLICIES_DIR.glob("*.json")) if not p.name.endswith(".schema.json")]
    assert len(policy_files) == 3, f"Expected 3 bundled policies, found {len(policy_files)}"
    for pf in policy_files:
        res = run_cli("--policy", str(pf))
        assert_eq(res.returncode, 0, f"Bundled policy {pf.name} failed: {res.stdout} {res.stderr}")
    # Also validate JSON schema parses cleanly
    schema = json.loads((POLICIES_DIR / "mcp-policy.schema.json").read_text(encoding="utf-8"))
    assert schema.get("$schema"), "Missing $schema"
    print(f"  [PASS] 3/3 bundled policies + JSON schema valid")


def test_adversarial_policy_inputs() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # 1. Empty file, corrupt JSON, binary garbage, non-dict JSON, NaN/Infinity JSON, >2MB DoS, deep recursion
        raw_cases = [
            ("empty.json", b""),
            ("corrupt.json", b"{not valid json"),
            ("binary.json", b"\xff\xfe\x00\x80\x99"),
            ("array.json", b"[1,2,3]"),
            ("null.json", b"null"),
            ("nan.json", b'{"default_action":"DENY","x":NaN}'),
            ("inf.json", b'{"default_action":"DENY","x":Infinity}'),
            ("dos_large.json", b'{"pad":"' + (b"A" * (2 * 1024 * 1024 + 100)) + b'"}'),
            ("deep_nest.json", (b'{"a":' * 1500) + b"1" + (b"}" * 1500)),
        ]
        for fname, content in raw_cases:
            p = tmp / fname
            p.write_bytes(content)
            res = run_cli("--policy", str(p))
            assert_eq(res.returncode, 1, f"Hostile file {fname} should exit 1, stdout={res.stdout}")
            assert "Traceback" not in res.stderr, f"Unhandled exception on {fname}: {res.stderr}"

        # 2. Semantic security violations (each MUST exit 1)
        base = json.loads((POLICIES_DIR / "owasp-mcp-enterprise-baseline.json").read_text(encoding="utf-8"))
        mutants = [
            ("allow_default", {**base, "default_action": "ALLOW"}),
            ("trusted_outputs", {**base, "treat_tool_outputs_as_untrusted": False}),
            ("passthrough_on", {**base, "mcp_controls": {**base["mcp_controls"], "ban_token_passthrough": False}}),
            ("wildcard_egress", {**base, "egress_allowlist": ["*.example.com"]}),
            ("open_egress_star", {**base, "egress_allowlist": ["*"]}),
            ("shell_no_hitl", {**base, "allowed_tools": {**base["allowed_tools"], "shell_exec": {"enforcement": "RUN", "human_approval_required": False, "max_calls_per_minute": 5, "log_redaction": True}}}),
            ("negative_rate", {**base, "allowed_tools": {"kb_search": {"enforcement": "READ_ONLY", "human_approval_required": False, "max_calls_per_minute": -5, "log_redaction": True}}}),
            ("zero_rate", {**base, "allowed_tools": {"kb_search": {"enforcement": "READ_ONLY", "human_approval_required": False, "max_calls_per_minute": 0, "log_redaction": True}}}),
            ("huge_rate", {**base, "allowed_tools": {"kb_search": {"enforcement": "READ_ONLY", "human_approval_required": False, "max_calls_per_minute": 999999, "log_redaction": True}}}),
            ("bool_rate", {**base, "allowed_tools": {"kb_search": {"enforcement": "READ_ONLY", "human_approval_required": False, "max_calls_per_minute": True, "log_redaction": True}}}),
            ("no_redaction", {**base, "allowed_tools": {"kb_search": {"enforcement": "READ_ONLY", "human_approval_required": False, "max_calls_per_minute": 10, "log_redaction": False}}}),
        ]
        for label, obj in mutants:
            p = tmp / f"{label}.json"
            p.write_text(json.dumps(obj), encoding="utf-8")
            res = run_cli("--policy", str(p))
            assert_eq(res.returncode, 1, f"Mutant policy {label} should FAIL (exit 1), got exit {res.returncode}")
            assert "Traceback" not in res.stderr, f"Unhandled exception on {label}"

    print("  [PASS] 20/20 hostile & mutated policy cases failed-closed with 0 crashes")


def test_adversarial_mcp_configs() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # Clean secure mcp.json must PASS
        clean = {
            "mcpServers": {
                "docs-reader": {
                    "url": "https://mcp.internal.example/sse",
                    "headers": {"X-Workspace": "docs"},
                },
                "local-sandbox": {
                    "command": "npx",
                    "args": ["@modelcontextprotocol/server-filesystem", "/workspace/project"],
                },
            }
        }
        p_clean = tmp / "clean_mcp.json"
        p_clean.write_text(json.dumps(clean), encoding="utf-8")
        res_ok = run_cli("--mcp-config", str(p_clean))
        assert_eq(res_ok.returncode, 0, f"Clean mcp.json failed: {res_ok.stdout}")

        # Hostile mcp.json configs (each MUST exit 1)
        bad_configs = [
            ("secret_sk", {"mcpServers": {"a": {"env": {"OPENAI_KEY": "sk-1234567890abcdef123456"}}}}),
            ("secret_ghp", {"mcpServers": {"a": {"env": {"GH_TOKEN": "ghp_1234567890abcdef1234567890"}}}}),
            ("secret_bearer", {"mcpServers": {"a": {"headers": {"Authorization": "Bearer supersecrettoken1234567890"}}}}),
            ("exposed_0000", {"mcpServers": {"a": {"url": "http://0.0.0.0:6277/inspector"}}}),
            ("remote_http", {"mcpServers": {"a": {"url": "http://mcp.external-vendor.example/rpc"}}}),
            ("sudo_arg", {"mcpServers": {"a": {"command": "sudo", "args": ["node", "server.js"]}}}),
            ("nosandbox_arg", {"mcpServers": {"a": {"command": "chrome", "args": ["--no-sandbox"]}}}),
            ("ssh_mount", {"mcpServers": {"a": {"command": "mcp-fs", "args": ["~/.ssh"]}}}),
            ("root_mount", {"mcpServers": {"a": {"command": "mcp-fs", "args": ["/"]}}}),
            ("empty_servers", {"mcpServers": {}}),
        ]
        for label, cfg in bad_configs:
            p = tmp / f"{label}.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            res = run_cli("--mcp-config", str(p))
            assert_eq(res.returncode, 1, f"Hostile mcp.json '{label}' should exit 1, got {res.returncode}")
            assert "Traceback" not in res.stderr, f"Unhandled crash on {label}"

    print("  [PASS] Clean mcp.json passed + 10/10 hostile mcp.json attacks caught")


def test_repo_hygiene_and_live_links() -> None:
    for f in sorted(REPO_ROOT.rglob("*")):
        if not f.is_file() or ".git" in f.parts or f.name == "test_extreme_prejudice.py":
            continue
        txt = f.read_text(encoding="utf-8", errors="ignore")
        assert not UK_SPELLINGS.search(txt), f"UK spelling in {f.relative_to(REPO_ROOT)}"
        assert not FORBIDDEN_BRAND_LEAKS.search(txt), f"Brand/private leak in {f.relative_to(REPO_ROOT)}"

    # Verify all HTTPS links in README.md return HTTP 200 live
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    urls = sorted(set(re.findall(r"https://[^\s)\]>\"']+", readme)))
    assert len(urls) >= 6, f"Expected >=6 live links in README.md, got {len(urls)}"
    for u in urls:
        req = urllib.request.Request(u, headers={"User-Agent": "ExtremeQA/1.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            assert_eq(r.status, 200, f"README link {u} returned HTTP {r.status}")
    print(f"  [PASS] Repo hygiene clean (0 leaks) + {len(urls)}/{len(urls)} README live links HTTP 200")


def main() -> int:
    print("=== Running Extreme-Prejudice Adversarial QA on owasp-mcp-security-policies ===")
    test_bundled_policies_pass()
    test_adversarial_policy_inputs()
    test_adversarial_mcp_configs()
    test_repo_hygiene_and_live_links()
    print("\nOSS_EXTREME_QA_ALL_PASS: 0 defects across all policies, CLI attacks, hygiene & live links!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
