#!/usr/bin/env python3
"""
Extreme-Prejudice Adversarial QA Suite for mcp-security-policy-pack.

Tortures every bundled policy, JSON schema, CLI validator, and README link with hostile
and edge-case payloads to guarantee fail-closed behavior with zero unhandled exceptions.
"""
from __future__ import annotations

import hashlib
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
GENERIC_LEAKS = re.compile(r"afternic|\bsedo\b|sedo\.com|escrow\.com", re.I)
# Precomputed SHA-256 digests of isolated third-party/private identifiers (zero plaintext leakage in public repo)
FORBIDDEN_SHA256 = frozenset({
    "b4bcc602e1366451e6971558eaddc439753569d0e18383a103f71b242e94c134",
    "924dc19b1f358c136676071f2d8e56d5386eb933ef066d3533e19ab5b2a1eb7b",
    "79dbd1559665cc3a75940f4831ecee6b89651ce5c43fac45981abbd3c94031ce",
    "5fc18247284246febd9cbdf08222448096f85d5aa44fdb3a1a728d7c42803c55",
    "279a36995c4b5a6ad0b89261e305678aa83c820e5a87ee3a9a9df4d85b8af7db",
    "458f14bb176332ed6d22fe294bf31417f867804f01f16a592c57486e143bfe18",
    "778548706bc2701b06a1480c09a8feb77b2257e64a974b0556b94f6d2f22200d",
    "3864714b6da4aef5ee075d3fc680d8eb95e743cd7d56fa251990e18314374c65",
    "fb4b671266c82b2fd37e7f8b5ba87c5a2b6540fd61274bbe517217cb620b3a87",
    "2c2300ca26c9f15c33a3f18498d64f1139a0f63eb0f35145628add3fb092489f",
})


def find_forbidden_hash_leak(txt: str) -> str | None:
    low = txt.lower()
    words = re.findall(r"[a-z0-9]+", low)
    for w in words:
        h = hashlib.sha256(w.encode("utf-8")).hexdigest()
        if h in FORBIDDEN_SHA256:
            return f"sha256:{h[:12]}"
    for tok in re.findall(r"[a-z0-9]+(?:[._][a-z0-9]+)+", low):
        h = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        if h in FORBIDDEN_SHA256:
            return f"sha256:{h[:12]}"
        parts = re.split(r"[._]", tok)
        if len(parts) >= 2:
            for sep in (".", "_"):
                h2 = hashlib.sha256(f"{parts[0]}{sep}{parts[1]}".encode("utf-8")).hexdigest()
                if h2 in FORBIDDEN_SHA256:
                    return f"sha256:{h2[:12]}"
    for i in range(len(words) - 1):
        h = hashlib.sha256(f"{words[i]} {words[i + 1]}".encode("utf-8")).hexdigest()
        if h in FORBIDDEN_SHA256:
            return f"sha256:{h[:12]}"
    return None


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
        base = json.loads((POLICIES_DIR / "mcp-enterprise-guardrail-baseline.json").read_text(encoding="utf-8"))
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
        if not f.is_file() or ".git" in f.parts:
            continue
        txt = f.read_text(encoding="utf-8", errors="ignore")
        hash_hit = find_forbidden_hash_leak(txt)
        assert hash_hit is None, f"Isolated token leak ({hash_hit}) in {f.relative_to(REPO_ROOT)}"
        if f.name == "test_extreme_prejudice.py":
            continue
        assert not UK_SPELLINGS.search(txt), f"UK spelling in {f.relative_to(REPO_ROOT)}"
        assert not GENERIC_LEAKS.search(txt), f"Private/marketplace leak in {f.relative_to(REPO_ROOT)}"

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
    print("=== Running Extreme-Prejudice Adversarial QA on mcp-security-policy-pack ===")
    test_bundled_policies_pass()
    test_adversarial_policy_inputs()
    test_adversarial_mcp_configs()
    test_repo_hygiene_and_live_links()
    print("\nOSS_EXTREME_QA_ALL_PASS: 0 defects across all policies, CLI attacks, hygiene & live links!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
