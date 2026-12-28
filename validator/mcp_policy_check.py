#!/usr/bin/env python3
"""
Independent MCP Runtime Guardrail & Config Validator (OWASP® MCP Top 10 / ASI02 Reference; Zero External Dependencies).

Fail-closed CLI auditor for:
  1. Runtime tool-call guardrail policies (--policy <policy.json>)
  2. MCP server configuration files (--mcp-config <mcp.json>)

Exit codes:
  0 -> PASS (0 findings)
  1 -> FAIL (1+ security findings or invalid/malicious input)
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB DoS ceiling

HIGH_RISK_TOOLS = {
    "shell_exec",
    "bash",
    "exec",
    "run_command",
    "oauth_token_read",
    "read_secrets",
    "send_email",
    "slack_post",
    "sql_write",
    "wire_pay",
}

REQUIRED_TRUE_CONTROLS = (
    "oauth_audience_validation",
    "ban_token_passthrough",
    "schema_hash_pinning",
    "rootless_sandbox_required",
    "trace_secret_redaction",
)

SECRET_PATTERNS = [
    ("OPENAI_OR_API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("BEARER_LITERAL", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]

DANGEROUS_ARG_PATTERNS = [
    re.compile(r"\bsudo\b", re.I),
    re.compile(r"\brm\s+-rf\b", re.I),
    re.compile(r"--no-sandbox\b", re.I),
    re.compile(r"--allow-all\b", re.I),
]

SENSITIVE_MOUNT_EXACT = {"/", "/etc", "/root", "~/.ssh", ".ssh", ".env"}


def _reject_nonstandard_json_const(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token}")


def load_json_safe(path: Path) -> tuple[Any | None, list[str]]:
    if not path.exists() or not path.is_file():
        return None, [f"FILE_NOT_FOUND: {path}"]
    size = path.stat().st_size
    if size == 0:
        return None, [f"EMPTY_FILE: {path}"]
    if size > MAX_FILE_BYTES:
        return None, [f"FILE_TOO_LARGE ({size} bytes > {MAX_FILE_BYTES}): {path}"]
    try:
        raw = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        return None, [f"INVALID_UTF8_BINARY: {path}"]
    try:
        data = json.loads(raw, parse_constant=_reject_nonstandard_json_const)
    except (json.JSONDecodeError, ValueError, RecursionError) as ex:
        return None, [f"INVALID_JSON: {ex}"]
    if not isinstance(data, dict):
        return None, [f"ROOT_NOT_OBJECT: expected JSON object, got {type(data).__name__}"]
    return data, []


def validate_policy_dict(data: dict[str, Any]) -> list[str]:
    findings: list[str] = []

    pv = data.get("policy_version")
    if not isinstance(pv, str) or len(pv.strip()) < 3:
        findings.append("MISSING_OR_INVALID_POLICY_VERSION")

    if data.get("default_action") != "DENY":
        findings.append(f"UNSAFE_DEFAULT_ACTION: must be 'DENY', got {data.get('default_action')!r}")

    if data.get("treat_tool_outputs_as_untrusted") is not True:
        findings.append("MISSING_UNTRUSTED_TOOL_OUTPUT_ISOLATION: treat_tool_outputs_as_untrusted must be true")

    controls = data.get("mcp_controls")
    if not isinstance(controls, dict):
        findings.append("MISSING_MCP_CONTROLS_OBJECT")
    else:
        for req in REQUIRED_TRUE_CONTROLS:
            if controls.get(req) is not True:
                findings.append(f"CONTROL_NOT_ENFORCED: mcp_controls.{req} must be true")

    egress = data.get("egress_allowlist", [])
    if not isinstance(egress, list):
        findings.append("INVALID_EGRESS_ALLOWLIST: must be a list of hostnames")
    else:
        for host in egress:
            if not isinstance(host, str) or not host.strip():
                findings.append(f"INVALID_EGRESS_HOST: {host!r}")
                continue
            h = host.strip()
            if "*" in h or h in ("0.0.0.0", "all", "any"):
                findings.append(f"WILDCARD_OR_OPEN_EGRESS: '{h}' is forbidden")

    tools = data.get("allowed_tools")
    if not isinstance(tools, dict):
        findings.append("MISSING_ALLOWED_TOOLS_OBJECT")
    else:
        for tname, tcfg in tools.items():
            if not isinstance(tname, str) or not tname.strip():
                findings.append("EMPTY_TOOL_NAME")
                continue
            if not isinstance(tcfg, dict):
                findings.append(f"INVALID_TOOL_CONFIG ({tname}): must be object")
                continue
            enf = tcfg.get("enforcement")
            if not isinstance(enf, str) or len(enf.strip()) < 3:
                findings.append(f"MISSING_ENFORCEMENT ({tname})")
            if tcfg.get("log_redaction") is not True:
                findings.append(f"LOG_REDACTION_DISABLED ({tname}): log_redaction must be true")
            cpm = tcfg.get("max_calls_per_minute")
            if isinstance(cpm, bool) or not isinstance(cpm, int) or cpm < 1 or cpm > 120:
                findings.append(f"INVALID_RATE_LIMIT ({tname}): max_calls_per_minute must be int 1..120, got {cpm!r}")
            hitl = tcfg.get("human_approval_required")
            if not isinstance(hitl, bool):
                findings.append(f"INVALID_HITL_FLAG ({tname}): must be boolean")
            elif tname.strip().lower() in HIGH_RISK_TOOLS and hitl is not True:
                findings.append(f"HIGH_RISK_TOOL_WITHOUT_HITL ({tname}): human_approval_required must be true")

    return findings


def validate_mcp_config_dict(data: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    servers = data.get("mcpServers")
    if not isinstance(servers, dict) or not servers:
        return ["MISSING_OR_EMPTY_MCP_SERVERS_OBJECT"]

    for sname, scfg in servers.items():
        if not isinstance(scfg, dict):
            findings.append(f"INVALID_SERVER_ENTRY ({sname}): must be object")
            continue

        # 1. Check remote URL transport safety
        url = scfg.get("url")
        if url is not None:
            if not isinstance(url, str):
                findings.append(f"INVALID_URL_TYPE ({sname})")
            else:
                u_low = url.strip().lower()
                if "0.0.0.0" in u_low:
                    findings.append(f"EXPOSED_ALL_INTERFACES ({sname}): {url}")
                if u_low.startswith("http://") and not (
                    u_low.startswith("http://localhost") or u_low.startswith("http://127.0.0.1")
                ):
                    findings.append(f"INSECURE_REMOTE_HTTP ({sname}): use https:// instead of {url}")

        # 2. Check command & args for dangerous flags or sensitive mounts
        cmd_parts: list[str] = []
        if isinstance(scfg.get("command"), str):
            cmd_parts.append(scfg["command"])
        args = scfg.get("args")
        if isinstance(args, list):
            for a in args:
                if isinstance(a, str):
                    cmd_parts.append(a)
                    norm = a.strip()
                    if norm in SENSITIVE_MOUNT_EXACT or norm.endswith("/.ssh") or norm.endswith("/.env"):
                        findings.append(f"SENSITIVE_PATH_EXPOSURE ({sname}): '{norm}'")
                    if "0.0.0.0" in norm:
                        findings.append(f"EXPOSED_ALL_INTERFACES_ARG ({sname}): '{norm}'")
        joined = " ".join(cmd_parts)
        for rx in DANGEROUS_ARG_PATTERNS:
            if rx.search(joined):
                findings.append(f"DANGEROUS_COMMAND_FLAG ({sname}): matched {rx.pattern}")

        # 3. Scan env & headers for hardcoded secrets
        for section in ("env", "headers"):
            sec_obj = scfg.get(section)
            if isinstance(sec_obj, dict):
                for k, v in sec_obj.items():
                    if not isinstance(v, str):
                        continue
                    for label, srx in SECRET_PATTERNS:
                        if srx.search(v):
                            findings.append(f"HARDCODED_SECRET_{label} ({sname}.{section}.{k})")

    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Independent MCP Runtime Guardrail & Config Validator (OWASP MCP Top 10 / ASI02 Reference)")
    ap.add_argument("--policy", type=Path, help="Path to MCP tool-call guardrail policy JSON")
    ap.add_argument("--mcp-config", type=Path, help="Path to mcp.json server configuration file")
    args = ap.parse_args(argv)

    if not args.policy and not args.mcp_config:
        ap.error("Provide --policy <file.json> and/or --mcp-config <mcp.json>")

    all_findings: list[str] = []
    if args.policy:
        data, errs = load_json_safe(args.policy)
        all_findings.extend(errs)
        if data is not None:
            all_findings.extend(validate_policy_dict(data))

    if args.mcp_config:
        data, errs = load_json_safe(args.mcp_config)
        all_findings.extend(errs)
        if data is not None:
            all_findings.extend(validate_mcp_config_dict(data))

    if all_findings:
        print(f"FAIL ({len(all_findings)} finding(s)):")
        for f in all_findings:
            print(f"  - {f}")
        return 1

    print("PASS: 0 OWASP MCP / ASI02 security findings.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
