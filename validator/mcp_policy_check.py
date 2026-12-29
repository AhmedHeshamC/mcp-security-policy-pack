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
import ipaddress
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB DoS ceiling

HIGH_RISK_TOOLS = {
    "shell_exec",
    "bash",
    "exec",
    "run_command",
    "oauth_token_read",
    "oauth_read",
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
    re.compile(r"--privileged\b", re.I),
]

PUBLIC_FQDN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

RESERVED_EGRESS_HOSTS = {
    "all",
    "any",
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "instance-data",
}

LOCAL_HTTP_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}

SENSITIVE_PATH_PREFIXES = (
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/var/run/docker.sock",
    "~/.ssh",
    "~/.aws",
    "~/.kube",
)

ENV_FILE_RE = re.compile(r"(?:^|/)\.env(?:\.[A-Za-z0-9_-]+)?$", re.I)
SSH_PATH_RE = re.compile(r"(?:^|/)\.ssh(?:/|$)|(?:^|/)id_(?:rsa|ed25519|ecdsa)(?:\.pub)?$", re.I)
BIND_ALL_HOST_RE = re.compile(
    r"(?:^|[=:])(?:0\.0\.0\.0|\[::\]|::|0:0:0:0:0:0:0:0)(?:$|[/:])"
)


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


def _validate_egress_host(raw_host: Any) -> str | None:
    if not isinstance(raw_host, str) or not raw_host.strip():
        return f"INVALID_EGRESS_HOST: {raw_host!r}"
    h = raw_host.strip().lower()
    if any(ch in h for ch in ("*", "/", ":", " ", "\t", "\n", "[", "]", "?", "#")):
        return f"WILDCARD_OR_UNSAFE_EGRESS: '{raw_host.strip()}' must be a bare public hostname"
    if h in RESERVED_EGRESS_HOSTS or h.endswith(".localhost") or h.endswith(".local"):
        return f"FORBIDDEN_OPEN_OR_LOCAL_EGRESS: '{raw_host.strip()}' is forbidden"
    # Reject raw IPv4 / IPv6 literals (incl. 0.0.0.0, 127.0.0.1, 169.254.169.254, ::)
    try:
        ipaddress.ip_address(h)
        return f"RAW_IP_EGRESS_FORBIDDEN: '{raw_host.strip()}' (use explicit public domain name)"
    except ValueError:
        pass
    if len(h) > 253 or not PUBLIC_FQDN_RE.match(h):
        return f"INVALID_EGRESS_HOSTNAME: '{raw_host.strip()}' is not a valid public FQDN"
    return None


def _is_sensitive_path_token(raw_token: str) -> bool:
    tok = raw_token.strip().replace("\\", "/")
    if not tok:
        return False

    # Inspect candidate path segments (handles --flag=/etc/passwd, -v /:/host, source=/etc,target=/mnt)
    candidates: list[str] = [tok]
    if "=" in tok:
        candidates.append(tok.split("=", 1)[1].strip())
    for seg in tok.split(","):
        if "=" in seg:
            candidates.append(seg.split("=", 1)[1].strip())
        elif seg.strip():
            candidates.append(seg.strip())

    # Docker/container bind-mount syntax: <host_path>:<container_path>[:ro|rw]
    for c in list(candidates):
        if ":" in c and not c.lower().startswith(("http://", "https://")):
            left, right = c.split(":", 1)
            if left:
                candidates.append(left.strip())
            if right:
                candidates.append(right.split(":", 1)[0].strip())

    for c in candidates:
        p = c.strip().strip('"').strip("'")
        if not p:
            continue
        # Collapse duplicate slashes while preserving leading /
        while "//" in p:
            p = p.replace("//", "/")
        p_no_trail = p.rstrip("/") or "/"
        p_low = p_no_trail.lower()

        if p_no_trail == "/":
            return True
        for pref in SENSITIVE_PATH_PREFIXES:
            if p_low == pref or p_low.startswith(pref + "/"):
                return True
        if SSH_PATH_RE.search(p_low):
            return True
        if ENV_FILE_RE.search(p_low):
            return True
    return False


def _is_bind_all_arg(raw_token: str) -> bool:
    t = raw_token.strip().lower()
    if not t:
        return False
    if t in {"0.0.0.0", "::", "[::]", "::0", "0:0:0:0:0:0:0:0"}:
        return True
    if "0.0.0.0" in t or "[::]" in t:
        return True
    if BIND_ALL_HOST_RE.search(t):
        return True
    return False


def _scan_secrets(text: str, context: str, findings: list[str]) -> None:
    for label, srx in SECRET_PATTERNS:
        if srx.search(text):
            findings.append(f"HARDCODED_SECRET_{label} ({context})")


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
            err = _validate_egress_host(host)
            if err:
                findings.append(err)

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
        if not scfg or ("url" not in scfg and "command" not in scfg):
            findings.append(f"EMPTY_OR_INCOMPLETE_SERVER ({sname}): must define 'url' or 'command'")

        # 1. Strict URL transport & hostname validation via urllib.parse.urlparse
        url = scfg.get("url")
        if url is not None:
            if not isinstance(url, str) or not url.strip():
                findings.append(f"INVALID_URL_TYPE ({sname})")
            else:
                u_clean = url.strip()
                _scan_secrets(u_clean, f"{sname}.url", findings)
                try:
                    parsed = urllib.parse.urlparse(u_clean)
                    scheme = (parsed.scheme or "").lower()
                    host = (parsed.hostname or "").lower()
                except ValueError:
                    scheme, host = "", ""
                if scheme not in ("https", "http") or not host:
                    findings.append(f"INVALID_OR_UNSUPPORTED_URL ({sname}): {u_clean}")
                else:
                    is_unspec = False
                    try:
                        ip_obj = ipaddress.ip_address(host)
                        is_unspec = ip_obj.is_unspecified
                    except ValueError:
                        is_unspec = host in {"0.0.0.0", "::", "0:0:0:0:0:0:0:0"}
                    if is_unspec:
                        findings.append(f"EXPOSED_ALL_INTERFACES ({sname}): {u_clean}")
                    if scheme == "http" and host not in LOCAL_HTTP_LOOPBACK_HOSTS:
                        findings.append(f"INSECURE_REMOTE_HTTP ({sname}): use https:// instead of {u_clean}")

        # 2. Strict command & args validation (type safety, dangerous flags, sensitive mounts, IPv6/IPv4 bind-all, secrets)
        cmd_parts: list[str] = []
        if "command" in scfg:
            cmd = scfg.get("command")
            if not isinstance(cmd, str) or not cmd.strip():
                findings.append(f"INVALID_COMMAND_TYPE ({sname}): command must be non-empty string")
            else:
                cmd_parts.append(cmd)
                _scan_secrets(cmd, f"{sname}.command", findings)

        if "args" in scfg:
            args = scfg.get("args")
            if not isinstance(args, list):
                findings.append(f"INVALID_ARGS_TYPE ({sname}): args must be a list of strings")
                if isinstance(args, str):
                    cmd_parts.append(args)
                    _scan_secrets(args, f"{sname}.args", findings)
            else:
                for idx, a in enumerate(args):
                    if not isinstance(a, str):
                        findings.append(f"INVALID_ARG_ELEMENT_TYPE ({sname}.args[{idx}]): must be string")
                        continue
                    cmd_parts.append(a)
                    norm = a.strip()
                    if _is_sensitive_path_token(norm):
                        findings.append(f"SENSITIVE_PATH_EXPOSURE ({sname}): '{norm}'")
                    if _is_bind_all_arg(norm):
                        findings.append(f"EXPOSED_ALL_INTERFACES_ARG ({sname}): '{norm}'")
                    _scan_secrets(norm, f"{sname}.args[{idx}]", findings)

        joined = " ".join(cmd_parts)
        for rx in DANGEROUS_ARG_PATTERNS:
            if rx.search(joined):
                findings.append(f"DANGEROUS_COMMAND_FLAG ({sname}): matched {rx.pattern}")

        # 3. Scan env & headers (enforce dict type and scan even malformed lists for hardcoded secrets)
        for section in ("env", "headers"):
            if section not in scfg:
                continue
            sec_obj = scfg.get(section)
            if isinstance(sec_obj, dict):
                for k, v in sec_obj.items():
                    if not isinstance(v, str):
                        continue
                    _scan_secrets(v, f"{sname}.{section}.{k}", findings)
            else:
                findings.append(f"INVALID_SECTION_TYPE ({sname}.{section}): must be JSON object")
                if isinstance(sec_obj, list):
                    for idx, item in enumerate(sec_obj):
                        if isinstance(item, str):
                            _scan_secrets(item, f"{sname}.{section}[{idx}]", findings)
                elif isinstance(sec_obj, str):
                    _scan_secrets(sec_obj, f"{sname}.{section}", findings)

    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Independent MCP Runtime Guardrail & Config Validator (OWASP MCP Top 10 / ASI02 Reference)"
    )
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
