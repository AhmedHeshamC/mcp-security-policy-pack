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
import socket
import sys
import urllib.parse
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB DoS ceiling

ALLOWED_ENFORCEMENTS = frozenset({
    "READ_ONLY",
    "READ_ONLY_PARAM",
    "TENANT_SCOPED_READ",
    "WORKSPACE_ROOT_ONLY",
    "SANDBOX_ROOT_ONLY",
    "DENY_UNLESS_HITL",
    "HITL_EXTERNAL",
    "EGRESS_ALLOWLIST",
    "BROKERED_SCOPED",
    "ISOLATED_CONTEXT",
    "RATE_LIMITED",
})

HIGH_RISK_TOOLS = {
    "shell_exec",
    "shell_tool",
    "bash",
    "bash_tool",
    "shell",
    "exec",
    "exec_command",
    "execute_command",
    "execute_shell",
    "run_command",
    "run_shell",
    "run_bash",
    "terminal_exec",
    "cmd_exec",
    "powershell",
    "pwsh",
    "oauth_token_read",
    "oauth_read",
    "read_oauth_token",
    "read_secrets",
    "secret_read",
    "get_secret",
    "send_email",
    "email_send",
    "slack_post",
    "sql_write",
    "sql_exec",
    "wire_pay",
    "wire_transfer",
}

HIGH_RISK_SHORT_TOKENS = {"sh", "zsh"}

REQUIRED_TRUE_CONTROLS = (
    "oauth_audience_validation",
    "ban_token_passthrough",
    "schema_hash_pinning",
    "rootless_sandbox_required",
    "trace_secret_redaction",
)

SECRET_PATTERNS = [
    ("OPENAI_OR_API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("STRIPE_OR_WEBHOOK_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bwhsec_[A-Za-z0-9]{16,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("ORG_OR_OAT_TOKEN", re.compile(r"\b[a-z]{3,16}_(?:oat|org|pat)_[A-Za-z0-9_-]{12,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("BEARER_LITERAL", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]

DANGEROUS_ARG_PATTERNS = [
    re.compile(r"\bsudo\b", re.I),
    re.compile(
        r"\brm\s+(?:[^\n;&|]*\s)?(?:"
        r"-[a-z]*r[a-z]*f[a-z]*\b|"
        r"-[a-z]*f[a-z]*r[a-z]*\b|"
        r"(?:-[a-z]*r[a-z]*\b|--recursive\b)[^\n;&|]*(?:-[a-z]*f[a-z]*\b|--force\b)|"
        r"(?:-[a-z]*f[a-z]*\b|--force\b)[^\n;&|]*(?:-[a-z]*r[a-z]*\b|--recursive\b)"
        r")",
        re.I,
    ),
    re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:(?:/[\w./-]+/)?env\s+)?(?:/[\w./-]+/)?(?:ba|z|k|da)?sh\b", re.I),
    re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:(?:/[\w./-]+/)?env\s+)?(?:/[\w./-]+/)?(?:python3?|node|perl|ruby)\b", re.I),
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
    "metadata",
    "instance-data",
}

REBINDING_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".nip.io",
    ".sslip.io",
    ".xip.io",
    ".traefik.me",
    ".localtest.me",
    ".lvh.me",
    ".vcap.me",
    ".home.arpa",
)

LOCAL_HTTP_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}

HOST_FLAG_NAMES = {"--host", "-h", "--bind", "--listen", "--addr", "--address", "--ip", "-l"}
HOST_ENV_KEY_RE = re.compile(r"(?:^|_)(?:HOST|HOSTNAME|BIND|LISTEN|ADDR|ADDRESS|INTERFACE|IP|ENDPOINT|URL|URI|ORIGIN)(?:$|_)", re.I)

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
SUBTOKEN_SPLIT_RE = re.compile(r"[\s\"'`();,|&<>]+")


def _reject_nonstandard_json_const(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON key rejected: {k!r}")
        obj[k] = v
    return obj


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
        data = json.loads(
            raw,
            parse_constant=_reject_nonstandard_json_const,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as ex:
        return None, [f"INVALID_JSON: {ex}"]
    if not isinstance(data, dict):
        return None, [f"ROOT_NOT_OBJECT: expected JSON object, got {type(data).__name__}"]
    return data, []


def _parse_ip_any(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    h = raw.strip().lower().strip("[]")
    if not h:
        return None
    if "%" in h:
        h = h.split("%", 1)[0]
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    # Handle integer, hex, octal, and shorthand IPv4 literals (e.g., 0, 0x0, 2130706433, 0177.0.0.1)
    if re.fullmatch(r"[0-9a-fx.]+", h) and not h.startswith(".") and not h.endswith("."):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(h))
        except OSError:
            pass
    return None


def _is_unspecified_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip_obj.is_unspecified:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped.is_unspecified
    return False


CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
HIGH_RISK_SINGLE_TOKENS = HIGH_RISK_SHORT_TOKENS | {"bash", "shell", "exec", "powershell", "pwsh"}


def _is_forbidden_internal_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    target = ip_obj.ipv4_mapped if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None else ip_obj
    if target.is_unspecified or target.is_link_local or target.is_multicast or target.is_reserved:
        return True
    if target.is_private and not target.is_loopback:
        return True
    if isinstance(target, ipaddress.IPv4Address) and target in CGNAT_NET:
        return True
    if not target.is_global and not target.is_loopback:
        return True
    return False


def _validate_egress_host(raw_host: Any) -> str | None:
    if not isinstance(raw_host, str) or not raw_host.strip():
        return f"INVALID_EGRESS_HOST: {raw_host!r}"
    h = raw_host.strip().lower()
    if any(ch in h for ch in ("*", "/", ":", " ", "\t", "\n", "[", "]", "?", "#")):
        return f"WILDCARD_OR_UNSAFE_EGRESS: '{raw_host.strip()}' must be a bare public hostname"
    h_norm = h.rstrip(".")
    if h.endswith("."):
        return f"TRAILING_DOT_EGRESS_FORBIDDEN: '{raw_host.strip()}'"
    if h_norm in RESERVED_EGRESS_HOSTS or any(h_norm.endswith(suf) for suf in REBINDING_SUFFIXES):
        return f"FORBIDDEN_OPEN_OR_LOCAL_EGRESS: '{raw_host.strip()}' is forbidden"
    if _parse_ip_any(h_norm) is not None:
        return f"RAW_IP_EGRESS_FORBIDDEN: '{raw_host.strip()}' (use explicit public domain name)"
    if len(h) > 253 or not PUBLIC_FQDN_RE.match(h):
        return f"INVALID_EGRESS_HOSTNAME: '{raw_host.strip()}' is not a valid public FQDN"
    return None


def _is_high_risk_tool(raw_name: str) -> bool:
    de_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw_name.strip()).lower()
    name = raw_name.strip().lower()
    parts = [p for p in re.split(r"[.:/]+|__+", name) if p]
    for cand in [name, de_camel, *parts]:
        if cand in HIGH_RISK_TOOLS or cand in HIGH_RISK_SHORT_TOKENS:
            return True
        for hr in HIGH_RISK_TOOLS:
            if (
                cand.endswith("_" + hr)
                or cand.startswith(hr + "_")
                or cand.endswith("-" + hr)
                or cand.startswith(hr + "-")
            ):
                return True
    toks = [t for t in re.split(r"[.:/_-]+", de_camel) if t]
    for t in toks:
        if t in HIGH_RISK_SINGLE_TOKENS or t in HIGH_RISK_TOOLS:
            return True
    for i in range(len(toks) - 1):
        if f"{toks[i]}_{toks[i + 1]}" in HIGH_RISK_TOOLS:
            return True
    for i in range(len(toks) - 2):
        if f"{toks[i]}_{toks[i + 1]}_{toks[i + 2]}" in HIGH_RISK_TOOLS:
            return True
    return False


def _check_single_path_candidate(c: str) -> bool:
    p = c.strip().strip('"').strip("'")
    if not p:
        return False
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


def _is_sensitive_path_token(raw_token: str) -> bool:
    tok = raw_token.strip().replace("\\", "/")
    if not tok:
        return False

    # Split compound shell / node -e / python -c strings into individual tokens
    subtokens: list[str] = [tok]
    for part in SUBTOKEN_SPLIT_RE.split(tok):
        if part:
            subtokens.append(part)

    candidates: list[str] = []
    for st in subtokens:
        candidates.append(st)
        if "=" in st:
            candidates.append(st.split("=", 1)[1].strip())
        for seg in st.split(","):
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

    return any(_check_single_path_candidate(c) for c in candidates)


def _is_bind_all_arg(raw_token: str, allow_bare_zero: bool = False) -> bool:
    t = raw_token.strip().lower()
    if not t:
        return False
    fragments: list[str] = [t]
    for part in SUBTOKEN_SPLIT_RE.split(t):
        if part:
            fragments.append(part)
            if "=" in part:
                fragments.append(part.split("=", 1)[1].strip())

    for frag in fragments:
        f = frag.strip().strip('"').strip("'")
        if not f:
            continue
        # Extract host from [ipv6]:port or ipv4:port
        if f.startswith("[") and "]" in f:
            f_host = f[1 : f.index("]")]
        elif f.count(":") == 1 and "." in f:
            f_host = f.split(":", 1)[0]
        elif f.count(":") == 1 and f.split(":", 1)[0] in {"0", "0x0"}:
            f_host = f.split(":", 1)[0]
        else:
            f_host = f
        if not allow_bare_zero and f_host == "0" and "=" not in t:
            continue
        ip_obj = _parse_ip_any(f_host)
        if ip_obj is not None and _is_unspecified_ip(ip_obj):
            return True
    return False


def _scan_secrets(text: str, context: str, findings: list[str]) -> None:
    for label, srx in SECRET_PATTERNS:
        if srx.search(text):
            findings.append(f"HARDCODED_SECRET_{label} ({context})")


def _scan_obj_secrets(obj: Any, context: str, findings: list[str], max_depth: int = 64) -> None:
    stack: list[tuple[Any, str, int]] = [(obj, context, 0)]
    depth_flagged = False
    while stack:
        cur, ctx, depth = stack.pop()
        if depth > max_depth:
            if not depth_flagged:
                findings.append(f"EXCESSIVE_JSON_NESTING ({ctx}): depth > {max_depth}")
                depth_flagged = True
            continue
        if isinstance(cur, str):
            _scan_secrets(cur, ctx, findings)
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str):
                    _scan_secrets(k, f"{ctx}.<key>", findings)
                stack.append((v, f"{ctx}.{k}", depth + 1))
        elif isinstance(cur, list):
            for idx, item in enumerate(cur):
                stack.append((item, f"{ctx}[{idx}]", depth + 1))


def validate_policy_dict(data: dict[str, Any]) -> list[str]:
    findings: list[str] = []

    # Full-object secret scan across profile_name, source, tool names, values, and extensions
    _scan_obj_secrets(data, "policy", findings)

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

    if "blast_radius_score" in data:
        brs = data.get("blast_radius_score")
        if isinstance(brs, bool) or not isinstance(brs, int) or brs < 0 or brs > 100:
            findings.append(f"INVALID_BLAST_RADIUS_SCORE: must be int 0..100, got {brs!r}")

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
            if "blast_radius_score" in tcfg:
                tbrs = tcfg.get("blast_radius_score")
                if isinstance(tbrs, bool) or not isinstance(tbrs, int) or tbrs < 0 or tbrs > 100:
                    findings.append(f"INVALID_BLAST_RADIUS_SCORE ({tname}): must be int 0..100, got {tbrs!r}")
            enf = tcfg.get("enforcement")
            if not isinstance(enf, str) or enf.strip() not in ALLOWED_ENFORCEMENTS:
                findings.append(
                    f"INVALID_OR_UNSAFE_ENFORCEMENT ({tname}): {enf!r} not in strict allowlist {sorted(ALLOWED_ENFORCEMENTS)}"
                )
            if tcfg.get("log_redaction") is not True:
                findings.append(f"LOG_REDACTION_DISABLED ({tname}): log_redaction must be true")
            cpm = tcfg.get("max_calls_per_minute")
            if isinstance(cpm, bool) or not isinstance(cpm, int) or cpm < 1 or cpm > 120:
                findings.append(f"INVALID_RATE_LIMIT ({tname}): max_calls_per_minute must be int 1..120, got {cpm!r}")
            hitl = tcfg.get("human_approval_required")
            if not isinstance(hitl, bool):
                findings.append(f"INVALID_HITL_FLAG ({tname}): must be boolean")
            elif _is_high_risk_tool(tname) and hitl is not True:
                findings.append(f"HIGH_RISK_TOOL_WITHOUT_HITL ({tname}): human_approval_required must be true")

    return findings


def validate_mcp_config_dict(data: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    _scan_obj_secrets(data, "mcpConfig", findings)
    servers = data.get("mcpServers")
    if not isinstance(servers, dict) or not servers:
        return [*findings, "MISSING_OR_EMPTY_MCP_SERVERS_OBJECT"]

    for sname, scfg in servers.items():
        if not isinstance(scfg, dict):
            findings.append(f"INVALID_SERVER_ENTRY ({sname}): must be object")
            continue
        if not scfg or ("url" not in scfg and "command" not in scfg):
            findings.append(f"EMPTY_OR_INCOMPLETE_SERVER ({sname}): must define 'url' or 'command'")

        # 1. Strict URL transport, userinfo, IP/IMDS/RFC1918/CGNAT & DNS-rebinding validation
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
                    host = (parsed.hostname or "").lower().rstrip(".")
                    has_userinfo = parsed.username is not None or parsed.password is not None
                except ValueError:
                    scheme, host, has_userinfo = "", "", False
                if has_userinfo:
                    findings.append(f"URL_USERINFO_CREDENTIALS ({sname}): remove embedded credentials from URL")
                if scheme not in ("https", "http") or not host:
                    findings.append(f"INVALID_OR_UNSUPPORTED_URL ({sname}): {u_clean}")
                else:
                    if host in RESERVED_EGRESS_HOSTS and host != "localhost":
                        findings.append(f"FORBIDDEN_REBINDING_OR_METADATA_URL ({sname}): {u_clean}")
                    elif any(host.endswith(suf) for suf in REBINDING_SUFFIXES):
                        findings.append(f"FORBIDDEN_REBINDING_OR_METADATA_URL ({sname}): {u_clean}")
                    ip_obj = _parse_ip_any(host)
                    if ip_obj is not None:
                        if _is_unspecified_ip(ip_obj):
                            findings.append(f"EXPOSED_ALL_INTERFACES ({sname}): {u_clean}")
                        elif _is_forbidden_internal_ip(ip_obj):
                            findings.append(f"FORBIDDEN_INTERNAL_OR_IMDS_IP ({sname}): {u_clean}")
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
                    if _is_sensitive_path_token(args):
                        findings.append(f"SENSITIVE_PATH_EXPOSURE ({sname}): '{args}'")
                    if _is_bind_all_arg(args):
                        findings.append(f"EXPOSED_ALL_INTERFACES_ARG ({sname}): '{args}'")
                    _scan_secrets(args, f"{sname}.args", findings)
            else:
                prev_arg = ""
                for idx, a in enumerate(args):
                    if not isinstance(a, str):
                        findings.append(f"INVALID_ARG_ELEMENT_TYPE ({sname}.args[{idx}]): must be string")
                        prev_arg = ""
                        continue
                    cmd_parts.append(a)
                    norm = a.strip()
                    if _is_sensitive_path_token(norm):
                        findings.append(f"SENSITIVE_PATH_EXPOSURE ({sname}): '{norm}'")
                    allow_zero = prev_arg.lower() in HOST_FLAG_NAMES or norm.lower().startswith(
                        ("--host=", "--bind=", "--listen=", "--addr=", "--address=", "--ip=")
                    )
                    if _is_bind_all_arg(norm, allow_bare_zero=allow_zero):
                        findings.append(f"EXPOSED_ALL_INTERFACES_ARG ({sname}): '{norm}'")
                    _scan_secrets(norm, f"{sname}.args[{idx}]", findings)
                    prev_arg = norm

        joined = " ".join(cmd_parts)
        for rx in DANGEROUS_ARG_PATTERNS:
            if rx.search(joined):
                findings.append(f"DANGEROUS_COMMAND_FLAG ({sname}): matched {rx.pattern}")

        # 3. Scan env & headers (enforce dict type, scan bind-all host vars, URLs, and all secrets)
        for section in ("env", "headers"):
            if section not in scfg:
                continue
            sec_obj = scfg.get(section)
            if isinstance(sec_obj, dict):
                for k, v in sec_obj.items():
                    if not isinstance(v, str):
                        continue
                    _scan_secrets(v, f"{sname}.{section}.{k}", findings)
                    if section == "env":
                        if isinstance(k, str) and HOST_ENV_KEY_RE.search(k):
                            if _is_bind_all_arg(v, allow_bare_zero=True):
                                findings.append(f"EXPOSED_ALL_INTERFACES_ENV ({sname}.env.{k}): '{v}'")
                        v_strip = v.strip()
                        if v_strip.lower().startswith(("http://", "https://")):
                            try:
                                ep = urllib.parse.urlparse(v_strip)
                                eh = (ep.hostname or "").lower().rstrip(".")
                            except ValueError:
                                eh = ""
                            if eh:
                                if (eh in RESERVED_EGRESS_HOSTS and eh != "localhost") or any(eh.endswith(suf) for suf in REBINDING_SUFFIXES):
                                    findings.append(f"FORBIDDEN_REBINDING_OR_METADATA_ENV_URL ({sname}.env.{k}): '{v_strip}'")
                                eip = _parse_ip_any(eh)
                                if eip is not None:
                                    if _is_unspecified_ip(eip):
                                        findings.append(f"EXPOSED_ALL_INTERFACES_ENV ({sname}.env.{k}): '{v_strip}'")
                                    elif _is_forbidden_internal_ip(eip):
                                        findings.append(f"FORBIDDEN_INTERNAL_OR_IMDS_ENV_URL ({sname}.env.{k}): '{v_strip}'")
            else:
                findings.append(f"INVALID_SECTION_TYPE ({sname}.{section}): must be JSON object")
                _scan_obj_secrets(sec_obj, f"{sname}.{section}", findings)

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
