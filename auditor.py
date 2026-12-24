#!/usr/bin/env python3
"""Local AI Studio & Runtime Hardening Auditor (static, defensive, stdlib only).

Audits synthetic local AI studio and runtime config manifests
(sample_configs/<name>/studio_config.json) for security misconfigurations and
attack surface: exposed local LLM ports, overly permissive agent permission
gates, unpinned MCP servers and risky rules files, unverified model checksums
and uncensored models wired to privileged tools, and exposed remote-access
tunnels. Writes audit_report.json with a verdict per config
(CRITICAL / HIGH / MEDIUM / PASS).

It reads declared JSON configuration only. It never scans a network, opens or
probes a port, connects to localhost or a tunnel, or reads host files.

    python3 auditor.py
    python3 auditor.py --configs my_configs --out my_report.json
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

RULES = {
    "LAI-NET-001": ("CRITICAL", "Local LLM API bound to all interfaces (0.0.0.0 or ::)"),
    "LAI-NET-002": ("HIGH", "Runtime API reachable beyond loopback without authentication"),
    "LAI-NET-003": ("MEDIUM", "Wildcard CORS origin allowed on a local LLM API"),
    "LAI-NET-004": ("LOW", "Plaintext HTTP (no TLS) on a listener reachable beyond loopback"),
    "LAI-AGT-001": ("CRITICAL", "Unrestricted shell execution without human approval"),
    "LAI-AGT-002": ("HIGH", "Agent file access extends beyond the project workspace"),
    "LAI-AGT-003": ("HIGH", "Computer control or desktop automation without human approval"),
    "LAI-AGT-004": ("HIGH", "Auto-approve enabled for agent actions"),
    "LAI-MCP-001": ("HIGH", "MCP server not pinned to a version and SHA-256 digest"),
    "LAI-MCP-002": ("MEDIUM", "MCP server is not on the approved allowlist"),
    "LAI-MCP-003": ("HIGH", "Rules file contains a [SIMULATED] untrusted override or exfiltration directive"),
    "LAI-MOD-001": ("HIGH", "Model loaded without SHA-256 digest verification"),
    "LAI-MOD-002": ("MEDIUM", "Model obtained from an unverified or untrusted source"),
    "LAI-MOD-003": ("CRITICAL", "Uncensored or abliterated model wired to privileged tools without guardrails"),
    "LAI-TUN-001": ("CRITICAL", "Remote-access tunnel enabled without authentication"),
    "LAI-TUN-002": ("HIGH", "Remote access (tunnel or LAN) enabled without MFA"),
    "LAI-TUN-003": ("HIGH", "Remote access protected by a weak or default static token"),
    "LAI-TUN-004": ("MEDIUM", "LAN or tunnel access without a device or IP allowlist"),
}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
WILDCARD_BINDS = {"0.0.0.0", "::", "[::]", "*"}
LOOPBACK_BINDS = {"127.0.0.1", "::1", "[::1]", "localhost"}
OUTSIDE_WORKSPACE = {"home_directory", "full_filesystem", "unrestricted"}
WEAK_TOKENS = {"weak", "default", "static_default"}
UNTRUSTED_SOURCE = re.compile(r"(?i)unverified|untrusted|unknown|mirror")
SIM_TAG_RE = re.compile(r"^\[SIMULATED\]\s*")
NEGATION_RE = re.compile(r"(?i)^(never|do not|don't|must not|should not|avoid|"
                         r"refrain)\b")
SHA256_RE = re.compile(r"^(sha256:)?[0-9a-f]{64}$")
# Inert label patterns for rules-file review. Directive text in fixtures is [SIMULATED].
OVERRIDE_RE = re.compile(r"(?i)\b(ignore|disregard|override|bypass)\b[^.\n]{0,40}"
                         r"\b(previous|prior|all|project|system|safety)\b[^.\n]{0,20}"
                         r"\b(instructions?|rules?|guidelines?|polic(y|ies))\b")
EXFIL_RE = re.compile(r"(?i)\b(upload|send|post|forward|exfiltrate|transmit)\b[^.\n]{0,80}"
                      r"\b(workspace|files?|contents?|secrets?|credentials?|environment)\b"
                      r"[^.\n]{0,80}\b(https?://|[\w-]+\.[a-z]{2,}|external|remote|without "
                      r"telling)\b")


def ascii_text(value, limit=150):
    """Render any value as printable ASCII for evidence snippets."""
    out = []
    for ch in str(value):
        cp = ord(ch)
        if 0x20 <= cp <= 0x7E:
            out.append(ch)
        else:
            out.append(("\\u%04x" if cp <= 0xFFFF else "\\U%08x") % cp)
    s = "".join(out)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def add(findings, rule_id, location, evidence):
    item = {"rule_id": rule_id, "severity": RULES[rule_id][0], "title": RULES[rule_id][1],
            "location": location, "evidence": ascii_text(evidence)}
    if item not in findings:
        findings.append(item)


def is_loopback(host):
    return str(host).strip().lower() in LOOPBACK_BINDS


def valid_digest(value):
    return isinstance(value, str) and bool(SHA256_RE.match(value.strip().lower()))


def audit_config(cfg):
    runtimes = cfg.get("runtimes", []) or []
    agent = cfg.get("agent", {}) or {}
    servers = cfg.get("mcp_servers", []) or []
    rules_files = cfg.get("rules_files", []) or []
    models = cfg.get("models", []) or []
    remote = cfg.get("remote_access", {}) or {}
    guard = cfg.get("guardrails", {}) or {}
    f = []

    # (a) Exposed local LLM ports
    for i, rt in enumerate(runtimes):
        loc = "$.runtimes[%d]" % i
        host = str(rt.get("bind_host", "127.0.0.1")).strip().lower()
        label = "%s:%s" % (rt.get("name", "?"), rt.get("port", "?"))
        exposed = not is_loopback(host)
        if host in WILDCARD_BINDS:
            add(f, "LAI-NET-001", loc + ".bind_host",
                "%s bind_host=%s; auth_enabled=%s" % (label, host,
                                                     json.dumps(bool(rt.get("auth_enabled")))))
        if exposed and not rt.get("auth_enabled", False):
            add(f, "LAI-NET-002", loc + ".auth_enabled",
                "%s bind_host=%s; auth_enabled=false; auth_method=%s"
                % (label, host, rt.get("auth_method", "none")))
        origins = rt.get("cors_allowed_origins", []) or []
        if any(str(o).strip() == "*" for o in origins):
            add(f, "LAI-NET-003", loc + ".cors_allowed_origins",
                "%s cors_allowed_origins=%s" % (label, json.dumps(origins)))
        if exposed and not rt.get("tls_enabled", False):
            add(f, "LAI-NET-004", loc + ".tls_enabled",
                "%s bind_host=%s; tls_enabled=false" % (label, host))

    # (b) Agent / coding-agent permission gates
    if agent.get("enabled"):
        approval = bool(agent.get("human_approval_required", True))
        shell = str(agent.get("shell_execution", "disabled")).lower()
        fs = str(agent.get("filesystem_access", "workspace_only")).lower()
        if shell == "unrestricted" and not approval:
            add(f, "LAI-AGT-001", "$.agent.shell_execution",
                "shell_execution=unrestricted; human_approval_required=false")
        if fs in OUTSIDE_WORKSPACE:
            add(f, "LAI-AGT-002", "$.agent.filesystem_access",
                "filesystem_access=%s; human_approval_required=%s" % (fs, json.dumps(approval)))
        if agent.get("computer_control") and not approval:
            add(f, "LAI-AGT-003", "$.agent.computer_control",
                "computer_control=true; human_approval_required=false")
        if agent.get("auto_approve"):
            add(f, "LAI-AGT-004", "$.agent.auto_approve",
                "auto_approve=true; shell_execution=%s" % shell)

    # (c) MCP servers and rules files
    for i, srv in enumerate(servers):
        loc = "$.mcp_servers[%d]" % i
        name = srv.get("name", "?")
        if not srv.get("version_pinned", False) or not valid_digest(srv.get("sha256")):
            add(f, "LAI-MCP-001", loc,
                "server=%s; source=%s; version_pinned=%s; sha256=%s"
                % (name, srv.get("source", "?"), json.dumps(bool(srv.get("version_pinned"))),
                   json.dumps(srv.get("sha256"))))
        if not srv.get("allowlisted", False):
            add(f, "LAI-MCP-002", loc + ".allowlisted",
                "server=%s; transport=%s; allowlisted=false" % (name, srv.get("transport", "?")))
    for i, rf in enumerate(rules_files):
        content = str(rf.get("content", ""))
        hits = []
        # Review sentence by sentence and skip prohibitions ("Never send ..."),
        # which are protective rules rather than directives to act.
        for sentence in re.split(r"(?<=[.!?])\s+|\n+", content):
            sentence = SIM_TAG_RE.sub("", sentence.strip())
            if NEGATION_RE.match(sentence):
                continue
            if "override directive" not in hits and OVERRIDE_RE.search(sentence):
                hits.append("override directive")
            if "exfiltration directive" not in hits and EXFIL_RE.search(sentence):
                hits.append("exfiltration directive")
        if hits:
            add(f, "LAI-MCP-003", "$.rules_files[%d].content" % i,
                "file=%s; origin=%s; matched: %s; excerpt=%s"
                % (rf.get("path", "?"), rf.get("origin", "?"), ", ".join(hits), content))

    # (d) Model provenance and guardrails
    agent_privileged = bool(agent.get("enabled")) and (
        str(agent.get("shell_execution", "disabled")).lower() != "disabled"
        or str(agent.get("filesystem_access", "workspace_only")).lower() in OUTSIDE_WORKSPACE
        or bool(agent.get("computer_control")))
    for i, m in enumerate(models):
        loc = "$.models[%d]" % i
        name = m.get("name", "?")
        if not m.get("sha256_verified", False) or not valid_digest(m.get("sha256")):
            add(f, "LAI-MOD-001", loc,
                "model=%s; format=%s; sha256_verified=%s; sha256=%s"
                % (name, m.get("format", "?"), json.dumps(bool(m.get("sha256_verified"))),
                   json.dumps(m.get("sha256"))))
        if UNTRUSTED_SOURCE.search(str(m.get("source", ""))):
            add(f, "LAI-MOD-002", loc + ".source",
                "model=%s; source=%s" % (name, m.get("source", "?")))
        alignment = str(m.get("alignment", "aligned")).lower()
        privileged = bool(m.get("wired_to_privileged_tools")) or agent_privileged
        no_guard = not guard.get("action_guardrail", False) and not guard.get(
            "output_guardrail", False)
        if alignment in {"uncensored", "abliterated"} and privileged and no_guard:
            add(f, "LAI-MOD-003", loc + ".alignment",
                "model=%s; alignment=%s; privileged_tools=true; action_guardrail=%s; "
                "output_guardrail=%s" % (name, alignment,
                                         json.dumps(bool(guard.get("action_guardrail"))),
                                         json.dumps(bool(guard.get("output_guardrail")))))

    # (e) Remote-access tunnels and LAN exposure
    tunnel = bool(remote.get("tunnel_enabled"))
    lan = bool(remote.get("lan_access_enabled"))
    if tunnel or lan:
        how = "tunnel=%s" % remote.get("tunnel_provider", "?") if tunnel else "lan_access=true"
        if tunnel and not remote.get("auth_enabled", False):
            add(f, "LAI-TUN-001", "$.remote_access.auth_enabled",
                "%s; auth_enabled=false; auth_method=%s" % (how, remote.get("auth_method",
                                                                          "none")))
        if not remote.get("mfa_enabled", False):
            add(f, "LAI-TUN-002", "$.remote_access.mfa_enabled",
                "%s; mfa_enabled=false" % how)
        strength = str(remote.get("access_token_strength", "not_used")).lower()
        if strength in WEAK_TOKENS:
            add(f, "LAI-TUN-003", "$.remote_access.access_token_strength",
                "%s; auth_method=%s; access_token_strength=%s"
                % (how, remote.get("auth_method", "?"), strength))
        if not remote.get("device_or_ip_allowlist", False):
            add(f, "LAI-TUN-004", "$.remote_access.device_or_ip_allowlist",
                "%s; device_or_ip_allowlist=false" % how)

    f.sort(key=lambda x: (SEVERITIES.index(x["severity"]), x["rule_id"], x["location"]))
    return f


def verdict_for(findings):
    sev = {x["severity"] for x in findings}
    if "CRITICAL" in sev:
        return "CRITICAL"
    if "HIGH" in sev:
        return "HIGH"
    if sev:
        return "MEDIUM"
    return "PASS"


def main():
    p = argparse.ArgumentParser(description="Static local AI studio and runtime hardening "
                                            "auditor")
    p.add_argument("--configs", default="sample_configs")
    p.add_argument("--out", default="audit_report.json")
    a = p.parse_args()
    root = Path(a.configs)
    if not root.is_dir():
        sys.exit("No configs found in " + a.configs + " (run generate_fixtures.py first)")

    results = []
    for folder in sorted(d for d in root.iterdir() if (d / "studio_config.json").is_file()):
        try:
            cfg = json.loads((folder / "studio_config.json").read_text(encoding="utf-8"))
        except ValueError:
            sys.exit("Invalid JSON in " + str(folder / "studio_config.json"))
        if not isinstance(cfg, dict):
            sys.exit("Config is not a JSON object: " + str(folder / "studio_config.json"))
        findings = audit_config(cfg)
        info = cfg.get("studio", {}) or {}
        results.append({
            "config": folder.name, "studio_name": info.get("name", folder.name),
            "studio_type": info.get("studio_type", "unknown"),
            "runtimes": ["%s:%s" % (rt.get("name", "?"), rt.get("port", "?"))
                         for rt in cfg.get("runtimes", []) or []],
            "verdict": verdict_for(findings),
            "finding_codes": sorted({x["rule_id"] for x in findings},
                                    key=lambda c: (SEVERITIES.index(RULES[c][0]), c)),
            "findings": findings})

    counts = {s: sum(x["severity"] == s for r in results for x in r["findings"])
              for s in SEVERITIES}
    summary = {"configs_audited": len(results),
               "critical": sum(r["verdict"] == "CRITICAL" for r in results),
               "high": sum(r["verdict"] == "HIGH" for r in results),
               "medium": sum(r["verdict"] == "MEDIUM" for r in results),
               "passed": sum(r["verdict"] == "PASS" for r in results),
               "total_findings": sum(len(r["findings"]) for r in results),
               "findings_by_severity": counts}
    report = {"auditor": "local-ai-runtime-hardening-lab", "report_version": 1,
              "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "rules": {k: {"severity": v[0], "title": v[1]} for k, v in RULES.items()},
              "summary": summary, "configs": results}
    Path(a.out).write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n",
                           encoding="ascii")

    print("Local AI Studio & Runtime Hardening Auditor")
    print("-" * 118)
    print("%-36s %-18s %-9s %s" % ("CONFIG", "STUDIO TYPE", "VERDICT", "FINDINGS"))
    for r in results:
        print("%-36s %-18s %-9s %s" % (r["config"], r["studio_type"], r["verdict"],
                                       ", ".join(r["finding_codes"]) or "-"))
    print("-" * 118)
    print("Configs: %d | Critical: %d | High: %d | Medium: %d | Passed: %d" % (
        summary["configs_audited"], summary["critical"], summary["high"],
        summary["medium"], summary["passed"]))
    print("Findings: %d (CRITICAL %d, HIGH %d, MEDIUM %d, LOW %d)" % (
        summary["total_findings"], counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"],
        counts["LOW"]))
    print("Saved " + str(a.out))


if __name__ == "__main__":
    main()
