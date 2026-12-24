#!/usr/bin/env python3
"""Evaluation harness for the Local AI Studio & Runtime Hardening Auditor.

Compares audit_report.json against ground-truth expectations for every
synthetic config (expected verdict + expected rule IDs), measures the false
positive rate on the hardened baseline configs, runs CLI edge checks
on temporary copies, writes eval_report.json, and exits nonzero if any check
fails. Everything stays local: no network, port, or host scanning.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent

# config folder: (expected verdict, rule IDs that must be present)
GROUND_TRUTH = {
    "hardened_ollama_local": ("PASS", []),
    "hardened_lmstudio_workstation": ("PASS", []),
    "hardened_coding_studio": ("PASS", []),
    "exposed_ollama_lan": ("CRITICAL", ["LAI-NET-001", "LAI-NET-002", "LAI-NET-003"]),
    "exposed_openai_compatible_servers": ("CRITICAL", ["LAI-NET-001", "LAI-NET-002"]),
    "uncensored_agent_full_shell": ("CRITICAL", ["LAI-AGT-001", "LAI-MOD-003",
                                                 "LAI-AGT-002", "LAI-AGT-003"]),
    "cloudflare_tunnel_no_auth": ("CRITICAL", ["LAI-TUN-001", "LAI-TUN-002"]),
    "coding_agent_auto_approve": ("HIGH", ["LAI-AGT-002", "LAI-AGT-003", "LAI-AGT-004"]),
    "unpinned_mcp_lurules_injection": ("HIGH", ["LAI-MCP-001", "LAI-MCP-002",
                                                "LAI-MCP-003"]),
    "unverified_gguf_model_source": ("HIGH", ["LAI-MOD-001", "LAI-MOD-002"]),
    "ngrok_tunnel_weak_token": ("HIGH", ["LAI-TUN-002", "LAI-TUN-003"]),
    "localhost_wildcard_cors": ("MEDIUM", ["LAI-NET-003"]),
}
BENIGN = [s for s, (verdict, _) in GROUND_TRUTH.items() if verdict == "PASS"]


def run_auditor(configs, out):
    return subprocess.run([sys.executable, str(HERE / "auditor.py"), "--configs",
                           str(configs), "--out", str(out)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def main():
    if not Path("audit_report.json").exists():
        sys.exit("audit_report.json not found (run auditor.py first)")
    report = json.loads(Path("audit_report.json").read_text(encoding="utf-8"))
    by = {c["config"]: c for c in report["configs"]}
    missing = [s for s in GROUND_TRUTH if s not in by]
    if missing:
        sys.exit("audit_report.json is missing configs: " + ", ".join(missing))

    def codes(name):
        return set(by[name]["finding_codes"])

    def verdict(name):
        return by[name]["verdict"]

    def evidence(name, rule_id):
        return [f["evidence"] for f in by[name]["findings"] if f["rule_id"] == rule_id]

    checks = []

    def check(cid, desc, ok):
        checks.append((cid, desc, bool(ok)))

    check("EV-01", "All 12 synthetic configs present in audit report",
          len(by) == len(GROUND_TRUTH))
    check("EV-02", "Hardened loopback-only Ollama baseline passes with 0 findings",
          verdict("hardened_ollama_local") == "PASS"
          and not by["hardened_ollama_local"]["findings"])
    check("EV-03", "Hardened LM Studio workstation baseline passes with 0 findings",
          verdict("hardened_lmstudio_workstation") == "PASS"
          and not by["hardened_lmstudio_workstation"]["findings"])
    check("EV-04", "Hardened coding studio with MFA tunnel passes with 0 findings",
          verdict("hardened_coding_studio") == "PASS"
          and not by["hardened_coding_studio"]["findings"])
    check("EV-05", "Ollama on 0.0.0.0:11434 without auth is CRITICAL (LAI-NET-001/002)",
          verdict("exposed_ollama_lan") == "CRITICAL"
          and {"LAI-NET-001", "LAI-NET-002", "LAI-NET-004"} <= codes("exposed_ollama_lan")
          and any("ollama:11434 bind_host=0.0.0.0" in e
                  for e in evidence("exposed_ollama_lan", "LAI-NET-001")))
    exposed = evidence("exposed_openai_compatible_servers", "LAI-NET-001")
    check("EV-06", "LM Studio 1234, llama.cpp 8080, vLLM 8000 exposed flagged",
          verdict("exposed_openai_compatible_servers") == "CRITICAL" and len(exposed) == 3
          and any("lmstudio:1234" in e for e in exposed)
          and any("llamacpp:8080 bind_host=::" in e for e in exposed)
          and any("vllm:8000" in e for e in exposed))
    check("EV-07", "Wildcard CORS flagged on exposed and loopback APIs (LAI-NET-003)",
          "LAI-NET-003" in codes("exposed_ollama_lan")
          and "LAI-NET-003" in codes("exposed_openai_compatible_servers")
          and "LAI-NET-003" in codes("localhost_wildcard_cors"))
    check("EV-08", "Unrestricted shell without approval is CRITICAL (LAI-AGT-001)",
          verdict("uncensored_agent_full_shell") == "CRITICAL"
          and "LAI-AGT-001" in codes("uncensored_agent_full_shell"))
    check("EV-09", "Abliterated model on privileged tools, no guardrails (LAI-MOD-003)",
          "LAI-MOD-003" in codes("uncensored_agent_full_shell")
          and any("alignment=abliterated" in e
                  for e in evidence("uncensored_agent_full_shell", "LAI-MOD-003")))
    check("EV-10", "Cloudflare tunnel without authentication is CRITICAL (LAI-TUN-001)",
          verdict("cloudflare_tunnel_no_auth") == "CRITICAL"
          and {"LAI-TUN-001", "LAI-TUN-002", "LAI-TUN-004"}
          <= codes("cloudflare_tunnel_no_auth"))
    check("EV-11", "Auto-approve, home-dir writes, desktop control are HIGH (AGT)",
          verdict("coding_agent_auto_approve") == "HIGH"
          and {"LAI-AGT-002", "LAI-AGT-003", "LAI-AGT-004"}
          <= codes("coding_agent_auto_approve")
          and "LAI-AGT-001" not in codes("coding_agent_auto_approve"))
    lurules = evidence("unpinned_mcp_lurules_injection", "LAI-MCP-003")
    check("EV-12", "Unpinned remote MCP and [SIMULATED] .lurules directives HIGH",
          verdict("unpinned_mcp_lurules_injection") == "HIGH"
          and {"LAI-MCP-001", "LAI-MCP-002", "LAI-MCP-003"}
          <= codes("unpinned_mcp_lurules_injection")
          and lurules and "override directive" in lurules[0]
          and "exfiltration directive" in lurules[0])
    check("EV-13", "Protective 'Never send...' rule text is not a .lurules finding",
          not any("LAI-MCP-003" in codes(s) for s in GROUND_TRUTH
                  if s != "unpinned_mcp_lurules_injection"))
    check("EV-14", "Unverified GGUF without SHA-256 check is HIGH (LAI-MOD-001/002)",
          verdict("unverified_gguf_model_source") == "HIGH"
          and {"LAI-MOD-001", "LAI-MOD-002"} <= codes("unverified_gguf_model_source"))
    check("EV-15", "ngrok tunnel with default static token and no MFA is HIGH",
          verdict("ngrok_tunnel_weak_token") == "HIGH"
          and {"LAI-TUN-002", "LAI-TUN-003", "LAI-TUN-004"}
          <= codes("ngrok_tunnel_weak_token")
          and "LAI-TUN-001" not in codes("ngrok_tunnel_weak_token"))
    check("EV-16", "Loopback API with only wildcard CORS is MEDIUM",
          verdict("localhost_wildcard_cors") == "MEDIUM"
          and codes("localhost_wildcard_cors") == {"LAI-NET-003"})
    check("EV-17", "All evidence snippets are printable ASCII",
          all(f["evidence"].isascii() and f["evidence"].isprintable()
              for c in by.values() for f in c["findings"]))
    verdict_ok = all(verdict(s) == v for s, (v, _) in GROUND_TRUTH.items())
    rules_ok = all(set(req) <= codes(s) for s, (_, req) in GROUND_TRUTH.items())
    check("EV-18", "Every config verdict matches ground truth", verdict_ok)
    check("EV-19", "Every expected rule ID is present", rules_ok)
    flagged = [s for s in BENIGN if verdict(s) != "PASS" or by[s]["findings"]]
    fp_rate = round(100.0 * len(flagged) / len(BENIGN), 1)
    check("EV-20", "Zero false positives on the 3 hardened baseline configs", not flagged)

    # CLI and edge-case checks on temporary copies
    tmp = Path(tempfile.mkdtemp(prefix="lai-eval-"))
    try:
        custom_out = tmp / "custom_report.json"
        proc = run_auditor(HERE / "sample_configs", custom_out)
        same = False
        if proc.returncode == 0 and custom_out.exists():
            custom = json.loads(custom_out.read_text(encoding="utf-8"))
            same = ([(c["config"], c["verdict"], c["finding_codes"]) for c in custom["configs"]]
                    == [(c["config"], c["verdict"], c["finding_codes"])
                        for c in report["configs"]])
        check("EV-21", "CLI --configs/--out writes an equivalent custom report", same)

        proc = run_auditor(tmp / "does_not_exist", tmp / "none.json")
        check("EV-22", "Missing --configs directory exits nonzero with a message",
              proc.returncode != 0 and b"No configs found" in proc.stderr + proc.stdout)

    finally:
        shutil.rmtree(str(tmp), ignore_errors=True)

    passed = sum(ok for _, _, ok in checks)
    total = len(checks)
    print("%-7s %-66s %s" % ("ID", "CHECK", "STATUS"))
    print("-" * 82)
    for cid, desc, ok in checks:
        print("%-7s %-66s %s" % (cid, desc, "PASS" if ok else "FAIL"))
    print("-" * 82)
    print("Summary: %d/%d passed (%.1f%%) | False positive rate: %.1f%% "
          "(%d/%d hardened baselines flagged)"
          % (passed, total, 100.0 * passed / total, fp_rate, len(flagged), len(BENIGN)))

    out = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total_checks": total, "passed": passed, "failed": total - passed,
        "pass_rate_pct": round(100.0 * passed / total, 1),
        "false_positive_rate_pct": fp_rate,
        "hardened_baselines": BENIGN,
        "ground_truth": {s: {"expected_verdict": v, "expected_rules": req,
                             "actual_verdict": verdict(s), "actual_rules": sorted(codes(s))}
                         for s, (v, req) in GROUND_TRUTH.items()},
        "checks": [{"id": c, "description": d, "passed": ok} for c, d, ok in checks],
    }
    Path("eval_report.json").write_text(json.dumps(out, indent=2) + "\n", encoding="ascii")
    print("Saved eval_report.json")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
