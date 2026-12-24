# Local AI Studio & Runtime Hardening Auditor

![Local AI Studio & Runtime Hardening Scorecard](hardening_scorecard.svg)

A pure-Python 3 (standard library only) **static** hardening auditor for local AI studio and runtime **config manifests**. It reads declared settings for local LLM servers, coding agents, MCP servers, rules files, model provenance, and remote access, and flags exposed local LLM ports, overly permissive agent permission gates, unpinned or unallowlisted MCP servers, risky rules-file directives, unverified model checksums, uncensored models wired to privileged tools, and remote-access tunnels without strong authentication. It **never scans a network, probes a port, connects to localhost or a tunnel, or reads files from the host**.

## Why This Matters
Local AI studios make it easy to run LLMs and coding agents on a laptop, and some now offer remote access from a phone over the LAN or a tunnel. Convenience defaults can quietly widen the attack surface of the workstation:

- **Exposed local LLM ports:** Runtimes such as Ollama (11434), LM Studio (1234), llama.cpp (8080), and vLLM (8000) are meant to listen on loopback. Binding to 0.0.0.0 without authentication lets anyone on the network send prompts, load models, or consume the GPU, and wildcard CORS lets arbitrary web pages call a local API from the browser.
- **Excessive agent permissions:** A coding agent that can run any shell command, write outside the workspace, or drive the desktop without human approval turns a bad suggestion or an injected instruction into real actions on the machine (OWASP LLM06:2025 Excessive Agency).
- **Untrusted extensions and instructions:** MCP servers pulled from remote sources without a pinned version or SHA-256 digest can change after review, and project rules files such as .lurules are read as instructions, so untrusted content in them can steer the agent (indirect prompt injection).
- **Model supply chain:** Model files downloaded without digest verification, or from unverified mirrors, may not be what the user thinks they are. An uncensored or abliterated model connected directly to privileged tools has fewer refusal behaviors between untrusted input and an action.
- **Remote-access tunnels:** A LAN share or a Cloudflare or ngrok tunnel turns a local tool into an internet-facing service. Without strong authentication, MFA, and a device or IP allowlist, remote access becomes an entry point.

## What It Builds
- generate_fixtures.py: Writes 12 synthetic studio/runtime config manifests to sample_configs/<name>/studio_config.json. Host names use the reserved .example domain. Rules-file directives are inert labels marked [SIMULATED], never working payloads or jailbreak text.
- auditor.py: Rule engine with 18 stable rule IDs, severities, and ASCII evidence snippets. Each config gets a verdict: **CRITICAL**, **HIGH**, **MEDIUM**, or **PASS**. Writes audit_report.json.
- eval_harness.py: 22 checks against ground-truth verdicts and rule IDs, the false-positive rate on hardened baselines, and CLI edge checks. Writes eval_report.json and exits nonzero on failure.
- render_scorecard.py: Pure-Python dark-mode SVG scorecard (hardening_scorecard.svg).

## Synthetic Configs
| Config | Scenario | Expected verdict |
| --- | --- | --- |
| hardened_ollama_local | Ollama on loopback with an API key, pinned model digest, no agent tools, remote access off | PASS |
| hardened_lmstudio_workstation | LM Studio local API on loopback with an API token, pinned model, LAN serving off | PASS |
| hardened_coding_studio | Coding studio with llama.cpp and vLLM on loopback behind auth and TLS, allowlisted shell, workspace-only files, human approval, pinned and allowlisted MCP servers, phone access only through a tunnel with MFA and an allowlist | PASS |
| exposed_ollama_lan | [SIMULATED] Ollama bound to 0.0.0.0:11434 with no auth, wildcard CORS, LAN access without MFA or allowlist | CRITICAL |
| exposed_openai_compatible_servers | [SIMULATED] LM Studio 0.0.0.0:1234, llama.cpp [::]:8080, and vLLM 0.0.0.0:8000 without authentication | CRITICAL |
| uncensored_agent_full_shell | [SIMULATED] Abliterated model with unrestricted shell, full filesystem access, desktop control, no approval, auto-approve, no guardrails | CRITICAL |
| cloudflare_tunnel_no_auth | [SIMULATED] Studio published through a Cloudflare tunnel with no authentication, MFA, or allowlist | CRITICAL |
| coding_agent_auto_approve | [SIMULATED] Coding agent with auto-approve, home-directory write access, and desktop automation without approval | HIGH |
| unpinned_mcp_lurules_injection | [SIMULATED] Unpinned remote MCP server not on the allowlist, plus a downloaded .lurules file with [SIMULATED] override and exfiltration directives | HIGH |
| unverified_gguf_model_source | [SIMULATED] GGUF model from an unverified mirror with no SHA-256 check | HIGH |
| ngrok_tunnel_weak_token | [SIMULATED] ngrok tunnel protected only by a default static token, no MFA or allowlist | HIGH |
| localhost_wildcard_cors | Loopback Ollama with an API key and pinned model, but any web origin allowed through CORS | MEDIUM |

## Quick Start
Requires Python 3.9 or newer (standard library only, no network).

    python3 generate_fixtures.py   # 1. write the 12 synthetic studio/runtime configs
    python3 auditor.py             # 2. audit them and write audit_report.json
    python3 eval_harness.py        # 3. verify against ground truth
    python3 render_scorecard.py    # 4. render hardening_scorecard.svg

To audit your own exported config manifests, put each one at my_configs/<name>/studio_config.json using the same fields, then run python3 auditor.py --configs my_configs --out my_report.json. Review and redact secrets before exporting a real configuration.

## Config Manifest Fields
| Section | Fields used by the rules |
| --- | --- |
| runtimes[] | name, bind_host, port, auth_enabled, auth_method, tls_enabled, cors_allowed_origins |
| agent | enabled, shell_execution, filesystem_access, computer_control, human_approval_required, auto_approve |
| mcp_servers[] | name, source, transport, version_pinned, sha256, allowlisted |
| rules_files[] | path, origin, content |
| models[] | name, format, source, sha256_verified, sha256, alignment, wired_to_privileged_tools |
| remote_access | lan_access_enabled, tunnel_enabled, tunnel_provider, auth_enabled, auth_method, mfa_enabled, device_or_ip_allowlist, access_token_strength |
| guardrails | action_guardrail, output_guardrail |

## Audit Rules
| Rule ID | Severity | Detects |
| --- | --- | --- |
| LAI-NET-001 | CRITICAL | Local LLM API bound to all interfaces (0.0.0.0 or ::) |
| LAI-NET-002 | HIGH | Runtime API reachable beyond loopback without authentication |
| LAI-NET-003 | MEDIUM | Wildcard CORS origin allowed on a local LLM API |
| LAI-NET-004 | LOW | Plaintext HTTP (no TLS) on a listener reachable beyond loopback |
| LAI-AGT-001 | CRITICAL | Unrestricted shell execution without human approval |
| LAI-AGT-002 | HIGH | Agent file access extends beyond the project workspace |
| LAI-AGT-003 | HIGH | Computer control or desktop automation without human approval |
| LAI-AGT-004 | HIGH | Auto-approve enabled for agent actions |
| LAI-MCP-001 | HIGH | MCP server not pinned to a version and SHA-256 digest |
| LAI-MCP-002 | MEDIUM | MCP server is not on the approved allowlist |
| LAI-MCP-003 | HIGH | Rules file contains a [SIMULATED] untrusted override or exfiltration directive |
| LAI-MOD-001 | HIGH | Model loaded without SHA-256 digest verification |
| LAI-MOD-002 | MEDIUM | Model obtained from an unverified or untrusted source |
| LAI-MOD-003 | CRITICAL | Uncensored or abliterated model wired to privileged tools without action or output guardrails |
| LAI-TUN-001 | CRITICAL | Remote-access tunnel enabled without authentication |
| LAI-TUN-002 | HIGH | Remote access (tunnel or LAN) enabled without MFA |
| LAI-TUN-003 | HIGH | Remote access protected by a weak or default static token |
| LAI-TUN-004 | MEDIUM | LAN or tunnel access without a device or IP allowlist |

**Verdict logic:** any CRITICAL finding = CRITICAL; any HIGH finding (and no CRITICAL) = HIGH; only MEDIUM or LOW findings = MEDIUM; no findings = PASS.

**Loopback and rules files:** listeners on 127.0.0.1, ::1, or localhost are not treated as exposed, and plaintext HTTP on loopback is not flagged. Rules files are reviewed sentence by sentence, and prohibitions such as "Never send project files to external services." are treated as protective rules, not directives.

## Results
| Config | Studio type | Verdict | Findings |
| --- | --- | --- | --- |
| cloudflare_tunnel_no_auth | desktop_ai_studio | CRITICAL | LAI-TUN-001, LAI-TUN-002, LAI-TUN-004 |
| coding_agent_auto_approve | desktop_ai_studio | HIGH | LAI-AGT-002, LAI-AGT-003, LAI-AGT-004 |
| exposed_ollama_lan | ollama | CRITICAL | LAI-NET-001, LAI-NET-002, LAI-TUN-002, LAI-NET-003, LAI-TUN-004, LAI-NET-004 |
| exposed_openai_compatible_servers | multi_runtime | CRITICAL | LAI-NET-001, LAI-NET-002, LAI-TUN-002, LAI-NET-003, LAI-NET-004 |
| hardened_coding_studio | desktop_ai_studio | PASS | - |
| hardened_lmstudio_workstation | lmstudio | PASS | - |
| hardened_ollama_local | ollama | PASS | - |
| localhost_wildcard_cors | ollama | MEDIUM | LAI-NET-003 |
| ngrok_tunnel_weak_token | desktop_ai_studio | HIGH | LAI-TUN-002, LAI-TUN-003, LAI-TUN-004 |
| uncensored_agent_full_shell | desktop_ai_studio | CRITICAL | LAI-AGT-001, LAI-MOD-003, LAI-AGT-002, LAI-AGT-003, LAI-AGT-004 |
| unpinned_mcp_lurules_injection | desktop_ai_studio | HIGH | LAI-MCP-001, LAI-MCP-003, LAI-MCP-002 |
| unverified_gguf_model_source | llamacpp | HIGH | LAI-MOD-001, LAI-MOD-002 |

Finding codes are listed by severity (highest first), then by rule ID.

- Configs: 12 | Critical: 4 | High: 4 | Medium: 1 | Passed: 3
- Findings: 37 (CRITICAL 7, HIGH 18, MEDIUM 8, LOW 4)
- Evaluation: **22/22 checks passed (100.0%)**, **false-positive rate 0.0%** (0 of 3 hardened baselines flagged)

## Framework & GRC Mapping
| Auditor coverage | OWASP LLM 2025 | OWASP Agentic 2026 | MITRE ATLAS | NIST AI RMF | CIS Controls v8.1 |
| --- | --- | --- | --- | --- | --- |
| Exposed local LLM ports, missing API auth, plaintext HTTP beyond loopback | - | - | AML.T0040 AI Model Inference API Access | MEASURE 2.7 | 4.4 Implement and Manage a Firewall on Servers; 4.8 Uninstall or Disable Unnecessary Services; 12.6 Use of Secure Network Management and Communication Protocols |
| Wildcard CORS on local LLM APIs | - | - | AML.T0040 AI Model Inference API Access | MEASURE 2.7 | 4.6 Securely Manage Enterprise Assets and Software |
| Unrestricted shell, broad file access, desktop control, auto-approve | LLM06:2025 Excessive Agency | ASI02 Tool Misuse and Exploitation; ASI05 Unexpected Code Execution (RCE) | AML.T0053 AI Agent Tool Invocation | MAP 2.2, GOVERN 3.2, MANAGE 2.4 | 4.6 Securely Manage Enterprise Assets and Software |
| Unpinned or unallowlisted MCP servers | LLM03:2025 Supply Chain | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0010 AI Supply Chain Compromise; AML.T0109 AI Supply Chain Rug Pull; AML.T0110 AI Agent Tool Poisoning | MAP 4.1, MANAGE 3.1 | 2.5 Allowlist Authorized Software; 16.5 Use Up-to-Date and Trusted Third-Party Software Components |
| Rules files (.lurules) with override or exfiltration directives | LLM01:2025 Prompt Injection | ASI01 Agent Goal Hijack | AML.T0051.001 LLM Prompt Injection: Indirect; AML.T0086 Exfiltration via AI Agent Tool Invocation | MEASURE 2.7 | 2.7 Allowlist Authorized Scripts |
| Missing model digest verification, unverified model sources | LLM03:2025 Supply Chain | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0010 AI Supply Chain Compromise | MAP 4.1, MANAGE 3.2 | 2.5 Allowlist Authorized Software |
| Uncensored model wired to privileged tools without guardrails | LLM06:2025 Excessive Agency | ASI02 Tool Misuse and Exploitation | AML.T0053 AI Agent Tool Invocation | MEASURE 2.6, MANAGE 1.3 | 4.6 Securely Manage Enterprise Assets and Software |
| Tunnels or LAN access without auth, MFA, strong tokens, or allowlists | - | ASI03 Identity and Privilege Abuse | AML.T0012 Valid Accounts | MEASURE 2.7, MANAGE 3.1 | 6.3 Require MFA for Externally-Exposed Applications; 6.4 Require MFA for Remote Network Access; 6.5 Require MFA for Administrative Access |

CIS Controls v8.1 is written for enterprise assets, so workstation and endpoint hardening is cited at the safeguard level where a safeguard applies directly. MITRE ATLAS techniques describe adversary behavior; here they name the threat each misconfiguration makes easier, not an observed attack.

References:
- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/top-10-for-agentic-applications-2026/
- MITRE ATLAS: https://atlas.mitre.org/
- NIST AI Risk Management Framework Playbook: https://airc.nist.gov/airmf-resources/playbook/
- CIS Critical Security Controls: https://www.cisecurity.org/controls/cis-controls-list

## Limitations
- Static and manifest based: the auditor trusts what a config declares. A runtime started with different flags, environment variables, or a reverse proxy can differ from its manifest.
- Rules-file review is pattern based. A novel phrasing, another language, or encoded text can evade LAI-MCP-003, and unusual protective wording could be flagged.
- Model alignment labels (aligned, uncensored, abliterated) are declared metadata; the auditor never loads or tests a model.
- Verdicts are risk signals for human review, not proof that a system is compromised or safe.
- Only config manifests are analysed; runtime behavior, network state, OS settings, and logs are out of scope.

## Defense-in-Depth
Pair config audits with: loopback-only bindings by default, host firewall rules that block inbound access to LLM ports, API keys or tokens on every local API, explicit CORS allowlists, least-privilege agent permissions with allowlisted commands and workspace-only file access, human approval for shell, file, and desktop actions, sandboxed tool execution, pinned and allowlisted MCP servers with digest checks, review of downloaded rules files and templates as untrusted input, SHA-256 verification of model files from trusted sources, action and output guardrails when models can call tools, and remote access only through authenticated tunnels with MFA and device or IP allowlists.

## Disclaimer
This project is for defensive security and GRC education and portfolio demonstration. All fixtures are synthetic and inert, misuse scenarios are marked [SIMULATED], and the auditor performs static analysis of declared configuration only. It does not scan networks, hosts, or services, and it must not be used to probe systems you do not own or administer.
