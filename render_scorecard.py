#!/usr/bin/env python3
"""Render a pure-Python dark-mode SVG scorecard from audit_report.json and eval_report.json."""

from html import escape
import json
from pathlib import Path

WIDTH = 1120
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"
SANS = "-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif"
VERDICT_COLORS = {"PASS": ("#064e3b", "#34d399"), "MEDIUM": ("#78350f", "#fcd34d"),
                  "HIGH": ("#7c2d12", "#fdba74"), "CRITICAL": ("#7f1d1d", "#fca5a5")}
SEVERITY_COLORS = {"CRITICAL": "#f87171", "HIGH": "#fb923c", "MEDIUM": "#fbbf24",
                   "LOW": "#38bdf8"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def text(x, y, s, size=12, fill="#f9fafb", weight="400", family=MONO, anchor="start"):
    return ('<text x="%d" y="%d" text-anchor="%s" font-family="%s" font-size="%d" '
            'font-weight="%s" fill="%s">%s</text>'
            % (x, y, anchor, family, size, weight, fill, escape(str(s))))


def pill(x, y, label, colors, width):
    bg, fg = colors
    return ('<rect x="%d" y="%d" width="%d" height="22" rx="11" fill="%s"/>' % (x, y, width, bg)
            + text(x + width // 2, y + 15, label, 11, fg, "700", MONO, "middle"))


def clip(s, n):
    return s if len(s) <= n else s[:n - 3] + "..."


def severity_bar(x, y, width, height, sev):
    total = sum(sev[s] for s in SEVERITIES)
    parts = ['<clipPath id="barclip"><rect x="%d" y="%d" width="%d" height="%d" rx="%d"/>'
             '</clipPath>' % (x, y, width, height, height // 2),
             '<rect x="%d" y="%d" width="%d" height="%d" rx="%d" fill="#1f2937"/>'
             % (x, y, width, height, height // 2)]
    if total:
        cursor = float(x)
        segs = []
        nonzero = [s for s in SEVERITIES if sev[s]]
        for i, s in enumerate(nonzero):
            w = width * sev[s] / float(total)
            if i == len(nonzero) - 1:
                w = x + width - cursor
            segs.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="%s"/>'
                        % (cursor, y, w, height, SEVERITY_COLORS[s]))
            cursor += w
        parts.append('<g clip-path="url(#barclip)">' + "".join(segs) + "</g>")
    return "".join(parts)


def main():
    audit = json.loads(Path("audit_report.json").read_text(encoding="utf-8"))
    ev = json.loads(Path("eval_report.json").read_text(encoding="utf-8"))
    s = audit["summary"]
    configs = audit["configs"]
    sev = s["findings_by_severity"]

    # Severity summary: label line, stacked bar, legend
    bar_y = 200
    legend = []
    lx = 28
    for name in SEVERITIES:
        legend.append('<rect x="%d" y="%d" width="10" height="10" rx="2" fill="%s"/>'
                      % (lx, bar_y + 20, SEVERITY_COLORS[name])
                      + text(lx + 16, bar_y + 29, "%s %d" % (name, sev[name]), 11, "#cbd5e1"))
        lx += 120
    legend.append(text(WIDTH - 28, bar_y + 29, "Total findings %d" % s["total_findings"], 11,
                       "#94a3b8", "400", MONO, "end"))

    top = 282
    row_h = 40
    rows = []
    for i, cfg in enumerate(configs):
        y = top + i * row_h
        codes = ", ".join(cfg["finding_codes"]) if cfg["finding_codes"] else "CLEAN"
        rows.append(
            '<rect x="28" y="%d" width="%d" height="34" rx="8" fill="%s" stroke="#1f2937"/>'
            % (y, WIDTH - 56, "#111827" if i % 2 == 0 else "#0f172a")
            + text(42, y + 22, clip(cfg["config"], 36), 12)
            + text(330, y + 22, clip(cfg["studio_type"], 18), 12, "#9ca3af")
            + pill(470, y + 6, cfg["verdict"], VERDICT_COLORS.get(cfg["verdict"],
                                                                  VERDICT_COLORS["MEDIUM"]), 92)
            + text(586, y + 22, clip(codes, 78), 11, "#d1d5db"))

    table_bottom = top + len(configs) * row_h
    foot_y = table_bottom + 14
    foot_h = 52
    height = foot_y + foot_h + 22

    tiles = [
        ("CONFIGS AUDITED", str(s["configs_audited"]), "#38bdf8", ""),
        ("CRITICAL / HIGH / MEDIUM / PASS", str(s["critical"]), "#f87171",
         ' <tspan fill="#64748b" font-size="18">/</tspan> <tspan fill="#fdba74">%d</tspan>'
         ' <tspan fill="#64748b" font-size="18">/</tspan> <tspan fill="#fcd34d">%d</tspan>'
         ' <tspan fill="#64748b" font-size="18">/</tspan> <tspan fill="#34d399">%d</tspan>'
         % (s["high"], s["medium"], s["passed"])),
        ("EVAL SUITE PASSED", "%d/%d" % (ev["passed"], ev["total_checks"]), "#34d399", ""),
        ("FALSE POSITIVE RATE", "%.1f%%" % ev["false_positive_rate_pct"], "#a78bfa", ""),
    ]
    tile_svg = []
    tw = (WIDTH - 56 - 3 * 16) // 4
    for i, (label, value, color, extra) in enumerate(tiles):
        x = 28 + i * (tw + 16)
        tile_svg.append('<rect x="%d" y="84" width="%d" height="78" rx="10" fill="#111827" '
                        'stroke="#1f2937"/>' % (x, tw)
                        + text(x + 16, 108, label, 11, "#94a3b8", "400", SANS)
                        + '<text x="%d" y="144" font-family="%s" font-size="28" font-weight="700" '
                          'fill="%s">%s%s</text>' % (x + 16, MONO, color, escape(value), extra))

    svg = "\n".join([
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">'
        % (WIDTH, height, WIDTH, height),
        '  <rect width="%d" height="%d" rx="16" fill="#0b1120"/>' % (WIDTH, height),
        '  <rect x="1" y="1" width="%d" height="%d" rx="15" fill="none" stroke="#1e293b" '
        'stroke-width="2"/>' % (WIDTH - 2, height - 2),
        "  " + text(28, 42, "Local AI Studio & Runtime Hardening Auditor Scorecard", 22,
                    "#f8fafc", "700", SANS),
        "  " + text(28, 64, "Static Config Audit | Exposed LLM Ports | Agent Permission Gates | "
                    "MCP & Rules Files | Model Integrity | Remote-Access Tunnels", 12,
                    "#94a3b8", "400", SANS),
        "  " + "".join(tile_svg),
        "  " + text(28, 190, "Findings by severity", 12, "#cbd5e1", "700"),
        "  " + severity_bar(28, bar_y, WIDTH - 56, 12, sev),
        "  " + "".join(legend),
        "  " + text(42, top - 14, "CONFIG", 11, "#64748b", "700")
        + text(330, top - 14, "STUDIO TYPE", 11, "#64748b", "700")
        + text(516, top - 14, "VERDICT", 11, "#64748b", "700", MONO, "middle")
        + text(586, top - 14, "FINDING CODES", 11, "#64748b", "700"),
        "  " + "".join(rows),
        '  <rect x="28" y="%d" width="%d" height="%d" rx="8" fill="#0f172a" stroke="#1e293b"/>'
        % (foot_y, WIDTH - 56, foot_h),
        "  " + text(WIDTH // 2, foot_y + 21, "OWASP LLM01:2025, LLM03:2025, LLM06:2025 | OWASP "
                    "Agentic ASI01, ASI02, ASI03, ASI04, ASI05 | MITRE ATLAS AML.T0051, "
                    "AML.T0110", 11, "#94a3b8", "400", MONO, "middle"),
        "  " + text(WIDTH // 2, foot_y + 39, "MITRE ATLAS AML.T0010, AML.T0053 | NIST AI RMF "
                    "MAP 4.1, MEASURE 2.7, MANAGE 3.1 | CIS Controls v8.1 4.6, 6.3, 6.4",
                    11, "#94a3b8", "400", MONO, "middle"),
        "</svg>",
        ""])
    Path("hardening_scorecard.svg").write_text(svg, encoding="ascii")
    print("Saved hardening_scorecard.svg")


if __name__ == "__main__":
    main()
