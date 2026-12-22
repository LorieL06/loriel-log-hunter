"""Output formats: terminal table, JSON, Markdown incident report, ATT&CK Navigator layer."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Any

from . import __version__
from .engine import ScanResult
from .models import Alert, Severity


def fmt_time(ts: datetime) -> str:
    """All report times are shown in UTC so alerts from different logs line up."""
    return ts.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def attack_url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


def summary(result: ScanResult, alerts: list[Alert]) -> dict[str, Any]:
    by_sev = Counter(str(a.severity) for a in alerts)
    return {
        "files": len(result.stats),
        "events": result.events,
        "rules": len(result.rules),
        "alerts": len(alerts),
        "by_severity": {str(s): by_sev.get(str(s), 0) for s in sorted(Severity, reverse=True)},
        "skipped_lines": sum(s.skipped for s in result.stats),
        "techniques": sorted({a.technique for a in alerts}),
    }


# --------------------------------------------------------------------------- table


def _truncate(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def render_table(result: ScanResult, alerts: list[Alert]) -> str:
    headers = ["SEVERITY", "FIRST SEEN (UTC)", "RULE", "ATT&CK", "ENTITY", "COUNT", "TITLE"]
    rows = [
        [
            str(a.severity).upper(),
            fmt_time(a.first_seen),
            a.rule_id,
            a.technique,
            _truncate(a.entity, 32),
            str(a.count),
            _truncate(a.title, 48),
        ]
        for a in alerts
    ]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)]

    def line(cells: list[str]) -> str:
        return "  ".join(c.ljust(w) for c, w in zip(cells, widths, strict=True)).rstrip()

    out = [line(headers), line(["-" * w for w in widths])]
    out += [line(r) for r in rows]
    if not rows:
        out.append("(no alerts)")
    s = summary(result, alerts)
    sev = ", ".join(f"{k}={v}" for k, v in s["by_severity"].items() if v)
    out.append("")
    out.append(
        f"{s['alerts']} alert(s) [{sev or 'none'}] from {s['events']} events in "
        f"{s['files']} file(s); {s['rules']} rules; {s['skipped_lines']} malformed/oversized line(s) skipped"
    )
    for path in result.undetected:
        out.append(f"warning: could not detect log type of {path} (use --type)")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- json


def render_json(result: ScanResult, alerts: list[Alert]) -> str:
    doc = {
        "tool": "loriel-log-hunter",
        "version": __version__,
        "summary": summary(result, alerts),
        "alerts": [a.to_dict() for a in alerts],
        "inputs": [s.to_dict() for s in result.stats],
        "undetected_files": result.undetected,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


# --------------------------------------------------------------------------- markdown


# Lookalike for "`" (U+02CB). Log lines are attacker controlled; swapping backticks stops
# them from closing a Markdown code span or fence and injecting content into the report.
SAFE_BACKTICK = "\u02cb"


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("`", SAFE_BACKTICK)


def _code_block(lines: list[str]) -> str:
    body = "\n".join(line.replace("`", SAFE_BACKTICK) for line in lines)
    return f"```text\n{body}\n```"


def render_markdown(result: ScanResult, alerts: list[Alert], generated: datetime | None = None) -> str:
    generated = generated or datetime.now(UTC)
    s = summary(result, alerts)
    md: list[str] = []
    md.append("# Incident Report - loriel-log-hunter")
    md.append("")
    md.append(f"_Generated {fmt_time(generated)} by loriel-log-hunter {__version__}. All times UTC._")
    md.append("")

    md.append("## 1. Summary")
    md.append("")
    if alerts:
        worst = max(a.severity for a in alerts)
        span = (
            f"{fmt_time(min(a.first_seen for a in alerts))} -> {fmt_time(max(a.last_seen for a in alerts))}"
        )
        md.append(
            f"**{len(alerts)} alert(s)**, highest severity **{str(worst).upper()}**, activity window {span}."
        )
    else:
        md.append("No alerts were raised.")
    md.append("")
    md.append("| Metric | Value |")
    md.append("|---|---|")
    md.append(f"| Files analysed | {s['files']} |")
    md.append(f"| Events parsed | {s['events']} |")
    md.append(f"| Rules evaluated | {s['rules']} |")
    md.append(f"| Malformed / oversized lines skipped | {s['skipped_lines']} |")
    for sev, n in s["by_severity"].items():
        if n:
            md.append(f"| Alerts: {sev} | {n} |")
    md.append("")

    if alerts:
        md.append("### MITRE ATT&CK techniques observed")
        md.append("")
        md.append("| Technique | Name | Tactic | Alerts |")
        md.append("|---|---|---|---|")
        per_tech: dict[str, list[Alert]] = defaultdict(list)
        for a in alerts:
            per_tech[a.technique].append(a)
        for tech in sorted(per_tech):
            first = per_tech[tech][0]
            md.append(
                f"| [{tech}]({attack_url(tech)}) | {_md_cell(first.technique_name)} | "
                f"{first.tactic} | {len(per_tech[tech])} |"
            )
        md.append("")

    md.append("## 2. Timeline")
    md.append("")
    if alerts:
        md.append("| First seen | Last seen | Severity | Rule | Entity | Events |")
        md.append("|---|---|---|---|---|---|")
        for a in alerts:
            md.append(
                f"| {fmt_time(a.first_seen)} | {fmt_time(a.last_seen)} | {str(a.severity).upper()} | "
                f"{a.rule_id} {_md_cell(a.title)} | `{_md_cell(a.entity)}` | {a.count} |"
            )
    else:
        md.append("_Nothing to show._")
    md.append("")

    md.append("## 3. Alerts")
    md.append("")
    for n, a in enumerate(sorted(alerts, key=lambda x: (-x.severity, x.first_seen)), 1):
        md.append(f"### 3.{n} [{str(a.severity).upper()}] {a.title}")
        md.append("")
        md.append(f"- **Rule:** `{a.rule_id}`")
        md.append(
            f"- **ATT&CK:** [{a.technique}]({attack_url(a.technique)}) {a.technique_name} "
            f"(tactic: {a.tactic})"
        )
        md.append(f"- **Entity:** `{a.entity}`")
        md.append(f"- **Window:** {fmt_time(a.first_seen)} -> {fmt_time(a.last_seen)} ({a.count} event(s))")
        if a.description:
            md.append(f"- **Why it matters:** {a.description}")
        md.append("")
        shown = len(a.evidence)
        note = f" (first {shown - 1} and most recent of {a.count})" if a.count > shown else ""
        md.append(f"Evidence{note}:")
        md.append("")
        md.append(_code_block([f"{e.file}:{e.line_no}: {e.raw}" for e in a.evidence]))
        md.append("")

    md.append("## 4. Recommended actions")
    md.append("")
    seen: set[str] = set()
    actions = []
    for a in sorted(alerts, key=lambda x: -x.severity):
        if a.recommendation and a.recommendation not in seen:
            seen.add(a.recommendation)
            actions.append(f"- **{a.title}** ({a.rule_id}): {a.recommendation}")
    md.extend(actions or ["- No action required based on these logs."])
    md.append("- Preserve the original log files (hash them) before any cleanup, for later forensics.")
    md.append("")

    md.append("## 5. Inputs")
    md.append("")
    md.append("| File | Type | Lines | Events | Ignored | Malformed | Too long |")
    md.append("|---|---|---|---|---|---|---|")
    for st in result.stats:
        md.append(
            f"| `{_md_cell(st.file)}` | {st.log_type} | {st.lines} | {st.events} | "
            f"{st.ignored} | {st.malformed} | {st.too_long} |"
        )
    for path in result.undetected:
        md.append(f"| `{_md_cell(path)}` | unknown (skipped) | - | - | - | - | - |")
    md.append("")
    return "\n".join(md)


# --------------------------------------------------------------------------- navigator

SEVERITY_COLORS = {
    Severity.INFO: "#d9d9d9",
    Severity.LOW: "#ffe766",
    Severity.MEDIUM: "#ffb000",
    Severity.HIGH: "#ff6b35",
    Severity.CRITICAL: "#d62828",
}


def navigator_layer(alerts: list[Alert], name: str = "loriel-log-hunter findings") -> dict[str, Any]:
    """Build an ATT&CK Navigator layer: one entry per (technique, tactic) that was hit.

    Score = number of alerts; colour = worst severity seen for that technique.
    """
    grouped: dict[tuple[str, str], list[Alert]] = defaultdict(list)
    for a in alerts:
        grouped[(a.technique, a.tactic)].append(a)
    techniques = []
    for (tech, tactic), items in sorted(grouped.items()):
        worst = max(a.severity for a in items)
        rules = sorted({a.rule_id for a in items})
        techniques.append(
            {
                "techniqueID": tech,
                "tactic": tactic,
                "score": len(items),
                "color": SEVERITY_COLORS[worst],
                "comment": f"{len(items)} alert(s), worst severity {worst}; rules: {', '.join(rules)}",
                "enabled": True,
                "showSubtechniques": True,
            }
        )
    return {
        "name": name,
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "Techniques detected by loriel-log-hunter. Score = number of alerts.",
        "sorting": 3,
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffe766", "#d62828"],
            "minValue": 0,
            "maxValue": max((t["score"] for t in techniques), default=1),
        },
        "legendItems": [{"label": str(s), "color": c} for s, c in SEVERITY_COLORS.items()],
        "showTacticRowBackground": True,
        "selectTechniquesAcrossTactics": True,
    }


RENDERERS = {"table": render_table, "json": render_json, "md": render_markdown}
