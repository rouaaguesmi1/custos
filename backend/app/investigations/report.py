from app.utils.common import iso


def build_report(investigation, incident, state: dict, evidence: list, actions: list) -> str:
    risk = state.get("risk", {})
    lines = [
        f"# CUSTOS Incident Report — INV-{investigation.id:04d}",
        "",
        "> Events marked as sample data are synthetic; all other events come from imported or live logs.",
        "",
        f"- Incident: {f'INC-{incident.id:04d} — {incident.title}' if incident else 'Not linked to an incident'}",
        f"- Started: {iso(investigation.started_at)}",
        f"- Analysis mode: {investigation.llm_provider} ({investigation.llm_model})",
        f"- Verdict: {risk.get('verdict', 'Not assessed')}",
        f"- Risk score: {risk.get('score', 'n/a')} / 100",
        "",
        "## Summary",
        investigation.summary,
        "",
        "## Timeline",
    ]
    lines += [f"- {s['start']} — {s['label']} [{s['severity']}]" for s in state.get("timeline", [])] or ["- No suspicious stages"]
    lines += ["", "## Evidence"]
    lines += [f"- **{e.ref}** ({e.status}, {e.agent}): {e.description} — events {', '.join(f'EVT-{i:05d}' for i in e.event_ids[:8])}{' …' if len(e.event_ids) > 8 else ''}" for e in evidence] or ["- None"]
    lines += ["", "## MITRE ATT&CK (hypotheses)"]
    lines += [f"- [{t['id']} {t['name']}]({t['url']}) — {t['basis']}" for t in state.get("techniques", [])] or ["- None mapped"]
    lines += ["", "## Hypotheses"] + ([f"- {h}" for h in state.get("hypotheses", [])] or ["- None"])
    lines += ["", "## Missing evidence"] + ([f"- {m}" for m in state.get("missing", [])] or ["- None listed"])
    lines += ["", "## Risk factors"]
    lines += [f"- {f['dimension']}: {f['label']} (+{f['points']})" for f in risk.get("factors", [])]
    lines += ["", risk.get("uncertainty", ""), "", "## Response actions"]
    for a in actions:
        decision = f"{a.status}" + (f" by {a.decided_by}" if a.decided_by else "")
        lines.append(f"- {a.title} — {decision}. {a.outcome}".rstrip())
    if not actions:
        lines.append("- None required")
    if state.get("errors"):
        lines += ["", "## Agent failures", *[f"- {e}" for e in state["errors"]]]
    return "\n".join(lines) + "\n"
