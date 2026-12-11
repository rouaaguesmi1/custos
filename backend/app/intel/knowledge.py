from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.generator import BAD_DOMAIN, BAD_HASH, EXFIL_IP, PERSONAS
from app.models import ThreatIndicator
from app.utils.common import utcnow

TECHNIQUES = {
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Password Guessing", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1071.004": ("Application Layer Protocol: DNS", "Command and Control"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1204": ("User Execution", "Execution"),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
    "T1543.003": ("Create or Modify System Process: Windows Service", "Persistence"),
    "T1136": ("Create Account", "Persistence"),
}
DEMO_SOURCE = "CUSTOS demo feed (locally seeded, fictional)"


def technique_url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def seed_indicators(db: Session) -> None:
    if db.scalar(select(ThreatIndicator).limit(1)):
        return
    stamp = utcnow() - timedelta(days=12)

    def add(kind, value, name, description, confidence, techniques, related=(), source=DEMO_SOURCE, reference="data/demo-intel.md", demo=True):
        db.add(ThreatIndicator(type=kind, value=value, name=name, description=description, confidence=confidence, techniques=list(techniques), related=list(related), source=source, reference=reference, demo=demo, first_seen=stamp, updated_at=stamp))

    for index, (_, ip, _) in enumerate(PERSONAS[:5]):
        add("ip", ip, f"Demo credential-guessing source {index + 1}", "Fictional address in a documentation range, seeded as a password-guessing source.", 0.7, ["T1110.001", "T1078"], [EXFIL_IP])
    add("ip", EXFIL_IP, "Demo collection server", "Fictional destination used for the bulk-transfer scenario.", 0.75, ["T1048"], [BAD_DOMAIN])
    add("domain", BAD_DOMAIN, "Demo payload delivery domain", "Reserved .example domain seeded as a payload host.", 0.8, ["T1105", "T1071.004"], [BAD_HASH])
    add("hash", BAD_HASH, "Demo dropper hash", "SHA-256 of a harmless demo string.", 0.85, ["T1105", "T1059.001"], [BAD_DOMAIN])
    for technique_id, (name, tactic) in TECHNIQUES.items():
        add("technique", technique_id, name, f"MITRE ATT&CK technique ({tactic}).", 1.0, [technique_id], source="MITRE ATT&CK", reference=technique_url(technique_id), demo=False)
    db.commit()


def map_techniques(events: list[dict]) -> list[dict]:
    found: dict[str, dict] = {}

    def add(technique_id, event, basis):
        name, tactic = TECHNIQUES[technique_id]
        entry = found.setdefault(technique_id, {"id": technique_id, "name": name, "tactic": tactic, "url": technique_url(technique_id), "status": "hypothesis", "basis": basis, "event_ids": []})
        entry["event_ids"].append(event["id"])

    failures = [e for e in events if e["event_type"] == "auth_failure" and e["flagged"]]
    for event in failures:
        add("T1110.001", event, "Repeated password failures from one source")
    for event in events:
        if not event["flagged"]:
            continue
        if event["event_type"] == "auth_success":
            add("T1078", event, "Successful use of an account in a suspicious context")
        if event["event_type"] == "privilege_escalation":
            add("T1548", event, "Elevation event observed")
        if event["event_type"] == "group_member_added":
            add("T1098", event, "Group membership of an account was changed")
        if event["process"] and "-encodedcommand" in event["process"].lower():
            add("T1059.001", event, "Encoded PowerShell execution")
        if event["event_type"] == "file_download":
            add("T1105", event, "Binary written after contacting a remote host")
        if event["event_type"] == "dns_query" and event["domain"]:
            add("T1071.004", event, "Lookup of a listed domain")
        if event["event_type"] == "malware_detected":
            add("T1204", event, "Antivirus detection; how the file arrived is not established")
        if event["event_type"] == "log_cleared":
            add("T1070.001", event, "Event log cleared")
        if event["event_type"] == "suspicious_script":
            add("T1059.001", event, "PowerShell script block flagged by Windows")
        if event["event_type"] == "service_installed":
            add("T1543.003", event, "New Windows service installed")
        if event["event_type"] == "account_created":
            add("T1136", event, "New account created")
        if event["bytes_out"] >= 200_000_000:
            add("T1048", event, "Large outbound transfer; content and protocol not verified")
    return list(found.values())
