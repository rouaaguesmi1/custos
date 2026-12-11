import re
from datetime import timedelta
from ipaddress import ip_address, ip_network

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Incident, SecurityEvent, ThreatIndicator
from app.utils.audit import record
from app.utils.common import SEVERITIES, severity_for_score

INTERNAL = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128")]
WINDOW = timedelta(minutes=10)
LARGE_TRANSFER = 200_000_000
# Signals from real host logs (Windows Defender, event log, PowerShell): description and score.
HOST_SIGNALS = {
    "malware_detected": ("Antivirus detected malicious software", 85),
    "log_cleared": ("Security or system event log was cleared", 72),
    "suspicious_script": ("Script block flagged as suspicious by Windows", 30),
    "service_installed": ("New service installed", 30),
}
ATTACK_SCRIPT = re.compile(
    r"downloadstring|downloadfile|net\.webclient|invoke-webrequest.*\|\s*iex|iex\s*\(|invoke-expression.*(frombase64|download)"
    r"|frombase64string.*(iex|invoke-expression)|-enc(odedcommand)?\s|mimikatz|invoke-mimikatz|amsiutils|amsiinitfailed"
    r"|sekurlsa|invoke-shellcode|reflection\.assembly\]::load|virtualalloc",
    re.IGNORECASE,
)
COLUMNS = ["id", "timestamp", "source", "category", "event_type", "src_ip", "dst_ip", "username", "host", "process", "domain", "file_hash", "bytes_out", "message"]


def is_external(ip: str | None) -> bool:
    return bool(ip) and not any(ip_address(ip) in network for network in INTERNAL)


def frame(events: list[SecurityEvent]) -> pd.DataFrame:
    data = pd.DataFrame([{c: getattr(e, c) for c in COLUMNS} for e in events], columns=COLUMNS)
    return data.sort_values(["timestamp", "id"]).reset_index(drop=True)


def analyse(events: list[SecurityEvent], indicators: dict[str, ThreatIndicator]) -> dict[int, dict]:
    if not events:
        return {}
    data = frame(events)
    seen_ips: dict[str, set] = {}
    failures: dict[tuple, list] = {}
    compromised: dict[str, pd.Timestamp] = {}
    hot_hosts: dict[str, pd.Timestamp] = {}
    results: dict[int, dict] = {}
    features = []

    for row in data.to_dict("records"):
        row = {k: (None if isinstance(v, float) and np.isnan(v) else v) for k, v in row.items()}
        user, ip, host, at, kind = row["username"], row["src_ip"], row["host"], row["timestamp"], row["event_type"]
        reasons: list[tuple[str, int]] = []
        key = (user, ip)
        recent = [t for t in failures.get(key, []) if at - t <= WINDOW]
        new_ip = bool(user and ip) and ip not in seen_ips.get(user, set()) and is_external(ip)

        if kind == "auth_failure":
            recent.append(at)
            failures[key] = recent
            if len(recent) >= 5:
                reasons.append((f"{len(recent)} authentication failures for {user} from {ip} within 10 minutes", 55 if is_external(ip) else 25))
        elif kind == "auth_success":
            if len(recent) >= 5:
                external = is_external(ip)
                reasons.append((f"Successful login after {len(recent)} recent failures from the same source", 78 if external else 28))
                if external:
                    compromised[user] = at
            elif user in compromised and at - compromised[user] <= timedelta(hours=1) and is_external(ip):
                reasons.append((f"Follow-on logon from the same external source after suspicious authentication", 60))
            if new_ip:
                reasons.append((f"First successful login observed for {user} from external address {ip}", 40))
            if user and ip:
                seen_ips.setdefault(user, set()).add(ip)

        suspicious_context = user in compromised and at - compromised[user] <= timedelta(hours=1)
        if kind == "privilege_escalation":
            reasons.append(("Privilege escalation shortly after suspicious authentication" if suspicious_context else "Privilege escalation outside an approved path", 82 if suspicious_context else 45))
        if kind == "group_member_added" and suspicious_context:
            reasons.append(("Privileged group change shortly after suspicious authentication", 88))
        if kind in HOST_SIGNALS:
            text, score = HOST_SIGNALS[kind]
            if kind == "malware_detected" and "PUA" in (row.get("process") or "") + str(row.get("message") or ""):
                text, score = "Antivirus flagged potentially unwanted software", 50
            if kind == "suspicious_script" and ATTACK_SCRIPT.search(f"{row['process'] or ''} {row['message'] or ''}"):
                text, score = "PowerShell script with attack tooling patterns", 70
            reasons.append((text, score))
            if score >= 60:
                hot_hosts[host] = at
        if kind == "account_created":
            reasons.append(("New local or domain account created" + (" shortly after suspicious authentication" if suspicious_context else ""), 80 if suspicious_context else 40))
        if row["process"] and "-encodedcommand" in row["process"].lower():
            reasons.append(("Encoded PowerShell command line", 66))
            hot_hosts[host] = at
        if row["bytes_out"] >= LARGE_TRANSFER:
            hit = row["dst_ip"] in indicators
            chained = suspicious_context or (host in hot_hosts and at - hot_hosts[host] <= timedelta(hours=1))
            score = 85 if chained else 62 if hit else 30
            reasons.append((f"Outbound transfer of {row['bytes_out'] / 1_000_000:.0f} MB", score))
        for value in (row["src_ip"], row["dst_ip"], row["domain"], row["file_hash"]):
            if value and value in indicators:
                reasons.append((f"Matches local indicator {value}", int(30 + 40 * indicators[value].confidence)))

        results[row["id"]] = {"reasons": reasons}
        features.append([
            at.hour,
            np.log1p(row["bytes_out"]),
            int(kind == "auth_failure"),
            int(new_ip),
            len(recent),
            int(row["category"] == "privilege"),
            int(is_external(ip)),
        ])

    anomaly = np.zeros(len(data))
    if len(data) >= 50:
        matrix = np.array(features, dtype=float)
        model = IsolationForest(n_estimators=120, contamination="auto", random_state=42).fit(matrix)
        anomaly = np.clip((-model.score_samples(matrix) - 0.4) / 0.35, 0, 1)

    for position, event_id in enumerate(data["id"].tolist()):
        entry = results[event_id]
        scores = [s for _, s in entry["reasons"]]
        base = max(scores, default=0)
        score = base
        if scores:
            score = min(98, score + 3 * (len(scores) - 1) + 8 * float(anomaly[position]))
        entry["score"] = round(float(score), 1)
        entry["anomaly"] = round(float(anomaly[position]), 3)
        entry["flagged"] = base >= 35
        entry["severity"] = severity_for_score(score)
        entry["reasons"] = [text for text, _ in entry["reasons"]]
    return results


def _entity(event: SecurityEvent) -> str:
    return event.username or event.host or event.src_ip or "unknown"


def _title(events: list[SecurityEvent]) -> str:
    kinds = {e.event_type for e in events}
    entity = _entity(events[0])
    if "malware_detected" in kinds:
        return f"Malware detected on {events[0].host or entity}"
    if "log_cleared" in kinds:
        return f"Event log cleared on {events[0].host or entity}"
    if "suspicious_script" in kinds:
        return f"Suspicious PowerShell on {events[0].host or entity}"
    if "auth_failure" in kinds and kinds & {"privilege_escalation", "group_member_added"}:
        return f"Credential attack with privilege activity: {entity}"
    if "auth_failure" in kinds:
        return f"Suspicious authentication: {entity}"
    if "file_download" in kinds or any(e.process and "-EncodedCommand" in e.process for e in events):
        return f"Suspicious execution on {events[0].host}"
    if any(e.bytes_out >= LARGE_TRANSFER for e in events):
        return f"Unusual outbound data volume: {entity}"
    if kinds & {"privilege_escalation", "group_member_added"}:
        return f"Unreviewed privilege activity: {entity}"
    if "auth_success" in kinds:
        return f"Sign-in from an unfamiliar address: {entity}"
    if "account_created" in kinds:
        return f"New account created: {entity}"
    if "service_installed" in kinds:
        return f"New service on {events[0].host or entity}"
    return f"Indicator match: {entity}"


def run_detection(db: Session) -> list[Incident]:
    events = list(db.scalars(select(SecurityEvent).order_by(SecurityEvent.timestamp, SecurityEvent.id)))
    indicators = {i.value: i for i in db.scalars(select(ThreatIndicator))}
    results = analyse(events, indicators)
    for event in events:
        outcome = results[event.id]
        event.flagged = outcome["flagged"]
        event.anomaly_score = outcome["anomaly"]
        event.detection_reasons = outcome["reasons"]
        event.severity = outcome["severity"]

    incidents = list(db.scalars(select(Incident)))
    touched: dict[int, Incident] = {}
    created: list[Incident] = []
    for event in events:
        if not event.flagged or event.incident_id:
            continue
        match = next(
            (
                i for i in incidents
                if i.entity == _entity(event)
                and i.status in {"open", "investigating", "awaiting_approval"}
                and i.first_seen - timedelta(hours=1) <= event.timestamp <= i.last_seen + timedelta(hours=1)
            ),
            None,
        )
        if not match:
            match = Incident(title="", severity=event.severity, entity=_entity(event), anchor_event_id=event.id, first_seen=event.timestamp, last_seen=event.timestamp)
            db.add(match)
            db.flush()
            incidents.append(match)
            created.append(match)
        event.incident_id = match.id
        match.first_seen = min(match.first_seen, event.timestamp)
        match.last_seen = max(match.last_seen, event.timestamp)
        touched[match.id] = match

    for incident in touched.values():
        members = [e for e in events if e.incident_id == incident.id]
        worst = max(members, key=lambda e: (SEVERITIES.index(e.severity), results[e.id]["score"]))
        incident.anchor_event_id = worst.id
        incident.severity = worst.severity
        incident.title = _title(members)
    for incident in created:
        record(db, "detection-engine", "incident.created", f"INC-{incident.id:04d}", incident.title)
    db.commit()
    return created
