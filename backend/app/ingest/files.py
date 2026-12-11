"""Parse dropped log files into CUSTOS events.

Supported: Windows .evtx exports, Linux auth/secure logs (sshd, sudo, useradd, usermod),
CSV with a header row, and JSON / JSON Lines. Column names are matched loosely (see ALIASES).
"""

import csv
import io
import json
import re
from datetime import datetime, timezone
from ipaddress import ip_address

from pydantic import ValidationError

from app.ingest import windows
from app.schemas import EventIn

ALIASES = {
    "timestamp": ["timestamp", "time", "@timestamp", "date", "datetime", "timecreated", "eventtime", "ts"],
    "event_type": ["event_type", "eventtype", "type", "action", "event", "eventname"],
    "username": ["username", "user", "user_name", "account", "targetusername", "src_user"],
    "host": ["host", "hostname", "computer", "device", "workstation", "machine"],
    "src_ip": ["src_ip", "source_ip", "srcip", "ipaddress", "client_ip", "src", "remote_ip", "ip"],
    "dst_ip": ["dst_ip", "dest_ip", "destination_ip", "dstip", "dst"],
    "process": ["process", "command", "commandline", "command_line", "image", "process_name"],
    "domain": ["domain", "query", "hostname_queried", "url"],
    "file_hash": ["file_hash", "hash", "sha256", "md5"],
    "bytes_out": ["bytes_out", "bytes", "bytes_sent", "sent_bytes", "out_bytes"],
    "message": ["message", "msg", "description", "details", "summary"],
    "event_id": ["eventid", "event_id", "id"],
}
# Free-text event names mapped to the types the detection rules understand.
TYPE_WORDS = [
    (re.compile(r"fail|invalid|denied|bad password|4625", re.I), "auth_failure", "authentication"),
    (re.compile(r"success|accepted|logon|login|sign.?in|4624", re.I), "auth_success", "authentication"),
    (re.compile(r"group|4728|4732|4756", re.I), "group_member_added", "privilege"),
    (re.compile(r"sudo|privilege|elevat|runas", re.I), "privilege_escalation", "privilege"),
    (re.compile(r"malware|virus|threat|defender", re.I), "malware_detected", "process"),
    (re.compile(r"process|exec|4688", re.I), "process_start", "process"),
    (re.compile(r"dns|query", re.I), "dns_query", "dns"),
    (re.compile(r"connect|network|flow|traffic|firewall", re.I), "connection_allowed", "network"),
]
CATEGORY_SOURCE = {"authentication": "auth", "privilege": "auth", "process": "endpoint", "network": "firewall", "dns": "dns", "data": "cloud"}
KNOWN_CATEGORY = {"auth_failure": "authentication", "auth_success": "authentication", "privilege_escalation": "privilege",
                  "group_member_added": "privilege", "account_created": "privilege", "log_cleared": "privilege",
                  "process_start": "process", "suspicious_script": "process", "service_installed": "process",
                  "malware_detected": "process", "connection_allowed": "network", "dns_query": "dns", "file_access": "data"}

SYSLOG = re.compile(r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?)\s+(?P<host>\S+)\s+(?P<prog>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
SSH_FAIL = re.compile(r"Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SSH_OK = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SUDO = re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")
GROUP_ADD = re.compile(r"(?:add '?(?P<user1>[\w.-]+)'? to (?:shadow )?group '?(?P<group1>[\w.-]+)'?|usermod.*-a?G\s*(?P<group2>\S+)\s+(?P<user2>\S+))")
USER_ADD = re.compile(r"new user: name=(?P<user>[\w.-]+)")


class ParseResult:
    def __init__(self, fmt: str):
        self.format = fmt
        self.events: list[dict] = []
        self.skipped = 0
        self.errors: list[str] = []

    def add(self, row: dict) -> None:
        try:
            event = EventIn(**{k: v for k, v in row.items() if k in EventIn.model_fields}).model_dump()
        except (ValidationError, TypeError, ValueError) as error:
            self.skipped += 1
            if len(self.errors) < 5:
                self.errors.append(str(error).splitlines()[0][:200])
            return
        event["timestamp"] = event["timestamp"] or datetime.now(timezone.utc).replace(tzinfo=None)
        event["simulated"] = False
        event["label_malicious"] = None
        self.events.append(event)


def _clean_ip(value) -> str | None:
    if not value:
        return None
    try:
        return str(ip_address(str(value).strip().strip("[]").removeprefix("::ffff:")))
    except ValueError:
        return None


def _time(value) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) or str(value).isdigit():
        number = float(value)
        return datetime.fromtimestamp(number / 1000 if number > 1e11 else number, timezone.utc).replace(tzinfo=None)
    text = str(value).strip().replace("Z", "+00:00")
    for parse in (datetime.fromisoformat, lambda t: datetime.strptime(t, "%d/%m/%Y %H:%M:%S"), lambda t: datetime.strptime(t, "%m/%d/%Y %I:%M:%S %p")):
        try:
            at = parse(text)
            return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at
        except ValueError:
            continue
    return None


def _normalise(record: dict) -> dict:
    key = lambda name: re.sub(r"[\s_\-.]", "", str(name).lower())
    lower = {key(k): v for k, v in record.items()}
    pick = lambda field: next((lower[key(a)] for a in ALIASES[field] if lower.get(key(a)) not in (None, "")), None)
    raw_type = str(pick("event_type") or pick("event_id") or "").strip()
    event_type = raw_type.lower() if raw_type.lower() in KNOWN_CATEGORY else None
    category = lower.get("category") if lower.get("category") in CATEGORY_SOURCE else None
    if not event_type:
        haystack = f"{raw_type} {pick('message') or ''}"
        for pattern, kind, cat in TYPE_WORDS:
            if pattern.search(haystack):
                event_type, category = kind, category or cat
                break
    event_type = event_type or "log_entry"
    category = category or KNOWN_CATEGORY.get(event_type, "data")
    source = lower.get("source") if lower.get("source") in {"auth", "endpoint", "firewall", "vpn", "dns", "cloud"} else CATEGORY_SOURCE[category]
    try:
        bytes_out = int(float(pick("bytes_out") or 0))
    except ValueError:
        bytes_out = 0
    message = pick("message") or " ".join(f"{k}={v}" for k, v in record.items() if v not in (None, ""))
    return {
        "timestamp": _time(pick("timestamp")), "source": source, "category": category, "event_type": event_type,
        "username": (str(pick("username"))[:80] if pick("username") else None), "host": (str(pick("host"))[:80] if pick("host") else None),
        "src_ip": _clean_ip(pick("src_ip")), "dst_ip": _clean_ip(pick("dst_ip")),
        "process": (str(pick("process"))[:200] if pick("process") else None), "domain": (str(pick("domain"))[:200] if pick("domain") else None),
        "file_hash": (str(pick("file_hash"))[:128] if pick("file_hash") else None), "bytes_out": max(bytes_out, 0),
        "message": str(message)[:1000],
    }


def _syslog_time(text: str) -> datetime | None:
    if text[:4].isdigit():
        return _time(text)
    now = datetime.now()
    try:
        at = datetime.strptime(f"{now.year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    if at > now:  # a December log read in January
        at = at.replace(year=now.year - 1)
    return at.astimezone(timezone.utc).replace(tzinfo=None)


def _syslog_event(line: str) -> dict | None:
    match = SYSLOG.match(line)
    if not match:
        return None
    msg, host, prog = match["msg"], match["host"], match["prog"]
    base = {"timestamp": _syslog_time(match["ts"]), "host": host[:80], "message": f"{prog}: {msg}"[:1000]}
    for pattern, kind in ((SSH_FAIL, "auth_failure"), (SSH_INVALID, "auth_failure"), (SSH_OK, "auth_success")):
        if (m := pattern.search(msg)) and (prog.startswith("sshd") or "ssh" in prog):
            if kind == "auth_failure" and pattern is SSH_INVALID and "Failed" in msg:
                return None
            return {**base, "source": "auth", "category": "authentication", "event_type": kind, "username": m["user"][:80], "src_ip": _clean_ip(m["ip"])}
    if prog == "sudo" and (m := SUDO.match(msg)):
        return {**base, "source": "auth", "category": "privilege", "event_type": "privilege_escalation", "username": m["user"][:80], "process": m["cmd"][:200]}
    if (m := GROUP_ADD.search(msg)) and prog in {"usermod", "gpasswd", "useradd"}:
        group = m["group1"] or m["group2"] or ""
        if group in {"sudo", "wheel", "admin", "root", "adm"}:
            return {**base, "source": "auth", "category": "privilege", "event_type": "group_member_added", "username": (m["user1"] or m["user2"])[:80]}
    if (m := USER_ADD.search(msg)) and prog == "useradd":
        return {**base, "source": "auth", "category": "privilege", "event_type": "account_created", "username": m["user"][:80]}
    return None


def parse(name: str, content: bytes, temp_path: str | None = None) -> ParseResult:
    lower = name.lower()
    if lower.endswith(".evtx"):
        result = ParseResult("Windows event log (.evtx)")
        if not temp_path:
            raise ValueError("An .evtx file must be saved to disk before reading")
        for event in windows.read_evtx(temp_path):
            result.add(event)
        return result

    text = content.decode("utf-8-sig", "replace")
    stripped = text.lstrip()
    if lower.endswith(".json") or lower.endswith(".jsonl") or lower.endswith(".ndjson") or stripped[:1] in "[{":
        result = ParseResult("JSON")
        try:
            data = json.loads(text)
            records = data if isinstance(data, list) else data.get("events") or data.get("records") or [data]
        except json.JSONDecodeError:
            result.format = "JSON Lines"
            records = []
            for line in text.splitlines():
                if line.strip():
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        result.skipped += 1
        for record in records:
            if isinstance(record, dict):
                result.add(_normalise(record))
            else:
                result.skipped += 1
        return result

    first = stripped.splitlines()[0] if stripped else ""
    if lower.endswith(".csv") or (first.count(",") >= 2 and not SYSLOG.match(first)):
        result = ParseResult("CSV")
        for record in csv.DictReader(io.StringIO(text)):
            result.add(_normalise(record))
        return result

    result = ParseResult("Syslog / auth log")
    for line in text.splitlines():
        if not line.strip():
            continue
        event = _syslog_event(line)
        if event:
            result.add(event)
        else:
            result.skipped += 1
    return result
