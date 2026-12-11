"""Read Windows event logs (live channels or exported .evtx files) and map them to CUSTOS events.

PowerShell's Get-WinEvent does the reading, so no extra Python package is needed. Each record comes back as
its XML rendering, which is parsed here.
"""

import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from ipaddress import ip_address

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Channel -> event IDs worth collecting. Everything else is ignored to keep the volume manageable.
CHANNELS = {
    "Security": [4624, 4625, 4688, 4720, 4728, 4732, 4756, 1102],
    "System": [7045, 104],
    "Microsoft-Windows-PowerShell/Operational": [4104],
    "Microsoft-Windows-Windows Defender/Operational": [1006, 1015, 1116, 1117],
}
ALL_IDS = sorted({i for ids in CHANNELS.values() for i in ids})
SERVICE_ACCOUNTS = {"system", "local service", "network service", "anonymous logon", "-", ""}
SKIP_LOGON_TYPES = {"0", "4", "5"}  # system, batch, service
MARKER = "#custos-collector"  # lets the collector ignore the script blocks it generates itself
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


class AccessDenied(RuntimeError):
    pass


def _run_powershell(script: str, timeout: float = 120) -> list[dict]:
    completed = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, timeout=timeout, creationflags=NO_WINDOW,
    )
    out = completed.stdout.decode("utf-8", "replace").strip()
    err = completed.stderr.decode("utf-8", "replace")
    if "UnauthorizedAccess" in err or "non autoris" in err or "unauthorized operation" in err.lower():
        raise AccessDenied("Administrator rights are needed to read this log")
    if not out:
        return []
    data = json.loads(out)
    return data if isinstance(data, list) else [data]


def _script(source: str, ids: list[int], after_record: int = 0, since: datetime | None = None, limit: int = 5000) -> str:
    filters = [f"Id=@({','.join(map(str, ids))})"]
    if since:
        filters.append(f"StartTime=[datetime]'{since.astimezone().strftime('%Y-%m-%dT%H:%M:%S')}'")
    target = f"Path='{source}'" if source.lower().endswith(".evtx") else f"LogName='{source}'"
    return (
        f"{MARKER}\n[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        f"$f=@{{{target};{';'.join(filters)}}};"
        f"$r=@(Get-WinEvent -FilterHashtable $f -MaxEvents {limit} -Oldest -ErrorAction SilentlyContinue -ErrorVariable ev"
        f" | Where-Object {{ $_.RecordId -gt {after_record} }}"
        " | ForEach-Object { [pscustomobject]@{ r=$_.RecordId; x=$_.ToXml() } });"
        "if ($ev | Where-Object { $_.Exception -is [UnauthorizedAccessException] }) { [Console]::Error.WriteLine('UnauthorizedAccess') };"
        "ConvertTo-Json -InputObject $r -Compress -Depth 3"
    )


def read_channel(channel: str, after_record: int = 0, since: datetime | None = None) -> list[tuple[int, dict]]:
    """Return (record id, CUSTOS event) pairs newer than after_record."""
    if channel == "Security" and not is_admin():
        raise AccessDenied("Administrator rights are needed to read the Security log")
    rows = _run_powershell(_script(channel, CHANNELS[channel], after_record, since))
    return [(int(r["r"]), e) for r in rows if (e := parse_xml(r["x"])) is not None]


def read_evtx(path: str) -> list[dict]:
    rows = _run_powershell(_script(path, ALL_IDS, limit=50000), timeout=600)
    return [e for r in rows if (e := parse_xml(r["x"])) is not None]


def _ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        ip = ip_address(value.strip().removeprefix("::ffff:"))
    except ValueError:
        return None
    return None if ip.is_loopback or ip.is_unspecified else str(ip)


def _user(data: dict, prefix: str = "Target") -> str | None:
    name = (data.get(f"{prefix}UserName") or "").strip()
    if name.lower() in SERVICE_ACCOUNTS or name.endswith("$") or name.upper().startswith(("DWM-", "UMFD-")):
        return None
    domain = (data.get(f"{prefix}DomainName") or "").strip()
    return f"{domain}\\{name}" if domain and domain.upper() not in {"NT AUTHORITY", "-"} else name


def parse_xml(xml: str) -> dict | None:
    root = ET.fromstring(xml)
    system = root.find("e:System", NS)
    event_id = int(system.findtext("e:EventID", default="0", namespaces=NS))
    channel = system.findtext("e:Channel", default="", namespaces=NS)
    computer = system.findtext("e:Computer", default="", namespaces=NS).split(".")[0] or None
    level = system.findtext("e:Level", default="4", namespaces=NS)
    created = system.find("e:TimeCreated", NS).get("SystemTime")
    at = datetime.fromisoformat(created.replace("Z", "+00:00")[:26] + "+00:00" if "." in created else created.replace("Z", "+00:00"))
    at = at.astimezone(timezone.utc).replace(tzinfo=None)
    data = {d.get("Name"): (d.text or "") for d in root.iter(f"{{{NS['e']}}}Data") if d.get("Name")}

    base = {"timestamp": at, "host": computer, "simulated": False, "label_malicious": None}
    tag = f"Windows {event_id}"

    if event_id in (4624, 4625):
        user = _user(data)
        if not user or data.get("LogonType") in SKIP_LOGON_TYPES:
            return None
        ok = event_id == 4624
        reason = "" if ok else f", status {data.get('SubStatus') or data.get('Status')}"
        return {**base, "source": "auth", "category": "authentication", "event_type": "auth_success" if ok else "auth_failure",
                "username": user, "src_ip": _ip(data.get("IpAddress")),
                "message": f"{tag}: {'Sign-in' if ok else 'Failed sign-in'} for {user} (logon type {data.get('LogonType')}{reason})"}
    if event_id == 4688:
        command = data.get("CommandLine") or data.get("NewProcessName") or ""
        return {**base, "source": "endpoint", "category": "process", "event_type": "process_start", "username": _user(data, "Subject"),
                "process": command[:200], "message": f"{tag}: Process started {data.get('NewProcessName', '')}"[:1000]}
    if event_id == 4720:
        return {**base, "source": "auth", "category": "privilege", "event_type": "account_created", "username": _user(data, "Subject"),
                "message": f"{tag}: Account {data.get('TargetUserName')} created"}
    if event_id in (4728, 4732, 4756):
        member = data.get("MemberName") or data.get("MemberSid") or "unknown member"
        return {**base, "source": "auth", "category": "privilege", "event_type": "group_member_added", "username": _user(data, "Subject"),
                "message": f"{tag}: {member} added to group {data.get('TargetUserName')}"}
    if event_id in (1102, 104):
        return {**base, "source": "endpoint", "category": "privilege", "event_type": "log_cleared",
                "username": _user(data, "Subject") or data.get("SubjectUserName") or None, "message": f"{tag}: An event log was cleared"}
    if event_id == 7045:
        return {**base, "source": "endpoint", "category": "process", "event_type": "service_installed", "process": (data.get("ImagePath") or "")[:200],
                "message": f"{tag}: Service installed: {data.get('ServiceName')}"}
    if event_id == 4104:
        if level not in ("1", "2", "3"):  # Windows only raises the level for script blocks it considers suspicious
            return None
        script = " ".join((data.get("ScriptBlockText") or "").split())
        if MARKER in script:
            return None
        return {**base, "source": "endpoint", "category": "process", "event_type": "suspicious_script",
                "process": f"powershell: {script}"[:200], "message": f"{tag}: Script block flagged by Windows: {script[:300]}"}
    if event_id in (1006, 1015, 1116, 1117):
        threat = data.get("Threat Name") or data.get("Name") or "unknown threat"
        path = data.get("Path") or ""
        verb = "removed or blocked" if event_id == 1117 else "detected"
        return {**base, "source": "endpoint", "category": "process", "event_type": "malware_detected",
                "username": (data.get("Detection User") or "").split("\\")[-1] or None, "process": path[:200],
                "message": f"Defender {event_id}: {threat} {verb} at {path}"[:1000]}
    return None


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    import ctypes

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False
