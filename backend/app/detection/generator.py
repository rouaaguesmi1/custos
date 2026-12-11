import hashlib
import random
from datetime import datetime, timedelta

from app.utils.common import utcnow

USERS = ["a.chen", "m.okafor", "s.dubois", "j.martinez", "l.haddad", "r.novak", "k.tanaka", "e.rossi", "n.petrov", "d.kim"]
HOME_IP = {user: f"10.20.{i}.{20 + i}" for i, user in enumerate(USERS)}
HOME_HOST = {user: f"WS-{100 + i}" for i, user in enumerate(USERS)}
SERVERS = ["FIN-SRV-01", "DB-PROD-02", "FILE-SRV-01", "DC-01"]
PERSONAS = [
    ("j.martinez", "203.0.113.45", "FIN-SRV-01"),
    ("l.haddad", "198.51.100.23", "DB-PROD-02"),
    ("r.novak", "203.0.113.77", "FILE-SRV-01"),
    ("e.rossi", "198.51.100.88", "DC-01"),
    ("k.tanaka", "203.0.113.150", "FIN-SRV-01"),
    ("n.petrov", "192.0.2.66", "DB-PROD-02"),
]
BAD_DOMAIN = "update-check.badcdn.example"
BAD_HASH = hashlib.sha256(b"custos-demo-dropper").hexdigest()
EXFIL_IP = "192.0.2.200"


def _event(at, source, category, event_type, message, malicious=False, **fields):
    return {
        "timestamp": at,
        "source": source,
        "category": category,
        "event_type": event_type,
        "message": message,
        "label_malicious": malicious,
        "simulated": True,
        **fields,
    }


def benign(rng: random.Random, at: datetime) -> dict:
    user = rng.choice(USERS)
    ip, host = HOME_IP[user], HOME_HOST[user]
    roll = rng.random()
    if roll < 0.36:
        return _event(at, "auth", "authentication", "auth_success", f"{user} signed in to {host}", username=user, src_ip=ip, host=host)
    if roll < 0.41:
        return _event(at, "auth", "authentication", "auth_failure", f"Mistyped password for {user}", username=user, src_ip=ip, host=host)
    if roll < 0.58:
        proc = rng.choice(["chrome.exe", "outlook.exe", "teams.exe", "excel.exe", "code.exe"])
        return _event(at, "endpoint", "process", "process_start", f"{proc} started on {host}", username=user, host=host, process=proc, src_ip=ip)
    if roll < 0.78:
        return _event(at, "firewall", "network", "connection_allowed", f"Outbound HTTPS from {host}", username=user, host=host, src_ip=ip, dst_ip=f"192.0.2.{rng.randint(2, 40)}", bytes_out=rng.randint(800, 400_000))
    if roll < 0.92:
        domain = rng.choice(["intranet.corp.example", "mail.corp.example", "docs.vendor.example", "cdn.vendor.example"])
        return _event(at, "dns", "dns", "dns_query", f"{host} resolved {domain}", host=host, src_ip=ip, domain=domain, username=user)
    return _event(at, "cloud", "data", "file_access", f"{user} opened a shared document", username=user, host=host, src_ip=ip)


def credential_attack(persona: int = 0, end: datetime | None = None) -> list[dict]:
    user, ip, server = PERSONAS[persona % len(PERSONAS)]
    start = (end or utcnow()) - timedelta(minutes=14)
    at = lambda seconds: start + timedelta(seconds=seconds)
    events = [
        _event(at(i * 21), "vpn", "authentication", "auth_failure", f"VPN authentication failed for {user} (invalid password)", True, username=user, src_ip=ip, host="VPN-GW-01")
        for i in range(12)
    ]
    events += [
        _event(at(290), "vpn", "authentication", "auth_success", f"VPN authentication succeeded for {user} from an unrecognised address", True, username=user, src_ip=ip, host="VPN-GW-01"),
        _event(at(360), "auth", "authentication", "auth_success", f"Remote logon to {server} by {user}", True, username=user, src_ip=ip, host=server),
        _event(at(430), "endpoint", "privilege", "privilege_escalation", f"{user} obtained elevated token on {server}", True, username=user, src_ip=ip, host=server, process="runas.exe"),
        _event(at(500), "auth", "privilege", "group_member_added", f"{user} added to Domain Admins from {server}", True, username=user, src_ip=ip, host=server),
        _event(at(590), "endpoint", "process", "process_start", f"Encoded PowerShell command launched on {server}", True, username=user, host=server, process="powershell.exe -EncodedCommand <redacted-demo>"),
        _event(at(700), "firewall", "network", "connection_allowed", f"Large outbound transfer from {server}", True, username=user, host=server, src_ip=f"10.30.0.{10 + persona % 6}", dst_ip=EXFIL_IP, bytes_out=734_000_000),
    ]
    return events


def malware(end: datetime | None = None, user: str = "s.dubois") -> list[dict]:
    start = (end or utcnow()) - timedelta(minutes=8)
    host, ip = HOME_HOST[user], HOME_IP[user]
    return [
        _event(start, "dns", "dns", "dns_query", f"{host} resolved {BAD_DOMAIN}", True, host=host, src_ip=ip, domain=BAD_DOMAIN, username=user),
        _event(start + timedelta(seconds=40), "endpoint", "process", "file_download", f"Unsigned binary written on {host}", True, host=host, src_ip=ip, username=user, process="svc_update.exe", file_hash=BAD_HASH, domain=BAD_DOMAIN),
        _event(start + timedelta(seconds=95), "endpoint", "process", "process_start", f"Encoded PowerShell command launched on {host}", True, host=host, src_ip=ip, username=user, process="powershell.exe -EncodedCommand <redacted-demo>", file_hash=BAD_HASH),
    ]


def exfiltration(end: datetime | None = None, user: str = "d.kim") -> list[dict]:
    start = (end or utcnow()) - timedelta(minutes=6)
    host, ip = HOME_HOST[user], HOME_IP[user]
    return [
        _event(start + timedelta(seconds=i * 70), "firewall", "network", "connection_allowed", f"Large outbound transfer from {host}", True, host=host, src_ip=ip, username=user, dst_ip=EXFIL_IP, bytes_out=310_000_000 + i * 20_000_000)
        for i in range(3)
    ]


def history(seed: int = 7, count: int = 900) -> list[dict]:
    rng = random.Random(seed)
    now = utcnow()
    events = []
    for _ in range(count):
        day = now - timedelta(days=rng.randint(0, 6))
        at = day.replace(hour=rng.choice([8, 9, 9, 10, 10, 11, 13, 14, 14, 15, 16, 17]), minute=rng.randint(0, 59), second=rng.randint(0, 59))
        if at > now:
            at -= timedelta(days=1)
        events.append(benign(rng, at))
    forgot = now - timedelta(days=2, hours=3)
    user = "m.okafor"
    events += [
        _event(forgot + timedelta(seconds=i * 30), "auth", "authentication", "auth_failure", f"Password rejected for {user}", username=user, src_ip=HOME_IP[user], host=HOME_HOST[user])
        for i in range(6)
    ]
    events.append(_event(forgot + timedelta(seconds=260), "auth", "authentication", "auth_success", f"{user} signed in after password retries", username=user, src_ip=HOME_IP[user], host=HOME_HOST[user]))
    events.append(_event(now - timedelta(days=3), "auth", "privilege", "group_member_added", "Planned change: a.chen added to Server Operators", username="a.chen", src_ip=HOME_IP["a.chen"], host="DC-01"))
    events.append(_event(now - timedelta(days=1, hours=5), "firewall", "network", "connection_allowed", "Scheduled off-site backup", username="svc.backup", host="FILE-SRV-01", src_ip="10.30.0.30", dst_ip="192.0.2.10", bytes_out=880_000_000))
    events.append(_event(now - timedelta(days=1, hours=9), "endpoint", "privilege", "privilege_escalation", "Contractor used an unapproved elevation tool", True, username="contractor.x", host="WS-117", src_ip="10.20.17.4"))
    events.append(_event(now - timedelta(days=2, hours=8), "cloud", "data", "file_access", "Slow bulk document access by a departing employee", True, username="d.kim", host=HOME_HOST["d.kim"], src_ip=HOME_IP["d.kim"]))
    events.append(_event(now - timedelta(days=1, hours=7), "vpn", "authentication", "auth_success", "a.chen signed in from a hotel network while travelling", username="a.chen", src_ip="198.51.100.140", host="VPN-GW-01"))
    events += credential_attack(3, now - timedelta(days=4, hours=2))
    events += malware(now - timedelta(days=2, hours=1))
    events += exfiltration(now - timedelta(days=1, hours=2))
    return sorted(events, key=lambda e: e["timestamp"])


def scenario(name: str, count: int, run: int) -> list[dict]:
    if name == "credential_attack":
        return credential_attack(run)
    if name == "malware":
        return malware(user=USERS[run % len(USERS)])
    if name == "exfiltration":
        return exfiltration(user=USERS[(run + 4) % len(USERS)])
    rng = random.Random()
    now = utcnow()
    return [benign(rng, now - timedelta(seconds=rng.randint(0, 1800))) for _ in range(count)]
