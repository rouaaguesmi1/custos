import json

from app.ingest import files, windows

AUTH_LOG = "\n".join(
    [f"Dec 11 03:12:{10 + i:02d} web01 sshd[2211]: Failed password for root from 203.0.113.9 port 51{i:03d} ssh2" for i in range(8)]
    + [
        "Dec 11 03:12:30 web01 sshd[2211]: Accepted password for root from 203.0.113.9 port 51999 ssh2",
        "Dec 11 03:13:02 web01 sudo:     root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
        "Dec 11 03:14:00 web01 CRON[99]: pam_unix(cron:session): session opened for user root",
    ]
)

WINDOWS_4625 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID>
<Level>0</Level><TimeCreated SystemTime="2026-12-11T09:15:30.1234567Z"/><Channel>Security</Channel><Computer>DESKTOP-1.home</Computer></System>
<EventData><Data Name="TargetUserName">alice</Data><Data Name="TargetDomainName">DESKTOP-1</Data><Data Name="LogonType">3</Data>
<Data Name="IpAddress">198.51.100.4</Data><Data Name="Status">0xc000006d</Data></EventData></Event>"""


def upload(client, name, content):
    return client.post(f"/api/sources/upload?name={name}", content=content.encode() if isinstance(content, str) else content)


def test_auth_log_is_parsed_into_typed_events():
    result = files.parse("auth.log", AUTH_LOG.encode())
    kinds = [e["event_type"] for e in result.events]
    assert kinds.count("auth_failure") == 8
    assert "auth_success" in kinds and "privilege_escalation" in kinds
    assert result.skipped == 1  # the cron line is not security-relevant
    assert all(not e["simulated"] for e in result.events)


def test_csv_and_json_columns_are_matched_loosely():
    csv_text = "Time,User,Source IP,Action,Host\n2026-12-11T10:00:00Z,bob,198.51.100.7,login failed,LAPTOP\n"
    event = files.parse("x.csv", csv_text.encode()).events[0]
    assert (event["event_type"], event["username"], event["src_ip"], event["host"]) == ("auth_failure", "bob", "198.51.100.7", "LAPTOP")

    lines = "\n".join(json.dumps({"@timestamp": "2026-12-11T10:00:00Z", "event_type": "dns_query", "domain": "example.org", "host": "pc"}) for _ in range(2))
    result = files.parse("x.jsonl", lines.encode())
    assert result.format == "JSON Lines" and result.events[0]["category"] == "dns"


def test_windows_failed_logon_maps_to_auth_failure():
    event = windows.parse_xml(WINDOWS_4625)
    assert event["event_type"] == "auth_failure"
    assert event["username"] == "DESKTOP-1\\alice" and event["src_ip"] == "198.51.100.4" and event["host"] == "DESKTOP-1"


def test_uploaded_brute_force_creates_an_incident_and_duplicates_are_skipped(client):
    client.post("/api/sources/reset")
    first = upload(client, "auth.log", AUTH_LOG)
    assert first.status_code == 201, first.text
    assert first.json()["ingested"] == 10 and first.json()["new_incidents"]
    titles = [i["title"] for i in client.get("/api/incidents").json()]
    assert any("root" in t for t in titles)

    again = upload(client, "auth.log", AUTH_LOG).json()
    assert again["ingested"] == 0 and again["duplicates"] == 10

    status = client.get("/api/sources").json()
    assert status["events"]["real"] == 10 and status["events"]["sample"] == 0


def test_unreadable_file_is_rejected_with_a_reason(client):
    response = upload(client, "notes.txt", "hello world\nnothing to see")
    assert response.status_code == 422
    assert "Nothing imported" in response.json()["detail"]
