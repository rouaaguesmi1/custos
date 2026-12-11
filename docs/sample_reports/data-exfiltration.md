# CUSTOS Incident Report — INV-0003

> Demonstration data: events and local intelligence marked simulated are synthetic.

- Incident: INC-0005 — Unusual outbound data volume: d.kim
- Started: 2026-12-07T20:44:13Z
- Analysis mode: mock (deterministic-mock)
- Verdict: Suspicious: needs analyst review
- Risk score: 35.0 / 100

## Summary
Suspicious: needs analyst review. Activity involves d.kim on WS-109, with 1 timeline stages and 1 candidate ATT&CK techniques.

## Timeline
- 2026-12-06T18:38:12Z — 3 × connection allowed on WS-109 [high]

## Evidence
- **E1** (observed, Detection Agent): Outbound transfer of 310 MB (1 event) — events EVT-00806
- **E2** (observed, Detection Agent): Matches local indicator 192.0.2.200 (3 events) — events EVT-00806, EVT-00807, EVT-00808
- **E3** (observed, Detection Agent): Outbound transfer of 330 MB (1 event) — events EVT-00807
- **E4** (observed, Detection Agent): Outbound transfer of 350 MB (1 event) — events EVT-00808
- **E5** (observed, Investigation Agent): 4 events share the account or source within 60 minutes of the anchor, across hosts: WS-109 — events EVT-00803, EVT-00806, EVT-00807, EVT-00808
- **E6** (local-match, Threat Intelligence Agent): 192.0.2.200 is listed as 'Demo collection server' in CUSTOS demo feed (locally seeded, fictional) — events EVT-00806, EVT-00807, EVT-00808
- **E7** (correlated, Forensics Agent): 3 × connection allowed on WS-109 (2026-12-06T18:38:12Z) — events EVT-00806, EVT-00807, EVT-00808

## MITRE ATT&CK (hypotheses)
- [T1048 Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/) — Large outbound transfer; content and protocol not verified

## Hypotheses
- Data may have been transferred out of the network

## Missing evidence
- Proxy or DLP records describing the transferred content

## Risk factors
- likelihood: Baseline (+10)
- likelihood: Local indicator match (+15)
- impact: Baseline (+20)
- impact: Possible data loss (+30)

No host forensics or owner confirmation is available. 1 evidence gaps remain, and all intelligence and events in demo mode are synthetic.

## Response actions
- Block address 192.0.2.200 — pending.
- Isolate host WS-109 — pending.
