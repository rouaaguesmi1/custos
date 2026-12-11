# CUSTOS Incident Report — INV-0002

> Demonstration data: events and local intelligence marked simulated are synthetic.

- Incident: INC-0002 — Suspicious execution on WS-102
- Started: 2026-12-07T20:44:13Z
- Analysis mode: mock (deterministic-mock)
- Verdict: Suspicious: needs analyst review
- Risk score: 49.0 / 100

## Summary
Suspicious: needs analyst review. Activity involves s.dubois on WS-102, with 3 timeline stages and 3 candidate ATT&CK techniques.

## Timeline
- 2026-12-05T19:36:12Z — WS-102 resolved update-check.badcdn.example [high]
- 2026-12-05T19:36:52Z — Unsigned binary written on WS-102 [high]
- 2026-12-05T19:37:47Z — Encoded PowerShell command launched on WS-102 [high]

## Evidence
- **E1** (observed, Detection Agent): Matches local indicator update-check.badcdn.example (2 events) — events EVT-00664, EVT-00665
- **E2** (observed, Detection Agent): Matches local indicator 6e16aed7ac84590cbcfd6394dddae52631dbecdd3b214fde4bfb791a0f874532 (2 events) — events EVT-00665, EVT-00666
- **E3** (observed, Detection Agent): Encoded PowerShell command line (1 event) — events EVT-00666
- **E4** (observed, Investigation Agent): 3 events share the account or source within 60 minutes of the anchor, across hosts: WS-102 — events EVT-00664, EVT-00665, EVT-00666
- **E5** (local-match, Threat Intelligence Agent): update-check.badcdn.example is listed as 'Demo payload delivery domain' in CUSTOS demo feed (locally seeded, fictional) — events EVT-00664, EVT-00665
- **E6** (local-match, Threat Intelligence Agent): 6e16aed7ac84590cbcfd6394dddae52631dbecdd3b214fde4bfb791a0f874532 is listed as 'Demo dropper hash' in CUSTOS demo feed (locally seeded, fictional) — events EVT-00665, EVT-00666
- **E7** (correlated, Forensics Agent): WS-102 resolved update-check.badcdn.example (2026-12-05T19:36:12Z) — events EVT-00664
- **E8** (correlated, Forensics Agent): Unsigned binary written on WS-102 (2026-12-05T19:36:52Z) — events EVT-00665
- **E9** (correlated, Forensics Agent): Encoded PowerShell command launched on WS-102 (2026-12-05T19:37:47Z) — events EVT-00666

## MITRE ATT&CK (hypotheses)
- [T1071.004 Application Layer Protocol: DNS](https://attack.mitre.org/techniques/T1071/004/) — Lookup of a listed domain
- [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) — Binary written after contacting a remote host
- [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) — Encoded PowerShell execution

## Hypotheses
- Unapproved code may have executed on an endpoint

## Missing evidence
- Process tree and command-line capture from the endpoint
- File sample or EDR verdict for the binary

## Risk factors
- likelihood: Baseline (+10)
- likelihood: Local indicator match (+15)
- likelihood: Encoded command execution (+20)
- likelihood: Multiple attack stages (+10)
- impact: Baseline (+20)
- impact: Possible malicious code on endpoint (+20)

No host forensics or owner confirmation is available. 2 evidence gaps remain, and all intelligence and events in demo mode are synthetic.

## Response actions
- Isolate host WS-102 — pending.
