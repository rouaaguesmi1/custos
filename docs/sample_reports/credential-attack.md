# CUSTOS Incident Report — INV-0001

> Demonstration data: events and local intelligence marked simulated are synthetic.

- Incident: INC-0006 — Credential attack with privilege activity: j.martinez
- Started: 2026-12-07T20:44:13Z
- Analysis mode: mock (deterministic-mock)
- Verdict: Suspicious: likely compromise, not confirmed
- Risk score: 95.0 / 100

## Summary
Suspicious: likely compromise, not confirmed. Activity involves j.martinez on FIN-SRV-01, VPN-GW-01, with 7 timeline stages and 6 candidate ATT&CK techniques.

## Timeline
- 2026-12-07T20:30:13Z — 12 × auth failure on VPN-GW-01 [high]
- 2026-12-07T20:35:03Z — VPN authentication succeeded for j.martinez from an unrecognised address [critical]
- 2026-12-07T20:36:13Z — Remote logon to FIN-SRV-01 by j.martinez [critical]
- 2026-12-07T20:37:23Z — j.martinez obtained elevated token on FIN-SRV-01 [critical]
- 2026-12-07T20:38:33Z — j.martinez added to Domain Admins from FIN-SRV-01 [critical]
- 2026-12-07T20:40:03Z — Encoded PowerShell command launched on FIN-SRV-01 [high]
- 2026-12-07T20:41:53Z — Large outbound transfer from FIN-SRV-01 [critical]

## Evidence
- **E1** (observed, Detection Agent): Matches local indicator 203.0.113.45 (16 events) — events EVT-00937, EVT-00938, EVT-00939, EVT-00940, EVT-00941, EVT-00942, EVT-00943, EVT-00944 …
- **E2** (observed, Detection Agent): Repeated authentication failures from one source (8 events) — events EVT-00941, EVT-00942, EVT-00943, EVT-00944, EVT-00945, EVT-00946, EVT-00947, EVT-00948
- **E3** (observed, Detection Agent): Successful login after 12 recent failures from the same source (2 events) — events EVT-00949, EVT-00950
- **E4** (observed, Detection Agent): First successful login observed for j.martinez from external address 203.0.113.45 (1 event) — events EVT-00949
- **E5** (observed, Detection Agent): Privilege escalation shortly after suspicious authentication (1 event) — events EVT-00951
- **E6** (observed, Detection Agent): Privileged group change shortly after suspicious authentication (1 event) — events EVT-00952
- **E7** (observed, Detection Agent): Encoded PowerShell command line (1 event) — events EVT-00953
- **E8** (observed, Detection Agent): Outbound transfer of 734 MB (1 event) — events EVT-00954
- **E9** (observed, Detection Agent): Matches local indicator 192.0.2.200 (1 event) — events EVT-00954
- **E10** (observed, Investigation Agent): 18 events share the account or source within 60 minutes of the anchor, across hosts: FIN-SRV-01, VPN-GW-01 — events EVT-00937, EVT-00938, EVT-00939, EVT-00940, EVT-00941, EVT-00942, EVT-00943, EVT-00944 …
- **E11** (local-match, Threat Intelligence Agent): 203.0.113.45 is listed as 'Demo credential-guessing source 1' in CUSTOS demo feed (locally seeded, fictional) — events EVT-00937, EVT-00938, EVT-00939, EVT-00940, EVT-00941, EVT-00942, EVT-00943, EVT-00944 …
- **E12** (local-match, Threat Intelligence Agent): 192.0.2.200 is listed as 'Demo collection server' in CUSTOS demo feed (locally seeded, fictional) — events EVT-00954
- **E13** (correlated, Forensics Agent): 12 × auth failure on VPN-GW-01 (2026-12-07T20:30:13Z) — events EVT-00937, EVT-00938, EVT-00939, EVT-00940, EVT-00941, EVT-00942, EVT-00943, EVT-00944 …
- **E14** (correlated, Forensics Agent): VPN authentication succeeded for j.martinez from an unrecognised address (2026-12-07T20:35:03Z) — events EVT-00949
- **E15** (correlated, Forensics Agent): Remote logon to FIN-SRV-01 by j.martinez (2026-12-07T20:36:13Z) — events EVT-00950
- **E16** (correlated, Forensics Agent): j.martinez obtained elevated token on FIN-SRV-01 (2026-12-07T20:37:23Z) — events EVT-00951
- **E17** (correlated, Forensics Agent): j.martinez added to Domain Admins from FIN-SRV-01 (2026-12-07T20:38:33Z) — events EVT-00952
- **E18** (correlated, Forensics Agent): Encoded PowerShell command launched on FIN-SRV-01 (2026-12-07T20:40:03Z) — events EVT-00953
- **E19** (correlated, Forensics Agent): Large outbound transfer from FIN-SRV-01 (2026-12-07T20:41:53Z) — events EVT-00954

## MITRE ATT&CK (hypotheses)
- [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — Repeated password failures from one source
- [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) — Successful use of an account in a suspicious context
- [T1548 Abuse Elevation Control Mechanism](https://attack.mitre.org/techniques/T1548/) — Elevation event observed
- [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) — Group membership of an account was changed
- [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) — Encoded PowerShell execution
- [T1048 Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/) — Large outbound transfer; content and protocol not verified

## Hypotheses
- A password for the account may have been guessed and then used by an unauthorised party
- The session may have been used to obtain or extend privileges
- Unapproved code may have executed on an endpoint
- Data may have been transferred out of the network

## Missing evidence
- MFA challenge results for the successful sign-in
- Confirmation from the account owner about the sign-in
- Change ticket or approval record for the privilege change
- Process tree and command-line capture from the endpoint
- File sample or EDR verdict for the binary
- Proxy or DLP records describing the transferred content

## Risk factors
- likelihood: Baseline (+10)
- likelihood: Repeated authentication failures (+15)
- likelihood: Success following failures (+25)
- likelihood: Local indicator match (+15)
- likelihood: Encoded command execution (+20)
- likelihood: Privilege activity (+15)
- likelihood: Multiple attack stages (+10)
- impact: Baseline (+20)
- impact: Server or domain controller involved (+25)
- impact: Elevated privileges (+25)
- impact: Possible data loss (+30)

No host forensics or owner confirmation is available. 6 evidence gaps remain, and all intelligence and events in demo mode are synthetic.

## Response actions
- Block address 192.0.2.200 — executed by Sample Analyst. SIMULATED: deny rule for 192.0.2.200 added to the virtual firewall. No real device was changed.
- Block address 203.0.113.45 — executed by Sample Analyst. SIMULATED: deny rule for 203.0.113.45 added to the virtual firewall. No real device was changed.
- Revoke active sessions for j.martinez — executed by Sample Analyst. SIMULATED: sessions for j.martinez marked revoked. No identity provider was contacted.
- Force credential reset for j.martinez — executed by Sample Analyst. SIMULATED: credential reset queued for j.martinez. No password was changed.
- Roll back new group membership of j.martinez — executed by Sample Analyst. SIMULATED: added membership of j.martinez marked removed. No directory was changed.
- Isolate host FIN-SRV-01 — rejected by Sample Analyst. Not executed
