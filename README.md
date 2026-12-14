# SIEM Threat Hunting — UEBA, Detection Engineering & Correlation

Finds a full 7-stage intrusion hidden in **2,090 events across 7 days** of auth,
process, network and cloud-audit logs.

## UEBA baselining
Per-identity behavioural baselines learned from days 0–2: normal hosts, cities,
login hours, egress volume, process set, and **peak distinct hosts per sliding
30-minute window**.

## Detection rules
| Rule | Technique | Logic |
|---|---|---|
| R001 | T1110 | ≥20 auth failures in 15 min, escalated to critical if followed by a success from the same IP |
| R002 | T1078 | impossible travel — **≥1000 km floor** and >900 km/h |
| R003 | T1003/T1059 | credential-dumping tools, LOLBins, base64-encoded PowerShell |
| R004 | T1021 | distinct hosts in 30 min vs **this account's own baseline peak** |
| R005 | T1071 | beacon detection by inter-arrival **coefficient of variation**, scanned over sliding windows |
| R006 | T1048 | egress volume in σ above the user's own baseline |
| R007 | T1098 | cloud control-plane privilege escalation |
| R008 | T1078 | off-hours logon (z-score, deliberately low severity) |

## Engineering decisions that mattered
Three rules failed on the first run and were fixed by changing the *method*, not the threshold:
- **Impossible travel** fired on Pune→Bengaluru VPN hops. Adding a 1000 km floor removed the noise without losing Moscow→Pune.
- **Beacon detection** missed a real beacon because the attacker's final data burst raised the whole-series CV above threshold. Replaced with a **sliding-window** scan of the most regular segment (CV 0.012).
- **Lateral movement** missed because after 3 days the account had already been seen on 29 of 39 hosts, so "new host" was useless. Replaced with a **like-for-like comparison against the identity's own baseline peak in the same 30-minute window** — 8 hosts vs a baseline peak of 3.

## Correlation & result
Detections are grouped per identity into incidents; risk grows with the number of
**distinct kill-chain stages**, and single-technique incidents are capped so a
noisy rule can never outrank a real chain.

```
2,090 raw events -> 14 detections -> 2 incidents      (1,045 : 1 reduction)
kill-chain coverage:  7/7 stages (100%)
the true intrusion ranks #1; zero competing incidents above half its risk
```
Reconstructed timeline: brute force → impossible travel → discovery → credential
dumping → lateral movement → cloud privilege escalation → C2 beaconing → exfiltration.

## Run
```
python main.py
```
