# Purple team scenario

Red side: **AI Recon Assistant** (this project).
Blue side: **[CyberSOC AI](https://github.com/Mehdiiiii-hub/cybersoc-ai)**, a local SOC
assistant that analyzes auth logs and Suricata alerts.

The goal is to measure **detection coverage**: for each offensive action run
in the lab, did the blue tooling see it, and how was it classified?

```mermaid
flowchart LR
    red["AI Recon Assistant<br/>+ Kali"] -->|scan, brute force| target["Metasploitable 2"]
    target -->|auth.log| blue["CyberSOC AI"]
    sensor["Suricata<br/>(host-only net)"] -->|eve.json| blue
    red -. report .-> table["Detection<br/>coverage table"]
    blue -. alerts .-> table
```

## Steps

1. **Reconnaissance** — `python -m recon scan 192.168.56.102`
   → network report with findings (red output).
2. **Credential attack** — from the Kali VM, a short SSH password attack
   against the Metasploitable VM with a small wordlist (lab only).
3. **Collect logs** — copy `/var/log/auth.log` from Metasploitable and, if
   Suricata runs on the host-only network, its `eve.json`.
4. **Detect** — load both files in CyberSOC AI → per-IP correlation,
   ATT&CK mapping, AI analysis (blue output).
5. **Score** — fill in the table below.

## Detection coverage

| # | Action (red) | ATT&CK | Data source | Detected? | How (blue) |
|---|---|---|---|---|---|
| 1 | Port and service scan (nmap -sV -sC) | T1046 | Suricata | ☐ | |
| 2 | SSH password attack | T1110.001 | auth.log | ☐ | Per-IP correlation, brute force verdict |
| 3 | Login with found credentials | T1078 | auth.log | ☐ | Success-after-failures → CRITICAL |
| 4 | sudo to root shell | T1548.003 | auth.log | ☐ | ATT&CK mapping |

Gaps (actions that were *not* detected) are the most useful result: each one
becomes a new detection rule in CyberSOC AI.
