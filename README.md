# 🎯 AI Recon Assistant

**Local, scope-enforced network reconnaissance with an LLM that is not allowed to make things up.**

AI Recon Assistant runs nmap against an authorised lab, turns the results into
findings with CVEs and MITRE ATT&CK mappings, and writes a penetration test
report. A local model (Ollama) writes the executive summary — and every
identifier it cites is checked against the findings before it reaches the report.

Red-team companion to [CyberSOC AI](https://github.com/Mehdiiiii-hub/cybersoc-ai)
(blue team). Together they form a [purple team lab](docs/PURPLE_TEAM.md).

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Ollama](https://img.shields.io/badge/LLM-Ollama%20(local)-black)
![Tests](https://img.shields.io/badge/tests-27%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

---

## Why this project

LLMs are useful for writing reports and terrible at facts: ask one about a
service banner and it will happily invent a CVE. This tool splits the work:

| Task | Done by | Why |
|---|---|---|
| Is the target authorised? | `scope.yaml` allow-list | Rules of engagement are not optional |
| What is open and which version? | nmap | Ground truth |
| Which CVE / ATT&CK technique? | Deterministic rules engine | Reproducible, testable |
| Executive summary, attack path, priorities | Local LLM | Good at prose |
| Did the LLM invent anything or misrank? | Post-generation verifier | Hallucinations and bad priorities are flagged in the report |

## Features

- **Scope enforcement** — targets are checked against `scope.yaml` before nmap
  starts; out-of-scope networks, partially overlapping ranges and excluded
  hosts are refused. Exclusions are also passed to nmap with `--exclude`.
- **Audit trail** — every scan (user, time, exact command, exit code) is
  appended to `scans/audit.log`.
- **Safe parsing** — nmap XML is parsed with `defusedxml` (no entity expansion attacks).
- **Rules engine** — 19 rules covering backdoored releases, known RCEs,
  cleartext protocols, exposed admin services, SMB signing, end-of-life
  software. Each finding carries a confidence level:
  *Confirmed by version*, *Likely* or *Needs verification*.
- **Grounded AI summary** — the model receives only structured findings and
  its output is scanned for CVE IDs, ATT&CK IDs, IPs and finding IDs that the
  rules engine did not produce, and its remediation order is checked against
  severity (a Medium ranked while Highs are skipped is flagged).
- **Pentest report** — Markdown with risk overview, host inventory, findings
  table, detailed findings with NVD and ATT&CK links, methodology and limitations.
- **Dashboard** — Streamlit UI to explore hosts and findings and export the report.
- **100% local** — no scan data leaves your machine.

## Architecture

```mermaid
flowchart LR
    T["Target"] --> S{"scope.yaml<br/>check"}
    S -- refused --> X["❌ Scan refused"]
    S -- allowed --> N["nmap -sV -sC<br/>(audit.log)"]
    N --> P["XML parser<br/>(defusedxml)"]
    P --> R["Rules engine<br/>CVE + ATT&CK"]
    R --> L["Ollama LLM<br/>summary"]
    L --> V{"Verifier"}
    R --> V
    V --> REP["Pentest report<br/>(Markdown)"]
    R --> UI["Streamlit<br/>dashboard"]
```

## Demo

Dashboard on the included sample scan (Metasploitable 2 + Windows 10 lab):
2 live hosts, 23 findings, scope shown in the sidebar.

![Dashboard](docs/screenshots/dashboard.png)

Findings sorted by severity, each with CVE, ATT&CK techniques, evidence,
confidence level and remediation:

![Findings](docs/screenshots/findings.png)

Generated pentest report:

![Report summary](docs/screenshots/report-summary.png)

![Report details](docs/screenshots/report-details.png)

### The verifier catching a real model mistake

Running `python -m recon analyze data/samples/lab_scan.xml` with `llama3`
produced a summary with no invented CVE, technique or IP — but its
"Remediation priorities" ranked F-013 (outdated OpenSSH, **Medium**) in the
top 5 while leaving out eight **High** findings. The verifier flagged it:

```
[+] 2 live hosts, 23 findings (Critical 3, High 9, Medium 11)
[*] Asking the local model for a summary (this can take a minute)...
[!] AI check: Prioritisation: the AI cited lower-severity findings but left out
    more severe ones (F-004, F-006, F-007, F-008, F-009, F-010, F-011, F-012).
    Review the remediation order.
```

The same check also flags identifiers the rules engine never produced, for
example a CVE the model "remembered" (`CVE-2017-0144 was mentioned by the AI
but not detected by the rules engine`).

What it cannot catch is a weak recommendation that uses correct identifiers:
in an earlier run from the dashboard, the model suggested *restricting access* to the root shell on
port 1524 (F-003), when a live backdoor means the host must be isolated and
rebuilt. Judgment stays with the analyst.

Full example: [`reports/example_report.md`](reports/example_report.md).

## Quick start

Requirements: Python 3.11+, [Ollama](https://ollama.com),
[Nmap](https://nmap.org/download) (only for live scans).

**Windows (PowerShell)**

```powershell
git clone https://github.com/Mehdiiiii-hub/ai-recon-assistant.git
cd ai-recon-assistant
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
ollama pull llama3
```

**Linux / macOS**

```bash
git clone https://github.com/Mehdiiiii-hub/ai-recon-assistant.git
cd ai-recon-assistant
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
ollama pull llama3
```

Try it on the sample scan, no lab needed:

```bash
python -m recon analyze data/samples/lab_scan.xml
streamlit run app/main.py
```

## Usage

```bash
# Is this target authorised?
python -m recon check-scope 192.168.56.102

# Scan an in-scope target, then analyze and write a report
python -m recon scan 192.168.56.0/24 --profile standard   # quick | standard | full

# Analyze an existing nmap XML file (-oX)
python -m recon analyze scans/my_scan.xml
python -m recon analyze scans/my_scan.xml --no-ai          # rules only
```

Out-of-scope targets are refused:

```
$ python -m recon check-scope 8.8.8.8
[-] 8.8.8.8 is outside the authorised scope (192.168.56.0/24). Scan refused.
```

## Scope file

```yaml
engagement: "Home lab - VirtualBox host-only network"
allowed:
  - 192.168.56.0/24
excluded:
  - 192.168.56.1      # my own PC
```

## Lab

The lab is an isolated VirtualBox host-only network with Metasploitable 2
(and optionally a Windows VM and Kali). Setup guide: [`lab/LAB_SETUP.md`](lab/LAB_SETUP.md).

## Project structure

```
ai-recon-assistant/
├── recon/
│   ├── scope.py       # rules of engagement (allow-list, exclusions)
│   ├── scanner.py     # nmap runner + audit log
│   ├── parser.py      # nmap XML → models (defusedxml)
│   ├── rules.py       # findings engine (CVE, ATT&CK, confidence)
│   ├── ai.py          # Ollama summary + hallucination verifier
│   ├── report.py      # Markdown pentest report
│   └── __main__.py    # CLI
├── app/main.py        # Streamlit dashboard
├── data/samples/      # sample nmap XML
├── lab/LAB_SETUP.md   # lab build guide
├── docs/PURPLE_TEAM.md
├── tests/             # 27 tests (pytest)
└── scope.yaml
```

## Tests

```bash
pytest -q
```

Covers scope enforcement (out-of-scope, excluded hosts, oversize ranges,
missing scope file), parsing (live hosts only, XML entity attack blocked),
rules (known CVEs, de-duplication, confidence levels), the hallucination
verifier and report rendering.

## Roadmap

- [ ] HTML/PDF report export
- [ ] Local NVD feed to extend version → CVE matching
- [ ] Suricata sensor in the lab and automatic detection coverage table
- [ ] Compare local models (Llama 3, Mistral, Qwen) on summary accuracy

## Legal

For use **only on systems you own or are explicitly authorised in writing to
test**. Unauthorised access to computer systems is a criminal offence
(in France: Code pénal, art. 323-1 and following). The scope check is a
safeguard, not a permission.

## Author

**Mehdi Guellaf** — Cybersecurity student @ ESILV (Paris La Défense)
