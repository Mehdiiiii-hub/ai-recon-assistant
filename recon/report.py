"""Render a penetration test report in Markdown."""

from datetime import datetime

from recon.ai import AiSummary
from recon.models import Finding, ScanResult
from recon.rules import severity_counts

_BADGE = {"Critical": "🟥", "High": "🟧", "Medium": "🟨", "Low": "🟦", "Info": "⬜"}


def _overall_risk(counts: dict[str, int]) -> str:
    for level in ("Critical", "High", "Medium", "Low"):
        if counts[level]:
            return level
    return "Info"


def render_report(scan: ScanResult, findings: list[Finding],
                  ai: AiSummary | None = None, engagement: str = "Lab assessment",
                  ai_error: str | None = None) -> str:
    counts = severity_counts(findings)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    out: list[str] = []
    w = out.append

    w("# Network Reconnaissance Report")
    w("")
    w(f"**Engagement:** {engagement}  ")
    w(f"**Report generated:** {now}  ")
    w(f"**Scan started:** {scan.started or 'unknown'} (nmap {scan.nmap_version or '?'})  ")
    w(f"**Scan command:** `{scan.args or 'unknown'}`  ")
    w(f"**Overall risk:** {_BADGE[_overall_risk(counts)]} **{_overall_risk(counts)}**")
    w("")
    w("> Authorised testing only. This report covers systems listed in the "
      "engagement scope; findings come from service banners and nmap scripts "
      "and have not been exploited.")
    w("")

    w("## 1. Risk overview")
    w("")
    w("| Severity | Findings |")
    w("|---|---|")
    for level in ("Critical", "High", "Medium", "Low", "Info"):
        w(f"| {_BADGE[level]} {level} | {counts[level]} |")
    w("")

    w("## 2. AI analysis")
    w("")
    if ai:
        w(f"*Generated locally by `{ai.model}` from the findings below. "
          "Identifiers it mentions were checked against the rules engine.*")
        w("")
        w(ai.text)
        w("")
        if ai.warnings:
            w("> ⚠️ **AI output verification** — the model mentioned identifiers "
              "the rules engine did not produce. Treat them as unverified:")
            for warning in ai.warnings:
                w(f"> - {warning}")
        else:
            w("> ✅ **AI output verification:** every CVE, ATT&CK ID and IP in this "
              "section matches the findings.")
    else:
        w(f"*AI summary not generated{': ' + ai_error if ai_error else ''}.*")
    w("")

    w("## 3. Host inventory")
    w("")
    w("| Host | Hostname | OS (nmap guess) | Open ports | Findings |")
    w("|---|---|---|---|---|")
    for h in scan.hosts:
        n = sum(1 for f in findings if f.host == h.address)
        ports = ", ".join(str(s.port) for s in h.services) or "—"
        w(f"| {h.address} | {h.hostname or '—'} | {h.os or '—'} | {ports} | {n} |")
    w("")

    w("## 4. Findings summary")
    w("")
    w("| ID | Severity | Finding | Location | CVE | Confidence |")
    w("|---|---|---|---|---|---|")
    for i, f in enumerate(findings, start=1):
        w(f"| F-{i:03d} | {_BADGE[f.severity]} {f.severity} | {f.title} | "
          f"{f.location} | {', '.join(f.cve) or '—'} | {f.confidence} |")
    w("")

    w("## 5. Detailed findings")
    w("")
    for i, f in enumerate(findings, start=1):
        w(f"### F-{i:03d} — {f.title}")
        w("")
        w(f"- **Severity:** {_BADGE[f.severity]} {f.severity}")
        w(f"- **Location:** `{f.location}`")
        w(f"- **Confidence:** {f.confidence}")
        if f.cve:
            links = ", ".join(f"[{c}](https://nvd.nist.gov/vuln/detail/{c})" for c in f.cve)
            w(f"- **CVE:** {links}")
        if f.attack:
            links = ", ".join(
                f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)"
                for t in f.attack
            )
            w(f"- **MITRE ATT&CK:** {links}")
        w(f"- **Evidence:** `{f.evidence}`")
        w("")
        w(f"**Description.** {f.description}")
        w("")
        w(f"**Remediation.** {f.remediation}")
        w("")

    w("## 6. Methodology and limitations")
    w("")
    w("1. Target validated against `scope.yaml` (allow-list, exclusions passed to nmap).")
    w("2. Service and version detection with nmap; default NSE scripts where enabled.")
    w("3. Findings produced by a deterministic rules engine mapping banners to "
      "known vulnerabilities, CVEs and MITRE ATT&CK techniques.")
    w("4. Summary written by a local LLM (Ollama) from those findings only, then "
      "automatically checked for identifiers not present in the findings.")
    w("")
    w("Limitations: version banners can be wrong or backported by distributions; "
      "findings marked *Needs verification* must be confirmed manually. No "
      "exploitation was performed.")
    w("")
    return "\n".join(out)
