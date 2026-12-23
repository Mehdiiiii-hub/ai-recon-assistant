"""LLM-written summary, grounded in and checked against the rules engine.

The model receives only the structured findings, is told not to add facts,
and its answer is then verified: any CVE, ATT&CK technique or IP address it
mentions that the rules engine did not produce is flagged in the report.
"""

import os
import re
from dataclasses import dataclass, field

from dotenv import load_dotenv

from recon.models import Finding, ScanResult

load_dotenv()

SYSTEM_PROMPT = """You are a senior penetration tester writing the summary section of a \
report for an authorised lab assessment.

Strict rules:
- Use ONLY the findings provided. Do not add CVEs, versions, hosts, ports or \
ATT&CK techniques that are not in the input.
- Findings marked "Needs verification" must be described as unconfirmed.
- Stay at the level of risk and remediation. Do not write exploit code or \
step-by-step exploitation instructions.

Write in English, in Markdown, with exactly these three sections:
### Executive summary
3 to 5 sentences for a non-technical manager: overall risk level, most \
exposed host, and the main business impact.
### Attack path
How an attacker could chain the findings, at a high level (e.g. "anonymous \
access -> backdoored service -> full control of host X"). One short paragraph.
### Remediation priorities
A numbered list of the 5 most important actions, most urgent first, each \
referencing the finding IDs it fixes (e.g. F-001)."""

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_ATTACK = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_FINDING_ID = re.compile(r"\bF-(\d{3})\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b(?!/\d)")  # not CIDR ranges


@dataclass
class AiSummary:
    text: str
    warnings: list[str] = field(default_factory=list)
    model: str = ""


def findings_to_prompt(scan: ScanResult, findings: list[Finding]) -> str:
    hosts = "\n".join(
        f"- {h.address} ({h.hostname or 'no hostname'}, {h.os or 'OS unknown'}): "
        f"{len(h.services)} open ports"
        for h in scan.hosts
    )
    items = "\n".join(
        f"- F-{i:03d} [{f.severity}] {f.title} on {f.location} | "
        f"CVE: {', '.join(f.cve) or 'none'} | ATT&CK: {', '.join(f.attack) or 'none'} | "
        f"Confidence: {f.confidence} | Evidence: {f.evidence}"
        for i, f in enumerate(findings, start=1)
    )
    return f"Hosts:\n{hosts}\n\nFindings:\n{items}"


def verify_against_findings(text: str, scan: ScanResult, findings: list[Finding]) -> list[str]:
    """List identifiers the model mentioned that the rules engine did not produce."""
    known_cves = {c.upper() for f in findings for c in f.cve}
    known_attack = {a for f in findings for a in f.attack}
    known_ips = {h.address for h in scan.hosts}

    warnings = []
    for cve in sorted({c.upper() for c in _CVE.findall(text)} - known_cves):
        warnings.append(f"{cve} was mentioned by the AI but not detected by the rules engine.")
    for tid in sorted(set(_ATTACK.findall(text)) - known_attack):
        warnings.append(f"ATT&CK {tid} was mentioned by the AI but is not mapped to any finding.")
    for ip in sorted(set(_IPV4.findall(text)) - known_ips):
        warnings.append(f"IP {ip} was mentioned by the AI but is not a scanned host.")
    for num in sorted({int(n) for n in _FINDING_ID.findall(text)}):
        if not 1 <= num <= len(findings):
            warnings.append(f"Finding F-{num:03d} was cited by the AI but does not exist.")

    # The model must not rank a lower-severity finding above a higher one
    # that it left out of its priorities.
    order = ["Critical", "High", "Medium", "Low", "Info"]
    cited = {int(n) for n in _FINDING_ID.findall(text) if 1 <= int(n) <= len(findings)}
    if cited:
        lowest_cited = max(order.index(findings[n - 1].severity) for n in cited)
        skipped = [f"F-{i:03d}" for i, f in enumerate(findings, start=1)
                   if i not in cited and order.index(f.severity) < lowest_cited]
        if skipped:
            warnings.append(
                "Prioritisation: the AI cited lower-severity findings but left out "
                f"more severe ones ({', '.join(skipped)}). Review the remediation order."
            )
    return warnings


def summarize(scan: ScanResult, findings: list[Finding]) -> AiSummary:
    """Ask the local Ollama model for a summary. Raises RuntimeError if unavailable."""
    try:
        from langchain_core.messages import HumanMessage, SystemMessage
        from langchain_ollama import ChatOllama
    except ImportError as exc:
        raise RuntimeError("langchain-ollama is not installed.") from exc

    model = os.getenv("OLLAMA_MODEL", "llama3")
    llm = ChatOllama(
        base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
        model=model,
        temperature=0.1,
    )
    try:
        response = llm.invoke([
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=findings_to_prompt(scan, findings)),
        ])
    except Exception as exc:  # connection refused, model not pulled, ...
        raise RuntimeError(f"Ollama call failed: {exc}") from exc

    text = str(response.content).strip()
    return AiSummary(text=text, warnings=verify_against_findings(text, scan, findings), model=model)
