"""AI Recon Assistant — Streamlit dashboard.

The dashboard analyzes nmap XML files. Scanning itself is done from the CLI
(`python -m recon scan ...`) so that launching traffic against a network is
always an explicit, scope-checked, logged action.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import streamlit as st

from recon import ai
from recon.parser import parse_nmap_xml
from recon.report import render_report
from recon.rules import analyze, severity_counts
from recon.scope import Scope, ScopeError

SAMPLE = ROOT / "data" / "samples" / "lab_scan.xml"

st.set_page_config(page_title="AI Recon Assistant", page_icon="🎯", layout="wide")
st.title("🎯 AI Recon Assistant")
st.caption("Local AI-assisted network reconnaissance — nmap + rules engine + Ollama")

try:
    scope = Scope.load(ROOT / "scope.yaml")
    st.sidebar.success(f"**Scope:** {scope.engagement}")
    st.sidebar.markdown("**Allowed:** " + ", ".join(f"`{n}`" for n in scope.allowed))
    if scope.excluded:
        st.sidebar.markdown("**Excluded:** " + ", ".join(f"`{n}`" for n in scope.excluded))
except ScopeError as exc:
    scope = None
    st.sidebar.error(str(exc))

st.sidebar.markdown("---")
st.sidebar.markdown("**Scan from the terminal:**")
st.sidebar.code("python -m recon scan 192.168.56.0/24", language="bash")

source = st.radio("Scan source", ["Sample lab scan", "Upload nmap XML (-oX)"], horizontal=True)
if source == "Sample lab scan":
    xml_text = SAMPLE.read_text(encoding="utf-8")
else:
    uploaded = st.file_uploader("nmap XML file", type=["xml"])
    if not uploaded:
        st.stop()
    xml_text = uploaded.read().decode("utf-8", errors="replace")

try:
    scan = parse_nmap_xml(xml_text)
except Exception as exc:
    st.error(f"Could not parse this file as nmap XML: {exc}")
    st.stop()

findings = analyze(scan)
counts = severity_counts(findings)

if scope:
    outside = [h.address for h in scan.hosts if not scope.contains(h.address)]
    if outside:
        st.warning("Hosts outside the configured scope: " + ", ".join(outside))

cols = st.columns(5)
cols[0].metric("Live hosts", len(scan.hosts))
cols[1].metric("🟥 Critical", counts["Critical"])
cols[2].metric("🟧 High", counts["High"])
cols[3].metric("🟨 Medium", counts["Medium"])
cols[4].metric("Open ports", sum(len(h.services) for h in scan.hosts))

tab_hosts, tab_findings, tab_report = st.tabs(["🖥️ Hosts", "🚨 Findings", "📄 Report"])

with tab_hosts:
    for h in scan.hosts:
        n = sum(1 for f in findings if f.host == h.address)
        with st.expander(f"{h.address} — {h.hostname or 'no hostname'} — {h.os or 'OS unknown'} "
                         f"({len(h.services)} ports, {n} findings)", expanded=len(scan.hosts) == 1):
            st.dataframe(
                [{"Port": f"{s.port}/{s.protocol}", "Service": s.name, "Version": s.banner}
                 for s in h.services],
                width="stretch", hide_index=True,
            )

with tab_findings:
    levels = st.multiselect("Severity", ["Critical", "High", "Medium", "Low", "Info"],
                            default=["Critical", "High", "Medium"])
    for i, f in enumerate(findings, start=1):
        if f.severity not in levels:
            continue
        label = f"F-{i:03d} · {f.severity} · {f.title} · {f.location}"
        with st.expander(label):
            st.markdown(f"**Confidence:** {f.confidence}")
            if f.cve:
                st.markdown("**CVE:** " + ", ".join(f.cve))
            if f.attack:
                st.markdown("**MITRE ATT&CK:** " + ", ".join(f.attack))
            st.code(f.evidence, language=None)
            st.markdown(f"**Description.** {f.description}")
            st.markdown(f"**Remediation.** {f.remediation}")

with tab_report:
    engagement = scope.engagement if scope else "Lab assessment"
    use_ai = st.checkbox("Add AI summary (local Ollama)", value=True)
    if st.button("📄 Generate report", type="primary"):
        summary, error = None, None
        if use_ai:
            with st.spinner("Local model is writing the summary..."):
                try:
                    summary = ai.summarize(scan, findings)
                except RuntimeError as exc:
                    error = str(exc)
                    st.warning(f"AI summary skipped: {error}")
        st.session_state.report = render_report(scan, findings, summary, engagement, error)

    if "report" in st.session_state:
        st.download_button("⬇️ Download report (.md)", st.session_state.report,
                           file_name="recon_report.md", mime="text/markdown")
        st.markdown(st.session_state.report)
