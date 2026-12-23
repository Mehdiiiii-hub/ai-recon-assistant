"""Tests for scope enforcement, parsing, rules, AI verification and reporting."""

from pathlib import Path

import pytest

from recon.ai import AiSummary, verify_against_findings
from recon.parser import parse_nmap_xml
from recon.report import render_report
from recon.rules import analyze, severity_counts
from recon.scanner import build_command
from recon.scope import Scope, ScopeError

ROOT = Path(__file__).parent.parent
SAMPLE = ROOT / "data" / "samples" / "lab_scan.xml"


@pytest.fixture
def scope(tmp_path) -> Scope:
    f = tmp_path / "scope.yaml"
    f.write_text("engagement: test\nallowed:\n  - 192.168.56.0/24\nexcluded:\n  - 192.168.56.1\n")
    return Scope.load(f)


@pytest.fixture(scope="module")
def scan():
    return parse_nmap_xml(SAMPLE)


@pytest.fixture(scope="module")
def findings(scan):
    return analyze(scan)


# --- Scope -----------------------------------------------------------------

def test_scope_accepts_host_and_subnet(scope):
    assert scope.check("192.168.56.102").num_addresses == 1
    assert scope.check("192.168.56.0/24").num_addresses == 256
    assert scope.check("192.168.56.128/25").num_addresses == 128


@pytest.mark.parametrize("target", ["8.8.8.8", "192.168.57.10", "192.168.0.0/16", "10.0.0.0/8"])
def test_scope_refuses_out_of_scope(scope, target):
    with pytest.raises(ScopeError):
        scope.check(target)


def test_scope_refuses_excluded_host(scope):
    with pytest.raises(ScopeError, match="excluded"):
        scope.check("192.168.56.1")


def test_scope_file_required(tmp_path):
    with pytest.raises(ScopeError):
        Scope.load(tmp_path / "missing.yaml")


def test_empty_scope_refused(tmp_path):
    f = tmp_path / "scope.yaml"
    f.write_text("engagement: x\nallowed: []\n")
    with pytest.raises(ScopeError):
        Scope.load(f)


def test_nmap_command_has_exclusions_and_no_shell(scope, tmp_path):
    cmd = build_command("192.168.56.0/24", "standard", scope, tmp_path / "out.xml")
    assert cmd[0] == "nmap"
    assert "--exclude" in cmd and "192.168.56.1/32" in cmd
    assert cmd[-1] == "192.168.56.0/24"


def test_nmap_command_refuses_out_of_scope(scope, tmp_path):
    with pytest.raises(ScopeError):
        build_command("1.1.1.1", "quick", scope, tmp_path / "out.xml")


# --- Parser ----------------------------------------------------------------

def test_parser_keeps_only_live_hosts_and_open_ports(scan):
    assert [h.address for h in scan.hosts] == ["192.168.56.102", "192.168.56.105"]
    assert len(scan.hosts[0].services) == 24
    assert scan.hosts[0].hostname == "metasploitable.localdomain"
    assert "smb-os-discovery" in scan.hosts[0].scripts


def test_parser_rejects_non_nmap_xml():
    with pytest.raises(ValueError):
        parse_nmap_xml("<html><body>hello</body></html>")


def test_parser_blocks_xml_entity_attacks():
    evil = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">'
            '<!ENTITY b "&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>')
    with pytest.raises(Exception):
        parse_nmap_xml(evil)


# --- Rules -----------------------------------------------------------------

def _by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


def test_known_critical_vulnerabilities_detected(findings):
    assert _by_rule(findings, "R001")[0].cve == ["CVE-2011-2523"]
    samba = _by_rule(findings, "R002")
    assert len(samba) == 1 and samba[0].port == 445  # reported once per host
    assert _by_rule(findings, "R005")[0].port == 1524


def test_findings_are_sorted_by_severity(findings):
    order = ["Critical", "High", "Medium", "Low", "Info"]
    ranks = [order.index(f.severity) for f in findings]
    assert ranks == sorted(ranks)


def test_x11_access_denied_is_not_reported(findings):
    assert not _by_rule(findings, "R013")


def test_cleartext_ftp_not_duplicated_on_backdoored_port(findings):
    ftp = _by_rule(findings, "R008")
    assert [f.port for f in ftp] == [2121]


def test_smb_signing_on_both_hosts(findings):
    assert {f.host for f in _by_rule(findings, "R016")} == {"192.168.56.102", "192.168.56.105"}


def test_unrealircd_needs_verification(findings):
    assert _by_rule(findings, "R003")[0].confidence == "Needs verification"


def test_severity_counts(findings):
    counts = severity_counts(findings)
    assert counts["Critical"] == 3
    assert sum(counts.values()) == len(findings)


# --- AI verification -------------------------------------------------------

def test_ai_verification_accepts_grounded_text(scan, findings):
    text = "192.168.56.102 runs vsftpd (CVE-2011-2523), mapped to T1190. Range 192.168.56.0/24."
    assert verify_against_findings(text, scan, findings) == []


def test_ai_verification_flags_hallucinations(scan, findings):
    text = "Also vulnerable to CVE-2017-0144 (EternalBlue) via T1021.002 on 192.168.56.200."
    warnings = verify_against_findings(text, scan, findings)
    assert len(warnings) == 3
    assert any("CVE-2017-0144" in w for w in warnings)


# --- Report ----------------------------------------------------------------

def test_report_without_ai(scan, findings):
    report = render_report(scan, findings, None, "Home lab", "disabled with --no-ai")
    assert "# Network Reconnaissance Report" in report
    assert "**Overall risk:** 🟥 **Critical**" in report
    assert "F-001" in report and "CVE-2011-2523" in report
    assert "AI summary not generated: disabled with --no-ai" in report


def test_report_shows_ai_warnings(scan, findings):
    summary = AiSummary(text="### Executive summary\nBad.", model="llama3",
                        warnings=["CVE-2099-0001 was mentioned by the AI but not detected"])
    report = render_report(scan, findings, summary)
    assert "AI output verification" in report and "CVE-2099-0001" in report


def test_ai_verification_flags_unknown_finding_id(scan, findings):
    warnings = verify_against_findings("Fix F-001 and F-099 first.", scan, findings)
    assert any("F-099" in w and "does not exist" in w for w in warnings)


def test_ai_verification_flags_bad_prioritisation(scan, findings):
    # Real llama3 output: it ranked a Medium (F-013) and skipped the High findings.
    text = "1. F-001 2. F-002 3. F-003 4. F-005 5. F-013"
    warnings = verify_against_findings(text, scan, findings)
    prio = [w for w in warnings if w.startswith("Prioritisation")]
    assert prio and "F-004" in prio[0] and "F-012" in prio[0]


def test_ai_verification_accepts_severity_ordered_priorities(scan, findings):
    assert verify_against_findings("1. F-001 2. F-002 3. F-003", scan, findings) == []
