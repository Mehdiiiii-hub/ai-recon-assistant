"""Deterministic rules engine: turns services into findings.

Every CVE and ATT&CK ID in the final report comes from here, never from the
LLM. The model only summarises what these rules found, and its output is
checked against them (see recon/ai.py).

Each rule declares how sure it is:
- "Confirmed by version": the banner matches a known vulnerable release.
- "Likely": the exposure is real but impact depends on configuration.
- "Needs verification": the service is present, the version is not conclusive.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from recon.models import Finding, Host, ScanResult, Service


@dataclass
class Rule:
    rule_id: str
    title: str
    severity: str
    description: str
    remediation: str
    matcher: Callable[[Host, Service], str | None]  # returns evidence or None
    cve: list[str] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)
    confidence: str = "Likely"


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", version)[:3])


def _has(service: Service, *words: str) -> bool:
    text = f"{service.name} {service.product}".lower()
    return any(w in text for w in words)


# --- Matchers ---------------------------------------------------------------

def _vsftpd_234(h: Host, s: Service) -> str | None:
    if "vsftpd" in s.product.lower() and s.version.strip() == "2.3.4":
        return f"Banner: {s.banner}"
    return None


_SAMBA_RE = re.compile(r"Samba (3\.0\.(\d+))", re.IGNORECASE)


def _samba_usermap(h: Host, s: Service) -> str | None:
    if s.port not in (139, 445):
        return None
    if s.port == 139 and any(o.port == 445 for o in h.services):
        return None  # report once per host, on 445
    for text in (s.banner, *h.scripts.values(), *s.scripts.values()):
        m = _SAMBA_RE.search(text)
        if m and 0 <= int(m.group(2)) <= 25:  # 3.0.0 to 3.0.25rc3
            return f"Samba version reported: {m.group(1)}"
    return None


def _unrealircd(h: Host, s: Service) -> str | None:
    if "unrealircd" in s.product.lower():
        return f"Banner: {s.banner or 'UnrealIRCd'} (exact version not confirmed by banner)"
    return None


def _distccd(h: Host, s: Service) -> str | None:
    if _has(s, "distcc"):
        return f"distccd listening on {s.port}/{s.protocol} ({s.banner or 'no banner'})"
    return None


def _bindshell(h: Host, s: Service) -> str | None:
    if s.name in ("bindshell", "ingreslock") or "root shell" in s.banner.lower():
        return f"Port {s.port}: {s.name} {s.banner}".strip()
    return None


def _telnet(h: Host, s: Service) -> str | None:
    return f"telnet on {s.port}/{s.protocol} ({s.banner})" if s.name == "telnet" else None


def _ftp_anonymous(h: Host, s: Service) -> str | None:
    out = s.scripts.get("ftp-anon", "")
    if "anonymous ftp login allowed" in out.lower():
        return out.splitlines()[0].strip()
    return None


def _ftp_cleartext(h: Host, s: Service) -> str | None:
    return f"FTP on {s.port}/{s.protocol} ({s.banner})" if s.name == "ftp" else None


def _r_services(h: Host, s: Service) -> str | None:
    if s.port in (512, 513, 514) and s.name in ("exec", "login", "shell", "rsh", "rlogin", "rexec"):
        return f"{s.name} on {s.port}/{s.protocol}"
    return None


def _nfs(h: Host, s: Service) -> str | None:
    if s.name in ("nfs", "nfs_acl") or s.port == 2049:
        return f"NFS on {s.port}/{s.protocol} ({s.banner})"
    return None


def _database(h: Host, s: Service) -> str | None:
    if _has(s, "mysql", "postgresql", "ms-sql", "mssql", "mongodb", "redis"):
        return f"{s.name} on {s.port}/{s.protocol} ({s.banner})"
    return None


def _vnc(h: Host, s: Service) -> str | None:
    if s.name == "vnc":
        info = s.scripts.get("vnc-info", "")
        return f"VNC on {s.port} ({s.banner}). {info.splitlines()[0] if info else ''}".strip()
    return None


def _x11_open(h: Host, s: Service) -> str | None:
    if s.name == "X11" and "denied" not in s.extrainfo.lower():
        return f"X11 on {s.port} ({s.extrainfo or 'access control not reported'})"
    return None


def _java_rmi(h: Host, s: Service) -> str | None:
    return f"Java RMI on {s.port} ({s.banner})" if s.name in ("java-rmi", "rmiregistry") else None


def _tomcat(h: Host, s: Service) -> str | None:
    if s.name == "ajp13" or any(w in s.product.lower() for w in ("tomcat", "coyote", "jserv")):
        return f"{s.name} {s.banner} on {s.port}".strip()
    return None


def _smb_signing(h: Host, s: Service) -> str | None:
    if s.port != 445:
        return None
    for key in ("smb2-security-mode", "smb-security-mode"):
        out = h.scripts.get(key, "")
        if re.search(r"not required|disabled", out, re.IGNORECASE):
            return f"{key}: {' '.join(out.split())}"
    return None


def _rdp(h: Host, s: Service) -> str | None:
    return f"RDP on {s.port} ({s.banner})" if s.name == "ms-wbt-server" else None


def _old_openssh(h: Host, s: Service) -> str | None:
    if "openssh" in s.product.lower() and s.version:
        v = _version_tuple(s.version)
        if v and v < (7, 4):
            return f"Banner: {s.banner}"
    return None


def _apache_22(h: Host, s: Service) -> str | None:
    if "apache httpd" in s.product.lower() and s.version.startswith("2.2"):
        return f"Banner: {s.banner}"
    return None


# --- Rule catalogue -----------------------------------------------------------

RULES: list[Rule] = [
    Rule("R001", "vsftpd 2.3.4 backdoored release", "Critical",
         "This vsftpd 2.3.4 build is the trojaned release from 2011: a crafted "
         "username opens a root shell on port 6200 without authentication.",
         "Replace vsftpd with a current version from the distribution repository "
         "and treat the host as compromised until rebuilt.",
         _vsftpd_234, cve=["CVE-2011-2523"], attack=["T1190"],
         confidence="Confirmed by version"),
    Rule("R002", "Samba 'username map script' command injection", "Critical",
         "Samba 3.0.0 to 3.0.25rc3 passes unsanitised usernames to a shell when "
         "'username map script' is set, allowing remote command execution.",
         "Upgrade Samba to a supported release and disable 'username map script'.",
         _samba_usermap, cve=["CVE-2007-2447"], attack=["T1190", "T1210"],
         confidence="Confirmed by version"),
    Rule("R003", "UnrealIRCd service (backdoored 3.2.8.1 releases exist)", "High",
         "Some UnrealIRCd 3.2.8.1 archives distributed in 2009-2010 contained a "
         "backdoor allowing command execution. The banner does not prove which "
         "build is installed.",
         "Verify the installed build's checksum against the vendor; upgrade or "
         "remove the IRC daemon if it is not needed.",
         _unrealircd, cve=["CVE-2010-2075"], attack=["T1190"],
         confidence="Needs verification"),
    Rule("R004", "distccd exposed to the network", "High",
         "distccd executes compiler jobs for remote clients. Without access "
         "restrictions it allows arbitrary command execution.",
         "Disable distccd or restrict it with --allow to trusted build hosts only.",
         _distccd, cve=["CVE-2004-2687"], attack=["T1210"]),
    Rule("R005", "Unauthenticated shell listening on a port", "Critical",
         "A service answers with a shell without authentication. This is a "
         "backdoor and indicates the host is already compromised.",
         "Isolate the host, investigate how the listener was installed, and rebuild it.",
         _bindshell, attack=["T1059"], confidence="Confirmed by version"),
    Rule("R006", "Telnet enabled (cleartext credentials)", "High",
         "Telnet sends credentials and session data in clear text, readable by "
         "anyone on the network path.",
         "Disable telnet and use SSH with key-based authentication.",
         _telnet, attack=["T1040", "T1021"]),
    Rule("R007", "Anonymous FTP login allowed", "High",
         "Anyone can log in to the FTP server without credentials.",
         "Disable anonymous access (anonymous_enable=NO for vsftpd) unless the "
         "share is intentionally public and read-only.",
         _ftp_anonymous, attack=["T1078"], confidence="Confirmed by version"),
    Rule("R008", "FTP service (cleartext protocol)", "Medium",
         "FTP transmits credentials and files without encryption.",
         "Replace FTP with SFTP, or enforce FTPS if FTP is required.",
         _ftp_cleartext, attack=["T1040"]),
    Rule("R009", "Berkeley r-services enabled (rexec/rlogin/rsh)", "High",
         "r-services rely on host-based trust (.rhosts) and send data in clear "
         "text; misconfigurations allow login without a password.",
         "Disable rexec, rlogin and rsh entirely; use SSH.",
         _r_services, attack=["T1021"]),
    Rule("R010", "NFS service exposed", "Medium",
         "NFS exports may be mountable by any host, exposing files and, with "
         "no_root_squash, allowing privilege escalation.",
         "Run 'showmount -e' to review exports; restrict them to specific hosts "
         "and enable root_squash.",
         _nfs, attack=["T1039"], confidence="Needs verification"),
    Rule("R011", "Database service reachable from the network", "Medium",
         "The database listens on a network interface. Default or empty "
         "credentials would give direct data access.",
         "Bind the database to localhost or a management network, enforce "
         "strong credentials, and firewall the port.",
         _database, attack=["T1190", "T1078"], confidence="Needs verification"),
    Rule("R012", "VNC remote desktop exposed", "High",
         "VNC authentication is limited to 8-character passwords with weak "
         "DES-based challenge-response and is a frequent brute force target.",
         "Disable VNC or tunnel it through SSH/VPN; never expose it directly.",
         _vnc, attack=["T1021.005", "T1110"]),
    Rule("R013", "X11 server accepting remote connections", "High",
         "An open X11 server lets remote clients capture the screen and "
         "keystrokes of the logged-in user.",
         "Start X with -nolisten tcp and use SSH X11 forwarding when needed.",
         _x11_open, attack=["T1056.001", "T1113"], confidence="Needs verification"),
    Rule("R014", "Java RMI registry exposed", "High",
         "An exposed RMI registry with a permissive configuration can allow "
         "loading remote classes and executing code.",
         "Firewall the RMI port, disable remote class loading, and update the JVM.",
         _java_rmi, attack=["T1210"], confidence="Needs verification"),
    Rule("R015", "Apache Tomcat / AJP connector exposed", "Medium",
         "Tomcat's manager application is often left with default credentials, "
         "which allows deploying arbitrary WAR files.",
         "Remove or restrict /manager, change default credentials, and disable "
         "the AJP connector if unused.",
         _tomcat, attack=["T1190", "T1078.001"], confidence="Needs verification"),
    Rule("R016", "SMB signing not required", "Medium",
         "Without mandatory SMB signing an attacker on the network can relay "
         "NTLM authentication to this host.",
         "Enable 'Microsoft network server: Digitally sign communications (always)' "
         "through Group Policy.",
         _smb_signing, attack=["T1557.001"], confidence="Confirmed by version"),
    Rule("R017", "RDP exposed", "Medium",
         "RDP is a primary target for credential brute force and has a history "
         "of critical pre-authentication vulnerabilities.",
         "Restrict RDP to a VPN or jump host, enforce Network Level "
         "Authentication and account lockout.",
         _rdp, attack=["T1021.001", "T1110"]),
    Rule("R018", "Outdated OpenSSH version", "Medium",
         "This OpenSSH release is far behind current versions and lacks years "
         "of security fixes.",
         "Upgrade OpenSSH from the distribution's supported repositories.",
         _old_openssh, attack=["T1190"], confidence="Confirmed by version"),
    Rule("R019", "End-of-life Apache httpd 2.2", "Medium",
         "Apache httpd 2.2 reached end of life in 2017 and no longer receives "
         "security updates.",
         "Migrate to a supported Apache httpd 2.4 release.",
         _apache_22, attack=["T1190"], confidence="Confirmed by version"),
]


def analyze(scan: ScanResult, rules: list[Rule] | None = None) -> list[Finding]:
    """Run every rule against every open service and return sorted findings."""
    findings = []
    for host in scan.hosts:
        for service in host.services:
            for rule in rules or RULES:
                evidence = rule.matcher(host, service)
                if evidence:
                    findings.append(Finding(
                        rule_id=rule.rule_id, title=rule.title, severity=rule.severity,
                        host=host.address, port=service.port,
                        description=rule.description, remediation=rule.remediation,
                        evidence=evidence, cve=list(rule.cve), attack=list(rule.attack),
                        confidence=rule.confidence,
                    ))
    # A cleartext-FTP finding is redundant when a stronger FTP finding exists.
    strong_ftp = {(f.host, f.port) for f in findings if f.rule_id in ("R001", "R007")}
    findings = [f for f in findings
                if not (f.rule_id == "R008" and (f.host, f.port) in strong_ftp)]
    return sorted(findings, key=lambda f: f.sort_key)


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in ("Critical", "High", "Medium", "Low", "Info")}
    for f in findings:
        counts[f.severity] += 1
    return counts
