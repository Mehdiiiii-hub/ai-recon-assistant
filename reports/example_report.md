# Network Reconnaissance Report

**Engagement:** Home lab - VirtualBox host-only network  
**Report generated:** 2026-12-23 02:30  
**Scan started:** Tue Dec 22 10:20:00 2026 (nmap 7.95)  
**Scan command:** `nmap -sV -sC -T4 -oX lab_scan.xml 192.168.56.0/24`  
**Overall risk:** 🟥 **Critical**

> Authorised testing only. This report covers systems listed in the engagement scope; findings come from service banners and nmap scripts and have not been exploited.

## 1. Risk overview

| Severity | Findings |
|---|---|
| 🟥 Critical | 3 |
| 🟧 High | 9 |
| 🟨 Medium | 11 |
| 🟦 Low | 0 |
| ⬜ Info | 0 |

## 2. AI analysis

*Generated locally by `llama3` from the findings below. Identifiers it mentions were checked against the rules engine.*

### Executive summary

The authorized lab assessment revealed a high-risk environment with multiple critical vulnerabilities. The most exposed host is 192.168.56.102, with 24 open ports. The main business impact is the potential for unauthorized access and control of sensitive data. The overall risk level is critical, with multiple findings indicating a high likelihood of exploitation.

### Attack path

An attacker could chain the findings by exploiting the backdoored vsftpd service on port 21 to gain initial access. From there, they could use the Samba 'username map script' command injection to escalate privileges and move laterally. The unauthenticated shell listening on port 1524 could provide a means to maintain persistence, while the anonymous FTP login and Telnet enabled services could facilitate further exploitation.

### Remediation priorities

1. F-001: Fix the backdoored vsftpd service on 192.168.56.102:21 (F-001)
2. F-002: Patch the Samba 'username map script' command injection on 192.168.56.102:445 (F-002)
3. F-003: Disable the unauthenticated shell listening on port 1524 on 192.168.56.102 (F-003)
4. F-005: Disable Telnet enabled services on 192.168.56.102:23 (F-005)
5. F-013: Update OpenSSH version on 192.168.56.102:22 (F-013)

> ⚠️ **AI output verification** — the model mentioned identifiers the rules engine did not produce. Treat them as unverified:
> - Prioritisation: the AI cited lower-severity findings but left out more severe ones (F-004, F-006, F-007, F-008, F-009, F-010, F-011, F-012). Review the remediation order.

## 3. Host inventory

| Host | Hostname | OS (nmap guess) | Open ports | Findings |
|---|---|---|---|---|
| 192.168.56.102 | metasploitable.localdomain | Linux 2.6.9 - 2.6.33 | 21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 1099, 1524, 2049, 2121, 3306, 3632, 5432, 5900, 6000, 6667, 8009, 8180 | 21 |
| 192.168.56.105 | WIN10-LAB | Microsoft Windows 10 1709 - 21H2 | 135, 139, 445, 3389, 5357 | 2 |

## 4. Findings summary

| ID | Severity | Finding | Location | CVE | Confidence |
|---|---|---|---|---|---|
| F-001 | 🟥 Critical | vsftpd 2.3.4 backdoored release | 192.168.56.102:21 | CVE-2011-2523 | Confirmed by version |
| F-002 | 🟥 Critical | Samba 'username map script' command injection | 192.168.56.102:445 | CVE-2007-2447 | Confirmed by version |
| F-003 | 🟥 Critical | Unauthenticated shell listening on a port | 192.168.56.102:1524 | — | Confirmed by version |
| F-004 | 🟧 High | Anonymous FTP login allowed | 192.168.56.102:21 | — | Confirmed by version |
| F-005 | 🟧 High | Telnet enabled (cleartext credentials) | 192.168.56.102:23 | — | Likely |
| F-006 | 🟧 High | Berkeley r-services enabled (rexec/rlogin/rsh) | 192.168.56.102:512 | — | Likely |
| F-007 | 🟧 High | Berkeley r-services enabled (rexec/rlogin/rsh) | 192.168.56.102:513 | — | Likely |
| F-008 | 🟧 High | Berkeley r-services enabled (rexec/rlogin/rsh) | 192.168.56.102:514 | — | Likely |
| F-009 | 🟧 High | Java RMI registry exposed | 192.168.56.102:1099 | — | Needs verification |
| F-010 | 🟧 High | distccd exposed to the network | 192.168.56.102:3632 | CVE-2004-2687 | Likely |
| F-011 | 🟧 High | VNC remote desktop exposed | 192.168.56.102:5900 | — | Likely |
| F-012 | 🟧 High | UnrealIRCd service (backdoored 3.2.8.1 releases exist) | 192.168.56.102:6667 | CVE-2010-2075 | Needs verification |
| F-013 | 🟨 Medium | Outdated OpenSSH version | 192.168.56.102:22 | — | Confirmed by version |
| F-014 | 🟨 Medium | End-of-life Apache httpd 2.2 | 192.168.56.102:80 | — | Confirmed by version |
| F-015 | 🟨 Medium | SMB signing not required | 192.168.56.102:445 | — | Confirmed by version |
| F-016 | 🟨 Medium | NFS service exposed | 192.168.56.102:2049 | — | Needs verification |
| F-017 | 🟨 Medium | FTP service (cleartext protocol) | 192.168.56.102:2121 | — | Likely |
| F-018 | 🟨 Medium | Database service reachable from the network | 192.168.56.102:3306 | — | Needs verification |
| F-019 | 🟨 Medium | Database service reachable from the network | 192.168.56.102:5432 | — | Needs verification |
| F-020 | 🟨 Medium | Apache Tomcat / AJP connector exposed | 192.168.56.102:8009 | — | Needs verification |
| F-021 | 🟨 Medium | Apache Tomcat / AJP connector exposed | 192.168.56.102:8180 | — | Needs verification |
| F-022 | 🟨 Medium | SMB signing not required | 192.168.56.105:445 | — | Confirmed by version |
| F-023 | 🟨 Medium | RDP exposed | 192.168.56.105:3389 | — | Likely |

## 5. Detailed findings

### F-001 — vsftpd 2.3.4 backdoored release

- **Severity:** 🟥 Critical
- **Location:** `192.168.56.102:21`
- **Confidence:** Confirmed by version
- **CVE:** [CVE-2011-2523](https://nvd.nist.gov/vuln/detail/CVE-2011-2523)
- **MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/)
- **Evidence:** `Banner: vsftpd 2.3.4`

**Description.** This vsftpd 2.3.4 build is the trojaned release from 2011: a crafted username opens a root shell on port 6200 without authentication.

**Remediation.** Replace vsftpd with a current version from the distribution repository and treat the host as compromised until rebuilt.

### F-002 — Samba 'username map script' command injection

- **Severity:** 🟥 Critical
- **Location:** `192.168.56.102:445`
- **Confidence:** Confirmed by version
- **CVE:** [CVE-2007-2447](https://nvd.nist.gov/vuln/detail/CVE-2007-2447)
- **MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/), [T1210](https://attack.mitre.org/techniques/T1210/)
- **Evidence:** `Samba version reported: 3.0.20`

**Description.** Samba 3.0.0 to 3.0.25rc3 passes unsanitised usernames to a shell when 'username map script' is set, allowing remote command execution.

**Remediation.** Upgrade Samba to a supported release and disable 'username map script'.

### F-003 — Unauthenticated shell listening on a port

- **Severity:** 🟥 Critical
- **Location:** `192.168.56.102:1524`
- **Confidence:** Confirmed by version
- **MITRE ATT&CK:** [T1059](https://attack.mitre.org/techniques/T1059/)
- **Evidence:** `Port 1524: bindshell Metasploitable root shell`

**Description.** A service answers with a shell without authentication. This is a backdoor and indicates the host is already compromised.

**Remediation.** Isolate the host, investigate how the listener was installed, and rebuild it.

### F-004 — Anonymous FTP login allowed

- **Severity:** 🟧 High
- **Location:** `192.168.56.102:21`
- **Confidence:** Confirmed by version
- **MITRE ATT&CK:** [T1078](https://attack.mitre.org/techniques/T1078/)
- **Evidence:** `Anonymous FTP login allowed (FTP code 230)`

**Description.** Anyone can log in to the FTP server without credentials.

**Remediation.** Disable anonymous access (anonymous_enable=NO for vsftpd) unless the share is intentionally public and read-only.

### F-005 — Telnet enabled (cleartext credentials)

- **Severity:** 🟧 High
- **Location:** `192.168.56.102:23`
- **Confidence:** Likely
- **MITRE ATT&CK:** [T1040](https://attack.mitre.org/techniques/T1040/), [T1021](https://attack.mitre.org/techniques/T1021/)
- **Evidence:** `telnet on 23/tcp (Linux telnetd)`

**Description.** Telnet sends credentials and session data in clear text, readable by anyone on the network path.

**Remediation.** Disable telnet and use SSH with key-based authentication.

### F-006 — Berkeley r-services enabled (rexec/rlogin/rsh)

- **Severity:** 🟧 High
- **Location:** `192.168.56.102:512`
- **Confidence:** Likely
- **MITRE ATT&CK:** [T1021](https://attack.mitre.org/techniques/T1021/)
- **Evidence:** `exec on 512/tcp`

**Description.** r-services rely on host-based trust (.rhosts) and send data in clear text; misconfigurations allow login without a password.

**Remediation.** Disable rexec, rlogin and rsh entirely; use SSH.

### F-007 — Berkeley r-services enabled (rexec/rlogin/rsh)

- **Severity:** 🟧 High
- **Location:** `192.168.56.102:513`
- **Confidence:** Likely
- **MITRE ATT&CK:** [T1021](https://attack.mitre.org/techniques/T1021/)
- **Evidence:** `login on 513/tcp`

**Description.** r-services rely on host-based trust (.rhosts) and send data in clear text; misconfigurations allow login without a password.

**Remediation.** Disable rexec, rlogin and rsh entirely; use SSH.

### F-008 — Berkeley r-services enabled (rexec/rlogin/rsh)

- **Severity:** 🟧 High
- **Location:** `192.168.56.102:514`
- **Confidence:** Likely
- **MITRE ATT&CK:** [T1021](https://attack.mitre.org/techniques/T1021/)
- **Evidence:** `shell on 514/tcp`

**Description.** r-services rely on host-based trust (.rhosts) and send data in clear text; misconfigurations allow login without a password.

**Remediation.** Disable rexec, rlogin and rsh entirely; use SSH.

### F-009 — Java RMI registry exposed

- **Severity:** 🟧 High
- **Location:** `192.168.56.102:1099`
- **Confidence:** Needs verification
- **MITRE ATT&CK:** [T1210](https://attack.mitre.org/techniques/T1210/)
- **Evidence:** `Java RMI on 1099 (GNU Classpath grmiregistry)`

**Description.** An exposed RMI registry with a permissive configuration can allow loading remote classes and executing code.

**Remediation.** Firewall the RMI port, disable remote class loading, and update the JVM.

### F-010 — distccd exposed to the network

- **Severity:** 🟧 High
- **Location:** `192.168.56.102:3632`
- **Confidence:** Likely
- **CVE:** [CVE-2004-2687](https://nvd.nist.gov/vuln/detail/CVE-2004-2687)
- **MITRE ATT&CK:** [T1210](https://attack.mitre.org/techniques/T1210/)
- **Evidence:** `distccd listening on 3632/tcp (distccd v1 (GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4))`

**Description.** distccd executes compiler jobs for remote clients. Without access restrictions it allows arbitrary command execution.

**Remediation.** Disable distccd or restrict it with --allow to trusted build hosts only.

### F-011 — VNC remote desktop exposed

- **Severity:** 🟧 High
- **Location:** `192.168.56.102:5900`
- **Confidence:** Likely
- **MITRE ATT&CK:** [T1021.005](https://attack.mitre.org/techniques/T1021/005/), [T1110](https://attack.mitre.org/techniques/T1110/)
- **Evidence:** `VNC on 5900 (VNC protocol 3.3).`

**Description.** VNC authentication is limited to 8-character passwords with weak DES-based challenge-response and is a frequent brute force target.

**Remediation.** Disable VNC or tunnel it through SSH/VPN; never expose it directly.

### F-012 — UnrealIRCd service (backdoored 3.2.8.1 releases exist)

- **Severity:** 🟧 High
- **Location:** `192.168.56.102:6667`
- **Confidence:** Needs verification
- **CVE:** [CVE-2010-2075](https://nvd.nist.gov/vuln/detail/CVE-2010-2075)
- **MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/)
- **Evidence:** `Banner: UnrealIRCd (exact version not confirmed by banner)`

**Description.** Some UnrealIRCd 3.2.8.1 archives distributed in 2009-2010 contained a backdoor allowing command execution. The banner does not prove which build is installed.

**Remediation.** Verify the installed build's checksum against the vendor; upgrade or remove the IRC daemon if it is not needed.

### F-013 — Outdated OpenSSH version

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.102:22`
- **Confidence:** Confirmed by version
- **MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/)
- **Evidence:** `Banner: OpenSSH 4.7p1 Debian 8ubuntu1 protocol 2.0`

**Description.** This OpenSSH release is far behind current versions and lacks years of security fixes.

**Remediation.** Upgrade OpenSSH from the distribution's supported repositories.

### F-014 — End-of-life Apache httpd 2.2

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.102:80`
- **Confidence:** Confirmed by version
- **MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/)
- **Evidence:** `Banner: Apache httpd 2.2.8 (Ubuntu) DAV/2`

**Description.** Apache httpd 2.2 reached end of life in 2017 and no longer receives security updates.

**Remediation.** Migrate to a supported Apache httpd 2.4 release.

### F-015 — SMB signing not required

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.102:445`
- **Confidence:** Confirmed by version
- **MITRE ATT&CK:** [T1557.001](https://attack.mitre.org/techniques/T1557/001/)
- **Evidence:** `smb-security-mode: account_used: guest authentication_level: user challenge_response: supported message_signing: disabled (dangerous, but default)`

**Description.** Without mandatory SMB signing an attacker on the network can relay NTLM authentication to this host.

**Remediation.** Enable 'Microsoft network server: Digitally sign communications (always)' through Group Policy.

### F-016 — NFS service exposed

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.102:2049`
- **Confidence:** Needs verification
- **MITRE ATT&CK:** [T1039](https://attack.mitre.org/techniques/T1039/)
- **Evidence:** `NFS on 2049/tcp (2-4 RPC #100003)`

**Description.** NFS exports may be mountable by any host, exposing files and, with no_root_squash, allowing privilege escalation.

**Remediation.** Run 'showmount -e' to review exports; restrict them to specific hosts and enable root_squash.

### F-017 — FTP service (cleartext protocol)

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.102:2121`
- **Confidence:** Likely
- **MITRE ATT&CK:** [T1040](https://attack.mitre.org/techniques/T1040/)
- **Evidence:** `FTP on 2121/tcp (ProFTPD 1.3.1)`

**Description.** FTP transmits credentials and files without encryption.

**Remediation.** Replace FTP with SFTP, or enforce FTPS if FTP is required.

### F-018 — Database service reachable from the network

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.102:3306`
- **Confidence:** Needs verification
- **MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/), [T1078](https://attack.mitre.org/techniques/T1078/)
- **Evidence:** `mysql on 3306/tcp (MySQL 5.0.51a-3ubuntu5)`

**Description.** The database listens on a network interface. Default or empty credentials would give direct data access.

**Remediation.** Bind the database to localhost or a management network, enforce strong credentials, and firewall the port.

### F-019 — Database service reachable from the network

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.102:5432`
- **Confidence:** Needs verification
- **MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/), [T1078](https://attack.mitre.org/techniques/T1078/)
- **Evidence:** `postgresql on 5432/tcp (PostgreSQL DB 8.3.0 - 8.3.7)`

**Description.** The database listens on a network interface. Default or empty credentials would give direct data access.

**Remediation.** Bind the database to localhost or a management network, enforce strong credentials, and firewall the port.

### F-020 — Apache Tomcat / AJP connector exposed

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.102:8009`
- **Confidence:** Needs verification
- **MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/), [T1078.001](https://attack.mitre.org/techniques/T1078/001/)
- **Evidence:** `ajp13 Apache Jserv Protocol v1.3 on 8009`

**Description.** Tomcat's manager application is often left with default credentials, which allows deploying arbitrary WAR files.

**Remediation.** Remove or restrict /manager, change default credentials, and disable the AJP connector if unused.

### F-021 — Apache Tomcat / AJP connector exposed

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.102:8180`
- **Confidence:** Needs verification
- **MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/), [T1078.001](https://attack.mitre.org/techniques/T1078/001/)
- **Evidence:** `http Apache Tomcat/Coyote JSP engine 1.1 on 8180`

**Description.** Tomcat's manager application is often left with default credentials, which allows deploying arbitrary WAR files.

**Remediation.** Remove or restrict /manager, change default credentials, and disable the AJP connector if unused.

### F-022 — SMB signing not required

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.105:445`
- **Confidence:** Confirmed by version
- **MITRE ATT&CK:** [T1557.001](https://attack.mitre.org/techniques/T1557/001/)
- **Evidence:** `smb2-security-mode: 3:1:1: Message signing enabled but not required`

**Description.** Without mandatory SMB signing an attacker on the network can relay NTLM authentication to this host.

**Remediation.** Enable 'Microsoft network server: Digitally sign communications (always)' through Group Policy.

### F-023 — RDP exposed

- **Severity:** 🟨 Medium
- **Location:** `192.168.56.105:3389`
- **Confidence:** Likely
- **MITRE ATT&CK:** [T1021.001](https://attack.mitre.org/techniques/T1021/001/), [T1110](https://attack.mitre.org/techniques/T1110/)
- **Evidence:** `RDP on 3389 (Microsoft Terminal Services)`

**Description.** RDP is a primary target for credential brute force and has a history of critical pre-authentication vulnerabilities.

**Remediation.** Restrict RDP to a VPN or jump host, enforce Network Level Authentication and account lockout.

## 6. Methodology and limitations

1. Target validated against `scope.yaml` (allow-list, exclusions passed to nmap).
2. Service and version detection with nmap; default NSE scripts where enabled.
3. Findings produced by a deterministic rules engine mapping banners to known vulnerabilities, CVEs and MITRE ATT&CK techniques.
4. Summary written by a local LLM (Ollama) from those findings only, then automatically checked for identifiers not present in the findings.

Limitations: version banners can be wrong or backported by distributions; findings marked *Needs verification* must be confirmed manually. No exploitation was performed.
