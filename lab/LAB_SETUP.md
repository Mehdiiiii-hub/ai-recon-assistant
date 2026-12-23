# Lab setup

An isolated VirtualBox network where AI Recon Assistant can be run legally
against deliberately vulnerable machines.

```mermaid
flowchart LR
    subgraph host["Windows host (192.168.56.1, excluded from scope)"]
        tool["AI Recon Assistant<br/>nmap + Ollama"]
    end
    subgraph net["VirtualBox host-only network 192.168.56.0/24 (no Internet)"]
        msf["Metasploitable 2<br/>vulnerable Linux"]
        win["Windows VM<br/>(optional)"]
        kali["Kali Linux<br/>(optional, purple team)"]
    end
    tool -- scans --> msf
    tool -- scans --> win
    kali -- attacks --> msf
```

## 1. Host-only network

VirtualBox → **File → Tools → Network Manager → Host-only Networks**.
Check that a network exists with:

- IPv4 address `192.168.56.1`, mask `255.255.255.0`
- DHCP server enabled (range `192.168.56.101` – `192.168.56.254`)

This network has **no route to the Internet or to your home LAN**, which is
what makes it safe to host vulnerable machines.

## 2. Metasploitable 2 (target)

1. Download Metasploitable 2 from Rapid7's official SourceForge page
   (search "Metasploitable 2 download").
2. Unzip it. In VirtualBox: **New** → Type *Linux*, Version *Ubuntu (32-bit)*,
   512 MB RAM → **Use an existing virtual hard disk** → select
   `Metasploitable.vmdk`.
3. **Settings → Network → Adapter 1 → Attached to: Host-only Adapter.**
   Never use NAT or Bridged for this VM: it is intentionally vulnerable.
4. Start it, log in (default lab credentials are printed on the login
   banner), and run `ifconfig` to get its IP (for example `192.168.56.102`).

## 3. nmap on Windows

Install Nmap from https://nmap.org/download (keep the **Npcap** option
checked), then open a new PowerShell window and check:

```powershell
nmap --version
```

## 4. First scan

From the project folder, with the virtual environment active:

```powershell
python -m recon check-scope 192.168.56.102
python -m recon scan 192.168.56.102 --profile standard
```

The XML scan goes to `scans/`, the report to `reports/`, and every scan is
logged in `scans/audit.log`.

## 5. Optional machines

- **Windows VM** (host-only adapter): adds SMB/RDP findings.
- **Kali Linux** (host-only adapter): attacker machine for the purple team
  scenario in [`docs/PURPLE_TEAM.md`](../docs/PURPLE_TEAM.md).

## Safety checklist

- [ ] Every lab VM uses **Host-only Adapter** only
- [ ] `scope.yaml` lists only `192.168.56.0/24`
- [ ] Your own PC (`192.168.56.1`) is in `excluded`
- [ ] Snapshots taken before testing so VMs can be restored
