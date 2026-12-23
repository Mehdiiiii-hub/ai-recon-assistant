"""Parse nmap XML output (-oX) into ScanResult objects.

defusedxml is used because scan files are untrusted input: a crafted XML file
must not be able to trigger entity expansion or external entity attacks.
"""

from pathlib import Path

from defusedxml import ElementTree

from recon.models import Host, ScanResult, Service


def parse_nmap_xml(source: str | Path) -> ScanResult:
    """Parse an nmap XML file path, or raw XML text if it starts with '<'."""
    text = str(source)
    if text.lstrip().startswith("<"):
        root = ElementTree.fromstring(text)
    else:
        root = ElementTree.parse(text).getroot()

    if root.tag != "nmaprun":
        raise ValueError("Not an nmap XML file (root element is not <nmaprun>).")

    hosts = [h for h in (_parse_host(el) for el in root.findall("host")) if h]
    return ScanResult(
        hosts=hosts,
        args=root.get("args", ""),
        started=root.get("startstr", ""),
        nmap_version=root.get("version", ""),
    )


def _parse_host(el) -> Host | None:
    status = el.find("status")
    if status is not None and status.get("state") != "up":
        return None

    address = ""
    for addr in el.findall("address"):
        if addr.get("addrtype") in ("ipv4", "ipv6"):
            address = addr.get("addr", "")
            break
    if not address:
        return None

    hostname_el = el.find("hostnames/hostname")
    os_el = el.find("os/osmatch")

    services = []
    for port in el.findall("ports/port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        svc = port.find("service")
        services.append(Service(
            port=int(port.get("portid", 0)),
            protocol=port.get("protocol", "tcp"),
            name=svc.get("name", "") if svc is not None else "",
            product=svc.get("product", "") if svc is not None else "",
            version=svc.get("version", "") if svc is not None else "",
            extrainfo=svc.get("extrainfo", "") if svc is not None else "",
            scripts={s.get("id", ""): s.get("output", "") for s in port.findall("script")},
        ))

    return Host(
        address=address,
        hostname=hostname_el.get("name", "") if hostname_el is not None else "",
        os=os_el.get("name", "") if os_el is not None else "",
        services=sorted(services, key=lambda s: (s.protocol, s.port)),
        scripts={s.get("id", ""): s.get("output", "") for s in el.findall("hostscript/script")},
    )
