"""Data models shared across the recon pipeline."""

from dataclasses import dataclass, field

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


@dataclass
class Service:
    """One open port as reported by nmap."""
    port: int
    protocol: str
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    scripts: dict[str, str] = field(default_factory=dict)

    @property
    def banner(self) -> str:
        return " ".join(p for p in (self.product, self.version, self.extrainfo) if p).strip()


@dataclass
class Host:
    """A live host and its open services."""
    address: str
    hostname: str = ""
    os: str = ""
    services: list[Service] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)  # host-level NSE output


@dataclass
class ScanResult:
    """Everything extracted from one nmap XML file."""
    hosts: list[Host]
    args: str = ""
    started: str = ""
    nmap_version: str = ""


@dataclass
class Finding:
    """A security observation produced by the rules engine."""
    rule_id: str
    title: str
    severity: str
    host: str
    port: int | None
    description: str
    remediation: str
    evidence: str
    cve: list[str] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)
    confidence: str = "Likely"  # "Confirmed by version", "Likely", "Needs verification"

    @property
    def location(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host

    @property
    def sort_key(self) -> tuple:
        return (SEVERITY_ORDER.index(self.severity), self.host, self.port or 0)
