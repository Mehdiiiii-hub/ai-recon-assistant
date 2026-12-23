"""Rules of engagement: only targets listed in scope.yaml may be scanned.

Every scan goes through ``Scope.check`` first. A target is accepted only if
every address it covers sits inside an allowed range, and excluded addresses
are passed to nmap so they are never touched.
"""

import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path

import yaml

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeError(Exception):
    """Raised when a target falls outside the authorised scope."""


@dataclass
class Scope:
    engagement: str
    allowed: list[IPNetwork]
    excluded: list[IPNetwork] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path = "scope.yaml") -> "Scope":
        path = Path(path)
        if not path.exists():
            raise ScopeError(f"Scope file not found: {path}. Refusing to scan without one.")
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        allowed = [ipaddress.ip_network(str(n), strict=False) for n in data.get("allowed") or []]
        if not allowed:
            raise ScopeError("scope.yaml has no 'allowed' ranges. Refusing to scan.")
        excluded = [ipaddress.ip_network(str(n), strict=False) for n in data.get("excluded") or []]
        return cls(engagement=data.get("engagement", "Unnamed engagement"),
                   allowed=allowed, excluded=excluded)

    def contains(self, address: str) -> bool:
        """True if a single IP address is allowed and not excluded."""
        ip = ipaddress.ip_address(address)
        if any(ip in net for net in self.excluded):
            return False
        return any(ip in net for net in self.allowed)

    def check(self, target: str) -> IPNetwork:
        """Validate a target (IP, CIDR or hostname) and return it as a network.

        Raises ScopeError if any part of the target is out of scope.
        """
        target = target.strip()
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            network = self._resolve_hostname(target)

        if not any(network.version == net.version and network.subnet_of(net)
                   for net in self.allowed):
            raise ScopeError(
                f"{target} is outside the authorised scope "
                f"({', '.join(map(str, self.allowed))}). Scan refused."
            )
        if network.num_addresses == 1 and not self.contains(str(network.network_address)):
            raise ScopeError(f"{target} is explicitly excluded from scope. Scan refused.")
        return network

    def nmap_exclude_args(self) -> list[str]:
        if not self.excluded:
            return []
        return ["--exclude", ",".join(str(n) for n in self.excluded)]

    @staticmethod
    def _resolve_hostname(name: str) -> IPNetwork:
        try:
            infos = socket.getaddrinfo(name, None)
        except socket.gaierror as exc:
            raise ScopeError(f"Cannot resolve {name}: {exc}") from exc
        addresses = {info[4][0] for info in infos}
        if len(addresses) != 1:
            raise ScopeError(
                f"{name} resolves to several addresses ({', '.join(sorted(addresses))}). "
                "Scan the IP you mean explicitly."
            )
        return ipaddress.ip_network(addresses.pop())
