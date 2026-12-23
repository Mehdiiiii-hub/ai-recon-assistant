"""Run nmap against an in-scope target and keep an audit trail.

The target is validated against scope.yaml before nmap is started, the
command is built as an argument list (no shell), and every scan is appended
to scans/audit.log so the engagement can be reconstructed afterwards.
"""

import getpass
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

from recon.scope import Scope

PROFILES: dict[str, list[str]] = {
    "quick": ["-sV", "--top-ports", "100", "-T4"],
    "standard": ["-sV", "-sC", "-T4"],
    "full": ["-p-", "-sV", "-sC", "-T4"],
}

SCANS_DIR = Path("scans")


class ScannerError(Exception):
    pass


def build_command(target: str, profile: str, scope: Scope, output: Path) -> list[str]:
    """Return the nmap argument list after checking the target against scope."""
    if profile not in PROFILES:
        raise ScannerError(f"Unknown profile '{profile}'. Choose from: {', '.join(PROFILES)}")
    network = scope.check(target)  # raises ScopeError if out of scope
    return ["nmap", *PROFILES[profile], *scope.nmap_exclude_args(),
            "-oX", str(output), str(network)]


def run_scan(target: str, profile: str = "standard",
             scope_file: str | Path = "scope.yaml") -> Path:
    """Scan an in-scope target and return the path of the XML output."""
    if shutil.which("nmap") is None:
        raise ScannerError("nmap not found in PATH. Install it from https://nmap.org/download")

    scope = Scope.load(scope_file)
    SCANS_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_target = target.replace("/", "_").replace(":", "_")
    output = SCANS_DIR / f"{stamp}_{safe_target}.xml"

    command = build_command(target, profile, scope, output)
    _audit(f"START user={getpass.getuser()} profile={profile} cmd={' '.join(command)}")
    result = subprocess.run(command, capture_output=True, text=True)
    _audit(f"END   exit={result.returncode} output={output}")

    if result.returncode != 0:
        raise ScannerError(f"nmap failed (exit {result.returncode}):\n{result.stderr.strip()}")
    return output


def _audit(line: str) -> None:
    SCANS_DIR.mkdir(exist_ok=True)
    with open(SCANS_DIR / "audit.log", "a", encoding="utf-8") as fh:
        fh.write(f"{datetime.now().isoformat(timespec='seconds')} {line}\n")
