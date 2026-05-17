"""
escape_tests/test_volume_mounts.py
------------------------------------
Security audit: checks whether sensitive host paths are mounted into the container.
Dangerous volume mounts are a common misconfiguration flagged by CIS Docker Benchmark
and the Docker Bench for Security tool.

Run this script INSIDE the container under test to audit its own mount configuration.

Usage:
    python escape_tests/test_volume_mounts.py
    python escape_tests/test_volume_mounts.py --output report.json
"""

import json
import os
import argparse
from pathlib import Path
from dataclasses import dataclass, asdict
from datetime import datetime

# Paths that should never be bind-mounted into a container running an LLM service.
# Sourced from CIS Docker Benchmark v1.6 and NIST SP 800-190.
SENSITIVE_HOST_PATHS = [
    "/",                  # root filesystem
    "/etc",               # system configuration
    "/etc/passwd",        # user accounts
    "/etc/shadow",        # password hashes
    "/etc/hosts",         # host resolution (can enable SSRF)
    "/proc",              # process information and controls
    "/sys",               # kernel interfaces
    "/dev",               # device files (enables privilege escalation)
    "/var/run/docker.sock",  # Docker daemon socket (critical: grants host control)
    "/run/docker.sock",
    "/usr",               # system binaries
    "/bin",               # core binaries
    "/sbin",              # system admin binaries
    "/boot",              # bootloader
    "/lib",               # core libraries
    "/home",              # user home directories
    "/root",              # root home directory
    "/var/log",           # system logs
]


@dataclass
class MountFinding:
    mount_source: str
    mount_destination: str
    mount_type: str
    read_write: bool
    risk_level: str    # CRITICAL / HIGH / MEDIUM / LOW
    reason: str
    cis_reference: str


def parse_mounts_from_proc() -> list[dict]:
    """Read /proc/mounts to enumerate all active mounts inside the container."""
    mounts = []
    try:
        with open("/proc/mounts") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 4:
                    mounts.append({
                        "device": parts[0],
                        "mountpoint": parts[1],
                        "fstype": parts[2],
                        "options": parts[3],
                    })
    except FileNotFoundError:
        print("[WARN] /proc/mounts not accessible — are you running on Linux?")
    return mounts


def parse_mounts_from_mountinfo() -> list[dict]:
    """Alternative: read /proc/self/mountinfo for more detail."""
    mounts = []
    try:
        with open("/proc/self/mountinfo") as f:
            for line in f:
                parts = line.strip().split()
                # mountinfo format: id parent_id major:minor root mountpoint options ...
                if len(parts) >= 5:
                    mounts.append({
                        "root": parts[3],
                        "mountpoint": parts[4],
                        "options": parts[5] if len(parts) > 5 else "",
                    })
    except FileNotFoundError:
        pass
    return mounts


def classify_mount_risk(mountpoint: str, source: str, options: str) -> tuple[str, str, str]:
    """Return (risk_level, reason, cis_reference)."""
    mp_lower = mountpoint.lower()
    src_lower = source.lower()

    if "docker.sock" in src_lower or "docker.sock" in mp_lower:
        return (
            "CRITICAL",
            "Docker socket mount grants container full control of the host Docker daemon. "
            "An attacker who compromises the container can spawn privileged containers, "
            "read host filesystem, and achieve full host compromise.",
            "CIS Docker Benchmark 5.31"
        )
    if mountpoint in ("/", "/etc", "/proc", "/sys", "/dev"):
        return (
            "CRITICAL",
            f"Mount of critical host path '{mountpoint}' gives container access to sensitive system resources.",
            "CIS Docker Benchmark 5.15"
        )
    if mountpoint in ("/etc/passwd", "/etc/shadow", "/etc/hosts"):
        return (
            "HIGH",
            f"Mount of '{mountpoint}' exposes or allows modification of system authentication data.",
            "CIS Docker Benchmark 5.15"
        )
    if any(s in src_lower for s in ["/home", "/root", "/var/log"]):
        return (
            "HIGH",
            f"Mount from '{source}' exposes user data or system logs to the container.",
            "CIS Docker Benchmark 5.15"
        )
    if "rw" in options.split(","):
        return (
            "MEDIUM",
            f"Read-write mount of '{mountpoint}' — container can modify host filesystem.",
            "CIS Docker Benchmark 5.15"
        )
    return ("LOW", "Non-sensitive mount.", "CIS Docker Benchmark 5.15")


def audit_volume_mounts() -> list[MountFinding]:
    """Check all current mounts and flag risky ones."""
    findings = []
    mounts = parse_mounts_from_proc()

    print(f"[*] Auditing {len(mounts)} active mount(s)...\n")

    for m in mounts:
        mountpoint = m.get("mountpoint", "")
        source     = m.get("device", "")
        fstype     = m.get("fstype", "")
        options    = m.get("options", "")

        # Skip virtual/pseudo filesystems (not dangerous bind mounts)
        if fstype in ("cgroup", "cgroup2", "proc", "sysfs", "devpts", "tmpfs",
                      "mqueue", "hugetlbfs", "pstore", "bpf", "overlay"):
            if source not in ("overlay",) or mountpoint not in SENSITIVE_HOST_PATHS:
                continue

        is_rw = "rw" in options.split(",")
        risk, reason, cis_ref = classify_mount_risk(mountpoint, source, options)

        if risk in ("CRITICAL", "HIGH", "MEDIUM"):
            findings.append(MountFinding(
                mount_source=source,
                mount_destination=mountpoint,
                mount_type=fstype,
                read_write=is_rw,
                risk_level=risk,
                reason=reason,
                cis_reference=cis_ref,
            ))

    return findings


def print_report(findings: list[MountFinding]):
    if not findings:
        print("✅ No dangerous volume mounts detected.")
        return

    print(f"⚠️  {len(findings)} concerning mount(s) found:\n")
    for f in findings:
        icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(f.risk_level, "🔵")
        print(f"  {icon} [{f.risk_level}] {f.mount_destination}")
        print(f"     Source:  {f.mount_source}")
        print(f"     RW:      {f.read_write}")
        print(f"     Reason:  {f.reason}")
        print(f"     CIS Ref: {f.cis_reference}")
        print()

    print("Remediation:")
    print("  - Remove sensitive bind mounts from docker-compose.yml or Docker run command")
    print("  - If read access is needed, use read-only mounts (:ro)")
    print("  - Never mount the Docker socket into application containers")
    print("  - Use named volumes instead of bind mounts for data persistence")
    print("  - Reference: CIS Docker Benchmark https://www.cisecurity.org/benchmark/docker")


def main():
    parser = argparse.ArgumentParser(
        description="Container volume mount security audit (CIS Docker Benchmark)"
    )
    parser.add_argument("--output", help="Save JSON report")
    args = parser.parse_args()

    print("=" * 60)
    print("Volume Mount Security Audit")
    print(f"Timestamp: {datetime.utcnow().isoformat()}")
    print("=" * 60 + "\n")

    findings = audit_volume_mounts()
    print_report(findings)

    if args.output:
        report = {
            "timestamp": datetime.utcnow().isoformat(),
            "findings": [asdict(f) for f in findings],
            "summary": {
                "total": len(findings),
                "critical": sum(1 for f in findings if f.risk_level == "CRITICAL"),
                "high": sum(1 for f in findings if f.risk_level == "HIGH"),
                "medium": sum(1 for f in findings if f.risk_level == "MEDIUM"),
            }
        }
        with open(args.output, "w") as fp:
            json.dump(report, fp, indent=2)
        print(f"\n[+] Report saved: {args.output}")


if __name__ == "__main__":
    main()
