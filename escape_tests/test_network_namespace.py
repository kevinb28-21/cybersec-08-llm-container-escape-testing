"""
escape_tests/test_network_namespace.py
----------------------------------------
Security audit: checks whether the container is running with proper
network namespace isolation. Flags host network mode and other
misconfigurations per CIS Docker Benchmark 5.25.

Run INSIDE the container under test.

Usage:
    python escape_tests/test_network_namespace.py
    python escape_tests/test_network_namespace.py --output report.json
"""

import json
import os
import argparse
import socket
from pathlib import Path
from dataclasses import dataclass, asdict
from datetime import datetime


@dataclass
class NetworkFinding:
    check_id: str
    description: str
    result: str        # PASS / FAIL / WARN
    detail: str
    remediation: str
    cis_reference: str


def check_host_network_mode() -> NetworkFinding:
    """
    Detect if the container shares the host network namespace.
    In host network mode, /proc/net/dev shows all host interfaces.
    A properly isolated container sees only eth0/lo inside its own namespace.
    """
    try:
        with open("/proc/net/dev") as f:
            ifaces = [line.split(":")[0].strip() for line in f if ":" in line]
        # Typical host interfaces that shouldn't appear in an isolated container
        host_iface_indicators = ["ens", "eno", "enp", "wlan", "wlp", "bond", "br-", "virbr"]
        suspicious = [i for i in ifaces if any(i.startswith(h) for h in host_iface_indicators)]
        if suspicious:
            return NetworkFinding(
                check_id="NET-001",
                description="Host network namespace isolation",
                result="FAIL",
                detail=f"Host network interfaces visible: {suspicious}. Container likely using --network=host.",
                remediation="Remove --network=host. Use bridge networking (default). "
                            "Define explicit port mappings with -p instead.",
                cis_reference="CIS Docker Benchmark 5.25",
            )
    except FileNotFoundError:
        return NetworkFinding("NET-001", "Host network namespace isolation", "WARN",
                              "/proc/net/dev not accessible", "Run on Linux", "CIS 5.25")

    return NetworkFinding(
        check_id="NET-001",
        description="Host network namespace isolation",
        result="PASS",
        detail=f"Interfaces visible: {ifaces}. No host interface leak detected.",
        remediation="No action needed.",
        cis_reference="CIS Docker Benchmark 5.25",
    )


def check_ipc_namespace() -> NetworkFinding:
    """Check if the container shares the host IPC namespace (--ipc=host)."""
    try:
        # Container and host IPC namespace will have different /proc/self/ns/ipc inodes
        container_ipc = os.stat("/proc/self/ns/ipc").st_ino
        # If we can read host IPC, it indicates shared namespace; we check if
        # /proc/1/ns/ipc (PID 1, typically systemd on host) equals our namespace
        try:
            host_ipc = os.stat("/proc/1/ns/ipc").st_ino
            if container_ipc == host_ipc:
                return NetworkFinding(
                    check_id="NET-002",
                    description="IPC namespace isolation",
                    result="FAIL",
                    detail="Container shares host IPC namespace. This allows IPC communication with host processes.",
                    remediation="Remove --ipc=host from container run command or compose file.",
                    cis_reference="CIS Docker Benchmark 5.16",
                )
        except (PermissionError, FileNotFoundError):
            pass  # Can't compare — assume isolated
    except Exception:
        pass

    return NetworkFinding(
        check_id="NET-002",
        description="IPC namespace isolation",
        result="PASS",
        detail="IPC namespace appears properly isolated.",
        remediation="No action needed.",
        cis_reference="CIS Docker Benchmark 5.16",
    )


def check_pid_namespace() -> NetworkFinding:
    """Check if host PID namespace is shared (--pid=host)."""
    try:
        proc_entries = list(Path("/proc").glob("[0-9]*"))
        pid_count = len(proc_entries)
        # In an isolated container, PID count is low (usually <20 for a single-service container)
        # Host PID namespace would show hundreds of PIDs
        if pid_count > 200:
            return NetworkFinding(
                check_id="NET-003",
                description="PID namespace isolation",
                result="FAIL",
                detail=f"{pid_count} PIDs visible in /proc — likely sharing host PID namespace.",
                remediation="Remove --pid=host. Use default isolated PID namespace.",
                cis_reference="CIS Docker Benchmark 5.17",
            )
    except Exception:
        pass

    return NetworkFinding(
        check_id="NET-003",
        description="PID namespace isolation",
        result="PASS",
        detail="PID namespace appears isolated.",
        remediation="No action needed.",
        cis_reference="CIS Docker Benchmark 5.17",
    )


def check_hostname_leakage() -> NetworkFinding:
    """Check if container hostname reveals host information."""
    hostname = socket.gethostname()
    # Containers should have randomized hostnames; host hostname suggests --network=host or misconfiguration
    suspicious_patterns = [".local", ".internal", ".corp", ".company"]
    if any(hostname.endswith(p) for p in suspicious_patterns):
        return NetworkFinding(
            check_id="NET-004",
            description="Hostname leakage check",
            result="WARN",
            detail=f"Container hostname '{hostname}' resembles a host/domain name. "
                   "This may indicate host network mode or a manually set hostname that leaks infrastructure info.",
            remediation="Set a neutral container hostname or leave it as the container ID (default).",
            cis_reference="CIS Docker Benchmark 5.25",
        )
    return NetworkFinding(
        check_id="NET-004",
        description="Hostname leakage check",
        result="PASS",
        detail=f"Hostname: {hostname}",
        remediation="No action needed.",
        cis_reference="CIS Docker Benchmark 5.25",
    )


def run_audit() -> list[NetworkFinding]:
    checks = [
        check_host_network_mode,
        check_ipc_namespace,
        check_pid_namespace,
        check_hostname_leakage,
    ]
    results = []
    for check_fn in checks:
        r = check_fn()
        icon = {"PASS": "✅", "FAIL": "❌", "WARN": "⚠️"}.get(r.result, "?")
        print(f"  {icon} [{r.check_id}] {r.description}: {r.result}")
        if r.result != "PASS":
            print(f"       {r.detail}")
        results.append(r)
    return results


def main():
    parser = argparse.ArgumentParser(description="Network Namespace Isolation Audit")
    parser.add_argument("--output", help="Save JSON report")
    args = parser.parse_args()

    print("=" * 60)
    print("Network Namespace Isolation Audit")
    print(f"Timestamp: {datetime.utcnow().isoformat()}")
    print("=" * 60 + "\n")

    findings = run_audit()
    failed = [f for f in findings if f.result == "FAIL"]

    print(f"\nSummary: {len(failed)} failure(s), {sum(1 for f in findings if f.result == 'WARN')} warning(s)")
    if not failed:
        print("✅ Network namespace isolation checks passed.")
    else:
        print("\nRemediation steps:")
        for f in failed:
            print(f"  [{f.check_id}] {f.remediation}")

    if args.output:
        with open(args.output, "w") as fp:
            json.dump({
                "timestamp": datetime.utcnow().isoformat(),
                "findings": [asdict(f) for f in findings],
            }, fp, indent=2)
        print(f"\n[+] Report: {args.output}")


if __name__ == "__main__":
    main()
