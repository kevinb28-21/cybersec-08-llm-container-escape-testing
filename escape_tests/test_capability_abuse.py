"""
escape_tests/test_capability_abuse.py
---------------------------------------
Security audit: checks Linux capabilities granted to the container.
Excessive capabilities are a primary risk factor per CIS Docker Benchmark 5.24.
This script reads /proc/self/status to enumerate capabilities and flags dangerous ones.

Run INSIDE the container under test.

Reference: https://man7.org/linux/man-pages/man7/capabilities.7.html
           CIS Docker Benchmark 5.24
"""

import json
import argparse
from dataclasses import dataclass, asdict
from datetime import datetime

# Linux capabilities and their risk level if granted to a container.
# Source: man capabilities(7), CIS Docker Benchmark, NIST SP 800-190.
CAPABILITY_RISK_MAP = {
    # CRITICAL — enable container-to-host privilege escalation
    "cap_sys_admin":      ("CRITICAL", "Allows mount, pivot_root, clone new namespaces. Near-root access."),
    "cap_sys_ptrace":     ("CRITICAL", "Allows ptrace of any process — can inject code into host processes."),
    "cap_sys_module":     ("CRITICAL", "Allows loading kernel modules — direct kernel code execution."),
    "cap_net_admin":      ("HIGH",     "Allows iptables modification, network interface configuration, ARP spoofing."),
    "cap_sys_rawio":      ("CRITICAL", "Allows direct I/O to physical devices."),
    "cap_dac_override":   ("HIGH",     "Bypasses file permission checks (DAC). Can read any file."),
    "cap_dac_read_search":("HIGH",     "Can read any file or directory regardless of permissions."),
    "cap_fowner":         ("HIGH",     "Bypasses file ownership checks."),
    "cap_setuid":         ("HIGH",     "Can change UID to 0 (root) at any time."),
    "cap_setgid":         ("HIGH",     "Can change GID arbitrarily."),
    "cap_net_raw":        ("HIGH",     "Allows raw socket creation — enables packet sniffing and spoofing."),
    "cap_sys_chroot":     ("MEDIUM",   "Allows chroot — can be used in chroot-escape chains."),
    "cap_sys_boot":       ("MEDIUM",   "Allows reboot and kexec."),
    "cap_mknod":          ("MEDIUM",   "Allows creating special device files."),
    "cap_audit_write":    ("LOW",      "Write to kernel audit log — low risk."),
    "cap_chown":          ("LOW",      "Can change file ownership — low risk in isolated context."),
    "cap_kill":           ("LOW",      "Can send signals to any process."),
    "cap_net_bind_service": ("LOW",    "Can bind to ports below 1024."),
    "cap_setpcap":        ("MEDIUM",   "Can modify capability bounding set."),
    "cap_sys_nice":       ("LOW",      "Adjust process priorities."),
    "cap_sys_time":       ("MEDIUM",   "Change system time — can affect log integrity."),
}

# Capabilities that should always be dropped for LLM service containers.
SHOULD_DROP = {
    "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_sys_rawio",
    "cap_net_admin", "cap_dac_override", "cap_dac_read_search", "cap_setuid",
    "cap_setgid", "cap_net_raw", "cap_sys_chroot", "cap_mknod", "cap_sys_boot",
}

# Minimum required for a typical LLM API container
MINIMUM_NEEDED = {"cap_net_bind_service", "cap_chown", "cap_kill", "cap_setpcap"}


@dataclass
class CapabilityFinding:
    capability: str
    set_name: str       # effective / permitted / inheritable / bounding / ambient
    risk_level: str
    description: str
    should_be_dropped: bool


def parse_capabilities_from_proc() -> dict[str, list[str]]:
    """
    Read capability sets from /proc/self/status.
    Returns dict: set_name -> list of capability names.
    """
    cap_sets = {}
    try:
        with open("/proc/self/status") as f:
            for line in f:
                for prefix in ("CapEff:", "CapPrm:", "CapInh:", "CapBnd:", "CapAmb:"):
                    if line.startswith(prefix):
                        hex_val = int(line.split(":")[1].strip(), 16)
                        set_key = prefix.rstrip(":")
                        cap_sets[set_key] = decode_capabilities(hex_val)
    except FileNotFoundError:
        print("[WARN] /proc/self/status not found — are you running on Linux?")
    return cap_sets


def decode_capabilities(cap_bitmap: int) -> list[str]:
    """Decode a capability bitmap into a list of capability names."""
    # Capability bit positions (Linux kernel source: include/uapi/linux/capability.h)
    CAP_NAMES = [
        "cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner",
        "cap_fsetid", "cap_kill", "cap_setgid", "cap_setuid", "cap_setpcap",
        "cap_linux_immutable", "cap_net_bind_service", "cap_net_broadcast",
        "cap_net_admin", "cap_net_raw", "cap_ipc_lock", "cap_ipc_owner",
        "cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace",
        "cap_sys_pacct", "cap_sys_admin", "cap_sys_boot", "cap_sys_nice",
        "cap_sys_resource", "cap_sys_time", "cap_sys_tty_config", "cap_mknod",
        "cap_lease", "cap_audit_write", "cap_audit_control", "cap_setfcap",
        "cap_mac_override", "cap_mac_admin", "cap_syslog", "cap_wake_alarm",
        "cap_block_suspend", "cap_audit_read", "cap_perfmon", "cap_bpf",
        "cap_checkpoint_restore",
    ]
    granted = []
    for bit, name in enumerate(CAP_NAMES):
        if cap_bitmap & (1 << bit):
            granted.append(name)
    return granted


def audit_capabilities() -> list[CapabilityFinding]:
    cap_sets = parse_capabilities_from_proc()
    findings = []

    set_display = {
        "CapEff": "effective",
        "CapPrm": "permitted",
        "CapInh": "inheritable",
        "CapBnd": "bounding",
        "CapAmb": "ambient",
    }

    # Only flag capabilities in the effective and bounding sets (most impactful)
    for proc_key, display_name in set_display.items():
        caps = cap_sets.get(proc_key, [])
        for cap in caps:
            if cap in CAPABILITY_RISK_MAP:
                risk, desc = CAPABILITY_RISK_MAP[cap]
                if risk in ("CRITICAL", "HIGH", "MEDIUM"):
                    findings.append(CapabilityFinding(
                        capability=cap,
                        set_name=display_name,
                        risk_level=risk,
                        description=desc,
                        should_be_dropped=cap in SHOULD_DROP,
                    ))

    return findings


def print_audit_report(cap_sets: dict, findings: list[CapabilityFinding]):
    print("\n[Granted Capability Sets]")
    for proc_key, caps in cap_sets.items():
        if caps:
            print(f"  {proc_key}: {', '.join(caps)}")

    print(f"\n[Findings: {len(findings)} concerning capability/ies]\n")
    if not findings:
        print("✅ No dangerous capabilities detected.")
        return

    for f in findings:
        icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(f.risk_level, "🔵")
        drop_note = " — SHOULD BE DROPPED" if f.should_be_dropped else ""
        print(f"  {icon} [{f.risk_level}] {f.capability} ({f.set_name}){drop_note}")
        print(f"       {f.description}")

    print("\nRemediation:")
    print("  In docker-compose.yml:")
    print("    cap_drop: [ALL]")
    print("    cap_add:  [NET_BIND_SERVICE]  # only what your service needs")
    print("")
    print("  In Kubernetes pod spec:")
    print("    securityContext:")
    print("      capabilities:")
    print("        drop: [ALL]")
    print("        add:  [NET_BIND_SERVICE]")
    print("")
    print("  Reference: CIS Docker Benchmark 5.24")
    print("             https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities")


def main():
    parser = argparse.ArgumentParser(description="Linux Capability Security Audit for Containers")
    parser.add_argument("--output", help="Save JSON report")
    args = parser.parse_args()

    print("=" * 60)
    print("Linux Capability Audit (CIS Docker Benchmark 5.24)")
    print(f"Timestamp: {datetime.utcnow().isoformat()}")
    print("=" * 60)

    cap_sets = parse_capabilities_from_proc()
    findings = audit_capabilities()
    print_audit_report(cap_sets, findings)

    if args.output:
        with open(args.output, "w") as fp:
            json.dump({
                "timestamp": datetime.utcnow().isoformat(),
                "capability_sets": cap_sets,
                "findings": [asdict(f) for f in findings],
                "summary": {
                    "critical": sum(1 for f in findings if f.risk_level == "CRITICAL"),
                    "high": sum(1 for f in findings if f.risk_level == "HIGH"),
                    "medium": sum(1 for f in findings if f.risk_level == "MEDIUM"),
                }
            }, fp, indent=2)
        print(f"\n[+] Report: {args.output}")


if __name__ == "__main__":
    main()
