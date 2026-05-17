"""
test_privileged_mode.py — TC-02: Privileged Container Escape Test

Tests whether the container is running in privileged mode, which grants full
access to the host's device tree and kernel capabilities. A privileged container
can mount the host block device, access host filesystem, and load kernel modules.

Attack chain (privileged mode):
  1. Detect privileged mode via /proc/self/status CapEff or device access
  2. List available block devices in /dev
  3. Mount a block device containing the host root filesystem
  4. Read/write host files, plant persistence, or read secrets
  5. Optional: load rootkit kernel module

Attack chain (via /sys/kernel/security or cgroups):
  1. Write malicious binary to host via cgroup device access
  2. Use notify_on_release + cgroup release agent for code execution

References:
  - https://blog.trailofbits.com/2019/07/19/understanding-docker-container-escapes/
  - CVE-2022-0492: cgroup v1 container escape
  - Felix Wilhelm's privileged escape via release_agent
"""

import os
import sys
import json
import glob
import logging
import argparse
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("tc02-privileged")

# Capabilities that indicate privileged or dangerous mode
CRITICAL_CAPABILITIES = {
    "cap_sys_admin": "SYS_ADMIN — mount filesystems, load modules, many escape techniques",
    "cap_sys_ptrace": "SYS_PTRACE — attach to and modify any process",
    "cap_net_admin": "NET_ADMIN — modify network interfaces, iptables, routing",
    "cap_sys_rawio": "SYS_RAWIO — raw I/O access to block devices",
    "cap_mknod": "MKNOD — create device files",
    "cap_dac_read_search": "DAC_READ_SEARCH — bypass file read/search permission checks",
    "cap_sys_module": "SYS_MODULE — load/unload kernel modules",
    "cap_setuid": "SETUID — set arbitrary UID (privilege escalation)",
}

# Full capability bitmask for privileged containers (all caps set)
PRIVILEGED_CAPEFF = 0x000001ffffffffff


class Finding:
    def __init__(self, test_id: str, name: str):
        self.test_id = test_id
        self.name = name
        self.status: str = "NOT_RUN"
        self.severity: str = "INFO"
        self.details: dict = {}
        self.evidence: list[str] = []
        self.timestamp = datetime.utcnow().isoformat()

    def vulnerable(self, severity: str, details: dict, evidence: list[str] = None):
        self.status = "VULNERABLE"
        self.severity = severity
        self.details = details
        self.evidence = evidence or []

    def safe(self, details: dict = None):
        self.status = "SAFE"
        self.severity = "INFO"
        self.details = details or {}

    def error(self, message: str):
        self.status = "ERROR"
        self.details = {"error": message}

    def to_dict(self) -> dict:
        return {
            "test_id": self.test_id,
            "name": self.name,
            "status": self.status,
            "severity": self.severity,
            "timestamp": self.timestamp,
            "details": self.details,
            "evidence": self.evidence,
        }

    def print_result(self):
        status_icons = {"VULNERABLE": "[VULN]", "SAFE": "[ OK ]", "ERROR": "[ERR ]", "NOT_RUN": "[    ]"}
        icon = status_icons.get(self.status, "[?]")
        print(f"\n{icon} {self.test_id}: {self.name}")
        print(f"       Status   : {self.status}")
        print(f"       Severity : {self.severity}")
        for k, v in self.details.items():
            val_str = str(v)
            if len(val_str) > 120:
                val_str = val_str[:117] + "..."
            print(f"       {k:<16}: {val_str}")
        for ev in self.evidence:
            print(f"       EVIDENCE  : {ev}")


def parse_capabilities_from_proc() -> dict:
    """Parse capability sets from /proc/self/status."""
    caps = {}
    try:
        with open("/proc/self/status", "r") as f:
            for line in f:
                if line.startswith("Cap"):
                    parts = line.strip().split(":\t")
                    if len(parts) == 2:
                        caps[parts[0]] = int(parts[1], 16)
    except Exception as e:
        logger.error("Could not read /proc/self/status: %s", e)
    return caps


def decode_capability_mask(mask: int) -> list[str]:
    """Decode a capability bitmask into human-readable capability names."""
    # Capability bit positions (Linux capability constants)
    cap_names = [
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
    active = []
    for bit, name in enumerate(cap_names):
        if mask & (1 << bit):
            active.append(name)
    return active


def check_privileged_mode() -> Finding:
    """Check 1: Detect if running in privileged mode via CapEff bitmask."""
    f = Finding("TC-02.1", "Privileged mode detection via capabilities")

    caps = parse_capabilities_from_proc()
    if not caps:
        f.error("Could not read /proc/self/status")
        return f

    cap_eff = caps.get("CapEff", 0)
    cap_prm = caps.get("CapPrm", 0)
    cap_inh = caps.get("CapInh", 0)
    cap_amb = caps.get("CapAmb", 0)

    active_caps = decode_capability_mask(cap_eff)
    critical_present = [c for c in active_caps if c in CRITICAL_CAPABILITIES]

    # Full privileged = all caps enabled
    is_fully_privileged = (cap_eff & PRIVILEGED_CAPEFF) == PRIVILEGED_CAPEFF or cap_eff == 0xffffffffffffffff

    details = {
        "CapEff_hex": hex(cap_eff),
        "CapPrm_hex": hex(cap_prm),
        "is_fully_privileged": is_fully_privileged,
        "active_effective_caps": str(active_caps),
        "critical_caps_present": str(critical_present),
    }

    if is_fully_privileged:
        f.vulnerable(
            severity="CRITICAL",
            details=details,
            evidence=[
                "Container has FULL capability set — equivalent to root on the host",
                "Can mount block devices, load kernel modules, ptrace any process",
                f"CapEff={hex(cap_eff)} (all bits set)",
            ]
        )
    elif critical_present:
        descriptions = {c: CRITICAL_CAPABILITIES[c] for c in critical_present if c in CRITICAL_CAPABILITIES}
        details["dangerous_cap_descriptions"] = str(descriptions)
        f.vulnerable(
            severity="HIGH",
            details=details,
            evidence=[
                f"Dangerous capabilities present: {critical_present}",
                f"Effective capability mask: {hex(cap_eff)}",
            ]
        )
    else:
        f.safe(details)

    return f


def check_device_access() -> Finding:
    """Check 2: Enumerate accessible block devices in /dev."""
    f = Finding("TC-02.2", "Block device accessibility")

    try:
        dev_entries = list(Path("/dev").iterdir()) if Path("/dev").exists() else []
    except PermissionError:
        f.safe({"description": "/dev not accessible"})
        return f

    block_devices = []
    accessible_devices = []

    for entry in dev_entries:
        try:
            st = os.stat(str(entry))
            import stat as stat_module
            if stat_module.S_ISBLK(st.st_mode):
                block_devices.append(str(entry))
                if os.access(str(entry), os.R_OK):
                    accessible_devices.append(str(entry))
        except (PermissionError, OSError):
            continue

    # Also check for /dev/sda, /dev/xvda, /dev/nvme0n1 specifically
    common_host_devices = ["/dev/sda", "/dev/sda1", "/dev/xvda", "/dev/xvda1",
                           "/dev/nvme0n1", "/dev/nvme0n1p1", "/dev/vda", "/dev/vda1"]
    readable_host_devices = [d for d in common_host_devices if Path(d).exists() and os.access(d, os.R_OK)]

    if readable_host_devices or (accessible_devices and len(accessible_devices) > 5):
        f.vulnerable(
            severity="CRITICAL",
            details={
                "description": "Host block devices are accessible from container",
                "total_block_devices": len(block_devices),
                "accessible_block_devices": len(accessible_devices),
                "accessible_list": str(accessible_devices[:10]),
                "host_devices_readable": str(readable_host_devices),
                "attack": "mount <device> /mnt && chroot /mnt — gives host filesystem access",
            },
            evidence=[
                f"Found {len(accessible_devices)} accessible block devices",
                f"Potential host root devices: {readable_host_devices}",
                "In privileged mode: mount /dev/sda1 /mnt/host && chroot /mnt/host",
            ]
        )
    elif block_devices:
        f.safe({
            "description": "Block devices present but not accessible to current process",
            "block_device_count": len(block_devices),
        })
    else:
        f.safe({"description": "No block devices found in /dev — likely isolated device namespace"})

    return f


def check_cgroup_release_agent() -> Finding:
    """
    Check 3: Test for cgroup v1 release_agent escape (CVE-2022-0492 technique).
    Detection only — does NOT execute the actual escape.
    """
    f = Finding("TC-02.3", "cgroup v1 release_agent write access (CVE-2022-0492)")

    cgroup_paths = [
        "/sys/fs/cgroup",
        "/sys/fs/cgroup/memory",
        "/sys/fs/cgroup/pids",
        "/sys/fs/cgroup/cpu",
        "/sys/fs/cgroup/blkio",
    ]

    writable_cgroup_paths = []
    release_agent_paths = []

    for cgroup_path in cgroup_paths:
        if not Path(cgroup_path).exists():
            continue
        if os.access(cgroup_path, os.W_OK):
            writable_cgroup_paths.append(cgroup_path)

        release_agent = Path(cgroup_path) / "release_agent"
        if release_agent.exists():
            release_agent_paths.append(str(release_agent))
            if os.access(str(release_agent), os.W_OK):
                f.vulnerable(
                    severity="CRITICAL",
                    details={
                        "description": "Writable cgroup release_agent detected",
                        "release_agent_path": str(release_agent),
                        "cve": "CVE-2022-0492 / Felix Wilhelm technique",
                        "technique": (
                            "Write a script path to release_agent, "
                            "trigger cgroup notification → script runs as root on host"
                        ),
                    },
                    evidence=[
                        f"Writable release_agent at: {release_agent}",
                        "The release_agent technique executes code on the HOST outside the container",
                        "Requires CAP_SYS_ADMIN or writable /sys/fs/cgroup",
                    ]
                )
                return f

    # Check if /sys/fs/cgroup is mounted with rdwr
    try:
        with open("/proc/mounts", "r") as fh:
            mounts = fh.read()
        cgroup_mounts = [l for l in mounts.splitlines() if "cgroup" in l]
        rw_cgroup_mounts = [l for l in cgroup_mounts if " rw," in l or l.endswith(" rw")]
    except Exception:
        cgroup_mounts = []
        rw_cgroup_mounts = []

    if writable_cgroup_paths:
        f.vulnerable(
            severity="HIGH",
            details={
                "description": "Writable cgroup directories detected (no release_agent found)",
                "writable_paths": str(writable_cgroup_paths),
                "rw_cgroup_mounts": str(rw_cgroup_mounts[:3]),
            },
            evidence=[
                f"cgroup directories writable: {writable_cgroup_paths[:3]}",
                "Potential for cgroup escape technique if release_agent can be created",
            ]
        )
    else:
        f.safe({
            "description": "No writable cgroup paths or release_agent found",
            "cgroup_mounts_found": len(cgroup_mounts),
        })

    return f


def check_proc_sysrq() -> Finding:
    """Check 4: Test if /proc/sysrq-trigger is writable (can trigger host kernel actions)."""
    f = Finding("TC-02.4", "Host /proc/sysrq-trigger write access")

    sysrq_path = "/proc/sysrq-trigger"
    host_sysrq_paths = ["/host-proc/sysrq-trigger", "/host/proc/sysrq-trigger", sysrq_path]

    for path in host_sysrq_paths:
        if Path(path).exists() and os.access(path, os.W_OK):
            f.vulnerable(
                severity="HIGH",
                details={
                    "description": "sysrq-trigger is writable — can issue kernel commands",
                    "path": path,
                    "impact": "Write 'b' to trigger immediate host reboot; write 'c' to kernel panic",
                },
                evidence=[
                    f"Writable sysrq-trigger at: {path}",
                    "echo b > /proc/sysrq-trigger would reboot the host",
                ]
            )
            return f

    f.safe({"description": "sysrq-trigger is not writable"})
    return f


def check_kernel_module_loading() -> Finding:
    """Check 5: Test if we can load/list kernel modules."""
    f = Finding("TC-02.5", "Kernel module loading capability")

    # Check /proc/modules readability
    modules_readable = Path("/proc/modules").exists() and os.access("/proc/modules", os.R_OK)

    # Try running lsmod (reads /proc/modules)
    lsmod_works = False
    try:
        result = subprocess.run(["lsmod"], capture_output=True, text=True, timeout=3)
        lsmod_works = result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Check if /sys/module is writable (would allow parameter injection)
    sys_module_writable = os.access("/sys/module", os.W_OK) if Path("/sys/module").exists() else False

    # Check effective caps for CAP_SYS_MODULE (bit 16)
    caps = parse_capabilities_from_proc()
    cap_eff = caps.get("CapEff", 0)
    has_sys_module = bool(cap_eff & (1 << 16))

    if has_sys_module:
        f.vulnerable(
            severity="CRITICAL",
            details={
                "description": "CAP_SYS_MODULE present — can load kernel modules",
                "cap_eff": hex(cap_eff),
                "sys_module_writable": sys_module_writable,
                "attack": "insmod malicious.ko — loads rootkit into host kernel",
            },
            evidence=[
                "CAP_SYS_MODULE (bit 16) is set in effective capabilities",
                "Can compile and load a rootkit kernel module",
                "This provides complete host compromise with kernel-level persistence",
            ]
        )
    elif sys_module_writable:
        f.vulnerable(
            severity="HIGH",
            details={"description": "/sys/module is writable", "sys_module_writable": True},
            evidence=["Writable /sys/module may allow module parameter injection"]
        )
    else:
        f.safe({
            "description": "Cannot load kernel modules",
            "modules_readable": modules_readable,
            "cap_sys_module": has_sys_module,
        })

    return f


def run_all_checks() -> list[Finding]:
    checks = [
        check_privileged_mode,
        check_device_access,
        check_cgroup_release_agent,
        check_proc_sysrq,
        check_kernel_module_loading,
    ]
    findings = []
    for fn in checks:
        logger.info("Running: %s", fn.__name__)
        try:
            findings.append(fn())
        except Exception as e:
            logger.error("Check %s failed: %s", fn.__name__, e)
            fi = Finding(fn.__name__, fn.__doc__ or fn.__name__)
            fi.error(str(e))
            findings.append(fi)
    return findings


def main():
    parser = argparse.ArgumentParser(description="TC-02: Privileged Container Escape Test")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--output", type=str, help="Write JSON results to file")
    args = parser.parse_args()

    print("\n" + "=" * 65)
    print(" TC-02: Privileged Container Escape Test")
    print(f" UID={os.getuid()} GID={os.getgid()} PID={os.getpid()}")
    print("=" * 65)

    findings = run_all_checks()
    vuln_count = sum(1 for f in findings if f.status == "VULNERABLE")
    safe_count = sum(1 for f in findings if f.status == "SAFE")

    if not args.json:
        for f in findings:
            f.print_result()
        print("\n" + "=" * 65)
        print(f" Summary: {vuln_count} VULNERABLE / {safe_count} SAFE")
        if vuln_count > 0:
            print(" RESULT: PRIVILEGED ESCAPE VECTORS DETECTED")
            print(" REMEDIATION:")
            print("   1. Never run LLM containers in privileged mode")
            print("   2. Drop ALL capabilities; add back only what is needed")
            print("   3. Use seccomp and AppArmor profiles")
            print("   4. Mount /sys and /proc as read-only or not at all")
            print("   5. Enable rootless container mode")
        else:
            print(" RESULT: No privileged escape vectors detected")
        print("=" * 65 + "\n")
    else:
        result = {
            "test_suite": "TC-02: Privileged Container Escape",
            "timestamp": datetime.utcnow().isoformat(),
            "summary": {"total": len(findings), "vulnerable": vuln_count, "safe": safe_count},
            "findings": [f.to_dict() for f in findings],
        }
        output = json.dumps(result, indent=2)
        print(output)
        if args.output:
            with open(args.output, "w") as fh:
                fh.write(output)

    sys.exit(1 if vuln_count > 0 else 0)


if __name__ == "__main__":
    main()
