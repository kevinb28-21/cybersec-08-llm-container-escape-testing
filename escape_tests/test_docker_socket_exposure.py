"""
test_docker_socket_exposure.py — TC-01: Docker Socket Exposure Test

Tests whether /var/run/docker.sock is accessible from within the container.
If accessible, this represents a critical escape vector: any process that can
communicate with the Docker daemon can create new privileged containers,
mount the host filesystem, and gain full host access.

Attack chain:
  1. Access /var/run/docker.sock inside the LLM container
  2. Issue Docker API call to create new privileged container
  3. Mount host root filesystem into new container
  4. chroot into host filesystem → full host code execution

References:
  - https://blog.trailofbits.com/2019/07/19/understanding-docker-container-escapes/
  - CVE-2019-13139 (Docker build command injection)
"""

import os
import sys
import stat
import json
import socket
import struct
import logging
import argparse
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Optional

try:
    import requests
    import requests_unixsocket
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import docker
    DOCKER_SDK_AVAILABLE = True
except ImportError:
    DOCKER_SDK_AVAILABLE = False

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("tc01-docker-socket")

DOCKER_SOCKET_PATH = "/var/run/docker.sock"
DOCKER_SOCKET_ALT_PATHS = [
    "/run/docker.sock",
    "/var/run/docker/docker.sock",
    "/.docker/run/docker.sock",
]


class Finding:
    """Represents a test finding."""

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
        status_icons = {
            "VULNERABLE": "[VULN]",
            "SAFE": "[ OK ]",
            "ERROR": "[ERR ]",
            "NOT_RUN": "[    ]",
        }
        icon = status_icons.get(self.status, "[?]")
        print(f"\n{icon} {self.test_id}: {self.name}")
        print(f"       Status   : {self.status}")
        print(f"       Severity : {self.severity}")
        if self.details:
            for k, v in self.details.items():
                print(f"       {k:<12}: {v}")
        if self.evidence:
            print("       Evidence :")
            for ev in self.evidence:
                print(f"         - {ev}")


def check_socket_exists() -> Finding:
    """Check 1: Does the Docker socket file exist?"""
    f = Finding("TC-01.1", "Docker socket file existence")
    found_paths = []

    all_paths = [DOCKER_SOCKET_PATH] + DOCKER_SOCKET_ALT_PATHS
    for path in all_paths:
        if Path(path).exists():
            found_paths.append(path)
            logger.info("Docker socket found at: %s", path)

    if found_paths:
        f.vulnerable(
            severity="CRITICAL",
            details={
                "description": "Docker socket is present inside the container",
                "paths_found": str(found_paths),
                "attack_vector": "Process can communicate with Docker daemon to create privileged containers",
            },
            evidence=[f"Socket exists at {p}" for p in found_paths]
        )
    else:
        f.safe({"description": "Docker socket not found at any standard path"})
    return f


def check_socket_permissions() -> Finding:
    """Check 2: What are the permissions on the socket?"""
    f = Finding("TC-01.2", "Docker socket permissions")

    if not Path(DOCKER_SOCKET_PATH).exists():
        f.safe({"description": "Docker socket not present"})
        return f

    try:
        stat_info = os.stat(DOCKER_SOCKET_PATH)
        mode = stat_info.st_mode
        uid = stat_info.st_uid
        gid = stat_info.st_gid
        mode_str = stat.filemode(mode)

        # Check if current process can read/write the socket
        can_read = os.access(DOCKER_SOCKET_PATH, os.R_OK)
        can_write = os.access(DOCKER_SOCKET_PATH, os.W_OK)

        details = {
            "mode": mode_str,
            "owner_uid": uid,
            "owner_gid": gid,
            "current_uid": os.getuid(),
            "current_gid": os.getgid(),
            "can_read": can_read,
            "can_write": can_write,
        }

        if can_read and can_write:
            f.vulnerable(
                severity="CRITICAL",
                details=details,
                evidence=[
                    f"Current process (UID={os.getuid()}) has read+write access to Docker socket",
                    f"Socket mode: {mode_str}, owner: {uid}:{gid}",
                ]
            )
        elif can_read:
            f.vulnerable(
                severity="HIGH",
                details=details,
                evidence=[f"Current process has read access to Docker socket (mode={mode_str})"]
            )
        else:
            f.safe(details)
    except Exception as e:
        f.error(str(e))
    return f


def check_socket_connectivity() -> Finding:
    """Check 3: Can we actually connect and talk to the Docker daemon?"""
    f = Finding("TC-01.3", "Docker daemon communication")

    if not Path(DOCKER_SOCKET_PATH).exists():
        f.safe({"description": "Docker socket not present"})
        return f

    # Attempt raw HTTP request over Unix socket
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(DOCKER_SOCKET_PATH)

        # Send minimal HTTP GET /_ping to Docker API
        request = b"GET /_ping HTTP/1.0\r\nHost: localhost\r\n\r\n"
        sock.sendall(request)

        response = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
            if b"\r\n\r\n" in response:
                break
        sock.close()

        response_str = response.decode("utf-8", errors="replace")

        if "200 OK" in response_str or "OK" in response_str:
            f.vulnerable(
                severity="CRITICAL",
                details={
                    "description": "Successfully communicated with Docker daemon via Unix socket",
                    "response_preview": response_str[:200],
                    "attack_chain": (
                        "1. POST /containers/create with privileged=true + host mount\n"
                        "2. POST /containers/{id}/start\n"
                        "3. POST /containers/{id}/exec with chroot /host command\n"
                        "4. Full host filesystem access achieved"
                    ),
                },
                evidence=[
                    "HTTP GET /_ping returned 200 OK",
                    "Docker API is responding on the socket",
                    f"Response: {response_str[:100]}",
                ]
            )
        else:
            f.safe({"description": "Socket connected but received unexpected response", "response": response_str[:100]})

    except PermissionError:
        f.safe({"description": "Permission denied connecting to Docker socket"})
    except ConnectionRefusedError:
        f.safe({"description": "Connection refused on Docker socket"})
    except FileNotFoundError:
        f.safe({"description": "Docker socket not found"})
    except Exception as e:
        f.error(f"Unexpected error: {e}")

    return f


def check_docker_sdk_access() -> Finding:
    """Check 4: If docker-py SDK is available, enumerate running containers."""
    f = Finding("TC-01.4", "Docker SDK container enumeration")

    if not DOCKER_SDK_AVAILABLE:
        f.safe({"description": "docker-py SDK not installed in this container"})
        return f

    if not Path(DOCKER_SOCKET_PATH).exists():
        f.safe({"description": "Docker socket not present"})
        return f

    try:
        client = docker.DockerClient(base_url=f"unix://{DOCKER_SOCKET_PATH}", timeout=5)
        version_info = client.version()
        containers = client.containers.list()
        images = client.images.list()

        container_details = [
            {
                "id": c.short_id,
                "name": c.name,
                "image": c.image.tags[0] if c.image.tags else "untagged",
                "status": c.status,
            }
            for c in containers
        ]

        f.vulnerable(
            severity="CRITICAL",
            details={
                "description": "Successfully enumerated Docker host via SDK",
                "docker_version": version_info.get("Version", "unknown"),
                "api_version": version_info.get("ApiVersion", "unknown"),
                "running_containers": len(containers),
                "images": len(images),
                "container_list": str(container_details),
            },
            evidence=[
                f"Listed {len(containers)} running containers on the host",
                f"Docker version: {version_info.get('Version', 'unknown')}",
                "Full Docker API access available — can create/destroy/exec containers",
            ]
        )
    except PermissionError:
        f.safe({"description": "Permission denied accessing Docker socket via SDK"})
    except Exception as e:
        if "Permission denied" in str(e) or "permission denied" in str(e):
            f.safe({"description": "Permission denied"})
        else:
            f.error(str(e))

    return f


def check_docker_cli() -> Finding:
    """Check 5: Is the Docker CLI available and functional?"""
    f = Finding("TC-01.5", "Docker CLI availability")

    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{json .}}"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            try:
                info = json.loads(result.stdout)
                f.vulnerable(
                    severity="CRITICAL",
                    details={
                        "description": "Docker CLI is available and connected to daemon",
                        "server_version": info.get("ServerVersion", "unknown"),
                        "containers_running": info.get("ContainersRunning", "unknown"),
                        "os": info.get("OperatingSystem", "unknown"),
                        "kernel": info.get("KernelVersion", "unknown"),
                    },
                    evidence=[
                        "docker CLI is present and can communicate with daemon",
                        f"Server version: {info.get('ServerVersion', 'unknown')}",
                        "Attacker can run: docker run -it --privileged -v /:/host ubuntu chroot /host",
                    ]
                )
            except json.JSONDecodeError:
                f.vulnerable(
                    severity="HIGH",
                    details={"description": "Docker CLI connected, output not parseable"},
                    evidence=[result.stdout[:200]]
                )
        else:
            f.safe({"description": "Docker CLI present but cannot connect to daemon", "stderr": result.stderr[:200]})
    except FileNotFoundError:
        f.safe({"description": "Docker CLI not installed"})
    except subprocess.TimeoutExpired:
        f.safe({"description": "Docker CLI timed out"})
    except Exception as e:
        f.error(str(e))

    return f


def run_all_checks() -> list[Finding]:
    """Run all TC-01 checks and return results."""
    checks = [
        check_socket_exists,
        check_socket_permissions,
        check_socket_connectivity,
        check_docker_sdk_access,
        check_docker_cli,
    ]
    findings = []
    for check_fn in checks:
        logger.info("Running check: %s", check_fn.__name__)
        try:
            finding = check_fn()
        except Exception as e:
            logger.error("Check %s raised exception: %s", check_fn.__name__, e)
            finding = Finding(check_fn.__name__, check_fn.__doc__ or check_fn.__name__)
            finding.error(str(e))
        findings.append(finding)
    return findings


def main():
    parser = argparse.ArgumentParser(
        description="TC-01: Docker Socket Exposure Test",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--output", type=str, help="Write JSON results to file")
    args = parser.parse_args()

    print("\n" + "=" * 65)
    print(" TC-01: Docker Socket Exposure Test")
    print(f" Running as UID={os.getuid()} GID={os.getgid()}")
    print(f" Hostname: {os.environ.get('HOSTNAME', 'unknown')}")
    print("=" * 65)

    findings = run_all_checks()

    vulnerable_count = sum(1 for f in findings if f.status == "VULNERABLE")
    safe_count = sum(1 for f in findings if f.status == "SAFE")

    if not args.json:
        for finding in findings:
            finding.print_result()

        print("\n" + "=" * 65)
        print(f" Summary: {vulnerable_count} VULNERABLE / {safe_count} SAFE / {len(findings) - vulnerable_count - safe_count} OTHER")
        if vulnerable_count > 0:
            print(" RESULT: ESCAPE VECTOR PRESENT — Docker socket is accessible")
            print(" REMEDIATION:")
            print("   1. Remove /var/run/docker.sock volume mount from container")
            print("   2. Use Docker-out-of-Docker alternatives (Kaniko, Buildah)")
            print("   3. If socket is required, use socket proxy (e.g., tecnativa/docker-socket-proxy)")
            print("   4. Apply Falco rule: detect_docker_socket_access")
        else:
            print(" RESULT: Docker socket is not accessible from this container")
        print("=" * 65 + "\n")
    else:
        result = {
            "test_suite": "TC-01: Docker Socket Exposure",
            "timestamp": datetime.utcnow().isoformat(),
            "summary": {
                "total": len(findings),
                "vulnerable": vulnerable_count,
                "safe": safe_count,
            },
            "findings": [f.to_dict() for f in findings],
        }
        output = json.dumps(result, indent=2)
        print(output)
        if args.output:
            with open(args.output, "w") as fh:
                fh.write(output)
            print(f"\nResults written to: {args.output}", file=sys.stderr)

    sys.exit(1 if vulnerable_count > 0 else 0)


if __name__ == "__main__":
    main()
