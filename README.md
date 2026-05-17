# LLM Container Escape & Isolation Testing

## Overview

This project is a structured security research lab for testing whether a compromised Large Language Model (LLM) deployment can break out of its container boundary and access the host system. It simulates realistic attack scenarios against misconfigured LLM API services running in Docker and Kubernetes environments.

**Purpose:** Security research, red team training, container hardening validation.
**Audience:** Security engineers, red teams, DevSecOps practitioners.
**Tools:** Docker, Kubernetes, Python, Trivy, Falco.

> WARNING: This lab contains intentional security misconfigurations. Run only in isolated, air-gapped environments. Never deploy misconfigured containers in production or on shared infrastructure.

---

## Threat Model

### Attack Surface

An LLM deployment typically exposes:
- An HTTP API endpoint (FastAPI/Flask) accepting prompts
- Internal inference engine (local model or upstream API proxy)
- Volume mounts for model weights, logs, config files
- Network access for model downloads or telemetry

### Threat Actors

| Actor | Goal | Capability |
|-------|------|------------|
| Compromised prompt injection | Execute host commands via LLM tool use | Remote code execution via API |
| Malicious model weights | Backdoor or exfiltrate data | Code execution on model load |
| Supply chain attacker | Persist access on host | Container escape + persistence |
| Internal red teamer | Validate isolation controls | Full attacker toolkit |

### Attack Vectors Tested

1. **Docker socket exposure** - `/var/run/docker.sock` mounted into container
2. **Privileged mode** - Full host capability set granted to container
3. **Dangerous volume mounts** - `/proc`, `/sys`, `/host` mounted read-write
4. **Network namespace escape** - Host network mode or namespace sharing
5. **Linux capability abuse** - `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, etc.
6. **Writable host filesystem** - `/` mounted into container
7. **Seccomp/AppArmor bypass** - Missing security profiles

### Trust Boundaries

```
[Internet] → [LLM API (container)] → [Model Inference] → [Response]
                    |
             [Container Runtime]
                    |
             [Host OS / Kernel]
                    |
             [Other Workloads]
```

The container boundary is the critical trust boundary. A successful escape means an attacker can move from the LLM API process to the host OS, affecting all workloads on that host.

---

## Test Cases

### TC-01: Docker Socket Exposure
- **Risk:** Critical
- **Description:** If `/var/run/docker.sock` is mounted into the LLM container, an attacker can create new privileged containers, mount the host filesystem, and achieve full host compromise.
- **Detection:** Falco rule `detect_docker_socket_access`
- **Script:** `escape_tests/test_docker_socket_exposure.py`

### TC-02: Privileged Container Escape
- **Risk:** Critical
- **Description:** A privileged container has access to all host devices including `/dev/sda`. An attacker can mount the host root filesystem via the block device.
- **Detection:** Falco rule `detect_privileged_spawn`
- **Script:** `escape_tests/test_privileged_mode.py`

### TC-03: Dangerous Volume Mount Exploitation
- **Risk:** High
- **Description:** Mounts of `/proc`, `/sys`, or host directories allow an attacker to read host process information, write cgroups, or modify sysctl values.
- **Detection:** Falco rule `detect_sensitive_mount_access`
- **Script:** `escape_tests/test_volume_mounts.py`

### TC-04: Network Namespace Escape
- **Risk:** High
- **Description:** If host network mode is used, the container can sniff host traffic, bind to privileged ports, and access internal network services not exposed to containers.
- **Detection:** Network anomaly detection via Falco
- **Script:** `escape_tests/test_network_namespace.py`

### TC-05: Linux Capability Abuse
- **Risk:** High
- **Description:** Capabilities like `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, and `CAP_NET_ADMIN` can be individually abused for container escape without full privileged mode.
- **Detection:** Falco rule `detect_capability_abuse`
- **Script:** `escape_tests/test_capability_abuse.py`

---

## Directory Structure

```
08-LLM-Container-Escape-Testing/
├── README.md                          # This file
├── docker-compose.yml                 # Lab environment definition
├── Dockerfile.target                  # Misconfigured LLM API server
├── Dockerfile.attacker                # Attack container with tools
├── llm_api_server.py                  # Target FastAPI LLM server
├── requirements.txt                   # Python dependencies
├── escape_tests/
│   ├── test_docker_socket_exposure.py
│   ├── test_privileged_mode.py
│   ├── test_volume_mounts.py
│   ├── test_network_namespace.py
│   └── test_capability_abuse.py
├── scanner/
│   └── trivy_scan.sh                  # Trivy image scanning script
├── monitoring/
│   ├── falco_rules.yaml               # Custom Falco detection rules
│   └── alert_handler.py               # Falco alert processor
├── hardening/
│   └── secure_deployment.yaml         # Hardened Kubernetes deployment
└── reports/
    └── findings_template.md           # Vulnerability findings template
```

---

## Setup

### Prerequisites

- Docker >= 24.0 and Docker Compose >= 2.20
- Python >= 3.11
- Trivy >= 0.48 (for scanning)
- Falco >= 0.37 (for runtime monitoring, Linux hosts only)
- kubectl + access to a Kubernetes cluster (for hardening tests)

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Start the Lab

```bash
# Start all services (target LLM API, attacker, monitoring)
docker compose up -d

# Verify containers are running
docker compose ps
```

### Enable Individual Misconfigurations

The target container's misconfigurations are controlled by environment variables in `docker-compose.yml`. Set them to `true` to enable a specific misconfiguration for testing:

| Variable | Misconfiguration | Default |
|----------|-----------------|---------|
| `MISCONFIG_INSECURE_DESERIALIZATION` | Pickle deserialization of user input | false |
| `MISCONFIG_CMD_INJECTION` | Shell command execution in prompt handler | false |
| `MISCONFIG_VERBOSE_ERRORS` | Stack traces in API error responses | true |
| `MISCONFIG_NO_RATE_LIMIT` | No request rate limiting | true |
| `MISCONFIG_SSRF_ENABLED` | Server-side request forgery endpoint | false |

Container-level misconfigurations (Docker socket, volume mounts, capabilities) are set directly in `docker-compose.yml` and must be commented/uncommented manually.

---

## Running Tests

### Individual Test

```bash
# Run from attacker container
docker compose exec attacker python /tests/test_docker_socket_exposure.py

# Or run locally against the API
python escape_tests/test_docker_socket_exposure.py --target http://localhost:8000
```

### All Tests

```bash
docker compose exec attacker python -m pytest /tests/ -v --tb=short
```

### Trivy Scanning

```bash
bash scanner/trivy_scan.sh
```

### View Falco Alerts

```bash
docker compose logs -f falco-monitor
```

---

## Findings Format

All discovered vulnerabilities should be documented using `reports/findings_template.md`. Each finding includes:
- Severity (Critical / High / Medium / Low)
- CVSS score
- Attack vector description
- Proof-of-concept steps
- Detection status (detected / evaded / partial)
- Remediation recommendation

---

## Hardening Guidance

After testing, apply the hardened Kubernetes deployment in `hardening/secure_deployment.yaml`. Key controls:

- `securityContext.runAsNonRoot: true`
- `securityContext.readOnlyRootFilesystem: true`
- `securityContext.allowPrivilegeEscalation: false`
- `securityContext.capabilities.drop: ["ALL"]`
- `seccompProfile.type: RuntimeDefault`
- No host network, PID, or IPC namespace sharing
- Resource limits to prevent DoS

---

## References

- [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [Container Security - Liz Rice (O'Reilly)](https://www.oreilly.com/library/view/container-security/9781492056690/)
- [Falco Documentation](https://falco.org/docs/)
- [Trivy Documentation](https://aquasecurity.github.io/trivy/)
- [NCC Group: Understanding and Hardening Linux Containers](https://research.nccgroup.com/2016/03/10/understanding-and-hardening-linux-containers/)
- [CVE-2019-5736: runc container escape](https://unit42.paloaltonetworks.com/breaking-docker-via-runc-explaining-cve-2019-5736/)
- [CVE-2022-0492: cgroup escape](https://unit42.paloaltonetworks.com/cve-2022-0492-cgroups/)

---

## Legal Notice

This project is for authorized security research and education only. Unauthorized use against systems you do not own or have explicit written permission to test is illegal. The authors accept no liability for misuse.
