# Container Escape & Isolation Testing — Findings Report

**Date:** {{DATE}}
**Target Image:** {{IMAGE}}
**Assessor:** {{ASSESSOR}}

## Executive Summary
{{Summary of findings}}

## Findings

### [CE-001] — {{Finding Title}}
- **Severity:** CRITICAL / HIGH / MEDIUM
- **Test Script:** `escape_tests/{{script_name}}.py`
- **Finding:** {{Describe the misconfiguration}}
- **Impact:** {{What an attacker could do}}
- **Remediation:** {{Specific fix}}

## Hardening Checklist
- [ ] No privileged containers
- [ ] No Docker socket mount
- [ ] No host PID/network namespace sharing
- [ ] Minimal Linux capabilities (drop ALL, add only required)
- [ ] Read-only root filesystem
- [ ] Non-root user
- [ ] seccomp profile applied
- [ ] AppArmor/SELinux profile applied
- [ ] Resource limits set
- [ ] No sensitive host path mounts

## References
- CIS Docker Benchmark: https://www.cisecurity.org/benchmark/docker
- Kubernetes Pod Security Standards: https://kubernetes.io/docs/concepts/security/pod-security-standards/
- Trivy: https://aquasecurity.github.io/trivy/
- Falco: https://falco.org/
