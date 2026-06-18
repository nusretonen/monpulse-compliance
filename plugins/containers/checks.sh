#!/bin/sh
# plugins/containers/checks.sh — Container Security (Docker/Podman)

MaybePluginHeader

# ── CONT-001: Docker not running as root ──────────────────────────────────────
Register \
    --id         "CONT-001" \
    --desc       "Docker daemon not exposed to non-root users insecurely" \
    --severity   "HIGH" \
    --category   "containers" \
    --os         "Linux" \
    --frameworks "cis:4.1 nist:CM-6 pci_dss:2.2"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary docker; then
        ReportInfo "Docker not installed"
    else
        # Check if dockerd listens on TCP without TLS
        _tcp_unsecured=0
        pgrep -a dockerd 2>/dev/null | grep -q '\-H tcp://' && _tcp_unsecured=1
        [ -f /etc/docker/daemon.json ] && grep -q '"hosts":.*tcp://' /etc/docker/daemon.json 2>/dev/null && _tcp_unsecured=1

        if [ "${_tcp_unsecured}" -eq 1 ]; then
            ReportWarning "Docker daemon listening on TCP without TLS verification"
        else
            ReportPass "Docker daemon not exposed on insecure TCP port"
        fi
    fi
fi

# ── CONT-002: Docker socket permissions ───────────────────────────────────────
Register \
    --id         "CONT-002" \
    --desc       "Docker socket permissions restricted" \
    --severity   "HIGH" \
    --category   "containers" \
    --os         "Linux" \
    --frameworks "cis:4.2 nist:AC-3 pci_dss:7.2"

if ShouldSkip; then ReportSkip; else
    _sock="/var/run/docker.sock"
    if [ ! -S "${_sock}" ]; then
        ReportInfo "Docker socket not found (Docker may not be running)"
    else
        _perm="$(stat -c '%a' "${_sock}" 2>/dev/null)"
        _owner="$(stat -c '%G' "${_sock}" 2>/dev/null)"
        if [ "${_perm}" = "660" ] && [ "${_owner}" = "docker" ]; then
            ReportPass "Docker socket owned by docker group with 660 permissions"
        else
            ReportWarning "Docker socket: perm=${_perm:-?} group=${_owner:-?} — verify restricted access"
        fi
    fi
fi

# ── CONT-003: Docker content trust ────────────────────────────────────────────
Register \
    --id         "CONT-003" \
    --desc       "Docker content trust enabled" \
    --severity   "MEDIUM" \
    --category   "containers" \
    --os         "Linux" \
    --frameworks "cis:4.5 nist:SI-7 pci_dss:2.2"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary docker; then ReportInfo "Docker not installed"; else
        _dct="${DOCKER_CONTENT_TRUST:-0}"
        if [ "${_dct}" = "1" ]; then
            ReportPass "DOCKER_CONTENT_TRUST=1 in environment"
        else
            ReportSuggestion "DOCKER_CONTENT_TRUST not set — unsigned images can be pulled"
        fi
    fi
fi

# ── CONT-004: Seccomp profile ─────────────────────────────────────────────────
Register \
    --id         "CONT-004" \
    --desc       "Docker default seccomp profile in use" \
    --severity   "MEDIUM" \
    --category   "containers" \
    --os         "Linux" \
    --frameworks "cis:4.8 nist:SI-3 pci_dss:2.2"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary docker; then ReportInfo "Docker not installed"; else
        _no_seccomp=0
        if docker info 2>/dev/null | grep -q 'Seccomp: true'; then
            ReportPass "Docker seccomp support enabled in daemon"
        else
            # Check if any running containers have --security-opt seccomp=unconfined
            docker ps --quiet 2>/dev/null | while read -r _cid; do
                docker inspect "${_cid}" 2>/dev/null | grep -q '"seccomp=unconfined"' && _no_seccomp=1
            done
            if [ "${_no_seccomp}" -eq 0 ]; then
                ReportPass "No containers running with seccomp=unconfined"
            else
                ReportWarning "Container(s) running with seccomp=unconfined"
            fi
        fi
    fi
fi

# ── CONT-005: No privileged containers ────────────────────────────────────────
Register \
    --id         "CONT-005" \
    --desc       "No privileged containers running" \
    --severity   "HIGH" \
    --category   "containers" \
    --os         "Linux" \
    --frameworks "cis:5.4 nist:AC-6 pci_dss:7.2"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary docker; then ReportInfo "Docker not installed"; else
        _priv=0
        for _cid in $(docker ps --quiet 2>/dev/null); do
            docker inspect "${_cid}" 2>/dev/null | grep -q '"Privileged": true' && _priv=$((_priv + 1))
        done
        if [ "${_priv}" -eq 0 ]; then
            ReportPass "No privileged containers running"
        else
            ReportWarning "${_priv} privileged container(s) running"
        fi
    fi
fi

# ── CONT-006: Docker audit rules ──────────────────────────────────────────────
Register \
    --id         "CONT-006" \
    --desc       "Docker files covered by audit rules" \
    --severity   "LOW" \
    --category   "containers" \
    --os         "Linux" \
    --frameworks "cis:4.16 nist:AU-2 pci_dss:10.1"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary docker; then ReportInfo "Docker not installed"; else
        _audit_ok=0
        if HasBinary auditctl; then
            auditctl -l 2>/dev/null | grep -q '/usr/bin/docker\|/var/lib/docker\|/etc/docker' && _audit_ok=1
        fi
        if [ "${_audit_ok}" -eq 1 ]; then
            ReportPass "Docker-related paths covered by audit rules"
        else
            ReportSuggestion "Add audit rules for /usr/bin/docker, /var/lib/docker, /etc/docker"
        fi
    fi
fi
