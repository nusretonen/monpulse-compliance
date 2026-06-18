#!/bin/sh
# lib/system.sh — Binary discovery and PATH scanning

# Associative-style lookup via a flat file in tmpdir
# Format: BINARY_NAME=FULL_PATH  (one per line)
BINARY_MAP_FILE="${TMPDIR_MP}/binaries.txt"

DetectBinaries() {
    # Core POSIX utilities — always expected
    for bin in awk grep sed sort uniq cut wc find; do
        _path="$(command -v "${bin}" 2>/dev/null)"
        if [ -n "${_path}" ]; then
            printf '%s=%s\n' "${bin}" "${_path}" >> "${BINARY_MAP_FILE}"
        fi
    done

    # Optional security tools
    for bin in ss netstat ip ifconfig iptables nftables \
               sysctl uname id passwd useradd \
               openssl openssl3 \
               sshd ssh \
               auditd ausearch auditctl \
               systemctl service launchctl \
               docker podman \
               rpm dpkg apt yum dnf pacman \
               rkhunter chkrootkit \
               nginx apache2 httpd; do
        _path="$(command -v "${bin}" 2>/dev/null)"
        if [ -n "${_path}" ]; then
            printf '%s=%s\n' "${bin}" "${_path}" >> "${BINARY_MAP_FILE}"
        fi
    done
    LogDebug "Binary discovery complete: $(wc -l < "${BINARY_MAP_FILE}" | tr -d ' ') binaries found"
}

# HasBinary <name>  → 0 if binary was discovered
HasBinary() {
    grep -q "^$1=" "${BINARY_MAP_FILE}" 2>/dev/null
}

# BinaryPath <name>  → prints full path
BinaryPath() {
    grep "^$1=" "${BINARY_MAP_FILE}" 2>/dev/null | cut -d= -f2
}
