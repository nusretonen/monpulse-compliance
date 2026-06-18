#!/bin/sh
# plugins/ssh/checks.sh — SSH Server Configuration

MaybePluginHeader

SSH_CONFIG="/etc/ssh/sshd_config"

# Helper: read sshd_config parameter value
SshdParam() {
    _param="$1"
    if [ -f "${SSH_CONFIG}" ]; then
        grep -i "^${_param}" "${SSH_CONFIG}" 2>/dev/null | awk '{print $2}' | tail -1
    fi
}

# ── SSH-001: Protocol version ────────────────────────────────────────────────
Register \
    --id         "SSH-001" \
    --desc       "SSH Protocol 2 enforced" \
    --severity   "HIGH" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.1 pci_dss:2.2.6 nist:SC-8 hipaa:164.312.e.1"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then
        ReportInfo "sshd not installed"
    else
        # Protocol keyword removed in OpenSSH 7.4+ (only v2 supported)
        _proto="$(SshdParam Protocol)"
        if [ -z "${_proto}" ] || [ "${_proto}" = "2" ]; then
            ReportPass "SSH Protocol 2 enforced (OpenSSH 7.4+ default)"
        else
            ReportWarning "SSH Protocol not restricted to 2 (Protocol=${_proto})"
        fi
    fi
fi

# ── SSH-002: Root login ───────────────────────────────────────────────────────
Register \
    --id         "SSH-002" \
    --desc       "SSH root login disabled" \
    --severity   "HIGH" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.8 pci_dss:8.6 nist:AC-6 hipaa:164.312.a.1"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then ReportInfo "sshd not installed"; else
        _val="$(SshdParam PermitRootLogin)"
        case "${_val}" in
            no|"") ReportPass "SSH PermitRootLogin is disabled" ;;
            *)     ReportWarning "SSH PermitRootLogin=${_val:-unset (default may allow)}" ;;
        esac
    fi
fi

# ── SSH-003: PasswordAuthentication ──────────────────────────────────────────
Register \
    --id         "SSH-003" \
    --desc       "SSH PasswordAuthentication disabled" \
    --severity   "MEDIUM" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.11 nist:IA-2 pci_dss:8.4"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then ReportInfo "sshd not installed"; else
        _val="$(SshdParam PasswordAuthentication)"
        if [ "${_val}" = "no" ]; then
            ReportPass "SSH PasswordAuthentication is disabled"
        else
            ReportWarning "SSH PasswordAuthentication=${_val:-yes (default)}"
        fi
    fi
fi

# ── SSH-004: MaxAuthTries ─────────────────────────────────────────────────────
Register \
    --id         "SSH-004" \
    --desc       "SSH MaxAuthTries set to 4 or less" \
    --severity   "HIGH" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.7 nist:AC-7 pci_dss:8.3.4"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then ReportInfo "sshd not installed"; else
        _val="$(SshdParam MaxAuthTries)"
        if [ -z "${_val}" ]; then
            ReportWarning "SSH MaxAuthTries not set (default is 6)"
        elif [ "${_val}" -le 4 ] 2>/dev/null; then
            ReportPass "SSH MaxAuthTries=${_val}"
        else
            ReportWarning "SSH MaxAuthTries=${_val} (recommend ≤4)"
        fi
    fi
fi

# ── SSH-005: PermitEmptyPasswords ────────────────────────────────────────────
Register \
    --id         "SSH-005" \
    --desc       "SSH PermitEmptyPasswords disabled" \
    --severity   "MEDIUM" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.9 nist:IA-5 hipaa:164.312.a.2"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then ReportInfo "sshd not installed"; else
        _val="$(SshdParam PermitEmptyPasswords)"
        if [ -z "${_val}" ] || [ "${_val}" = "no" ]; then
            ReportPass "SSH PermitEmptyPasswords=no"
        else
            ReportWarning "SSH PermitEmptyPasswords=${_val}"
        fi
    fi
fi

# ── SSH-006: IgnoreRhosts ─────────────────────────────────────────────────────
Register \
    --id         "SSH-006" \
    --desc       "SSH IgnoreRhosts enabled" \
    --severity   "MEDIUM" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.6 nist:SC-10"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then ReportInfo "sshd not installed"; else
        _val="$(SshdParam IgnoreRhosts)"
        if [ -z "${_val}" ] || [ "${_val}" = "yes" ]; then
            ReportPass "SSH IgnoreRhosts=yes"
        else
            ReportWarning "SSH IgnoreRhosts=${_val} (rhosts-based auth may be allowed)"
        fi
    fi
fi

# ── SSH-007: LogLevel ─────────────────────────────────────────────────────────
Register \
    --id         "SSH-007" \
    --desc       "SSH LogLevel set to INFO or VERBOSE" \
    --severity   "LOW" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.5 nist:AU-2 hipaa:164.312.b"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then ReportInfo "sshd not installed"; else
        _val="$(SshdParam LogLevel)"
        case "${_val}" in
            INFO|VERBOSE|DEBUG*) ReportPass "SSH LogLevel=${_val}" ;;
            "")                  ReportSuggestion "SSH LogLevel not set (default INFO)" ;;
            *)                   ReportWarning "SSH LogLevel=${_val} (too low)" ;;
        esac
    fi
fi

# ── SSH-008: LoginGraceTime ────────────────────────────────────────────────────
Register \
    --id         "SSH-008" \
    --desc       "SSH LoginGraceTime 60 seconds or less" \
    --severity   "MEDIUM" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.15 nist:AC-7"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then ReportInfo "sshd not installed"; else
        _val="$(SshdParam LoginGraceTime)"
        _secs="${_val:-120}"
        # Strip trailing 'm' if minutes
        case "${_val}" in *m) _secs=$(( ${_val%m} * 60 )) ;; esac
        if [ "${_secs}" -le 60 ] 2>/dev/null; then
            ReportPass "SSH LoginGraceTime=${_val:-120 (default)}"
        else
            ReportWarning "SSH LoginGraceTime=${_val:-120 (default)} exceeds 60s"
        fi
    fi
fi

# ── SSH-009: Banner ────────────────────────────────────────────────────────────
Register \
    --id         "SSH-009" \
    --desc       "SSH Banner configured" \
    --severity   "LOW" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.19 nist:AC-8 pci_dss:8.6"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then ReportInfo "sshd not installed"; else
        _val="$(SshdParam Banner)"
        if [ -n "${_val}" ] && [ "${_val}" != "none" ]; then
            ReportPass "SSH Banner=${_val}"
        else
            ReportSuggestion "SSH Banner not configured"
        fi
    fi
fi

# ── SSH-010: AllowTcpForwarding ────────────────────────────────────────────────
Register \
    --id         "SSH-010" \
    --desc       "SSH AllowTcpForwarding disabled" \
    --severity   "MEDIUM" \
    --category   "ssh" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.2.20 nist:SC-7"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sshd; then ReportInfo "sshd not installed"; else
        _val="$(SshdParam AllowTcpForwarding)"
        if [ "${_val}" = "no" ]; then
            ReportPass "SSH AllowTcpForwarding=no"
        else
            ReportWarning "SSH AllowTcpForwarding=${_val:-yes (default)} — tunneling possible"
        fi
    fi
fi
