#!/bin/sh
# plugins/services/checks.sh — Running Services

MaybePluginHeader

_svc_running() {
    _name="$1"
    if HasBinary systemctl; then
        systemctl is-active "${_name}" 2>/dev/null | grep -q '^active' && return 0
    fi
    if HasBinary service; then
        service "${_name}" status 2>/dev/null | grep -q 'running' && return 0
    fi
    pgrep -x "${_name}" >/dev/null 2>&1 && return 0
    return 1
}

# ── SVC-001: No legacy dangerous services ─────────────────────────────────────
Register \
    --id         "SVC-001" \
    --desc       "No unnecessary services running (telnet, rsh, rlogin)" \
    --severity   "HIGH" \
    --category   "services" \
    --os         "Linux" \
    --frameworks "cis:2.3 nist:CM-7 pci_dss:2.2.1 hipaa:164.312.e.1"

if ShouldSkip; then ReportSkip; else
    _bad=""
    for _svc in telnet rsh rlogin rexec tftp nis yp; do
        _svc_running "${_svc}" && _bad="${_bad} ${_svc}"
        HasBinary "${_svc}" && _bad="${_bad} ${_svc}(installed)"
    done
    _bad="$(printf '%s' "${_bad}" | sed 's/^ //')"
    if [ -z "${_bad}" ]; then
        ReportPass "No legacy dangerous services (telnet/rsh/rlogin/tftp/nis) found"
    else
        ReportWarning "Legacy/insecure services found: ${_bad}"
    fi
fi

# ── SVC-002: NFS secure ────────────────────────────────────────────────────────
Register \
    --id         "SVC-002" \
    --desc       "NFS configured securely if enabled" \
    --severity   "HIGH" \
    --category   "services" \
    --os         "Linux" \
    --frameworks "cis:2.3.8 nist:CM-7 pci_dss:2.2.1"

if ShouldSkip; then ReportSkip; else
    if _svc_running nfs-server || _svc_running nfsd; then
        _open=0
        grep -q '^\s*/\s\+\*\|^\s*/\s\+(rw' /etc/exports 2>/dev/null && _open=1
        if [ "${_open}" -eq 1 ]; then
            ReportWarning "NFS exports found with wide-open access (*, (rw)"
        else
            ReportPass "NFS running with restricted exports"
        fi
    else
        ReportInfo "NFS server not running"
    fi
fi

# ── SVC-003: FTP not running or secured ───────────────────────────────────────
Register \
    --id         "SVC-003" \
    --desc       "FTP server not running or secured" \
    --severity   "MEDIUM" \
    --category   "services" \
    --os         "Linux" \
    --frameworks "cis:2.3.5 nist:CM-7 pci_dss:2.2.1"

if ShouldSkip; then ReportSkip; else
    _ftp=0
    for _svc in vsftpd proftpd pure-ftpd ftpd; do
        _svc_running "${_svc}" && _ftp=1
    done
    if [ "${_ftp}" -eq 1 ]; then
        ReportWarning "FTP server is running — use SFTP/FTPS instead"
    else
        ReportPass "No plain FTP server running"
    fi
fi

# ── SVC-004: Samba not running unless required ────────────────────────────────
Register \
    --id         "SVC-004" \
    --desc       "Samba not running unless required" \
    --severity   "MEDIUM" \
    --category   "services" \
    --os         "Linux" \
    --frameworks "cis:2.3.9 nist:CM-7 pci_dss:2.2.1"

if ShouldSkip; then ReportSkip; else
    if _svc_running smbd || _svc_running nmbd; then
        ReportWarning "Samba (smbd/nmbd) is running — disable if not required"
    else
        ReportPass "Samba is not running"
    fi
fi

# ── SVC-005: CUPS disabled on servers ─────────────────────────────────────────
Register \
    --id         "SVC-005" \
    --desc       "CUPS printing service disabled on servers" \
    --severity   "LOW" \
    --category   "services" \
    --os         "Linux" \
    --frameworks "cis:2.3.2 nist:CM-7"

if ShouldSkip; then ReportSkip; else
    [ "${MACHINE_ROLE}" = "workstation" ] && { ReportInfo "CUPS check skipped for workstation role" ; return ; }
    if _svc_running cups; then
        ReportWarning "CUPS is running on a server — disable if not printing"
    else
        ReportPass "CUPS is not running"
    fi
fi

# ── SVC-006: Avahi daemon disabled ────────────────────────────────────────────
Register \
    --id         "SVC-006" \
    --desc       "Avahi daemon disabled" \
    --severity   "MEDIUM" \
    --category   "services" \
    --os         "Linux" \
    --frameworks "cis:2.3.3 nist:CM-7"

if ShouldSkip; then ReportSkip; else
    if _svc_running avahi-daemon; then
        ReportWarning "Avahi mDNS daemon is running — disable on servers"
    else
        ReportPass "Avahi daemon is not running"
    fi
fi

# ── SVC-007: No TFTP server ────────────────────────────────────────────────────
Register \
    --id         "SVC-007" \
    --desc       "No TFTP server running" \
    --severity   "HIGH" \
    --category   "services" \
    --os         "Linux" \
    --frameworks "cis:2.3.6 nist:CM-7 pci_dss:2.2.1"

if ShouldSkip; then ReportSkip; else
    _tftp=0
    for _svc in tftpd atftpd tftp-server in.tftpd; do
        _svc_running "${_svc}" && _tftp=1
    done
    HasBinary tftpd && _tftp=1

    if [ "${_tftp}" -eq 0 ]; then
        ReportPass "No TFTP server running or installed"
    else
        ReportWarning "TFTP server found — remove unless explicitly required"
    fi
fi

# ── SVC-008: NTP/Chrony configured ────────────────────────────────────────────
Register \
    --id         "SVC-008" \
    --desc       "Network time synchronization configured" \
    --severity   "LOW" \
    --category   "services" \
    --os         "Linux" \
    --frameworks "cis:2.2.1 nist:AU-8 pci_dss:10.4"

if ShouldSkip; then ReportSkip; else
    _time_ok=0
    for _svc in chronyd ntpd systemd-timesyncd; do
        _svc_running "${_svc}" && _time_ok=1
    done
    if [ "${_time_ok}" -eq 1 ]; then
        ReportPass "Time synchronization daemon is running"
    else
        ReportSuggestion "No NTP/chrony/timesyncd service found — time accuracy not guaranteed"
    fi
fi
