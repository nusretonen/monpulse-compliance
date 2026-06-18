#!/bin/sh
# plugins/packages/checks.sh — Package & Software Audit

MaybePluginHeader

# ── PKG-001: Critical CVE check ────────────────────────────────────────────────
Register \
    --id         "PKG-001" \
    --desc       "No packages with known critical CVEs (via distro security advisories)" \
    --severity   "HIGH" \
    --category   "packages" \
    --os         "Linux" \
    --frameworks "cis:2.1 nist:SI-2 pci_dss:6.3.3 hipaa:164.308.a.5"

if ShouldSkip; then ReportSkip; else
    _updates=0
    if HasBinary apt; then
        apt-get -s upgrade 2>/dev/null | grep -q '^[0-9]* upgraded' && \
            _updates="$(apt-get -s upgrade 2>/dev/null | grep '^[0-9]* upgraded' | awk '{print $1}')"
    elif HasBinary yum; then
        _updates="$(yum check-update --security -q 2>/dev/null | grep -c '^[A-Za-z]' || printf '0')"
    elif HasBinary dnf; then
        _updates="$(dnf check-update --security -q 2>/dev/null | grep -c '^[A-Za-z]' || printf '0')"
    fi

    if [ "${_updates:-0}" -eq 0 ]; then
        ReportPass "No pending security updates detected"
    else
        ReportWarning "${_updates} package(s) with available security updates"
    fi
fi

# ── PKG-002: GPG key verification ─────────────────────────────────────────────
Register \
    --id         "PKG-002" \
    --desc       "Package manager GPG keys verified" \
    --severity   "MEDIUM" \
    --category   "packages" \
    --os         "Linux" \
    --frameworks "cis:2.1 nist:SI-7 pci_dss:6.3.2"

if ShouldSkip; then ReportSkip; else
    _ok=0
    if HasBinary rpm; then
        _keys="$(rpm -q gpg-pubkey 2>/dev/null | wc -l | tr -d ' ')"
        [ "${_keys:-0}" -gt 0 ] && _ok=1
    elif HasBinary apt-key; then
        _keys="$(apt-key list 2>/dev/null | grep -c 'pub' || printf '0')"
        [ "${_keys:-0}" -gt 0 ] && _ok=1
    elif [ -d /etc/apt/trusted.gpg.d ]; then
        ls /etc/apt/trusted.gpg.d/*.gpg 2>/dev/null | grep -q '.' && _ok=1
    fi

    if [ "${_ok}" -eq 1 ]; then
        ReportPass "Package manager GPG keys present"
    else
        ReportWarning "No GPG keys found for package manager"
    fi
fi

# ── PKG-003: Automatic security updates ───────────────────────────────────────
Register \
    --id         "PKG-003" \
    --desc       "Automatic security updates configured" \
    --severity   "LOW" \
    --category   "packages" \
    --os         "Linux" \
    --frameworks "cis:2.1 nist:SI-2 pci_dss:6.3.3"

if ShouldSkip; then ReportSkip; else
    _auto=0
    # Debian/Ubuntu: unattended-upgrades
    if [ -f /etc/apt/apt.conf.d/20auto-upgrades ]; then
        grep -q '"1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null && _auto=1
    fi
    # RHEL/CentOS: dnf-automatic or yum-cron
    for _svc in dnf-automatic yum-cron; do
        if HasBinary systemctl; then
            systemctl is-enabled "${_svc}" 2>/dev/null | grep -q 'enabled' && _auto=1
        fi
    done

    if [ "${_auto}" -eq 1 ]; then
        ReportPass "Automatic security updates configured"
    else
        ReportSuggestion "Automatic security updates not configured"
    fi
fi

# ── PKG-004: Dev tools on production ──────────────────────────────────────────
Register \
    --id         "PKG-004" \
    --desc       "No development tools installed on production server" \
    --severity   "MEDIUM" \
    --category   "packages" \
    --os         "Linux" \
    --frameworks "cis:2.2 nist:CM-7 pci_dss:2.2.1"

if ShouldSkip; then ReportSkip; else
    [ "${MACHINE_ROLE}" = "workstation" ] && { ReportInfo "Dev tools check skipped for workstation role" ; return ; }

    _found_dev=0
    for _tool in gcc g++ make cmake gdb strace ltrace perl-CPAN python-pip npm yarn cargo; do
        HasBinary "${_tool%%-*}" && _found_dev=$((_found_dev + 1))
    done

    if [ "${_found_dev}" -eq 0 ]; then
        ReportPass "No development tools detected"
    else
        ReportSuggestion "${_found_dev} development tool(s) found — verify these are required"
    fi
fi

# ── PKG-005: EOL software detection ───────────────────────────────────────────
Register \
    --id         "PKG-005" \
    --desc       "No end-of-life software versions detected" \
    --severity   "HIGH" \
    --category   "packages" \
    --os         "Linux" \
    --frameworks "cis:2.1 nist:SI-2 pci_dss:6.3.3 hipaa:164.308.a.5"

if ShouldSkip; then ReportSkip; else
    _eol_db="${BASEDIR}/db/software_eol.db"
    if [ ! -f "${_eol_db}" ]; then
        ReportException "EOL database not found: ${_eol_db}"
    else
        _eol_found=0

        # Check Python
        if HasBinary python3; then
            _pyver="$(python3 --version 2>&1 | awk '{print $2}' | cut -d. -f1,2)"
            while IFS=: read -r _pkg _eol_ver _eol_date _note; do
                case "${_pkg}" in \#*) continue ;; esac
                [ "${_pkg}" = "python" ] || continue
                _ev_maj="$(printf '%s' "${_eol_ver}" | cut -d. -f1)"
                _ev_min="$(printf '%s' "${_eol_ver}" | cut -d. -f2)"
                _pv_maj="$(printf '%s' "${_pyver}" | cut -d. -f1)"
                _pv_min="$(printf '%s' "${_pyver}" | cut -d. -f2)"
                if [ "${_pv_maj}" -eq "${_ev_maj}" ] && [ "${_pv_min}" -le "${_ev_min}" ] 2>/dev/null; then
                    _eol_found=$((_eol_found + 1))
                    ReportWarning "Python ${_pyver} is EOL (${_note})"
                fi
            done < "${_eol_db}"
        fi

        # Check OpenSSL
        if HasBinary openssl; then
            _sslver="$(openssl version 2>/dev/null | awk '{print $2}' | sed 's/[a-z]*$//')"
            _ssl_maj="$(printf '%s' "${_sslver}" | cut -d. -f1)"
            _ssl_min="$(printf '%s' "${_sslver}" | cut -d. -f2)"
            while IFS=: read -r _pkg _eol_ver _eol_date _note; do
                case "${_pkg}" in \#*) continue ;; esac
                [ "${_pkg}" = "openssl" ] || continue
                _ev_maj="$(printf '%s' "${_eol_ver}" | cut -d. -f1)"
                _ev_min="$(printf '%s' "${_eol_ver}" | cut -d. -f2)"
                if [ "${_ssl_maj}" -eq "${_ev_maj}" ] && [ "${_ssl_min}" -le "${_ev_min}" ] 2>/dev/null; then
                    _eol_found=$((_eol_found + 1))
                    ReportWarning "OpenSSL ${_sslver} is EOL (${_note})"
                fi
            done < "${_eol_db}"
        fi

        if [ "${_eol_found}" -eq 0 ]; then
            ReportPass "No EOL software versions detected"
        fi
    fi
fi
