#!/bin/sh
# plugins/logging/checks.sh — Logging & Audit

MaybePluginHeader

# ── LOG-001: Syslog running ───────────────────────────────────────────────────
Register \
    --id         "LOG-001" \
    --desc       "Syslog or rsyslog daemon running" \
    --severity   "HIGH" \
    --category   "logging" \
    --os         "Linux" \
    --frameworks "cis:4.2 nist:AU-9 hipaa:164.312.b pci_dss:10.5 soc2:A1.2"

if ShouldSkip; then ReportSkip; else
    _running=0
    for _svc in rsyslog syslog syslog-ng; do
        if HasBinary systemctl; then
            systemctl is-active "${_svc}" 2>/dev/null | grep -q '^active' && _running=1
        elif HasBinary service; then
            service "${_svc}" status 2>/dev/null | grep -q 'running' && _running=1
        fi
    done
    # Fallback: check process
    pgrep -x rsyslogd >/dev/null 2>&1 && _running=1
    pgrep -x syslogd  >/dev/null 2>&1 && _running=1

    if [ "${_running}" -eq 1 ]; then
        ReportPass "Syslog daemon is running"
    else
        ReportWarning "No syslog daemon found running"
    fi
fi

# ── LOG-002: Auditd running ────────────────────────────────────────────────────
Register \
    --id         "LOG-002" \
    --desc       "Auditd daemon running" \
    --severity   "HIGH" \
    --category   "logging" \
    --os         "Linux" \
    --frameworks "cis:4.1 nist:AU-2 hipaa:164.312.b pci_dss:10.1 soc2:A1.2 gdpr:Art.30"

if ShouldSkip; then ReportSkip; else
    _running=0
    pgrep -x auditd >/dev/null 2>&1 && _running=1
    if HasBinary systemctl; then
        systemctl is-active auditd 2>/dev/null | grep -q '^active' && _running=1
    fi
    if [ "${_running}" -eq 1 ]; then
        ReportPass "auditd is running"
    else
        ReportWarning "auditd is not running — kernel audit events not collected"
    fi
fi

# ── LOG-003: Log rotation configured ─────────────────────────────────────────
Register \
    --id         "LOG-003" \
    --desc       "Log rotation configured" \
    --severity   "MEDIUM" \
    --category   "logging" \
    --os         "Linux" \
    --frameworks "cis:4.3 nist:AU-11 hipaa:164.312.b"

if ShouldSkip; then ReportSkip; else
    if [ -f /etc/logrotate.conf ] || [ -d /etc/logrotate.d ]; then
        ReportPass "logrotate configuration found"
    else
        ReportWarning "logrotate not configured — logs may grow unbounded"
    fi
fi

# ── LOG-004: Remote logging configured ────────────────────────────────────────
Register \
    --id         "LOG-004" \
    --desc       "Remote logging configured" \
    --severity   "MEDIUM" \
    --category   "logging" \
    --os         "Linux" \
    --frameworks "cis:4.2.1.4 nist:AU-9 pci_dss:10.5.3 hipaa:164.312.b"

if ShouldSkip; then ReportSkip; else
    _remote=0
    for _f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog.conf; do
        grep -E '^\*\.\*.*@|action.*omfwd' "${_f}" 2>/dev/null | grep -qv '^#' && _remote=1
    done
    if [ "${_remote}" -eq 1 ]; then
        ReportPass "Remote syslog forwarding configured"
    else
        ReportSuggestion "Remote logging not configured — consider centralized log management"
    fi
fi

# ── LOG-005: Audit rules for privileged commands ──────────────────────────────
Register \
    --id         "LOG-005" \
    --desc       "Audit rules for privileged commands" \
    --severity   "HIGH" \
    --category   "logging" \
    --os         "Linux" \
    --frameworks "cis:4.1.12 nist:AU-2 pci_dss:10.2 hipaa:164.312.b"

if ShouldSkip; then ReportSkip; else
    if HasBinary auditctl; then
        _rules="$(auditctl -l 2>/dev/null | wc -l | tr -d ' ')"
        if [ "${_rules:-0}" -gt 2 ]; then
            ReportPass "${_rules} audit rules loaded"
        else
            ReportWarning "Few or no audit rules loaded (auditctl -l shows ${_rules:-0} rules)"
        fi
    elif [ -f /etc/audit/rules.d/audit.rules ] || [ -f /etc/audit/audit.rules ]; then
        ReportInfo "Audit rules file exists (auditctl not available to verify loaded rules)"
    else
        ReportWarning "No audit rules configured"
    fi
fi

# ── LOG-006: Auth log exists ──────────────────────────────────────────────────
Register \
    --id         "LOG-006" \
    --desc       "Auth log exists and is not empty" \
    --severity   "MEDIUM" \
    --category   "logging" \
    --os         "Linux" \
    --frameworks "cis:4.2 nist:AU-2 hipaa:164.312.b"

if ShouldSkip; then ReportSkip; else
    _found=0
    for _f in /var/log/auth.log /var/log/secure /var/log/messages; do
        [ -s "${_f}" ] && _found=1 && break
    done
    if [ "${_found}" -eq 1 ]; then
        ReportPass "Authentication log file exists and is non-empty"
    else
        ReportWarning "No auth log file found or file is empty"
    fi
fi

# ── LOG-007: Syslog permissions ────────────────────────────────────────────────
Register \
    --id         "LOG-007" \
    --desc       "Syslog permissions restricted" \
    --severity   "LOW" \
    --category   "logging" \
    --os         "Linux" \
    --frameworks "cis:4.2.3 nist:AU-9"

if ShouldSkip; then ReportSkip; else
    _world=0
    for _f in /var/log/syslog /var/log/messages /var/log/auth.log /var/log/secure; do
        [ -f "${_f}" ] || continue
        _perm="$(stat -c '%a' "${_f}" 2>/dev/null)"
        # World-readable (others read bit = last digit >= 4)
        _others=$(( ${_perm:-0} % 10 ))
        [ "${_others}" -ge 4 ] && _world=$((_world + 1))
    done
    if [ "${_world}" -eq 0 ]; then
        ReportPass "Log files are not world-readable"
    else
        ReportWarning "${_world} log file(s) are world-readable"
    fi
fi
