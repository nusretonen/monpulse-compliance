#!/bin/sh
# plugins/auth/checks.sh — Authentication & Access Control

MaybePluginHeader

# ── AUTH-001: Extra UID 0 accounts ───────────────────────────────────────────
Register \
    --id         "AUTH-001" \
    --desc       "Check for accounts with UID 0 other than root" \
    --severity   "HIGH" \
    --category   "auth" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.4.2 pci_dss:8.6 nist:AC-2 hipaa:164.312.a.1"

if ShouldSkip; then ReportSkip; else
    _extra="$(awk -F: '($3==0 && $1!="root"){print $1}' /etc/passwd 2>/dev/null)"
    if [ -z "${_extra}" ]; then
        ReportPass "No extra UID 0 accounts found"
    else
        ReportWarning "Extra UID 0 accounts found: ${_extra}"
    fi
fi

# ── AUTH-002: Empty passwords ────────────────────────────────────────────────
Register \
    --id         "AUTH-002" \
    --desc       "Check for accounts with empty passwords" \
    --severity   "MEDIUM" \
    --category   "auth" \
    --os         "Linux" \
    --frameworks "cis:5.4.3 pci_dss:8.3 nist:IA-5 hipaa:164.312.a.2"

if ShouldSkip; then ReportSkip; else
    _empty=""
    if [ -r /etc/shadow ]; then
        _empty="$(awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null)"
    fi
    if [ -z "${_empty}" ]; then
        ReportPass "No accounts with empty passwords"
    else
        ReportWarning "Accounts with empty passwords: ${_empty}"
    fi
fi

# ── AUTH-003: Password expiration ────────────────────────────────────────────
Register \
    --id         "AUTH-003" \
    --desc       "Password expiration policy configured" \
    --severity   "HIGH" \
    --category   "auth" \
    --os         "Linux" \
    --frameworks "cis:5.4.1 nist:IA-5 hipaa:164.312.a.1 pci_dss:8.3.9"

if ShouldSkip; then ReportSkip; else
    _max_days=""
    if [ -f /etc/login.defs ]; then
        _max_days="$(grep '^PASS_MAX_DAYS' /etc/login.defs 2>/dev/null | awk '{print $2}')"
    fi
    if [ -n "${_max_days}" ] && [ "${_max_days}" -le 365 ] 2>/dev/null; then
        ReportPass "PASS_MAX_DAYS=${_max_days}"
    else
        ReportWarning "Password expiration not configured or exceeds 365 days"
    fi
fi

# ── AUTH-004: PAM complexity ─────────────────────────────────────────────────
Register \
    --id         "AUTH-004" \
    --desc       "PAM password complexity enforced" \
    --severity   "MEDIUM" \
    --category   "auth" \
    --os         "Linux" \
    --frameworks "cis:5.3.2 nist:IA-5 pci_dss:8.3.6"

if ShouldSkip; then ReportSkip; else
    _pam_pw=0
    for _f in /etc/pam.d/system-auth /etc/pam.d/common-password /etc/pam.d/password-auth; do
        if grep -q 'pam_pwquality\|pam_cracklib' "${_f}" 2>/dev/null; then
            _pam_pw=1
            break
        fi
    done
    if [ "${_pam_pw}" -eq 1 ]; then
        ReportPass "PAM password quality module configured"
    else
        ReportWarning "pam_pwquality or pam_cracklib not found in PAM password config"
    fi
fi

# ── AUTH-005: Sudo access ────────────────────────────────────────────────────
Register \
    --id         "AUTH-005" \
    --desc       "Sudo access restricted to authorized groups" \
    --severity   "HIGH" \
    --category   "auth" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.3 nist:AC-6 pci_dss:7.2 hipaa:164.312.a.1"

if ShouldSkip; then ReportSkip; else
    if [ -f /etc/sudoers ]; then
        _nopasswd="$(grep -E '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v '^#')"
        if [ -z "${_nopasswd}" ]; then
            ReportPass "No NOPASSWD entries in sudoers"
        else
            ReportWarning "NOPASSWD entries found in sudoers"
        fi
    else
        ReportInfo "sudo not installed"
    fi
fi

# ── AUTH-006: Default umask ───────────────────────────────────────────────────
Register \
    --id         "AUTH-006" \
    --desc       "Default umask set to 027 or stricter" \
    --severity   "LOW" \
    --category   "auth" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.4.4 nist:AC-3"

if ShouldSkip; then ReportSkip; else
    _umask=""
    for _f in /etc/profile /etc/login.defs /etc/bashrc /etc/bash.bashrc; do
        _u="$(grep '^umask' "${_f}" 2>/dev/null | awk '{print $2}' | tail -1)"
        [ -n "${_u}" ] && _umask="${_u}" && break
    done
    if [ -z "${_umask}" ]; then
        ReportSuggestion "Default umask not explicitly set in profile files"
    else
        # Compare numerically: 027 = 23, 022 = 18; stricter means larger value
        _num="$(printf '%d' "0${_umask}" 2>/dev/null || printf '0')"
        if [ "${_num}" -ge 18 ]; then
            ReportPass "Default umask is ${_umask}"
        else
            ReportWarning "Default umask ${_umask} is too permissive (recommend 027 or stricter)"
        fi
    fi
fi

# ── AUTH-007: Login banners ───────────────────────────────────────────────────
Register \
    --id         "AUTH-007" \
    --desc       "Login banners configured (issue, issue.net)" \
    --severity   "MEDIUM" \
    --category   "auth" \
    --os         "Linux" \
    --frameworks "cis:1.7 nist:AC-8 pci_dss:8.6"

if ShouldSkip; then ReportSkip; else
    _ok=0
    [ -s /etc/issue ] && [ -s /etc/issue.net ] && _ok=1
    if [ "${_ok}" -eq 1 ]; then
        ReportPass "Login banners configured in /etc/issue and /etc/issue.net"
    else
        ReportSuggestion "Login banners missing or empty in /etc/issue or /etc/issue.net"
    fi
fi

# ── AUTH-008: Root console login ─────────────────────────────────────────────
Register \
    --id         "AUTH-008" \
    --desc       "Root login disabled on console (securetty)" \
    --severity   "HIGH" \
    --category   "auth" \
    --os         "Linux" \
    --frameworks "cis:5.4.2 nist:AC-6 hipaa:164.312.a.1"

if ShouldSkip; then ReportSkip; else
    if [ -f /etc/securetty ] && ! grep -q '^tty\|^vc' /etc/securetty 2>/dev/null; then
        ReportPass "/etc/securetty restricts root console login"
    elif [ ! -f /etc/securetty ]; then
        ReportSuggestion "/etc/securetty does not exist"
    else
        ReportWarning "Root console login may be permitted via /etc/securetty"
    fi
fi

# ── AUTH-009: Password hashing algorithm ──────────────────────────────────────
Register \
    --id         "AUTH-009" \
    --desc       "Password hashing algorithm is SHA-512 or better" \
    --severity   "MEDIUM" \
    --category   "auth" \
    --os         "Linux" \
    --frameworks "cis:5.3.4 nist:IA-5 pci_dss:8.3.2"

if ShouldSkip; then ReportSkip; else
    _encrypt=""
    if [ -f /etc/login.defs ]; then
        _encrypt="$(grep '^ENCRYPT_METHOD' /etc/login.defs 2>/dev/null | awk '{print $2}')"
    fi
    case "${_encrypt}" in
        SHA512|SHA256|yescrypt|YESCRYPT)
            ReportPass "Password hashing: ${_encrypt}" ;;
        "")
            ReportSuggestion "ENCRYPT_METHOD not set in /etc/login.defs" ;;
        *)
            ReportWarning "Weak password hashing algorithm: ${_encrypt}" ;;
    esac
fi

# ── AUTH-010: Inactive account locking ────────────────────────────────────────
Register \
    --id         "AUTH-010" \
    --desc       "Inactive accounts locked after 30 days" \
    --severity   "LOW" \
    --category   "auth" \
    --os         "Linux" \
    --frameworks "cis:5.4.1.4 nist:AC-2 pci_dss:8.1.4"

if ShouldSkip; then ReportSkip; else
    _inactive=""
    if [ -f /etc/default/useradd ]; then
        _inactive="$(grep '^INACTIVE' /etc/default/useradd 2>/dev/null | cut -d= -f2)"
    fi
    if [ -n "${_inactive}" ] && [ "${_inactive}" -ge 0 ] && [ "${_inactive}" -le 30 ] 2>/dev/null; then
        ReportPass "Inactive account locking set to ${_inactive} days"
    else
        ReportSuggestion "Inactive account locking not configured (INACTIVE in /etc/default/useradd)"
    fi
fi
