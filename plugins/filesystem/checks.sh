#!/bin/sh
# plugins/filesystem/checks.sh — Filesystem Permissions & Mounts

MaybePluginHeader

# ── FS-001: World-writable files in /etc ──────────────────────────────────────
Register \
    --id         "FS-001" \
    --desc       "No world-writable files in /etc" \
    --severity   "HIGH" \
    --category   "filesystem" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:6.1 nist:AC-3 hipaa:164.312.a.1"

if ShouldSkip; then ReportSkip; else
    _ww="$(find /etc -maxdepth 3 -perm -002 -not -type l 2>/dev/null | head -5)"
    if [ -z "${_ww}" ]; then
        ReportPass "No world-writable files found in /etc"
    else
        ReportWarning "World-writable files found in /etc: $(printf '%s' "${_ww}" | tr '\n' ' ')"
    fi
fi

# ── FS-002: Unauthorized SUID/SGID binaries ───────────────────────────────────
Register \
    --id         "FS-002" \
    --desc       "No unauthorized SUID/SGID binaries" \
    --severity   "HIGH" \
    --category   "filesystem" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:6.1 nist:CM-6 hipaa:164.312.a.1"

if ShouldSkip; then ReportSkip; else
    # Count SUID/SGID outside known system paths
    _suspicious=0
    _found=""
    while IFS= read -r _f; do
        case "${_f}" in
            /usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib*|/usr/libexec*) ;;
            *) _suspicious=$((_suspicious + 1)) ; _found="${_found} ${_f}" ;;
        esac
    done << EOF
$(find / -xdev -perm /6000 -type f 2>/dev/null | head -20)
EOF
    if [ "${_suspicious}" -eq 0 ]; then
        ReportPass "No unexpected SUID/SGID binaries outside system paths"
    else
        ReportWarning "Unexpected SUID/SGID binaries found:${_found}"
    fi
fi

# ── FS-003: Sticky bit on world-writable dirs ─────────────────────────────────
Register \
    --id         "FS-003" \
    --desc       "Sticky bit set on world-writable directories" \
    --severity   "MEDIUM" \
    --category   "filesystem" \
    --os         "Linux" \
    --frameworks "cis:6.1.1 nist:AC-3"

if ShouldSkip; then ReportSkip; else
    _bad="$(find / -xdev -type d -perm -0002 -not -perm -1000 2>/dev/null | head -5)"
    if [ -z "${_bad}" ]; then
        ReportPass "All world-writable directories have sticky bit set"
    else
        ReportWarning "World-writable dirs without sticky bit: $(printf '%s' "${_bad}" | tr '\n' ' ')"
    fi
fi

# ── FS-004: Separate /tmp partition ───────────────────────────────────────────
Register \
    --id         "FS-004" \
    --desc       "Separate partition for /tmp" \
    --severity   "MEDIUM" \
    --category   "filesystem" \
    --os         "Linux" \
    --frameworks "cis:1.1.2 nist:SC-4"

if ShouldSkip; then ReportSkip; else
    if mount | grep -q ' on /tmp '; then
        ReportPass "/tmp is a separate mount"
    else
        ReportSuggestion "/tmp is not a separate partition (recommended for isolation)"
    fi
fi

# ── FS-005: noexec on /tmp ────────────────────────────────────────────────────
Register \
    --id         "FS-005" \
    --desc       "noexec option on /tmp mount" \
    --severity   "LOW" \
    --category   "filesystem" \
    --os         "Linux" \
    --frameworks "cis:1.1.3 nist:CM-6"

if ShouldSkip; then ReportSkip; else
    if mount | grep ' on /tmp ' | grep -q 'noexec'; then
        ReportPass "/tmp mounted with noexec"
    else
        ReportSuggestion "/tmp not mounted with noexec option"
    fi
fi

# ── FS-006: nodev on /tmp ─────────────────────────────────────────────────────
Register \
    --id         "FS-006" \
    --desc       "nodev option on /tmp mount" \
    --severity   "MEDIUM" \
    --category   "filesystem" \
    --os         "Linux" \
    --frameworks "cis:1.1.4 nist:CM-6"

if ShouldSkip; then ReportSkip; else
    if mount | grep ' on /tmp ' | grep -q 'nodev'; then
        ReportPass "/tmp mounted with nodev"
    else
        ReportSuggestion "/tmp not mounted with nodev option"
    fi
fi

# ── FS-007: Separate /home partition ──────────────────────────────────────────
Register \
    --id         "FS-007" \
    --desc       "Separate partition for /home" \
    --severity   "LOW" \
    --category   "filesystem" \
    --os         "Linux" \
    --frameworks "cis:1.1.12 nist:SC-4"

if ShouldSkip; then ReportSkip; else
    if mount | grep -q ' on /home '; then
        ReportPass "/home is a separate mount"
    else
        ReportInfo "/home is not a separate partition"
    fi
fi

# ── FS-008: noexec on removable media ─────────────────────────────────────────
Register \
    --id         "FS-008" \
    --desc       "noexec on removable media mounts" \
    --severity   "MEDIUM" \
    --category   "filesystem" \
    --os         "Linux" \
    --frameworks "cis:1.1.20 nist:CM-7"

if ShouldSkip; then ReportSkip; else
    _bad=0
    while IFS= read -r _line; do
        _dev="$(printf '%s' "${_line}" | awk '{print $1}')"
        case "${_dev}" in /dev/sd*|/dev/hd*|/dev/vd*)
            printf '%s' "${_line}" | grep -q 'noexec' || _bad=$((_bad + 1))
        esac
    done << EOF
$(mount 2>/dev/null)
EOF
    if [ "${_bad}" -eq 0 ]; then
        ReportPass "Removable media mounts have noexec"
    else
        ReportWarning "${_bad} disk mount(s) missing noexec option"
    fi
fi

# ── FS-009: /etc/passwd and /etc/shadow permissions ───────────────────────────
Register \
    --id         "FS-009" \
    --desc       "/etc/passwd and /etc/shadow permissions correct" \
    --severity   "HIGH" \
    --category   "filesystem" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:6.1.2 nist:AC-3 hipaa:164.312.a.1"

if ShouldSkip; then ReportSkip; else
    _ok=1
    _passwd_perm="$(stat -c '%a' /etc/passwd 2>/dev/null || stat -f '%OLp' /etc/passwd 2>/dev/null)"
    _shadow_perm="$(stat -c '%a' /etc/shadow 2>/dev/null || stat -f '%OLp' /etc/shadow 2>/dev/null)"

    [ "${_passwd_perm}" != "644" ] && _ok=0
    [ -f /etc/shadow ] && [ "${_shadow_perm}" != "640" ] && [ "${_shadow_perm}" != "000" ] && _ok=0

    if [ "${_ok}" -eq 1 ]; then
        ReportPass "/etc/passwd=${_passwd_perm} /etc/shadow=${_shadow_perm:-N/A}"
    else
        ReportWarning "/etc/passwd=${_passwd_perm:-?} /etc/shadow=${_shadow_perm:-?} — permissions incorrect"
    fi
fi

# ── FS-010: Unowned files ─────────────────────────────────────────────────────
Register \
    --id         "FS-010" \
    --desc       "No unowned files on the filesystem" \
    --severity   "MEDIUM" \
    --category   "filesystem" \
    --os         "Linux" \
    --frameworks "cis:6.1.10 nist:CM-6"

if ShouldSkip; then ReportSkip; else
    _unowned="$(find / -xdev \( -nouser -o -nogroup \) 2>/dev/null | head -5)"
    if [ -z "${_unowned}" ]; then
        ReportPass "No unowned files found"
    else
        ReportWarning "Unowned files found: $(printf '%s' "${_unowned}" | tr '\n' ' ')"
    fi
fi
