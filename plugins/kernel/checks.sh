#!/bin/sh
# plugins/kernel/checks.sh — Kernel Hardening

MaybePluginHeader

SysctlVal() { sysctl -n "$1" 2>/dev/null; }

# ── KRNL-001: IP forwarding ───────────────────────────────────────────────────
Register \
    --id         "KRNL-001" \
    --desc       "IP forwarding disabled in sysctl" \
    --severity   "HIGH" \
    --category   "kernel" \
    --os         "Linux" \
    --frameworks "cis:3.1.1 nist:SC-7"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary sysctl; then ReportException "sysctl not found"; else
        _v="$(SysctlVal net.ipv4.ip_forward)"
        [ "${_v}" = "0" ] && ReportPass "net.ipv4.ip_forward=0" || ReportWarning "net.ipv4.ip_forward=${_v:-unset}"
    fi
fi

# ── KRNL-002: Core dump restriction ───────────────────────────────────────────
Register \
    --id         "KRNL-002" \
    --desc       "Core dumps restricted" \
    --severity   "MEDIUM" \
    --category   "kernel" \
    --os         "Linux" \
    --frameworks "cis:1.5.1 nist:SI-3"

if ShouldSkip; then ReportSkip; else
    _suid="$(SysctlVal fs.suid_dumpable)"
    _limits_ok=0
    grep -q '^[^#].*core.*0' /etc/security/limits.conf 2>/dev/null && _limits_ok=1

    if [ "${_suid}" = "0" ] || [ "${_limits_ok}" -eq 1 ]; then
        ReportPass "Core dumps restricted (fs.suid_dumpable=${_suid:-?}, limits.conf=${_limits_ok})"
    else
        ReportWarning "Core dumps not restricted (fs.suid_dumpable=${_suid:-unset})"
    fi
fi

# ── KRNL-003: ASLR ────────────────────────────────────────────────────────────
Register \
    --id         "KRNL-003" \
    --desc       "ASLR enabled (randomize_va_space=2)" \
    --severity   "HIGH" \
    --category   "kernel" \
    --os         "Linux" \
    --frameworks "cis:1.5.3 nist:SI-16"

if ShouldSkip; then ReportSkip; else
    _v="$(SysctlVal kernel.randomize_va_space)"
    if [ "${_v}" = "2" ]; then
        ReportPass "ASLR fully enabled (randomize_va_space=2)"
    elif [ "${_v}" = "1" ]; then
        ReportWarning "ASLR partially enabled (randomize_va_space=1, recommend 2)"
    else
        ReportWarning "ASLR disabled (randomize_va_space=${_v:-0})"
    fi
fi

# ── KRNL-004: Kernel pointer exposure ─────────────────────────────────────────
Register \
    --id         "KRNL-004" \
    --desc       "Kernel pointer exposure disabled" \
    --severity   "MEDIUM" \
    --category   "kernel" \
    --os         "Linux" \
    --frameworks "cis:1.5 nist:SI-7"

if ShouldSkip; then ReportSkip; else
    _v="$(SysctlVal kernel.kptr_restrict)"
    if [ "${_v}" = "1" ] || [ "${_v}" = "2" ]; then
        ReportPass "Kernel pointer restriction enabled (kptr_restrict=${_v})"
    else
        ReportWarning "Kernel pointer restriction not set (kptr_restrict=${_v:-0})"
    fi
fi

# ── KRNL-005: dmesg restriction ───────────────────────────────────────────────
Register \
    --id         "KRNL-005" \
    --desc       "dmesg restriction enabled" \
    --severity   "LOW" \
    --category   "kernel" \
    --os         "Linux" \
    --frameworks "cis:1.5 nist:SI-7"

if ShouldSkip; then ReportSkip; else
    _v="$(SysctlVal kernel.dmesg_restrict)"
    if [ "${_v}" = "1" ]; then
        ReportPass "dmesg restricted to privileged users"
    else
        ReportSuggestion "Set kernel.dmesg_restrict=1 to prevent dmesg info leakage"
    fi
fi

# ── KRNL-006: Magic SysRq key ─────────────────────────────────────────────────
Register \
    --id         "KRNL-006" \
    --desc       "Magic SysRq key disabled or restricted" \
    --severity   "MEDIUM" \
    --category   "kernel" \
    --os         "Linux" \
    --frameworks "cis:1.5.4 nist:CM-7"

if ShouldSkip; then ReportSkip; else
    _v="$(SysctlVal kernel.sysrq)"
    if [ "${_v}" = "0" ]; then
        ReportPass "Magic SysRq key disabled"
    elif [ "${_v}" = "1" ]; then
        ReportWarning "Magic SysRq key fully enabled (kernel.sysrq=1)"
    else
        ReportInfo "Magic SysRq key partially enabled (kernel.sysrq=${_v:-unset})"
    fi
fi

# ── KRNL-007: Unprivileged BPF ────────────────────────────────────────────────
Register \
    --id         "KRNL-007" \
    --desc       "Unprivileged BPF disabled" \
    --severity   "HIGH" \
    --category   "kernel" \
    --os         "Linux" \
    --frameworks "cis:1.5 nist:SI-7"

if ShouldSkip; then ReportSkip; else
    _v="$(SysctlVal kernel.unprivileged_bpf_disabled)"
    if [ "${_v}" = "1" ] || [ "${_v}" = "2" ]; then
        ReportPass "Unprivileged BPF disabled (kernel.unprivileged_bpf_disabled=${_v})"
    else
        ReportWarning "Unprivileged BPF not disabled (kernel.unprivileged_bpf_disabled=${_v:-0})"
    fi
fi

# ── KRNL-008: Kernel module loading ───────────────────────────────────────────
Register \
    --id         "KRNL-008" \
    --desc       "Kernel module loading restricted" \
    --severity   "LOW" \
    --category   "kernel" \
    --os         "Linux" \
    --frameworks "cis:3.4 nist:CM-7"

if ShouldSkip; then ReportSkip; else
    _v="$(SysctlVal kernel.modules_disabled)"
    if [ "${_v}" = "1" ]; then
        ReportPass "Kernel module loading locked (kernel.modules_disabled=1)"
    else
        ReportInfo "Kernel module loading not locked (acceptable on most servers)"
    fi
fi
