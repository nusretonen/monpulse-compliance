#!/bin/sh
# plugins/network/checks.sh — Network Security

MaybePluginHeader

# ── NET-001: Firewall active ──────────────────────────────────────────────────
Register \
    --id         "NET-001" \
    --desc       "Firewall is active (iptables/nftables/ufw/pf)" \
    --severity   "HIGH" \
    --category   "network" \
    --os         "Linux,BSD" \
    --frameworks "cis:3.5 pci_dss:1.2 nist:SC-7 hipaa:164.312.e.1"

if ShouldSkip; then ReportSkip; else
    _fw_active=0

    # iptables
    if HasBinary iptables; then
        _rules="$(iptables -L 2>/dev/null | grep -cv '^Chain\|^target\|^$')"
        [ "${_rules:-0}" -gt 0 ] && _fw_active=1
    fi

    # nftables
    if [ "${_fw_active}" -eq 0 ] && HasBinary nft; then
        nft list ruleset 2>/dev/null | grep -q 'chain\|rule' && _fw_active=1
    fi

    # ufw
    if [ "${_fw_active}" -eq 0 ] && HasBinary ufw; then
        ufw status 2>/dev/null | grep -q 'Status: active' && _fw_active=1
    fi

    # firewalld
    if [ "${_fw_active}" -eq 0 ] && HasBinary firewall-cmd; then
        firewall-cmd --state 2>/dev/null | grep -q 'running' && _fw_active=1
    fi

    # pf (BSD)
    if [ "${_fw_active}" -eq 0 ] && [ "${OS_FAMILY}" = "bsd" ]; then
        pfctl -si 2>/dev/null | grep -q 'Enabled' && _fw_active=1
    fi

    if [ "${_fw_active}" -eq 1 ]; then
        ReportPass "Firewall is active"
    else
        ReportWarning "No active firewall detected"
    fi
fi

# ── NET-002: IP forwarding disabled ──────────────────────────────────────────
Register \
    --id         "NET-002" \
    --desc       "IP forwarding disabled" \
    --severity   "MEDIUM" \
    --category   "network" \
    --os         "Linux,BSD" \
    --frameworks "cis:3.1.1 nist:SC-5 pci_dss:1.2"

if ShouldSkip; then ReportSkip; else
    if HasBinary sysctl; then
        _val="$(sysctl -n net.ipv4.ip_forward 2>/dev/null)"
        if [ "${_val}" = "0" ]; then
            ReportPass "IPv4 forwarding disabled (net.ipv4.ip_forward=0)"
        else
            ReportWarning "IPv4 forwarding enabled (net.ipv4.ip_forward=${_val:-unknown})"
        fi
    else
        ReportException "sysctl not found"
    fi
fi

# ── NET-003: ICMP redirects disabled ─────────────────────────────────────────
Register \
    --id         "NET-003" \
    --desc       "ICMP redirects disabled" \
    --severity   "MEDIUM" \
    --category   "network" \
    --os         "Linux,BSD" \
    --frameworks "cis:3.2.2 nist:SC-5"

if ShouldSkip; then ReportSkip; else
    if HasBinary sysctl; then
        _send="$(sysctl -n net.ipv4.conf.all.send_redirects 2>/dev/null)"
        _accept="$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null)"
        if [ "${_send}" = "0" ] && [ "${_accept}" = "0" ]; then
            ReportPass "ICMP redirects disabled"
        else
            ReportWarning "ICMP redirects not fully disabled (send=${_send:-?}, accept=${_accept:-?})"
        fi
    else
        ReportException "sysctl not found"
    fi
fi

# ── NET-004: Reverse path filtering ──────────────────────────────────────────
Register \
    --id         "NET-004" \
    --desc       "Reverse path filtering enabled" \
    --severity   "LOW" \
    --category   "network" \
    --os         "Linux,BSD" \
    --frameworks "cis:3.2.7 nist:SC-5"

if ShouldSkip; then ReportSkip; else
    if HasBinary sysctl; then
        _val="$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null)"
        if [ "${_val}" = "1" ] || [ "${_val}" = "2" ]; then
            ReportPass "Reverse path filtering enabled (rp_filter=${_val})"
        else
            ReportSuggestion "Reverse path filtering not enabled (rp_filter=${_val:-0})"
        fi
    else
        ReportException "sysctl not found"
    fi
fi

# ── NET-005: Unexpected listening ports ───────────────────────────────────────
Register \
    --id         "NET-005" \
    --desc       "No unexpected listening ports" \
    --severity   "HIGH" \
    --category   "network" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:2.2 pci_dss:1.2 nist:CM-7"

if ShouldSkip; then ReportSkip; else
    _dangerous=0
    # Check for telnet (23), rsh (514), rlogin (513), rexec (512), tftp (69)
    for _dangerous_port in 23 512 513 514 69; do
        if HasBinary ss; then
            ss -lntu 2>/dev/null | grep -q ":${_dangerous_port} " && _dangerous=1
        elif HasBinary netstat; then
            netstat -lntu 2>/dev/null | grep -q ":${_dangerous_port} " && _dangerous=1
        fi
    done
    if [ "${_dangerous}" -eq 0 ]; then
        ReportPass "No known dangerous ports (23,69,512-514) listening"
    else
        ReportWarning "Dangerous legacy port(s) (23,69,512-514) found listening"
    fi
fi

# ── NET-006: IPv6 disabled if not required ─────────────────────────────────────
Register \
    --id         "NET-006" \
    --desc       "IPv6 disabled if not required" \
    --severity   "MEDIUM" \
    --category   "network" \
    --os         "Linux" \
    --frameworks "cis:3.1.2 nist:CM-7"

if ShouldSkip; then ReportSkip; else
    if HasBinary sysctl; then
        _v6="$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)"
        if [ "${_v6}" = "1" ]; then
            ReportPass "IPv6 disabled"
        else
            ReportInfo "IPv6 enabled (disable if not required: net.ipv6.conf.all.disable_ipv6=1)"
        fi
    else
        ReportException "sysctl not found"
    fi
fi

# ── NET-007: TCP SYN cookies ───────────────────────────────────────────────────
Register \
    --id         "NET-007" \
    --desc       "TCP SYN cookies enabled" \
    --severity   "LOW" \
    --category   "network" \
    --os         "Linux,BSD" \
    --frameworks "cis:3.2.8 nist:SC-5"

if ShouldSkip; then ReportSkip; else
    if HasBinary sysctl; then
        _val="$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null)"
        if [ "${_val}" = "1" ]; then
            ReportPass "TCP SYN cookies enabled"
        else
            ReportSuggestion "TCP SYN cookies not enabled (net.ipv4.tcp_syncookies=${_val:-0})"
        fi
    else
        ReportException "sysctl not found"
    fi
fi

# ── NET-008: ARP cache ─────────────────────────────────────────────────────────
Register \
    --id         "NET-008" \
    --desc       "ARP cache settings hardened" \
    --severity   "MEDIUM" \
    --category   "network" \
    --os         "Linux" \
    --frameworks "cis:3.2 nist:SC-5"

if ShouldSkip; then ReportSkip; else
    if HasBinary sysctl; then
        _arp_filter="$(sysctl -n net.ipv4.conf.all.arp_filter 2>/dev/null)"
        _arp_ignore="$(sysctl -n net.ipv4.conf.all.arp_ignore 2>/dev/null)"
        if [ "${_arp_ignore}" = "1" ] || [ "${_arp_ignore}" = "2" ]; then
            ReportPass "ARP settings hardened (arp_ignore=${_arp_ignore})"
        else
            ReportSuggestion "Consider setting net.ipv4.conf.all.arp_ignore=1 to prevent ARP spoofing"
        fi
    else
        ReportException "sysctl not found"
    fi
fi
