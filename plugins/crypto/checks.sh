#!/bin/sh
# plugins/crypto/checks.sh — TLS/Crypto Configuration

MaybePluginHeader

# ── CRYPTO-001: TLS 1.0/1.1 disabled ─────────────────────────────────────────
Register \
    --id         "CRYPTO-001" \
    --desc       "TLS 1.0 and 1.1 disabled system-wide" \
    --severity   "HIGH" \
    --category   "crypto" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:4.1 nist:SC-8 pci_dss:6.4.3 hipaa:164.312.e.1"

if ShouldSkip; then ReportSkip; else
    _bad_tls=0
    _policy_file="/etc/crypto-policies/back-ends/opensslcnf.config"

    # Check OpenSSL system crypto policy (RHEL/Fedora)
    if [ -f "${_policy_file}" ]; then
        grep -q 'TLSv1\.0\|TLSv1\.1' "${_policy_file}" 2>/dev/null && _bad_tls=1
    fi

    # Check nginx/apache for explicit TLS 1.0/1.1 enablement
    for _f in /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf \
              /etc/apache2/mods-enabled/ssl.conf /etc/httpd/conf.d/ssl.conf; do
        [ -f "${_f}" ] || continue
        grep -q 'TLSv1$\|TLSv1\.1\b' "${_f}" 2>/dev/null && _bad_tls=1
    done

    if [ "${_bad_tls}" -eq 0 ]; then
        ReportPass "No explicit TLS 1.0/1.1 enablement found in configs"
    else
        ReportWarning "TLS 1.0 or 1.1 appears enabled in server configuration"
    fi
fi

# ── CRYPTO-002: Weak cipher suites ────────────────────────────────────────────
Register \
    --id         "CRYPTO-002" \
    --desc       "Weak cipher suites disabled" \
    --severity   "HIGH" \
    --category   "crypto" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:4.1 nist:SC-8 pci_dss:6.4.3"

if ShouldSkip; then ReportSkip; else
    _weak=0
    for _f in /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf \
              /etc/apache2/mods-enabled/ssl.conf /etc/httpd/conf.d/ssl.conf; do
        [ -f "${_f}" ] || continue
        grep -qi 'RC4\|DES\|3DES\|EXPORT\|NULL\|ADH\|AECDH' "${_f}" 2>/dev/null && _weak=1
    done

    if [ "${_weak}" -eq 0 ]; then
        ReportPass "No weak cipher suites found in web server configs"
    else
        ReportWarning "Weak cipher suites (RC4/DES/3DES/EXPORT/NULL) found in config"
    fi
fi

# ── CRYPTO-003: Certificate expiry ────────────────────────────────────────────
Register \
    --id         "CRYPTO-003" \
    --desc       "SSL certificates not expired" \
    --severity   "MEDIUM" \
    --category   "crypto" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:4.1 nist:SC-17 pci_dss:6.4.3 hipaa:164.312.e.1"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary openssl; then
        ReportException "openssl not found"
    else
        _expired=0 ; _expiring=0 ; _checked=0
        _today="$(date +%s 2>/dev/null)"

        for _cert in /etc/ssl/certs/*.crt /etc/pki/tls/certs/*.crt \
                     /etc/nginx/ssl/*.crt /etc/apache2/ssl/*.crt; do
            [ -f "${_cert}" ] || continue
            _checked=$((_checked + 1))
            _exp_date="$(openssl x509 -noout -enddate -in "${_cert}" 2>/dev/null | cut -d= -f2)"
            if [ -n "${_exp_date}" ]; then
                _exp_epoch="$(date -d "${_exp_date}" +%s 2>/dev/null || date -j -f '%b %e %T %Y %Z' "${_exp_date}" +%s 2>/dev/null)"
                [ -n "${_exp_epoch}" ] && [ "${_today}" -gt "${_exp_epoch}" ] && _expired=$((_expired + 1))
                [ -n "${_exp_epoch}" ] && [ $(( _exp_epoch - _today )) -lt 2592000 ] && _expiring=$((_expiring + 1))
            fi
        done

        if [ "${_checked}" -eq 0 ]; then
            ReportInfo "No SSL certificates found in standard locations"
        elif [ "${_expired}" -gt 0 ]; then
            ReportWarning "${_expired} expired certificate(s) found"
        elif [ "${_expiring}" -gt 0 ]; then
            ReportWarning "${_expiring} certificate(s) expire within 30 days"
        else
            ReportPass "${_checked} certificate(s) checked — all valid"
        fi
    fi
fi

# ── CRYPTO-004: Self-signed certs ─────────────────────────────────────────────
Register \
    --id         "CRYPTO-004" \
    --desc       "SSL certificates valid (not self-signed in prod)" \
    --severity   "HIGH" \
    --category   "crypto" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:4.1 nist:SC-17 pci_dss:6.4.3"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary openssl; then
        ReportException "openssl not found"
    elif [ "${MACHINE_ROLE}" = "workstation" ] || [ "${MACHINE_ROLE}" = "container" ]; then
        ReportInfo "Self-signed check skipped for non-server role"
    else
        _self_signed=0
        for _cert in /etc/ssl/certs/*.crt /etc/pki/tls/certs/*.crt \
                     /etc/nginx/ssl/*.crt /etc/apache2/ssl/*.crt; do
            [ -f "${_cert}" ] || continue
            # Subject == Issuer means self-signed
            _subj="$(openssl x509 -noout -subject -in "${_cert}" 2>/dev/null)"
            _issu="$(openssl x509 -noout -issuer  -in "${_cert}" 2>/dev/null)"
            [ "${_subj}" = "${_issu}" ] && _self_signed=$((_self_signed + 1))
        done
        if [ "${_self_signed}" -eq 0 ]; then
            ReportPass "No self-signed certificates found in standard locations"
        else
            ReportWarning "${_self_signed} self-signed certificate(s) found"
        fi
    fi
fi

# ── CRYPTO-005: OpenSSL FIPS mode ─────────────────────────────────────────────
Register \
    --id         "CRYPTO-005" \
    --desc       "OpenSSL FIPS mode status" \
    --severity   "MEDIUM" \
    --category   "crypto" \
    --os         "Linux" \
    --frameworks "nist:SC-13 hipaa:164.312.e.1"

if ShouldSkip; then ReportSkip; else
    if ! HasBinary openssl; then
        ReportException "openssl not found"
    else
        _fips=0
        [ -f /proc/sys/crypto/fips_enabled ] && _fips="$(cat /proc/sys/crypto/fips_enabled 2>/dev/null)"
        openssl version 2>/dev/null | grep -qi 'fips' && _fips=1
        if [ "${_fips}" = "1" ]; then
            ReportPass "FIPS mode enabled"
        else
            ReportInfo "FIPS mode not enabled (required for government/regulated environments)"
        fi
    fi
fi
