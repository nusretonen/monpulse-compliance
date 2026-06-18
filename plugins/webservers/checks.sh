#!/bin/sh
# plugins/webservers/checks.sh — Web Server Hardening (nginx / Apache)

MaybePluginHeader

_nginx_conf=""
_apache_conf=""

# Locate web server configs
for _f in /etc/nginx/nginx.conf /usr/local/etc/nginx/nginx.conf; do
    [ -f "${_f}" ] && _nginx_conf="${_f}" && break
done
for _f in /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf /usr/local/etc/apache2/httpd.conf; do
    [ -f "${_f}" ] && _apache_conf="${_f}" && break
done

_have_web=0
[ -n "${_nginx_conf}" ] && _have_web=1
[ -n "${_apache_conf}" ] && _have_web=1

# ── WEB-001: Non-root web server user ─────────────────────────────────────────
Register \
    --id         "WEB-001" \
    --desc       "Web server running as non-root user" \
    --severity   "HIGH" \
    --category   "webservers" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:5.1 nist:AC-6 pci_dss:2.2 hipaa:164.312.a.1"

if ShouldSkip; then ReportSkip; else
    if [ "${_have_web}" -eq 0 ]; then
        ReportInfo "No nginx or Apache configuration found"
    else
        _root_web=0
        # Check nginx
        if [ -n "${_nginx_conf}" ]; then
            _user="$(grep '^user ' "${_nginx_conf}" 2>/dev/null | awk '{print $2}' | tr -d ';')"
            [ "${_user}" = "root" ] && _root_web=1
        fi
        # Check Apache
        if [ -n "${_apache_conf}" ]; then
            _user="$(grep -i '^User ' "${_apache_conf}" 2>/dev/null | awk '{print $2}')"
            [ "${_user}" = "root" ] && _root_web=1
        fi
        # Check running process
        for _proc in nginx apache2 httpd; do
            ps -o user=,comm= 2>/dev/null | grep "${_proc}" | grep -q '^root' && _root_web=1
        done

        if [ "${_root_web}" -eq 0 ]; then
            ReportPass "Web server not running as root"
        else
            ReportWarning "Web server is running as root"
        fi
    fi
fi

# ── WEB-002: Server token/version disclosure ──────────────────────────────────
Register \
    --id         "WEB-002" \
    --desc       "Server version disclosure disabled" \
    --severity   "MEDIUM" \
    --category   "webservers" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:2.4 nist:CM-6 pci_dss:2.2.1"

if ShouldSkip; then ReportSkip; else
    if [ "${_have_web}" -eq 0 ]; then ReportInfo "No web server config found"; else
        _disclosure=1
        # nginx: server_tokens off
        if [ -n "${_nginx_conf}" ]; then
            grep -rq 'server_tokens off' "${_nginx_conf}" /etc/nginx/conf.d/ 2>/dev/null && _disclosure=0
        fi
        # Apache: ServerTokens Prod
        if [ -n "${_apache_conf}" ]; then
            grep -iq 'ServerTokens.*Prod\|ServerTokens.*Min' "${_apache_conf}" \
                /etc/apache2/conf-enabled/*.conf /etc/httpd/conf.d/*.conf 2>/dev/null && _disclosure=0
        fi
        if [ "${_disclosure}" -eq 0 ]; then
            ReportPass "Server version disclosure disabled"
        else
            ReportWarning "Server tokens/version not hidden (server_tokens off / ServerTokens Prod)"
        fi
    fi
fi

# ── WEB-003: Directory listing disabled ───────────────────────────────────────
Register \
    --id         "WEB-003" \
    --desc       "Directory listing disabled" \
    --severity   "HIGH" \
    --category   "webservers" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:2.4 nist:CM-6 pci_dss:6.4.1"

if ShouldSkip; then ReportSkip; else
    if [ "${_have_web}" -eq 0 ]; then ReportInfo "No web server config found"; else
        _listing=0
        # nginx: autoindex on
        if [ -n "${_nginx_conf}" ]; then
            grep -rq 'autoindex on' "${_nginx_conf}" /etc/nginx/ 2>/dev/null && _listing=1
        fi
        # Apache: Options +Indexes
        if [ -n "${_apache_conf}" ]; then
            grep -riq 'Options.*\+Indexes\|Options.*Indexes' "${_apache_conf}" /etc/apache2/ /etc/httpd/ 2>/dev/null && _listing=1
        fi
        if [ "${_listing}" -eq 0 ]; then
            ReportPass "Directory listing disabled"
        else
            ReportWarning "Directory listing may be enabled (autoindex on / Options Indexes)"
        fi
    fi
fi

# ── WEB-004: SSL configuration ────────────────────────────────────────────────
Register \
    --id         "WEB-004" \
    --desc       "SSL configuration meets security standards" \
    --severity   "MEDIUM" \
    --category   "webservers" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:4.1 nist:SC-8 pci_dss:6.4.3 hipaa:164.312.e.1"

if ShouldSkip; then ReportSkip; else
    if [ "${_have_web}" -eq 0 ]; then ReportInfo "No web server config found"; else
        _ssl_ok=0
        # nginx: ssl_protocols includes TLSv1.2 or TLSv1.3
        if [ -n "${_nginx_conf}" ]; then
            grep -rq 'ssl_protocols.*TLSv1\.[23]' "${_nginx_conf}" /etc/nginx/ 2>/dev/null && _ssl_ok=1
        fi
        # Apache: SSLProtocol includes TLSv1.2
        if [ -n "${_apache_conf}" ]; then
            grep -iq 'SSLProtocol.*TLSv1\.[23]\|SSLProtocol.*all.*-TLSv1' \
                "${_apache_conf}" /etc/apache2/ /etc/httpd/ 2>/dev/null && _ssl_ok=1
        fi
        if [ "${_ssl_ok}" -eq 1 ]; then
            ReportPass "SSL protocol configuration found"
        else
            ReportSuggestion "No explicit SSL/TLS protocol configuration found in web server config"
        fi
    fi
fi

# ── WEB-005: Security headers ─────────────────────────────────────────────────
Register \
    --id         "WEB-005" \
    --desc       "Security headers configured (HSTS, X-Frame-Options)" \
    --severity   "MEDIUM" \
    --category   "webservers" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:4.1 nist:SC-8 pci_dss:6.4.1"

if ShouldSkip; then ReportSkip; else
    if [ "${_have_web}" -eq 0 ]; then ReportInfo "No web server config found"; else
        _hsts=0 ; _xframe=0
        for _dir in /etc/nginx /etc/apache2 /etc/httpd; do
            grep -rq 'Strict-Transport-Security\|add_header.*HSTS' "${_dir}/" 2>/dev/null && _hsts=1
            grep -rq 'X-Frame-Options\|x-frame-options' "${_dir}/" 2>/dev/null && _xframe=1
        done
        if [ "${_hsts}" -eq 1 ] && [ "${_xframe}" -eq 1 ]; then
            ReportPass "HSTS and X-Frame-Options headers configured"
        else
            _missing=""
            [ "${_hsts}" -eq 0 ] && _missing="HSTS"
            [ "${_xframe}" -eq 0 ] && _missing="${_missing} X-Frame-Options"
            ReportWarning "Missing security headers:${_missing}"
        fi
    fi
fi

# ── WEB-006: Unnecessary HTTP methods ─────────────────────────────────────────
Register \
    --id         "WEB-006" \
    --desc       "Unnecessary HTTP methods disabled (TRACE, DELETE)" \
    --severity   "LOW" \
    --category   "webservers" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:2.4 nist:CM-7 pci_dss:6.4.1"

if ShouldSkip; then ReportSkip; else
    if [ "${_have_web}" -eq 0 ]; then ReportInfo "No web server config found"; else
        _trace=0
        # nginx: no limit_except block
        # Apache: TraceEnable off
        for _dir in /etc/apache2 /etc/httpd; do
            grep -riq 'TraceEnable off' "${_dir}/" 2>/dev/null && _trace=1
        done
        for _dir in /etc/nginx; do
            grep -rq 'if.*REQUEST_METHOD.*TRACE\|limit_except' "${_dir}/" 2>/dev/null && _trace=1
        done

        if [ "${_trace}" -eq 1 ]; then
            ReportPass "HTTP TRACE method disabled or restricted"
        else
            ReportSuggestion "Consider disabling HTTP TRACE method (TraceEnable off)"
        fi
    fi
fi

# ── WEB-007: Web server log configuration ─────────────────────────────────────
Register \
    --id         "WEB-007" \
    --desc       "Web server log configuration verified" \
    --severity   "MEDIUM" \
    --category   "webservers" \
    --os         "Linux,macOS,BSD" \
    --frameworks "cis:4.2 nist:AU-2 hipaa:164.312.b pci_dss:10.2"

if ShouldSkip; then ReportSkip; else
    if [ "${_have_web}" -eq 0 ]; then ReportInfo "No web server config found"; else
        _logs=0
        for _dir in /var/log/nginx /var/log/apache2 /var/log/httpd; do
            [ -d "${_dir}" ] && ls "${_dir}"/*.log 2>/dev/null | grep -q '.' && _logs=1
        done
        if [ "${_logs}" -eq 1 ]; then
            ReportPass "Web server log files found"
        else
            ReportWarning "No web server log files found in standard locations"
        fi
    fi
fi
