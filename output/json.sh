#!/bin/sh
# output/json.sh — JSON report writer

# Escape a string for JSON
_json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/\\t/g'
}

WriteJSONReport() {
    _ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%dT%H:%M:%SZ')"
    _host="$(hostname 2>/dev/null || printf 'unknown')"
    _overall="$(cat "${OVERALL_SCORE_FILE}" 2>/dev/null || printf '0')"
    _risk="$(RiskLevel "${_overall}")"

    # Ensure report dir exists; fall back to /tmp/monpulse if not writable
    if ! mkdir -p "${REPORT_DIR}" 2>/dev/null || [ ! -w "${REPORT_DIR}" ]; then
        REPORT_DIR="/tmp/monpulse"
        mkdir -p "${REPORT_DIR}" 2>/dev/null
    fi

    _fname="${REPORT_DIR}/report-$(date '+%Y%m%d-%H%M%S').json"

    # Count stats
    _total=0 ; _pass=0 ; _warn=0 ; _sugg=0 ; _skip=0 ; _except=0
    if [ -f "${RESULTS_FILE}" ]; then
        while IFS='|' read -r _id _status _sev _cat _desc _fw; do
            _total=$((_total + 1))
            case "${_status}" in
                PASS)       _pass=$((_pass + 1))   ;;
                WARNING)    _warn=$((_warn + 1))   ;;
                SUGGESTION) _sugg=$((_sugg + 1))   ;;
                SKIP)       _skip=$((_skip + 1))   ;;
                EXCEPTION)  _except=$((_except + 1)) ;;
            esac
        done < "${RESULTS_FILE}"
    fi

    # Write JSON
    {
        printf '{\n'
        printf '  "meta": {\n'
        printf '    "tool": "MonPulse Compliance",\n'
        printf '    "version": "%s",\n' "${VERSION}"
        printf '    "timestamp": "%s",\n' "${_ts}"
        printf '    "hostname": "%s",\n' "$(_json_escape "${_host}")"
        printf '    "os": "%s %s",\n' "$(_json_escape "${OS_NAME}")" "$(_json_escape "${OS_VERSION}")"
        printf '    "profile": "%s"\n' "$(_json_escape "${PROFILE}")"
        printf '  },\n'

        printf '  "summary": {\n'
        printf '    "tests_run": %s,\n'   "${_total}"
        printf '    "pass": %s,\n'        "${_pass}"
        printf '    "warnings": %s,\n'   "${_warn}"
        printf '    "suggestions": %s,\n' "${_sugg}"
        printf '    "skipped": %s,\n'    "${_skip}"
        printf '    "exceptions": %s,\n' "${_except}"
        printf '    "risk_score": %s,\n' "${_overall}"
        printf '    "risk_level": "%s"\n' "${_risk}"
        printf '  },\n'

        # Categories
        printf '  "categories": {\n'
        _first_cat=1
        if [ -f "${SCORES_FILE}" ]; then
            while IFS='|' read -r _cat _score _cpass _cwarn; do
                [ "${_first_cat}" -eq 0 ] && printf ',\n'
                printf '    "%s": { "score": %s, "pass": %s, "warnings": %s }' \
                    "$(_json_escape "${_cat}")" "${_score}" "${_cpass}" "${_cwarn:-0}"
                _first_cat=0
            done < "${SCORES_FILE}"
        fi
        printf '\n  },\n'

        # Frameworks
        printf '  "compliance": {\n'
        _first_fw=1
        if [ -f "${FRAMEWORK_SCORES_FILE}" ]; then
            while IFS='|' read -r _fw _fwscore _fwpass _fwtotal; do
                [ "${_first_fw}" -eq 0 ] && printf ',\n'
                printf '    "%s": { "score": %s, "pass": %s, "total": %s }' \
                    "$(_json_escape "${_fw}")" "${_fwscore}" "${_fwpass}" "${_fwtotal}"
                _first_fw=0
            done < "${FRAMEWORK_SCORES_FILE}"
        fi
        printf '\n  },\n'

        # Findings
        printf '  "findings": [\n'
        _first=1
        if [ -f "${RESULTS_FILE}" ]; then
            while IFS='|' read -r _id _status _sev _cat _desc _fw; do
                [ "${_status}" = "PASS" ] || [ "${_status}" = "INFO" ] || [ "${_status}" = "SKIP" ] && continue
                [ "${_first}" -eq 0 ] && printf ',\n'
                printf '    {\n'
                printf '      "id": "%s",\n'          "$(_json_escape "${_id}")"
                printf '      "status": "%s",\n'      "$(_json_escape "${_status}")"
                printf '      "severity": "%s",\n'    "$(_json_escape "${_sev}")"
                printf '      "category": "%s",\n'    "$(_json_escape "${_cat}")"
                printf '      "description": "%s",\n' "$(_json_escape "${_desc}")"
                # Frameworks as object
                printf '      "frameworks": {'
                _fw_first=1
                for _pair in ${_fw}; do
                    _fw_key="$(printf '%s' "${_pair}" | cut -d: -f1)"
                    _fw_val="$(printf '%s' "${_pair}" | cut -d: -f2)"
                    [ "${_fw_first}" -eq 0 ] && printf ', '
                    printf '"%s": "%s"' "$(_json_escape "${_fw_key}")" "$(_json_escape "${_fw_val}")"
                    _fw_first=0
                done
                printf '}\n'
                printf '    }'
                _first=0
            done < "${RESULTS_FILE}"
        fi
        printf '\n  ]\n'
        printf '}\n'
    } > "${_fname}"

    printf '%s' "${_fname}"
}
