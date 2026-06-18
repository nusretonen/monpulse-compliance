#!/bin/sh
# output/terminal.sh — Terminal summary report

PrintTerminalSummary() {
    _overall="$(cat "${OVERALL_SCORE_FILE}" 2>/dev/null || printf '0')"
    _risk="$(RiskLevel "${_overall}")"
    _risk_color="$(RiskColor "${_overall}")"

    # Count results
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

    printf '\n'
    printf '%b┌─────────────────────────────────────────────────────────────┐%b\n' "${BOLD}" "${RESET}"
    printf '%b│  SCAN SUMMARY                                               │%b\n' "${BOLD}" "${RESET}"
    printf '%b│  Tests: %-5s  Pass: %-5s  Warnings: %-5s  Suggestions: %-4s│%b\n' \
        "${BOLD}" "${_total}" "${_pass}" "${_warn}" "${_sugg}" "${RESET}"
    printf '%b│  Skipped: %-3s  Exceptions: %-3s                             │%b\n' \
        "${BOLD}" "${_skip}" "${_except}" "${RESET}"
    printf '%b│                                                             │%b\n' "${BOLD}" "${RESET}"
    printf '%b│  Overall Risk Score:  ' "${BOLD}"
    ColorText "${_risk_color}" "${_overall}/100  [${_risk}]"
    printf '%-22s│%b\n' "" "${RESET}"

    # Category scores
    if [ -f "${SCORES_FILE}" ]; then
        printf '%b│                                                             │%b\n' "${BOLD}" "${RESET}"
        while IFS='|' read -r _cat _score _cpass _cwarn; do
            _bar="$(ProgressBar "${_score}" 100 10)"
            printf '%b│  %-14s %s %3s/100                           │%b\n' \
                "${BOLD}" "${_cat}" "${_bar}" "${_score}" "${RESET}"
        done < "${SCORES_FILE}"
    fi

    # Framework scores
    if [ -f "${FRAMEWORK_SCORES_FILE}" ]; then
        printf '%b│                                                             │%b\n' "${BOLD}" "${RESET}"
        printf '%b│  Compliance Frameworks:                                     │%b\n' "${BOLD}" "${RESET}"
        while IFS='|' read -r _fw _fwscore _fwpass _fwtotal; do
            printf '%b│    %-12s %3s%%  (%s/%s controls PASS)               │%b\n' \
                "${BOLD}" "${_fw}" "${_fwscore}" "${_fwpass}" "${_fwtotal}" "${RESET}"
        done < "${FRAMEWORK_SCORES_FILE}"
    fi

    printf '%b└─────────────────────────────────────────────────────────────┘%b\n' "${BOLD}" "${RESET}"

    # Warnings summary
    if [ -f "${WARNINGS_FILE}" ] && [ -s "${WARNINGS_FILE}" ]; then
        printf '\n%bWarnings requiring attention:%b\n' "${RED}" "${RESET}"
        while IFS='|' read -r _id _status _sev _cat _desc _fw; do
            [ "${_status}" = "WARNING" ] || continue
            printf '  %b%-10s%b  [%-8s]  %s\n' "${RED}" "${_id}" "${RESET}" "${_sev}" "${_desc}"
        done < "${RESULTS_FILE}"
    fi

    printf '\n'
}
