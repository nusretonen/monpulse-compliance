#!/bin/sh
# lib/scoring.sh — Per-category and per-framework score computation

# Score files written here after ComputeScores
SCORES_FILE="${TMPDIR_MP}/scores.txt"          # category|score|pass|warnings
FRAMEWORK_SCORES_FILE="${TMPDIR_MP}/fw_scores.txt"  # framework|score|pass|total
OVERALL_SCORE_FILE="${TMPDIR_MP}/overall.txt"

SeverityWeight() {
    case "$1" in
        CRITICAL) printf '%s' "20" ;;
        HIGH)     printf '%s' "10" ;;
        MEDIUM)   printf '%s' "5"  ;;
        LOW)      printf '%s' "2"  ;;
        *)        printf '%s' "0"  ;;
    esac
}

ComputeScores() {
    [ ! -f "${RESULTS_FILE}" ] && return

    # ── Per-category scoring ──────────────────────────────────────────────────
    # Collect unique categories
    _cats="$(cut -d'|' -f4 "${RESULTS_FILE}" | sort -u)"

    _total_deductions=0
    _total_possible=0

    for _cat in ${_cats}; do
        _pass=0 ; _warn=0 ; _sugg=0 ; _deductions=0 ; _possible=0

        while IFS='|' read -r _id _status _sev _category _desc _fw; do
            [ "${_category}" != "${_cat}" ] && continue
            _w="$(SeverityWeight "${_sev}")"
            _possible=$((_possible + (_w > 0 ? _w : 5)))
            case "${_status}" in
                PASS)       _pass=$((_pass + 1)) ;;
                WARNING)    _warn=$((_warn + 1)) ; _deductions=$((_deductions + _w)) ;;
                SUGGESTION) _sugg=$((_sugg + 1)) ; _deductions=$((_deductions + (_w / 2))) ;;
            esac
        done < "${RESULTS_FILE}"

        _score=100
        if [ "${_possible}" -gt 0 ]; then
            _score=$(( 100 - (_deductions * 100 / _possible) ))
            [ "${_score}" -lt 0 ] && _score=0
        fi

        printf '%s|%s|%s|%s\n' "${_cat}" "${_score}" "${_pass}" "${_warn}" >> "${SCORES_FILE}"
        _total_deductions=$((_total_deductions + _deductions))
        _total_possible=$((_total_possible + (_possible > 0 ? _possible : 1)))
    done

    # ── Overall score ─────────────────────────────────────────────────────────
    _overall=100
    if [ "${_total_possible}" -gt 0 ]; then
        _overall=$(( 100 - (_total_deductions * 100 / _total_possible) ))
        [ "${_overall}" -lt 0 ] && _overall=0
    fi
    printf '%s\n' "${_overall}" > "${OVERALL_SCORE_FILE}"
    LogDebug "Overall score: ${_overall}"

    # ── Per-framework scoring ─────────────────────────────────────────────────
    if [ "${FRAMEWORKS}" = "all" ]; then
        _fws="$(ls "${BASEDIR}/compliance/"*.conf 2>/dev/null | xargs -I{} basename {} .conf)"
    else
        _fws="$(printf '%s' "${FRAMEWORKS}" | tr ',' '\n')"
    fi

    for _fw in ${_fws}; do
        _conf="${BASEDIR}/compliance/${_fw}.conf"
        [ -f "${_conf}" ] || continue

        _fw_pass=0 ; _fw_total=0

        # For each mapped test in this framework
        while IFS='=' read -r _test_id _control; do
            case "${_test_id}" in \#*|"") continue ;; esac
            _fw_total=$((_fw_total + 1))
            # Check if this test PASSED
            if grep -q "^${_test_id}|PASS|" "${RESULTS_FILE}" 2>/dev/null; then
                _fw_pass=$((_fw_pass + 1))
            fi
        done < "${_conf}"

        _fw_score=0
        [ "${_fw_total}" -gt 0 ] && _fw_score=$(( (_fw_pass * 100) / _fw_total ))
        printf '%s|%s|%s|%s\n' "${_fw}" "${_fw_score}" "${_fw_pass}" "${_fw_total}" >> "${FRAMEWORK_SCORES_FILE}"
    done
}

RiskLevel() {
    _score="$1"
    if   [ "${_score}" -ge 95 ]; then printf 'EXCELLENT'
    elif [ "${_score}" -ge 81 ]; then printf 'GOOD'
    elif [ "${_score}" -ge 66 ]; then printf 'MODERATE'
    elif [ "${_score}" -ge 41 ]; then printf 'HIGH RISK'
    else                               printf 'CRITICAL'
    fi
}

RiskColor() {
    case "$(RiskLevel "$1")" in
        EXCELLENT) printf 'GREEN'   ;;
        GOOD)      printf 'GREEN'   ;;
        MODERATE)  printf 'YELLOW'  ;;
        HIGH\ RISK) printf 'RED'    ;;
        CRITICAL)  printf 'RED'     ;;
    esac
}
