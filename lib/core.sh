#!/bin/sh
# lib/core.sh — Plugin registration, result recording, report helpers

# ── Result record format ──────────────────────────────────────────────────────
# Each line in RESULTS_FILE:
#   ID|STATUS|SEVERITY|CATEGORY|DESCRIPTION|FRAMEWORKS
# FRAMEWORKS field: space-separated "fw:control" pairs

CURRENT_PLUGIN=""

# Register <options>  — declare a test's metadata before running it
# Stores to a per-test metadata file so we can look it up at report time
Register() {
    _id="" ; _desc="" ; _severity="INFO" ; _category="" ; _os="all" ; _frameworks=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --id)          _id="$2"         ; shift 2 ;;
            --desc)        _desc="$2"       ; shift 2 ;;
            --severity)    _severity="$2"   ; shift 2 ;;
            --category)    _category="$2"   ; shift 2 ;;
            --os)          _os="$2"         ; shift 2 ;;
            --frameworks)  _frameworks="$2" ; shift 2 ;;
            *)             shift ;;
        esac
    done

    # Store metadata
    printf '%s|%s|%s|%s|%s\n' \
        "${_id}" "${_severity}" "${_category}" "${_os}" "${_frameworks}" \
        >> "${TMPDIR_MP}/meta_${_id}.txt"

    # Export for the test body that follows
    CURRENT_ID="${_id}"
    CURRENT_DESC="${_desc}"
    CURRENT_SEVERITY="${_severity}"
    CURRENT_CATEGORY="${_category}"
    CURRENT_OS="${_os}"
    CURRENT_FRAMEWORKS="${_frameworks}"

    # Determine if we should skip
    _skip=0

    # Skip if OS doesn't match
    if ! OSMatch "${_os}"; then
        _skip=1
        _skip_reason="OS"
    fi

    # Skip if test ID is in skip list
    for _sid in ${SKIP_TESTS}; do
        [ "${_sid}" = "${_id}" ] && _skip=1 && _skip_reason="EXPLICIT"
    done

    CURRENT_SKIP="${_skip}"
}

# RecordResult <STATUS> [<detail>]
RecordResult() {
    _status="$1"
    _detail="${2:-${CURRENT_DESC}}"

    printf '%s|%s|%s|%s|%s|%s\n' \
        "${CURRENT_ID}" \
        "${_status}" \
        "${CURRENT_SEVERITY}" \
        "${CURRENT_CATEGORY}" \
        "${_detail}" \
        "${CURRENT_FRAMEWORKS}" \
        >> "${RESULTS_FILE}"

    # Track warnings and suggestions for quick count
    case "${_status}" in
        WARNING)    printf '%s\n' "${CURRENT_ID}" >> "${WARNINGS_FILE}"    ;;
        SUGGESTION) printf '%s\n' "${CURRENT_ID}" >> "${SUGGESTIONS_FILE}" ;;
    esac

    # Terminal output per test
    _color=""
    case "${_status}" in
        PASS)       _color="GREEN"   ;;
        WARNING)    _color="RED"     ;;
        SUGGESTION) _color="YELLOW"  ;;
        INFO)       _color="WHITE"   ;;
        SKIP)       _color="GRAY"    ;;
        EXCEPTION)  _color="MAGENTA" ;;
    esac

    Display --indent 4 \
        --text "$(printf '[%-10s] %-10s  %s' "${_status}" "${CURRENT_ID}" "${_detail}")" \
        --result "${CURRENT_SEVERITY}" \
        --color "${_color}"
}

# Convenience wrappers
ReportPass()       { RecordResult "PASS"       "${1:-${CURRENT_DESC}}" ; }
ReportWarning()    { RecordResult "WARNING"    "${1:-${CURRENT_DESC}}" ; }
ReportSuggestion() { RecordResult "SUGGESTION" "${1:-${CURRENT_DESC}}" ; }
ReportInfo()       { RecordResult "INFO"       "${1:-${CURRENT_DESC}}" ; }
ReportSkip()       { RecordResult "SKIP"       "${1:-${CURRENT_DESC}}" ; }
ReportException()  { RecordResult "EXCEPTION"  "${1:-${CURRENT_DESC}}" ; }

# LogText — write arbitrary text to the results log (not counted as a finding)
LogText() {
    LogDebug "[${CURRENT_ID}] $*"
}

# ShouldSkip — returns 0 if the current test should be skipped
ShouldSkip() {
    [ "${CURRENT_SKIP:-0}" -eq 1 ]
}

# PluginHeader — print section header when the first test in a plugin runs
_last_plugin_header=""
MaybePluginHeader() {
    if [ "${_last_plugin_header}" != "${CURRENT_PLUGIN}" ]; then
        _last_plugin_header="${CURRENT_PLUGIN}"
        _title="$(printf '%s' "${CURRENT_PLUGIN}" | awk '{for(i=1;i<=NF;i++) $i=toupper(substr($i,1,1)) substr($i,2); print}')"
        SectionHeader "${_title}"
    fi
}
