#!/bin/sh
# lib/output.sh — ANSI colors, terminal formatting, Display helper

# Color codes (set by InitColors)
RED="" ; GREEN="" ; YELLOW="" ; CYAN="" ; WHITE="" ; MAGENTA="" ; GRAY="" ; BOLD="" ; RESET=""

InitColors() {
    if [ "${NO_COLOR:-0}" -eq 0 ] && [ -t 1 ]; then
        RED='\033[0;31m'
        GREEN='\033[0;32m'
        YELLOW='\033[1;33m'
        CYAN='\033[0;36m'
        WHITE='\033[1;37m'
        MAGENTA='\033[0;35m'
        GRAY='\033[0;37m'
        BOLD='\033[1m'
        RESET='\033[0m'
    fi
}

# ColorText <color> <text>
ColorText() {
    _color="$1" ; _text="$2"
    case "${_color}" in
        RED)     printf '%b%s%b' "${RED}"     "${_text}" "${RESET}" ;;
        GREEN)   printf '%b%s%b' "${GREEN}"   "${_text}" "${RESET}" ;;
        YELLOW)  printf '%b%s%b' "${YELLOW}"  "${_text}" "${RESET}" ;;
        CYAN)    printf '%b%s%b' "${CYAN}"    "${_text}" "${RESET}" ;;
        WHITE)   printf '%b%s%b' "${WHITE}"   "${_text}" "${RESET}" ;;
        MAGENTA) printf '%b%s%b' "${MAGENTA}" "${_text}" "${RESET}" ;;
        GRAY)    printf '%b%s%b' "${GRAY}"    "${_text}" "${RESET}" ;;
        BOLD)    printf '%b%s%b' "${BOLD}"    "${_text}" "${RESET}" ;;
        *)       printf '%s' "${_text}" ;;
    esac
}

# Display --indent N --text "..." [--result "STATUS"] [--color COLOR]
Display() {
    _indent=0 ; _text="" ; _result="" ; _color=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --indent) _indent="$2" ; shift 2 ;;
            --text)   _text="$2"   ; shift 2 ;;
            --result) _result="$2" ; shift 2 ;;
            --color)  _color="$2"  ; shift 2 ;;
            *)        shift ;;
        esac
    done

    [ "${QUIET:-0}" -eq 1 ] && return 0

    # Build indent
    _pad="$(printf '%*s' "${_indent}" '')"

    if [ -n "${_result}" ]; then
        # Fixed-width result column at position 70
        _line="${_pad}${_text}"
        _len="${#_line}"
        _pad2="$(printf '%*s' "$((70 - _len > 0 ? 70 - _len : 1))" '')"
        printf '%s%s' "${_line}" "${_pad2}"
        ColorText "${_color}" "${_result}"
        printf '\n'
    else
        printf '%s%s\n' "${_pad}" "${_text}"
    fi
}

# ProgressBar <value> <max> <width>
ProgressBar() {
    _val="$1" ; _max="$2" ; _width="${3:-20}"
    _filled=$(( (_val * _width) / (_max > 0 ? _max : 1) ))
    _empty=$(( _width - _filled ))
    printf '['
    i=0
    while [ "${i}" -lt "${_filled}" ]; do printf '█' ; i=$((i+1)) ; done
    while [ "${i}" -lt "${_width}" ];  do printf '░' ; i=$((i+1)) ; done
    printf ']'
}

PrintBanner() {
    _ts="$(date '+%Y-%m-%d')"
    _host="$(hostname 2>/dev/null || printf 'unknown')"
    _os_str="${OS_NAME:-unknown} ${OS_VERSION:-}"
    printf '\n'
    printf '%b┌─────────────────────────────────────────────────────────────┐%b\n' "${BOLD}" "${RESET}"
    printf '%b│  %-28s v%-8s                 │%b\n' "${BOLD}" "${TOOL_NAME}" "${VERSION}" "${RESET}"
    printf '%b│  Host: %-15s OS: %-18s %s │%b\n'   "${BOLD}" "${_host}" "${_os_str}" "${_ts}" "${RESET}"
    printf '%b└─────────────────────────────────────────────────────────────┘%b\n' "${BOLD}" "${RESET}"
    printf '\n'
}

SectionHeader() {
    _title="$1"
    printf '\n%b[*] %s%b\n' "${BOLD}" "${_title}" "${RESET}"
}

LogDebug() {
    [ "${DEBUG:-0}" -eq 1 ] && printf '[DEBUG] %s\n' "$1" >&2
}
