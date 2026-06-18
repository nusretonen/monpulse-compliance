#!/bin/sh
# lib/os.sh — OS detection

OS_NAME=""
OS_VERSION=""
OS_FAMILY=""   # linux | macos | bsd | aix | solaris

DetectOS() {
    _uname="$(uname -s 2>/dev/null)"
    case "${_uname}" in
        Linux)
            OS_FAMILY="linux"
            OS_NAME="Linux"
            if [ -f /etc/os-release ]; then
                OS_NAME="$(grep '^NAME=' /etc/os-release | cut -d= -f2 | tr -d '"')"
                OS_VERSION="$(grep '^VERSION_ID=' /etc/os-release | cut -d= -f2 | tr -d '"')"
            elif [ -f /etc/redhat-release ]; then
                OS_NAME="$(cat /etc/redhat-release)"
            elif [ -f /etc/debian_version ]; then
                OS_NAME="Debian"
                OS_VERSION="$(cat /etc/debian_version)"
            fi
            ;;
        Darwin)
            OS_FAMILY="macos"
            OS_NAME="macOS"
            OS_VERSION="$(sw_vers -productVersion 2>/dev/null || printf 'unknown')"
            ;;
        FreeBSD)  OS_FAMILY="bsd"     ; OS_NAME="FreeBSD"  ; OS_VERSION="$(uname -r)" ;;
        OpenBSD)  OS_FAMILY="bsd"     ; OS_NAME="OpenBSD"  ; OS_VERSION="$(uname -r)" ;;
        NetBSD)   OS_FAMILY="bsd"     ; OS_NAME="NetBSD"   ; OS_VERSION="$(uname -r)" ;;
        AIX)      OS_FAMILY="aix"     ; OS_NAME="AIX"      ; OS_VERSION="$(uname -v).$(uname -r)" ;;
        SunOS)    OS_FAMILY="solaris" ; OS_NAME="Solaris"  ; OS_VERSION="$(uname -r)" ;;
        *)        OS_FAMILY="unknown" ; OS_NAME="${_uname}" ; OS_VERSION="unknown" ;;
    esac
    LogDebug "OS detected: ${OS_NAME} ${OS_VERSION} (family=${OS_FAMILY})"
}

# OSMatch <comma-separated-list>  → returns 0 if current OS is in list
OSMatch() {
    _list="$1"
    [ "${_list}" = "all" ] && return 0
    [ -z "${_list}" ] && return 0
    printf '%s' "${_list}" | tr ',' '\n' | while read -r _entry; do
        case "${_entry}" in
            Linux|linux)           [ "${OS_FAMILY}" = "linux"   ] && exit 0 ;;
            macOS|darwin|Darwin)   [ "${OS_FAMILY}" = "macos"   ] && exit 0 ;;
            BSD|bsd|FreeBSD|OpenBSD|NetBSD) [ "${OS_FAMILY}" = "bsd" ] && exit 0 ;;
            AIX|aix)               [ "${OS_FAMILY}" = "aix"     ] && exit 0 ;;
            Solaris|solaris|SunOS) [ "${OS_FAMILY}" = "solaris" ] && exit 0 ;;
        esac
    done && return 0
    return 1
}
