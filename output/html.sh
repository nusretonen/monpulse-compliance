#!/bin/sh
# output/html.sh — Self-contained HTML report writer

WriteHTMLReport() {
    _ts="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
    _host="$(hostname 2>/dev/null || printf 'unknown')"
    _overall="$(cat "${OVERALL_SCORE_FILE}" 2>/dev/null || printf '0')"
    _risk="$(RiskLevel "${_overall}")"

    if ! mkdir -p "${REPORT_DIR}" 2>/dev/null || [ ! -w "${REPORT_DIR}" ]; then
        REPORT_DIR="/tmp/monpulse"
        mkdir -p "${REPORT_DIR}" 2>/dev/null
    fi
    _fname="${REPORT_DIR}/report-$(date '+%Y%m%d-%H%M%S').html"

    # Count stats
    _total=0 ; _pass=0 ; _warn=0 ; _sugg=0 ; _skip=0
    if [ -f "${RESULTS_FILE}" ]; then
        while IFS='|' read -r _id _status _sev _cat _desc _fw; do
            _total=$((_total + 1))
            case "${_status}" in PASS) _pass=$((_pass+1));; WARNING) _warn=$((_warn+1));;
                SUGGESTION) _sugg=$((_sugg+1));; SKIP) _skip=$((_skip+1));; esac
        done < "${RESULTS_FILE}"
    fi

    case "${_risk}" in
        EXCELLENT|GOOD) _risk_css="good"    ;;
        MODERATE)       _risk_css="moderate" ;;
        *)              _risk_css="bad"      ;;
    esac

    {
    cat << HTMLEOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MonPulse Compliance Report — ${_host}</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0f1117; color: #e2e8f0; min-height: 100vh; }
  .header { background: linear-gradient(135deg, #1a1f2e 0%, #0d1117 100%);
            border-bottom: 1px solid #2d3748; padding: 24px 40px; }
  .header h1 { font-size: 1.6rem; color: #63b3ed; font-weight: 700; }
  .header .meta { color: #718096; font-size: 0.85rem; margin-top: 6px; }
  .content { padding: 32px 40px; max-width: 1400px; margin: 0 auto; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 32px; }
  .card { background: #1a202c; border: 1px solid #2d3748; border-radius: 8px; padding: 20px; text-align: center; }
  .card .label { font-size: 0.75rem; color: #718096; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 8px; }
  .card .value { font-size: 2rem; font-weight: 700; }
  .score-good { color: #48bb78; } .score-moderate { color: #ed8936; } .score-bad { color: #fc8181; }
  .count-pass { color: #48bb78; } .count-warn { color: #fc8181; }
  .count-sugg { color: #ed8936; } .count-skip { color: #718096; }
  .section { margin-bottom: 28px; }
  .section h2 { font-size: 1rem; color: #63b3ed; text-transform: uppercase; letter-spacing: 0.08em;
               border-bottom: 1px solid #2d3748; padding-bottom: 8px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
  th { text-align: left; padding: 10px 12px; background: #2d3748; color: #a0aec0;
       font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; }
  td { padding: 10px 12px; border-bottom: 1px solid #1a202c; }
  tr:hover td { background: #1a202c; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.7rem;
           font-weight: 600; text-transform: uppercase; }
  .badge-PASS       { background: #1c4532; color: #48bb78; }
  .badge-WARNING    { background: #3d1a1a; color: #fc8181; }
  .badge-SUGGESTION { background: #3d2c1a; color: #ed8936; }
  .badge-INFO       { background: #1a2a3d; color: #63b3ed; }
  .badge-SKIP       { background: #1a202c; color: #718096; }
  .badge-EXCEPTION  { background: #2d1a3d; color: #b794f4; }
  .badge-CRITICAL   { background: #3d1a1a; color: #fc8181; }
  .badge-HIGH       { background: #3d2d1a; color: #f6ad55; }
  .badge-MEDIUM     { background: #3d3d1a; color: #f6e05e; }
  .badge-LOW        { background: #1a2a1a; color: #68d391; }
  .badge-INFO2      { background: #1a2a3d; color: #63b3ed; }
  .fw-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
  .fw-card { background: #1a202c; border: 1px solid #2d3748; border-radius: 6px; padding: 16px; }
  .fw-card .fw-name { font-size: 0.75rem; color: #718096; text-transform: uppercase; margin-bottom: 6px; }
  .fw-card .fw-score { font-size: 1.5rem; font-weight: 700; }
  .fw-card .fw-counts { font-size: 0.75rem; color: #718096; margin-top: 4px; }
  .progress { background: #2d3748; border-radius: 4px; height: 6px; margin-top: 6px; }
  .progress-bar { background: #48bb78; height: 6px; border-radius: 4px; transition: width 0.3s; }
  .footer { text-align: center; padding: 24px; color: #4a5568; font-size: 0.8rem; border-top: 1px solid #2d3748; }
</style>
</head>
<body>
<div class="header">
  <h1>MonPulse Compliance Report</h1>
  <div class="meta">Host: ${_host} &nbsp;|&nbsp; OS: ${OS_NAME} ${OS_VERSION} &nbsp;|&nbsp; ${_ts} &nbsp;|&nbsp; v${VERSION}</div>
</div>
<div class="content">

<!-- Summary cards -->
<div class="cards">
  <div class="card">
    <div class="label">Risk Score</div>
    <div class="value score-${_risk_css}">${_overall}/100</div>
    <div style="color:#718096;font-size:.8rem;margin-top:4px">${_risk}</div>
  </div>
  <div class="card"><div class="label">Total Tests</div><div class="value">${_total}</div></div>
  <div class="card"><div class="label">Pass</div><div class="value count-pass">${_pass}</div></div>
  <div class="card"><div class="label">Warnings</div><div class="value count-warn">${_warn}</div></div>
  <div class="card"><div class="label">Suggestions</div><div class="value count-sugg">${_sugg}</div></div>
  <div class="card"><div class="label">Skipped</div><div class="value count-skip">${_skip}</div></div>
</div>
HTMLEOF

    # Framework scores section
    if [ -f "${FRAMEWORK_SCORES_FILE}" ]; then
        printf '<div class="section"><h2>Compliance Frameworks</h2><div class="fw-grid">\n'
        while IFS='|' read -r _fw _fwscore _fwpass _fwtotal; do
            case "${_fwscore}" in
                9*|10*) _fwc="good" ;; 6*|7*|8*) _fwc="moderate" ;; *) _fwc="bad" ;;
            esac
            printf '<div class="fw-card"><div class="fw-name">%s</div>' "${_fw}"
            printf '<div class="fw-score score-%s">%s%%</div>' "${_fwc}" "${_fwscore}"
            printf '<div class="fw-counts">%s / %s controls</div>' "${_fwpass}" "${_fwtotal}"
            printf '<div class="progress"><div class="progress-bar" style="width:%s%%"></div></div>' "${_fwscore}"
            printf '</div>\n'
        done < "${FRAMEWORK_SCORES_FILE}"
        printf '</div></div>\n'
    fi

    # Findings table
    if [ -f "${RESULTS_FILE}" ]; then
        printf '<div class="section"><h2>Findings</h2>'
        printf '<table><thead><tr>'
        printf '<th>ID</th><th>Status</th><th>Severity</th><th>Category</th><th>Description</th><th>Frameworks</th>'
        printf '</tr></thead><tbody>\n'

        while IFS='|' read -r _id _status _sev _cat _desc _fw; do
            printf '<tr>'
            printf '<td><code>%s</code></td>' "${_id}"
            printf '<td><span class="badge badge-%s">%s</span></td>' "${_status}" "${_status}"
            printf '<td><span class="badge badge-%s">%s</span></td>' "${_sev}" "${_sev}"
            printf '<td>%s</td>' "${_cat}"
            printf '<td>%s</td>' "${_desc}"
            _fw_str=""
            for _pair in ${_fw}; do
                _fw_str="${_fw_str} <code style='font-size:.7rem;background:#2d3748;padding:1px 4px;border-radius:3px'>${_pair}</code>"
            done
            printf '<td>%s</td>' "${_fw_str}"
            printf '</tr>\n'
        done < "${RESULTS_FILE}"

        printf '</tbody></table></div>\n'
    fi

    # Category scores table
    if [ -f "${SCORES_FILE}" ]; then
        printf '<div class="section"><h2>Category Scores</h2>'
        printf '<table><thead><tr><th>Category</th><th>Score</th><th>Pass</th><th>Warnings</th></tr></thead><tbody>\n'
        while IFS='|' read -r _cat _score _cpass _cwarn; do
            case "${_score}" in
                9*|10*) _sc="good" ;; 6*|7*|8*) _sc="moderate" ;; *) _sc="bad" ;;
            esac
            printf '<tr><td>%s</td><td class="score-%s"><strong>%s/100</strong></td>' "${_cat}" "${_sc}" "${_score}"
            printf '<td class="count-pass">%s</td><td class="count-warn">%s</td></tr>\n' "${_cpass}" "${_cwarn:-0}"
        done < "${SCORES_FILE}"
        printf '</tbody></table></div>\n'
    fi

    cat << FOOTEREOF
</div>
<div class="footer">Generated by MonPulse Compliance v${VERSION} &nbsp;|&nbsp; ${_fname}</div>
</body>
</html>
FOOTEREOF
    } > "${_fname}"

    printf '%s' "${_fname}"
}
