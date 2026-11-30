# shellcheck shell=bash
# =============================================================================
# alerts.sh - logging, alert counting and the text report
#
#   [INFO]  normal information            -> terminal (stdout) + log file
#   [WARN]  needs attention               -> terminal (stderr) + log file, counts as an alert
#   [CRIT]  possible compromise / failed
#           self-healing                  -> terminal (stderr) + log file, counts as an alert
#
# Alerts go to stderr so they can be separated:  ./sysmon.sh --once 2>alerts.txt
# NOTE: call log_* directly, never inside $( ) or after a pipe. A subshell works
# on a COPY of ALERT_COUNT, so the alert would not change the exit code.
# =============================================================================

# colours only when the output is a real terminal
if [ -t 2 ]; then C_WARN=$'\033[33m'; C_CRIT=$'\033[31m'; C_OFF=$'\033[0m'
else C_WARN=''; C_CRIT=''; C_OFF=''; fi

# ---------- hash chain helpers --------------------------------------------------
# Every log line ends with  hash:<sha256>  where
#       hash = SHA-256( previous_hash + "|" + this line's text )
# The first entry uses the previous hash "GENESIS". Because each hash covers the
# one before it, changing or deleting ANY old line breaks every later link.
# The newest hash is kept in LOG_HEAD_FILE so appending is fast and cutting
# entries off the END of the log can be detected too.

chain_hash() {   # chain_hash PREV_HASH TEXT -> prints the hex SHA-256
  printf '%s|%s' "$1" "$2" | sha256sum | awk '{ print $1 }'
}

log_append() {   # log_append TEXT : add one chained line to the log
  local text="$1" prev="GENESIS" hash
  if [ -s "$LOG_HEAD_FILE" ]; then prev="$(< "$LOG_HEAD_FILE")"; fi
  hash="$(chain_hash "$prev" "$text")"
  echo "$text hash:$hash" >> "$LOG_FILE"
  echo "$hash" > "$LOG_HEAD_FILE"
}

log() {   # log LEVEL MESSAGE
  local level="$1" msg="$2" text
  msg="${msg//$'\n'/ }"                                  # one entry = one line (keeps the chain parseable)
  text="$(date '+%F %T') [$level] $msg"
  # flock: two sysmon runs at the same time must not read the same head
  if have flock; then
    ( flock -x 9; log_append "$text" ) 9>>"$LOG_HEAD_FILE.lock"
  else
    log_append "$text"
  fi
  case "$level" in                                          # show it on the terminal
    INFO) echo "[INFO] $msg" ;;
    WARN) echo "${C_WARN}[WARN] $msg${C_OFF}" >&2 ;;
    CRIT) echo "${C_CRIT}[CRIT] $msg${C_OFF}" >&2 ;;
  esac
  if [ "$level" != INFO ]; then                             # remember alerts
    ALERT_COUNT=$((ALERT_COUNT + 1))
    ALERTS+=("[$level] $msg")
  fi
  return 0
}
log_info() { log INFO "$*"; }
log_warn() { log WARN "$*"; }
log_crit() { log CRIT "$*"; }

# --verify-log : re-compute the whole chain and report the FIRST broken line.
# (Results are logged only AFTER reading, so we never append while verifying.)
verify_log_chain() {
  local line n=0 prev="GENESIS" chained=0 legacy=0 text stored expect head
  local re='^(.*) hash:([0-9a-f]{64})$'
  if [ ! -s "$LOG_FILE" ]; then log_info "Log chain: log is empty - nothing to verify"; return 0; fi

  while IFS= read -r line; do
    n=$((n + 1))
    if [[ "$line" =~ $re ]]; then
      text="${BASH_REMATCH[1]}"; stored="${BASH_REMATCH[2]}"
      expect="$(chain_hash "$prev" "$text")"
      if [ "$stored" != "$expect" ]; then
        log_crit "LOG TAMPERED: chain broken at line $n (edited, or an earlier line was deleted/inserted): ${line:0:90}"
        return 1
      fi
      prev="$stored"; chained=$((chained + 1))
    elif [ "$chained" -eq 0 ]; then
      legacy=$((legacy + 1))              # old line written before chaining existed: skip
    else
      log_crit "LOG TAMPERED: line $n has no hash (inserted or rewritten): ${line:0:90}"
      return 1
    fi
  done < "$LOG_FILE"

  if [ "$chained" -eq 0 ]; then log_info "Log chain: no hash-chained entries yet ($legacy older line(s))"; return 0; fi
  if [ -s "$LOG_HEAD_FILE" ]; then
    head="$(< "$LOG_HEAD_FILE")"
    if [ "$head" != "$prev" ]; then
      log_crit "LOG TAMPERED: last entry (line $n) does not match $LOG_HEAD_FILE - entries were removed from the end"
      return 1
    fi
  else
    log_warn "Log chain: head file $LOG_HEAD_FILE is missing - cutting entries off the end can no longer be detected"
  fi
  log_info "Log chain OK: $chained entries verified, head matches (+$legacy older unchained line(s))"
  return 0
}

# --report : a plain text snapshot of this run
write_report() {
  {
    echo "sysmon report - $(date '+%F %T')"
    echo "host: $(uname -n)   kernel: $(uname -r)   run as: $(id -un)"
    echo
    echo "== Metrics =="
    print_metrics
    echo
    echo "== Alerts raised in this run: $ALERT_COUNT =="
    if [ "$ALERT_COUNT" -eq 0 ]; then echo "none"; else printf '%s\n' "${ALERTS[@]}"; fi
    echo
    echo "== Listening TCP sockets =="
    if have ss; then ss -tln; else echo "(ss not installed)"; fi
    echo
    echo "== Last 10 log lines =="
    tail -n 10 "$LOG_FILE"
  } > "$REPORT_FILE"
  log_info "Report written to $REPORT_FILE"
}
