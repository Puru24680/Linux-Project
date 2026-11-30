#!/usr/bin/env bash
# =============================================================================
# sysmon.sh - small Linux server monitor: metrics + security checks + self-healing
#
#   ./sysmon.sh --once       run every check once
#   ./sysmon.sh --help       list all options
#
# Exit codes:  0 = clean   1 = at least one WARN/CRIT raised   2 = usage/config error
#
# Flow:  parse options -> load + validate config -> load modules -> run checks
#        -> print summary -> exit with the right code
# =============================================================================
set -u        # using an unset variable is an error (catches typos early)

SYSMON_HOME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="$SYSMON_HOME/config/thresholds.conf"

# ---- run-time state (modules read/write these globals) -----------------------
DRY_RUN=false        # --dry-run: print system-changing commands instead of running them
ALERT_COUNT=0        # number of WARN/CRIT raised in this run -> decides the exit code
ALERTS=()            # the alert messages themselves (used by --report)
CHECKS_DONE=false    # so "--once --report" does not run the checks twice
DO_ONCE=false; DO_REPORT=false; DO_RESET_FIM=false
DO_GEN_KEYS=false; DO_VERIFY_LOG=false

usage() {
  cat <<'EOF'
Usage: ./sysmon.sh [options]

  --once        run all checks once and print a summary
  --report      run all checks and write a text report (reports/report.txt)
  --reset-fim   (re)create the SHA-256 baseline and seal it (HMAC + Ed25519 if keys exist)
  --gen-keys    create the Ed25519 key pair: state/signing.key (private) + state/verify.pub (public)
  --verify-log  verify the tamper-evident hash chain of logs/sysmon.log
  --dry-run     show the commands that WOULD change the system, but do not run them
  -h, --help    show this help

Examples:
  ./sysmon.sh --reset-fim            # take the "known good" file hashes
  ./sysmon.sh --once                 # check everything
  AUTO_REMEDIATE=true ./sysmon.sh --once --dry-run   # preview self-healing
  ./sysmon.sh --gen-keys --reset-fim # create keys, then take a signed baseline
  ./sysmon.sh --verify-log           # exit 1 if the log was edited or truncated

Exit codes: 0 = clean, 1 = alert raised, 2 = usage/config error
EOF
}

# ---- small helpers used by every module --------------------------------------
have()    { command -v "$1" >/dev/null 2>&1; }          # is this command installed?
is_root() { [ "$(id -u)" -eq 0 ]; }
die()     { echo "sysmon: $*" >&2; exit 2; }              # usage/config problem -> exit 2

# run CMD...  : the ONLY place that changes the system. With --dry-run it just
# prints the command, so every restart / firewall block is safe to demo.
run() {
  if [ "$DRY_RUN" = true ]; then
    log_info "[DRY-RUN] would run: $*"
  else
    log_info "running: $*"
    "$@"
  fi
}

# ---- 1. parse command-line options -------------------------------------------
[ $# -gt 0 ] || { usage >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --once)      DO_ONCE=true ;;
    --report)    DO_REPORT=true ;;
    --reset-fim) DO_RESET_FIM=true ;;
    --gen-keys)   DO_GEN_KEYS=true ;;
    --verify-log) DO_VERIFY_LOG=true ;;
    --dry-run)   DRY_RUN=true ;;
    -h|--help)   usage; exit 0 ;;
    *)           echo "sysmon: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done
if [ "$DO_ONCE" = false ] && [ "$DO_REPORT" = false ] && [ "$DO_RESET_FIM" = false ] \
   && [ "$DO_GEN_KEYS" = false ] && [ "$DO_VERIFY_LOG" = false ]; then
  echo "sysmon: --dry-run is a modifier; also give --once, --report, --reset-fim, --gen-keys or --verify-log" >&2
  exit 2
fi

# ---- 2. load and validate the config -----------------------------------------
[ -r "$CONFIG_FILE" ] || die "cannot read $CONFIG_FILE"
# shellcheck source=/dev/null
. "$CONFIG_FILE"

for v in CPU_WARN RAM_WARN DISK_WARN INODE_WARN LOAD_PER_CORE_WARN SSH_FAIL_WARN SSH_WINDOW_MIN \
         SSH_WHITELIST SSH_LOG_FILE ALLOWED_PORTS FIM_FILES WATCH_SERVICES AUTO_REMEDIATE \
         LOG_FILE REPORT_FILE FIM_BASELINE FIM_HMAC_KEY KEYS_DIR LOG_HEAD_FILE; do
  declare -p "$v" >/dev/null 2>&1 || die "setting $v is missing in $CONFIG_FILE"
done
for v in CPU_WARN RAM_WARN DISK_WARN INODE_WARN SSH_FAIL_WARN SSH_WINDOW_MIN; do
  [[ "${!v}" =~ ^[0-9]+$ ]] || die "$v must be a whole number (got '${!v}')"
done
[[ "$LOAD_PER_CORE_WARN" =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "LOAD_PER_CORE_WARN must be a number (got '$LOAD_PER_CORE_WARN')"
[[ "$AUTO_REMEDIATE" =~ ^(true|false)$ ]]          || die "AUTO_REMEDIATE must be true or false (got '$AUTO_REMEDIATE')"

[ -n "$FIM_HMAC_KEY" ] || die "FIM_HMAC_KEY must not be empty"
for f in "$LOG_FILE" "$REPORT_FILE" "$FIM_BASELINE" "$LOG_HEAD_FILE"; do
  mkdir -p "$(dirname "$f")" 2>/dev/null || die "cannot create folder for $f"
done
mkdir -p "$KEYS_DIR" 2>/dev/null || die "cannot create KEYS_DIR $KEYS_DIR"

# ---- 3. load the modules (they only define functions) --------------------------
for m in alerts metrics security remediation; do
  [ -r "$SYSMON_HOME/modules/$m.sh" ] || die "missing module modules/$m.sh"
  # shellcheck source=/dev/null
  . "$SYSMON_HOME/modules/$m.sh"
done

# ---- 4. the checks ---------------------------------------------------------------
run_checks() {
  [ "$CHECKS_DONE" = false ] || return 0
  CHECKS_DONE=true
  # crypto hook: verify the log chain BEFORE trusting anything else (skip if --verify-log already did)
  if [ "$DO_VERIFY_LOG" = false ]; then verify_log_chain; fi
  log_info "sysmon started (dry-run=$DRY_RUN, auto-remediate=$AUTO_REMEDIATE, user=$(id -un))"

  collect_metrics      # metrics.sh
  print_metrics
  check_metrics

  check_ssh            # security.sh
  check_fim
  check_ports

  check_services       # remediation.sh
  check_zombies
}

if [ "$DO_VERIFY_LOG" = true ]; then verify_log_chain; fi   # first: nothing has appended to the log yet
if [ "$DO_GEN_KEYS" = true ];   then gen_keys; fi          # keys must exist before the baseline is signed
if [ "$DO_RESET_FIM" = true ];  then reset_fim; fi
if [ "$DO_ONCE" = true ] || [ "$DO_REPORT" = true ]; then run_checks; fi
if [ "$DO_REPORT" = true ]; then write_report; fi

# ---- 5. summary + exit code --------------------------------------------------------
if [ "$CHECKS_DONE" = true ]; then
  if [ "$ALERT_COUNT" -gt 0 ]; then
    log_info "Summary: $ALERT_COUNT alert(s) raised - details in $LOG_FILE"
  else
    log_info "Summary: all checks clean"
  fi
fi
[ "$ALERT_COUNT" -eq 0 ] || exit 1
exit 0
