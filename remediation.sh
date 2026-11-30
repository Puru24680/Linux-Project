# shellcheck shell=bash
# =============================================================================
# remediation.sh - simple self-healing
#
#   check_services : is each service in WATCH_SERVICES running? If not, WARN and
#                    (only when AUTO_REMEDIATE=true) restart it.
#   check_zombies  : report zombie processes (report only, see note below).
#
# Every system change goes through run(), so --dry-run only PRINTS the command.
# =============================================================================

check_services() {
  if ! have systemctl || [ ! -d /run/systemd/system ]; then
    log_info "systemd is not running here - service check skipped"; return
  fi
  local svc
  for svc in "${WATCH_SERVICES[@]}"; do
    systemctl cat "$svc" >/dev/null 2>&1 || continue          # not installed on this distro: skip
    if systemctl is-active --quiet "$svc"; then
      log_info "service $svc: running"
    else
      log_warn "service $svc is NOT running"
      heal_service "$svc"
    fi
  done
}

heal_service() {
  local svc="$1"
  if [ "$AUTO_REMEDIATE" != true ]; then
    log_info "AUTO_REMEDIATE=false - not restarting (would run: systemctl restart $svc)"; return
  fi
  # a service an admin disabled on purpose should stay down
  if ! systemctl is-enabled --quiet "$svc"; then
    log_info "$svc is not enabled (stopped on purpose?) - leaving it alone"; return
  fi
  if [ "$DRY_RUN" = false ] && ! is_root; then
    log_warn "restarting $svc needs root (run with sudo)"; return
  fi
  run systemctl restart "$svc" || { log_crit "restart of $svc FAILED"; return; }
  [ "$DRY_RUN" = true ] && return
  sleep 1                                                      # give it a moment to start
  if systemctl is-active --quiet "$svc"; then
    log_info "service $svc is running again"
  else
    log_crit "service $svc is STILL down after restart - check: journalctl -u $svc"
  fi
}

# A zombie (state Z) is a finished child whose parent never called wait().
# It cannot be killed - only its parent can clear it - so we just report it.
check_zombies() {
  local z
  z="$(ps -eo stat=,pid=,ppid=,comm= | awk '$1 ~ /^Z/ { printf "%s(pid %s, parent %s) ", $4, $2, $3 }')"
  if [ -n "$z" ]; then log_warn "zombie process(es): $z"; else log_info "no zombie processes"; fi
}
