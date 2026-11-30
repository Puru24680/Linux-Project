# shellcheck shell=bash
# =============================================================================
# metrics.sh - CPU, memory, disk, inodes and load average
#
# Where the numbers come from:
#   CPU     /proc/stat     cumulative "ticks" since boot -> we need TWO samples
#   Memory  /proc/meminfo  MemAvailable = memory that can be used without swapping
#   Disk    df -P /        space and inode usage of the root filesystem
#   Load    /proc/loadavg  average number of runnable tasks; divide by cores
# =============================================================================

# Print "total_ticks idle_ticks" from the first line of /proc/stat
#   cpu  user nice system idle iowait irq softirq steal ...
read_cpu() {
  local _ user nice system idle iowait irq softirq steal
  read -r _ user nice system idle iowait irq softirq steal _ < /proc/stat
  echo $(( user + nice + system + idle + iowait + irq + softirq + steal )) $(( idle + iowait ))
}

collect_metrics() {
  local t1 i1 t2 i2 dt total avail

  # CPU %: sample twice, one second apart.  busy = total ticks - idle ticks
  read -r t1 i1 < <(read_cpu)
  sleep 1
  read -r t2 i2 < <(read_cpu)
  dt=$(( t2 - t1 ))
  CPU_PCT=$(( dt > 0 ? 100 * (dt - (i2 - i1)) / dt : 0 ))

  # Memory %: (total - available) / total      (values are in kB)
  total=$(awk '/^MemTotal:/     { print $2 }' /proc/meminfo)
  avail=$(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo)
  RAM_PCT=$(( total > 0 ? 100 * (total - avail) / total : 0 ))

  # Disk and inode % of "/": 5th column of df is like "40%" -> strip the %
  DISK_PCT=$(df -P  / | awk 'NR==2 { gsub("%", "", $5); print $5 }')
  INODE_PCT=$(df -Pi / | awk 'NR==2 { gsub("%", "", $5); print $5 }')
  [[ "$DISK_PCT"  =~ ^[0-9]+$ ]] || DISK_PCT=0
  [[ "$INODE_PCT" =~ ^[0-9]+$ ]] || INODE_PCT=0        # some filesystems print "-"

  # Load per core: Bash cannot divide decimals, so awk does it
  read -r LOAD1 _ < /proc/loadavg
  CORES=$(nproc)
  LOAD_PER_CORE=$(awk -v l="$LOAD1" -v c="$CORES" 'BEGIN { printf "%.2f", l / c }')
}

print_metrics() {
  printf '  %-14s %5s %%   (limit %s%%)\n' "CPU usage"   "$CPU_PCT"   "$CPU_WARN"
  printf '  %-14s %5s %%   (limit %s%%)\n' "Memory used" "$RAM_PCT"   "$RAM_WARN"
  printf '  %-14s %5s %%   (limit %s%%)\n' "Disk /"      "$DISK_PCT"  "$DISK_WARN"
  printf '  %-14s %5s %%   (limit %s%%)\n' "Inodes /"    "$INODE_PCT" "$INODE_WARN"
  printf '  %-14s %5s     (limit %s; 1-min load %s on %s core(s))\n' \
         "Load per core" "$LOAD_PER_CORE" "$LOAD_PER_CORE_WARN" "$LOAD1" "$CORES"
}

# check_pct LABEL VALUE LIMIT : WARN when VALUE >= LIMIT
check_pct() {
  if [ "$2" -ge "$3" ]; then log_warn "$1 is $2% (limit $3%)"; fi
}

check_metrics() {
  local before="$ALERT_COUNT"
  check_pct "CPU usage"        "$CPU_PCT"   "$CPU_WARN"
  check_pct "Memory usage"     "$RAM_PCT"   "$RAM_WARN"
  check_pct "Disk / usage"     "$DISK_PCT"  "$DISK_WARN"
  check_pct "Inode / usage"    "$INODE_PCT" "$INODE_WARN"
  # decimals: awk exits 0 (= true) when load >= limit
  if awk -v l="$LOAD_PER_CORE" -v w="$LOAD_PER_CORE_WARN" 'BEGIN { exit !(l >= w) }'; then
    log_warn "Load per core is $LOAD_PER_CORE (limit $LOAD_PER_CORE_WARN)"
  fi
  if [ "$ALERT_COUNT" -eq "$before" ]; then log_info "all resource metrics are within limits"; fi
}
