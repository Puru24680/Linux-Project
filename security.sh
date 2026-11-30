# shellcheck shell=bash
# =============================================================================
# security.sh - three checks:
#   1. failed SSH logins   (+ firewall block example, honours --dry-run)
#   2. file integrity      (SHA-256 baseline vs. current hashes)
#   3. listening ports     (ss)
# =============================================================================

# ---------- 1. Failed SSH logins ------------------------------------------------

# Print the sshd log text. Sources, in order: manual file, systemd journal,
# /var/log/auth.log (Debian/Ubuntu/Kali) or /var/log/secure (RHEL/Fedora).
ssh_log_text() {
  local f
  if [ -n "$SSH_LOG_FILE" ]; then                       # manual override, handy for demos
    [ -r "$SSH_LOG_FILE" ] && cat "$SSH_LOG_FILE"
    return
  fi
  # a normal user only sees the journal if root or in one of these groups
  if have journalctl && { is_root || id -nG | grep -Eqw 'adm|systemd-journal|wheel'; }; then
    journalctl -q --no-pager -o cat --since "$SSH_WINDOW_MIN minutes ago" \
               -t sshd -t sshd-session 2>/dev/null
    return 0
  fi
  for f in /var/log/auth.log /var/log/secure; do
    if [ -r "$f" ]; then tail -n 2000 "$f"; return 0; fi
  done
  return 1
}

# block_ip IP : firewall example. Real blocking needs AUTO_REMEDIATE=true.
# The IP comes from a sed pattern that only allows hex digits, ':' and '.',
# so it can never contain spaces or a leading '-' (no command injection).
block_ip() {
  local ip="$1" fw=iptables
  [[ "$ip" == *:* ]] && fw=ip6tables                    # IPv6 address -> ip6tables

  if [[ " ${SSH_WHITELIST[*]} " == *" $ip "* ]]; then   # never lock out yourself
    log_info "not blocking whitelisted address $ip"; return
  fi
  if [ "$AUTO_REMEDIATE" != true ]; then
    log_info "AUTO_REMEDIATE=false - suggested block: $fw -I INPUT 1 -s $ip -j DROP"; return
  fi
  if [ "$DRY_RUN" = false ]; then                       # real run: check we are allowed to
    is_root   || { log_warn "blocking $ip needs root"; return; }
    have "$fw" || { log_warn "$fw is not installed"; return; }
    if "$fw" -C INPUT -s "$ip" -j DROP 2>/dev/null; then    # -C = does this rule exist?
      log_info "$ip is already blocked"; return
    fi
  fi
  run "$fw" -I INPUT 1 -s "$ip" -j DROP                 # -I ... 1 = put it at the TOP
}

check_ssh() {
  local text count ip offenders=0 total=0
  if ! text="$(ssh_log_text)"; then
    log_info "SSH check skipped: no readable auth log (try sudo, or join the adm group)"
    return
  fi
  # sed keeps only the source IP of each "Failed password" line;
  # sort | uniq -c turns the list into "count ip" pairs, biggest first.
  # (process substitution < <(...) keeps the loop in the main shell so alerts count)
  while read -r count ip; do
    [ -n "${ip:-}" ] || continue
    total=$(( total + count ))
    if [ "$count" -ge "$SSH_FAIL_WARN" ]; then
      offenders=$(( offenders + 1 ))
      log_warn "$count failed SSH logins from $ip (limit $SSH_FAIL_WARN)"
      block_ip "$ip"
    fi
  done < <(printf '%s\n' "$text" |
           sed -nE 's/.*Failed password for .* from ([0-9A-Fa-f:.]+) port [0-9]+.*/\1/p' |
           sort | uniq -c | sort -rn)
  log_info "SSH: $total failed login(s) seen, $offenders source(s) at or over the limit"
}

# ---------- 2. File integrity: SHA-256 baseline, protected by HMAC + Ed25519 -----------
# Idea: hash the files while they are known-good (the baseline), hash again later;
# any difference means the content changed. But an attacker could simply edit the
# BASELINE too, so the baseline itself is protected by two seals:
#
#   fim.baseline       <hash>  <path> for every tracked file         (detects changed files)
#   fim.baseline.sig   HMAC-SHA256 of the baseline, secret FIM_HMAC_KEY   (symmetric seal)
#   fim.baseline.sig2  Ed25519 signature of the baseline, private key     (asymmetric seal)
#
# Before any file is checked, both seals are verified. If one fails the baseline
# cannot be trusted, so the check is SKIPPED and a CRIT is raised.

fim_hmac() {   # print the HMAC-SHA256 (hex) of the baseline file
  openssl dgst -sha256 -hmac "$FIM_HMAC_KEY" -r "$FIM_BASELINE" | awk '{ print $1 }'
}

fim_key_notice() {
  case "$FIM_HMAC_KEY" in
    *CHANGE-ME*) log_info "FIM_HMAC_KEY is the built-in demo key - export your own secret for real use" ;;
  esac
}

# --gen-keys : create the Ed25519 key pair (the private key never overwrites an existing one)
gen_keys() {
  have openssl || { log_warn "openssl is not installed - cannot generate keys"; return; }
  local key="$KEYS_DIR/signing.key" pub="$KEYS_DIR/verify.pub"
  if [ -e "$key" ]; then
    log_info "Ed25519 private key already exists ($key) - not overwriting; delete it first to regenerate"; return
  fi
  # umask 077 in a subshell: the private key is created readable by its owner only
  ( umask 077; run openssl genpkey -algorithm ED25519 -out "$key" ) || { log_crit "Ed25519 key generation FAILED"; return; }
  run openssl pkey -in "$key" -pubout -out "$pub"                  || { log_crit "public key export FAILED"; return; }
  if [ "$DRY_RUN" = false ]; then
    chmod 600 "$key"; chmod 644 "$pub"
    log_info "Ed25519 key pair created: private $key (mode 600), public $pub"
    log_info "Next: ./sysmon.sh --reset-fim to sign the baseline. In production keep signing.key OFF this server."
  fi
}

# sign_baseline : Ed25519 signature of the baseline -> fim.baseline.sig2
# NOTE: Ed25519 signs the whole message itself, so "openssl dgst -sha256 -sign" is rejected
# for this key type; openssl pkeyutl -rawin is the correct command (OpenSSL 3.x).
sign_baseline() {
  local key="$KEYS_DIR/signing.key" out="$FIM_BASELINE.sig2"
  if [ ! -r "$key" ]; then
    log_info "Ed25519: no private key ($key) - baseline signing skipped (create keys with --gen-keys)"; return 0
  fi
  have openssl || { log_warn "openssl is not installed - cannot sign the baseline"; return 1; }
  if run openssl pkeyutl -sign -rawin -inkey "$key" -in "$FIM_BASELINE" -out "$out"; then
    [ "$DRY_RUN" = true ] || log_info "FIM baseline signed with Ed25519: $out"
  else
    log_warn "Ed25519 signing FAILED - the old $out (if any) no longer matches the baseline"; return 1
  fi
}

# verify_baseline_signature : 0 = valid (or Ed25519 not set up), 1 = invalid/missing
verify_baseline_signature() {
  local pub="$KEYS_DIR/verify.pub" sig="$FIM_BASELINE.sig2"
  if [ ! -r "$pub" ]; then
    log_info "Ed25519: no public key ($pub) - signature check skipped (enable with --gen-keys)"; return 0
  fi
  if [ ! -s "$sig" ]; then
    log_crit "FIM baseline tampered: Ed25519 signature file is missing ($sig)"; return 1
  fi
  if openssl pkeyutl -verify -rawin -pubin -inkey "$pub" -in "$FIM_BASELINE" -sigfile "$sig" >/dev/null 2>&1; then
    log_info "FIM baseline Ed25519 signature verified"; return 0
  fi
  log_crit "FIM baseline tampered: Ed25519 signature does NOT match (baseline edited, or re-baselined without re-signing)"
  return 1
}

# verify_baseline_hmac : recompute the HMAC and compare the two hex strings
# (an HMAC has no separate "verify" step: same key + same data = same value)
verify_baseline_hmac() {
  local sig="$FIM_BASELINE.sig" stored computed
  if [ ! -s "$sig" ]; then
    log_crit "FIM baseline tampered or unsigned: HMAC file is missing ($sig) - run --reset-fim"; return 1
  fi
  stored="$(< "$sig")"
  computed="$(fim_hmac)"
  if [ -n "$computed" ] && [ "$stored" = "$computed" ]; then
    log_info "FIM baseline HMAC-SHA256 verified"; return 0
  fi
  log_crit "FIM baseline tampered: HMAC mismatch (baseline edited, or wrong FIM_HMAC_KEY)"
  return 1
}

reset_fim() {
  have sha256sum || { log_warn "sha256sum is not installed"; return; }
  have openssl   || { log_warn "openssl is not installed - cannot seal the baseline"; return; }
  local f files=()
  fim_key_notice
  for f in "${FIM_FILES[@]}"; do
    if [ -r "$f" ]; then files+=("$f"); else log_info "FIM: skipping $f (missing or unreadable)"; fi
  done
  [ "${#files[@]}" -gt 0 ] || { log_warn "FIM: no readable files to track"; return; }

  if [ "$DRY_RUN" = true ]; then                           # print every step, execute none
    log_info "[DRY-RUN] would run: sha256sum <${#files[@]} file(s)> > $FIM_BASELINE"
    log_info "[DRY-RUN] would run: openssl dgst -sha256 -hmac <FIM_HMAC_KEY> -r $FIM_BASELINE  -> $FIM_BASELINE.sig"
    sign_baseline                                          # prints its own [DRY-RUN] line
    return
  fi

  sha256sum "${files[@]}" > "$FIM_BASELINE"                # lines look like: <hash>  <path>
  log_info "FIM baseline saved: ${#files[@]} file(s) -> $FIM_BASELINE"
  fim_hmac > "$FIM_BASELINE.sig"                           # seal 1: HMAC
  if [ -s "$FIM_BASELINE.sig" ]; then
    log_info "FIM baseline HMAC-SHA256 saved: $FIM_BASELINE.sig"
  else
    log_warn "could not compute the baseline HMAC"
  fi
  sign_baseline                                            # seal 2: Ed25519 (skipped without a key)
}

check_fim() {
  if [ ! -s "$FIM_BASELINE" ]; then
    log_info "FIM: no baseline yet - create one with: ./sysmon.sh --reset-fim"; return
  fi
  have openssl || { log_warn "openssl is not installed - baseline cannot be verified, FIM check skipped"; return; }
  fim_key_notice

  # 1. Is the baseline itself trustworthy? (run both checks so you see both results)
  local trusted=true line bad=0
  verify_baseline_hmac      || trusted=false
  verify_baseline_signature || trusted=false
  if [ "$trusted" = false ]; then
    log_info "FIM check SKIPPED: the baseline cannot be trusted - investigate, then re-run --reset-fim"
    return
  fi

  # 2. Re-hash every tracked file: "sha256sum -c" prints "path: OK" or "path: FAILED"
  while IFS= read -r line; do
    case "$line" in
      *": FAILED open or read") log_crit "FIM: file missing or unreadable: ${line%: FAILED open or read}"
                                bad=$(( bad + 1 )) ;;
      *": FAILED")              log_crit "FIM: file CHANGED: ${line%: FAILED}"
                                bad=$(( bad + 1 )) ;;
    esac
  done < <(sha256sum -c "$FIM_BASELINE" 2>&1)
  if [ "$bad" -eq 0 ]; then log_info "FIM: $(wc -l < "$FIM_BASELINE") tracked file(s) match the baseline"; fi
}

# ---------- 3. Listening ports -----------------------------------------------------
# ss -tlnp : TCP, Listening, Numeric, show Process (process names need root)
check_ports() {
  have ss || { log_info "ss is not installed - port check skipped"; return; }
  local state recvq sendq laddr peer rest addr port proc bad=0 re='\(\("([^"]+)"'
  while read -r state recvq sendq laddr peer rest; do
    [ "$state" = LISTEN ] || continue
    addr="${laddr%:*}"; port="${laddr##*:}"             # split "0.0.0.0:22" at the LAST colon
    case "$addr" in 127.*|"[::1]") continue ;; esac     # loopback-only = not reachable from outside
    [[ " ${ALLOWED_PORTS[*]} " == *" $port "* ]] && continue
    proc="unknown (run as root to see it)"
    if [[ "$rest" =~ $re ]]; then proc="${BASH_REMATCH[1]}"; fi
    log_warn "unexpected listening port $port on $addr (process: $proc)"
    bad=$(( bad + 1 ))
  done < <(ss -tlnp 2>/dev/null)
  if [ "$bad" -eq 0 ]; then log_info "ports: only allowed ports (${ALLOWED_PORTS[*]}) listen externally"; fi
}
