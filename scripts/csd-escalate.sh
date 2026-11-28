#!/usr/bin/env bash
# csd watchdog escalation (requirements §81), run by csd-escalate@<unit>.service via OnFailure=.
#
# systemd's Restart=always already restarted the unit until its StartLimitBurst tripped; only then
# does the unit enter "failed" and trigger this script. Escalation ladder:
#   1 restart the failed service          (after reset-failed)
#   2 restart the service and its dependents (agent -> broker, app; broker -> app)
#   3 restart the whole stack             (csd.target)
#   4 reboot the host                     (last resort, at most REBOOT_MAX per REBOOT_WINDOW)
# If rebooting is not allowed, the host stays up in RECOVERY MODE: csd-recovery is restarted with
# CSD_RECOVERY_MODE=1 and listens on the management address (port 8080).
#
# A level that succeeded is remembered for LEVEL_WINDOW seconds of uptime (same boot): the next
# failure of the same unit starts one level higher. Reboots are counted two ways, so a Pi without
# an RTC (clock may jump after boot) cannot loop: by wall-clock timestamp (entries in the future
# count as recent) and by a consecutive-reboot streak that only resets after REBOOT_WINDOW seconds
# of uptime.
#
# Every decision is appended to $STATE_DIR/history.jsonl.
#
# Usage: csd-escalate.sh <unit>[.service] | --clear | --status
#
# Must stay bash 3.2 compatible (tests run on macOS).
set -euo pipefail

STATE_DIR="${CSD_WATCHDOG_DIR:-/var/lib/csd/watchdog}"
SYSTEMCTL="${CSD_SYSTEMCTL:-systemctl}"
CONFIG="${CSD_CONFIG:-/etc/csd/csd.yaml}"
STABLE_SECS="${CSD_ESCALATE_STABLE_SECS:-30}"
LEVEL_WINDOW="${CSD_ESCALATE_LEVEL_WINDOW_SECS:-900}"
REBOOT_MAX="${CSD_ESCALATE_REBOOT_MAX:-2}"
REBOOT_WINDOW="${CSD_ESCALATE_REBOOT_WINDOW_SECS:-3600}"
HISTORY_MAX="${CSD_ESCALATE_HISTORY_MAX:-2000}"
LOCK_FILE="${CSD_ESCALATE_LOCK:-/run/lock/csd-escalate.lock}"
UPTIME_FILE="${CSD_UPTIME_FILE:-/proc/uptime}"
BOOT_ID_FILE="${CSD_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
RECOVERY_PORT="${CSD_RECOVERY_PORT:-8080}"
STACK_TARGET=csd.target
STACK_UNITS="csd-agent.service csd-broker.service csd-app.service"
RECOVERY_UNIT=csd-recovery.service

HISTORY="$STATE_DIR/history.jsonl"
REBOOTS="$STATE_DIR/reboots"
STREAK="$STATE_DIR/reboot-streak"
RECOVERY_FLAG="$STATE_DIR/recovery-mode"
RECOVERY_ENV="$STATE_DIR/recovery.env"
MAINT_FLAG="$STATE_DIR/maintenance"

log() { printf 'csd-escalate: %s\n' "$*" >&2; }

now_epoch() { printf '%s' "${CSD_NOW:-$(date +%s)}"; }
now_iso() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }

uptime_secs() {
	local u
	u="$(cut -d' ' -f1 "$UPTIME_FILE" 2>/dev/null || echo 0)"
	printf '%s' "${u%%.*}"
}

boot_id() { tr -d '\n' <"$BOOT_ID_FILE" 2>/dev/null || printf 'unknown'; }

json_escape() {
	printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\000-\037'
}

# history UNIT LEVEL ACTION RESULT DETAIL
history() {
	local line
	line="$(printf '{"ts":"%s","boot_id":"%s","uptime_s":%s,"unit":"%s","level":%s,"action":"%s","result":"%s","detail":"%s"}' \
		"$(now_iso)" "$(json_escape "$(boot_id)")" "$(uptime_secs)" "$(json_escape "$1")" "$2" \
		"$(json_escape "$3")" "$(json_escape "$4")" "$(json_escape "$5")")"
	printf '%s\n' "$line" >>"$HISTORY"
	log "$1 level=$2 $3: $4 ${5:+($5)}"
	trim_history
}

trim_history() {
	local n
	n="$(wc -l <"$HISTORY" | tr -d ' ')"
	if [ "$n" -gt "$HISTORY_MAX" ]; then
		tail -n "$HISTORY_MAX" "$HISTORY" >"$HISTORY.tmp" && mv -f "$HISTORY.tmp" "$HISTORY"
	fi
}

normalize_unit() {
	case "$1" in
	*.service) printf '%s' "$1" ;;
	*) printf '%s.service' "$1" ;;
	esac
}

dependents_of() {
	case "$1" in
	csd-agent.service) printf 'csd-broker.service csd-app.service' ;;
	csd-broker.service) printf 'csd-app.service' ;;
	*) printf '' ;;
	esac
}

failure_reason() {
	local res status
	res="$($SYSTEMCTL show -p Result --value "$1" 2>/dev/null || echo unknown)"
	status="$($SYSTEMCTL show -p ExecMainStatus --value "$1" 2>/dev/null || echo "?")"
	printf 'result=%s exit_status=%s' "${res:-unknown}" "${status:-?}"
}

restarts_of() { $SYSTEMCTL show -p NRestarts --value "$1" 2>/dev/null || echo 0; }

# stable UNITS...: all active now and still active, without restarts, STABLE_SECS later
stable() {
	local u before="" after=""
	for u in "$@"; do
		$SYSTEMCTL is-active --quiet "$u" || return 1
		before="$before $(restarts_of "$u")"
	done
	sleep "$STABLE_SECS"
	for u in "$@"; do
		$SYSTEMCTL is-active --quiet "$u" || return 1
		after="$after $(restarts_of "$u")"
	done
	[ "$before" = "$after" ]
}

# restart_units UNITS...: reset-failed + restart, then check stability
restart_units() {
	$SYSTEMCTL reset-failed "$@" >/dev/null 2>&1 || true
	if ! $SYSTEMCTL restart "$@"; then
		return 1
	fi
	stable "$@"
}

level_file() { printf '%s/level-%s' "$STATE_DIR" "$1"; }

# start_level UNIT: 1, or (remembered level + 1) if the last success was recent in this boot
start_level() {
	local f bid up lvl
	f="$(level_file "$1")"
	if [ ! -f "$f" ]; then
		printf '1'
		return 0
	fi
	read -r bid up lvl <"$f" || true
	if [ "${bid:-}" = "$(boot_id)" ] && [ $(($(uptime_secs) - ${up:-0})) -lt "$LEVEL_WINDOW" ]; then
		lvl=$((${lvl:-0} + 1))
		if [ "$lvl" -gt 4 ]; then lvl=4; fi
		printf '%s' "$lvl"
	else
		printf '1'
	fi
}

remember_level() { printf '%s %s %s\n' "$(boot_id)" "$(uptime_secs)" "$2" >"$(level_file "$1")"; }

recent_reboots() {
	local now n=0 ts rest
	now="$(now_epoch)"
	[ -f "$REBOOTS" ] || {
		printf '0'
		return 0
	}
	while read -r ts rest; do
		case "$ts" in '' | *[!0-9]*) continue ;; esac
		# entries newer than the window, or in the "future" (clock went backwards), are recent
		if [ "$ts" -gt $((now - REBOOT_WINDOW)) ]; then n=$((n + 1)); fi
	done <"$REBOOTS"
	printf '%s' "$n"
}

reboot_streak() {
	local s
	s="$(cat "$STREAK" 2>/dev/null || echo 0)"
	case "$s" in '' | *[!0-9]*) s=0 ;; esac
	# a full window of uptime without escalating to reboot resets the streak
	if [ "$(uptime_secs)" -ge "$REBOOT_WINDOW" ]; then s=0; fi
	printf '%s' "$s"
}

reboot_allowed() {
	[ ! -f "$RECOVERY_FLAG" ] || return 1
	[ "$(recent_reboots)" -lt "$REBOOT_MAX" ] && [ "$(reboot_streak)" -lt "$REBOOT_MAX" ]
}

mgmt_host() {
	local addr
	addr="$(grep -E 'service: *"?web' "$CONFIG" 2>/dev/null | head -n1 |
		sed -n 's/.*address: *"\{0,1\}\([^",}]*\)"\{0,1\}.*/\1/p')" || addr=""
	if [ -n "$addr" ]; then printf '%s' "${addr%:*}"; else printf '127.0.0.1'; fi
}

enter_recovery_mode() {
	local unit="$1" reason="$2" host
	host="$(mgmt_host)"
	printf '{"since":"%s","unit":"%s","reason":"%s"}\n' "$(now_iso)" "$(json_escape "$unit")" "$(json_escape "$reason")" >"$RECOVERY_FLAG"
	printf 'CSD_RECOVERY_MODE=1\nCSD_RECOVERY_LISTEN=%s:%s\n' "$host" "$RECOVERY_PORT" >"$RECOVERY_ENV"
	$SYSTEMCTL reset-failed "$RECOVERY_UNIT" >/dev/null 2>&1 || true
	$SYSTEMCTL restart "$RECOVERY_UNIT" || log "could not restart $RECOVERY_UNIT"
	history "$unit" 4 recovery_mode entered "recovery UI on $host:$RECOVERY_PORT; $reason"
}

do_reboot() {
	local unit="$1" reason="$2" s
	printf '%s %s %s %s\n' "$(now_epoch)" "$(uptime_secs)" "$(boot_id)" "$unit" >>"$REBOOTS"
	s="$(reboot_streak)"
	printf '%s\n' $((s + 1)) >"$STREAK"
	history "$unit" 4 reboot issued "$reason"
	sync || true
	$SYSTEMCTL reboot
}

# The installer writes "<pid> <boot_id>" while it restarts services (upgrade, rollback, health
# wait with auto-rollback). Only honoured while that process is alive in this boot.
maintenance_active() {
	local pid bid
	[ -f "$MAINT_FLAG" ] || return 1
	read -r pid bid <"$MAINT_FLAG" || true
	case "${pid:-}" in '' | *[!0-9]*) return 1 ;; esac
	[ "${bid:-}" = "$(boot_id)" ] || return 1
	kill -0 "$pid" 2>/dev/null
}

escalate() {
	local unit level reason deps
	unit="$(normalize_unit "$1")"
	if maintenance_active; then
		history "$unit" 0 escalation suppressed "installer running (pid $(cut -d' ' -f1 "$MAINT_FLAG"))"
		return 0
	fi
	case "$($SYSTEMCTL is-system-running 2>/dev/null || true)" in
	stopping)
		log "system is shutting down, ignoring failure of $unit"
		return 0
		;;
	esac
	reason="$(failure_reason "$unit")"
	level="$(start_level "$unit")"
	deps="$(dependents_of "$unit")"
	history "$unit" "$level" failure_detected start "$reason"

	if [ "$level" -le 1 ]; then
		if restart_units "$unit"; then
			remember_level "$unit" 1
			history "$unit" 1 restart_service ok "$reason"
			return 0
		fi
		history "$unit" 1 restart_service failed "$reason"
	fi
	if [ "$level" -le 2 ] && [ -n "$deps" ]; then
		# shellcheck disable=SC2086 # dependents are a space-separated list of unit names
		if restart_units "$unit" $deps; then
			remember_level "$unit" 2
			history "$unit" 2 restart_dependents ok "$deps"
			return 0
		fi
		history "$unit" 2 restart_dependents failed "$deps"
	fi
	if [ "$level" -le 3 ]; then
		# shellcheck disable=SC2086
		$SYSTEMCTL reset-failed $STACK_UNITS >/dev/null 2>&1 || true
		# shellcheck disable=SC2086
		if $SYSTEMCTL restart "$STACK_TARGET" && stable $STACK_UNITS; then
			remember_level "$unit" 3
			history "$unit" 3 restart_stack ok ""
			return 0
		fi
		history "$unit" 3 restart_stack failed ""
	fi
	if reboot_allowed; then
		remember_level "$unit" 4
		do_reboot "$unit" "$reason"
		return 0
	fi
	if [ -f "$RECOVERY_FLAG" ]; then
		history "$unit" 4 reboot suppressed "already in recovery mode"
		$SYSTEMCTL is-active --quiet "$RECOVERY_UNIT" || $SYSTEMCTL restart "$RECOVERY_UNIT" || true
		return 0
	fi
	history "$unit" 4 reboot suppressed "reboot limit reached: $(recent_reboots) recent, streak $(reboot_streak), max $REBOOT_MAX per ${REBOOT_WINDOW}s"
	enter_recovery_mode "$unit" "reboot limit reached after $reason"
}

clear_state() {
	rm -f "$RECOVERY_FLAG" "$RECOVERY_ENV" "$STREAK" "$STATE_DIR"/level-*
	history "-" 0 clear ok "recovery mode and counters cleared"
	$SYSTEMCTL restart "$RECOVERY_UNIT" || true
}

status() {
	printf 'recovery mode: %s\n' "$(if [ -f "$RECOVERY_FLAG" ]; then cat "$RECOVERY_FLAG"; else echo off; fi)"
	printf 'recent reboots: %s (max %s per %ss), streak: %s\n' "$(recent_reboots)" "$REBOOT_MAX" "$REBOOT_WINDOW" "$(reboot_streak)"
	if [ -f "$HISTORY" ]; then
		printf 'last events:\n'
		tail -n 10 "$HISTORY"
	fi
}

take_lock() {
	if command -v flock >/dev/null 2>&1; then
		mkdir -p "$(dirname "$LOCK_FILE")"
		exec 9>"$LOCK_FILE"
		flock -w 900 9 || {
			log "could not acquire $LOCK_FILE"
			exit 1
		}
	fi
}

main() {
	[ "$#" -eq 1 ] || {
		printf 'usage: %s <unit> | --clear | --status\n' "$0" >&2
		exit 2
	}
	mkdir -p "$STATE_DIR"
	case "$1" in
	--status) status ;;
	--clear)
		take_lock
		clear_state
		;;
	-*)
		printf 'unknown option %s\n' "$1" >&2
		exit 2
		;;
	*)
		take_lock
		escalate "$1"
		;;
	esac
}

if [ "${CSD_ESCALATE_LIB:-0}" != 1 ]; then
	main "$@"
fi
