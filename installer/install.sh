#!/usr/bin/env bash
# csd native installer for Raspberry Pi OS / Debian 12-13 / Ubuntu 22.04+.
#
# Idempotent: re-running with the same bundle changes nothing. See deploy/README.md for the full
# description of the layout, the upgrade/rollback model and the watchdog escalation.
#
# Usage: install.sh [--from DIR|TARBALL|URL] [options]      (install.sh --help for all options)
#
# This script must stay compatible with bash 3.2 (the test suite runs on macOS in --root staging
# mode): no associative arrays, no mapfile, no ${var,,}, guard empty arrays under `set -u`.
set -euo pipefail

INSTALLER_REV="1"
PROG="install.sh"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"

# ---------------------------------------------------------------------------------------------
# Fixed layout (docs/02-interfaces.md §1). All paths are host paths; p() prefixes --root.
# ---------------------------------------------------------------------------------------------
LIBDIR=/usr/lib/csd                 # /usr/lib/csd/<version>/, current -> <version>, previous -> <version>
SAFEDIR=/usr/lib/csd/recovery       # last known-good csd-recovery + csd-escalate.sh (survives bad upgrades)
BINLINK_DIR=/usr/local/bin
SBINLINK_DIR=/usr/local/sbin
CONF_DIR=/etc/csd
CONF_FILE=/etc/csd/csd.yaml
STATE_DIR=/var/lib/csd
SHELL_HOME=/var/lib/csd-shell
UNIT_DIR=/etc/systemd/system
WATCHDOG_CONF=/etc/systemd/system.conf.d/csd-watchdog.conf
MODULES_CONF=/etc/modules-load.d/csd.conf
LOG_PATH=/var/log/csd-install.log

BINARIES="csd-agent csd-broker csd-app csd-recovery csdctl"
UNITS="csd.target csd-agent.service csd-broker.service csd-app.service csd-recovery.service csd-escalate@.service"
ALL_SERVICES="csd-agent.service csd-broker.service csd-app.service csd-recovery.service"
PKI_COMPONENTS="agent broker app recovery csdctl"
TRUST_DIR=/etc/csd/trusted-keys       # update signing public keys (internal/bundle DefaultTrustDir)
CONFLICTING_UNITS="hostapd.service dnsmasq.service"
SVC_USER=csd
SHELL_USER=csd-shell
# Groups that would let a user touch serial/USB devices or become root. Neither csd (broker/app)
# nor csd-shell (local shell sessions) may be a member: only csd-agent owns device FDs.
FORBIDDEN_GROUPS="dialout plugdev tty uucp sudo adm wheel disk"
BACKUP_KEEP=5

# ---------------------------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------------------------
MODE=install
FROM=""
SHA256=""
NO_VERIFY=0
VERSION_LABEL=""
ARCH_OVERRIDE=""
MGMT_IFACE=""
MGMT_ADDRESS=""
MGMT_PORT=443
LISTEN_ANY=0
NTP_MODE=auto
SKIP_DEPS=0
NO_START=0
SD_NOTIFY_MODE=""        # "", off, on
REISSUE_CERTS=0
HEALTH_TIMEOUT=120
STABLE_SECS="${CSD_HEALTH_STABLE_SECS:-10}"
POLL_SECS="${CSD_HEALTH_POLL_SECS:-2}"
ROOT=""
DRY_RUN=0
PURGE=0
ASSUME_YES=0
FORCE=0
TRUST_KEYS=""            # newline-separated --trust-key files
WITH_PYTHON=1

# Runtime state
LOG_FILE=""
TTY_FD_OPEN=0 # 1 once fd 3 (unlogged stdout) is open
TMP_DIR=""
SRC_ROOT=""
SRC_BIN=""
BUNDLE_DIR=""
VERSION=""
ARCH=""
DIST_NAME=""
SRC_MANIFEST=""
INSTALLER_SRC=""         # installer copied into the version dir (the bundle's, not necessarily $0)
MAINT_FLAG=""
UNITS_CHANGED=0
FILE_CHANGED=0
HEALTH_OK=0
MV_T=0

usage() {
	cat <<'EOF'
csd native installer

Usage:
  install.sh [--from DIR|TARBALL|URL] [options]   install, or re-apply (idempotent)
  install.sh --upgrade --from ...                  upgrade with pre-upgrade backup + auto-rollback
  install.sh --rollback                            switch back to the previous version
  install.sh --uninstall [--purge --yes]           remove (keeps /etc/csd and /var/lib/csd unless --purge)

Source:
  --from PATH|URL        dist directory (e.g. dist/linux-arm64), release tarball, or http(s) URL of one.
                         Default: the bundle this script was extracted from.
  --sha256 HEX           expected SHA-256 of the tarball (otherwise a sibling SHA256SUMS is used)
  --no-verify            skip tarball checksum verification (not recommended)
  --version-label V      version name (default: VERSION file, else csdctl --version, else dev-<hash>)
  --arch ARCH            override detected architecture (arm64|armv7|amd64)

Configuration (only used when /etc/csd/csd.yaml does not exist yet):
  --mgmt-iface IFACE     bind the Web UI/API/MCP to the address of IFACE
  --mgmt-address IP:PORT bind to this address (IPv6: [addr]:port)
  --mgmt-port PORT       port used with --mgmt-iface / default route / --listen-any (default 443)
  --listen-any           bind the Web UI/API/MCP to ALL interfaces: one dual-stack "[::]:PORT" listener
                         with allow_any: true, so the GUI answers on whatever address/interface the host
                         has (Wi-Fi roaming, DHCP changes). v1 has NO login: anyone who can reach the
                         host gets full access. Alias: --mgmt-any. Excludes --mgmt-iface/--mgmt-address.
                         Default: the IPv4 address of the interface carrying the default route.
                         0.0.0.0 is never chosen automatically.

System:
  --ntp auto|chrony|keep auto: install chrony unless another NTP server daemon is present (default)
                         chrony: always install chrony; keep: never install chrony
  --skip-deps            do not install apt packages (offline installs); missing tools are reported
  --no-start             install but do not enable/start services
  --no-sd-notify         install drop-ins making units Type=exec without WatchdogSec (for binaries
                         that do not implement sd_notify yet); --sd-notify removes them
  --reissue-certs        re-issue component certificates even if present
  --health-timeout SECS  how long to wait for services to become healthy (default 120)
  --with-python | --no-python
                         install python3 for scripts and workflows (default: --with-python)

Update signing keys (/etc/csd/trusted-keys, root:root 0755, keys 0644):
  --trust-key FILE       trust this minisign public key (.pub) for signed update bundles; repeatable.
                         Without it, the bundle's deploy/keys/*.pub are installed when no key is
                         trusted yet. Later key changes go through signed rotation only.

Modes / safety:
  --dry-run              print every action, change nothing
  --root DIR             install into a staging root (testing); skips apt, users, chown, systemctl
  --upgrade | --rollback | --uninstall | --purge
  --yes                  assume yes for destructive prompts (--purge)
  --force                continue despite failed preflight checks
  -h, --help             this help
EOF
}

# ---------------------------------------------------------------------------------------------
# Logging and action wrappers
# ---------------------------------------------------------------------------------------------
ts() { date '+%Y-%m-%dT%H:%M:%S%z'; }
log() { printf '%s %s\n' "$(ts)" "$*" >&2; }
info() { log "INFO  $*"; }
warn() { log "WARN  $*"; }
die() {
	log "ERROR $*"
	exit 1
}

q() {
	local out="" a
	for a in "$@"; do out="$out $(printf '%q' "$a")"; done
	printf '%s' "${out# }"
}

# p PATH -> PATH inside the staging root (identity when --root is not used)
p() { printf '%s%s' "$ROOT" "$1"; }

# staging: --root given. Paths go below ROOT and host-system commands are skipped. The test suite sets
# CSD_TEST_SYSTEM=1 to keep paths below ROOT but run "system" commands (fakes on PATH) for real.
staging() { [ -n "$ROOT" ] && [ "${CSD_TEST_SYSTEM:-0}" != 1 ]; }

# run: filesystem/local action. Printed under --dry-run, executed otherwise (also when staging).
run() {
	if [ "$DRY_RUN" = 1 ]; then
		log "[dry-run] $(q "$@")"
		return 0
	fi
	log "+ $(q "$@")"
	"$@"
}

# sysrun: host-system action (apt, useradd, systemctl, modprobe...). Skipped when staging.
sysrun() {
	if [ "$DRY_RUN" = 1 ]; then
		log "[dry-run] $(q "$@")"
		return 0
	fi
	if staging; then
		log "[staging] skip: $(q "$@")"
		return 0
	fi
	log "+ $(q "$@")"
	"$@"
}

# own [-R] USER:GROUP PATH... (chown; skipped when staging since the users do not exist there)
own() {
	local rec=""
	if [ "$1" = -R ]; then
		rec="-R"
		shift
	fi
	local spec="$1"
	shift
	if staging; then
		if [ "$DRY_RUN" = 1 ]; then log "[dry-run] chown $rec $spec $*"; fi
		return 0
	fi
	if [ -n "$rec" ]; then
		run chown -R "$spec" "$@"
	else
		run chown "$spec" "$@"
	fi
}

sha256_file() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

sha256_stdin() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum | awk '{print $1}'
	else
		shasum -a 256 | awk '{print $1}'
	fi
}

# ensure_dir PATH MODE OWNER:GROUP  (PATH is a host path)
ensure_dir() {
	local d
	d="$(p "$1")"
	if [ ! -d "$d" ]; then
		run mkdir -p "$d"
	fi
	run chmod "$2" "$d"
	own "$3" "$d"
}

# install_file SRC DST(host path) MODE OWNER:GROUP  -> sets FILE_CHANGED=1 when DST changed
install_file() {
	local src="$1" dst
	dst="$(p "$2")"
	FILE_CHANGED=0
	if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
		return 0
	fi
	FILE_CHANGED=1
	run mkdir -p "$(dirname "$dst")"
	run cp "$src" "$dst.tmp.$$"
	run chmod "$3" "$dst.tmp.$$"
	own "$4" "$dst.tmp.$$"
	run mv -f "$dst.tmp.$$" "$dst"
}

# write_content DST(host path) MODE OWNER:GROUP CONTENT -> sets FILE_CHANGED
write_content() {
	local dst content="$4"
	dst="$(p "$1")"
	FILE_CHANGED=0
	if [ -f "$dst" ] && printf '%s\n' "$content" | cmp -s - "$dst"; then
		return 0
	fi
	FILE_CHANGED=1
	if [ "$DRY_RUN" = 1 ]; then
		log "[dry-run] write $dst (mode $2, owner $3):"
		printf '%s\n' "$content" | sed 's/^/    | /' >&2
		return 0
	fi
	run mkdir -p "$(dirname "$dst")"
	log "+ write $dst"
	printf '%s\n' "$content" >"$dst.tmp.$$"
	run chmod "$2" "$dst.tmp.$$"
	own "$3" "$dst.tmp.$$"
	run mv -f "$dst.tmp.$$" "$dst"
}

remove_path() {
	local d
	d="$(p "$1")"
	if [ -e "$d" ] || [ -L "$d" ]; then
		run rm -rf "$d"
	fi
}

link_target() {
	local l
	l="$(p "$1")"
	if [ -L "$l" ]; then readlink "$l"; else printf ''; fi
}

# set_link TARGET LINK(host path): atomic where GNU mv -T is available
set_link() {
	local target="$1" link
	link="$(p "$2")"
	if [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ]; then
		return 0
	fi
	run mkdir -p "$(dirname "$link")"
	run ln -sfn "$target" "$link.tmp.$$"
	if [ "$MV_T" = 1 ]; then
		run mv -T -f "$link.tmp.$$" "$link"
	else
		run rm -f "$link"
		run mv -f "$link.tmp.$$" "$link"
	fi
}

cleanup() {
	if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
		rm -rf "$TMP_DIR"
	fi
	if [ -n "$MAINT_FLAG" ]; then
		rm -f "$MAINT_FLAG"
	fi
}

# Maintenance flag: while the installer stops/restarts services, csd-escalate.sh must not escalate
# (it would reboot the host before the installer's own health check and auto-rollback run).
# Contents "<pid> <boot_id>"; escalation treats it as active only while that pid is alive in the
# same boot, so a crashed installer cannot suppress escalation permanently. Lives under
# /var/lib/csd because csd-recovery (ProtectSystem=strict) may run the installer for rollbacks.
set_maintenance() {
	local dir bid
	if [ "$DRY_RUN" = 1 ]; then return 0; fi
	dir="$(p "$STATE_DIR")/watchdog"
	mkdir -p "$dir"
	bid="$(tr -d '\n' <"${CSD_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}" 2>/dev/null || echo unknown)"
	MAINT_FLAG="$dir/maintenance"
	printf '%s %s\n' "$$" "$bid" >"$MAINT_FLAG"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------------------------
need_arg() { [ "$#" -ge 2 ] && [ -n "$2" ] || die "option $1 needs a value"; }

parse_args() {
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--from) need_arg "$@"; FROM="$2"; shift ;;
		--sha256) need_arg "$@"; SHA256="$2"; shift ;;
		--no-verify) NO_VERIFY=1 ;;
		--version-label) need_arg "$@"; VERSION_LABEL="$2"; shift ;;
		--arch) need_arg "$@"; ARCH_OVERRIDE="$2"; shift ;;
		--mgmt-iface) need_arg "$@"; MGMT_IFACE="$2"; shift ;;
		--mgmt-address) need_arg "$@"; MGMT_ADDRESS="$2"; shift ;;
		--mgmt-port) need_arg "$@"; MGMT_PORT="$2"; shift ;;
		--listen-any | --mgmt-any) LISTEN_ANY=1 ;;
		--ntp) need_arg "$@"; NTP_MODE="$2"; shift ;;
		--skip-deps) SKIP_DEPS=1 ;;
		--no-start) NO_START=1 ;;
		--no-sd-notify) SD_NOTIFY_MODE=off ;;
		--sd-notify) SD_NOTIFY_MODE=on ;;
		--reissue-certs) REISSUE_CERTS=1 ;;
		--trust-key)
			need_arg "$@"
			TRUST_KEYS="$TRUST_KEYS$2
"
			shift
			;;
		--with-python) WITH_PYTHON=1 ;;
		--no-python) WITH_PYTHON=0 ;;
		--health-timeout) need_arg "$@"; HEALTH_TIMEOUT="$2"; shift ;;
		--root) need_arg "$@"; ROOT="$2"; shift ;;
		--dry-run) DRY_RUN=1 ;;
		--upgrade) MODE=upgrade ;;
		--rollback) MODE=rollback ;;
		--uninstall) MODE=uninstall ;;
		--purge) PURGE=1 ;;
		--yes | -y) ASSUME_YES=1 ;;
		--force) FORCE=1 ;;
		-h | --help) usage; exit 0 ;;
		*) usage >&2; die "unknown option: $1" ;;
		esac
		shift
	done

	case "$NTP_MODE" in auto | chrony | keep) ;; *) die "--ntp must be auto, chrony or keep" ;; esac
	case "$MGMT_PORT" in '' | *[!0-9]*) die "--mgmt-port must be a number" ;; esac
	case "$HEALTH_TIMEOUT" in '' | *[!0-9]*) die "--health-timeout must be a number of seconds" ;; esac
	if [ "$PURGE" = 1 ] && [ "$MODE" != uninstall ]; then
		die "--purge is only valid with --uninstall"
	fi
	if [ -n "$MGMT_IFACE" ] && [ -n "$MGMT_ADDRESS" ]; then
		die "use either --mgmt-iface or --mgmt-address, not both"
	fi
	if [ "$LISTEN_ANY" = 1 ] && { [ -n "$MGMT_IFACE" ] || [ -n "$MGMT_ADDRESS" ]; }; then
		die "--listen-any cannot be combined with --mgmt-iface or --mgmt-address"
	fi
	if [ -n "$MGMT_ADDRESS" ]; then
		validate_hostport "$MGMT_ADDRESS" || die "--mgmt-address must be IPv4:PORT or [IPv6]:PORT, got '$MGMT_ADDRESS'"
	fi
	if [ -n "$ROOT" ]; then
		case "$ROOT" in
		/) die "--root / is not a staging root; omit --root for a real install" ;;
		/*) ;;
		*) ROOT="$(pwd)/$ROOT" ;;
		esac
		ROOT="${ROOT%/}"
	fi
}

validate_hostport() {
	local re4='^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$'
	local re6='^\[[0-9A-Fa-f:.]+\]:[0-9]{1,5}$'
	[[ "$1" =~ $re4 ]] || [[ "$1" =~ $re6 ]]
}

# ---------------------------------------------------------------------------------------------
# Privileges and logging setup
# ---------------------------------------------------------------------------------------------
require_root() {
	if [ "$DRY_RUN" = 1 ] || [ -n "$ROOT" ]; then
		return 0
	fi
	if [ "$(id -u)" -eq 0 ]; then
		return 0
	fi
	if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
		log "re-executing with sudo -n"
		exec sudo -n bash "$SCRIPT_PATH" "$@"
	fi
	cat >&2 <<EOF
$PROG: this installer must run as root.

  Run it with:   sudo bash $SCRIPT_PATH $(q "$@")

For non-interactive use (e.g. scripts/deploy-remote.sh) the invoking user needs passwordless sudo,
for example in /etc/sudoers.d/csd-deploy (edit with: sudo visudo -f /etc/sudoers.d/csd-deploy):

  <user> ALL=(root) NOPASSWD: ALL

Use --dry-run to preview the actions without root, or --root DIR to stage into a directory.
EOF
	exit 1
}

setup_logging() {
	if [ "$DRY_RUN" = 1 ]; then
		return 0
	fi
	LOG_FILE="$(p "$LOG_PATH")"
	mkdir -p "$(dirname "$LOG_FILE")"
	touch "$LOG_FILE"
	chmod 0640 "$LOG_FILE"
	# fd 3 = the operator's real stdout, bypassing the log: secrets (the generated admin password)
	# are printed there only and never reach $LOG_FILE.
	exec 3>&1
	TTY_FD_OPEN=1
	exec > >(tee -a "$LOG_FILE") 2>&1
	log "==== csd installer rev $INSTALLER_REV: mode=$MODE root=${ROOT:-/} args: $ORIG_ARGS"
}

detect_tools() {
	if mv --version 2>/dev/null | grep -q GNU; then MV_T=1; fi
	TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/csd-install.XXXXXX")"
}

# ---------------------------------------------------------------------------------------------
# Architecture and source bundle
# ---------------------------------------------------------------------------------------------
detect_arch() {
	local a=""
	if [ -n "$ARCH_OVERRIDE" ]; then
		a="$ARCH_OVERRIDE"
	elif command -v dpkg >/dev/null 2>&1; then
		# userland architecture (a 32-bit Pi OS on a 64-bit kernel must get armhf binaries)
		a="$(dpkg --print-architecture)"
	else
		a="$(uname -m)"
	fi
	case "$a" in
	arm64 | aarch64) ARCH=arm64 ;;
	armhf | armv7 | armv7l) ARCH=armv7 ;;
	amd64 | x86_64) ARCH=amd64 ;;
	*) die "unsupported architecture '$a' (supported: arm64, armhf/armv7, amd64)" ;;
	esac
	if [ "$ARCH" = armv7 ] && ! staging && [ "$(uname -m)" = armv6l ]; then
		die "ARMv6 CPU detected (Pi Zero/1): not supported, the armv7 build will not run"
	fi
	DIST_NAME="linux-$ARCH"
	info "architecture: $ARCH (dist $DIST_NAME)"
}

is_url() { case "$1" in http://* | https://*) return 0 ;; *) return 1 ;; esac; }

fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 3 -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		die "neither curl nor wget is available to download $1"
	fi
}

verify_tarball() {
	local tarball="$1" sums="$2" name want got
	name="$(basename "$tarball")"
	if [ "$NO_VERIFY" = 1 ]; then
		warn "checksum verification disabled (--no-verify)"
		return 0
	fi
	want="$SHA256"
	if [ -z "$want" ] && [ -n "$sums" ] && [ -f "$sums" ]; then
		want="$(awk -v n="$name" '{f=$2; sub(/^\*/, "", f)} f==n {print $1}' "$sums" | head -n1)"
	fi
	if [ -z "$want" ]; then
		die "no checksum for $name: pass --sha256 HEX, provide SHA256SUMS next to it, or --no-verify"
	fi
	got="$(sha256_file "$tarball")"
	[ "$got" = "$want" ] || die "checksum mismatch for $name: expected $want, got $got"
	info "checksum OK for $name"
	# Signature verification of offline bundles is a later milestone (§78).
}

extract_tarball() {
	local tarball="$1" dest="$TMP_DIR/extract" top
	mkdir -p "$dest"
	tar -xzf "$tarball" -C "$dest"
	top="$(find "$dest" -mindepth 1 -maxdepth 1 -type d | head -n1)"
	if [ -n "$top" ] && [ "$(find "$dest" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')" = 1 ]; then
		printf '%s' "$top"
	else
		printf '%s' "$dest"
	fi
}

resolve_source() {
	local src="$FROM" tarball=""
	if [ -z "$src" ]; then
		# Running from an extracted release bundle: <bundle>/installer/install.sh
		if [ -x "$SCRIPT_DIR/../bin/csd-agent" ] || [ -f "$SCRIPT_DIR/../bin/csd-agent" ]; then
			src="$(cd "$SCRIPT_DIR/.." && pwd)"
		else
			die "no source given: use --from dist/$DIST_NAME, a release tarball, or a URL"
		fi
	fi

	if is_url "$src"; then
		tarball="$TMP_DIR/$(basename "${src%%\?*}")"
		info "downloading $src"
		if [ "$DRY_RUN" = 1 ]; then
			log "[dry-run] would download $src and verify its checksum"
		fi
		fetch "$src" "$tarball"
		if [ -z "$SHA256" ] && [ "$NO_VERIFY" = 0 ]; then
			fetch "$(dirname "$src")/SHA256SUMS" "$TMP_DIR/SHA256SUMS" ||
				die "could not download SHA256SUMS next to $src (use --sha256 or --no-verify)"
		fi
		verify_tarball "$tarball" "$TMP_DIR/SHA256SUMS"
		src="$(extract_tarball "$tarball")"
	elif [ -f "$src" ]; then
		tarball="$src"
		verify_tarball "$tarball" "$(dirname "$tarball")/SHA256SUMS"
		src="$(extract_tarball "$tarball")"
	elif [ ! -d "$src" ]; then
		die "--from: '$src' is not a directory, tarball or URL"
	fi
	src="$(cd "$src" && pwd)"
	SRC_ROOT="$src"

	if [ -f "$src/csd-agent" ]; then
		SRC_BIN="$src"
	elif [ -f "$src/bin/csd-agent" ]; then
		SRC_BIN="$src/bin"
	else
		die "no csd binaries in $src (expected csd-agent or bin/csd-agent)"
	fi
	local b
	for b in $BINARIES; do
		[ -f "$SRC_BIN/$b" ] || die "missing binary $SRC_BIN/$b"
	done

	# deploy/ and scripts/ come from the bundle (release tarball) or from the repository checkout
	if [ -d "$src/deploy/systemd" ]; then
		BUNDLE_DIR="$src"
	elif [ -d "$SCRIPT_DIR/../deploy/systemd" ]; then
		BUNDLE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
	else
		die "cannot find deploy/systemd next to the source or the installer"
	fi
	[ -f "$BUNDLE_DIR/scripts/csd-escalate.sh" ] || die "missing $BUNDLE_DIR/scripts/csd-escalate.sh"
	# `csd-install --upgrade --from <new bundle>` runs the OLD installer; ship the bundle's own.
	if [ -f "$BUNDLE_DIR/installer/install.sh" ]; then
		INSTALLER_SRC="$BUNDLE_DIR/installer/install.sh"
	else
		INSTALLER_SRC="$SCRIPT_PATH"
	fi
	local u
	for u in $UNITS; do
		[ -f "$BUNDLE_DIR/deploy/systemd/$u" ] || die "missing unit $BUNDLE_DIR/deploy/systemd/$u"
	done

	# Architecture sanity: ARCH file (release bundles) or the dist directory name.
	local src_arch=""
	if [ -f "$src/ARCH" ]; then
		src_arch="$(tr -d ' \n' <"$src/ARCH")"
	else
		case "$(basename "$src")" in linux-arm64 | linux-armv7 | linux-amd64) src_arch="$(basename "$src")" ;; esac
	fi
	src_arch="${src_arch#linux-}"
	if [ -n "$src_arch" ] && [ "$src_arch" != "$ARCH" ]; then
		if [ "$FORCE" = 1 ]; then
			warn "bundle is for $src_arch but this host is $ARCH (--force)"
		else
			die "bundle is for $src_arch but this host is $ARCH (use --from dist/$DIST_NAME)"
		fi
	fi
	if ! staging; then
		local rc=0
		"$SRC_BIN/csdctl" --version >/dev/null 2>&1 || rc=$?
		if [ "$rc" = 126 ]; then
			die "$SRC_BIN/csdctl cannot be executed on this host (wrong architecture?)"
		fi
	fi
	info "source: $SRC_ROOT (binaries $SRC_BIN, bundle $BUNDLE_DIR)"
}

# Manifest of everything that goes into /usr/lib/csd/<version>/ (binaries, units, scripts).
compute_manifest() {
	local b u
	{
		for b in $BINARIES; do printf '%s  bin/%s\n' "$(sha256_file "$SRC_BIN/$b")" "$b"; done
		for u in $UNITS; do printf '%s  systemd/%s\n' "$(sha256_file "$BUNDLE_DIR/deploy/systemd/$u")" "$u"; done
		printf '%s  libexec/csd-escalate.sh\n' "$(sha256_file "$BUNDLE_DIR/scripts/csd-escalate.sh")"
		printf '%s  libexec/install.sh\n' "$(sha256_file "$INSTALLER_SRC")"
	}
}

sanitize_version() {
	local v
	v="$(printf '%s' "$1" | tr -c 'A-Za-z0-9._+-' '_')"
	printf '%s' "${v:0:64}"
}

determine_version() {
	SRC_MANIFEST="$(compute_manifest)"
	local hash8 v=""
	hash8="$(printf '%s\n' "$SRC_MANIFEST" | sha256_stdin | cut -c1-8)"
	if [ -n "$VERSION_LABEL" ]; then
		v="$VERSION_LABEL"
	elif [ -f "$SRC_ROOT/VERSION" ]; then
		v="$(head -n1 "$SRC_ROOT/VERSION" | tr -d ' \r\n')"
	elif ! staging; then
		v="$("$SRC_BIN/csdctl" --version 2>/dev/null | head -n1 | awk '{print $NF}')" || v=""
		case "$v" in [0-9v]*) ;; *) v="" ;; esac
	fi
	[ -n "$v" ] || v="dev-$hash8"
	v="$(sanitize_version "$v")"
	case "$v" in current | previous | recovery | .* | '') v="dev-$hash8" ;; esac

	# Same label but different content (e.g. repeated dev deploys): suffix with the content hash.
	local vdir
	vdir="$(p "$LIBDIR")/$v"
	if [ -f "$vdir/MANIFEST" ] && [ "$(cat "$vdir/MANIFEST")" != "$SRC_MANIFEST" ]; then
		v="$v+$hash8"
		vdir="$(p "$LIBDIR")/$v"
		if [ -f "$vdir/MANIFEST" ] && [ "$(cat "$vdir/MANIFEST")" != "$SRC_MANIFEST" ]; then
			die "$vdir exists with different content; remove it or pass --version-label"
		fi
	fi
	VERSION="$v"
	info "version: $VERSION"
}

# ---------------------------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------------------------
PREFLIGHT_FAIL=0
pf_fail() {
	if [ "$FORCE" = 1 ]; then
		warn "preflight: $* (continuing: --force)"
	else
		log "ERROR preflight: $*"
		PREFLIGHT_FAIL=1
	fi
}

preflight() {
	local osr id ver like major
	osr="$(p /etc/os-release)"
	if [ -f "$osr" ]; then
		# shellcheck disable=SC1090
		id="$(. "$osr" && printf '%s' "${ID:-}")"
		# shellcheck disable=SC1090
		ver="$(. "$osr" && printf '%s' "${VERSION_ID:-}")"
		# shellcheck disable=SC1090
		like="$(. "$osr" && printf '%s' "${ID_LIKE:-}")"
		major="${ver%%.*}"
		case "$id" in
		debian | raspbian)
			if [ -z "$major" ]; then
				warn "preflight: $id without VERSION_ID (testing/sid?): not a supported release"
			elif [ "$major" -lt 12 ]; then
				pf_fail "$id $ver is too old (need Debian 12 or 13)"
			else
				info "preflight: OS $id $ver"
			fi
			;;
		ubuntu)
			if [ -z "$major" ] || [ "$major" -lt 22 ]; then
				pf_fail "Ubuntu $ver is too old (need 22.04 or newer)"
			else
				info "preflight: OS ubuntu $ver"
			fi
			;;
		*)
			case " $like " in
			*" debian "* | *" ubuntu "*) warn "preflight: $id $ver is Debian-like but untested" ;;
			*) pf_fail "unsupported OS '$id' (need Raspberry Pi OS, Debian 12/13 or Ubuntu 22.04+)" ;;
			esac
			;;
		esac
	elif staging; then
		info "preflight: no /etc/os-release in staging root, skipping OS check"
	else
		pf_fail "/etc/os-release not found"
	fi

	if ! staging; then
		[ -d "$(p /run/systemd/system)" ] || pf_fail "systemd is not the running init system"
		command -v apt-get >/dev/null 2>&1 || [ "$SKIP_DEPS" = 1 ] || pf_fail "apt-get not found (use --skip-deps)"
	fi

	# Disk space
	local avail_usr avail_var base
	base="$(p /)"
	if [ -d "$(p /usr)" ]; then base="$(p /usr)"; fi
	avail_usr="$(df -Pk "$base" 2>/dev/null | awk 'NR==2 {print $4}')" || avail_usr=""
	base="$(p /)"
	if [ -d "$(p /var)" ]; then base="$(p /var)"; fi
	avail_var="$(df -Pk "$base" 2>/dev/null | awk 'NR==2 {print $4}')" || avail_var=""
	if [ -n "$avail_usr" ] && [ "$avail_usr" -lt 204800 ]; then
		pf_fail "less than 200 MB free for /usr/lib/csd ($((avail_usr / 1024)) MB)"
	fi
	if [ -n "$avail_var" ] && [ "$avail_var" -lt 1048576 ]; then
		warn "preflight: less than 1 GB free under /var ($((avail_var / 1024)) MB): session logs and PCAP need space"
	fi

	# RAM
	if [ -r "$(p /proc/meminfo)" ] && ! staging; then
		local mem_kb
		mem_kb="$(awk '/^MemTotal:/ {print $2}' "$(p /proc/meminfo)")"
		if [ "$mem_kb" -lt 450000 ]; then
			pf_fail "only $((mem_kb / 1024)) MB RAM (need at least ~512 MB)"
		elif [ "$mem_kb" -lt 1200000 ]; then
			warn "preflight: $((mem_kb / 1024)) MB RAM (Raspberry Pi 3 class): csd is tuned for this, but avoid running a desktop or other heavy services alongside it"
		fi
		if [ -r "$(p /proc/device-tree/model)" ] && tr -d '\0' <"$(p /proc/device-tree/model)" | grep -q 'Raspberry Pi 3'; then
			warn "preflight: Raspberry Pi 3 detected: memory limits are tight (broker 120M, app 200M); use a good 2.5A PSU (undervoltage corrupts SD cards)"
		fi
		if [ -r "$(p /sys/fs/cgroup/cgroup.controllers)" ] && ! grep -qw memory "$(p /sys/fs/cgroup/cgroup.controllers)"; then
			warn "preflight: cgroup memory controller disabled: MemoryMax= limits will not apply (Pi: add 'cgroup_enable=memory' to cmdline.txt)"
		fi
	fi

	if [ "$PREFLIGHT_FAIL" = 1 ]; then
		die "preflight failed (use --force to override)"
	fi
}

# ---------------------------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------------------------
pkg_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
pkg_available() { apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/ {print $2}' | grep -qv '(none)'; }

ntp_wanted_chrony() {
	case "$NTP_MODE" in
	chrony) return 0 ;;
	keep) return 1 ;;
	esac
	# auto: keep an existing non-timesyncd NTP daemon; otherwise use chrony (it replaces
	# systemd-timesyncd and is needed to serve NTP on service interfaces, §53).
	local alt
	for alt in ntp ntpsec openntpd; do
		if pkg_installed "$alt"; then
			warn "deps: $alt is installed, not installing chrony (NTP serving features need chrony; use --ntp chrony)"
			return 1
		fi
	done
	return 0
}

# has_rtc: a real-time clock is present (/sys/class/rtc/rtc*). The Raspberry Pi 3 has none.
has_rtc() {
	local r
	for r in "$(p /sys/class/rtc)"/rtc*; do
		if [ -e "$r" ]; then return 0; fi
	done
	return 1
}

install_deps() {
	if staging; then
		info "deps: skipped in staging mode"
		return 0
	fi
	# hostapd: Wi-Fi AP. dnsmasq-base: binary only (no dnsmasq.service). iw: Wi-Fi control.
	# tcpdump: PCAP. nftables: NAT/firewall in table inet csd. openssh-client: ssh-keygen/known_hosts
	# tooling. ca-certificates: ACME/webhooks. iproute2: ip. util-linux: flock (watchdog escalation).
	# traceroute: agent network/tools/traceroute. python3: scripts/workflows (--no-python skips it).
	# fake-hwclock: restores the last shutdown time at boot on hosts without an RTC (ADR-017).
	# "soft" packages were added after the first releases: an offline upgrade (e.g. a signed bundle
	# activated by the agent) must not fail because they are missing, so their install only warns.
	local want="tcpdump dnsmasq-base hostapd nftables iw iproute2 util-linux ca-certificates openssh-client"
	local optional="uhubctl rfkill"
	local soft="traceroute"
	if ntp_wanted_chrony; then want="$want chrony"; fi
	if [ "$WITH_PYTHON" = 1 ]; then soft="$soft python3"; fi
	if ! has_rtc; then soft="$soft fake-hwclock"; fi

	local missing="" missing_soft="" pkg
	for pkg in $want; do pkg_installed "$pkg" || missing="$missing $pkg"; done
	for pkg in $soft; do pkg_installed "$pkg" || missing_soft="$missing_soft $pkg"; done
	if [ "$SKIP_DEPS" = 1 ]; then
		if [ -n "$missing$missing_soft" ]; then
			warn "deps: --skip-deps given; missing packages:$missing$missing_soft (features using them will be unavailable)"
		fi
		return 0
	fi
	if [ -n "$missing$missing_soft" ] || [ "$DRY_RUN" = 1 ]; then
		sysrun env DEBIAN_FRONTEND=noninteractive apt-get -q update ||
			warn "deps: apt-get update failed (offline?), trying with cached package lists"
	fi
	for pkg in $optional; do
		if ! pkg_installed "$pkg"; then
			if pkg_available "$pkg"; then
				missing="$missing $pkg"
			else
				info "deps: optional package $pkg not available, skipping"
			fi
		fi
	done
	if [ -z "$missing$missing_soft" ]; then
		info "deps: all packages present"
		return 0
	fi
	if [ -n "$missing" ]; then
		# shellcheck disable=SC2086
		sysrun env DEBIAN_FRONTEND=noninteractive apt-get -q install -y --no-install-recommends $missing ||
			die "deps: apt-get install failed for:$missing (offline? install them manually or use --skip-deps)"
	fi
	if [ -n "$missing_soft" ]; then
		# shellcheck disable=SC2086
		sysrun env DEBIAN_FRONTEND=noninteractive apt-get -q install -y --no-install-recommends $missing_soft ||
			warn "deps: could not install$missing_soft (offline?); traceroute, scripts or the clock bootstrap stay unavailable until installed"
	fi
}

# The agent runs its own hostapd/dnsmasq instances; the distro units would fight over the radio,
# port 53 and DHCP. Masking also covers packages installed later.
mask_conflicting_units() {
	local u state record
	record="$(p "$STATE_DIR")/installer/masked-units"
	for u in $CONFLICTING_UNITS; do
		state="$(systemctl is-enabled "$u" 2>/dev/null || true)"
		if [ "$state" = masked ]; then
			continue
		fi
		if systemctl is-active --quiet "$u" 2>/dev/null; then
			warn "$u is running and will be stopped and masked: csd-agent runs its own instances"
		fi
		sysrun systemctl disable --now "$u" 2>/dev/null || true
		sysrun systemctl mask "$u"
		if [ "$DRY_RUN" = 0 ] && ! staging; then
			grep -qx "$u" "$record" 2>/dev/null || printf '%s\n' "$u" >>"$record"
		fi
	done
}

# ---------------------------------------------------------------------------------------------
# Users, groups, directories
# ---------------------------------------------------------------------------------------------
strip_groups() {
	local user="$1" g
	for g in $FORBIDDEN_GROUPS; do
		if id -nG "$user" 2>/dev/null | tr ' ' '\n' | grep -qx "$g"; then
			warn "removing $user from group $g"
			sysrun gpasswd -d "$user" "$g"
		fi
	done
}

ensure_users() {
	if staging; then
		info "users: skipped in staging mode ($SVC_USER, $SHELL_USER)"
		return 0
	fi
	if ! getent group "$SVC_USER" >/dev/null; then
		sysrun groupadd --system "$SVC_USER"
	fi
	if ! getent passwd "$SVC_USER" >/dev/null; then
		sysrun useradd --system --gid "$SVC_USER" --home-dir "$STATE_DIR" --no-create-home \
			--shell /usr/sbin/nologin --comment "csd console server services" "$SVC_USER"
	fi
	if ! getent passwd "$SHELL_USER" >/dev/null; then
		# Normal login shell for local shell sessions spawned by csd-agent. Password locked, no sudo,
		# home outside /home (csd-agent runs with ProtectHome=read-only).
		sysrun useradd --system --user-group --home-dir "$SHELL_HOME" --create-home \
			--shell /bin/bash --comment "csd local shell sessions" "$SHELL_USER"
	fi
	strip_groups "$SVC_USER"
	strip_groups "$SHELL_USER"
}

ensure_dirs() {
	ensure_dir "$CONF_DIR" 0750 "root:$SVC_USER"
	# Update signing keys: root-owned, world-readable (the app verifies bundles as csd).
	ensure_dir "$TRUST_DIR" 0755 "root:root"
	# State root is root-owned so csd cannot replace the root-trusted pki/ tree.
	ensure_dir "$STATE_DIR" 0750 "root:$SVC_USER"
	ensure_dir "$STATE_DIR/db" 0750 "$SVC_USER:$SVC_USER"
	ensure_dir "$STATE_DIR/logs" 0750 "$SVC_USER:$SVC_USER"
	ensure_dir "$STATE_DIR/files" 0750 "$SVC_USER:$SVC_USER"
	local sub
	for sub in firmware configs pcap exports scripts bundles misc; do
		ensure_dir "$STATE_DIR/files/$sub" 0750 "$SVC_USER:$SVC_USER"
	done
	ensure_dir "$STATE_DIR/vault" 0700 "$SVC_USER:$SVC_USER"
	# update service (internal/app/update), vendor profile releases, ACME account/certs
	ensure_dir "$STATE_DIR/updates" 0750 "$SVC_USER:$SVC_USER"
	ensure_dir "$STATE_DIR/vendor-profiles" 0750 "$SVC_USER:$SVC_USER"
	ensure_dir "$STATE_DIR/acme" 0700 "$SVC_USER:$SVC_USER"
	# csd-app owned state (wiring.go sub(...) paths)
	for sub in app app/tls app/backups run run/scripts run/tmp transfer configmgmt plugins ssh; do
		ensure_dir "$STATE_DIR/$sub" 0750 "$SVC_USER:$SVC_USER"
	done
	ensure_dir "$STATE_DIR/pki" 0750 "root:$SVC_USER"
	ensure_dir "$STATE_DIR/pki/ca" 0700 "root:root"
	ensure_dir "$STATE_DIR/pki/agent" 0700 "root:root"
	ensure_dir "$STATE_DIR/pki/broker" 0700 "$SVC_USER:$SVC_USER"
	ensure_dir "$STATE_DIR/pki/app" 0700 "$SVC_USER:$SVC_USER"
	ensure_dir "$STATE_DIR/pki/recovery" 0700 "root:root"
	ensure_dir "$STATE_DIR/watchdog" 0755 "root:root"
	ensure_dir "$STATE_DIR/backups" 0700 "root:root"
	# Agent-only state: job journal, update state and anti-rollback floor, staged releases and
	# private bundle copies (never below the csd-owned updates/).
	ensure_dir "$STATE_DIR/system" 0700 "root:root"
	ensure_dir "$STATE_DIR/pki/csdctl" 0700 "root:root"
	ensure_dir "$STATE_DIR/installer" 0755 "root:root"
	ensure_dir "$SHELL_HOME" 0750 "$SHELL_USER:$SHELL_USER"
	ensure_dir "$LIBDIR" 0755 "root:root"
}

# valid_pubkey FILE: a minisign public key file (optional "untrusted comment:" line and one
# Ed25519 key line "RW" + 54 base64 characters), at most 4 KiB. Secret keys are refused.
valid_pubkey() {
	local f="$1"
	[ -f "$f" ] && [ ! -L "$f" ] || return 1
	[ "$(wc -c <"$f" | tr -d ' ')" -le 4096 ] || return 1
	if grep -qi 'secret key' "$f"; then return 1; fi
	[ "$(grep -cE '^RW[A-Za-z0-9+/]{54}$' "$f")" = 1 ] || return 1
	[ "$(grep -cvE '^(untrusted comment:.*|RW[A-Za-z0-9+/]{54})?$' "$f")" = 0 ]
}

# install_trust_key SRC: copy a validated key into the trust dir as <name>.pub (0644 root:root).
install_trust_key() {
	local src="$1" name
	valid_pubkey "$src" || die "trust key $src is not a minisign public key file"
	name="$(basename "$src")"
	name="${name%.pub}"
	name="$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' '_')"
	install_file "$src" "$TRUST_DIR/$name.pub" 0644 root:root
	if [ "$FILE_CHANGED" = 1 ]; then info "trust: installed update signing key $name.pub"; fi
}

# ensure_trust_keys: --trust-key files always; the bundle's deploy/keys/*.pub only while no key is
# trusted yet (otherwise every bundle would be a key-introduction channel that bypasses the signed
# rotation of internal/bundle, docs/13 §3.1).
ensure_trust_keys() {
	local k dir have=0
	dir="$(p "$TRUST_DIR")"
	if [ -n "$TRUST_KEYS" ]; then
		while IFS= read -r k; do
			[ -n "$k" ] || continue
			install_trust_key "$k"
		done <<EOF
$TRUST_KEYS
EOF
	fi
	for k in "$dir"/*.pub; do
		if [ -f "$k" ]; then have=1; fi
	done
	if [ "$have" = 0 ] && [ -n "$BUNDLE_DIR" ]; then
		for k in "$BUNDLE_DIR"/deploy/keys/*.pub; do
			if [ -f "$k" ]; then
				install_trust_key "$k"
				have=1
			fi
		done
	fi
	if [ "$have" = 0 ] && [ "$DRY_RUN" = 0 ]; then
		warn "trust: no update signing key in $TRUST_DIR; signed update bundles will be rejected (use --trust-key FILE)"
	fi
}

# ---------------------------------------------------------------------------------------------
# Version directory, links, units
# ---------------------------------------------------------------------------------------------
install_version_dir() {
	local vdir tmp b u
	vdir="$(p "$LIBDIR")/$VERSION"
	if [ -f "$vdir/MANIFEST" ]; then
		info "version dir $LIBDIR/$VERSION already present and identical"
		return 0
	fi
	if [ -e "$vdir" ]; then
		run rm -rf "$vdir"
	fi
	tmp="$vdir.tmp.$$"
	run mkdir -p "$tmp/bin" "$tmp/libexec" "$tmp/systemd"
	for b in $BINARIES; do
		run cp "$SRC_BIN/$b" "$tmp/bin/$b"
		run chmod 0755 "$tmp/bin/$b"
	done
	for u in $UNITS; do
		run cp "$BUNDLE_DIR/deploy/systemd/$u" "$tmp/systemd/$u"
		run chmod 0644 "$tmp/systemd/$u"
	done
	run cp "$BUNDLE_DIR/scripts/csd-escalate.sh" "$tmp/libexec/csd-escalate.sh"
	run cp "$INSTALLER_SRC" "$tmp/libexec/install.sh"
	run chmod 0755 "$tmp/libexec/csd-escalate.sh" "$tmp/libexec/install.sh"
	if [ "$DRY_RUN" = 0 ]; then
		printf '%s\n' "$VERSION" >"$tmp/VERSION"
		printf '%s\n' "$SRC_MANIFEST" >"$tmp/MANIFEST"
	fi
	own -R root:root "$tmp"
	run mv "$tmp" "$vdir"
}

install_links() {
	local b
	for b in $BINARIES; do
		set_link "$LIBDIR/current/bin/$b" "$BINLINK_DIR/$b"
	done
	set_link "$LIBDIR/current/libexec/install.sh" "$SBINLINK_DIR/csd-install"
	set_link "$SAFEDIR/csd-escalate.sh" "$SBINLINK_DIR/csd-escalate"
}

# install units from the version that `current` points to
install_units() {
	local vdir="$1" u
	UNITS_CHANGED=0
	for u in $UNITS; do
		install_file "$vdir/systemd/$u" "$UNIT_DIR/$u" 0644 root:root
		if [ "$FILE_CHANGED" = 1 ]; then UNITS_CHANGED=1; fi
	done
	apply_sd_notify_dropins
	if [ "$UNITS_CHANGED" = 1 ]; then
		sysrun systemctl daemon-reload
	fi
}

apply_sd_notify_dropins() {
	local s
	for s in $ALL_SERVICES; do
		case "$SD_NOTIFY_MODE" in
		off)
			write_content "$UNIT_DIR/$s.d/10-no-sd-notify.conf" 0644 root:root "# Installed by install.sh --no-sd-notify: binary does not implement sd_notify yet.
[Service]
Type=exec
WatchdogSec=0"
			if [ "$FILE_CHANGED" = 1 ]; then UNITS_CHANGED=1; fi
			;;
		on)
			if [ -e "$(p "$UNIT_DIR/$s.d/10-no-sd-notify.conf")" ]; then
				remove_path "$UNIT_DIR/$s.d/10-no-sd-notify.conf"
				UNITS_CHANGED=1
			fi
			;;
		esac
	done
}

# Known-good copy of csd-recovery and the escalation script: a bad upgrade cannot break recovery.
promote_safe_copies() {
	local vdir="$1" changed=0
	ensure_dir "$SAFEDIR" 0755 root:root
	install_file "$vdir/bin/csd-recovery" "$SAFEDIR/csd-recovery" 0755 root:root
	if [ "$FILE_CHANGED" = 1 ]; then changed=1; fi
	install_file "$vdir/libexec/csd-escalate.sh" "$SAFEDIR/csd-escalate.sh" 0755 root:root
	write_content "$SAFEDIR/VERSION" 0644 root:root "$(basename "$vdir")"
	if [ "$changed" = 1 ] && [ "$NO_START" = 0 ]; then
		if ! staging && [ "$DRY_RUN" = 0 ] && systemctl is-active --quiet csd-recovery.service 2>/dev/null; then
			sysrun systemctl restart csd-recovery.service || warn "could not restart csd-recovery"
		fi
	fi
}

switch_current() {
	local new="$1" old
	old="$(link_target "$LIBDIR/current")"
	if [ "$old" = "$new" ]; then
		return 0
	fi
	if [ -n "$old" ]; then
		set_link "$old" "$LIBDIR/previous"
	fi
	set_link "$new" "$LIBDIR/current"
	info "current -> $new${old:+ (previous -> $old)}"
}

prune_versions() {
	local cur prev d name
	cur="$(link_target "$LIBDIR/current")"
	prev="$(link_target "$LIBDIR/previous")"
	for d in "$(p "$LIBDIR")"/*; do
		if [ ! -d "$d" ] || [ -L "$d" ]; then continue; fi
		name="$(basename "$d")"
		case "$name" in recovery | current | previous) continue ;; esac
		if [ "$name" = "$cur" ] || [ "$name" = "$prev" ]; then continue; fi
		case "$name" in
		*.tmp.*) ;;
		*) if [ ! -f "$d/MANIFEST" ]; then continue; fi ;;
		esac
		info "pruning old version $name"
		run rm -rf "$d"
	done
}

# ---------------------------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------------------------
iface_address() {
	local ifc="$1" a
	a="$(ip -4 -o addr show dev "$ifc" scope global 2>/dev/null | awk '{print $4}' | head -n1)"
	a="${a%%/*}"
	if [ -n "$a" ]; then
		printf '%s' "$a"
		return 0
	fi
	a="$(ip -6 -o addr show dev "$ifc" scope global 2>/dev/null | awk '{print $4}' | head -n1)"
	a="${a%%/*}"
	if [ -n "$a" ]; then printf '[%s]' "$a"; fi
}

# is_wildcard_address ADDR: true for 0.0.0.0:PORT and [::]:PORT.
is_wildcard_address() {
	case "$1" in 0.0.0.0:* | "[::]:"*) return 0 ;; esac
	return 1
}

resolve_mgmt_address() {
	if [ "$LISTEN_ANY" = 1 ]; then
		MGMT_ADDRESS="[::]:$MGMT_PORT"
		warn "management listener on ALL interfaces ($MGMT_ADDRESS, --listen-any): v1 has no login, anyone who can reach this host gets full access"
		return 0
	fi
	if [ -n "$MGMT_ADDRESS" ]; then
		case "$MGMT_ADDRESS" in
		0.0.0.0:* | "[::]:"*) warn "management listener on ALL interfaces ($MGMT_ADDRESS): v1 has no login, anyone who can reach this host gets full access" ;;
		esac
		return 0
	fi
	if staging; then
		die "staging mode cannot inspect interfaces: pass --mgmt-address IP:PORT"
	fi
	command -v ip >/dev/null 2>&1 || die "'ip' (iproute2) not found; pass --mgmt-address IP:PORT"
	local ifc="$MGMT_IFACE" addr
	if [ -z "$ifc" ]; then
		ifc="$(ip -4 route show default 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
		[ -n "$ifc" ] || ifc="$(ip -6 route show default 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
		[ -n "$ifc" ] || die "no default route: choose the management interface with --mgmt-iface IFACE or --mgmt-address IP:PORT"
		info "management interface: $ifc (carries the default route)"
	fi
	addr="$(iface_address "$ifc")" || addr=""
	[ -n "$addr" ] || die "interface $ifc has no global address: use --mgmt-address IP:PORT"
	MGMT_ADDRESS="$addr:$MGMT_PORT"
	info "management listener: $MGMT_ADDRESS"
	warn "if $ifc gets its address via DHCP and it changes, the Web UI becomes unreachable: prefer a static address or a DHCP reservation"
}

ensure_config() {
	local cfg
	cfg="$(p "$CONF_FILE")"
	if [ -f "$cfg" ]; then
		if [ -n "$MGMT_ADDRESS" ] || [ -n "$MGMT_IFACE" ] || [ "$LISTEN_ANY" = 1 ]; then
			warn "$CONF_FILE exists: --mgmt-* ignored; edit app.listeners in $CONF_FILE instead"
		fi
		info "config $CONF_FILE present, leaving it untouched"
		run chmod 0640 "$cfg"
		own "root:$SVC_USER" "$cfg"
		return 0
	fi
	resolve_mgmt_address
	local listener_comment="# PUBLIC. v1 has no login: bind to the management interface only." allow_any=""
	if is_wildcard_address "$MGMT_ADDRESS"; then
		listener_comment="# PUBLIC, ALL INTERFACES. v1 has NO authentication: anyone who can reach this host has full access.
                                 # [::] is dual-stack (IPv4 + IPv6); the GUI answers on any address the host has."
		allow_any=", allow_any: true"
	fi
	write_content "$CONF_FILE" 0640 "root:$SVC_USER" "# csd configuration (docs/02-interfaces.md §2). Generated by install.sh on $(date -u '+%Y-%m-%d').
# The installer never overwrites this file. Internal ports stay on loopback.
state_dir: $STATE_DIR
timezone: UTC                    # display only; storage is UTC
database:
  driver: sqlite                 # sqlite | postgres
  dsn: \"\"
agent:
  listen: 127.0.0.1:7443         # internal mTLS
  ring_size: 1MiB                # per serial port
  shell_user: $SHELL_USER
broker:
  listen: 127.0.0.1:7444         # internal mTLS
  agent_url: https://127.0.0.1:7443
  session_ring: 256KiB
  lock_ttl: 30s
app:
  broker_url: https://127.0.0.1:7444
  agent_url: https://127.0.0.1:7443
  listeners:                     $listener_comment
    - { service: web, address: \"$MGMT_ADDRESS\", tls: self-signed$allow_any }
log:
  level: info"
}

config_mgmt_address() {
	local cfg
	cfg="$(p "$CONF_FILE")"
	[ -f "$cfg" ] || return 0
	grep -E 'service: *"?web' "$cfg" | head -n1 | sed -n 's/.*address: *"\{0,1\}\([^",}]*\)"\{0,1\}.*/\1/p' || true
}

# ---------------------------------------------------------------------------------------------
# PKI (ADR-005): CA + per-component certificates, only if missing
# ---------------------------------------------------------------------------------------------
pki_owner() {
	case "$1" in broker | app) printf '%s:%s' "$SVC_USER" "$SVC_USER" ;; *) printf 'root:root' ;; esac
}

ensure_pki() {
	local csdctl="$1" state pkid c
	state="$(p "$STATE_DIR")"
	pkid="$state/pki"
	if [ "$DRY_RUN" = 0 ]; then
		local rc=0
		"$csdctl" --version >/dev/null 2>&1 || rc=$?
		if [ "$rc" = 126 ] || [ "$rc" = 127 ]; then
			if staging; then
				warn "pki: $csdctl cannot run on this host, skipping PKI bootstrap in staging mode"
				return 0
			fi
			die "pki: $csdctl cannot be executed"
		fi
	fi
	if [ -z "$(ls -A "$pkid/ca" 2>/dev/null)" ]; then
		run "$csdctl" pki init --state-dir "$state"
	else
		info "pki: CA present"
	fi
	for c in $PKI_COMPONENTS; do
		if [ "$REISSUE_CERTS" = 1 ] || [ ! -s "$pkid/$c/cert.pem" ] || [ ! -s "$pkid/$c/key.pem" ]; then
			run "$csdctl" pki issue "$c" --state-dir "$state"
		else
			info "pki: certificate for $c present"
		fi
	done
	# Normalise ownership/modes regardless of what csdctl did.
	run chmod 0700 "$pkid/ca"
	own -R root:root "$pkid/ca"
	for c in $PKI_COMPONENTS; do
		[ -d "$pkid/$c" ] || [ "$DRY_RUN" = 1 ] || continue
		run chmod 0700 "$pkid/$c"
		own -R "$(pki_owner "$c")" "$pkid/$c"
		if [ -f "$pkid/$c/key.pem" ]; then run chmod 0600 "$pkid/$c/key.pem"; fi
		if [ -f "$pkid/$c/cert.pem" ]; then run chmod 0644 "$pkid/$c/cert.pem"; fi
		if [ -f "$pkid/$c/ca.pem" ]; then run chmod 0644 "$pkid/$c/ca.pem"; fi
	done
	if [ "$DRY_RUN" = 0 ]; then
		find "$pkid/ca" -type f -name '*key*' -exec chmod 0600 {} +
	fi
}

# ---------------------------------------------------------------------------------------------
# Host integration: kernel modules, hardware watchdog
# ---------------------------------------------------------------------------------------------
ensure_modules() {
	# csd-agent uses DevicePolicy=closed + DeviceAllow=char-ttyUSB/char-ttyACM. systemd resolves those
	# names via /proc/devices when the unit starts, so the drivers must be loaded before csd-agent.
	write_content "$MODULES_CONF" 0644 root:root "# csd: register the USB serial device majors early (see csd-agent.service DeviceAllow=)
usbserial
cdc_acm"
	if ! staging; then
		sysrun modprobe -a usbserial cdc_acm 2>/dev/null || warn "could not load usbserial/cdc_acm now (built-in or unavailable)"
	fi
}

ensure_watchdog() {
	if [ ! -e "$(p /dev/watchdog)" ]; then
		info "watchdog: /dev/watchdog not present, not enabling the hardware watchdog"
		return 0
	fi
	# bcm2835 (Raspberry Pi) supports at most ~15 s.
	write_content "$WATCHDOG_CONF" 0644 root:root "# csd: systemd pets the hardware watchdog; a hung PID 1/kernel resets the board.
[Manager]
RuntimeWatchdogSec=14s
RebootWatchdogSec=2min"
	if [ "$FILE_CHANGED" = 1 ]; then
		sysrun systemctl daemon-reexec
	fi
}

# ---------------------------------------------------------------------------------------------
# Service control and health
# ---------------------------------------------------------------------------------------------
unit_restarts() { systemctl show -p NRestarts --value "$1" 2>/dev/null || echo 0; }

http_health() {
	local addr="$1" host
	command -v curl >/dev/null 2>&1 || return 0
	[ -n "$addr" ] || return 0
	host="$addr"
	case "$host" in 0.0.0.0:*) host="127.0.0.1:${host#0.0.0.0:}" ;; "[::]:"*) host="[::1]:${host#\[::\]:}" ;; esac
	curl -fsk --max-time 5 "https://$host/api/v1/health" >/dev/null 2>&1
}

health_wait() {
	HEALTH_OK=0
	if [ "$DRY_RUN" = 1 ] || staging || [ "$NO_START" = 1 ]; then
		info "health: skipped"
		HEALTH_OK=1
		return 0
	fi
	local deadline now u all before after addr
	deadline=$(($(date +%s) + HEALTH_TIMEOUT))
	addr="$(config_mgmt_address)"
	info "health: waiting up to ${HEALTH_TIMEOUT}s for $ALL_SERVICES"
	while :; do
		now=$(date +%s)
		[ "$now" -lt "$deadline" ] || break
		all=1
		for u in $ALL_SERVICES; do
			systemctl is-active --quiet "$u" || all=0
		done
		if [ "$all" = 1 ]; then
			before=""
			for u in $ALL_SERVICES; do before="$before $(unit_restarts "$u")"; done
			sleep "$STABLE_SECS"
			after=""
			all=1
			for u in $ALL_SERVICES; do
				after="$after $(unit_restarts "$u")"
				systemctl is-active --quiet "$u" || all=0
			done
			if [ "$all" = 1 ] && [ "$before" = "$after" ]; then
				if http_health "$addr"; then
					HEALTH_OK=1
					info "health: all services active and stable${addr:+, https://$addr/api/v1/health OK}"
					return 0
				fi
				log "health: services up, waiting for https://$addr/api/v1/health"
			fi
		fi
		sleep "$POLL_SECS"
	done
	warn "health: services not healthy after ${HEALTH_TIMEOUT}s"
	# shellcheck disable=SC2086 # fixed list of unit names, split on purpose
	systemctl --no-pager --lines=0 status $ALL_SERVICES >&2 || true
	for u in $ALL_SERVICES; do
		journalctl --no-pager -n 15 -u "$u" >&2 2>/dev/null || true
	done
}

start_services() {
	if [ "$NO_START" = 1 ]; then
		info "services: not starting (--no-start)"
		return 0
	fi
	sysrun systemctl enable csd.target csd-agent.service csd-broker.service csd-app.service csd-recovery.service
	# shellcheck disable=SC2086 # fixed list of unit names, split on purpose
	sysrun systemctl reset-failed $ALL_SERVICES 2>/dev/null || true
	sysrun systemctl start csd.target
}

restart_stack() {
	if [ "$NO_START" = 1 ]; then return 0; fi
	# shellcheck disable=SC2086 # fixed list of unit names, split on purpose
	sysrun systemctl reset-failed $ALL_SERVICES 2>/dev/null || true
	sysrun systemctl restart csd.target
	sysrun systemctl restart csd-recovery.service
}

print_url() {
	local addr host port
	addr="$(config_mgmt_address)"
	[ -n "$addr" ] || addr="$MGMT_ADDRESS"
	[ -n "$addr" ] || return 0
	port="${addr##*:}"
	host="${addr%:*}"
	case "$host" in 0.0.0.0 | "[::]") host="<this-host>" ;; esac
	if [ "$port" = 443 ]; then
		info "csd is available at: https://$host/   (self-signed certificate)"
	else
		info "csd is available at: https://$host:$port/   (self-signed certificate)"
	fi
	info "recovery UI (on this host): http://127.0.0.1:8080/"
}

# bootstrap_auth: make sure an enabled admin exists (csd-app user bootstrap, ADR-028 section 11). Runs as
# the csd service user against the same config as csd-app.service, after the services are healthy.
# The generated password is captured in a shell variable and written ONLY to fd 3 (the operator's
# terminal), never to the install log. A failure is a loud warning, not fatal.
bootstrap_auth() {
	local bin cfg out rc=0 user_line pass_line
	if [ "$DRY_RUN" = 1 ]; then
		info "[dry-run] would run: csd-app --config $CONF_FILE user bootstrap (as $SVC_USER)"
		return 0
	fi
	if staging; then
		info "admin bootstrap: skipped in staging"
		return 0
	fi
	bin="$(p "$LIBDIR")/current/bin/csd-app"
	cfg="$(p "$CONF_FILE")"
	info "ensuring an administrator account exists (csd-app user bootstrap)"
	# stdout only is captured; stderr (error messages, never the password) goes to the log.
	out="$(CSD_CONFIG="$cfg" runuser -u "$SVC_USER" -- "$bin" --config "$cfg" user bootstrap)" || rc=$?
	if [ "$rc" != 0 ]; then
		warn "admin bootstrap FAILED (exit $rc): login may be unusable until an admin exists"
		warn "create one manually:  sudo -u $SVC_USER csd-app --config $CONF_FILE user bootstrap"
		return 0
	fi
	user_line="$(printf '%s\n' "$out" | sed -n 's/^user: //p' | head -n 1)"
	pass_line="$(printf '%s\n' "$out" | sed -n 's/^password: //p' | head -n 1)"
	if [ -z "$pass_line" ]; then
		info "login is enabled (an administrator account already exists)"
		return 0
	fi
	info "a new administrator account was created (credentials are shown below, not logged)"
	if [ "$TTY_FD_OPEN" = 1 ]; then
		{
			printf '\n'
			printf '=====================================================================\n'
			printf '  csd login is now required.  Initial administrator account:\n'
			printf '      username: %s\n' "${user_line:-admin}"
			printf '      password: %s\n' "$pass_line"
			printf '  Change the password at first login. It is shown only once and is\n'
			printf '  not stored in the install log.\n'
			printf '  Existing REST/MCP clients now get 401 until given an API token.\n'
			printf '=====================================================================\n'
		} >&3
	else
		warn "admin account created but no unlogged output channel is available; set a new password with: sudo -u $SVC_USER csd-app --config $CONF_FILE user passwd admin"
	fi
}

# ---------------------------------------------------------------------------------------------
# Backup / restore (upgrade and rollback)
# ---------------------------------------------------------------------------------------------
LAST_BACKUP=""
backup_state() {
	local kind="$1" from="$2" to="$3" t dir f
	t="$(date -u '+%Y%m%dT%H%M%SZ')"
	dir="$(p "$STATE_DIR")/backups"
	f="$dir/$kind-$t.tar.gz"
	# Stop the DB writers so the SQLite files (incl. -wal/-shm) are consistent.
	sysrun systemctl stop csd-app.service csd-broker.service || true
	run tar -czf "$f" -C "${ROOT:-/}" "${CONF_DIR#/}" "${STATE_DIR#/}/db"
	run chmod 0600 "$f"
	LAST_BACKUP="$f"
	if [ "$kind" = pre-upgrade ]; then
		write_content "$STATE_DIR/backups/last-upgrade" 0600 root:root "from=$from
to=$to
backup=$STATE_DIR/backups/$(basename "$f")"
	fi
	info "backup: $f"
	prune_backups "$dir" "$kind"
}

# prune_backups DIR KIND: keep the newest $BACKUP_KEEP KIND-*.tar.gz (names sort by timestamp)
prune_backups() {
	local dir="$1" kind="$2" total n=0 f
	[ "$DRY_RUN" = 0 ] || return 0
	total="$(find "$dir" -maxdepth 1 -name "$kind-*.tar.gz" | wc -l | tr -d ' ')"
	for f in $(find "$dir" -maxdepth 1 -name "$kind-*.tar.gz" | sort); do
		if [ $((total - n)) -le "$BACKUP_KEEP" ]; then break; fi
		run rm -f "$f"
		n=$((n + 1))
	done
}

restore_backup() {
	local f="$1"
	[ -f "$(p "$f")" ] || [ "$DRY_RUN" = 1 ] || die "backup $f not found"
	sysrun systemctl stop csd-app.service csd-broker.service || true
	if [ "$DRY_RUN" = 0 ]; then
		find "$(p "$STATE_DIR")/db" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
	else
		log "[dry-run] empty $(p "$STATE_DIR")/db"
	fi
	run tar -xzf "$(p "$f")" -C "${ROOT:-/}"
	info "restored $CONF_DIR and $STATE_DIR/db from $f"
}

record_get() {
	local key="$1" file
	file="$(p "$STATE_DIR")/backups/last-upgrade"
	[ -f "$file" ] || return 0
	sed -n "s/^$key=//p" "$file" | head -n1
}

# ---------------------------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------------------------
prepare_common() {
	detect_arch
	resolve_source
	preflight
	determine_version
	install_deps
	ensure_users
	ensure_dirs
	ensure_trust_keys
	install_version_dir
}

integrate_host() {
	ensure_modules
	ensure_watchdog
	if ! staging; then mask_conflicting_units; else info "masking $CONFLICTING_UNITS: skipped in staging"; fi
}

do_install() {
	local cur
	cur="$(link_target "$LIBDIR/current")"
	prepare_common
	if [ -n "$cur" ] && [ "$cur" != "$VERSION" ]; then
		info "installed version is $cur, bundle is $VERSION: performing an upgrade"
		MODE=upgrade
		do_upgrade_after_prepare "$cur"
		return 0
	fi
	ensure_config
	ensure_pki "$(p "$LIBDIR")/$VERSION/bin/csdctl"
	integrate_host
	switch_current "$VERSION"
	install_links
	local first_safe=0
	[ -f "$(p "$SAFEDIR")/csd-recovery" ] || first_safe=1
	if [ "$first_safe" = 1 ]; then promote_safe_copies "$(p "$LIBDIR")/$VERSION"; fi
	install_units "$(p "$LIBDIR")/$VERSION"
	if [ "$UNITS_CHANGED" = 1 ] && [ -n "$cur" ]; then
		restart_stack
	else
		start_services
	fi
	health_wait
	if [ "$HEALTH_OK" = 1 ]; then
		promote_safe_copies "$(p "$LIBDIR")/$VERSION"
		prune_versions
		info "install complete: csd $VERSION"
		print_url
		bootstrap_auth
	else
		die "install finished but services are not healthy; see journalctl -u 'csd-*' and $LOG_PATH"
	fi
}

do_upgrade() {
	local cur
	cur="$(link_target "$LIBDIR/current")"
	prepare_common
	[ -n "$cur" ] || {
		info "nothing installed yet: performing a fresh install"
		MODE=install
		do_install_fresh_after_prepare
		return 0
	}
	if [ "$cur" = "$VERSION" ]; then
		info "csd $VERSION is already the current version; re-applying (idempotent)"
		ensure_config
		ensure_pki "$(p "$LIBDIR")/$VERSION/bin/csdctl"
		integrate_host
		install_links
		install_units "$(p "$LIBDIR")/$VERSION"
		if [ "$UNITS_CHANGED" = 1 ]; then restart_stack; fi
		start_services
		health_wait
		[ "$HEALTH_OK" = 1 ] || die "services are not healthy"
		print_url
		bootstrap_auth
		return 0
	fi
	do_upgrade_after_prepare "$cur"
}

do_install_fresh_after_prepare() {
	ensure_config
	ensure_pki "$(p "$LIBDIR")/$VERSION/bin/csdctl"
	integrate_host
	switch_current "$VERSION"
	install_links
	promote_safe_copies "$(p "$LIBDIR")/$VERSION"
	install_units "$(p "$LIBDIR")/$VERSION"
	start_services
	health_wait
	[ "$HEALTH_OK" = 1 ] || die "services are not healthy"
	prune_versions
	print_url
	bootstrap_auth
}

do_upgrade_after_prepare() {
	local from="$1" backup
	info "upgrade: $from -> $VERSION"
	ensure_config
	ensure_pki "$(p "$LIBDIR")/$VERSION/bin/csdctl"
	integrate_host
	backup_state pre-upgrade "$from" "$VERSION"
	backup="$LAST_BACKUP"
	switch_current "$VERSION"
	install_links
	install_units "$(p "$LIBDIR")/$VERSION"
	restart_stack
	health_wait
	if [ "$HEALTH_OK" = 1 ]; then
		promote_safe_copies "$(p "$LIBDIR")/$VERSION"
		prune_versions
		info "upgrade complete: csd $VERSION (rollback: csd-install --rollback)"
		print_url
		bootstrap_auth
		return 0
	fi
	warn "upgrade to $VERSION is unhealthy: rolling back to $from"
	switch_current "$from"
	install_units "$(p "$LIBDIR")/$from"
	restore_backup "${backup#"$ROOT"}"
	restart_stack
	health_wait
	if [ "$HEALTH_OK" = 1 ]; then
		die "upgrade to $VERSION failed health checks and was rolled back to $from (data restored from $backup)"
	fi
	die "upgrade to $VERSION failed AND the rollback to $from is unhealthy; use the recovery UI (http://127.0.0.1:8080/) or journalctl -u 'csd-*'"
}

do_rollback() {
	local cur prev from backup
	cur="$(link_target "$LIBDIR/current")"
	prev="$(link_target "$LIBDIR/previous")"
	[ -n "$cur" ] || die "csd is not installed"
	[ -n "$prev" ] && [ -d "$(p "$LIBDIR")/$prev" ] || die "no previous version to roll back to"
	info "rollback: $cur -> $prev"
	backup_state pre-rollback "$cur" "$prev"
	switch_current "$prev" # previous now points to $cur, so a rollback can be undone with --rollback
	install_links
	install_units "$(p "$LIBDIR")/$prev"
	from="$(record_get from)"
	backup="$(record_get backup)"
	if [ "$from" = "$prev" ] && [ -n "$backup" ]; then
		info "restoring configuration and database from the pre-upgrade backup of $prev"
		restore_backup "$backup"
	else
		warn "no pre-upgrade backup for $prev recorded: keeping the current database (may have been migrated by $cur)"
	fi
	restart_stack
	health_wait
	[ "$HEALTH_OK" = 1 ] || die "rolled back to $prev but services are not healthy (pre-rollback state: $LAST_BACKUP)"
	info "rollback complete: csd $prev (pre-rollback state saved in $LAST_BACKUP)"
	print_url
}

confirm() {
	if [ "$ASSUME_YES" = 1 ] || [ "$DRY_RUN" = 1 ]; then return 0; fi
	if [ -t 0 ]; then
		local ans
		printf '%s [y/N] ' "$1" >&2
		read -r ans
		case "$ans" in y | Y | yes | YES) return 0 ;; esac
	fi
	return 1
}

do_uninstall() {
	local u s b record
	if [ "$PURGE" = 1 ]; then
		confirm "Purge ALL csd data (/etc/csd, /var/lib/csd: database, session logs, files, vault, PKI)?" ||
			die "purge not confirmed (pass --yes)"
	fi
	# shellcheck disable=SC2086 # fixed list of unit names, split on purpose
	sysrun systemctl disable --now csd.target $ALL_SERVICES 2>/dev/null || true
	for u in $UNITS; do remove_path "$UNIT_DIR/$u"; done
	for s in $ALL_SERVICES; do remove_path "$UNIT_DIR/$s.d/10-no-sd-notify.conf"; done
	sysrun systemctl daemon-reload || true
	for b in $BINARIES; do
		case "$(link_target "$BINLINK_DIR/$b")" in "$LIBDIR"/*) remove_path "$BINLINK_DIR/$b" ;; esac
	done
	remove_path "$SBINLINK_DIR/csd-install"
	remove_path "$SBINLINK_DIR/csd-escalate"
	remove_path "$MODULES_CONF"
	if [ -e "$(p "$WATCHDOG_CONF")" ]; then
		remove_path "$WATCHDOG_CONF"
		sysrun systemctl daemon-reexec || true
	fi
	record="$(p "$STATE_DIR")/installer/masked-units"
	if [ -f "$record" ]; then
		while read -r u; do
			if [ -n "$u" ]; then sysrun systemctl unmask "$u" || true; fi
		done <"$record"
		run rm -f "$record"
	fi
	remove_path "$LIBDIR"
	if [ "$PURGE" = 1 ]; then
		remove_path "$CONF_DIR"
		remove_path "$STATE_DIR"
		remove_path "$SHELL_HOME"
		if ! staging; then
			if getent passwd "$SHELL_USER" >/dev/null; then sysrun userdel "$SHELL_USER"; fi
			if getent passwd "$SVC_USER" >/dev/null; then sysrun userdel "$SVC_USER"; fi
			if getent group "$SHELL_USER" >/dev/null; then sysrun groupdel "$SHELL_USER"; fi
			if getent group "$SVC_USER" >/dev/null; then sysrun groupdel "$SVC_USER"; fi
		fi
		info "csd purged (apt packages were left installed)"
	else
		info "csd uninstalled; kept $CONF_DIR, $STATE_DIR and users $SVC_USER/$SHELL_USER (use --purge to remove)"
	fi
}

main() {
	ORIG_ARGS="$(q "$@")"
	parse_args "$@"
	require_root "$@"
	detect_tools
	if staging && [ "$DRY_RUN" = 0 ]; then mkdir -p "$ROOT"; fi
	setup_logging
	set_maintenance
	if [ "$DRY_RUN" = 1 ]; then info "DRY RUN: no changes will be made"; fi
	case "$MODE" in
	install) do_install ;;
	upgrade) do_upgrade ;;
	rollback) do_rollback ;;
	uninstall) do_uninstall ;;
	esac
}

ORIG_ARGS=""
# CSD_INSTALL_LIB=1: only define functions (sourced by scripts/test-installer.sh).
if [ "${CSD_INSTALL_LIB:-0}" != 1 ]; then
	main "$@"
fi
