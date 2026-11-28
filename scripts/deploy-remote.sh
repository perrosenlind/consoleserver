#!/usr/bin/env bash
# Build csd and deploy it to a remote Debian/Raspberry Pi OS/Ubuntu host over ssh.
#
# Usage: scripts/deploy-remote.sh [options] user@host [-- installer args...]
#
#   --skip-build        do not run make (use the existing dist/)
#   --arch ARCH         remote arch (arm64|armhf|amd64); default: ssh host dpkg --print-architecture
#   --remote-dir DIR    staging directory on the remote host (default: csd-deploy, relative to $HOME)
#   --ssh-opt OPT       extra ssh/scp option (repeatable), e.g. --ssh-opt -p --ssh-opt 2222
#
# Everything after `--` is passed to installer/install.sh (e.g. --mgmt-iface eth0, --upgrade).
# For a host that roams between networks use `-- --listen-any` (alias --mgmt-any): the GUI then
# listens on [::]:443 (all interfaces, IPv4+IPv6) so it answers on whatever address the host
# has. v1 has no login: anyone who can reach the host gets full access.
# The remote user needs passwordless sudo (`sudo -n`); the script refuses and prints the fix
# otherwise. No hosts are hard-coded.
#
# Must stay bash 3.2 compatible (macOS developer machines).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${CSD_REPO_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"
MAKE="${MAKE:-make}"
SSH="${CSD_SSH:-ssh}"
SCP="${CSD_SCP:-scp}"

TARGET=""
SKIP_BUILD=0
ARCH=""
REMOTE_DIR="csd-deploy"
SSH_OPTS=()
INSTALL_ARGS=()

log() { printf 'deploy-remote: %s\n' "$*" >&2; }
die() {
	log "ERROR: $*"
	exit 1
}

usage() { sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

parse_args() {
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--skip-build) SKIP_BUILD=1 ;;
		--arch)
			[ "$#" -ge 2 ] || die "--arch needs a value"
			ARCH="$2"
			shift
			;;
		--remote-dir)
			[ "$#" -ge 2 ] || die "--remote-dir needs a value"
			REMOTE_DIR="$2"
			shift
			;;
		--ssh-opt)
			[ "$#" -ge 2 ] || die "--ssh-opt needs a value"
			SSH_OPTS+=("$2")
			shift
			;;
		-h | --help)
			usage
			exit 0
			;;
		--)
			shift
			INSTALL_ARGS=("$@")
			break
			;;
		-*) die "unknown option $1 (installer options go after --)" ;;
		*)
			[ -z "$TARGET" ] || die "only one target host allowed (got '$TARGET' and '$1')"
			TARGET="$1"
			;;
		esac
		shift
	done
	[ -n "$TARGET" ] || {
		usage >&2
		die "missing target user@host"
	}
	validate_target "$TARGET" || die "target must look like user@host, got '$TARGET'"
	case "$REMOTE_DIR" in *[!A-Za-z0-9._/-]* | '') die "--remote-dir may only contain [A-Za-z0-9._/-]" ;; esac
}

validate_target() {
	local re='^[A-Za-z0-9._-]+@[A-Za-z0-9._:-]+$'
	[[ "$1" =~ $re ]]
}

# map dpkg architecture -> dist directory (Makefile `make cross` naming)
dist_for_arch() {
	case "$1" in
	arm64 | aarch64) printf 'linux-arm64' ;;
	armhf | armv7 | armv7l) printf 'linux-armv7' ;;
	amd64 | x86_64) printf 'linux-amd64' ;;
	*) return 1 ;;
	esac
}

rssh() { "$SSH" ${SSH_OPTS[@]+"${SSH_OPTS[@]}"} -o BatchMode=yes "$TARGET" "$@"; }

build() {
	if [ "$SKIP_BUILD" = 1 ]; then
		log "skipping build (--skip-build)"
		return 0
	fi
	if [ -f "$REPO_DIR/web/package.json" ]; then
		log "building web frontend (make web)"
		(cd "$REPO_DIR" && "$MAKE" web)
	fi
	log "cross-compiling (make cross)"
	(cd "$REPO_DIR" && "$MAKE" cross)
}

detect_remote_arch() {
	if [ -n "$ARCH" ]; then
		return 0
	fi
	ARCH="$(rssh dpkg --print-architecture | tr -d '\r\n ')" || die "could not query the remote architecture (ssh $TARGET dpkg --print-architecture)"
	log "remote architecture: $ARCH"
}

check_sudo() {
	if rssh sudo -n true >/dev/null 2>&1; then
		return 0
	fi
	local user="${TARGET%%@*}"
	cat >&2 <<EOF
deploy-remote: ERROR: 'sudo -n' failed on $TARGET: passwordless sudo is required for unattended installs.

Fix (on the remote host):
  sudo visudo -f /etc/sudoers.d/csd-deploy
and add:
  $user ALL=(root) NOPASSWD: ALL

(A rule restricted to the installer path is not a real restriction while the installer lives in a
directory $user can write to.) Alternatively copy the bundle yourself and run the installer with sudo
interactively.
EOF
	exit 1
}

version_string() {
	(cd "$REPO_DIR" && git describe --tags --always --dirty 2>/dev/null) || printf 'dev'
}

# stage_bundle DIST OUT: release-like bundle (bin/, installer/, deploy/systemd, scripts/csd-escalate.sh)
stage_bundle() {
	local dist="$1" out="$2" b
	[ -d "$REPO_DIR/dist/$dist" ] || die "dist/$dist not found (run make cross or drop --skip-build)"
	mkdir -p "$out/bin" "$out/installer" "$out/deploy" "$out/scripts"
	for b in csd-agent csd-broker csd-app csd-recovery csdctl; do
		[ -f "$REPO_DIR/dist/$dist/$b" ] || die "dist/$dist/$b missing"
		cp "$REPO_DIR/dist/$dist/$b" "$out/bin/$b"
	done
	cp "$REPO_DIR/installer/install.sh" "$out/installer/install.sh"
	cp -R "$REPO_DIR/deploy/systemd" "$out/deploy/systemd"
	# Public update signing keys (installed only on a device that trusts none yet).
	if [ -d "$REPO_DIR/deploy/keys" ]; then cp -R "$REPO_DIR/deploy/keys" "$out/deploy/keys"; fi
	cp "$REPO_DIR/scripts/csd-escalate.sh" "$out/scripts/csd-escalate.sh"
	version_string >"$out/VERSION"
	printf '%s\n' "$dist" >"$out/ARCH"
}

remote_install_cmd() {
	local cmd a
	cmd="sudo -n bash $REMOTE_DIR/bundle/installer/install.sh --from $REMOTE_DIR/bundle"
	for a in ${INSTALL_ARGS[@]+"${INSTALL_ARGS[@]}"}; do
		cmd="$cmd $(printf '%q' "$a")"
	done
	printf '%s' "$cmd"
}

deploy() {
	local dist tmp
	dist="$(dist_for_arch "$ARCH")" || die "unsupported remote architecture '$ARCH'"
	tmp="$(mktemp -d "${TMPDIR:-/tmp}/csd-deploy.XXXXXX")"
	# shellcheck disable=SC2064 # expand tmp now
	trap "rm -rf '$tmp'" EXIT
	stage_bundle "$dist" "$tmp/bundle"
	(cd "$tmp" && tar -czf bundle.tar.gz bundle)
	log "copying bundle ($dist) to $TARGET:$REMOTE_DIR"
	rssh "rm -rf $REMOTE_DIR/bundle && mkdir -p $REMOTE_DIR"
	"$SCP" ${SSH_OPTS[@]+"${SSH_OPTS[@]}"} -o BatchMode=yes "$tmp/bundle.tar.gz" "$TARGET:$REMOTE_DIR/bundle.tar.gz"
	rssh "tar -xzf $REMOTE_DIR/bundle.tar.gz -C $REMOTE_DIR && rm -f $REMOTE_DIR/bundle.tar.gz"
	log "running installer on $TARGET"
	local tty=()
	if [ -t 0 ]; then tty=(-t); fi
	"$SSH" ${SSH_OPTS[@]+"${SSH_OPTS[@]}"} -o BatchMode=yes ${tty[@]+"${tty[@]}"} "$TARGET" "$(remote_install_cmd)"
}

main() {
	parse_args "$@"
	build
	detect_remote_arch
	check_sudo
	deploy
	log "done"
}

if [ "${CSD_DEPLOY_LIB:-0}" != 1 ]; then
	main "$@"
fi
