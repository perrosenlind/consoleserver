#!/usr/bin/env bash
# shellcheck disable=SC2016 # test snippets in single quotes are evaluated by a child bash on purpose
# Tests for installer/install.sh, scripts/csd-escalate.sh and scripts/deploy-remote.sh.
#
# No root, no network, no real systemd: system commands (systemctl, apt-get, useradd, ip, curl,
# ssh, ...) are replaced by fakes on PATH that record their calls. Installs go into a staging
# root (--root). With CSD_TEST_SYSTEM=1 the installer keeps paths under --root but executes the
# (fake) system commands, which exercises the real-install code paths: users, apt, masking,
# PKI ownership, health wait, upgrade with automatic rollback.
#
# Every shell function in the three scripts must be listed in a `covers` call next to a test that
# exercises it; the final "coverage" check fails otherwise.
#
# Usage: scripts/test-installer.sh [-v]        (bash 3.2 compatible; runs on macOS and Linux)
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$REPO/installer/install.sh"
ESCALATE="$REPO/scripts/csd-escalate.sh"
DEPLOY="$REPO/scripts/deploy-remote.sh"
VERBOSE=0
if [ "${1:-}" = -v ]; then VERBOSE=1; fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/csd-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
FAKES="$WORK/fakes"
FAKE_STATE="$WORK/fake-state"
FAKE_LOG="$WORK/fake.log"
export FAKE_STATE FAKE_LOG
ORIG_PATH="$PATH"

PASS=0
FAIL=0
COVERED=" "
OUT=""
RC=0

# ---------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------
pass() {
	PASS=$((PASS + 1))
	if [ "$VERBOSE" = 1 ]; then printf '  ok   %s\n' "$1"; fi
}
fail() {
	FAIL=$((FAIL + 1))
	printf '  FAIL %s\n' "$1"
	if [ -n "${2:-}" ]; then printf '%s\n' "$2" | tail -n 25 | sed 's/^/       | /'; fi
}
section() { printf '== %s\n' "$1"; }
covers() {
	local f
	for f in "$@"; do COVERED="$COVERED$f "; done
}

# capture CMD...: run, store output in OUT and exit code in RC (never aborts the test run)
capture() {
	RC=0
	OUT="$("$@" 2>&1)" || RC=$?
}

ok() {
	local desc="$1"
	shift
	capture "$@"
	if [ "$RC" = 0 ]; then pass "$desc"; else fail "$desc (rc=$RC)" "$OUT"; fi
}
nok() {
	local desc="$1"
	shift
	capture "$@"
	if [ "$RC" != 0 ]; then pass "$desc"; else fail "$desc (expected failure)" "$OUT"; fi
}
out_has() {
	if printf '%s' "$OUT" | grep -q -- "$2"; then pass "$1"; else fail "$1 (output lacks '$2')" "$OUT"; fi
}
out_lacks() {
	if printf '%s' "$OUT" | grep -q -- "$2"; then fail "$1 (output has '$2')" "$OUT"; else pass "$1"; fi
}
file_has() {
	if [ -f "$2" ] && grep -q -- "$3" "$2"; then pass "$1"; else fail "$1 ($2 lacks '$3')" "$(cat "$2" 2>/dev/null || echo '<missing>')"; fi
}
file_lacks() {
	if [ -f "$2" ] && grep -q -- "$3" "$2"; then fail "$1 ($2 has '$3')" "$(cat "$2")"; else pass "$1"; fi
}
exists() { if [ -e "$2" ] || [ -L "$2" ]; then pass "$1"; else fail "$1 ($2 missing)"; fi; }
absent() { if [ -e "$2" ] || [ -L "$2" ]; then fail "$1 ($2 exists)"; else pass "$1"; fi; }
# mode_of PATH: permission string without the macOS xattr/ACL marker
mode_of() {
	local m
	if [ -d "$1" ]; then m="$(ls -ldn "$1")"; else m="$(ls -ln "$1")"; fi
	printf '%s' "$m" | cut -c1-10
}
eq() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (got '$2', want '$3')"; fi; }

reset_fakes() {
	rm -rf "$FAKE_STATE"
	mkdir -p "$FAKE_STATE"/down "$FAKE_STATE"/masked "$FAKE_STATE"/users "$FAKE_STATE"/groups \
		"$FAKE_STATE"/usergroups "$FAKE_STATE"/bad-version "$FAKE_STATE"/http
	: >"$FAKE_STATE/pkgs"
	: >"$FAKE_LOG"
}

# snapshot DIR: path, mode, owner-independent content hash of every file/link (log excluded)
snapshot() {
	(cd "$1" && find . \( -type f -o -type l -o -type d \) ! -path './var/log*' | LC_ALL=C sort | while read -r f; do
		if [ -L "$f" ]; then
			printf '%s L %s\n' "$f" "$(readlink "$f")"
		elif [ -d "$f" ]; then
			printf '%s D %s\n' "$f" "$(mode_of "$f")"
		else
			printf '%s F %s %s\n' "$f" "$(mode_of "$f")" "$(cksum <"$f" | awk '{print $1}')"
		fi
	done)
}

# ---------------------------------------------------------------------------------------------
# fakes
# ---------------------------------------------------------------------------------------------
fake() {
	cat >"$FAKES/$1"
	chmod 0755 "$FAKES/$1"
}

make_fakes() {
	mkdir -p "$FAKES"
	fake systemctl <<'EOF'
#!/bin/sh
echo "systemctl $*" >>"$FAKE_LOG"
st="$FAKE_STATE"
cur=""
if [ -n "${FAKE_ROOT:-}" ] && [ -L "$FAKE_ROOT/usr/lib/csd/current" ]; then cur="$(readlink "$FAKE_ROOT/usr/lib/csd/current")"; fi
bad=0
if [ -n "$cur" ] && [ -e "$st/bad-version/$cur" ]; then bad=1; fi
cmd="$1"; shift
case "$cmd" in
show)
	# show -p PROP --value UNIT
	prop="$2"; unit="$4"
	if [ -f "$st/prop.$unit.$prop" ]; then cat "$st/prop.$unit.$prop"; else
		case "$prop" in NRestarts) echo 0 ;; Result) echo exit-code ;; ExecMainStatus) echo 1 ;; *) echo "" ;; esac
	fi ;;
is-active)
	rc=0
	for u in "$@"; do
		case "$u" in --*) continue ;; esac
		if [ -e "$st/down/$u" ]; then rc=3; fi
		if [ "$bad" = 1 ] && [ "$u" = csd-app.service ]; then rc=3; fi
	done
	exit $rc ;;
is-enabled)
	if [ -e "$st/masked/$1" ]; then echo masked; exit 0; fi
	echo disabled; exit 1 ;;
is-system-running) cat "$st/system-state" 2>/dev/null || echo running ;;
mask) touch "$st/masked/$1" ;;
unmask) rm -f "$st/masked/$1" ;;
restart | start)
	if [ -n "${FAKE_ROOT:-}" ] && [ -f "$FAKE_ROOT/var/lib/csd/watchdog/maintenance" ]; then echo "maintenance=on during $cmd $*" >>"$FAKE_LOG"; fi
	if [ -e "$st/fail-restart" ]; then exit 1; fi
	# simulate a schema migration by the bad version
	if [ "$bad" = 1 ] && [ -d "$FAKE_ROOT/var/lib/csd/db" ]; then echo migrated >"$FAKE_ROOT/var/lib/csd/db/csd.db"; fi ;;
esac
exit 0
EOF
	fake curl <<'EOF'
#!/bin/sh
echo "curl $*" >>"$FAKE_LOG"
out=""; url=""
while [ "$#" -gt 0 ]; do
	case "$1" in -o) out="$2"; shift ;; http://* | https://*) url="$1" ;; esac
	shift
done
if [ -n "$out" ]; then
	f="$FAKE_STATE/http/$(basename "$url")"
	[ -f "$f" ] || exit 22
	cp "$f" "$out"; exit 0
fi
if [ -n "${FAKE_ROOT:-}" ] && [ -L "$FAKE_ROOT/usr/lib/csd/current" ] && [ -e "$FAKE_STATE/bad-version/$(readlink "$FAKE_ROOT/usr/lib/csd/current")" ]; then exit 7; fi
exit 0
EOF
	fake dpkg-query <<'EOF'
#!/bin/sh
for p; do :; done
if grep -qx "$p" "$FAKE_STATE/pkgs"; then printf 'install ok installed'; exit 0; fi
exit 1
EOF
	fake dpkg <<'EOF'
#!/bin/sh
echo "${FAKE_DPKG_ARCH:-arm64}"
EOF
	fake apt-get <<'EOF'
#!/bin/sh
echo "apt-get $*" >>"$FAKE_LOG"
[ -e "$FAKE_STATE/apt-fail" ] && exit 100
inst=0
for a; do
	case "$a" in install) inst=1 ;; -* | update) ;; *) [ "$inst" = 1 ] && echo "$a" >>"$FAKE_STATE/pkgs" ;; esac
done
exit 0
EOF
	fake apt-cache <<'EOF'
#!/bin/sh
for p; do :; done
if grep -qx "$p" "$FAKE_STATE/unavailable" 2>/dev/null; then echo "  Candidate: (none)"; else echo "  Candidate: 1.0-1"; fi
EOF
	fake getent <<'EOF'
#!/bin/sh
case "$1" in
passwd) [ -e "$FAKE_STATE/users/$2" ] && { echo "$2:x:999:999::/x:/bin/sh"; exit 0; } ;;
group) [ -e "$FAKE_STATE/groups/$2" ] && { echo "$2:x:999:"; exit 0; } ;;
esac
exit 2
EOF
	fake useradd <<'EOF'
#!/bin/sh
echo "useradd $*" >>"$FAKE_LOG"
for u; do :; done
touch "$FAKE_STATE/users/$u"
case " $* " in *" --user-group "*) touch "$FAKE_STATE/groups/$u" ;; esac
EOF
	fake groupadd <<'EOF'
#!/bin/sh
echo "groupadd $*" >>"$FAKE_LOG"
for g; do :; done
touch "$FAKE_STATE/groups/$g"
EOF
	fake userdel <<'EOF'
#!/bin/sh
echo "userdel $*" >>"$FAKE_LOG"
rm -f "$FAKE_STATE/users/$1"
EOF
	fake groupdel <<'EOF'
#!/bin/sh
echo "groupdel $*" >>"$FAKE_LOG"
rm -f "$FAKE_STATE/groups/$1"
EOF
	fake gpasswd <<'EOF'
#!/bin/sh
echo "gpasswd $*" >>"$FAKE_LOG"
f="$FAKE_STATE/usergroups/$2"
[ -f "$f" ] && tr ' ' '\n' <"$f" | grep -vx "$3" | tr '\n' ' ' >"$f.new" && mv "$f.new" "$f"
exit 0
EOF
	fake id <<'EOF'
#!/bin/sh
if [ "$1" = -nG ]; then cat "$FAKE_STATE/usergroups/$2" 2>/dev/null || echo "$2"; exit 0; fi
if [ "$1" = -u ] && [ -n "${FAKE_UID:-}" ]; then echo "$FAKE_UID"; exit 0; fi
exec /usr/bin/id "$@"
EOF
	fake uname <<'EOF'
#!/bin/sh
if [ "$1" = -m ] && [ -n "${FAKE_UNAME_M:-}" ]; then echo "$FAKE_UNAME_M"; exit 0; fi
exec /usr/bin/uname "$@"
EOF
	fake ip <<'EOF'
#!/bin/sh
echo "ip $*" >>"$FAKE_LOG"
case "$*" in
"-4 route show default") [ -e "$FAKE_STATE/no-route" ] || echo "default via 192.0.2.1 dev eth0 proto dhcp" ;;
"-6 route show default") ;;
"-4 -o addr show dev eth0 scope global") echo "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0" ;;
"-6 -o addr show dev eth1 scope global") echo "3: eth1    inet6 2001:db8::10/64 scope global" ;;
esac
exit 0
EOF
	fake runuser <<'EOF'
#!/bin/sh
# runuser -u USER -- CMD...
echo "runuser $*" >>"$FAKE_LOG"
shift 2
[ "$1" = -- ] && shift
exec "$@"
EOF
	fake sudo <<'EOF'
#!/bin/sh
echo "sudo $*" >>"$FAKE_LOG"
if [ "$1 $2" = "-n true" ]; then exit "${FAKE_SUDO_RC:-0}"; fi
exit 0
EOF
	fake ssh <<'EOF'
#!/bin/sh
echo "ssh $*" >>"$FAKE_LOG"
case "$*" in
*"dpkg --print-architecture"*) echo "${FAKE_REMOTE_ARCH:-arm64}" ;;
*"sudo -n true"*) exit "${FAKE_SUDO_RC:-0}" ;;
esac
exit 0
EOF
	local f
	for f in chown modprobe journalctl scp make; do
		fake "$f" <<EOF
#!/bin/sh
echo "$f \$*" >>"\$FAKE_LOG"
exit 0
EOF
	done
}

# make_dist DIR VERSION: fake binaries (shell scripts) + VERSION
make_dist() {
	local d="$1" v="$2" b
	mkdir -p "$d"
	for b in csd-agent csd-broker csd-recovery; do
		printf '#!/bin/sh\n# fake %s %s\necho "%s %s"\n' "$b" "$v" "$b" "$v" >"$d/$b"
		chmod 0755 "$d/$b"
	done
	# fake csd-app: `user bootstrap` prints credentials only while no admin exists (state file)
	cat >"$d/csd-app" <<EOF
#!/bin/sh
# fake csd-app $v
if [ "\$3 \$4" = "user bootstrap" ]; then
	echo "csd-app \$*" >>"\${FAKE_LOG:-/dev/null}"
	if [ -e "\$FAKE_STATE/bootstrap-fail" ]; then echo "bootstrap: db locked" >&2; exit 1; fi
	if [ ! -e "\$FAKE_STATE/admin-exists" ]; then
		touch "\$FAKE_STATE/admin-exists"
		echo "user: admin"
		echo "password: Zq7FAKEPASSWORD1234567"
	fi
	exit 0
fi
echo "csd-app $v"
EOF
	chmod 0755 "$d/csd-app"
	cat >"$d/csdctl" <<EOF
#!/bin/sh
# fake csdctl $v
echo "csdctl \$*" >>"\${FAKE_LOG:-/dev/null}"
case "\$1" in --version) echo "csdctl $v"; exit 0 ;; pki) ;; *) exit 0 ;; esac
sub="\$2"; comp=""; sd=""
shift 2
while [ "\$#" -gt 0 ]; do
	case "\$1" in --state-dir) sd="\$2"; shift ;; *) comp="\$1" ;; esac
	shift
done
case "\$sub" in
init) mkdir -p "\$sd/pki/ca"; echo "CA \$\$" >"\$sd/pki/ca/ca.pem"; echo "CAKEY \$\$" >"\$sd/pki/ca/ca.key" ;;
issue) mkdir -p "\$sd/pki/\$comp"; for f in cert key ca; do echo "\$f-\$comp-\$\$" >"\$sd/pki/\$comp/\$f.pem"; done ;;
esac
EOF
	chmod 0755 "$d/csdctl"
	printf '%s\n' "$v" >"$d/VERSION"
}

# prepare a staging root with an OS that passes preflight
make_root() {
	local r="$1"
	mkdir -p "$r/etc" "$r/run/systemd/system" "$r/proc/device-tree" "$r/sys/fs/cgroup" "$r/dev"
	printf 'ID=debian\nVERSION_ID="13"\n' >"$r/etc/os-release"
	printf 'MemTotal:         905000 kB\n' >"$r/proc/meminfo"
	printf 'Raspberry Pi 3 Model B Rev 1.2' >"$r/proc/device-tree/model"
	printf 'cpuset cpu io pids\n' >"$r/sys/fs/cgroup/cgroup.controllers"
	: >"$r/dev/watchdog"
}

# inst ROOT ARGS...: installer in "test system" mode (paths under ROOT, fake system commands)
inst() {
	local r="$1"
	shift
	capture env PATH="$FAKES:$ORIG_PATH" CSD_TEST_SYSTEM=1 FAKE_ROOT="$r" CSD_HEALTH_STABLE_SECS=0 \
		CSD_HEALTH_POLL_SECS=0 bash "$INSTALLER" --root "$r" --arch arm64 --health-timeout 2 "$@"
}

# stage ROOT ARGS...: installer in plain staging mode (system commands skipped)
stage() {
	local r="$1"
	shift
	capture env PATH="$FAKES:$ORIG_PATH" bash "$INSTALLER" --root "$r" --arch arm64 "$@"
}

# lib CODE: source install.sh as a library (fakes on PATH) and run CODE
lib() {
	capture env PATH="$FAKES:$ORIG_PATH" CSD_INSTALL_LIB=1 bash -c ". '$INSTALLER'; $1"
}

reset_fakes
make_fakes
DIST1="$WORK/dist1/linux-arm64"
DIST2="$WORK/dist2/linux-arm64"
DIST3="$WORK/dist3/linux-arm64"
make_dist "$DIST1" 1.0.0
make_dist "$DIST2" 2.0.0
make_dist "$DIST3" 3.0.0

# =============================================================================================
section "syntax and shellcheck"
for s in "$INSTALLER" "$ESCALATE" "$DEPLOY" "$REPO/scripts/test-installer.sh"; do
	ok "bash -n $(basename "$s")" bash -n "$s"
	if command -v shellcheck >/dev/null 2>&1; then
		ok "shellcheck $(basename "$s")" shellcheck -x "$s"
	fi
done

# =============================================================================================
section "install.sh: argument parsing"
covers parse_args need_arg validate_hostport usage main
nok "unknown option rejected" bash "$INSTALLER" --bogus
out_has "unknown option message" "unknown option: --bogus"
nok "--ntp invalid" bash "$INSTALLER" --dry-run --ntp ntpd
out_has "--ntp message" "--ntp must be"
nok "--mgmt-port non-numeric" bash "$INSTALLER" --dry-run --mgmt-port https
nok "--health-timeout non-numeric" bash "$INSTALLER" --dry-run --health-timeout soon
nok "--purge without --uninstall" bash "$INSTALLER" --dry-run --purge
out_has "--purge message" "only valid with --uninstall"
nok "--mgmt-iface and --mgmt-address together" bash "$INSTALLER" --dry-run --mgmt-iface eth0 --mgmt-address 192.0.2.10:443
nok "--listen-any with --mgmt-address" bash "$INSTALLER" --dry-run --listen-any --mgmt-address 192.0.2.10:443
out_has "--listen-any conflict message" "cannot be combined"
nok "--mgmt-any with --mgmt-iface" bash "$INSTALLER" --dry-run --mgmt-any --mgmt-iface eth0
ok "--help documents --listen-any" bash -c "bash '$INSTALLER' --help | grep -q -- '--listen-any'"
nok "malformed --mgmt-address" bash "$INSTALLER" --dry-run --mgmt-address 192.0.2.10
nok "hostname --mgmt-address" bash "$INSTALLER" --dry-run --mgmt-address example.org:443
nok "--root / refused" bash "$INSTALLER" --root / --dry-run
nok "missing option value" bash "$INSTALLER" --from
out_has "missing value message" "needs a value"
ok "--help" bash "$INSTALLER" --help
out_has "help text" "Usage:"
lib 'validate_hostport "[2001:db8::1]:443" && validate_hostport "192.0.2.1:8443" && ! validate_hostport "0.0.0.0" && ! validate_hostport "[::1]"'
eq "validate_hostport ipv4/ipv6 forms" "$RC" 0

# =============================================================================================
section "install.sh: root requirement"
covers require_root
if [ "$(id -u)" != 0 ]; then
	capture env PATH="$FAKES:$ORIG_PATH" FAKE_SUDO_RC=1 bash "$INSTALLER" --from "$DIST1"
	eq "non-root without sudo fails" "$RC" 1
	out_has "prints sudo fix" "must run as root"
	out_has "prints sudoers hint" "NOPASSWD"
	: >"$FAKE_LOG"
	capture env PATH="$FAKES:$ORIG_PATH" FAKE_SUDO_RC=0 bash "$INSTALLER" --from "$DIST1"
	eq "non-root with sudo -n re-executes" "$RC" 0
	file_has "re-exec via sudo -n bash" "$FAKE_LOG" "sudo -n bash .*install.sh --from"
fi

# =============================================================================================
section "install.sh: library functions"
covers q p ts staging log info warn die run sysrun own sha256_file sha256_stdin is_url sanitize_version pki_owner
lib 'printf "%s" "$(q a "b c" "d'"'"'e")"'
eq "q quotes arguments" "$OUT" "a b\\ c d\\'e"
lib 'ROOT=/x; p /etc/csd'
eq "p prefixes staging root" "$OUT" "/x/etc/csd"
lib 'ROOT=/x; staging && echo yes; CSD_TEST_SYSTEM=1; staging || echo no'
eq "staging() honours CSD_TEST_SYSTEM" "$(printf '%s' "$OUT" | tr '\n' ' ')" "yes no"
lib 'DRY_RUN=1; run touch /nonexistent/x; sysrun false; own -R root:root /nonexistent'
eq "dry-run run/sysrun/own do nothing" "$RC" 0
out_has "dry-run prints actions" "\[dry-run\] touch /nonexistent/x"
lib 'ROOT=/x; sysrun false; own root:root /nonexistent; info hi; warn careful'
eq "staging skips sysrun/own" "$RC" 0
out_has "staging skip message" "\[staging\] skip: false"
out_has "warn level" "WARN  careful"
lib 'die boom; echo after'
eq "die exits 1" "$RC" 1
out_lacks "die stops execution" "after"
lib 'run chown root:root /nonexistent-csd-test-path'
eq "run executes (fake chown via PATH)" "$RC" 0
lib 'printf abc >"'"$WORK"'/h"; a=$(sha256_file "'"$WORK"'/h"); b=$(printf abc | sha256_stdin); [ "$a" = "$b" ] && echo "$a"'
eq "sha256_file == sha256_stdin" "$OUT" "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
lib 'is_url https://example.org/x.tar.gz && is_url http://e/x && ! is_url /tmp/x.tar.gz'
eq "is_url" "$RC" 0
lib 'sanitize_version "1.2.3+dirty"; echo; sanitize_version "a b/c"'
eq "sanitize_version" "$(printf '%s' "$OUT" | tr '\n' ' ')" "1.2.3+dirty a_b_c"
lib 'printf "%s %s %s %s" "$(pki_owner agent)" "$(pki_owner broker)" "$(pki_owner app)" "$(pki_owner recovery)"'
eq "pki_owner" "$OUT" "root:root csd:csd csd:csd root:root"

covers ensure_dir install_file write_content remove_path link_target set_link detect_tools cleanup
L="$WORK/libfs"
mkdir -p "$L"
lib 'ROOT='"$L"'; detect_tools; ensure_dir /a/b 0750 root:root; printf x >"'"$WORK"'/src";
     install_file "'"$WORK"'/src" /a/f 0640 root:root; echo "c1=$FILE_CHANGED";
     install_file "'"$WORK"'/src" /a/f 0640 root:root; echo "c2=$FILE_CHANGED";
     write_content /a/w 0644 root:root hello; echo "w1=$FILE_CHANGED";
     write_content /a/w 0644 root:root hello; echo "w2=$FILE_CHANGED";
     set_link v1 /a/cur; set_link v2 /a/cur; echo "link=$(link_target /a/cur)";
     remove_path /a/w; t=$TMP_DIR; cleanup; [ ! -d "$t" ] && echo cleaned'
out_has "install_file changed first" "c1=1"
out_has "install_file unchanged second" "c2=0"
out_has "write_content changed first" "w1=1"
out_has "write_content unchanged second" "w2=0"
out_has "set_link replaces link" "link=v2"
out_has "cleanup removes TMP_DIR" "cleaned"
absent "remove_path" "$L/a/w"
eq "ensure_dir mode" "$(mode_of "$L/a/b")" "drwxr-x---"
eq "install_file mode" "$(mode_of "$L/a/f")" "-rw-r-----"

covers detect_arch
lib 'ARCH_OVERRIDE=armhf; ROOT=/x; detect_arch; echo "$ARCH $DIST_NAME"'
out_has "armhf -> armv7" "armv7 linux-armv7"
capture env PATH="$FAKES:$ORIG_PATH" CSD_INSTALL_LIB=1 FAKE_DPKG_ARCH=amd64 bash -c ". '$INSTALLER'; detect_arch; echo \$ARCH"
out_has "dpkg amd64 -> amd64" "amd64"
capture env PATH="$FAKES:$ORIG_PATH" CSD_INSTALL_LIB=1 FAKE_DPKG_ARCH=armhf FAKE_UNAME_M=armv6l bash -c ". '$INSTALLER'; detect_arch"
eq "ARMv6 CPU refused" "$RC" 1
out_has "ARMv6 message" "ARMv6"
lib 'ARCH_OVERRIDE=mips; detect_arch'
eq "unsupported arch refused" "$RC" 1

covers iface_address resolve_mgmt_address is_wildcard_address
lib 'resolve_mgmt_address; echo "addr=$MGMT_ADDRESS"'
out_has "default route iface address" "addr=192.0.2.10:443"
out_has "DHCP warning" "DHCP"
lib 'MGMT_IFACE=eth1; MGMT_PORT=8443; resolve_mgmt_address; echo "addr=$MGMT_ADDRESS"'
out_has "IPv6 iface address" "addr=\[2001:db8::10\]:8443"
lib 'MGMT_IFACE=wlan9; resolve_mgmt_address'
eq "iface without address refused" "$RC" 1
touch "$FAKE_STATE/no-route"
lib 'resolve_mgmt_address'
eq "no default route refused (never 0.0.0.0)" "$RC" 1
out_has "no default route message" "no default route"
rm -f "$FAKE_STATE/no-route"
lib 'MGMT_ADDRESS=0.0.0.0:443; resolve_mgmt_address'
out_has "explicit 0.0.0.0 warns" "ALL interfaces"
lib 'ROOT=/x; resolve_mgmt_address'
eq "staging without --mgmt-address refused" "$RC" 1

covers pkg_installed pkg_available ntp_wanted_chrony install_deps
reset_fakes
echo uhubctl >"$FAKE_STATE/unavailable"
lib 'install_deps'
eq "install_deps ok" "$RC" 0
file_has "apt-get --no-install-recommends" "$FAKE_LOG" "apt-get -q install -y --no-install-recommends"
file_has "installs dnsmasq-base" "$FAKE_LOG" "dnsmasq-base"
file_lacks "never installs dnsmasq service package" "$FAKE_LOG" " dnsmasq "
file_has "installs chrony by default" "$FAKE_LOG" "chrony"
file_lacks "skips unavailable uhubctl" "$FAKE_LOG" "uhubctl"
out_has "optional package message" "optional package uhubctl not available"
: >"$FAKE_LOG"
lib 'install_deps'
file_lacks "second install_deps installs nothing" "$FAKE_LOG" "apt-get"
reset_fakes
echo ntpsec >"$FAKE_STATE/pkgs"
lib 'ntp_wanted_chrony && echo chrony || echo keep'
out_has "auto keeps ntpsec" "keep"
lib 'NTP_MODE=chrony; ntp_wanted_chrony && echo chrony'
out_has "--ntp chrony forces" "chrony"
lib 'NTP_MODE=keep; ntp_wanted_chrony || echo keep'
out_has "--ntp keep" "keep"
lib 'pkg_installed ntpsec && ! pkg_installed hostapd && pkg_available rfkill'
eq "pkg_installed/pkg_available" "$RC" 0
lib 'SKIP_DEPS=1; install_deps'
out_has "--skip-deps reports missing" "missing packages"
file_lacks "--skip-deps runs no apt" "$FAKE_LOG" "apt-get"
touch "$FAKE_STATE/apt-fail"
lib 'install_deps'
eq "apt failure is fatal" "$RC" 1
out_has "apt failure hint" "skip-deps"
rm -f "$FAKE_STATE/apt-fail"

covers has_rtc
reset_fakes
RTCR="$WORK/rtcroot"
mkdir -p "$RTCR/sys/class/rtc"
lib "ROOT='$RTCR'; CSD_TEST_SYSTEM=1; install_deps"
file_has "installs traceroute" "$FAKE_LOG" " traceroute"
file_has "installs python3 by default" "$FAKE_LOG" " python3"
file_has "no RTC: installs fake-hwclock" "$FAKE_LOG" " fake-hwclock"
lib "ROOT='$RTCR'; has_rtc"
eq "has_rtc false without rtc devices" "$RC" 1
reset_fakes
: >"$RTCR/sys/class/rtc/rtc0"
lib "ROOT='$RTCR'; CSD_TEST_SYSTEM=1; WITH_PYTHON=0; install_deps"
file_lacks "RTC present: no fake-hwclock" "$FAKE_LOG" "fake-hwclock"
file_lacks "--no-python: no python3" "$FAKE_LOG" "python3"
file_has "still installs traceroute" "$FAKE_LOG" " traceroute"
# Offline upgrade of an older install: only the newer "soft" packages are missing and apt fails.
reset_fakes
for p in tcpdump dnsmasq-base hostapd nftables iw iproute2 util-linux ca-certificates openssh-client chrony uhubctl rfkill; do
	echo "$p" >>"$FAKE_STATE/pkgs"
done
touch "$FAKE_STATE/apt-fail"
lib "ROOT='$RTCR'; CSD_TEST_SYSTEM=1; install_deps"
eq "missing soft packages do not fail an offline install" "$RC" 0
out_has "soft package warning" "could not install traceroute python3"
rm -f "$FAKE_STATE/apt-fail"

covers valid_pubkey install_trust_key ensure_trust_keys
KEYS="$WORK/keys"
mkdir -p "$KEYS" "$WORK/keybundle/deploy/keys"
KEYB64="RWQ$(printf 'A%.0s' $(seq 1 53))"
printf 'untrusted comment: minisign public key 0123456789ABCDEF\n%s\n' "$KEYB64" >"$KEYS/release.pub"
printf '%s\n' "$KEYB64" >"$KEYS/bare key.pub"
printf 'untrusted comment: minisign encrypted secret key\n%s\n' "$KEYB64" >"$KEYS/secret.pub"
printf '%s\n%s\n' "$KEYB64" "$KEYB64" >"$KEYS/two.pub"
printf 'untrusted comment: x\nnot a key\n' >"$KEYS/junk.pub"
printf '%s\nextra line\n' "$KEYB64" >"$KEYS/extra.pub"
ln -sf "$KEYS/release.pub" "$KEYS/link.pub"
lib "valid_pubkey '$KEYS/release.pub' && valid_pubkey '$KEYS/bare key.pub'"
eq "valid_pubkey accepts minisign public keys" "$RC" 0
for k in secret two junk extra link missing; do
	lib "valid_pubkey '$KEYS/$k.pub'"
	eq "valid_pubkey refuses $k" "$RC" 1
done
TR="$WORK/trustroot"
lib "ROOT='$TR'; TRUST_KEYS='$KEYS/release.pub
$KEYS/bare key.pub
'; ensure_dir \"\$TRUST_DIR\" 0755 root:root; ensure_trust_keys"
eq "ensure_trust_keys with --trust-key" "$RC" 0
eq "trust key mode 0644" "$(mode_of "$TR/etc/csd/trusted-keys/release.pub")" "-rw-r--r--"
eq "trust dir mode 0755" "$(mode_of "$TR/etc/csd/trusted-keys")" "drwxr-xr-x"
exists "key name sanitised" "$TR/etc/csd/trusted-keys/bare_key.pub"
lib "ROOT='$TR'; TRUST_KEYS='$KEYS/junk.pub'; ensure_trust_keys"
eq "invalid --trust-key is fatal" "$RC" 1
out_has "invalid key message" "not a minisign public key"
cp "$KEYS/release.pub" "$WORK/keybundle/deploy/keys/project.pub"
TR2="$WORK/trustroot2"
lib "ROOT='$TR2'; ensure_trust_keys"
out_has "warns without any key" "no update signing key"
lib "ROOT='$TR2'; BUNDLE_DIR='$WORK/keybundle'; ensure_trust_keys"
exists "bundle key installed on first install" "$TR2/etc/csd/trusted-keys/project.pub"
cp "$KEYS/release.pub" "$WORK/keybundle/deploy/keys/sneaky.pub"
lib "ROOT='$TR2'; BUNDLE_DIR='$WORK/keybundle'; ensure_trust_keys"
absent "bundle keys ignored once a key is trusted" "$TR2/etc/csd/trusted-keys/sneaky.pub"

covers ensure_users strip_groups
reset_fakes
echo "csd-shell dialout sudo users" >"$FAKE_STATE/usergroups/csd-shell"
lib 'ensure_users'
file_has "creates csd group" "$FAKE_LOG" "groupadd --system csd"
file_has "csd is nologin" "$FAKE_LOG" "useradd --system --gid csd .*nologin.* csd$"
file_has "csd-shell has a login shell" "$FAKE_LOG" "useradd --system --user-group --home-dir /var/lib/csd-shell --create-home --shell /bin/bash"
file_has "csd-shell removed from dialout" "$FAKE_LOG" "gpasswd -d csd-shell dialout"
file_has "csd-shell removed from sudo" "$FAKE_LOG" "gpasswd -d csd-shell sudo"
: >"$FAKE_LOG"
lib 'ensure_users'
file_lacks "ensure_users idempotent" "$FAKE_LOG" "useradd"

covers mask_conflicting_units
reset_fakes
M="$WORK/maskroot"
mkdir -p "$M/var/lib/csd/installer"
capture env PATH="$FAKES:$ORIG_PATH" CSD_INSTALL_LIB=1 CSD_TEST_SYSTEM=1 bash -c ". '$INSTALLER'; ROOT='$M'; mask_conflicting_units; mask_conflicting_units"
exists "hostapd masked" "$FAKE_STATE/masked/hostapd.service"
exists "dnsmasq masked" "$FAKE_STATE/masked/dnsmasq.service"
eq "mask record written once" "$(wc -l <"$M/var/lib/csd/installer/masked-units" | tr -d ' ')" 2

covers verify_tarball extract_tarball fetch
T="$WORK/tar"
mkdir -p "$T/src/bundle-x"
echo hi >"$T/src/bundle-x/file"
(cd "$T/src" && tar -czf "$T/b.tar.gz" bundle-x)
lib 'TMP_DIR='"$T"'/tmp; mkdir -p "$TMP_DIR"; d=$(extract_tarball "'"$T"'/b.tar.gz"); cat "$d/file"'
eq "extract_tarball returns single top dir" "$OUT" "hi"
lib 'verify_tarball "'"$T"'/b.tar.gz" /nonexistent'
eq "verify_tarball without checksum fails" "$RC" 1
lib 'SHA256=deadbeef; verify_tarball "'"$T"'/b.tar.gz" ""'
eq "verify_tarball mismatch fails" "$RC" 1
out_has "mismatch message" "checksum mismatch"
lib 'h=$(sha256_file "'"$T"'/b.tar.gz"); printf "%s  b.tar.gz\n" "$h" >"'"$T"'/SUMS"; verify_tarball "'"$T"'/b.tar.gz" "'"$T"'/SUMS"'
eq "verify_tarball via SHA256SUMS" "$RC" 0
lib 'NO_VERIFY=1; verify_tarball "'"$T"'/b.tar.gz" ""'
out_has "--no-verify warns" "verification disabled"
cp "$T/b.tar.gz" "$FAKE_STATE/http/b.tar.gz"
lib 'fetch https://downloads.example.org/b.tar.gz "'"$T"'/dl" && cmp "'"$T"'/dl" "'"$T"'/b.tar.gz"'
eq "fetch via curl" "$RC" 0

covers config_mgmt_address http_health print_url confirm unit_restarts record_get prune_backups
C="$WORK/cfgroot"
mkdir -p "$C/etc/csd" "$C/var/lib/csd/backups"
printf 'app:\n  listeners:\n    - { service: web, address: "192.0.2.10:8443", tls: self-signed }\n' >"$C/etc/csd/csd.yaml"
lib 'ROOT='"$C"'; config_mgmt_address'
eq "config_mgmt_address parses listener" "$OUT" "192.0.2.10:8443"
lib 'ROOT='"$C"'; print_url'
out_has "print_url with port" "https://192.0.2.10:8443/"
lib 'http_health 0.0.0.0:443'
file_has "http_health maps 0.0.0.0 to loopback" "$FAKE_LOG" "https://127.0.0.1:443/api/v1/health"
lib 'unit_restarts csd-app.service'
eq "unit_restarts" "$OUT" "0"
printf 'from=1.0.0\nto=2.0.0\nbackup=/var/lib/csd/backups/x.tar.gz\n' >"$C/var/lib/csd/backups/last-upgrade"
lib 'ROOT='"$C"'; record_get from; record_get backup'
eq "record_get" "$(printf '%s' "$OUT" | tr '\n' ' ')" "1.0.0 /var/lib/csd/backups/x.tar.gz"
for i in 1 2 3 4 5 6 7; do : >"$C/var/lib/csd/backups/pre-upgrade-2026010${i}T000000Z.tar.gz"; done
lib 'prune_backups "'"$C"'/var/lib/csd/backups" pre-upgrade'
eq "prune_backups keeps 5" "$(find "$C/var/lib/csd/backups" -name 'pre-upgrade-*' | wc -l | tr -d ' ')" 5
absent "prune_backups removes oldest" "$C/var/lib/csd/backups/pre-upgrade-20260101T000000Z.tar.gz"
lib 'confirm "really?" </dev/null'
eq "confirm fails without tty/--yes" "$RC" 1
lib 'ASSUME_YES=1; confirm "really?"'
eq "confirm --yes" "$RC" 0

covers preflight pf_fail
P="$WORK/pfroot"
make_root "$P"
lib 'ROOT='"$P"'; CSD_TEST_SYSTEM=1; preflight'
eq "preflight passes on Debian 13" "$RC" 0
out_has "Pi 3 RAM warning" "Raspberry Pi 3"
out_has "cgroup memory warning" "cgroup memory controller"
printf 'ID=debian\nVERSION_ID="11"\n' >"$P/etc/os-release"
lib 'ROOT='"$P"'; preflight'
eq "Debian 11 refused" "$RC" 1
lib 'ROOT='"$P"'; FORCE=1; preflight'
eq "--force overrides preflight" "$RC" 0
printf 'ID=ubuntu\nVERSION_ID="20.04"\n' >"$P/etc/os-release"
lib 'ROOT='"$P"'; preflight'
eq "Ubuntu 20.04 refused" "$RC" 1
printf 'ID=fedora\nVERSION_ID="40"\n' >"$P/etc/os-release"
lib 'ROOT='"$P"'; preflight'
eq "non-Debian refused" "$RC" 1
printf 'ID=ubuntu\nVERSION_ID="24.04"\n' >"$P/etc/os-release"
printf 'MemTotal:         400000 kB\n' >"$P/proc/meminfo"
lib 'ROOT='"$P"'; CSD_TEST_SYSTEM=1; preflight'
eq "too little RAM refused" "$RC" 1
rm -rf "$P/run/systemd"
printf 'MemTotal:         905000 kB\n' >"$P/proc/meminfo"
lib 'ROOT='"$P"'; CSD_TEST_SYSTEM=1; preflight'
eq "no systemd refused" "$RC" 1

# =============================================================================================
section "install.sh: dry-run"
covers setup_logging
reset_fakes
D="$WORK/dryroot"
stage "$D" --dry-run --from "$DIST1" --mgmt-address 192.0.2.10:443
eq "dry-run succeeds" "$RC" 0
absent "dry-run creates nothing" "$D"
out_has "dry-run prints copy" "\[dry-run\] cp"
out_has "dry-run prints config" "\[dry-run\] write .*csd.yaml"
out_has "dry-run prints pki init" "\[dry-run\] .*csdctl pki init"
file_lacks "dry-run runs no csdctl pki" "$FAKE_LOG" "csdctl pki"
capture env PATH="$FAKES:$ORIG_PATH" bash "$INSTALLER" --dry-run --force --arch arm64 --from "$DIST1" --mgmt-address 192.0.2.10:443
eq "dry-run without --root and without root privileges" "$RC" 0
file_lacks "real dry-run calls no systemctl changes" "$FAKE_LOG" "systemctl \(start\|enable\|mask\)"

# =============================================================================================
section "install.sh: --listen-any / --mgmt-any (wildcard listener)"
reset_fakes
LA="$WORK/stage-listen-any"
stage "$LA" --from "$DIST1" --listen-any
eq "--listen-any install succeeds" "$RC" 0
out_has "--listen-any warns about no login" "no login"
file_has "wildcard listener written" "$LA/etc/csd/csd.yaml" 'address: "\[::\]:443"'
file_has "wildcard listener has allow_any" "$LA/etc/csd/csd.yaml" 'allow_any: true'
file_has "wildcard comment says no authentication" "$LA/etc/csd/csd.yaml" 'NO authentication'
LA2="$WORK/stage-mgmt-any"
stage "$LA2" --from "$DIST1" --mgmt-any --mgmt-port 8443
eq "--mgmt-any alias succeeds" "$RC" 0
file_has "alias honours --mgmt-port" "$LA2/etc/csd/csd.yaml" 'address: "\[::\]:8443"'
file_has "alias sets allow_any" "$LA2/etc/csd/csd.yaml" 'allow_any: true'
LA3="$WORK/stage-explicit-any"
stage "$LA3" --from "$DIST1" --mgmt-address 0.0.0.0:443
file_has "explicit 0.0.0.0 gets allow_any" "$LA3/etc/csd/csd.yaml" 'allow_any: true'
stage "$LA" --from "$DIST1" --listen-any --force
out_has "existing config: --listen-any ignored" "ignored"
lib 'is_wildcard_address "[::]:443"'
eq "is_wildcard_address [::]" "$RC" 0
lib 'is_wildcard_address 192.0.2.10:443'
eq "is_wildcard_address specific" "$RC" 1

# =============================================================================================
section "install.sh: staging (--root)"
reset_fakes
S="$WORK/stageroot"
stage "$S" --from "$DIST1" --mgmt-address 192.0.2.10:443
eq "staging install succeeds" "$RC" 0
exists "binary installed" "$S/usr/lib/csd/1.0.0/bin/csd-agent"
eq "current symlink" "$(readlink "$S/usr/lib/csd/current")" "1.0.0"
eq "/usr/local/bin link" "$(readlink "$S/usr/local/bin/csdctl")" "/usr/lib/csd/current/bin/csdctl"
exists "units installed" "$S/etc/systemd/system/csd-agent.service"
file_has "agent may open /dev/vcio (vcgencmd)" "$S/etc/systemd/system/csd-agent.service" "DeviceAllow=/dev/vcio rw"
exists "escalate unit installed" "$S/etc/systemd/system/csd-escalate@.service"
exists "safe recovery copy" "$S/usr/lib/csd/recovery/csd-recovery"
exists "safe escalate copy" "$S/usr/lib/csd/recovery/csd-escalate.sh"
file_has "config has mgmt listener" "$S/etc/csd/csd.yaml" 'address: "192.0.2.10:443"'
file_lacks "config never 0.0.0.0" "$S/etc/csd/csd.yaml" "0.0.0.0"
file_lacks "explicit address has no allow_any" "$S/etc/csd/csd.yaml" "allow_any"
eq "config mode 0640" "$(mode_of "$S/etc/csd/csd.yaml")" "-rw-r-----"
exists "pki CA created" "$S/var/lib/csd/pki/ca/ca.pem"
exists "pki broker cert" "$S/var/lib/csd/pki/broker/cert.pem"
eq "pki key mode 0600" "$(mode_of "$S/var/lib/csd/pki/app/key.pem")" "-rw-------"
eq "pki/ca dir mode 0700" "$(mode_of "$S/var/lib/csd/pki/ca")" "drwx------"
eq "vault mode 0700" "$(mode_of "$S/var/lib/csd/vault")" "drwx------"
eq "agent system dir root-only" "$(mode_of "$S/var/lib/csd/system")" "drwx------"
eq "trusted-keys dir 0755" "$(mode_of "$S/etc/csd/trusted-keys")" "drwxr-xr-x"
exists "app dir for self-signed TLS" "$S/var/lib/csd/app/tls"
exists "ssh dir for known_hosts" "$S/var/lib/csd/ssh"
exists "csdctl certificate issued" "$S/var/lib/csd/pki/csdctl/cert.pem"
exists "files/pcap dir" "$S/var/lib/csd/files/pcap"
exists "modules-load.d" "$S/etc/modules-load.d/csd.conf"
absent "no watchdog conf without /dev/watchdog" "$S/etc/systemd/system.conf.d/csd-watchdog.conf"
exists "install log" "$S/var/log/csd-install.log"
file_lacks "staging runs no systemctl" "$FAKE_LOG" "systemctl"
file_lacks "staging runs no apt" "$FAKE_LOG" "apt-get"
file_lacks "staging runs no useradd" "$FAKE_LOG" "useradd"
SNAP1="$(snapshot "$S")"
stage "$S" --from "$DIST1" --mgmt-address 192.0.2.10:443
eq "staging re-install succeeds" "$RC" 0
SNAP2="$(snapshot "$S")"
if [ "$SNAP1" = "$SNAP2" ]; then pass "staging re-install changes nothing"; else fail "staging re-install changes nothing" "$(diff <(printf '%s\n' "$SNAP1") <(printf '%s\n' "$SNAP2") || true)"; fi
out_has "config left untouched message" "leaving it untouched"
stage "$S" --dry-run --from "$DIST1"
SNAP3="$(snapshot "$S")"
eq "dry-run on installed root changes nothing" "$SNAP3" "$SNAP2"
stage "$WORK/stage-tk" --from "$DIST1" --mgmt-address 192.0.2.10:443 --trust-key "$KEYS/release.pub" --no-python --with-python
eq "install with --trust-key" "$RC" 0
exists "--trust-key installed" "$WORK/stage-tk/etc/csd/trusted-keys/release.pub"
stage "$WORK/stage-tk2" --from "$DIST1" --mgmt-address 192.0.2.10:443 --trust-key
eq "--trust-key needs a value" "$RC" 1
stage "$S" --from "$WORK/dist1/linux-amd64-missing" --mgmt-address 192.0.2.10:443
eq "missing source refused" "$RC" 1
mkdir -p "$WORK/wrong/linux-amd64"
cp "$DIST1"/* "$WORK/wrong/linux-amd64/"
stage "$S" --from "$WORK/wrong/linux-amd64"
eq "wrong-arch dist refused" "$RC" 1
out_has "wrong-arch message" "bundle is for amd64"

# =============================================================================================
section "install.sh: install in test-system mode (users, apt, systemd, health)"
covers prepare_common resolve_source compute_manifest determine_version ensure_users ensure_dirs \
	install_version_dir install_links install_units apply_sd_notify_dropins promote_safe_copies \
	switch_current prune_versions ensure_config ensure_pki ensure_modules ensure_watchdog \
	integrate_host start_services health_wait do_install
reset_fakes
R="$WORK/sysroot"
make_root "$R"
inst "$R" --from "$DIST1" --mgmt-address 192.0.2.10:443
eq "install succeeds" "$RC" 0
out_has "prints URL" "https://192.0.2.10/"
file_has "users created" "$FAKE_LOG" "useradd --system --gid csd"
file_has "packages installed" "$FAKE_LOG" "apt-get -q install"
file_has "hostapd masked" "$FAKE_LOG" "systemctl mask hostapd.service"
file_has "dnsmasq masked" "$FAKE_LOG" "systemctl mask dnsmasq.service"
file_has "modprobe usbserial" "$FAKE_LOG" "modprobe -a usbserial cdc_acm"
file_has "daemon-reload" "$FAKE_LOG" "systemctl daemon-reload"
file_has "watchdog daemon-reexec" "$FAKE_LOG" "systemctl daemon-reexec"
file_has "services enabled" "$FAKE_LOG" "systemctl enable csd.target"
file_has "stack started" "$FAKE_LOG" "systemctl start csd.target"
file_has "pki broker chowned to csd" "$FAKE_LOG" "chown -R csd:csd .*/pki/broker"
file_has "pki ca chowned to root" "$FAKE_LOG" "chown -R root:root .*/pki/ca"
file_has "watchdog conf" "$R/etc/systemd/system.conf.d/csd-watchdog.conf" "RuntimeWatchdogSec=14s"
file_has "health checked over https" "$FAKE_LOG" "curl -fsk --max-time 5 https://192.0.2.10:443/api/v1/health"
eq "installed version" "$(cat "$R/usr/lib/csd/current/VERSION")" "1.0.0"
covers bootstrap_auth
LOGF="$R/var/log/csd-install.log"
file_has "fresh install: bootstrap run as csd user" "$FAKE_LOG" "runuser -u csd -- .*/usr/lib/csd/current/bin/csd-app --config .*/etc/csd/csd.yaml user bootstrap"
out_has "fresh install: summary shows username" "username: admin"
out_has "fresh install: summary shows password" "password: Zq7FAKEPASSWORD1234567"
out_has "fresh install: change-at-first-login note" "Change the password at first login"
out_has "fresh install: API token note" "API token"
file_lacks "password not in install log" "$LOGF" "Zq7FAKEPASSWORD1234567"
file_lacks "password not in fake command log" "$FAKE_LOG" "Zq7FAKEPASSWORD1234567"
file_has "install log notes credentials not logged" "$LOGF" "not logged"
if grep -rq "Zq7FAKEPASSWORD1234567" "$R/var" "$R/etc" 2>/dev/null; then fail "password leaked into files under root"; else pass "password not in any file under root"; fi
covers set_maintenance
file_has "maintenance flag present while services start" "$FAKE_LOG" "maintenance=on during start csd.target"
absent "maintenance flag removed on exit" "$R/var/lib/csd/watchdog/maintenance"
CERT1="$(cat "$R/var/lib/csd/pki/app/cert.pem")"
echo "# user edit" >>"$R/etc/csd/csd.yaml"
SNAP1="$(snapshot "$R")"
: >"$FAKE_LOG"
inst "$R" --from "$DIST1" --mgmt-address 192.0.2.10:443
eq "re-install succeeds" "$RC" 0
out_lacks "re-install: no password when admin exists" "password:"
out_has "re-install: login enabled one-liner" "login is enabled"
SNAP2="$(snapshot "$R")"
if [ "$SNAP1" = "$SNAP2" ]; then pass "re-install changes no files"; else fail "re-install changes no files" "$(diff <(printf '%s\n' "$SNAP1") <(printf '%s\n' "$SNAP2") || true)"; fi
file_has "user config edit preserved" "$R/etc/csd/csd.yaml" "# user edit"
eq "certs not re-issued" "$(cat "$R/var/lib/csd/pki/app/cert.pem")" "$CERT1"
file_lacks "re-install: no daemon-reload" "$FAKE_LOG" "daemon-reload"
file_lacks "re-install: no restart" "$FAKE_LOG" "systemctl restart"
file_lacks "re-install: no pki" "$FAKE_LOG" "csdctl pki"
file_lacks "re-install: no apt" "$FAKE_LOG" "apt-get"
file_lacks "re-install: no useradd" "$FAKE_LOG" "useradd"
inst "$R" --from "$DIST1" --reissue-certs
eq "--reissue-certs succeeds" "$RC" 0
file_has "--reissue-certs issues" "$FAKE_LOG" "csdctl pki issue app"
inst "$R" --from "$DIST1" --no-sd-notify
file_has "--no-sd-notify drop-in" "$R/etc/systemd/system/csd-app.service.d/10-no-sd-notify.conf" "Type=exec"
inst "$R" --from "$DIST1" --sd-notify
absent "--sd-notify removes drop-in" "$R/etc/systemd/system/csd-app.service.d/10-no-sd-notify.conf"
touch "$FAKE_STATE/down/csd-broker.service"
inst "$R" --from "$DIST1"
eq "unhealthy install fails" "$RC" 1
out_has "unhealthy message" "not healthy"
file_has "journal shown on failure" "$FAKE_LOG" "journalctl --no-pager -n 15 -u csd-broker.service"
rm -f "$FAKE_STATE/down/csd-broker.service"
inst "$R" --from "$DIST1" --no-start
eq "--no-start succeeds" "$RC" 0
out_has "--no-start message" "not starting"

# =============================================================================================
section "install.sh: upgrade, auto-rollback, rollback, prune"
covers do_upgrade do_upgrade_after_prepare do_install_fresh_after_prepare backup_state \
	restore_backup restart_stack do_rollback
echo "v1data" >"$R/var/lib/csd/db/csd.db"
: >"$FAKE_LOG"
inst "$R" --upgrade --from "$DIST2"
eq "upgrade succeeds" "$RC" 0
file_has "upgrade: bootstrap run as csd user" "$FAKE_LOG" "runuser -u csd -- .*/usr/lib/csd/current/bin/csd-app --config .*/etc/csd/csd.yaml user bootstrap"
out_has "upgrade: login enabled when admin exists" "login is enabled"
rm -f "$FAKE_STATE/admin-exists"
inst "$R" --upgrade --from "$DIST2"
out_has "same-version upgrade: password shown when no admin" "password: Zq7FAKEPASSWORD1234567"
file_lacks "same-version upgrade: password not in log" "$LOGF" "Zq7FAKEPASSWORD1234567"
touch "$FAKE_STATE/bootstrap-fail"
inst "$R" --upgrade --from "$DIST2"
eq "failed bootstrap does not fail the install" "$RC" 0
out_has "failed bootstrap warns" "admin bootstrap FAILED"
out_has "failed bootstrap gives manual command" "sudo -u csd csd-app --config /etc/csd/csd.yaml user bootstrap"
rm -f "$FAKE_STATE/bootstrap-fail"
eq "current -> 2.0.0" "$(readlink "$R/usr/lib/csd/current")" "2.0.0"
eq "previous -> 1.0.0" "$(readlink "$R/usr/lib/csd/previous")" "1.0.0"
file_has "upgrade stops db writers before backup" "$FAKE_LOG" "systemctl stop csd-app.service csd-broker.service"
file_has "upgrade restarts stack" "$FAKE_LOG" "systemctl restart csd.target"
file_has "maintenance flag during upgrade restart" "$FAKE_LOG" "maintenance=on during restart csd.target"
BK="$(find "$R/var/lib/csd/backups" -name 'pre-upgrade-*.tar.gz' | head -n1)"
exists "pre-upgrade backup" "$BK"
if tar -tzf "$BK" | grep -q 'var/lib/csd/db/csd.db'; then pass "backup contains db"; else fail "backup contains db"; fi
if tar -tzf "$BK" | grep -q 'etc/csd/csd.yaml'; then pass "backup contains config"; else fail "backup contains config"; fi
file_has "last-upgrade record" "$R/var/lib/csd/backups/last-upgrade" "from=1.0.0"
eq "safe recovery promoted" "$(cat "$R/usr/lib/csd/recovery/VERSION")" "2.0.0"
echo "v2data" >"$R/var/lib/csd/db/csd.db"
inst "$R" --rollback
eq "rollback succeeds" "$RC" 0
eq "rollback: current -> 1.0.0" "$(readlink "$R/usr/lib/csd/current")" "1.0.0"
eq "rollback: previous -> 2.0.0" "$(readlink "$R/usr/lib/csd/previous")" "2.0.0"
file_has "rollback restores db snapshot" "$R/var/lib/csd/db/csd.db" "v1data"
if find "$R/var/lib/csd/backups" -name 'pre-rollback-*.tar.gz' | grep -q .; then pass "pre-rollback backup"; else fail "pre-rollback backup"; fi
inst "$R" --rollback
eq "rollback of rollback" "$(readlink "$R/usr/lib/csd/current")" "2.0.0"
out_has "no matching record keeps db" "keeping the current database"
# a plain install of a newer bundle is promoted to an upgrade
inst "$R" --from "$DIST3"
eq "install of newer version upgrades" "$RC" 0
out_has "promoted to upgrade" "performing an upgrade"
absent "prune keeps current+previous only" "$R/usr/lib/csd/1.0.0"
exists "previous kept" "$R/usr/lib/csd/2.0.0"
# bad upgrade -> automatic rollback with data restore
echo "v3data" >"$R/var/lib/csd/db/csd.db"
make_dist "$WORK/dist4/linux-arm64" 4.0.0
touch "$FAKE_STATE/bad-version/4.0.0"
inst "$R" --upgrade --from "$WORK/dist4/linux-arm64"
eq "bad upgrade exits non-zero" "$RC" 1
out_has "bad upgrade rolled back" "was rolled back to 3.0.0"
eq "auto-rollback current -> 3.0.0" "$(readlink "$R/usr/lib/csd/current")" "3.0.0"
file_has "auto-rollback restores pre-upgrade db" "$R/var/lib/csd/db/csd.db" "v3data"
eq "safe recovery not promoted by bad upgrade" "$(cat "$R/usr/lib/csd/recovery/VERSION")" "3.0.0"
# same label, different content -> +hash version
make_dist "$WORK/dist3b/linux-arm64" 3.0.0
echo "# changed" >>"$WORK/dist3b/linux-arm64/csd-app"
inst "$R" --from "$WORK/dist3b/linux-arm64"
eq "same label new content installs" "$RC" 0
case "$(readlink "$R/usr/lib/csd/current")" in 3.0.0+*) pass "content-hash suffix version" ;; *) fail "content-hash suffix version (got $(readlink "$R/usr/lib/csd/current"))" ;; esac
# upgrade on an empty root is a fresh install
R2="$WORK/sysroot2"
make_root "$R2"
inst "$R2" --upgrade --from "$DIST1" --mgmt-address 192.0.2.10:443
eq "--upgrade on empty system installs" "$RC" 0
out_has "fresh install message" "fresh install"
inst "$R2" --upgrade --from "$DIST1"
eq "--upgrade same version re-applies" "$RC" 0
out_has "same version message" "already the current version"
R3="$WORK/sysroot3"
make_root "$R3"
inst "$R3" --rollback
eq "rollback without install fails" "$RC" 1
inst "$R3" --from "$DIST1" --mgmt-address 192.0.2.10:443
inst "$R3" --rollback
eq "rollback without previous fails" "$RC" 1
out_has "no previous message" "no previous version"

# =============================================================================================
section "install.sh: tarball and URL sources"
covers stage_bundle version_string
B="$WORK/bundle"
mkdir -p "$WORK/fakerepo/dist"
cp -R "$REPO/installer" "$REPO/deploy" "$WORK/fakerepo/"
mkdir -p "$WORK/fakerepo/scripts"
cp "$REPO/scripts/csd-escalate.sh" "$WORK/fakerepo/scripts/"
cp -R "$DIST2" "$WORK/fakerepo/dist/linux-arm64"
capture env CSD_DEPLOY_LIB=1 CSD_REPO_DIR="$WORK/fakerepo" bash -c ". '$DEPLOY'; stage_bundle linux-arm64 '$B/csd-2.0.0-linux-arm64'"
eq "stage_bundle" "$RC" 0
exists "bundle has installer" "$B/csd-2.0.0-linux-arm64/installer/install.sh"
file_has "bundle ARCH" "$B/csd-2.0.0-linux-arm64/ARCH" "linux-arm64"
(cd "$B" && tar -czf csd-2.0.0-linux-arm64.tar.gz csd-2.0.0-linux-arm64)
TB="$B/csd-2.0.0-linux-arm64.tar.gz"
TR="$WORK/tarroot"
stage "$TR" --from "$TB" --mgmt-address 192.0.2.10:443
eq "tarball without checksum refused" "$RC" 1
(cd "$B" && printf '%s  %s\n' "$(sha256sum csd-2.0.0-linux-arm64.tar.gz 2>/dev/null | awk '{print $1}' || shasum -a 256 csd-2.0.0-linux-arm64.tar.gz | awk '{print $1}')" csd-2.0.0-linux-arm64.tar.gz >SHA256SUMS)
if [ -z "$(awk '{print $1}' "$B/SHA256SUMS")" ]; then
	(cd "$B" && shasum -a 256 csd-2.0.0-linux-arm64.tar.gz >SHA256SUMS)
fi
stage "$TR" --from "$TB" --mgmt-address 192.0.2.10:443
eq "tarball with SHA256SUMS installs" "$RC" 0
eq "tarball version from VERSION" "$(readlink "$TR/usr/lib/csd/current")" "dev"
cp "$TB" "$B/SHA256SUMS" "$FAKE_STATE/http/"
TU="$WORK/urlroot"
stage "$TU" --from "https://downloads.example.org/rel/csd-2.0.0-linux-arm64.tar.gz" --mgmt-address 192.0.2.10:443
eq "URL source installs" "$RC" 0
file_has "URL fetched SHA256SUMS" "$FAKE_LOG" "curl .*SHA256SUMS"
# installer run from inside an extracted bundle without --from
TX="$WORK/bundleroot"
capture env PATH="$FAKES:$ORIG_PATH" bash "$B/csd-2.0.0-linux-arm64/installer/install.sh" --root "$TX" --arch arm64 --mgmt-address 192.0.2.10:443
eq "bundle installer without --from" "$RC" 0

# =============================================================================================
section "install.sh: uninstall and purge"
covers do_uninstall
: >"$FAKE_LOG"
inst "$R" --uninstall
eq "uninstall succeeds" "$RC" 0
absent "uninstall removes /usr/lib/csd" "$R/usr/lib/csd"
absent "uninstall removes units" "$R/etc/systemd/system/csd-agent.service"
absent "uninstall removes links" "$R/usr/local/bin/csdctl"
absent "uninstall removes watchdog conf" "$R/etc/systemd/system.conf.d/csd-watchdog.conf"
exists "uninstall keeps config" "$R/etc/csd/csd.yaml"
exists "uninstall keeps state" "$R/var/lib/csd/db/csd.db"
file_has "uninstall unmasks units" "$FAKE_LOG" "systemctl unmask hostapd.service"
file_has "uninstall disables services" "$FAKE_LOG" "systemctl disable --now csd.target"
file_lacks "uninstall keeps users" "$FAKE_LOG" "userdel"
capture env PATH="$FAKES:$ORIG_PATH" CSD_TEST_SYSTEM=1 FAKE_ROOT="$R" bash "$INSTALLER" --root "$R" --uninstall --purge </dev/null
eq "purge without --yes refused" "$RC" 1
exists "refused purge keeps data" "$R/var/lib/csd"
inst "$R" --uninstall --purge --yes
eq "purge succeeds" "$RC" 0
absent "purge removes state" "$R/var/lib/csd"
absent "purge removes config" "$R/etc/csd"
file_has "purge deletes users" "$FAKE_LOG" "userdel csd-shell"
stage "$S" --uninstall --purge --yes
eq "staging purge" "$RC" 0
absent "staging purge removes state" "$S/var/lib/csd"

# =============================================================================================
section "csd-escalate.sh"
E="$WORK/esc"
esc_env() {
	mkdir -p "$E"
	printf '%s 0.00\n' "${1:-100}" >"$E/uptime"
	printf '%s\n' "${2:-boot-a}" >"$E/bootid"
}
esc() {
	capture env PATH="$FAKES:$ORIG_PATH" CSD_WATCHDOG_DIR="$E" CSD_ESCALATE_STABLE_SECS=0 \
		CSD_UPTIME_FILE="$E/uptime" CSD_BOOT_ID_FILE="$E/bootid" CSD_ESCALATE_LOCK="$E/lock" \
		CSD_CONFIG="$WORK/esc-csd.yaml" CSD_NOW="${ESC_NOW:-1800000000}" \
		CSD_ESCALATE_HISTORY_MAX="${ESC_HMAX:-2000}" bash "$ESCALATE" "$@"
}
esc_lib() {
	capture env PATH="$FAKES:$ORIG_PATH" CSD_ESCALATE_LIB=1 CSD_WATCHDOG_DIR="$E" CSD_UPTIME_FILE="$E/uptime" \
		CSD_BOOT_ID_FILE="$E/bootid" CSD_CONFIG="$WORK/esc-csd.yaml" CSD_NOW="${ESC_NOW:-1800000000}" \
		bash -c ". '$ESCALATE'; $1"
}
printf 'app:\n  listeners:\n    - { service: web, address: "192.0.2.10:443", tls: self-signed }\n' >"$WORK/esc-csd.yaml"
reset_fakes
rm -rf "$E"
esc_env 100 boot-a

covers main normalize_unit dependents_of json_escape now_epoch now_iso uptime_secs boot_id mgmt_host
esc
eq "no args -> usage (2)" "$RC" 2
esc --bogus
eq "unknown option -> 2" "$RC" 2
esc_lib 'normalize_unit csd-app; echo; normalize_unit csd-broker.service'
eq "normalize_unit" "$(printf '%s' "$OUT" | tr '\n' ' ')" "csd-app.service csd-broker.service"
esc_lib 'echo "[$(dependents_of csd-agent.service)][$(dependents_of csd-broker.service)][$(dependents_of csd-app.service)]"'
eq "dependents_of" "$OUT" "[csd-broker.service csd-app.service][csd-app.service][]"
esc_lib 'json_escape "a\"b\\c"'
eq "json_escape" "$OUT" 'a\"b\\c'
esc_lib 'echo "$(now_epoch) $(uptime_secs) $(boot_id)"; now_iso'
out_has "fake clock/uptime/boot id" "1800000000 100 boot-a"
esc_lib 'mgmt_host'
eq "mgmt_host from config" "$OUT" "192.0.2.10"
esc_lib 'CONFIG=/nonexistent; mgmt_host'
eq "mgmt_host fallback" "$OUT" "127.0.0.1"

covers escalate failure_reason restarts_of stable restart_units level_file start_level remember_level history trim_history take_lock
echo watchdog >"$FAKE_STATE/prop.csd-app.service.Result"
esc csd-app
eq "level 1 escalation ok" "$RC" 0
file_has "level 1 restart" "$FAKE_LOG" "systemctl restart csd-app.service"
file_has "reset-failed before restart" "$FAKE_LOG" "systemctl reset-failed csd-app.service"
file_has "history restart_service ok" "$E/history.jsonl" '"action":"restart_service","result":"ok"'
file_has "history records failure reason" "$E/history.jsonl" "result=watchdog"
file_has "level remembered" "$E/level-csd-app.service" "boot-a 100 1"
: >"$FAKE_LOG"
esc csd-broker
file_has "broker first failure level 1" "$E/history.jsonl" '"unit":"csd-broker.service","level":1,"action":"restart_service"'
esc csd-broker
eq "broker second failure ok" "$RC" 0
file_has "second failure -> dependents" "$FAKE_LOG" "systemctl restart csd-broker.service csd-app.service"
file_has "history restart_dependents" "$E/history.jsonl" '"action":"restart_dependents","result":"ok"'
esc csd-broker
file_has "third failure -> stack" "$FAKE_LOG" "systemctl restart csd.target"
file_has "history restart_stack" "$E/history.jsonl" '"action":"restart_stack","result":"ok"'
esc_env 2000 boot-a
: >"$FAKE_LOG"
esc csd-broker
file_has "level window expired -> back to level 1" "$FAKE_LOG" "systemctl restart csd-broker.service$"
esc_env 100 boot-b
esc_lib 'start_level csd-broker.service'
eq "new boot -> level 1" "$OUT" "1"
esc_lib 'remember_level csd-x.service 4; start_level csd-x.service; echo; level_file csd-x.service'
out_has "level capped at 4" "^4"
if python3 -c 1 >/dev/null 2>&1; then
	capture python3 -c 'import json,sys; [json.loads(l) for l in open(sys.argv[1])]' "$E/history.jsonl"
	eq "history.jsonl is valid JSON lines" "$RC" 0
fi
ESC_HMAX=3 esc csd-app
eq "history trimmed to max" "$(wc -l <"$E/history.jsonl" | tr -d ' ')" 3

covers maintenance_active
reset_fakes
rm -rf "$E"
esc_env 100 boot-m
printf '%s boot-m\n' "$$" >"$E/maintenance"
esc csd-app
eq "maintenance: exits 0" "$RC" 0
file_lacks "maintenance: no restart" "$FAKE_LOG" "systemctl restart"
file_has "maintenance: history suppressed" "$E/history.jsonl" "installer running"
printf '%s other-boot\n' "$$" >"$E/maintenance"
esc csd-app
file_has "stale maintenance flag (other boot) ignored" "$FAKE_LOG" "systemctl restart csd-app.service"
printf '999999 boot-m\n' >"$E/maintenance"
: >"$FAKE_LOG"
esc csd-app
file_has "maintenance flag of dead pid ignored" "$FAKE_LOG" "systemctl restart"
rm -f "$E/maintenance"

covers reboot_allowed recent_reboots reboot_streak do_reboot enter_recovery_mode
reset_fakes
rm -rf "$E"
esc_env 100 boot-1
touch "$FAKE_STATE/down/csd-app.service"
esc csd-app
eq "all levels fail -> reboot" "$RC" 0
file_has "reboot issued" "$FAKE_LOG" "systemctl reboot"
file_has "history reboot" "$E/history.jsonl" '"action":"reboot","result":"issued"'
eq "reboot recorded" "$(wc -l <"$E/reboots" | tr -d ' ')" 1
eq "streak 1" "$(cat "$E/reboot-streak")" 1
esc_env 60 boot-2
ESC_NOW=1800000300 esc csd-app
eq "second reboot allowed" "$(wc -l <"$E/reboots" | tr -d ' ')" 2
esc_env 60 boot-3
: >"$FAKE_LOG"
ESC_NOW=1800000600 esc csd-app
file_lacks "third reboot within an hour suppressed" "$FAKE_LOG" "systemctl reboot"
file_has "history reboot suppressed" "$E/history.jsonl" '"result":"suppressed"'
exists "recovery mode flag" "$E/recovery-mode"
file_has "recovery env mode" "$E/recovery.env" "CSD_RECOVERY_MODE=1"
file_has "recovery env listens on mgmt" "$E/recovery.env" "CSD_RECOVERY_LISTEN=192.0.2.10:8080"
file_has "recovery restarted" "$FAKE_LOG" "systemctl restart csd-recovery.service"
: >"$FAKE_LOG"
ESC_NOW=1800999999 esc csd-app
file_lacks "in recovery mode never reboots" "$FAKE_LOG" "systemctl reboot"
file_has "already in recovery mode" "$E/history.jsonl" "already in recovery mode"
covers status clear_state
esc --status
out_has "--status shows recovery mode" "recovery mode: {"
esc --clear
eq "--clear ok" "$RC" 0
absent "--clear removes flag" "$E/recovery-mode"
absent "--clear removes env" "$E/recovery.env"
absent "--clear resets streak" "$E/reboot-streak"
esc --status
out_has "--status off" "recovery mode: off"
# streak survives a wrong clock: reboots look old by wall clock, but uptime is short
rm -rf "$E"
esc_env 60 boot-x
printf '1000 50 boot-old csd-app.service\n1001 50 boot-old2 csd-app.service\n' >"$E/reboots"
echo 2 >"$E/reboot-streak"
: >"$FAKE_LOG"
esc csd-app
file_lacks "streak blocks reboot despite old timestamps" "$FAKE_LOG" "systemctl reboot"
# a full window of uptime resets the streak
rm -rf "$E"
esc_env 4000 boot-y
printf '1000 50 b csd-app.service\n1001 50 b csd-app.service\n' >"$E/reboots"
echo 2 >"$E/reboot-streak"
: >"$FAKE_LOG"
esc csd-app
file_has "long uptime resets streak -> reboot allowed" "$FAKE_LOG" "systemctl reboot"
# clock went backwards: entries in the future count as recent
rm -rf "$E"
esc_env 4000 boot-z
printf '1900000000 50 b csd-app.service\n1900000001 50 b csd-app.service\n' >"$E/reboots"
: >"$FAKE_LOG"
esc csd-app
file_lacks "future timestamps count as recent" "$FAKE_LOG" "systemctl reboot"
esc_lib 'recent_reboots; echo; reboot_streak'
eq "recent_reboots/reboot_streak" "$(printf '%s' "$OUT" | tr '\n' ' ')" "2 0"
# shutdown in progress: ignore
rm -rf "$E"
esc_env 100 boot-s
echo stopping >"$FAKE_STATE/system-state"
: >"$FAKE_LOG"
esc csd-app
eq "shutdown: ignored" "$RC" 0
file_lacks "shutdown: no restart" "$FAKE_LOG" "systemctl restart"
rm -f "$FAKE_STATE/system-state" "$FAKE_STATE/down/csd-app.service"
covers log
out_has "escalate logs to stderr" "csd-escalate:"

# =============================================================================================
section "deploy-remote.sh"
covers parse_args validate_target dist_for_arch rssh build detect_remote_arch check_sudo \
	remote_install_cmd deploy main usage log die
dr() { capture env PATH="$FAKES:$ORIG_PATH" CSD_REPO_DIR="$WORK/fakerepo" bash "$DEPLOY" "$@"; }
dr_lib() { capture env PATH="$FAKES:$ORIG_PATH" CSD_DEPLOY_LIB=1 CSD_REPO_DIR="$WORK/fakerepo" bash -c ". '$DEPLOY'; $1"; }
dr
eq "missing target refused" "$RC" 1
dr pi.example
eq "target without user refused" "$RC" 1
dr a@192.0.2.10 b@192.0.2.11
eq "two targets refused" "$RC" 1
dr --frobnicate a@192.0.2.10
eq "unknown option refused" "$RC" 1
dr --remote-dir 'x;rm' a@192.0.2.10
eq "unsafe --remote-dir refused" "$RC" 1
dr --help
out_has "--help usage" "Usage: scripts/deploy-remote.sh"
dr_lib 'for a in arm64 armhf amd64 aarch64 x86_64; do dist_for_arch $a; echo; done; dist_for_arch armel || echo none'
eq "dist_for_arch" "$(printf '%s' "$OUT" | tr '\n' ' ')" "linux-arm64 linux-armv7 linux-amd64 linux-arm64 linux-amd64 none"
dr_lib 'validate_target pi@192.0.2.10 && validate_target ops.user@host-1.example && ! validate_target "a@b;c"'
eq "validate_target" "$RC" 0
dr_lib 'INSTALL_ARGS=(--mgmt-iface "eth 0"); remote_install_cmd'
eq "remote_install_cmd quotes args" "$OUT" 'sudo -n bash csd-deploy/bundle/installer/install.sh --from csd-deploy/bundle --mgmt-iface eth\ 0'
dr_lib 'version_string'
eq "version_string outside git" "$OUT" "dev"
mkdir -p "$WORK/fakerepo/web"
echo '{}' >"$WORK/fakerepo/web/package.json"
reset_fakes
dr pi@192.0.2.10 -- --mgmt-iface eth0 --upgrade
eq "deploy succeeds" "$RC" 0
file_has "make web" "$FAKE_LOG" "make web"
file_has "make cross" "$FAKE_LOG" "make cross"
file_has "remote arch detected" "$FAKE_LOG" "ssh -o BatchMode=yes pi@192.0.2.10 dpkg --print-architecture"
file_has "sudo -n checked" "$FAKE_LOG" "ssh -o BatchMode=yes pi@192.0.2.10 sudo -n true"
file_has "bundle copied" "$FAKE_LOG" "scp -o BatchMode=yes .*bundle.tar.gz pi@192.0.2.10:csd-deploy/bundle.tar.gz"
file_has "installer invoked with args" "$FAKE_LOG" "sudo -n bash csd-deploy/bundle/installer/install.sh --from csd-deploy/bundle --mgmt-iface eth0 --upgrade"
reset_fakes
capture env PATH="$FAKES:$ORIG_PATH" CSD_REPO_DIR="$WORK/fakerepo" FAKE_SUDO_RC=1 bash "$DEPLOY" --skip-build pi@192.0.2.10
eq "no passwordless sudo refused" "$RC" 1
out_has "prints sudo fix" "NOPASSWD"
file_lacks "nothing copied without sudo" "$FAKE_LOG" "scp"
file_lacks "--skip-build skips make" "$FAKE_LOG" "make"
reset_fakes
dr --skip-build --arch amd64 --ssh-opt -p --ssh-opt 2222 pi@192.0.2.10
eq "missing dist for arch refused" "$RC" 1
out_has "missing dist message" "dist/linux-amd64 not found"
file_lacks "--arch skips remote detection" "$FAKE_LOG" "dpkg --print-architecture"
file_has "--ssh-opt passed to ssh" "$FAKE_LOG" "ssh -p 2222 -o BatchMode=yes"
reset_fakes
capture env PATH="$FAKES:$ORIG_PATH" CSD_REPO_DIR="$WORK/fakerepo" FAKE_REMOTE_ARCH=armel bash "$DEPLOY" --skip-build pi@192.0.2.10
eq "unsupported remote arch refused" "$RC" 1

# =============================================================================================
section "function coverage"
check_coverage() {
	local script="$1" fn missing=""
	while read -r fn; do
		case "$COVERED" in *" $fn "*) ;; *) missing="$missing $fn" ;; esac
	done <<EOF
$(grep -oE '^[a-z_][a-z0-9_]*\(\) *\{' "$script" | sed 's/().*//')
EOF
	if [ -z "$missing" ]; then pass "all functions covered: $(basename "$script")"; else fail "uncovered functions in $(basename "$script"):$missing"; fi
}
check_coverage "$INSTALLER"
check_coverage "$ESCALATE"
check_coverage "$DEPLOY"

printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
