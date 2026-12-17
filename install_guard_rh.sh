#!/usr/bin/env bash
# install_guard_rh.sh: install, update or remove hp_uploadprogress_guard on RHEL/Fedora PHP
# (the default install `php` and Remi SCL versions on PATH as phpXY -> /opt/remi/phpXY/root/usr/bin/php).
#
#   sudo ./install_guard_rh.sh                    every PHP on PATH: php and php54 .. php85
#   sudo ./install_guard_rh.sh --php php --php php83
#   sudo ./install_guard_rh.sh --ref <tag|commit> install exactly the revision you audited (default: main)
#   sudo ./install_guard_rh.sh --online           download even when run from an unpacked release bundle
#   sudo ./install_guard_rh.sh --reload           also reload PHP-FPM and Apache (graceful, after a config test)
#   sudo ./install_guard_rh.sh --remove [--reload]
#
# Without --reload no running service is touched: the module is active for the CLI at once and for
# PHP-FPM / Apache after their next reload, which the script prints. Re-running updates the module and
# keeps an existing ini (and so any mode / allow_ips you set). Read it before running it as root.
# Run from an unpacked release bundle (hp_uploadprogress_guard-X.Y.Z.zip / .tar.gz) it installs the files
# next to it and downloads nothing; otherwise it downloads from GitHub at --ref.
# Other layouts (Debian/Ubuntu, cPanel EA4, DirectAdmin, Windows): see the README.

set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/HOSTED-POWER/php_uploadprogress_guard"
NAME="hp_uploadprogress_guard"
REF="main"
REF_SET=0
ONLINE=0
RELOAD=0
REMOVE=0
PHPS=()

die() { echo "ERROR: $*" >&2; exit 1; }
usage() { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
	case "$1" in
		--php) [ $# -ge 2 ] || usage 1; PHPS+=("$2"); shift 2 ;;
		--ref) [ $# -ge 2 ] || usage 1; REF="$2"; REF_SET=1; shift 2 ;;
		--online) ONLINE=1; shift ;;
		--reload) RELOAD=1; shift ;;
		--remove) REMOVE=1; shift ;;
		-h|--help) usage 0 ;;
		*) echo "unknown option: $1" >&2; usage 1 ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0 ...)"
[ -f /etc/redhat-release ] || die "no RHEL/Fedora here (/etc/redhat-release); see the README for other setups"

# Everything else is asked from the binary itself: version, extension dir and ini scan dir.
php_version() { "$1" -n -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;'; }
ini_dir() { LC_ALL=C "$1" --ini 2>/dev/null | sed -n 's/^Scan for additional .ini files in: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p'; } # 8.5 quotes it
fpm_service() { if [ "$1" = php ]; then echo php-fpm; else echo "$1-php-fpm"; fi; }
fpm_binary() { if [ "$1" = php ]; then echo /usr/sbin/php-fpm; else echo "/opt/remi/$1/root/usr/sbin/php-fpm"; fi; }
mod_php_dir() { if [ "$1" = php ]; then echo /usr/lib64/httpd/modules; else echo "/opt/remi/$1/root/usr/lib64/httpd/modules"; fi; }
apache_parent() {
	local p
	p=$(cat /run/httpd/httpd.pid 2>/dev/null || true)
	if [ -n "$p" ] && [ -d "/proc/$p" ]; then echo "$p"; else pgrep -o -x httpd || true; fi
}
apache_runs() { # apache_runs <php>: the running httpd has the mod_php of that PHP loaded
	local pid dir
	pid=$(apache_parent)
	[ -n "$pid" ] || return 1
	dir="$(mod_php_dir "$1")/"
	awk -v dir="$dir" 'index($6, dir) == 1 && $6 ~ /\/libphp[0-9]*\.so$/ { found = 1 } END { exit !found }' "/proc/$pid/maps" 2>/dev/null
}

if [ ${#PHPS[@]} -eq 0 ]; then
	for p in php54 php55 php56 php70 php71 php72 php73 php74 php80 php81 php82 php83 php84 php85 php; do
		command -v "$p" >/dev/null 2>&1 && PHPS+=("$p")
	done
	[ ${#PHPS[@]} -gt 0 ] || die "no PHP found (php or phpXY on PATH)"
fi
seen=" "
list=()
for p in "${PHPS[@]}"; do
	[[ "$p" =~ ^php([0-9][0-9])?$ ]] || die "invalid --php '$p' (use php or phpXY, e.g. php83)"
	command -v "$p" >/dev/null 2>&1 || die "$p is not installed here (not on PATH)"
	v=$(php_version "$p")
	case "$v" in
		5.4|5.5|5.6|7.0|7.1|7.2|7.3|7.4|8.0|8.1|8.2|8.3|8.4|8.5) ;;
		*) die "$p: PHP $v, no prebuilt module for this version (5.4 to 8.5)" ;;
	esac
	[ -d "$(ini_dir "$p")" ] || die "$p: no ini scan directory ($p --ini)"
	real=$(readlink -f "$(command -v "$p")")   # php may be the same binary as a phpXY: keep the phpXY
	case "$seen" in *" $real "*) continue ;; esac
	seen="$seen$real "
	list+=("$p")
done
PHPS=("${list[@]}")

# Graceful reload of what runs these PHP versions: config test first, then reload (never a hard restart),
# then a check that the running process really has (or no longer has) the module mapped.
reload_services() { # reload_services present|absent
	local want="$1" p pid fpm service
	in_state() { # in_state <pid>: the process maps the installed module (present) / no copy of it at all (absent)
		if [ "$want" = present ]; then grep -q "/$NAME.so\$" "/proc/$1/maps" 2>/dev/null
		else ! grep -q "/$NAME.so" "/proc/$1/maps" 2>/dev/null; fi
	}
	fpm_master() { # fpm_master <service>: the live master of that php-fpm service
		local p
		p=$(systemctl show -p MainPID "$1" 2>/dev/null | cut -d= -f2)
		if [ -n "$p" ] && [ "$p" != 0 ] && [ -d "/proc/$p" ]; then echo "$p"; fi
	}
	wait_state() { # wait_state <lookup> [arg]: up to 10 s, looking the pid up again each time
		local i p
		for i in 1 2 3 4 5 6 7 8 9 10; do
			p=$("$@")
			[ -n "$p" ] && in_state "$p" && return 0
			sleep 1
		done
		return 1
	}
	for p in "${PHPS[@]}"; do
		fpm=$(fpm_binary "$p")
		[ -x "$fpm" ] || continue
		service=$(fpm_service "$p")
		pid=$(fpm_master "$service")
		if [ -z "$pid" ]; then echo "  $service is not running, nothing to reload"; continue; fi
		if ! "$fpm" -t >/dev/null 2>&1; then echo "  NOT reloading $service: $fpm -t reports a configuration error"; FAILED=1; continue; fi
		systemctl reload "$service"
		if wait_state fpm_master "$service"; then echo "  reloaded $service (module $want)"
		else echo "  $service reloaded but the module is not $want in its master yet: check 'systemctl status $service'"; FAILED=1; fi
	done
	# Apache only when its mod_php is one of the versions changed here (PHP-FPM sites need no Apache reload)
	local modphp=0
	for p in "${PHPS[@]}"; do apache_runs "$p" && modphp=1; done
	pid=$(apache_parent)
	if [ "$modphp" -eq 1 ] && [ -n "$pid" ] && command -v apachectl >/dev/null 2>&1; then
		if ! apachectl -t >/dev/null 2>&1; then echo "  NOT reloading httpd: apachectl -t reports a configuration error"; FAILED=1
		else
			systemctl reload httpd
			if wait_state apache_parent; then echo "  reloaded httpd (mod_php, module $want)"
			else echo "  httpd reloaded but the module is not $want in it yet: check its error log"; FAILED=1; fi
		fi
	fi
}
print_reload_hint() {
	local p
	echo "Active for the CLI now. PHP-FPM and Apache pick it up on their next reload, for example:"
	for p in "${PHPS[@]}"; do
		[ -x "$(fpm_binary "$p")" ] && echo "  systemctl reload $(fpm_service "$p")"
	done
	for p in "${PHPS[@]}"; do
		apache_runs "$p" && { echo "  systemctl reload httpd"; break; }
	done
	echo "(or re-run with --reload). Check on the site itself: phpinfo() shows the $NAME block."
}

if [ "$REMOVE" -eq 1 ]; then
	for p in "${PHPS[@]}"; do
		rm -f "$(ini_dir "$p")/20-$NAME.ini"
		extdir=$("$p" -n -r 'echo PHP_EXTENSION_DIR;')
		rm -f "$extdir/$NAME.so"
		echo "PHP $p: removed"
	done
	FAILED=0
	if [ "$RELOAD" -eq 1 ]; then reload_services absent; else
		echo "Running PHP-FPM / Apache processes keep the module until their next reload."; fi
	exit "$FAILED"
fi

case "$(uname -m)" in
	x86_64|amd64) SUFFIX="" ;;
	aarch64|arm64) SUFFIX="-aarch64" ;;
	*) die "no prebuilt module for $(uname -m) (x86_64 and aarch64 only); build from source, see the README" ;;
esac

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
# An unpacked release bundle has linux/, ini/ and SHA256SUMS next to this script: use those files.
HERE=$(cd "$(dirname "$0")" && pwd)
BUNDLE=""
if [ "$ONLINE" -eq 0 ] && [ "$REF_SET" -eq 0 ] && [ -d "$HERE/linux" ] && [ -d "$HERE/ini" ] && [ -f "$HERE/SHA256SUMS" ]; then
	BUNDLE="$HERE"
fi
fetch() { # fetch <repo path> <local file>
	if [ -n "$BUNDLE" ]; then
		case "$1" in
			dist/SHA256SUMS) sed -n 's#^\([0-9a-f]\{64\}\)  linux/#\1  #p' "$BUNDLE/SHA256SUMS" > "$2"; [ -s "$2" ] ;;
			dist/*) cp "$BUNDLE/linux/${1#dist/}" "$2" ;;
			ansible/mods-available-*) cp "$BUNDLE/ini/${1#ansible/}" "$2" ;;
			*) return 1 ;;
		esac
		return
	fi
	if command -v curl >/dev/null 2>&1; then curl -fsSL "$REPO_RAW/$REF/$1" -o "$2"
	elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$REPO_RAW/$REF/$1"
	else die "need curl or wget"; fi
}
fetch dist/SHA256SUMS "$WORK/SHA256SUMS" || die "cannot download dist/SHA256SUMS at ref '$REF'"
fetch ansible/mods-available-$NAME.ini "$WORK/$NAME.ini" || die "cannot download the ini at ref '$REF'"
if [ -n "$BUNDLE" ]; then echo "Source: release bundle $BUNDLE ($(uname -m))"; else echo "Source: $REPO_RAW/$REF ($(uname -m))"; fi

FAILED=0
INSTALLED=0
for p in "${PHPS[@]}"; do
	php="$p"
	v=$(php_version "$php")
	file="$NAME-$v$SUFFIX.so"
	if ! fetch "dist/$file" "$WORK/$file"; then echo "PHP $p: cannot download dist/$file at ref '$REF', skipped"; FAILED=1; continue; fi
	# The checksum catches a broken or partial download. SHA256SUMS comes from the same place as the
	# module, so it is not a signature: pin --ref to the revision you reviewed.
	if ! (cd "$WORK" && grep " $file\$" SHA256SUMS | sha256sum -c --quiet - >/dev/null 2>&1); then
		echo "PHP $p: checksum of $file does not match dist/SHA256SUMS, skipped (nothing changed)"; FAILED=1; continue
	fi
	extdir=$("$php" -n -r 'echo PHP_EXTENSION_DIR;')
	[ -d "$extdir" ] || { echo "PHP $p: extension dir $extdir missing, skipped"; FAILED=1; continue; }
	# New file under a temporary name in the extension dir (the work dir may be on a noexec /tmp, where no
	# library can be loaded), loaded in a separate process before anything points at it, then renamed into
	# place: running workers keep the copy they mapped.
	new="$extdir/.$NAME.so.new"
	install -m 0644 "$WORK/$file" "$new"
	if ! out=$("$php" -n -d "extension=$new" --ri "$NAME" 2>&1) || ! printf '%s\n' "$out" | grep -q '^version =>'; then
		rm -f "$new"
		echo "PHP $p: $file does not load into $php, skipped (nothing changed):"
		printf '%s\n' "$out" | grep -m2 -iE 'warning|error|unable' | sed 's/^/    /' || true
		FAILED=1; continue
	fi
	mv -f "$new" "$extdir/$NAME.so"
	ini="$(ini_dir "$php")/20-$NAME.ini"
	if [ -f "$ini" ]; then note="ini kept"; else install -m 0644 "$WORK/$NAME.ini" "$ini"; note="ini installed"; fi
	got=$("$php" --ri "$NAME" 2>/dev/null | sed -n 's/^version => //p')
	[ -n "$got" ] || { echo "PHP $p: installed but not loaded by the CLI, check $ini"; FAILED=1; continue; }
	echo "PHP $p: $NAME $got installed ($note: $ini)"
	INSTALLED=$((INSTALLED + 1))
done

if [ "$INSTALLED" -eq 0 ]; then echo "Nothing installed."; exit 1; fi
if [ "$RELOAD" -eq 1 ]; then reload_services present; else print_reload_hint; fi
exit "$FAILED"
