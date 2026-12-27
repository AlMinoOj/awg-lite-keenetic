#!/bin/sh
# awg-lite installer for Keenetic + Entware (aarch64, mipsel, mips).
#
#   curl -fsSL https://raw.githubusercontent.com/AlMinoOj/awg-lite-keenetic/main/install.sh | sh
#   ... | sh -s -- uninstall        remove (data in /opt/etc/awg-lite is kept)
#   ... | VERSION=v0.1.4 sh         a specific release
#
# From an unpacked release archive "sh install.sh" installs offline.

REPO=AlMinoOj/awg-lite-keenetic
BIN=/opt/bin/awg-lite
INIT=/opt/etc/init.d/S99awg-lite
DATA=/opt/etc/awg-lite

say() { echo "awg-lite: $*"; }
die() { echo "awg-lite: ОШИБКА: $*" >&2; exit 1; }

# Entware's own architecture is the reliable source: "uname -m" says "mips"
# on both big- and little-endian routers.
detect_arch() {
	case "$(opkg print-architecture 2>/dev/null)" in
		*aarch64*) echo arm64; return ;;
		*mipsel*) echo mipsle; return ;;
		*mips*) echo mips; return ;;
	esac
	case "$(uname -m)" in
		aarch64|arm64) echo arm64 ;;
		mipsel|mipsle) echo mipsle ;;
		*) return 1 ;;
	esac
}

fetch() { # url file; GitHub sometimes answers 404 for a moment, so try again
	for try in 1 2 3; do
		[ $try = 1 ] || sleep 3
		fetch_once "$1" "$2" && return 0
	done
	return 1
}

fetch_once() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --connect-timeout 15 -o "$2" "$1"
	else
		wget -q -O "$2" "$1"
	fi
}

check_sum() { # dir file
	want=$(awk -v f="$2" '$2 == f || $2 == "*" f { print $1 }' "$1/SHA256SUMS")
	[ -n "$want" ] || die "в SHA256SUMS нет $2"
	if ! command -v sha256sum >/dev/null 2>&1; then
		say "sha256sum не найден, контрольная сумма не проверена"
		return 0
	fi
	got=$(sha256sum "$1/$2" | awk '{ print $1 }')
	[ "$want" = "$got" ] || die "контрольная сумма $2 не совпала, файл повреждён"
}

uninstall() {
	[ -x "$INIT" ] && "$INIT" stop
	rm -f "$INIT" "$BIN" "$BIN.new" "$BIN.old" "$BIN.init"
	say "удалён. Туннели и настройки остались в $DATA"
}

# The working version is set aside until the new one has started, and comes back
# whatever goes wrong before that, be it a full disk or a lost SSH session.
# A hard link takes no space, and $BIN is never missing.
keep_old() {
	[ -f "$BIN" ] && [ -f "$INIT" ] || return 0
	{ ln "$BIN" "$BIN.old" 2>/dev/null || cp -p "$BIN" "$BIN.old"; } && cp -p "$INIT" "$BIN.init" && return 0
	rm -f "$BIN.old" "$BIN.init"
	die "не удалось сохранить прежнюю версию, она продолжает работать (свободно ли место в /opt?)"
}

bring_back() {
	[ -f "$BIN.old" ] && [ -f "$BIN.init" ] || return 0
	"$INIT" stop >/dev/null 2>&1
	mv -f "$BIN.old" "$BIN" && mv -f "$BIN.init" "$INIT" && "$INIT" start && say "возвращена прежняя версия"
}

# an update that was cut off, say, by a power failure: if what it left does not
# run, the version before it does
finish_last() {
	if [ -f "$BIN.old" ] && ! "$INIT" status >/dev/null 2>&1; then bring_back; fi
	rm -f "$BIN.new" "$BIN.old" "$BIN.init"
}

cleanup() {
	trap - EXIT
	[ -z "$TMP" ] || rm -rf "$TMP"
	rm -f "$BIN.new"
	[ -z "$swapping" ] || bring_back
}

panel_address() {
	listen=$("$BIN" -panel 2>/dev/null) || listen=:2223 # older versions cannot tell
	host=${listen%:*}
	case "$host" in
		""|0.0.0.0|"[::]") host=$(ip -4 addr show br0 2>/dev/null | awk '/inet /{ sub(/\/.*/, "", $2); print $2; exit }') ;;
	esac
	echo "${host:-<IP роутера>}:${listen##*:}"
}

install_awg() {
	arch=$(detect_arch) || die "неподдерживаемая архитектура: $(uname -m)"
	file=awg-lite-linux-$arch
	TMP= swapping=
	finish_last
	trap cleanup EXIT
	trap 'exit 1' HUP INT TERM

	here=
	case "$0" in
		*install.sh) here=$(cd "$(dirname "$0")" && pwd) ;;
	esac
	if [ -n "$here" ] && [ -f "$here/$file" ] && [ -f "$here/S99awg-lite" ]; then
		say "установка из $here ($arch)"
		cp "$here/$file" "$BIN.new" || die "не удалось записать $BIN.new (свободно ли место в /opt?)"
		init=$here/S99awg-lite
	else
		if [ -n "$AWG_LITE_URL" ]; then
			url=$AWG_LITE_URL
		elif [ -n "$VERSION" ]; then
			url=https://github.com/$REPO/releases/download/$VERSION
		else
			url=https://github.com/$REPO/releases/latest/download
		fi
		TMP=$(mktemp -d /tmp/awg-lite.XXXXXX) || die "не удалось создать временную папку"
		say "загрузка ($arch)…"
		for f in SHA256SUMS "$file.gz" S99awg-lite; do
			fetch "$url/$f" "$TMP/$f" || die "не удалось скачать $url/$f"
		done
		check_sum "$TMP" "$file.gz"
		check_sum "$TMP" S99awg-lite
		gzip -dc "$TMP/$file.gz" > "$BIN.new" || { rm -f "$BIN.new"; die "не удалось записать $BIN.new (свободно ли место в /opt?)"; }
		init=$TMP/S99awg-lite
	fi

	# the running version stays in place until the new one proves to start
	chmod 755 "$BIN.new"
	ver=$("$BIN.new" -version 2>&1) || { rm -f "$BIN.new"; die "бинарник не запускается на этом роутере: $ver"; }

	mkdir -p "$DATA" /opt/etc/init.d
	keep_old
	swapping=1
	[ -x "$INIT" ] && "$INIT" stop
	mv -f "$BIN.new" "$BIN" || die "не удалось заменить $BIN"
	cp "$init" "$INIT" && chmod 755 "$INIT" || die "не удалось записать $INIT (свободно ли место в /opt?)"
	"$INIT" start && sleep 2 && "$INIT" status >/dev/null || die "$ver не запустилась. Подробности: /opt/var/log/awg-lite.out"
	swapping=
	rm -f "$BIN.old" "$BIN.init"

	echo
	say "готово, $ver"
	say "панель: http://$(panel_address)"
	say "управление: $INIT {start|stop|restart|status|log}"
}

# everything runs from main, so a download cut halfway executes nothing
main() {
	[ -d /opt/bin ] && [ -w /opt/bin ] || die "Entware не найден (нет /opt/bin). Установите его и войдите по SSH под root"
	case "$1" in
		"") install_awg ;;
		uninstall) uninstall ;;
		*) die "неизвестная команда: $1" ;;
	esac
}

main "$@"
