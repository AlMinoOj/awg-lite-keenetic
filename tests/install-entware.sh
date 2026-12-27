#!/bin/bash
# Installs the files of ./dist with the command from README.md into a fresh,
# real Entware running under qemu-user; only the addresses in the command are
# replaced, so that nothing has to be published to be tested. Linux, root,
# python3 and qemu-user binfmt required.
#   tests/install-entware.sh aarch64-k3.10|mipselsf-k3.4|mipssf-k3.4
set -euo pipefail
ARCH=$1
cd "$(dirname "$0")/.."
CMD=$(grep -m1 'install.sh | sh$' README.md)
PRE=$(grep -m1 '^opkg .*install curl' README.md)
OFF=$(grep -m1 'uninstall$' README.md)
R=/tmp/router

serve() { # dir port
	python3 -m http.server "$2" --bind 127.0.0.1 --directory "$1" > /dev/null 2>&1 &
	curl -fsS -o /dev/null --retry 10 --retry-delay 1 --retry-all-errors "http://127.0.0.1:$2/SHA256SUMS"
}
from() { sed "s#https://raw[^ ]*/main#http://127.0.0.1:$1#; s#| sh#| AWG_LITE_URL=http://127.0.0.1:$1 sh#"; }
trap 'kill $(jobs -p) 2> /dev/null || true' EXIT
serve dist 8099
CMD=$(from 8099 <<< "$CMD")
OFF=$(from 8099 <<< "$OFF")

# the Entware installer always writes to /opt: give it an empty one
mkdir -p /tmp/opt "$R"/{bin,etc,opt,proc,dev,sys,tmp,root}
mount --bind /tmp/opt /opt
wget -qO /tmp/entware.sh "https://bin.entware.net/$ARCH/installer/generic.sh"
sh /tmp/entware.sh > /tmp/entware.log 2>&1 || { tail -30 /tmp/entware.log; exit 1; }
/opt/bin/opkg install busybox > /dev/null

# a root that holds nothing but Entware, like on the router
mount --bind /tmp/opt "$R/opt"
mount -t proc proc "$R/proc"
mount --rbind /dev "$R/dev"
cp -L /etc/resolv.conf "$R/etc/resolv.conf"
echo 'root:x:0:0:root:/root:/bin/sh' > "$R/etc/passwd"
ln -sf /opt/bin/busybox "$R/bin/sh"

router() { chroot "$R" /opt/bin/busybox env -i HOME=/root PATH=/opt/bin:/opt/sbin:/opt/usr/bin sh -c "$1"; }
ui() { curl -fsS -o /dev/null --retry 15 --retry-delay 1 --retry-all-errors "http://127.0.0.1:${1:-2223}/"; echo "ui ok"; }
fail() { echo "FAIL: $*"; router 'tail -30 /opt/var/log/awg-lite.*' || true; exit 1; }
INIT=/opt/etc/init.d/S99awg-lite

echo "== router: $(router 'uname -m'), $(router 'opkg print-architecture' | tr '\n' ' ')"
router 'command -v curl' && fail "curl is expected to be missing"
echo "== prerequisites: $PRE"
router "$PRE" || fail prerequisites
echo "== install: $CMD"
router "$CMD" || fail install
router "$INIT status" || fail status
ui || fail ui
router '/opt/bin/awg-lite -version'

echo "== reboot: the old pid now belongs to another process"
router "kill -9 \$(cat /opt/var/run/awg-lite.pid)"
sleep 1
echo $$ > /tmp/opt/var/run/awg-lite.pid
router "$INIT status" && fail "stale pid taken for awg-lite"
router '/opt/etc/init.d/rc.unslung start' || true
router "$INIT status" || fail "no autostart"
ui || fail "ui after reboot"

echo "== update keeps the data, and tells the panel's real address"
router "sed -i 's/\":2223\"/\":2224\"/' /opt/etc/awg-lite/state.json"
router 'cp /opt/etc/awg-lite/state.json /tmp/before'
router "$CMD" | tee /tmp/update.log || fail update
grep -q 'панель: http://.*:2224$' /tmp/update.log || fail "wrong address"
ui 2224 || fail "ui after update"
router 'cmp /tmp/before /opt/etc/awg-lite/state.json' || fail "state changed"

echo "== a version that does not start is taken back"
mkdir /tmp/broken
cp dist/install.sh dist/S99awg-lite /tmp/broken/
printf '#!/bin/sh\n[ "$1" != -version ] || { echo awg-lite broken; exit 0; }\nexit 1\n' > /tmp/broken/bin
for f in dist/awg-lite-linux-*.gz; do gzip -c /tmp/broken/bin > "/tmp/broken/$(basename "$f")"; done
(cd /tmp/broken && sha256sum *.gz install.sh S99awg-lite > SHA256SUMS)
serve /tmp/broken 8098
GOOD=$(router '/opt/bin/awg-lite -version')
router "${CMD//8099/8098}" && fail "a broken version was reported as installed"
[ "$(router '/opt/bin/awg-lite -version')" = "$GOOD" ] || fail "the old version is gone"
router "$INIT status" || fail "the old version does not run"
ui 2224 || fail "ui after the failed update"
[ ! -e /tmp/opt/bin/awg-lite.old ] && [ ! -e /tmp/opt/bin/awg-lite.init ] || fail "copies left behind"

echo "== uninstall"
router "$OFF" || fail uninstall
[ ! -e /tmp/opt/bin/awg-lite ] && [ ! -e "/tmp$INIT" ] && [ -f /tmp/opt/etc/awg-lite/state.json ] || fail "leftovers"
echo "PASS $ARCH"
