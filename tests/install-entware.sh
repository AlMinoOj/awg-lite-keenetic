#!/bin/bash
# Installs awg-lite with the exact command from README.md into a fresh, real
# Entware running under qemu-user. Linux, root, qemu-user binfmt required.
#   tests/install-entware.sh aarch64-k3.10|mipselsf-k3.4|mipssf-k3.4
set -euo pipefail
ARCH=$1
cd "$(dirname "$0")/.."
CMD=$(grep -m1 'install.sh | sh$' README.md)
PRE=$(grep -m1 '^opkg .*install curl' README.md)
OFF=$(grep -m1 'uninstall$' README.md)
R=/tmp/router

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
# readme runs a "curl … | sh" command. GitHub answers 503 now and then; sh then
# gets an empty script and nothing happens, so only that case is tried again.
readme() {
	local st
	for _ in 1 2 3 4; do
		st=0
		router "$1" > /tmp/readme.log 2>&1 || st=$?
		cat /tmp/readme.log
		if grep -q '^awg-lite: ' /tmp/readme.log || ! grep -q '^curl: ' /tmp/readme.log; then return $st; fi
		sleep 10
	done
	return 1
}
ui() { curl -fsS -o /dev/null --retry 15 --retry-delay 1 --retry-all-errors http://127.0.0.1:2223/; echo "ui ok"; }
fail() { echo "FAIL: $*"; router 'tail -30 /opt/var/log/awg-lite.*' || true; exit 1; }
INIT=/opt/etc/init.d/S99awg-lite

echo "== router: $(router 'uname -m'), $(router 'opkg print-architecture' | tr '\n' ' ')"
router 'command -v curl' && fail "curl is expected to be missing"
echo "== prerequisites: $PRE"
router "$PRE" || fail prerequisites
echo "== install: $CMD"
readme "$CMD" || fail install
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

echo "== update keeps the data"
router 'cp /opt/etc/awg-lite/state.json /tmp/before'
readme "$CMD" || fail update
ui || fail "ui after update"
router 'cmp /tmp/before /opt/etc/awg-lite/state.json' || fail "state changed"

echo "== uninstall"
readme "$OFF" || fail uninstall
[ ! -e /tmp/opt/bin/awg-lite ] && [ ! -e "/tmp$INIT" ] && [ -f /tmp/opt/etc/awg-lite/state.json ] || fail "leftovers"
echo "PASS $ARCH"
