#!/bin/sh
# deploy-rig.sh: prepare the brfs-a/b/c VMs for the tests in this directory.
# Run on the host (freebsd-dev1) with the VMs up.
#
# Per node: brfsd and brfsctl, brfs.ko built in the guest, helper scripts,
# /etc/hosts entries for the node names (a, b, c), the host's time, a
# certificate and /tmp/brfs.conf.  brfs-a also gets the certificates T16 attacks with.
# Daemons are stopped, not started.  The test CA is created on first use.
#
# usage: sh tests/vm/deploy-rig.sh <install prefix with bin/brfsd> [ktls: true|false]
#   RIG_PKI   where the test CA and certificates live
set -eu

PREFIX=${1:?usage: $0 <install prefix> [true|false]}
KTLS=${2:-true}
PKI=${RIG_PKI:-$HOME/Documents/Scratch/brfs-rig-pki}
SRC=$(cd "$(dirname "$0")/../.." && pwd)
NODES="a:10.66.0.11 b:10.66.0.12 c:10.66.0.13"
SSHOPT="-o BatchMode=yes -o ConnectTimeout=30"

[ -x "$PREFIX/bin/brfsd" ] || { echo "no $PREFIX/bin/brfsd" >&2; exit 1; }

ca() { # ca <file>
	[ -f "$PKI/$1.pem" ] && return 0
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-keyout "$PKI/$1.key" -out "$PKI/$1.pem" -days 3650 \
		-subj "/CN=BrFS rig $1" \
		-addext basicConstraints=critical,CA:TRUE \
		-addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
}

leaf() { # leaf <file> <ca> <dns name> <extendedKeyUsage>
	[ -f "$PKI/$1.pem" ] && return 0
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-keyout "$PKI/$1.key" -out "$PKI/$1.csr" -subj "/CN=$1" 2>/dev/null
	printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
		'keyUsage=critical,digitalSignature' \
		"extendedKeyUsage=$4" "subjectAltName=DNS:$3" > "$PKI/$1.ext"
	openssl x509 -req -in "$PKI/$1.csr" -CA "$PKI/$2.pem" -CAkey "$PKI/$2.key" \
		-CAcreateserial -days 825 -extfile "$PKI/$1.ext" \
		-out "$PKI/$1.crt" 2>/dev/null
	cat "$PKI/$1.crt" "$PKI/$2.pem" > "$PKI/$1.pem"
}

umask 077
mkdir -p "$PKI"
ca ca
ca other-ca
for n in a b c; do leaf $n ca $n serverAuth,clientAuth; done
leaf wrong-ca other-ca c serverAuth,clientAuth
leaf stranger ca stranger serverAuth,clientAuth
leaf client-only ca c clientAuth
leaf server-only ca c serverAuth

deploy() { # deploy <name> <ip>
	name=$1; ip=$2; to=admin@$ip
	peers=
	for p in $NODES; do
		[ "${p%%:*}" = "$name" ] || peers="$peers${peers:+, }\"${p%%:*}:4590\""
	done
	conf=$PKI/conf.$name
	cat > "$conf" <<EOF
name = "$name"
replicated_path = "/data/replicated"
state_dir = "/var/db/brfs"
listen = "$ip:4590"
peers = [ $peers ]
tls_cert = "/tmp/brfs-node.pem"
tls_key = "/tmp/brfs-node.key"
tls_ca = "/tmp/brfs-ca.pem"
tls_ktls = $KTLS
EOF
	ssh -n $SSHOPT $to 'doas pkill -x brfsd; mkdir -p /tmp/kmod /tmp/kmod-build/tests/kmod /tmp/brfs-hostile; rm -f /tmp/brfsd /tmp/brfsctl; doas rm -f /tmp/brfs.conf; true'
	scp -q $SSHOPT "$PREFIX/bin/brfsd" "$PREFIX/bin/brfsctl" \
		"$SRC/tests/vm/brfs-node-ctl.sh" "$SRC/tests/vm/brfs-conf-key.sh" \
		"$SRC/tests/vm/brfs-wan-ctl.sh" "$SRC/tests/vm/tap-smoke.sh" $to:/tmp/
	scp -q $SSHOPT "$conf" $to:/tmp/brfs.conf
	scp -q $SSHOPT "$PKI/$name.pem" $to:/tmp/brfs-node.pem
	scp -q $SSHOPT "$PKI/$name.key" $to:/tmp/brfs-node.key
	scp -q $SSHOPT "$PKI/ca.pem" $to:/tmp/brfs-ca.pem
	scp -q $SSHOPT "$SRC/kmod/Makefile" "$SRC/kmod/brfs.c" "$SRC/kmod/brfs.h" $to:/tmp/kmod/
	scp -q $SSHOPT "$SRC/tests/kmod/brfs-devtest.c" "$SRC/tests/kmod/inotify-watch.c" \
		$to:/tmp/kmod-build/tests/kmod/
	if [ "$name" = a ]; then
		for f in c wrong-ca stranger client-only server-only; do
			scp -q $SSHOPT "$PKI/$f.pem" "$PKI/$f.key" $to:/tmp/brfs-hostile/
		done
	fi
	hosts=
	for p in $NODES; do hosts="$hosts${p#*:} ${p%%:*}\\n"; done
	ssh -n $SSHOPT $to "set -e
		doas date -u $(date -u +%Y%m%d%H%M.%S) >/dev/null
		grep -v '# brfs-rig\$' /etc/hosts > /tmp/hosts.new
		printf '$hosts' | sed 's/\$/ # brfs-rig/' >> /tmp/hosts.new
		doas install -m 644 /tmp/hosts.new /etc/hosts; rm /tmp/hosts.new
		make -C /tmp/kmod >/tmp/kmod.log 2>&1
		doas kldunload brfs 2>/dev/null || true
		doas kldload /tmp/kmod/brfs.ko
		cc -O2 -o /tmp/brfs-devtest /tmp/kmod-build/tests/kmod/brfs-devtest.c
		doas mkdir -p /data/replicated /var/db/brfs
		doas chown admin /data/replicated"
	echo "$name ($ip): $(ssh -n $SSHOPT $to /tmp/brfsd --version)"
}

pids=
for p in $NODES; do
	deploy "${p%%:*}" "${p#*:}" &
	pids="$pids $!"
done
rc=0
for pid in $pids; do wait "$pid" || rc=1; done
[ $rc -eq 0 ] || echo "deploy FAILED" >&2
exit $rc
