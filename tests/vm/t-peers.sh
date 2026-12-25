#!/bin/sh
# t-peers.sh: peer identity on the rig, run on the host against nodes
# prepared by deploy-rig.sh.
#
#   P1 every link is up, with the configured transport and kernel TLS state
#   P2 replace b while c is offline: same name, new node ID, no change on a
#      or c, no loss, and b's own files are kept
#   P3 the same for a, the node that seeded the mesh, without seeding again
#   P4 DANE decides over the CA in both directions of that rule (mTLS only)
#
# usage: sh tests/vm/t-peers.sh
set -u

A=10.66.0.11; B=10.66.0.12; C=10.66.0.13
TREE=/data/replicated
CTLM=/tmp/brfs-ssh-ctl
SSH="ssh -n -o BatchMode=yes -o ConnectTimeout=60 -o ControlPath=$CTLM-%h"
fails=0

for ip in $A $B $C; do
	ssh -MNf -o BatchMode=yes -o ConnectTimeout=60 \
		-o ControlPath=$CTLM-$ip -o ControlPersist=30m admin@$ip 2>/dev/null || true
done
trap 'for ip in $A $B $C; do ssh -O exit -o ControlPath=$CTLM-$ip admin@$ip 2>/dev/null; done' EXIT

note() { echo "== $*"; }
ok()   { echo "ok: $*"; }
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }
R()    { $SSH admin@"$1" "$2"; }
CTL()  { $SSH admin@"$1" "sh /tmp/brfs-node-ctl.sh $2"; }

status() { # status <ip> <key>
	R "$1" "doas /tmp/brfsctl status" 2>/dev/null | sed -n "s/^$2: //p"
}

link() { # link <ip> <peer> -> "state id=.. trust=.." of its ready connection
	R "$1" "doas /tmp/brfsctl peers" 2>/dev/null |
		awk -F'\t' -v p="$2" '$1 == p && $2 == "ready" {print $7, $8}'
}

wait_for() { # wait_for <timeout-s> <command...>
	tmo=$1; shift; i=0
	while [ $i -lt "$tmo" ]; do
		"$@" && return 0
		sleep 1; i=$((i + 1))
	done
	return 1
}

is_joined() { [ "$(status "$1" joined)" = yes ]; }
is_linked() { [ -n "$(link "$1" "$2")" ]; }

treehash() {
	R "$1" "cd $TREE && find . -type f -exec sha256 -r {} + | sort | sha256 -q" | tr -d ' \r\n'
}

same() { # same <ip> <ip>...: identical trees
	want=$(treehash "$1"); shift
	for ip in "$@"; do [ "$(treehash "$ip")" = "$want" ] || return 1; done
}

content() { [ "$(R "$1" "cat $TREE/$2 2>/dev/null")" = "$3" ]; }
absent()  { ! R "$1" "test -e $TREE/$2"; }

note "setup"
for ip in $A $B $C; do CTL $ip reset; done
for ip in $A $B $C; do CTL $ip start; done
wait_for 20 is_linked $A b && wait_for 20 is_linked $A c && wait_for 20 is_linked $B c \
	|| fail "links did not come up"
CTL $A seed || fail "seed"
R $A "for i in \$(jot 30); do echo \"v1 \$i\" > $TREE/f\$i; done; for i in \$(jot 5); do echo \"v2\" >> $TREE/f1; sleep 1; done"
wait_for 30 same $A $B $C || fail "setup: trees differ"

note "P1 links"
transport=$(status $A transport)
if [ "$transport" = mtls ]; then
	want=1; R $A "grep -q '^tls_ktls = false' /tmp/brfs.conf" && want=0
	for ip in $A $B $C; do
		good=$(CTL $ip "logcount ktls_tx=$want ktls_rx=$want")
		all=$(CTL $ip "logcount ktls_tx=")
		[ "$all" -ge 2 ] && [ "$good" = "$all" ] \
			&& ok "P1 $ip: $all handshakes, kernel TLS $want in both directions" \
			|| fail "P1 $ip: $good of $all handshakes have kernel TLS state $want"
	done
else
	for ip in $A $B $C; do
		[ "$(CTL $ip "logcount PLAINTEXT BUILD")" -ge 1 ] || fail "P1 $ip: no plaintext warning"
	done
	[ $fails -eq 0 ] && ok "P1 plaintext build warns at startup"
fi

replace() { # replace <label> <ip> <name> <other ip>; c is offline throughout
	label=$1; ip=$2; name=$3; other=$4
	old_id=$(status "$ip" node_id)
	CTL $C stop
	sleep 1
	CTL "$ip" reset
	R "$ip" "echo mine > $TREE/$label-own"
	R "$other" "echo during > $TREE/$label-during; doas rm $TREE/f$5"
	CTL "$ip" start
	wait_for 40 is_joined "$ip" || { fail "$label: not joined"; CTL "$ip" log 12; }
	new_id=$(status "$ip" node_id)
	[ -n "$new_id" ] && [ "$new_id" != "$old_id" ] || fail "$label: node ID $old_id -> $new_id"
	wait_for 40 same $A $B || fail "$label: a and b differ"
	content "$other" "$label-own" mine || fail "$label: the new node's own file is missing"
	absent "$ip" "f$5" || fail "$label: deleted file came back"
	# The new node changes a file with a long history, and deletes one.
	# Received files belong to root.
	R "$ip" "doas sh -c 'echo $label-new > $TREE/f1'; doas rm $TREE/f$6"
	wait_for 30 content "$other" f1 "$label-new" || fail "$label: change lost on $other"
	CTL $C start
	wait_for 40 same $A $B $C || fail "$label: c differs after coming back"
	content $C f1 "$label-new" || fail "$label: change lost on c"
	absent $C "f$5" || fail "$label: c still has the file $other deleted"
	absent $C "f$6" || fail "$label: c still has the file $name deleted"
	link $C "$name" | grep -q "id=$new_id " || fail "$label: c does not see the new ID"
}

note "P2 replace b while c is offline"
before=$fails
replace P2 $B b $A 2 3
[ $fails -eq $before ] && ok "P2 (b is now $new_id)"

note "P3 replace a, the seeding node, while c is offline"
before=$fails
replace P3 $A a $B 4 5
[ $fails -eq $before ] && ok "P3 (a is now $new_id)"

if [ "$transport" = mtls ]; then
	note "P4 DANE: b has a matching TLSA record, c a wrong one"
	before=$fails
	pin=$(R $B "openssl x509 -in /tmp/brfs-node.pem -noout -pubkey | openssl pkey -pubin -outform DER | sha256 -q")
	bad=$(printf wrong | sha256 -q)
	R $A "printf '%s\n' 'server:' ' interface: 127.0.0.1' ' username: \"\"' ' chroot: \"\"' ' directory: \"/tmp\"' ' pidfile: \"/tmp/rig-dns.pid\"' ' use-syslog: no' ' logfile: \"/tmp/rig-dns.log\"' \
		' local-data: \"_4590._tcp.b. 60 IN TLSA 3 1 1 $pin\"' \
		' local-data: \"_4590._tcp.c. 60 IN TLSA 3 1 1 $bad\"' > /tmp/rig-dns.conf
		cp /etc/resolv.conf /tmp/resolv.keep
		doas local-unbound -c /tmp/rig-dns.conf
		echo nameserver 127.0.0.1 | doas tee /etc/resolv.conf >/dev/null
		doas cp /tmp/brfs.conf /tmp/brfs.conf.keep"
	CTL $A start
	wait_for 20 is_linked $A b
	link $A b | grep -q "trust=dane" || fail "P4 b is not DANE verified: $(link $A b)"
	sleep 5
	[ -z "$(link $A c)" ] || fail "P4 c is connected in spite of its TLSA record"
	[ "$(CTL $A "logcount peer c dropped")" -ge 1 ] || fail "P4 no refusal of c in the log"
	R $A "grep 'peer c dropped' /tmp/brfsd.log | head -1"

	# A CA that signed neither b nor c: the matching record is enough for b.
	R $A "doas sh /tmp/brfs-conf-key.sh tls_ca '\"/tmp/brfs-hostile/wrong-ca.pem\"'"
	CTL $A start
	wait_for 20 is_linked $A b
	link $A b | grep -q "trust=dane" || fail "P4 DANE did not work without the CA"

	R $A "doas pkill -F /tmp/rig-dns.pid; doas cp /tmp/resolv.keep /etc/resolv.conf
		doas mv /tmp/brfs.conf.keep /tmp/brfs.conf
		doas rm -f /tmp/rig-dns.conf /tmp/rig-dns.log /tmp/rig-dns.pid /tmp/resolv.keep"
	CTL $A start
	wait_for 20 is_linked $A c || fail "P4 c not back after removing the records"
	[ $fails -eq $before ] && ok "P4"
fi

if [ "$fails" -eq 0 ]; then
	echo "PEERS PASS ($transport)"
else
	echo "PEERS FAIL ($fails failures)"
	exit 1
fi
