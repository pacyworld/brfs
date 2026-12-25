#!/bin/sh
# t-resync-kill.sh — kill -9 a receiver while RESYNC fetches are pending.
# Covers a full pull (receiver watermark 0) and a journal diff, and checks
# that every file arrives after restart with no manual resync.
#
# usage: sh tests/vm/t-resync-kill.sh
set -u

A=10.66.0.11; B=10.66.0.12; C=10.66.0.13
TREE=/data/replicated
LOG=/tmp/brfsd.log
CSDB=/var/db/brfs/csdb/data.mdb
CTLM=$HOME/.brfs-ssh-trk
SSH="ssh -n -o BatchMode=yes -o ConnectTimeout=60"
fails=0

for ip in $A $B $C; do
	ssh -MNf -o BatchMode=yes -o ConnectTimeout=60 \
		-o ControlPath=$CTLM-$ip -o ControlPersist=10m admin@$ip
done
trap 'for ip in $A $B $C; do ssh -O exit -o ControlPath=$CTLM-$ip admin@$ip 2>/dev/null; done' EXIT

note() { echo "== $*"; }
ok()   { echo "ok: $*"; }
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }

R() { $SSH -o ControlPath=$CTLM-$1 admin@$1 "$2"; }
CTL() { R "$1" "sh /tmp/brfs-node-ctl.sh $2"; }

stop_daemon() { # stop_daemon <ip>
	R "$1" 'doas pkill -x brfsd 2>/dev/null || true'
	i=0
	while R "$1" 'pgrep -x brfsd >/dev/null 2>&1' && [ $i -lt 100 ]; do
		sleep 0.1; i=$((i+1))
	done
	R "$1" 'pgrep -x brfsd >/dev/null 2>&1' && return 1
	return 0
}

start_daemon() { # start_daemon <ip> [logfile]
	log=${2:-$LOG}
	R "$1" "doas rm -f $log
		doas sh -c 'nohup /tmp/brfsd --config=/tmp/brfs.conf > $log 2>&1 &'"
	i=0
	while ! R "$1" "doas grep -q 'watch root registered' $log" && [ $i -lt 100 ]; do
		sleep 0.1; i=$((i+1))
	done
	R "$1" "doas grep -q 'watch root registered' $log"
}

wait_joined() { # wait_joined <ip>
	i=0
	while [ $i -lt 100 ]; do
		R "$1" 'doas /tmp/brfsctl status 2>/dev/null' | grep -q '^joined: yes' && return 0
		sleep 0.1; i=$((i+1))
	done
	return 1
}

mtime_of() { R "$1" "doas stat -f %m $CSDB" | tr -d ' \r\n'; }

wait_checkpoint() { # wait_checkpoint <ip> <previous-mtime>: wait for LMDB commit
	m0=$2
	i=0
	while [ $i -lt 120 ]; do
		m=$(mtime_of "$1")
		[ -n "$m" ] && [ "$m" != "$m0" ] && return 0
		sleep 0.1; i=$((i+1))
	done
	return 1
}

wait_count() { # wait_count <ip> <prefix> <n> <timeout-s>
	R "$1" "i=0; while [ \$i -lt $((4 * $4)) ]; do
		n=\$(ls $TREE/$2-*.bin 2>/dev/null | wc -l | tr -d ' ')
		[ \"\$n\" = \"$3\" ] && exit 0
		sleep 0.25; i=\$((i+1))
	done
	echo \"count=\$n\" >&2; exit 1"
}

set_rate() { # set_rate <ip> <bytes-per-second|->
	R "$1" "doas sh /tmp/brfs-conf-key.sh rate_limit $2 && doas pkill -HUP -x brfsd"
	i=0
	while [ $i -lt 50 ]; do
		if [ "$2" = "-" ]; then
			R "$1" 'doas /tmp/brfsctl status' | grep -q '^rate_limit: 0 ' && return 0
		else
			R "$1" 'doas /tmp/brfsctl status' | grep -q "^rate_limit: $2 " && return 0
		fi
		sleep 0.1; i=$((i+1))
	done
	return 1
}

write_burst() { # write_burst <prefix> <n>
	R "$A" "i=0; while [ \$i -lt $2 ]; do dd if=/dev/urandom of=$TREE/$1-\$i.bin bs=1024 count=32 2>/dev/null; i=\$((i+1)); done"
}

start_receiver_wait() { # fresh log, wait RESYNC complete + pending fetches
	start_daemon "$B" || return 1
	i=0
	while [ $i -lt 120 ]; do
		if R "$B" "doas grep -q 'RESYNC from a complete' $LOG" &&
		   R "$B" 'doas /tmp/brfsctl status' | grep -q '^incoming: [1-9]'; then
			return 0
		fi
		sleep 0.1; i=$((i+1))
	done
	return 1
}

kill_and_wait() {
	R "$B" 'doas pkill -9 -x brfsd'
	i=0
	while R "$B" 'pgrep -x brfsd >/dev/null 2>&1' && [ $i -lt 100 ]; do
		sleep 0.1; i=$((i+1))
	done
	return 0
}

reset_rig() {
	for ip in $A $B $C; do
		R "$ip" 'doas pkill -x brfsd 2>/dev/null || true; sleep 1
			doas rm -rf /var/db/brfs /data/replicated /tmp/brfsd.log
			doas mkdir -p /var/db/brfs /data/replicated
			doas chown admin /data/replicated'
	done
	start_daemon "$A" || fail "start A"
	start_daemon "$B" || fail "start B"
	CTL $A seed >/dev/null || fail "seed A"
	wait_joined $B || fail "B joined"
}

# ---------------------------------------------------------------- setup
note "reset A and B with an empty seeded tree"
reset_rig

# ============================================ phase 1: full pull
note "Phase 1: full pull, kill B with fetches pending, restart"
stop_daemon $B || fail "stop B before full pull"
set_rate $A 100000 || fail "set A rate_limit"
write_burst p1 80
m0=$(mtime_of $A)
wait_checkpoint $A "$m0" || fail "A burst not committed"
start_receiver_wait || fail "B full-pull RESYNC did not start"
R "$B" 'doas /tmp/brfsctl status' | grep '^incoming:' | sed 's/^/  before kill: /'
m0=$(mtime_of $B)
wait_checkpoint $B "$m0" || fail "B checkpoint before kill"
kill_and_wait
R "$B" "n=\$(ls $TREE/p1-*.bin 2>/dev/null | wc -l | tr -d ' '); echo \"  -9 at: \$n/80 files\""
set_rate $A - || fail "restore A rate_limit"
start_daemon "$B" || fail "restart B after full pull"
if wait_count $B p1 80 60; then
	ok "full pull: all 80 files arrived after restart with no manual resync"
else
	fail "full pull: files missing after restart"
fi

# ============================================ phase 2: journal diff
note "Phase 2: diff from B's watermark, kill B with fetches pending, restart"
i=0; wm=""
while [ $i -lt 100 ]; do
	wm=$(R $B 'doas /tmp/brfsctl metrics' 2>/dev/null | sed -n 's/^brfs_journal_wm{node="b",peer="a"} //p')
	[ -n "$wm" ] && [ "$wm" -ge 80 ] && break
	sleep 0.2; i=$((i+1))
done
[ -n "$wm" ] && [ "$wm" -ge 80 ] || fail "B watermark did not settle before phase 2 (wm=${wm:-none})"
note "  B settled watermark for A: $wm"
stop_daemon $B || fail "stop B before diff"
set_rate $A 100000 || fail "set A rate_limit again"
write_burst p2 80
m0=$(mtime_of $A)
wait_checkpoint $A "$m0" || fail "A second burst not committed"
start_receiver_wait || fail "B diff RESYNC did not start"
R "$A" "doas grep -aF 'serving RESYNC diff to b from journal seq' $LOG" | \
	grep -q "from journal seq $((wm + 1)) " \
	&& ok "A served B a diff from seq $((wm + 1))" || fail "phase 2 was not a journal diff"
R "$B" 'doas /tmp/brfsctl status' | grep '^incoming:' | sed 's/^/  before kill: /'
m0=$(mtime_of $B)
wait_checkpoint $B "$m0" || fail "B checkpoint before diff kill"
kill_and_wait
R "$B" "n=\$(ls $TREE/p2-*.bin 2>/dev/null | wc -l | tr -d ' '); echo \"  -9 at: \$n/80 new files\""
set_rate $A - || fail "restore A rate_limit after diff"
start_daemon "$B" || fail "restart B after diff"
if wait_count $B p2 80 60; then
	ok "diff: all 80 new files arrived after restart with no manual resync"
else
	fail "diff: new files missing after restart"
fi
wait_count $B p1 80 5 >/dev/null 2>&1 || fail "phase 2 disturbed phase 1 files"

echo
if [ $fails -eq 0 ]; then
	echo "RESYNC-KILL PASS"
else
	echo "RESYNC-KILL FAIL ($fails failures)"
	exit 1
fi
