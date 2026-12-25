#!/bin/sh
# t-slow-link.sh - slow-link fetch scheduling and silent-peer recovery.
#
# Phase 1: 1Mbps, 96 x 1MiB from A to B and C.  Both receivers must
# converge with no fetch stalls, no manifest stream desync, no send-queue
# saturation, and exactly one chunk serve per file per receiver at A.
# Phase 2: freeze A mid-transfer.  B must detect the silent peer after
# 30 s, drop it and retry; after A resumes the file must converge on B
# and C without manual resync.
# Phase 3: three-node burst; no missing-source NACKs.
# Phase 4: 1Mbps join of 50,000 records; no fetch-silent drops.
# Phase 5: immutable target directory; install retry delay grows to the
# 30 s cap and the file lands once the directory is writable.
# Phase 6: changed-then-renamed file while the new content is in flight;
# the new content must land under the new name with matching hashes.
#
# usage: sh tests/vm/t-slow-link.sh
set -u

A=10.66.0.11; B=10.66.0.12; C=10.66.0.13
TREE=/data/replicated
LOG=/tmp/brfsd.log
CTLM=$HOME/.brfs-ssh-slow
SSH="ssh -n -o BatchMode=yes -o ConnectTimeout=60 -o ControlPath=$CTLM-%h"
fails=0

mkdir -p "$HOME/.brfs-ssh-slow"
for ip in $A $B $C; do
	ssh -MNf -o BatchMode=yes -o ConnectTimeout=60 \
		-o ControlPath=$CTLM-$ip -o ControlPersist=1h admin@$ip 2>/dev/null || true
done

note() { echo "== $*"; }
ok()   { echo "ok: $*"; }
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }

R() { $SSH admin@"$1" "$2"; }
CTL() { R "$1" "sh /tmp/brfs-node-ctl.sh $2"; }
WAN() { ip=$1; shift; $SSH admin@"$ip" "sh /tmp/brfs-wan-ctl.sh $*"; }

peers_of() {
	case "$1" in
	$A) echo "$B $C" ;;
	$B) echo "$A $C" ;;
	*)  echo "$A $B" ;;
	esac
}

wan_set_all() {
	for ip in $A $B $C; do
		for peer in $(peers_of "$ip"); do
			WAN "$ip" set "${peer##*.}" "$peer" "$1" "$2" "$3"
		done
	done
}

wan_clear_all() { for ip in $A $B $C; do WAN "$ip" clear; done; }

cleanup() {
	for ip in $A $B $C; do
		R "$ip" 'doas pkill -CONT -x brfsd 2>/dev/null || true' >/dev/null 2>&1
	done
	wan_clear_all >/dev/null 2>&1
	rm -f "$HOME/.brfs-ssh-slow/want" "$HOME/.brfs-ssh-slow/got"
	for ip in $A $B $C; do
		ssh -O exit -o ControlPath=$CTLM-$ip admin@$ip 2>/dev/null
	done
}
trap cleanup EXIT

count_on() { ip=$1; shift; CTL "$ip" "logcount $*" | tr -d ' \r\n'; }
sha_on() { R "$1" "sha256 -q $2 2>/dev/null" | tr -d ' \r\n'; }

write_files() { # write_files <ip> <prefix> <n> <size-kb>
	R "$1" "i=0; while [ \$i -lt $3 ]; do dd if=/dev/urandom of=$TREE/$2-\$i.bin bs=1k count=$4 2>/dev/null; i=\$((i+1)); done"
}

wait_started() {
	i=0
	while [ $i -lt 600 ]; do
		if CTL "$1" started >/dev/null 2>&1 &&
		   R "$1" 'doas /tmp/brfsctl status >/dev/null 2>&1'; then
			return 0
		fi
		sleep 0.1; i=$((i+1))
	done
	return 1
}

wait_joined() {
	i=0
	while [ $i -lt 120 ]; do
		R "$1" 'doas /tmp/brfsctl status 2>/dev/null' | grep -q '^joined: yes' && return 0
		sleep 0.25; i=$((i+1))
	done
	return 1
}

reset_rig() {
	wan_clear_all
	for ip in $A $B $C; do CTL "$ip" reset; done
	for ip in $A $B $C; do CTL "$ip" start; done
	for ip in $A $B $C; do wait_started "$ip" || fail "brfsd start on $ip"; done
	CTL $A seed >/dev/null || fail "seed on A"
	wait_joined $B || fail "B joined"
	wait_joined $C || fail "C joined"
}

wait_count() { # wait_count <ip> <prefix> <n> <timeout-s>
	R "$1" "i=0; while [ \$i -lt $((2 * $4)) ]; do
		n=\$(ls $TREE/$2-*.bin 2>/dev/null | wc -l | tr -d ' ')
		[ \"\$n\" = \"$3\" ] && exit 0
		sleep 0.5; i=\$((i+1))
	done
	echo \"count=\$n\" >&2; exit 1"
}

wait_file() { # wait_file <ip> <rel> <want-sha> <timeout-s>
	ip=$1; rel=$2; want=$3; tmo=$4; i=0
	while [ $i -lt $((2 * tmo)) ]; do
		got=$(sha_on "$ip" "$TREE/$rel")
		[ "$got" = "$want" ] && return 0
		sleep 0.5; i=$((i + 1))
	done
	echo "  (timeout waiting for $rel on $ip: want=$want got=$got)"
	return 1
}

wait_live() { # wait_live <ip> <node> <target> <timeout-s>
	R "$1" "i=0; while [ \$i -lt $((2 * $4)) ]; do
		n=\$(doas /tmp/brfsctl metrics 2>/dev/null | sed -n 's/^brfs_records{node=\"$2\",state=\"live\"} //p')
		[ -n \"\$n\" ] && [ \"\$n\" -ge $3 ] && exit 0
		sleep 0.5; i=\$((i+1))
	done
	echo live=\$n >&2; exit 1"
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

note "setup: init ipfw/dummynet on all nodes"
for ip in $A $B $C; do
	WAN "$ip" init || { echo "FATAL: wan init on $ip"; exit 1; }
done
wan_clear_all

# ------------------------------------------------------- phase 1: 1Mbps
note "Phase 1: 1Mbps, 96 x 1MiB A -> B,C (no stalls/desync/re-fetch)"
reset_rig
wan_set_all - - 1Mbit/s
t0=$(date +%s)
write_files $A sl 96 1024
wait_count $B sl 96 1800 || fail "B did not receive 96 files at 1Mbps"
wait_count $C sl 96 1800 || fail "C did not receive 96 files at 1Mbps"
el=$(( $(date +%s) - t0 ))
for dst in $B $C; do
	R $A "i=0; while [ \$i -lt 96 ]; do sha256 -q $TREE/sl-\$i.bin 2>/dev/null || echo NONE; i=\$((i+1)); done" > "$HOME/.brfs-ssh-slow/want"
	R $dst "i=0; while [ \$i -lt 96 ]; do sha256 -q $TREE/sl-\$i.bin 2>/dev/null || echo NONE; i=\$((i+1)); done" > "$HOME/.brfs-ssh-slow/got"
	cmp -s "$HOME/.brfs-ssh-slow/want" "$HOME/.brfs-ssh-slow/got" || fail "phase 1 hash mismatch on $dst"
done
for ip in $A $B $C; do
	st=$(count_on "$ip" no progress)
	[ "$st" = "0" ] || fail "phase 1: stall on $ip ($st)"
	ds=$(count_on "$ip" manifest stream desync)
	[ "$ds" = "0" ] || fail "phase 1: manifest desync on $ip ($ds)"
	sat=$(count_on "$ip" send queue saturated)
	[ "$sat" = "0" ] || fail "phase 1: send-queue saturation on $ip ($sat)"
done
sv=$(( $(count_on "$A" "from b: serving") + $(count_on "$A" "from c: serving") ))
[ "$sv" = "192" ] || fail "phase 1: A served $sv chunks (expected 192, one per file per receiver)"
note "  phase 1 converged in ${el}s, serves=$sv"

# --------------------------------------------------- phase 2: silent peer
note "Phase 2: frozen sender (silent peer) -> fetch silent drop, resume, converge"
wan_clear_all
reset_rig
set_rate $A 500000 || fail "set A rate_limit"
R $A "dd if=/dev/zero of=$TREE/silent.bin bs=1m count=16 2>/dev/null"
want=$(sha_on $A "$TREE/silent.bin")
i=0
while [ $i -lt 100 ]; do
	R $B 'doas /tmp/brfsctl status 2>/dev/null' | grep -q '^incoming: [1-9]' && break
	sleep 0.1; i=$((i+1))
done
[ $i -lt 100 ] || fail "B never started the silent.bin fetch"

R $A 'doas pkill -STOP -x brfsd'
i=0
while [ $i -lt 180 ]; do
	R $B "doas grep -qF 'fetch silent' $LOG" && break
	sleep 0.5; i=$((i+1))
done
R $B "doas grep -qF 'fetch silent' $LOG" || fail "B did not log fetch silent after sender froze"
CTL $B started >/dev/null 2>&1 || fail "B daemon exited during silent peer"
R $A 'doas pkill -CONT -x brfsd'
set_rate $A - || fail "restore A rate_limit"
wait_file $B silent.bin "$want" 240 || fail "B did not converge silent.bin after resume"
wait_file $C silent.bin "$want" 240 || fail "C did not converge silent.bin after resume"
note "  phase 2 converged silent.bin on B and C after resume"

# ------------------------------------------- phase 3: three-node burst
note "Phase 3: 3-node 500-file burst, no missing-source NACKs"
wan_clear_all
reset_rig
write_files $A nk 500 1
wait_count $B nk 500 300 || fail "B did not receive 500 files"
wait_count $C nk 500 300 || fail "C did not receive 500 files"
for dst in $B $C; do
	R $A "i=0; while [ \$i -lt 500 ]; do sha256 -q $TREE/nk-\$i.bin 2>/dev/null || echo NONE; i=\$((i+1)); done" > "$HOME/.brfs-ssh-slow/want"
	R $dst "i=0; while [ \$i -lt 500 ]; do sha256 -q $TREE/nk-\$i.bin 2>/dev/null || echo NONE; i=\$((i+1)); done" > "$HOME/.brfs-ssh-slow/got"
	cmp -s "$HOME/.brfs-ssh-slow/want" "$HOME/.brfs-ssh-slow/got" || fail "phase 3 hash mismatch on $dst"
done
for ip in $B $C; do
	nacks=$(R "$ip" "doas grep -cF 'NACK from' $LOG 2>/dev/null || true" | tr -d ' \r\n')
	[ "$nacks" = "0" ] || fail "phase 3: $nacks NACKs received on $ip"
done
note "  phase 3 converged 500 files on B and C with zero NACKs"

# --------------------------------------- phase 4: 50k-record join at 1Mbps
note "Phase 4: 1Mbps join of 50,000 small records (no fetch-silent drop)"
wan_clear_all
for ip in $A $B $C; do CTL "$ip" reset; done
CTL $C stop
R $A "cd $TREE && jot -w 'd-%d' 49000 0 48999 | xargs mkdir"
R $A "i=0; while [ \$i -lt 1000 ]; do : > $TREE/f-\$i; i=\$((i+1)); done"
CTL $A start
wait_started $A || fail "A did not start for 50k join"
CTL $A seed >/dev/null || fail "A seed failed for 50k join"
wait_live $A a 50000 1200 || fail "A did not record 50,000 live files"
WAN $A set 12 $B - - 1Mbit/s
WAN $B set 11 $A - - 1Mbit/s
CTL $B reset
# Pre-create the directory entries on B: creating 49k directories under
# concurrent resync writes trips a guest UFS softdep mkdirat panic; existing
# paths make makePath take the EEXIST branch without allocating new blocks.
R $B "cd $TREE && jot -w 'd-%d' 49000 0 48999 | xargs mkdir"
CTL $B start
i=0
while [ $i -lt 960 ]; do
	R $B "doas grep -qF 'RESYNC from a complete: 50000 entries' $LOG" && break
	sleep 0.5; i=$((i+1))
done
R $B "doas grep -qF 'RESYNC from a complete: 50000 entries' $LOG" || fail "B did not complete the 50k RESYNC stream at 1Mbps"
silent=$(R $B "doas grep -cF 'fetch silent' $LOG 2>/dev/null || true" | tr -d ' \r\n')
[ "$silent" = "0" ] || fail "phase 4: silent-peer drop during 1Mbps join ($silent)"
note "  phase 4 joined 50k records at 1Mbps with zero silent-peer drops"
CTL $B stop
wan_clear_all
for ip in $A $B $C; do CTL "$ip" reset; done

# ----------------------------------- phase 5: install retry backoff
note "Phase 5: immutable target dir -> growing retry delay, then converge"
reset_rig
R $A "mkdir $TREE/d"
i=0
while [ $i -lt 120 ]; do
	R $B "test -d $TREE/d" && break
	sleep 0.25; i=$((i+1))
done
R $B "test -d $TREE/d" || fail "phase 5: d not replicated before chflags"
R $B "doas chflags schg $TREE/d" || fail "phase 5: chflags schg d failed"
R $A "head -c 2097152 /dev/urandom > $TREE/d/x"
want=$(sha_on $A "$TREE/d/x")
sleep 40
delays=$(R $B "doas grep -a 'fetch d/x failed' $LOG | sed -n 's/.*retry in \\([0-9][0-9]*\\)ms.*/\\1/p'" | tr '\n' ' ')
nfails=$(R $B "doas grep -ac 'install d/x failed' $LOG 2>/dev/null || true" | tr -d ' \r\n')
R $B "doas chflags noschg $TREE/d"
[ -n "$nfails" ] && [ "$nfails" -ge 4 ] && [ "$nfails" -le 20 ] || fail "phase 5: unexpected install failure count ($nfails)"
maxd=$(printf '%s\n' $delays | sort -n | tail -1)
ones=$(printf '%s\n' $delays | grep -cx 1000 || true)
[ "$ones" -le 1 ] || fail "phase 5: retry delay stayed at 1000ms ($delays)"
[ -n "$maxd" ] && [ "$maxd" -ge 16000 ] || fail "phase 5: retry delay did not grow ($delays)"
wait_file $B d/x "$want" 90 || fail "phase 5: d/x did not land after unlock"
note "  phase 5 failures=$nfails delays='$delays' landed after unlock"

# ----------------------------------- phase 6: change then rename race
note "Phase 6: changed-then-renamed file lands new content under new name"
reset_rig
R $A "head -c 4194304 /dev/urandom > $TREE/r1"
old=$(sha_on $A "$TREE/r1")
wait_file $B r1 "$old" 120 || fail "phase 6: initial r1 did not converge on B"
set_rate $A 200000 || fail "phase 6: set A rate_limit"
R $A "head -c 4194304 /dev/urandom > /tmp/r1new; cat /tmp/r1new > $TREE/r1"
sleep 5
R $A "mv $TREE/r1 $TREE/r2"
sleep 3
set_rate $A - || fail "phase 6: restore A rate_limit"
want2=$(sha_on $A "$TREE/r2")
wait_file $B r2 "$want2" 120 || fail "phase 6: r2 new content did not converge on B"
R $B "test ! -e $TREE/r1" || fail "phase 6: old r1 path still exists on B"
[ "$want2" != "$old" ] || fail "phase 6: r2 content did not change"
note "  phase 6 r2 converged with new hash on B"
for ip in $A $B $C; do CTL "$ip" reset; done

echo
if [ $fails -eq 0 ]; then
	echo "SLOW-LINK PASS"
else
	echo "SLOW-LINK FAIL ($fails failures)"
	exit 1
fi
