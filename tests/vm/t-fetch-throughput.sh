#!/bin/sh
# t-fetch-throughput.sh - receiver throughput for the deployed binaries.
# Runs three scenarios against the same prepared sender tree:
#   5000 small files on LAN, 500 small files at 50ms/direction, 1GiB LAN.
# B starts blank for each measured run so the full pull exercises the
# fetch scheduler; C is stopped to isolate A -> B.
# Prints one "PERF <scenario> <milliseconds>" line per scenario.
#
# usage: sh tests/vm/t-fetch-throughput.sh
set -u

A=10.66.0.11; B=10.66.0.12; C=10.66.0.13
TREE=/data/replicated
CTLM=$HOME/.brfs-ssh-perf
SSH="ssh -n -o BatchMode=yes -o ConnectTimeout=60 -o ControlPath=$CTLM-%h"
fails=0

mkdir -p "$HOME/.brfs-ssh-perf"
for ip in $A $B $C; do
	ssh -MNf -o BatchMode=yes -o ConnectTimeout=60 \
		-o ControlPath=$CTLM-$ip -o ControlPersist=1h admin@$ip 2>/dev/null || true
done

R() { $SSH admin@"$1" "$2"; }
CTL() { R "$1" "sh /tmp/brfs-node-ctl.sh $2"; }
WAN() { ip=$1; shift; $SSH admin@"$ip" "sh /tmp/brfs-wan-ctl.sh $*"; }

wan_clear_all() { for ip in $A $B $C; do WAN "$ip" clear; done; }

cleanup() {
	wan_clear_all >/dev/null 2>&1
	for ip in $A $B $C; do
		ssh -O exit -o ControlPath=$CTLM-$ip admin@$ip 2>/dev/null
	done
}
trap cleanup EXIT

for ip in $A $B $C; do
	WAN "$ip" init || { echo "FATAL: wan init on $ip" >&2; exit 1; }
done
wan_clear_all

now_ms() { perl -MTime::HiRes=time -e 'printf "%.0f\n", time() * 1000'; }

wait_started() {
	i=0
	while [ $i -lt 100 ]; do
		CTL "$1" started >/dev/null 2>&1 && return 0
		sleep 0.1; i=$((i+1))
	done
	return 1
}

metric_live() {
	R $A 'doas /tmp/brfsctl metrics 2>/dev/null' | \
		sed -n 's/^brfs_records{node="a",state="live"} //p' | tr -d ' \r\n'
}

wait_live() { # wait_live <target> <timeout-s>
	R $A "i=0; while [ \$i -lt $(($2 * 10)) ]; do
		n=\$(doas /tmp/brfsctl metrics 2>/dev/null | sed -n 's/^brfs_records{node=\"a\",state=\"live\"} //p')
		[ -n \"\$n\" ] && [ \"\$n\" -ge $1 ] && exit 0
		sleep 0.1; i=\$((i+1))
	done
	echo live=\$n >&2; exit 1"
}

wait_count_b() { # wait_count_b <prefix> <count> <timeout-s>
	R $B "i=0; limit=$(($3 * 50)); while [ \$i -lt \$limit ]; do
		n=\$(ls -f $TREE 2>/dev/null | grep -c '^$1')
		[ \"\$n\" -eq $2 ] && exit 0
		sleep 0.02; i=\$((i+1))
	done
	echo count=\$n >&2; exit 1"
}

wait_file_b() { # wait_file_b <name> <timeout-s>
	R $B "i=0; limit=$(($2 * 50)); while [ \$i -lt \$limit ]; do
		[ -f $TREE/$1 ] && exit 0
		sleep 0.02; i=\$((i+1))
	done
	exit 1"
}

prepare_ab() {
	wan_clear_all
	CTL $C stop
	CTL $A reset
	CTL $B reset
	CTL $A start
	wait_started $A || { echo "setup: A did not start" >&2; exit 1; }
	CTL $A seed >/dev/null || { echo "setup: A seed failed" >&2; exit 1; }
}

run_b_timed_script() { # run_b_timed_script <remote-wait-snippet> ; prints ms
	t0=$(now_ms)
	CTL $B start
	$1 || return 1
	echo $(( $(now_ms) - t0 ))
}

# --- scenario 1: 5000 small files on LAN
prepare_ab
base=$(metric_live)
R $A "i=0; while [ \$i -lt 5000 ]; do printf '%01024d' \$i > $TREE/p-\$i.bin; i=\$((i+1)); done"
wait_live $((base + 5000)) 300 || { echo "setup: A did not record 5000 files" >&2; exit 1; }
for run in 1 2 3; do
	CTL $B reset
	ms=$(run_b_timed_script 'wait_count_b p- 5000 600') || { echo "PERF 5000small_lan FAIL" >&2; fails=$((fails + 1)); continue; }
	echo "PERF 5000small_lan $ms"
done

# --- scenario 2: 500 small files at 50ms per direction
prepare_ab
WAN $A set 12 $B 50 0 0
WAN $B set 11 $A 50 0 0
base=$(metric_live)
R $A "i=0; while [ \$i -lt 500 ]; do printf '%01024d' \$i > $TREE/s-\$i.bin; i=\$((i+1)); done"
wait_live $((base + 500)) 120 || { echo "setup: A did not record 500 files" >&2; exit 1; }
for run in 1 2 3; do
	CTL $B reset
	ms=$(run_b_timed_script 'wait_count_b s- 500 300') || { echo "PERF 500_small_50ms FAIL" >&2; fails=$((fails + 1)); continue; }
	echo "PERF 500_small_50ms $ms"
done
wan_clear_all

# --- scenario 3: 1GiB file on LAN
prepare_ab
base=$(metric_live)
R $A "dd if=/dev/urandom of=$TREE/big.bin bs=1m count=1024 2>/dev/null"
wait_live $((base + 1)) 300 || { echo "setup: A did not record 1GiB file" >&2; exit 1; }
for run in 1 2 3; do
	CTL $B reset
	ms=$(run_b_timed_script 'wait_file_b big.bin 600') || { echo "PERF 1gib_lan FAIL" >&2; fails=$((fails + 1)); continue; }
	echo "PERF 1gib_lan $ms"
done

[ $fails -eq 0 ] || exit 1
