# BrFS (BSD Replicated File System) — DFSR-style Replicated Folder Engine for FreeBSD

Status: IMPLEMENTATION (v0.9, 2026-09-12) — Phase 0 + Phase 1 + Phase 2
complete; Phase 3 underway: durable journal, watermark RESYNC diffing,
ack-horizon, fetch pipelining + rate limiting, and RDC deltas
(cross-file seeds, protocol v4) all landed and rig-proven.
Name: FINAL — **BrFS** ("Brrr... it's cold"). Daemon: `brfsd`, kmod: `brfs.ko`, utility: `brfsctl`.
Owner: Daniel
Target: FreeBSD 15.0+ (VFS event notification points / inotify landed 15.0-RELEASE)
Runs atop: UFS2 or ZFS — filesystem-agnostic, a SERVICE over the VFS, not a filesystem
Hosting: Forgejo PRIMARY (pacyworld.dev, Pacy World org) + GitHub MIRROR
Test env: 3 bhyve VMs on freebsd-dev1.morante.com (zvols on **vault pool** — Storage pool ~94% full)
Driver use case: replace cdn-sync.sh (rsync+lockf cron hack) for Pacy World CDN replication

## v0.4 locked decisions (2026-08-23)

1. **CAP: AP, multi-master, eventual consistency.** Raft REJECTED for the data
   path (CP consensus blocks writes during partition; wrong tradeoff for CDN).
   v1 membership = static config, no consensus needed anywhere.
   Raft-for-membership deferred post-POC.
2. **Minimum hosts: 2 members, NO quorum.** Design N-member full-mesh; POC on 3 VMs.
3. **Conflicts: LWW (ver, node ID) tiebreak + QUARANTINE** — loser moved to
   /var/db/brfs/conflicts/ (ConflictAndDeleted analog, OUTSIDE the replicated
   tree). Supersedes v0.3 "loser dropped in POC".
4. **brfs.ko is REQUIRED — single change-feed backend.** No inotify runtime
   backend, no backend= config knob, no escape hatch. inotify demoted to
   dev/test oracle tooling (inotify-tools, share/examples/inotify, dtrace
   vfs::vop_inotify probes).
5. **Rename is first-class**: kernel emits cookie-paired IN_MOVED_FROM/
   IN_MOVED_TO (global atomic inotify_rename_cookie) — protocol carries
   MOVE_FROM/MOVE_TO(cookie); no create+delete artifacts.
6. **Channel: /dev/brfs cdev + batched read** (bpf/auditpipe-proven pattern,
   ~1M ev/s ceiling). mmap shared ring = Phase 3+ drop-in optimization
   (record layout stays mmap-compatible; SPSC drainer-thread model chosen for
   it). Netlink kept on the board ONLY for multi-consumer (e.g. brfsctl live
   tail). Rejected: custom EVFILT filter (kevent carries no payload), devd,
   sysctl/ioctl polling, auditpipe, EVFILT_VNODE.
7. **brfsd is single-process, multi-threaded** (one drainer thread owns ring
   pop — preserves mmap SPSC discipline; workers via pipe-trick wakeup).
   Multi-process brfsd considered-and-rejected (feed is single-consumer;
   content set needs single owner; Capsicum-in-one-process is the privsep
   answer if a security review demands it).
8. **brfsctl utility** (/var/run/brfsd.sock in Phase 1): status, peers,
   backlog, resync [path], conflicts list|restore|prune, journal stats;
   sysctl-backed `stats` works standalone from day one.
9. **Jails/nullfs**: nullfs interop both directions inherited via the
   VOP-dispatch-layer tap; jails can't kldload → kmod on host kernel, jailed
   brfsd consumes /dev/brfs via devfs ruleset; registration resolves in the
   caller's namespace to the same vnode/fileid; kmod filters by dir fileid
   lineage (mount-alias-agnostic); containment falls out free (a jail can
   only register what it can resolve); ONE brfsd per kernel (single-open) →
   multi-node tests need separate bhyve VMs, not jails sharing a kernel.
10. **Layered catch-up durability** (ring = accelerator, never dependency):
    (a) brfsd restart, kmod alive → ring backlog drain, resume from
    last-consumed seq (USN analog); (b) ring overflow → overflow flag →
    targeted tree rescan; (c) first start / kmod reload / reboot → startup
    scan vs persisted content set (stat compare, hash only suspicious),
    synthesize delta events; (d) node offline → peer RESYNC via HELLO
    version exchange. Phase 3 durable on-disk journal replaces scans with
    tail-from-seq.
11. P0.0 (autodo UAF fix) DONE: mac_do_auto v0.3.1 shipped, port merged
    (deluxe PR #239 + extra_ports), man pages, prod-installed on freebsd-dev1.

## Kernel mechanism (verified in local 15.x /usr/src)

- Notification points are flag-gated macros in sys/inotify.h in VOP
  pre/post-hooks: INOTIFY(vp, ev) self events; INOTIFY_NAME(vp, dvp, cnp, ev)
  named events; INOTIFY_MOVE (rename cookie pair); all gate on
  vn_irflag_read() & (VIRF_INOTIFY|VIRF_INOTIFY_PARENT) → VOP_INOTIFY(vp, dvp,
  cnp, event, cookie), default vop_stdinotify → vn_inotify().
- Events fire at the VOP dispatch layer → one tap covers UFS + ZFS +
  NFS-server-side accesses (article dtrace stack: nfsrvd_read → vop_read_post
  → VOP_INOTIFY_APV) + nullfs both directions. Zero cost when BrFS is not
  running (flag unset → single predictable-false branch).
- Hardlink nuance: names via namecache, event may carry a different link's
  name → filter by dir fileid lineage + cnp name at tap.
- **Tap design (P0.2 spike finalizes)**: (1) interpose vop_inotify in fs vop
  vectors (ufs_vnodeops, ZFS vnop tables — plain fn-ptr structs, save/restore
  on load/unload), prefix-filter by registered roots, emit to ring, call
  through to vop_stdinotify; (2) keep gate flags set for vnodes under
  registered roots — VIRF_INOTIFY_PARENT propagation to new child vnodes is
  THE open spike question (struct inotify_softc opaque → no kernel-side
  watch; expect direct v_irflags manipulation + propagation at lookup/create);
  (3) NO-GO fallback = small owned kernel patch (registration API,
  upstreamable), NEVER an inotify userland backend.

## brfs.ko (C — event tap + delivery only; no logic, no file-format parsing)

- /dev/brfs cdev + mtx-protected fixed-size ring of struct brfs_event
  { seq, op, cookie, dir_fileid, fileid, name }. NO path resolution in kernel
  (vn_fullpath self-deadlock lesson). read() blocks via msleep; poll via
  selrecord + KNOTE_UNLOCKED; brfsd kqueue EVFILT_READ with EV_CLEAR, batched
  drain.
- Single-open guard (atomic, EBUSY). ioctl push at daemon startup (watch
  roots, event mask — AUTODO_SET_POLICY pattern). security.brfs.* sysctls
  (enabled, event_count, ring_drops, log_events, ring_size, test_event).
- Safety bar (autodo UAF lessons): ring MALLOC'd MOD_LOAD, freed MOD_UNLOAD
  after asserting no open fd; unload drains knotes, wakes readers ENXIO; zero
  hot-path MALLOC; witness/dtrace audits; T9 load/unload/reload stress.
- Ring size is a DURABILITY parameter (bounds safe brfsd downtime before a
  scan) — sysctl/tunable at load; default from P0.2 measured event rates.

## brfsd (Zig — all replication logic)

- kqueue event core (EV_CLEAR conns, staged changelist, pipe-trick wakeup,
  close(pipe_wr) broadcast shutdown — house async rules; McpBridge event core
  = proven template). Zig I/O: prefer ZIO (lalinsky) or std.Io.Threaded; pin
  zig version at scaffolding (mac_do_auto zig:015; McpBridge hit 0.16
  breakage).
- Modules: events.zig (/dev/brfs consumer + ioctl setup — ONLY detection
  path), contentset.zig ({id, ver, size, mtime, sha256, state}; LMDB-backed
  since Phase 2 — vendored LMDB 1.0.0 in lib/lmdb, static, hash-verified
  against databases/lmdb distinfo; the in-memory map stays the query layer,
  LMDB is the write-through durable store under state_dir/csdb),
  journal.zig (per-path coalescing), protocol.zig (mutation-tested codec,
  securemilter-lib pattern), peer.zig/server.zig (full mesh,
  retries/backoff), tls.zig (mutual TLS, DANE first), members.zig (who is
  in the mesh), offload.zig (DNS lookups, certificate loading), installer.zig (staging +
  atomic rename + echo suppression + quarantine), resync.zig, config.zig
  (UCL via base-system privateucl, sole consumer), ctl.zig (brfsd.sock
  server).

## Scale model

Status against the house scale rules. "Gap" means the rule is not met.

| Question | Answer |
|---|---|
| Execution model | **Gap.** One event loop runs the protocol, the content set and all peer connections. A drainer thread reads the kernel ring, one completion worker hashes, fsyncs and installs, four offload threads do DNS and certificate loading. A multi-loop model is not designed yet. |
| Blocking or CPU-heavy work on the loop | **Gap.** LMDB commits, tree scans, SHA-256 of received chunks and TLS handshakes run on the loop. With `tls_ktls = false`, or when the kernel declines, so does the bulk encryption. DNS, certificate loading, fsync and whole-file hashing do not. |
| Connections | At most 16 members, one connection each, plus at most 32 that are not verified yet. A full mesh is not a many-clients server; the load is bytes and file changes, not connections. |
| Many requests per connection | Yes. Fetches are pipelined (`fetch_window`) and replies carry path and version. |
| Bounded queues, backpressure | Per-peer send queues are capped and a saturated peer is dropped. Ring overflow falls back to a rescan. Fetch pending queue is unbounded metadata for now (see open item). |
| Beyond one host | Every member holds a full copy and serves reads locally. Writes reach every member, so write load does not shrink with more nodes. |
| Measured | tests/vm/t-overhead.sh and the WAN track. **Gap:** no load generator with written throughput targets. |

## Protocol (full mesh, mutual TLS)

Framed binary length-prefixed: HELLO(version, node ID, name),
ANNOUNCE(path, op, size, mtime, sha256, ver), FETCH_REQ/DATA/ACK,
TOMBSTONE(path, ver), RESYNC_REQ/ENTRY, MOVE_FROM/MOVE_TO(cookie) rename
pairs. All ops idempotent. See docs/protocol.md.

## Correctness rules (non-negotiables)

1. Atomic install (staging + rename(2), same-fs verified at startup).
2. Idempotent everything.
3. LWW (ver, node ID), loser → quarantine, ≤1 generation divergence.
4. Per-path coalescing.
5. Per-path monotonic ordering (older dropped, newer queued).
6. Self-echo suppression (installer's rename never re-announces — T7).
7. Wire path validation: every path in an incoming message is validated
   (relative to root, no empty/./.. components, no leading /) before ANY
   filesystem use (T16 hostile-peer test).
8. Version derivation: ver = (origin_node, origin_seq), persistent per-node
   monotonic counter — no wall-clock in ordering (T18 clock-skew test).
9. Metadata policy: mode+mtime replicated; uid/gid NOT (service user owns
   content per node); no ACL/xattr/symlink/device in POC.

## Phases

- Phase 0 spikes: ALL DONE. P0.0 (autodo UAF fix); P0.1 notification-point
  characterization (findings below, GO); P0.2 GATING kmod spike (tap +
  flags + ring + /dev/brfs — GO, findings below); P0.3 bhyve 3×VM rig on
  vault pool (RUNNING: brfs-a/b/c, vmctl-brfs); P0.4 repo scaffolding.
- Phase 1: POC end-to-end ON brfs.ko from day one. T1–T8 green on 3 VMs with
  mid-test daemon restarts. **DONE 2026-08-24 (fb4b1b5)**: T1–T8 + T10 PASS
  (tests/vm/repl-tests.sh), tap-smoke green on all 3 VMs after.
  ~~Known POC limitation: big-file install blocks the core loop (fsync)~~ —
  RESOLVED in Phase 2 (completion worker, see below).
- Phase 2: kernel hardening — **DONE 2026-08-26**: epoch-style unload
  drain (preemptible epoch section around the tap + epoch_wait_preempt in
  MOD_UNLOAD, replacing pause(hz)); move-out unflag (MOVE_FROM strips,
  MOVE_TO re-flags only when the destination parent is flagged — plus two
  rig-found interaction bugs: readdir IN_ACCESS self-events fighting the
  unflag walk, and destination cache_enter running before the post-hook);
  watch-removal flag-strip decision (hourly daemon ADDROOT re-push — a
  kernel refcount is infeasible); ring sizing/drop (t-ringoverflow.sh:
  6000-create storm vs kill -9'd daemon, drops + OVERFLOW marker + rescan
  convergence); overhead (t-overhead.sh: find/open-close within noise,
  +25% on a worst-case single-file write storm); T9 matrix
  (t9-lifecycle.sh, N rounds, M_BRFS leak check); T11 full fidelity under
  load (t11-fidelity.sh: genuine inotify watcher as oracle, 24k events
  matched, 6058 rename cookies paired, zero drops).
  **LMDB content-set swap DONE 2026-08-24** (closes design-review gaps
  #7/#9/#12):
  - contentset.zig persistence is now LMDB (vendored 1.0.0, lib/lmdb,
    statically linked — no guest pkg dependency).  Every flush/checkpoint
    is ONE write-txn commit (records + ring-seq checkpoint + local seq
    counter atomic + fsync'd) → gap #12 crash consistency by construction;
    torn-tail machinery deleted.  A corrupt env is moved aside
    (csdb.corrupt-<ts>) and rebuilt via the scan/RESYNC floor.
  - Gap #7 tombstone retention/GC: tombstones are durable first-class keys
    carrying deleted_at (wall-clock retention stamp, NEVER ordering).
    gcTombstones() runs hourly from the daemon timer and drops tombstones
    older than 7 days (DFSR ConflictAndDeleted window).  The second half
    of the locked retention rule — all-member-ack horizon — is D35
    watermark-based (landed 2026-09-11; see Phase 3c below).
  - Gap #9 delete-vs-modify rule LOCKED: pure LWW on (seq, origin).  A
    winning offline modify (M > tombstone N) RESURRECTS the file (fetch/
    install over the tombstone; the deleting side has no copy to
    quarantine); a winning tombstone quarantines the divergent live copy
    (installer.quarantine, existing ConflictAndDeleted behavior).  Pinned
    by unit tests in contentset.zig and resync.zig; T19 is the rig proof.
  - Gotchas (accepted, documented): fixed 1 GiB map (sparse; MDB_MAP_FULL
    runbook: stop brfsd, `mdb_copy -c csdb csdb.compact`, swap, start);
    csdb shares state_dir's free-space precondition with quarantine
    (gap #18); relative paths limited to 480 bytes (LMDB 511-byte key cap;
    digest-key scheme is Phase 3 material if ever needed).  No migration
    from the POC log/snapshot format — POC state is throwaway, the scan
    floor rebuilds.
  - LMDB ≠ the Phase 3 durable journal: the content set is current-state
    KV (RESYNC diff source); the journal (tail-from-seq replay) still
    arrives in Phase 3 and coexists.
  **Daemon hardening DONE 2026-08-24** (second Phase 2 daemon commit):
  - Installer fsync/rename OFF the core loop: complete() split into
    beginComplete (core: incremental-hash final, fstat, detach) +
    finishComplete (single FIFO completion worker: fsync, divergent-dest
    hash+quarantine, rename, meta).  The 200MB-install core-loop stall
    (~30-70s, mesh-snowballing) is gone; the rig log shows the core loop
    processing the install's own kernel events 19ms after handoff.
    Ordering rules that keep async completion correct: an in-flight or
    completing fetch is the effective stored version for both ANNOUNCE and
    RESYNC_ENTRY (the resync path was the hole — a restart pull from TWO
    peers double-fetched, and the duplicate jobs shared one staging path:
    second rename -> FileNotFound); a completion result landing under a
    newer stored record is reverted on disk; one install's MOVE_TO+ATTRIB
    events are swallowed by an O(1) fileid/gen identity marker (persisting
    until the completion callback — NO re-hash of the installed file on the
    core loop).
  - brfsctl control socket /var/run/brfsd.sock (0600, unix, text protocol:
    one-line request, response until EOF): status, peers, backlog, journal,
    resync, conflicts list|restore <name>|prune [substr].  Handled on the
    core kqueue (no threads); responses capped at 16KB.  Restore renames
    the quarantined file back into the tree WITHOUT an echo marker — the
    tap announces it as fresh local content (operator override semantics).
    Covered by the ctl smoke block in tests/vm/repl-tests.sh.
  **Kernel hardening (part 1) DONE 2026-08-25**:
  - Epoch-style unload drain: every tap invocation runs inside a
    preemptible epoch section (epoch_enter_preempt; the tap may sleep —
    GETATTR, v_addpollinfo); MOD_UNLOAD restores all patched vectors and
    then epoch_wait_preempt() gives a HARD drain guarantee, replacing the
    pause(hz) grace.
  - Move-out unflag: vnodes renamed OUT of watched trees are stripped at
    MOVE_FROM (files: VIRF_INOTIFY_PARENT immediately, guarded by
    no-genuine-watches on the source parent; dirs: VIRF_INOTIFY + PARENT
    immediately + deferred unflag subtree walk that also strips child
    PARENT flags when the parent was stripped by us).  MOVE_TO re-flags
    only when the DESTINATION parent is flagged (the INOTIFY_MOVE gate
    passes via the source parent too — an unconditional re-flag would
    undo the strip).  Rig-found and fixed en route (dtrace + kmod
    log_events on brfs-a): (a) the unflag walk's own readdirs fire
    IN_ACCESS back into the tap (vop_readdir_post), whose upgrade-on-
    sight re-flagged just-stripped dirs via their lingering PARENT flag —
    upgrade-on-sight is now MUTATION-ONLY and the dir's PARENT is
    stripped alongside INOTIFY; (b) cache_enter at the rename destination
    runs BEFORE the post-hook, so the MOVE_FROM strip removed the fresh
    flag for in-tree renames — the MOVE_TO half now re-establishes PARENT
    unconditionally when the destination parent is flagged.
  - Watch-removal flag-strip decision: DECIDED — daemon-side periodic
    idempotent ADDROOT re-push (hourly, daemon.zig timerPass).  A
    kernel-side flag refcount is infeasible: struct inotify_softc is
    opaque and watch removal cannot be interposed.
  - Verified: 60 host unit tests + kmod compile check; extended
    tap-smoke.sh (new move-out/move-back-in battery) PASS on all 3 VMs;
    repl-tests.sh T1–T8+T10 + ctl smoke PASS on the rig after redeploy.
  **Daemon correctness fixes 2026-08-26** (found by the new
  ring-overflow rig test + T5 stress):
  - Version-seq preallocation (crash safety): the persisted meta
    local_next_seq is now a RESERVED CEILING kept seq_reserve_window
    (65536) ahead of the next issuable seq — bumped at open and topped
    up at every commit; nextVersion() force-commits and re-reserves if a
    burst exhausts the window.  Before, announces between flushes were
    lost on kill -9 and the restarted daemon re-issued already-announced
    (origin, seq) versions for DIFFERENT paths — peers dropped them as
    duplicates and LWW diverged (rig-proven with a 6000-file storm).
  - Rescan in-flight guard: resync.scan() takes an InFlight predicate
    (daemon's incoming map) and never announces/tombstones paths the
    fetch/install machinery owns.  Before, an install-storm ring
    overflow → rescan re-origined in-flight installs as fresh LOCAL
    versions (2058 phantom announces on the rig); three files whose
    origin seqs lost LWW were tombstoned mesh-wide (content survived in
    conflicts/, restored by hand).
  - Never land a losing install: a fetch that lost the version race
    while transferring is discarded pre-landing (staging deleted, no
    tree mutation, no quarantine of the winner); a winning local upsert
    aborts a losing in-flight fetch; the superseded-mid-flight revert
    now keeps the identity echo marker through the revert's DELETE
    (a delete-swallow closes it) and RESTORES the quarantined divergent
    copy (the winner's content) instead of leaving a live record with
    no file on disk.
  - T5 now polls for convergence (60s) instead of a fixed 5s sleep — an
    announce-race fetch restart recovered by the stall re-drive takes
    ~17s on the rig.
  - New rig tests: t-ringoverflow.sh (6000-create storm with the daemon
    kill -9'd: ring drops, OVERFLOW marker, rescan convergence, no
    phantom announces), t9-lifecycle.sh (T9 matrix: veto/clean
    unload/M_BRFS freed/replication after reload, N rounds),
    t-overhead.sh (syscall microbench + 13k-file find, loaded vs
    unloaded — tap cost within noise for find/open-close, ~25% on a
    worst-case single-file 20k-write storm, ~4us/op).
  - run_tests.sh now also builds the exe targets: `zig build test` does
    NOT fully analyze them (a broken daemon.zig call site passed green).
  PLUS (promoted 2026-08-24, user): **TLS/mTLS between nodes** — rationale:
  (a) users will run BrFS across the public internet regardless of the
  LAN-only intent; (b) compliance regimes require encryption of all data in
  motion, including LANs/VPNs.  Mutual TLS is the only transport of a normal
  build; docs/protocol.md has the rules.  Also: WAN/chaos test track (see
  test matrix).
- Phase 3 (underway):
  **Durable per-volume journal DONE 2026-09-07** (0473a03): LMDB-backed
  append-only change log in the same env as the content set.  Every
  content-set upsert atomically appends a journal entry keyed by a
  monotonically increasing u64 seq.  journalTail(min_seq) iterates from
  a given seq; journalGc(min_seq) trims old entries.  Daemon integration:
  hourly GC alongside tombstone GC (retain last 1M entries); brfsctl
  status shows seq+entries; Prometheus metrics brfs_journal_seq and
  brfs_journal_entries.  Foundation for Phase 3b watermark-based RESYNC
  diffing — the wire protocol's vector field is preserved; watermark
  negotiation needs a new RESYNC_REQ field or opcode (Phase 3b).
  **onMoveTo hash off core loop DONE 2026-09-07** (same commit):
  the big-file-rename case called hashFile synchronously; now uses
  fileid/gen identity via noteEchoRename with auto_clear echo semantics.
  **processUpsert hash off core loop DONE 2026-09-10**: every local file
  change re-hashed the whole file synchronously at debounce fire (the
  biggest remaining core-loop block).  Now the core does a stat-only
  unchanged fast path (size/mode/mtime/inode identity) and hands real
  content hashing to the single-FIFO completion worker; the announce is
  issued from the completion callback only after a fresh stat confirms
  the hashed bytes still stand (dirty flag re-drives otherwise), so
  versions are taken at announce time, never at submit time.
  **Phase 3b watermark-based RESYNC diffing DONE 2026-09-10** (second
  session): RESYNC_REQ carries the requester's contiguous applied journal
  seq for the sender (0 = full pull, retained forever as the fallback for
  first contact / GC'd range / rebuilt journal); the sender streams
  journalTail(wm+1) in 4096-entry chunks (fresh LMDB read txn per chunk,
  freelist never pinned); RESYNC_ENTRY gains the sender's journal seq;
  RESYNC_DONE gains the sender's journal head which settles the new
  watermark.  Watermarks persist per-peer in the meta DBI (wm_<origin>
  keys), lazily during a stream (every 4096 applied) and authoritatively
  at DONE.  Contiguity is the soundness argument the per-origin-MAX
  vector could never give: a mid-stream conn drop truncates, nothing
  more; the next RESYNC resumes at the persisted watermark and replays
  at most one 4096-entry prefix idempotently.  The version vector stayed
  EMPTY through Phase 3b (it also fed the tombstone-GC ack horizon, where
  the same over-coverage hole would have returned) and is REMOVED in
  Phase 3c.
  Rig test: tests/vm/t-journal-resync.sh.
  **Phase 3c ack-horizon revival DONE 2026-09-11** (D35, protocol v3):
  tombstone GC early-collection runs on per-peer journal-watermark
  claims.  Every record carries the local journal seq of its own last
  mutation (Record.journal_seq; record values grew 104→112 bytes, legacy
  values decode provenance-0 = TTL-only).  Claims: RESYNC_REQ.journal_wm
  (stream start) + new WM_ECHO from the stream receiver at its exact
  watermark-persist points (lazy 4096-entry boundary, DONE settle) —
  claims track activity; the checkpoint tail-push gives a quiet mesh a
  stream to echo over every commit batch.  Sender keeps the LATEST claim
  per member (never the max: a regressed claim = rebuilt member state;
  its full pull re-covers everything first).  collection rule: every
  configured peer's claim >= the tombstone's journal_seq AND every
  configured peer has claimed at least once.  The journal itself remains
  the delivery safety net: an early-collected tombstone re-serves to any
  later low-claiming peer from its journal entry for the whole 1M-entry
  retention depth.  Deleted: the RESYNC_REQ version vector,
  buildVector/vectorCovers/MemberVector, brfs_member_vector_lag
  (replaced by brfs_member_ack_wm per-member claim gauge).  Added:
  `brfsctl gc` on-demand GC pass (the hourly pass by hand; rig tests
  and operators can observe horizon behavior without an hour's wait).
  Unit tests: claim-table semantics (rise/regress/quorum/jseq0), record
  stamping + horizon consult, legacy-value decode + mixed-vintage journal
  streaming, codec roundtrips.  Rig test: tests/vm/t-ackhorizon.sh.
  Resync watermark hold: tests/vm/t-resync-kill.sh covers kill -9 with
  pending RESYNC fetches for both a full pull and a journal diff.
  **CI-backlog fixes 2026-09-10**: the libcrypto atexit test-binary
  crash was an LMDB cursor-closed-after-txn-commit UAF in journalGc
  (latent on the daemon's hourly journal GC, caught by UBSan under
  jemalloc junk filling — CI now runs the unit suite under
  MALLOC_CONF=junk:true); the kmod compile check skips on runners
  without /usr/src (CI had been red since the workflow landed).
  **t-rmdir-root.sh DONE 2026-09-07**: dedicated rig test for the P0.2
  root-dir rmdir/revoke analytical answer (daemon survives, freezes,
  recovers after root recreation).
  **Fetch pipelining + rate limiting DONE 2026-09-12** (D36): the pull is
  no longer RTT-serialized — the requester keeps fetch_window bytes
  (default 8 MiB) requested-ahead of staging per fetch (chunks land in
  request order over the ordered conn; the installer's strict-offset
  staging already enforces it, so the window is pure depth; NACK
  fallbacks reseed the window at the staged tail).  rate_limit is now
  ENFORCED as a per-peer-conn egress credit bucket (1 s of rate capacity,
  refilled by the daemon timer at <=100 ms cadence while any conn is
  parked; applies to everything on the conn — no QoS classes; 0 =
  unlimited).  Both knobs are SIGHUP-reloadable against the runtime
  values (not the startup config).  No protocol change.  New surface:
  fetch_window config key, brfs_rate_limit_bytes_per_second +
  brfs_rate_tokens{node,peer} gauges, the knobs in brfsctl status.
  Rig: t-shaping.sh — 32 MiB over a ~100 ms-delayed pair lands in
  4.7 s windowed vs 11.0 s with a 1 MiB (serialized) SIGHUP'd window,
  and a 2 MiB/s egress cap paces a 16 MiB file to 7.25 s (~7 s model);
  WAN track, repl-tests, t12-t20, t-journal-resync, t-ackhorizon,
  t-guard re-PASS on the new binaries.
  **RDC deltas + cross-file seeds DONE 2026-09-12** (D37, protocol v4):
  files at/above rdc_min (default 64 KiB, config+SIGHUP `rdc`/`rdc_min`)
  replicate by chunk manifest instead of whole-file pull.  Content-
  defined chunking (gear rolling hash, min 16 KiB / ~32 KiB mean / 64 KiB
  hard max; BLAKE3-truncated-16 chunk ids — see "performance" below).
  Requester sends CHUNK_REQ; the sender's completion worker recomputes
  the file's whole sha256 while cutting chunks (mismatch = NACK-stale +
  fresh ANNOUNCE, the fetch_req convention), caches the manifest per
  (fileid,gen) behind a sha+size guard for fan-out, and streams MANIFEST
  frames (~512 KiB, ordered, cursor-chained).  The receiver resolves
  each chunk against a content-addressed seed index — a SEPARATE
  rebuildable LMDB env (state_dir/rdcdb, by_path + DUPSORT by_hash,
  MDB_NOSYNC with checkpoint-cadence sync): verified local copies run on
  the completion worker (pread+hash per chunk; stale entries degenerate
  to literals), missing bytes pull as literal ranges through the
  unchanged FETCH_REQ/FETCH_DATA pipelined window (lit/copies write
  disjoint staging offsets; completion = plan accounted; final whole-file
  sha256 on the worker before install).  Index feeds: local announce
  hash jobs chunk in their existing read pass; RDC installs re-index
  from their finishComplete pass; file/dir renames re-key
  (renamePath/renamePrefix, no re-chunk); hourly sweep evicts tombstoned
  paths; MDB_MAP_FULL latches insert-read-only (logs+metric; recovery:
  restart after removing state_dir/rdcdb).  Every failure degrades to
  the pre-D37 whole pull (no index | nack_no_rdc | per-chunk verify
  failure | final hash mismatch).  Metrics: brfs_rdc_copy_bytes,
  brfs_rdc_literal_bytes, brfs_rdc_manifests_served,
  brfs_rdc_index_chunks, brfs_rdc_index_readonly; brfsctl status shows
  the same.  Rig: t-rdc.sh — 1 MiB edit of 16 MiB replicated with
  15.6 MiB local-copy + 1.1 MiB literal; cross-file seed (15 MiB of
  another file + 1 MiB novel) same shape; sender-side rdc=false
  (nack_no_rdc) and receiver-side downgrade paths; a genuinely stale
  index (offline byte overwrite, identity-preserved) copied 0 bytes
  (verify-on-use rejected every chunk) and still converged.
  Rig-found fixes en route: the completion worker copied the CompleteJob
  into the result BEFORE finishComplete mutations (silently dropped
  job.quarantined for the superseded-install restore AND every RDC
  install's chunk set — pre-existing latent bug, now jobs land in
  results post-mutation); per-chunk SHA-256 dominated the D37 pass at
  24 MB/s on the rig Xeons (no SHA-NI; T13's 1.1 GiB announce blew its
  600 s budget) — chunk ids are BLAKE3 now (~14x) and the whole-file
  announce/install digest uses libcrypto EVP (~10x) with an equivalence
  unit test; hostile FETCH_REQ len > 1 MiB could panic the serve-side
  pread slice (clamped).  t-shaping's content gates now poll for the
  landed file ("install queued" precedes the worker-side hash+rename).
  Full battery re-PASS on D37 binaries: repl-tests, t12-t20 9/9 (incl.
  T13), t-journal-resync, t-ackhorizon, t-guard, t-shaping, t21-t24-wan,
  t-rdc.  103 host unit tests (Debug+ReleaseSafe; CI jemalloc-poisoned).
  Remaining Phase 3 items: node add/remove, >3 nodes, resync
  skip-on-(size,sha) (now partially subsumed: RDC dedups byte-identical
  regions already; the skip wins the no-manifest fast path for exact
  duplicates), upstreamable registration API if patch fallback used.
  **Open item: unbounded fetch queue.** Queued fetches keep per-path
  metadata only; there is no entry cap or overflow full RESYNC, and
  bounding the queue with backpressure is deferred to a separate change.
  **Slow-link fetch recovery DONE 2026-12-24** (local branch
  fix/slow-link-refetch): per-peer byte budget and fair round-robin over
  at most 128 active fetches, per-source FIFOs with O(1) activation and a
  retry heap ordered by deadline, source selection preferring the
  announcing peer (alternates only when a known holder or the announcer
  failed/gone), peer silence on missing bytes of any kind while the peer
  owes an answer (from max(last byte, obligation start)), single-fetch
  stall bound at the sender wbuf cap plus one maximum frame, sender 5 s
  empty-MANIFEST heartbeat, cut-failure NACK, and tolerant duplicate or
  restarted manifest/fetch-data frames with malformed frames still
  dropping. Single stalled fetches never trigger a full mesh RESYNC;
  retries happen without reconnect, grow to the 30 s cap across failed
  attempts of the same version, and watermark holds remain until the
  fetch applies. Renames apply immediately for queued, active and
  completing fetches; the core ensures the install parent exists before
  submitting and the worker only renames into it, so a late old-path
  result is superseded and reverted, or fails and retries if still
  wanted. Quarantined content is restored only onto a live record and
  otherwise stays in conflicts. New gauges: brfs_fetch_queued,
  brfs_fetch_active. Rig coverage: tests/vm/t-slow-link.sh and
  tests/vm/t-fetch-throughput.sh.
  **Known issue (2026-12-25):** brfs-b guest FreeBSD 15.1 UFS soft updates
  panicked twice with `panic: flush_newblk_dep: Bad newblk` during the
  49,000-directory resync (stack: `kern_mkdirat`, `ffs_vput_pair`,
  `ffs_syncvnode`, `softdep_sync_buf`; no `brfs.ko` frame). Phase 4 was
  invoked 8 times without pre-created B directories: 2 early runs with
  50,000 flat files, 5 runs with 49,000 directories + 1,000 files, and
  1 run with 1,000 directories + 49,000 files. B panicked in 2 of the 8,
  both 49,000-directory runs. Stress load
  (49,000 dirs + 1,000 files + four parallel 4KB writers with fsync,
  brfsd stopped): 3 rounds with `brfs.ko` unloaded and 2 rounds with it
  loaded, no panic in either, so not reproduced without brfsd;
  `t-slow-link.sh` phase 4 keeps pre-created B directories as mitigation.
- **Code-review backlog landings 2026-08-28** (gaps #7/#10/#11/#14/#15/
  #16/#17/#18/#19 + man pages + CI + metrics):
  - #18 staging free-space precondition: beginFetch refuses a fetch whose
    announced size exceeds f_bavail minus a 64 MiB reserve BEFORE staging
    a byte; the stall/expire + resync round retries once space exists.
  - #17 mass-delete guard (src/guard.zig): local tombstone transitions
    counted in a 10 s window; >= 64 AND > 50% of the live tree latches
    the guard (local tombstones suppressed — scan-derived deletes funnel
    through the same choke point, so the floor cannot re-derive the storm
    while latched).  Dir deletes are weighted by live-descendant count
    (rig-proven: the subtree-cascading dir tombstone fired pre-latch).
    `brfsctl massdelete resume` releases the latch + opens a 2-minute
    bypass window (the re-derived storm would re-trip on its own
    threshold) + schedules the rescan that converges an intentional
    delete.  Rig test: t-guard.sh.
  - #19 SIGHUP runtime reconfig: peers are added and removed, the
    certificate, key and CA are reloaded, and the transfer settings
    change; name, paths, listen and events_drop log a warning and keep
    running values.  Signals are blocked process-wide in main() BEFORE
    any thread spawns and SIGHUP's disposition is reset from SIG_IGN:
    EVFILT_SIGNAL never reports an ignored signal, and a process signal
    lands on ANY unmasked thread.
    Rig test: t-sighup.sh.
  - #10 fetch source selection: the announce/resync source is tried
    first; a NACK-missing for the CURRENT attempt falls back to another
    ready peer (tried-list per fetch, no loops), keeping staged bytes;
    NACKs for superseded attempts are ignored.  docs/protocol.md carries
    the rule.  Plus the root fix the rig forced: RESYNC_REQ is now always
    an empty-vector FULL pull — a conn drop mid-announce-burst leaves
    holes the per-origin-MAX vector cannot express, and vector-diff
    resync answered "0 entries" while the requester was missing 934
    records (t-ringoverflow permanent divergence; healed instantly once
    full pulls landed).
  - #11 selective event filtering: daemon-side `events_drop` op-class
    list (kmod tap stays emit-all — per-root kernel attribution would
    need the hot-path lineage walk rejected in #13; br_mask ABI field
    stays reserved).  Dropped classes are scan-floor-recovered, never
    real-time; overflow is never droppable.
  - #16 forced unmount: runtime scans + re-push re-check the root fsid
    and freeze on mismatch (no tombstone storm of the "vanished" tree);
    startup with the fs down fails fast at ADDROOT; a rebuilt fs (fsid
    changed vs the LMDB-stamped root_fsid) freezes until the operator
    wipes state_dir.  ZFS fsid mount-stability verified empirically.
    Rig test: t-unmount.sh (testz scratch dataset).  Jailed-brfsd devfs
    ruleset sample: etc/devfs.rules.sample.
  - #7 all-member-ack horizon: first landed on RESYNC_REQ version
    vectors (superseded by D35 — vectors went permanently empty in
    Phase 3b).  Now: every member's claimed applied watermark for OUR
    journal (RESYNC_REQ.journal_wm + WM_ECHO) is recorded
    (members.Table, one claim per configured member); a tombstone is
    GC-collectable when TTL-expired OR covered by every configured peer's
    claim (early collection on a healthy mesh; a member never heard from
    keeps TTL as the only bound).
  - #14/#15 writeups (KBI assertion, MAC rejection rationale) + #11/#16
    decision records: docs/design-decisions.md.
  - Man pages: man/man4/brfs.4, man/man5/brfs.conf.5, man/man8/brfsd.8,
    man/man8/brfsctl.8 — mandoc -T lint WARNING-free (STYLE notes about
    sibling Xr cross-refs resolve only once installed in the system
    manpath — mandoc lint ignores MANPATH).
  - CI: .forgejo/workflows/ci.yaml (unit tests, exe build, kmod compile
    check, mandoc lint gate on WARNING/ERROR).
  - Metrics: `brfsctl metrics` — Prometheus text: kernel counters via
    sysctl + daemon gauges via the ctl socket, incl.
    brfs_member_vector_lag (per-member seq distance between our content
    set and the member's last announced vector — the "is the mesh caught
    up" gauge; note it reflects the member's LAST resync, so fresh writes
    show lag until the peer's next RESYNC_REQ).

## Test matrix (T1–T11)

T1 create, T2 modify, T3 delete, T4 nested dirs, T5 concurrent same-file
(LWW, no partials/storm), T6 resync after 100 offline changes, T7 no-echo,
T8 kill -9 mid-FETCH, T9 kmod load→T1–T8→unload→reload, T10 rename pairs
converge (no delete+create artifacts), T11 event fidelity vs dtrace oracle +
ring overflow→rescan. All repeated with mid-test daemon restarts.
Out of POC scope: deltas, durable journal, sync mode, ACL/symlink/device propagation, >3 nodes, WAN.

### WAN / chaos track (added 2026-08-24, user; **DONE 2026-08-29**)

The deployment target is cross-region WAN: three regions (FL/NY/SD,
10.7.7/8/6.0/24) interconnected by IPsec tunnels through OPNsense — tens of
ms of RTT, occasional loss, tunnel MTU quirks.  Rig:
`tests/vm/t21-t24-wan.sh` (host driver) + `tests/vm/brfs-wan-ctl.sh`
(guest helper) — dummynet pipes scoped to peer-pair traffic, one outbound
rule per peer per node; ssh from the host never matches a rule, so no
lockout is possible.  Correction: this section's original reference to
`ng_netem(4)` was mistaken — no such node ever existed in FreeBSD base
("netem" is the Linux tc qdisc); the in-tree netgraph link emulator is
ng_pipe(4).  ng_pipe was validated as an L2 alternative
and abandoned (impairs the ssh control channel, 100 Hz tick inflates
configured delays).  ipfw must be loaded with
`kenv net.inet.ip.fw.default_to_accept=1` FIRST — a cold `kldload ipfw`
installs default-deny and instantly locks out ssh (brfs-a needed a bhyve
reboot).

- T21 latency (measured 14/33/96 ms link RTT): convergence holds
  (12 files cross-origin in 4-5 s per tier), stall detector never
  false-fired, no wbuf saturation.
- T22 loss 0.5%/2% plr: convergence holds; serving count EXACTLY at
  expectation (48 chunks for 8x1MiB + 1x16MiB to two requesters, both
  tiers) — no re-fetch loop; zero hash mismatches (TLS+TCP integrity).
- T23 bandwidth cap: 10 Mbps converges clean (32 MiB in 34 s, no
  saturation); 1 Mbps with a 96 MiB burst trips the 64 MiB wbuf cap as
  designed (8-10 "send queue saturated" drops in 150 s), progress
  continues between drops (no livelock), and full convergence follows
  once the cap lifts.
- T24 partition: node C fully cut (plr 1 on both directions of both its
  links) for ~3 min of writes at ~39 ms RTT; partition held both ways
  (verified); heal + RESYNC converged all 42 files everywhere; zero
  quarantines.

**The track caught two real WAN-fatal TLS bugs** (invisible on LAN where
sockets never backpressure): missing partial-write modes corrupted the
record stream on `WANT_WRITE` retry after a wbuf realloc, and KTLS
retained the caller's freed buffer pointer across an interrupted write
(EFAULT, conn drop).  Both fixed; see "Nonblocking TLS writes under
backpressure" in docs/design-decisions.md.

## Packaging (after POC)

net/brfs in deluxe tree (sysutils fallback). PR #239 conventions:
MAINTAINER=daniel@morante.net; files/brfsd.in %%PREFIX%% via USE_RC_SUBR;
@sample under ETCDIR; USES=kmod uidfix zig:0NN; pkg-plist+PLIST_FILES
coexist for ${KMODDIR}; BATCH=yes; kmod pkg needs SRC_BASE in europa
poudriere jails (open item). Local battery before europa:
makesum/stage-qa/check-orphans/package, DEVELOPER=yes; Jenkins
overlay-update→bulk after local green.

## P0.1 findings (2026-08-23, source walk on 15.x /usr/src + host empirical run) — GO

Event taxonomy (all from VOP dispatch-layer post-hooks in vfs_subr.c /
vfs_vnops.c — filesystem-agnostic by construction):
- open → IN_OPEN; read/sendfile → IN_ACCESS; write/extend → IN_MODIFY;
  close → IN_CLOSE_WRITE / IN_CLOSE_NOWRITE
- create/mknod/mkdir/symlink/link → IN_CREATE (INOTIFY_NAME with dvp+cnp)
- unlink/rmdir → IN_DELETE + _IN_ATTRIB_LINKCOUNT (surfaces as IN_ATTRIB)
- rename → IN_MOVED_FROM/IN_MOVED_TO sharing a cookie from the global
  atomic inotify_rename_cookie (confirmed live on 15.0 host:
  `mv` emits the pair; `touch` = CREATE+OPEN+CLOSE_WRITE; `chmod` = ATTRIB;
  `rm` = DELETE; `mkdir` = CREATE)
- chmod/chown/utimes/truncate → IN_ATTRIB; revoke → INOTIFY_REVOKE path
- No recursion, as documented: `touch watched/subdir/nested` after watching
  only `watched` emits nothing — per-directory watches. The kmod's whole-tree
  flagging is what fixes this.

Flag machinery (the load-bearing details for the tap):
- vn_inotify_add_watch sets VIRF_INOTIFY on the watched vnode and walks
  existing dirents setting VIRF_INOTIFY_PARENT on each child
  (vfs_inotify.c:780-818); NEW children are flagged lazily at cache_enter
  (vfs_cache.c:2638) — that path only checks dvp's VIRF_INOTIFY and does not
  care who set it, so our own flagging propagates to new files for free.
- DECAY HAZARD: cache_vop_inotify (vfs_cache.c:4097-4102) UNSETS
  VIRF_INOTIFY_PARENT when no genuinely-watched parent is found. Avoided by
  the tap never forwarding to vop_stdinotify unless the vnode has real
  inotify watches (vp->v_pollinfo->vpi_inotify non-empty — both fields are
  in public struct vnode / vnode.h).
- Exported symbols a kmod can use: vn_irflag_set_cond, cache_vop_inotify,
  vop_stdinotify, inotify_log (all in vnode.h). struct inotify_softc is
  opaque (vfs_inotify.c-private) → no kernel-side inotify watch; not needed.
- nullfs: vn_inotify_add_watch notes the vnode may differ when nullfs is in
  the picture (vfs_inotify.c:821); our ADDROOT namei resolves in the
  caller's namespace to the operative vnode — jail/nullfs model holds.

Refined tap design for P0.2 (supersedes the earlier option list):
- Interpose vop_inotify on the UFS/ZFS vop vectors (enumerate all relevant
  vectors in the spike: file/dir/fifo). Fast path: zero registered roots →
  call original immediately.
- Handler: lineage-check (vp/dvp) against registered roots via namecache
  parent walk (same pattern as cache_vop_inotify) → brfs_emit() to ring.
  Forward to vop_stdinotify ONLY when real inotify watches exist on the
  vnode (preserves inotify compat; sidesteps the decay path).
- BRFSIOC_ADDROOT: namei in caller context (jail-correct), vref the root,
  vn_irflag_set_cond(root, VIRF_INOTIFY), dirent walk setting
  VIRF_INOTIFY_PARENT on existing children (mirror of vfs_inotify.c:780).
  New children propagate via cache_enter. Open spike question: root-dir
  removal/revoke handling while vref'd (vrele on DELROOT/unload; document
  behavior if the tree root is rmdir'd mid-watch).
- GO decision: mechanism is fully mapped with exported symbols; proceed to
  P0.2 implementation in the bhyve rig.

## P0.2 findings (2026-08-24, brfs-a/b/c bhyve rig, 15.1) — GO

The tap is implemented and validated. brfs.ko interposes vop_inotify on
the vop vectors serving registered trees and feeds /dev/brfs; brfsd
drains real filesystem events end-to-end.

Implementation decisions (settled by the spike):

- **Vector patching, lazy and vnode-driven** (supersedes "enumerate the
  vectors"): vfs_vector_op_register() BAKES defaults into each vector at
  registration, so patching default_vnodeops would be useless. Instead
  ADDROOT patches the vop_inotify slot of every vector encountered in
  the tree walk, discovered via vnode->v_op — no symbol references, so
  base-kernel UFS/FFS and module ZFS work identically with no
  MODULE_DEPEND. Only slots holding vop_stdinotify are replaced (bypass
  vectors like nullfs are skipped — their writes reach us via bypass
  re-dispatch on the lower vnode). Restore at DELROOT refcount-zero and
  MOD_UNLOAD. (#14 KBI: single-interposer enforced by the
  == vop_stdinotify precondition; we never stomp a foreign override.)
- **Emit-all** (#13, decided): NO lineage filtering in kernel. The VIRF
  gate flags scope the stream; the daemon discards events outside its
  roots by (fsid, dir_fileid). No namecache walk on the event path, no
  UAF surface. Validated: genuine inotify consumers' events simply pass
  through the same ring.
- **fileid/gen via guarded VOP_GETATTR in the tap**: all vfs_subr.c
  post-hook call sites hold the subject/parent locked EXCEPT the rename
  post hook (args are WILLRELE, already unlocked) — for that one the tap
  takes LK_SHARED|LK_NOWAIT and degrades to fileid=0 (daemon rescans) on
  contention or doom. No vnode locks are ever acquired without NOWAIT.
- **Recursion engine**: VIRF_INOTIFY on every directory (named child
  events are gated on the parent dir's VIRF_INOTIFY), VIRF_INOTIFY_PARENT
  on files (self events). Existing tree flagged by the ADDROOT walk
  (vfs_inotify.c dirent-walk pattern, recursive, iterative queue — no
  kernel stack recursion); new children propagate via cache_enter for
  free; new dirs upgraded by the tap at CREATE; populated dirs renamed
  INTO a tree get a deferred taskqueue subtree walk (preallocated pool —
  no allocation on the event path). The walk trigger must NOT key on
  "was already flagged": the MOVE_FROM half of a rename performs the
  upgrade before MOVE_TO is seen — walk on every MOVE_TO of a dir
  (in-tree moves degenerate to one readdir).
- **Pollinfo invariant (the hard-won one)**: inotify_log() dereferences
  vp->v_pollinfo with NO NULL check — genuine inotify only flags watched
  vnodes, which always have pollinfo. We allocate pollinfo
  (v_addpollinfo) BEFORE setting VIRF_INOTIFY on any directory. Without
  this, the first P0.2 run panicked (page fault in inotify_log from
  cache_vop_inotify, write to 0x18): stale tree flags survived a
  kldunload, the restored vector routed an open(2) on a flagged dir
  straight into vop_stdinotify, NULL pollinfo deref. DELROOT and
  MOD_UNLOAD now also strip directory flags via an unflag walk BEFORE
  vector restore; file PARENT flags self-heal via the genuine decay
  path. Panic regression test (unload with flagged tree, then fts-based
  rm -rf) now passes clean.
- **Forwarding guard**: events reach vop_stdinotify only when genuine
  inotify watches exist on vp/dvp (vpi_inotify non-empty) — otherwise
  vn_inotify's cache_vop_inotify fallback would strip our PARENT flags
  (decay hazard from P0.1, confirmed live: see below).
- **Root-dir rmdir/revoke while vref'd (P0.1 open question, ANSWERED)**:
  the vref pins the doomed vnode; a DELETE event for the root itself
  still fires (named gate on the subject's own VIRF_INOTIFY) so the
  daemon learns the tree died; ops via surviving open fds still fire and
  are safe (pollinfo invariant + emit-all); DELROOT skips the unflag
  walk for doomed roots (cannot readdir), residue is inert after vector
  restore and fades with vnode recycling; re-ADDROOT of the same path
  re-resolves to the new vnode and re-flags. No deadlock, no leak beyond
  transient flags.
- **Consecutive-dedup in the ring**: identical (op, dir_fileid, fileid,
  name) events collapse; a 50-write storm yielded ~12 events (drain
  boundaries). Rename pairs never dedup (op differs). The synthetic
  test_event sysctl uses unique names so it can still fill the ring.
- **Ring overflow**: validated — 5000-event burst into a 4096 ring =
  4096 enqueued + 904 drops, and the next event is preceded by
  BRFS_OP_OVERFLOW (daemon logs "tree rescan required"). Marker seq is
  assigned before the triggering event so ring order stays monotonic.

Validation matrix (all on the 3-VM rig unless noted):

- T11-lite event fidelity: scripted op battery (create/modify/mkdir/
  nested/chmod/rename/delete/import/storm) matches ground truth on
  brfs-a, brfs-b, brfs-c; dir fileids verified against stat(1); va_gen
  disambiguates inode reuse (deleted file vs recreated same-inode file
  carry different gen).
- Oracle coexistence: genuine inotify watcher on the tree received the
  same CREATE/MOVED_FROM/MOVED_TO/DELETE with the SAME rename cookies as
  the brfs feed while brfsd drained concurrently.
- brfsd restart mid-stream: ops performed while the daemon was down
  (including a create inside a directory created during the outage)
  drained intact on restart; seq continuity preserved.
- ZFS: full battery on a file-backed pool passes, including
  same-dataset populated-dir rename-in + deferred walk. (Cross-dataset/
  pool rename is EXDEV — not a case.) NOTE: early ZFS run showed
  spurious pool-wide coverage — root cause was a leftover brfsd from a
  failed attempt still registered on the pool root; single-open guard
  makes overlapping generations confusing in logs. Clean step-by-step
  re-run shows no walk escape and silent gates outside the root.
- Lifecycle: load/unload/reload across repeated rounds, SIGTERM clean
  exit, unload veto while the daemon holds the device (EBUSY), DELROOT
  silence (events stop), reload + re-ADDROOT green.
- Repeatable: tests/vm/tap-smoke.sh runs the battery + lifecycle checks
  and passes on all three VMs.

Known limitations (documented, POC-accepted):

- inotify watch REMOVAL inside our tree strips VIRF_INOTIFY off that dir
  (vfs_inotify.c:377 unsets unconditionally when the last watch goes) —
  coverage for that dir's direct children goes silent until the next
  ADDROOT re-register. inotify is oracle-only for BrFS; the daemon's
  scan layer is the durability floor. RESOLVED 2026-08-25: brfsd
  re-pushes ADDROOT hourly (idempotent re-walk/re-flag); a kernel-side
  refcount is infeasible (inotify_softc opaque, no watch-removal hook).
- Namespace scoping: ADDROOT flags the vnodes resolved in the caller's
  namespace. Writes via a different alias (e.g. host path into a jailed
  nullfs tree) are not covered by the alias registration. Deployment
  rule: the daemon registers the path its writers use.
- Sub-mounts inside a watched tree are not covered (walk does not
  descend; their vectors are not patched).
- First rename after boot carries cookie 0 (inotify_rename_cookie starts
  at 0) — pair by (cookie, op adjacency), 0 is not "no cookie" for
  MOVE_* ops.
- Ring emits no IN_CLOSE_WRITE/IN_ACCESS/IN_OPEN (read-side noise);
  daemon coalescing is the quiescence signal for POC tests.
- ~~The unload grace for in-flight tap calls is pause(hz); a hard
  epoch-style drain is Phase 2 hardening.~~ RESOLVED 2026-08-25: the tap
  runs inside a preemptible epoch section; MOD_UNLOAD does
  epoch_wait_preempt() after vector restore — a hard drain guarantee.
- Guest pkg/DNS through the rig NAT is broken (resolver failures) —
  build oracle/test tools on the host or in-guest from source.

GO: proceed to Phase 1 (brfsd replication logic). The kernel change
feed is proven sufficient; no fallback (kernel patch) was needed.

## Risks

Self-echo loops (rule 6 + T7); kmod UAF (safety bar + T9 + witness/dtrace,
never on host); vop interposition/flag-propagation unknowns (P0.1/P0.2 gate);
kmod on POC critical path (accepted — decision 4); ring overflow (drop flag →
rescan T11); hardlink aliasing (fileid lineage + T11); storage on
freebsd-dev1 (VMs on vault pool).
