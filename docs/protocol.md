# BrFS peer protocol (version 5)

Full mesh, framed binary over mutual TLS 1.3 (see Security). Every message
is length-prefixed. All operations are idempotent: receiving the same message
twice, or a FETCH for a file already at that version, is a no-op — retries
are trivially safe.

## Framing

```
+--------+--------+-----------------------------------+
| len:32 | op:16  | payload ...                       |
+--------+--------+-----------------------------------+
```

`len` covers op + payload and MUST NOT exceed BRFS_MAX_FRAME (16 MiB); a
peer sending a larger frame is dropped. Before a peer's HELLO has been
accepted the limit is 4 KiB and HELLO is the only frame it may send. `op` is
one of the opcodes below.

## Byte layouts

All integers are big-endian. Strings (paths, names) are length-prefixed
with a u16 unless noted. `path` is always relative to the replicated root
and validated on receipt (see below). `ver` is the pair
`(origin u64, seq u64)`; `origin` is the node ID of the node where the
change was made. `flags` bit0 = ISDIR. Implemented by src/protocol.zig —
the codec is the authority; keep this table in sync.

```
HELLO        proto u16 | node_id u64 | name
ANNOUNCE     ver | flags u16 | mode u16 | size u64 | mtime_sec i64 |
             mtime_nsec u32 | path | sha256 [32]
FETCH_REQ    ver | offset u64 | len u32 | path
FETCH_DATA   ver | offset u64 | path | data (u32 len + bytes)
FETCH_ACK    ver | path | sha256 [32]
TOMBSTONE    ver | flags u16 | path
RESYNC_REQ   journal_wm u64  (requester's contiguous applied journal seq
                               for this sender; 0 = full pull.  Doubles as
                               the sender's ack-horizon evidence: "I settled
                               your journal through N" — D35)
RESYNC_ENTRY ver | flags u16 | state u8 | mode u16 | size u64 |
             mtime_sec i64 | mtime_nsec u32 | path | sha256 [32] |
             jseq u64   (sender's journal seq when journal-sourced, else 0)
MOVE_FROM    ver | flags u16 | cookie u32 | path
MOVE_TO      ver | flags u16 | cookie u32 | path
NACK         ver | code u16 | path
RESYNC_DONE  count u64 | journal_head u64
                          (terminates a RESYNC stream; receiver runs its
                          post-join scan; journal_head settles the
                          requester's new watermark for this sender, and is
                          0 only when the sender has no journal at all)
WM_ECHO      journal_wm u64  (D35: the stream receiver echoes its newly
                           settled watermark back to the streamer — sent
                           exactly where the receiver persists it: the lazy
                           4096-entry boundary and the DONE settle)
CHUNK_REQ    ver | path   (D37: request the chunk manifest instead of
                           byte-range pulls; files < rdc_min are refused
                           with NACK code 3)
MANIFEST     ver | path | total_size u64 | start_off u64 | count u32 |
             count x (len u32 | hash [16])
                           (D37: ordered chunk entries; byte offsets are
                           implicit via the receiver's running cursor,
                           which start_off must equal; the stream is
                           complete when the cursor reaches total_size;
                           frames split at ~512 KiB; len 0 or > 64 KiB is
                           malformed)
```

RESYNC_ENTRY carries `state` (1=live, 2=deleted) so tombstones propagate
during catch-up. Rename cookie 0 is a valid cookie (first rename after
boot); pair by cookie value, not by "nonzero".

**The version vector is gone (v3).** Its pull role was replaced by the
journal watermark in Phase 3b, and its survived-empty vestige left the
tombstone-GC ack horizon TTL-only. D35 re-founded the horizon on claims
about whole journals instead of per-origin maxima (see below); a coarse
per-origin max over-covers records a mid-burst conn drop never delivered
— the same unsoundness that made vector-diff resync lose 934 records
(rig-proven 2026-08-28).

## Watermark-diff RESYNC (Phase 3b, protocol v2)

Each node keeps, per mesh peer, the **highest contiguous journal seq it
received-and-applied from that peer** (persisted in the LMDB meta DBI as
`wm_<peer-origin>` keys; durable across restarts).  On RESYNC_REQ the
requester advertises that value as `journal_wm`:

- **`journal_wm == 0`** (first contact, wiped state): full-record pull —
  the sender streams every record (idempotent apply fetches the holes).
- **Watermark usable** (`0 < wm <= sender head`, sender's oldest retained
  journal seq `<= wm+1`): the sender streams `journalTail(wm+1)` in seq
  order as RESYNC_ENTRYs with `jseq` set, in chunks (a fresh LMDB read txn
  per chunk — a long stream never pins the freelist), then RESYNC_DONE
  with its head at stream start.
- **Watermark unusable** (sender's journal GC'd past it, rebuilt journal,
  or `wm` ahead of the head): silent full-pull fallback.  The RESYNC_DONE
  still carries `journal_head`, so the requester's very next RESYNC can
  journal-diff.

**The served head is the COMMITTED head, not the in-memory one.** LMDB
read txns cannot see the sender's pending write txn; serving by the
in-memory seq would read an empty tail yet still settle the requester's
watermark past it (rig-proven: an online burst's tail vanished this way
for a rejoining peer). `journal_committed` advances at every flush, and
the daemon's checkpoint pass pushes each newly-durable tail to every peer
it has served (full-pull reseed if that peer's watermark went
undiffable), so no serve ever waits for a reconnect to finish a window.
Watermarks therefore never overtake durable state anywhere.

**Dir renames are journaled per-descendant.** A wire rename moves the top
entry; every member additionally rewrites each live descendant's record
to the new path under the rename's version (identically on all nodes, so
no per-child wire traffic is needed), tombstones the old paths, and —
receiver side only — retargets in-flight child installs and re-fetches
bytes that never landed. Renames apply immediately, even while a child
install is completing: the new path keeps a placeholder old-version
record until the retargeted fetch lands at the rename version, and the
old path is tombstoned. The core creates the install parent before
submitting the job and the worker only renames into an existing
directory; a late install under a renamed or deleted parent fails its
rename and is retried only if still wanted. A late result at an old path
is superseded and reverted, restoring quarantined content only onto a
live record; otherwise the content stays in conflicts. A watermark
hold follows the rename and is released only after the new fetch
installs. Because the sender's
translation is itself journaled, diff streams carry the child rows: an
offline joiner fetches `new/child`, never a NACK'd `old/child`.

Contiguity is the soundness argument and it is why this mode cannot
repeat the vector catastrophe: journal seqs are per-sender monotonic and
the stream is applied in wire order, so the requester's persisted
watermark NEVER wraps around unapplied entries.  A conn drop mid-stream
truncates, the in-flight high-water dies with the conn, and the next
RESYNC_REQ resumes from the last persisted (or DONE-settled) watermark —
replayed prefix entries are idempotently ignored.  The persisted
watermark and the WM_ECHO claim never move past an entry whose fetch is
unfinished: a known journal seq holds it below the earliest pending
fetch, and a fetch from an announce outside RESYNC or an unordered
full-pull entry (no journal seq) freezes it at the persisted value until
the fetch finishes or is superseded.  A fetch that gives up keeps its
hold, so a later diff or reconnect re-drives it.  Watermarks persist
lazily (every 4096 safe entries and at DONE, plus when holds clear),
folded into the regular checkpoint batch: a crash replays from at most
the held watermark at the next connect.

Per-path semantics inside a diff stream are identical to a full pull
(`entryAction`: fetch/adopt/tombstone/ignore by `relate()` on versions);
announce traffic interleaved with a stream is reconciled by the same rule.
A journal-diff stream of 0 entries is legal and converges immediately.

## Ack-horizon revival (D35, protocol v3)

Tombstones are collectable early (before their 7-day TTL) once every
configured member provably holds the delete. The claim currency is the
same watermark machinery:

- Every content-set write stamps its record with the local journal seq of
  its own mutation (`Record.journal_seq`, persisted in the record value;
  pre-D35 values decode as 0 = provenance unknown, never early-collected).
- A member **claims** coverage of another node's journal through N in two
  places: `RESYNC_REQ.journal_wm` (at every stream start) and **WM_ECHO**
  (from the receiver back to the streamer at the exact points it settles
  a watermark — the 4096-entry lazy-persist boundary and the DONE
  settle). Claims therefore flow with activity; an idle mesh sends
  nothing, and the checkpoint tail-push gives a healthy mesh a stream to
  echo over at every commit batch.
- The sender keeps the LATEST claim per member (never the max — a
  regressed claim means the member's state was rebuilt and its full pull
  re-covers everything first).
- `gcTombstones` early-collects a tombstone with `journal_seq = s` iff
  every claim is >= s and every configured peer has claimed at least once.
  Claims are contiguous-by-construction "I applied your journal through
  N" proofs, which is the hole-free soundness the per-origin-MAX vector
  could never give.

Early collection is belt-and-suspenders safe against delivery loss: the
tombstone leaves the records DBI but its journal entry lives on (1M-entry
retention), so any peer that later claims below s re-learns the delete
from a diff stream. Only journal GC of the entry AND a member never
rising past it yields the same stray-resurrection class the TTL window
already documents.

## Chunk-manifest (RDC-style delta) transfers (D37, protocol v4)

Files at or above the receiver's `rdc_min` (default 64 KiB) replicate as
**content-defined chunks** instead of a serial byte pull:

1. The receiver answers the ANNOUNCE with CHUNK_REQ. The sender cuts the
   file into chunks with a gear rolling hash (FastCDC shape: 16 KiB
   minimum, ~32 KiB mean, 64 KiB hard max; deterministic comptime table —
   every node chunks identically), chunk ids BLAKE3 truncated to 16 bytes
   (chunk ids are a seed hint only; the whole-file SHA-256 verify is the
   integrity arbiter).
   The same pass recomputes the whole-file SHA-256: a mismatch against
   the stored record means the file moved under the read and the
   requester gets NACK-stale + a fresh ANNOUNCE. Manifests are cached per
   (fileid, gen) after a sha/size content-guard, so an N-peer fan-out
   chunks once.
2. The MANIFEST stream delivers ordered entries (`len, hash16`), offsets
   implicit, frames at ~512 KiB, `start_off` chaining the receiver's
   cursor. While a manifest cut is pending the sender sends an empty
   MANIFEST keepalive every 5 s; an empty frame never finishes a nonempty
   file. A frame below the cursor is a duplicate and is ignored. A frame
   above the cursor is ignored only when the fetch restarted (late frame
   from the previous stream); otherwise it is a desync and drops the
   connection. Malformed frames still drop the connection. The final
   whole-file SHA-256 remains the integrity arbiter.
3. The receiver resolves each chunk against its persistent
   content-addressed chunk index (`state_dir/rdcdb`, an LMDB env separate
   from the content set — a rebuildable cache). A hit becomes a **verified
   local copy** (pread + hash check on the completion worker; a stale
   entry degenerates to a literal). Its OWN prior copy of the same path
   is naturally just another indexed file — same-path deltas and
   cross-file seeds come from the same mechanism, and renames re-key the
   index (no re-chunk) while hourly GC evicts chunks of deleted paths.
4. Missing chunks are pulled as literal ranges with the unchanged
   FETCH_REQ/FETCH_DATA machinery (pipelined window, NACK-missing source
   fallback). Copy writes and literal writes touch disjoint staging
   offsets, so anything may land in any relative order; the whole-file
   SHA-256 check runs on the completion worker before install.

Every failure mode degrades toward the pre-D37 whole-file pull: no index
(all-literal manifest), CHUNK_REQ refused or manifest cut failure
(`nack_no_rdc` to plain fetch), copy-verify failures (per-chunk literal),
and any assembly or install failure (retry with growing capped delay).
The chunk index being empty or wiped is a performance event, never a
correctness one. NACK code 3 (`nack_no_rdc`) covers the refusal and cut
failure cases.

Decoding is strict: every byte of the payload must be consumed
(TrailingGarbage), every length field must fit the frame (Truncated), and
paths must pass the validation below before ANY filesystem use.

## Versions

A file's version is the pair `ver = (origin_node, origin_seq)`:
`origin_node` is the node ID of the member where the change was made;
`origin_seq` comes from a persistent, per-node, strictly monotonic counter
that every local mutation increments. Applying a version from another member
moves the counter past it, so a change always has a higher number than the
version it was based on, also on a new or quiet node. A frame with an
`origin_seq` above 2^62 is refused. Clock time plays no role in ordering
— NTP skew cannot break convergence (T18 verifies).

- Same origin, higher seq → newer (normal update).
- Different origins where neither version subsumes the other → **conflict**.
  Deterministic LWW on all members: higher `(origin_seq, origin_node)` wins;
  the losing content moves to `/var/db/brfs/conflicts/` (quarantine), never
  silently dropped.
- Receiving an already-known or older version is a no-op (idempotency).

## Opcodes

| op | name        | payload | notes |
|----|-------------|---------|-------|
| 1  | HELLO       | protocol version, node ID, name | first frame each way, once the certificates are verified |
| 2  | ANNOUNCE    | path, op-flags, size, mtime, sha256, ver | flags carry ISDIR |
| 3  | FETCH_REQ   | path, ver, offset, len | receiver-driven pull: one chunk in flight per fetch (flow control) |
| 4  | FETCH_DATA  | path, ver, offset, len, data | one requested chunk; empty data at offset==size completes a 0-byte file |
| 5  | FETCH_ACK   | path, ver, sha256 | post-install hash re-verify |
| 6  | TOMBSTONE   | path, ver, ISDIR | delete |
| 7  | RESYNC_REQ  | journal_wm | joining node → peer; also the ack-horizon claim |
| 8  | RESYNC_ENTRY| path, ISDIR, size, mtime, sha256, ver, jseq | peer → joining node |
| 9  | MOVE_FROM   | path, ver, cookie, ISDIR | rename source |
| 10 | MOVE_TO     | path, ver, cookie, ISDIR | rename destination |
| 11 | NACK        | path, ver, error code | explicit failure; never silently drop |
| 12 | RESYNC_DONE | count, journal_head | stream terminator; receiver settles watermark, runs post-join scan |
| 13 | WM_ECHO     | journal_wm | settled-watermark echo to the streamer (D35 ack horizon) |
| 14 | CHUNK_REQ   | ver, path | request a chunk manifest (big files, D37) |
| 15 | MANIFEST    | ver, path, total_size, start_off, entries… | one frame of the ordered manifest stream |

## Directories

Empty directories replicate via ANNOUNCE with ISDIR (created on receipt).
Directory delete = TOMBSTONE with ISDIR. A directory rename is a MOVE pair
with ISDIR; the receiver rewrites the subtree paths in its content set
descendant-by-descendant (T12 covers a populated-subtree rename).

## Metadata policy (POC)

Replicated: mode bits and mtime. NOT replicated: uid/gid (content is owned
by the service user on each node), ACLs, flags, xattrs, symlinks, devices.
ATTRIB kernel events drive metadata-only ANNOUNCEs (mode/mtime).

## Write stability

The journal debounces: a file is hashed and announced only after a
quiet period (no MODIFY for N ms) or CLOSE_WRITE. Hashing runs on the
completion worker, never on the core loop: the core submits a stat
snapshot, and the announce is published from the completion callback
only when a fresh stat still matches the snapshot (otherwise the job is
re-driven). The unchanged fast path skips hashing entirely when the full
stat identity (size, mode, mtime, inode) matches the stored record —
residual hole: an in-place rewrite that then restores mtime via
utimensat(2) evades detection until the next change or rescan (the
rescan floor hashes suspicious entries and repairs). After transfer, the
receiver's FETCH_ACK includes the sha256 of what it installed; a mismatch
requeues.

## Wire path validation (non-negotiable)

All paths in incoming messages are validated before ANY filesystem use:
relative to the replicated root, no empty components, no `.`/`..`
components, no leading `/`. Violations are dropped and the peer is
demoted (logged; repeated violations = disconnect).

## Fetch source selection (gap #10)

A fetch goes to the peer whose ANNOUNCE/RESYNC_ENTRY started it (the
presumed holder). A NACK for the *current* fetch attempt is handled by
code: `missing` (the source does not hold the record/version) triggers a
**source fallback**: the failed attempt releases its active slot and
another peer is chosen only when it is a known holder (its watermark hold
for the path has the same version) or when the announcing peer failed or
is gone. Tried-sources are tracked per fetch so fallback never loops.
When no usable source has capacity or every ready peer has been tried,
the fetch stays queued or retries with a growing capped delay (1 s
doubling to 30 s) without a reconnect. The delay grows across failed
attempts of the same version even when each attempt received chunks; a
new version starts at 1 s. `stale` (the record moved on at
the source) also retries; the NACKer re-ANNOUNCEs the fresh version,
which replaces the queued attempt. A NACK whose version or source does
not match the current attempt is ignored (superseded attempts must not
kill a fresh fetch). Only an ANNOUNCE/RESYNC_ENTRY for the same version
counts as fresh demand; older or losing entries do not clear the tried
list or retry delay. The retry keeps its resync watermark hold until the
record applies, so the persisted watermark advances only when the fetch
actually lands.

## Fetch scheduling and stall recovery

Queued fetches hold per-path metadata only; the queue is unbounded (a
documented open item in docs/PLAN.md) and does not trigger a RESYNC on
overflow. Queued fetches live in one FIFO per source peer, failed
fetches wait in a retry heap ordered by deadline, and active fetches
live in per-peer lists; event work is bounded by active slots and max
peers, not queued file count. Each peer admits at most
`max_active_fetches_per_peer` (128) active fetches and has a byte budget
of `max(chunk_size, fetch_window)`. Requests are issued round-robin
across active fetches with a fair per-fetch share; a large fetch cannot
starve a small one, and many small fetches run in parallel.

Peer silence means the peer owes a fetch answer (requested bytes
outstanding or a manifest pending) and no bytes of any kind arrived for
30 s, counted from the later of the last received byte and the moment
the peer began to owe an answer: the peer is dropped and its active
fetches retried. A fetch whose manifest is complete and whose chunks are
all with the local copy worker owes the peer nothing, so a long local
copy never drops a healthy peer; the first request after that copy
starts a fresh 30 s window. `nextTimeout` follows the same rule.
A single fetch with an answer queued at the peer (outstanding data or a
pending manifest) fails only when both hold: 30 s passed without its own
progress or manifest heartbeat, AND the peer delivered more bytes of any
kind since the request/last progress than can be queued ahead of its
answer. A fetch merely waiting for peer budget or a free active slot has
no answer queued and is not failed by this rule. The sender queue is
capped at `wbuf_cap`, so `wbuf_cap` plus one maximum frame is a safe
bound, including for asynchronously cut manifests. Late FETCH_DATA from
an earlier attempt of the same version is ignored when the fetch
restarted, just like late manifest frames; malformed or out-of-order data
on a non-restarted attempt still fails it. A failed or stalled fetch
never triggers a full-mesh RESYNC;
it tries an allowed alternate source, then retries on the capped backoff
without reconnect. Renames apply at once for queued, active and
completing fetches: the new path gets a placeholder old-version record,
the watermark hold moves, and the content is fetched again under the new
name at the rename version. A completing worker result at the old path
is superseded and reverted; quarantined content is restored only when
the record there is live and otherwise stays in conflicts. The worker
does not create directories: the core ensures the parent exists before
submitting, so a late install whose parent was renamed or deleted fails
and is retried if still wanted. The new path is not
recorded at the rename version while its bytes are still the old
content. A failed activation after leaving the queue
arms a retry instead of losing the fetch. `brfs_fetch_queued` and
`brfs_fetch_active` report the scheduler queues.

## Ordering

Per-path monotonic versions; out-of-order arrivals are dropped if older,
queued if newer.

## Self-echo suppression

Events generated by the local installer (staging rename into the tree)
must NOT re-announce. Install operations are marked in the journal and the
resulting rename-into-place event is swallowed. This is the classic DFSR
loop hazard; it is covered by test T7.

## Nodes: names and IDs

| | Host name | Node ID |
|---|---|---|
| Example | `node-b.example.net` | `8d1c270cba158b69` |
| Set by | the operator (`name`, `peers`, certificate) | generated with the state_dir |
| Identifies | the machine's role, to people, DNS and TLS | one copy of the state, in versions and watermarks |
| When a node is replaced | reused | new |

HELLO is accepted when its name is the member the certificate proved and
its node ID is nonzero, not ours, and not in use by another member. The
last two happen when a state_dir was copied from one node to another.

Watermarks are stored per node ID. A replaced node therefore starts from
zero with everybody, without any cleanup.

## Joining

A node with a blank state_dir has not joined. It pulls every record of its
peers but announces nothing of its own, and it answers RESYNC_REQ only
after joining. It joins when the first RESYNC stream from a joined peer is
complete; its own files that nobody else had are announced then. `brfsctl
seed` makes the first node of a new mesh join without a peer.

## Security

Connections are mutual TLS 1.3. Resumption is off, because a resumed
session skips the certificate check. In both directions the certificate
must

1. carry the name of exactly one configured member as a DNS
   subjectAltName, without wildcards; when dialing, the dialed one;
2. allow serverAuth and clientAuth;
3. pass that member's TLSA records at `_port._tcp.name` (port as in
   `peers`) when at least one of them is usable, and the CA otherwise.
   Records that do not match refuse the peer; the CA is not asked.

The name in the certificate only selects the member to check against. Only
step 3 authenticates it. HELLO is sent after all of this, so a refused
peer learns nothing about the node.

TLSA records are looked up ahead of connections and refreshed by TTL,
between 1 minute and 24 hours; after 5 minutes when there are none, and
after 1 minute when the lookup failed. A failed refresh keeps the previous
answer. Until the first lookup has finished, the member is refused.

A connection has 10 seconds to become ready, and at most 32 connections
may be waiting for that.

`zig build -Dplaintext=true` replaces TLS with plain TCP for closed labs:
no encryption, and HELLO's name is taken at its word.
