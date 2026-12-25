//! daemon.zig — the brfsd core: one kqueue event loop + one drainer thread
//! + one completion worker.
//!
//! Thread model (locked decision 7): the drainer thread owns the ring pop
//! side (blocking read on /dev/brfs, batch push through a mutex-guarded
//! queue, pipe-trick wakeup).  The completion worker owns the blocking
//! half of installs (fsync/rename — a 200MB fsync stalled the core loop
//! for tens of seconds on the rig and snowballed mesh-wide) plus local
//! content hashing out of processUpsert (every locally-changed file used
//! to re-hash synchronously at debounce fire, stalling the whole mesh on
//! big-file edits).  Everything
//! else — journal, content set, peer protocol, installer fetch side,
//! resync — runs on the single core thread, so no locking exists anywhere
//! on the replication logic.  The completion worker is strictly FIFO and
//! the ONLY writer of install results; ordering rules: an in-flight or
//! completing fetch is the effective stored version for incoming announces
//! (onAnnounce guard), and a result that lands under a newer stored record
//! is reverted on disk (onInstalled).
//!
//! DNS lookups and certificate loading run on the offload pool, which
//! reports through the same wake pipe.
//!
//! Event sources: drainer pipe (kernel events), listener (inbound peers),
//! peer conns (EV_CLEAR reads, armed writes), EVFILT_SIGNAL shutdown, and
//! a computed kevent timeout covering journal debounce deadlines, peer
//! handshake deadlines and reconnect backoff, TLSA refresh, remote-move
//! expiry, and the ring-seq checkpoint cadence.  No timers, no polling
//! flags (house async rules).
//!
//! Membership: the peer list decides who may join.  A connection counts as a
//! member only after its certificate has been matched to one configured name
//! (peer.zig, tls.zig); before that it can send nothing but HELLO.

const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;

const config = @import("config.zig");
const events = @import("events.zig");
const contentset = @import("contentset.zig");
const journal = @import("journal.zig");
const protocol = @import("protocol.zig");
const peer_mod = @import("peer.zig");
const server = @import("server.zig");
const installer = @import("installer.zig");
const resync = @import("resync.zig");
const ctl = @import("ctl.zig");
const tls_mod = @import("tls.zig");
const members = @import("members.zig");
const offload = @import("offload.zig");
const build_options = @import("build_options");
const plaintext = build_options.plaintext;
const guard_mod = @import("guard.zig");
const rdc = @import("rdc.zig");

const ContentSet = contentset.ContentSet;
const Journal = journal.Journal;
const Peer = peer_mod.Peer;
const Version = contentset.Version;

const c_event = @cImport({
    @cInclude("sys/event.h");
});

const KEvent = c_event.struct_kevent;

extern "c" fn kqueue() c_int;
extern "c" fn kevent(kq: c_int, changelist: ?[*]const KEvent, nchanges: c_int, eventlist: ?[*]KEvent, nevents: c_int, timeout: ?*const std.c.timespec) c_int;
extern "c" fn fcntl(fd: c_int, cmd: c_int, arg: c_int) c_int;

const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const O_NONBLOCK: c_int = 0x0004;

const checkpoint_interval_ms: i64 = 5_000;
const rescan_cooldown_ms: i64 = 1_000;
const gc_interval_ms: i64 = 3_600_000; // tombstone GC cadence (gap #7)
const repush_interval_ms: i64 = 3_600_000; // watch-root re-push cadence (flag-strip mitigation)
const journal_retain_count: u64 = 1_000_000; // keep the last N journal entries (GC floor)
const max_violations: u32 = 8;

const transport = if (plaintext) "plaintext" else "mtls";
pub const version_text = build_options.version ++ (if (plaintext) " plaintext" else "");

/// Accepted connections that have not proven a member yet.
const max_unauthenticated: usize = 32;
/// Pause after accept(2) ran out of descriptors or buffers.
const accept_pause_ms: i64 = 1_000;

// When to look a member's TLSA records up again.
const tlsa_ttl_min_ms: i64 = 60_000;
const tlsa_ttl_max_ms: i64 = 24 * 3_600_000;
const tlsa_none_ms: i64 = 300_000;
const tlsa_unavailable_ms: i64 = 60_000;

/// udata sentinel marking ctl-socket client conns on the kqueue (peers
/// carry *Peer; ctl conns carry this tag's address).
var ctl_conn_tag: u8 = 0;

pub const Level = enum { info, warn, err };

pub fn log(comptime level: Level, comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const ts = std.time.milliTimestamp();
    const prefix = std.fmt.bufPrint(&buf, "brfsd[{s}] {d}: ", .{ @tagName(level), ts }) catch return;
    const msg = std.fmt.bufPrint(buf[prefix.len..], fmt ++ "\n", args) catch return;
    _ = posix.write(2, buf[0 .. prefix.len + msg.len]) catch {};
}

fn makeKevent(ident: usize, filter: c_short, flags: c_ushort, udata: ?*anyopaque) KEvent {
    return .{
        .ident = ident,
        .filter = filter,
        .flags = flags,
        .fflags = 0,
        .data = 0,
        .udata = udata,
        .ext = [_]u64{ 0, 0, 0, 0 },
    };
}

/// Drainer -> core handoff: mutex-guarded batch queue + pipe wakeup.
const EventQueue = struct {
    alloc: Allocator,
    mutex: std.Thread.Mutex = .{},
    items: std.ArrayList(events.Event) = .empty,
    wake_wr: posix.fd_t,

    fn pushBatch(self: *EventQueue, batch: []const events.Event) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.items.appendSlice(self.alloc, batch) catch return; // drop on OOM; overflow policy is the rescan floor
        // Non-blocking wake: a full pipe means a wakeup is already pending.
        _ = posix.write(self.wake_wr, "x") catch {};
    }

    fn take(self: *EventQueue, out: *std.ArrayList(events.Event)) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        out.appendSlice(self.alloc, self.items.items) catch return;
        self.items.clearRetainingCapacity();
    }
};

/// Thread entry for the ring drainer (spawned by main).
pub fn drainerEntry(dev_fd: posix.fd_t, evq: *EventQueue) void {
    drainerMain(dev_fd, evq);
}

fn drainerMain(dev_fd: posix.fd_t, evq: *EventQueue) void {
    // Blocking read: this thread exists to own the ring pop side.  The
    // device was opened WITHOUT O_NONBLOCK (F_SETFL cannot toggle it on a
    // cdev).  The thread exits only on device errors (kmod unload wakes
    // readers with ENXIO); process exit reaps it.
    var buf: [65536]u8 align(@alignOf(events.Event)) = undefined;
    while (true) {
        const n = posix.read(dev_fd, &buf) catch |err| {
            log(.err, "drainer read failed: {s} — exiting drainer", .{@errorName(err)});
            return;
        };
        if (n == 0) continue;
        const count = n / @sizeOf(events.Event);
        const ptr: [*]const events.Event = @ptrCast(@alignCast(&buf));
        evq.pushBatch(ptr[0..count]);
    }
}

const none_u32: u32 = std.math.maxInt(u32);

/// In-flight incoming fetch metadata (from the ANNOUNCE that started it).
const Incoming = struct {
    ver: Version,
    size: u64,
    sha256: [32]u8,
    mode: u16,
    mtime_sec: i64,
    mtime_nsec: u32,
    deadline_ms: i64,
    retries: u8 = 0,
    /// The fetch detached into the completion worker (blocking fsync +
    /// rename off the core loop).  Completing entries are exempt from the
    /// stall-timeout sweep — the worker owns them.
    completing: bool = false,
    /// True while this fetch owns a staging descriptor and a peer active
    /// slot.  Queued entries hold metadata only.
    active: bool = false,
    /// Source hint from the announcing peer; chosen at activation.
    hint_id: u64 = 0,
    /// Data bytes requested but not yet delivered on the current source.
    outstanding: u64 = 0,
    /// Peer rx byte total snapshot at request/last own progress, for the
    /// single-fetch stall queue bound.
    progress_rx_bytes: u64 = 0,
    /// Source FIFO membership (queue_nodes index) and retry heap index.
    queue_node: u32 = none_u32,
    retry_index: u32 = none_u32,
    /// Retry backoff for a fetch that has failed every usable source.
    retry_at_ms: i64 = 0,
    retry_backoff_ms: i64 = retry_delay_initial_ms,
    /// A previous attempt for this version existed; late manifest frames
    /// above the new cursor are ignored.
    restarted: bool = false,
    /// Gap #10 source-selection: node ID of every source already tried for
    /// this fetch: the announce/resync source first, then fallbacks.  The
    /// last one is the current source.  Bounded by max_peers (full mesh, no
    /// relaying).
    tried: [config.max_peers]u64 = [_]u64{0} ** config.max_peers,
    tried_n: u8 = 0,
    /// D36 fetch pipelining: highest byte offset (exclusive) requested
    /// from the CURRENT source.  The window is req_hi - staged bytes;
    /// a source fallback reseeds it at the staged tail before
    /// re-windowing from there.
    req_hi: u64 = 0,
    /// D37 chunk-manifest plan (big files).  rdc_disabled sticks once a
    /// source NACKs a CHUNK_REQ: the fetch restarts as a plain pull.
    rdc: ?RdcFetch = null,
    rdc_disabled: bool = false,

    fn markTried(self: *Incoming, node_id: u64) void {
        if (self.wasTried(node_id)) return;
        if (self.tried_n >= self.tried.len) return;
        self.tried[self.tried_n] = node_id;
        self.tried_n += 1;
    }

    fn wasTried(self: *const Incoming, node_id: u64) bool {
        return std.mem.indexOfScalar(u64, self.tried[0..self.tried_n], node_id) != null;
    }

    fn source(self: *const Incoming) u64 {
        return if (self.tried_n == 0) 0 else self.tried[self.tried_n - 1];
    }
};

const fetch_timeout_ms: i64 = 30_000;
const retry_delay_initial_ms: i64 = 1_000;
const retry_delay_max_ms: i64 = 30_000;
/// Named cap on active fetches per peer; the byte budget (fetch_window)
/// bounds queued request bytes separately.
const max_active_fetches_per_peer: usize = 128;
/// Per-pass work bounds keep activation and retry processing independent
/// of the number of queued fetches.
const max_activations_per_pass: usize = 256;
const max_retries_per_pass: usize = 128;
/// A sender wbuf is capped at wbuf_cap and at most one maximum frame can
/// be in flight beyond it.  Delivering more than this since a fetch's own
/// progress proves its answer can no longer be queued ahead.
const fetch_answer_queue_bound: u64 = @as(u64, peer_mod.wbuf_cap) + @as(u64, protocol.max_frame);
/// Sender keepalive while a manifest cut is pending.
const manifest_heartbeat_ms: i64 = 5_000;

/// One FIFO node per queued fetch; path borrows the Incoming map key.
const QueueNode = struct {
    path: []const u8 = &.{},
    prev: u32 = none_u32,
    next: u32 = none_u32,
    owner_id: u64 = 0,
};

const SourceQueue = struct {
    head: u32 = none_u32,
    tail: u32 = none_u32,
    count: usize = 0,
};

/// Retry heap entry; path borrows the Incoming map key.
const RetryItem = struct {
    at_ms: i64,
    path: []const u8,
};

/// Fetch pipelining (D36): bytes requested ahead of staging per fetch.
/// Chunks land in request order over the ordered conn, so the window is
/// pure depth — no reorder buffer, no protocol change (overshoot clamps
/// at the sender's EOF semantics).  8 chunks ≈ 87 MB/s/file at 96 ms RTT
/// vs ~1 MiB per RTT serialized.
const fetch_window_bytes_default: u64 = 8 * 1024 * 1024;

/// D37: files at/above this many bytes replicate as chunk manifests +
/// local seed copies + literal ranges (the FETCH_REQ machinery) instead
/// of a serial whole-file pull.
const rdc_min_default: u64 = 64 * 1024;

/// Sender-side manifest cache depth: one cached manifest per recent big
/// content version (keyed by vnode identity, content-guarded by the
/// record's sha256/size at serve time).
const manifest_cache_max = 8;

/// Packed MANIFEST frames cap their entry payload at this.
const manifest_frame_bytes: usize = 512 * 1024;

/// Manifest cache key: vnode identity.  Identity alone is NOT proof of
/// content (an in-place rewrite keeps fileid; gen is not bumped by
/// writes) — the record's sha256+size must match the cached digest too.
const ManifestKey = struct { fileid: u64, gen: u64 };

const CachedManifest = struct {
    size: u64,
    sha256: [32]u8,
    raw: []u8, // owned packed entries: len u32 BE | hash16
};

const ManifestWaiter = struct {
    node_id: u64,
    last_ms: i64,
};

const PendingManifest = struct {
    ver: Version,
    size: u64,
    waiters: std.ArrayList(ManifestWaiter) = .empty,

    fn deinit(self: *PendingManifest, alloc: Allocator) void {
        self.waiters.deinit(alloc);
    }
};

/// Rate-limit refill wake cadence while any peer is credit-parked.
const rl_wake_ms: i64 = 100;

/// Journal-diff streaming chunk size (one LMDB read txn per chunk) and
/// the requester's lazy watermark-persist interval.  A crash replays at
/// most this many already-applied entries, which idempotency absorbs.
const journal_stream_chunk: u64 = 4096;
const wm_persist_every: u64 = 4096;

/// Async local-content hash job.  processUpsert submits one of these
/// instead of hashing on the core loop (every local file change re-hashed
/// the whole file synchronously at debounce fire — the biggest known
/// core-loop block after the install fsync fix).  The stat snapshot pins
/// the bytes the announce describes: the result pass re-stats and only
/// publishes when nothing moved, re-submitting once otherwise.
const HashJob = struct {
    path: []u8, // owned — replica-relative path
    abs: []u8, // owned — absolute path the worker reads
    size: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    mode: u16,
    fileid: u64,
    gen: u64,
    /// D37: also cut RDC chunk entries in the same read pass (big files —
    /// the result feeds the cross-file seed index).
    chunk: bool = false,
};

const HashResult = struct {
    job: HashJob,
    sha256: [32]u8 = [_]u8{0} ** 32,
    /// D37: chunk entries cut in the same read pass when the file is at
    /// or above rdc_min (owned; core indexes + frees).
    chunks: []rdc.ChunkEnt = &.{},
    err: ?anyerror = null,
};

/// D37 sender side: compute the chunk manifest for a serving request.
/// The hash pass doubles as the staleness check (the announce's sha is
/// re-derived over live bytes; a mismatch means the record moved on and
/// the core answers nack_stale + fresh ANNOUNCE, the fetch_req rule).
const ManifestJob = struct {
    path: []u8, // owned — replica-relative
    abs: []u8, // owned
    ver: Version,
};

const ManifestResult = struct {
    job: ManifestJob,
    sha256: [32]u8 = [_]u8{0} ** 32,
    size: u64 = 0,
    fileid: u64 = 0,
    gen: u64 = 0,
    chunks: []rdc.ChunkEnt = &.{}, // owned
    err: ?anyerror = null,
};

/// D37 receiver side: one local chunk copy, verified-at-read then
/// pwritten into the staging file (all on the completion worker).
/// Sources are tried in order — an index entry can be stale (the tree
/// file moved under it); verify-on-use turns that into a miss.
const max_copy_srcs = 4;
const max_copy_ents = 64;

const CopySrc = struct {
    path: []u8, // owned — replica-relative source of identical bytes
    off: u64,
};

const CopyEnt = struct {
    seg_idx: u32, // index into the fetch's RdcFetch.segs
    dst_off: u64,
    len: u32,
    hash: [rdc.hash_len]u8,
    n_srcs: u8 = 0,
    srcs: [max_copy_srcs]CopySrc = undefined,
};

const CopyJob = struct {
    path: []u8, // owned — replica-relative path of the fetch (result key)
    ver: Version,
    /// Stale-result disambiguator: a fetch abort+restart at the same
    /// version reuses the staging path AND the identical manifest plan,
    /// so a late result from the pre-restart copy batch would otherwise
    /// book bytes that are no longer staged (its pwrites landed on an
    /// unlinked inode).  Fresh plans get a fresh id.
    plan_id: u64,
    n_ents: u8,
    ents: [max_copy_ents]CopyEnt,
};

const CopyResult = struct {
    job: CopyJob,
    /// Bit i set = ents[i] copied+verified.  Failed entries are re-issued
    /// as literal fetches by the core.
    ok_mask: u64 = 0,
};

/// One worker queue item: install completion, content hash, chunk
/// manifest computation, or local chunk copy.
const CompJob = union(enum) {
    complete: installer.CompleteJob,
    hash: HashJob,
    manifest: ManifestJob,
    copy: CopyJob,
};

const CompResult = union(enum) {
    complete: installer.CompleteResult,
    hash: HashResult,
    manifest: ManifestResult,
    copy: CopyResult,
};

fn freeManifestJob(alloc: Allocator, j: *const ManifestJob) void {
    alloc.free(j.path);
    alloc.free(j.abs);
}

fn freeCopyJob(alloc: Allocator, j: *const CopyJob) void {
    alloc.free(j.path);
    for (j.ents[0..j.n_ents]) |e| {
        for (e.srcs[0..e.n_srcs]) |s| alloc.free(s.path);
    }
}

/// D37 receiver-side chunk plan for one big-file fetch.  Manifest
/// entries become segs in arrival order; each seg is resolved by a local
/// verified copy (completion worker) or a literal range pulled with the
/// existing FETCH_REQ/DATA window machinery.  Staging writes are
/// positional and disjoint, so copies and literals may land in any
/// relative order; completion is every seg resolved.
const RdcSeg = struct {
    state: enum(u8) { unresolved, copy_wait, done } = .unresolved,
    off: u64,
    len: u32,
    hash: [rdc.hash_len]u8,
};

/// A maximal run of literal (to-be-fetched) bytes; sliced into
/// chunk_size FETCH_REQs as the window allows.
const LitRange = struct {
    off: u64,
    end: u64, // exclusive
    next: u64, // first not-yet-requested offset (next == end => fully requested)
};

/// One in-flight literal FETCH_REQ piece.
const LitPiece = struct { off: u64, len: u32 };

const RdcFetch = struct {
    plan_id: u64 = 0, // see CopyJob.plan_id
    restarted: bool = false,
    segs: std.ArrayList(RdcSeg) = .empty,
    manifest_cursor: u64 = 0, // next expected start_off on the manifest stream
    manifest_done: bool = false,
    lit_plan: std.ArrayList(LitRange) = .empty, // ranges awaiting requests
    lit_out: std.ArrayList(LitPiece) = .empty, // outstanding pieces, request order (FIFO arrivals)
    lit_out_bytes: u64 = 0,
    copied_bytes: u64 = 0, // observability

    fn deinit(self: *RdcFetch, alloc: Allocator) void {
        self.segs.deinit(alloc);
        self.lit_plan.deinit(alloc);
        self.lit_out.deinit(alloc);
    }
};

/// Completion worker: owns the blocking half of installs (fsync, divergent-
/// destination hash/quarantine, rename, meta) and local content hashing, so
/// the core loop never waits on a ZFS TXG or a big-file read.  Exactly ONE
/// worker, FIFO: results land in submission order — the same-path
/// version-ordering argument depends on it.
/// Core->worker: mutex-guarded job queue + kick pipe (kqueue on the worker,
/// close(kick_wr) = drain-and-exit per house rules).  Worker->core:
/// mutex-guarded result queue + the shared wake pipe.
const CompletionWorker = struct {
    alloc: Allocator,
    inst: *installer.Installer,
    kick_rd: posix.fd_t,
    kick_wr: posix.fd_t,
    wake_wr: posix.fd_t,
    mutex: std.Thread.Mutex = .{},
    jobs: std.ArrayList(CompJob) = .empty,
    res_mutex: std.Thread.Mutex = .{},
    results: std.ArrayList(CompResult) = .empty,

    /// False when the job was dropped (OOM) — everything owned freed here.
    fn submit(self: *CompletionWorker, job: CompJob) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.jobs.append(self.alloc, job) catch {
            // OOM: drop the job; the next announce/rescan/event re-drives.
            switch (job) {
                .complete => |j| {
                    posix.close(j.fd);
                    self.alloc.free(j.path);
                },
                .hash => |j| {
                    self.alloc.free(j.path);
                    self.alloc.free(j.abs);
                },
                .manifest => |j| freeManifestJob(self.alloc, &j),
                .copy => |j| freeCopyJob(self.alloc, &j),
            }
            return false;
        };
        _ = posix.write(self.kick_wr, "x") catch {};
        return true;
    }

    fn popJob(self: *CompletionWorker) ?CompJob {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.jobs.items.len == 0) return null;
        return self.jobs.orderedRemove(0);
    }

    fn pushResult(self: *CompletionWorker, res: CompResult) void {
        self.res_mutex.lock();
        defer self.res_mutex.unlock();
        self.results.append(self.alloc, res) catch {
            switch (res) {
                .complete => |r| {
                    self.alloc.free(r.job.path);
                    if (r.job.rdc_chunks.len > 0) self.alloc.free(r.job.rdc_chunks);
                },
                .hash => |r| {
                    self.alloc.free(r.job.path);
                    self.alloc.free(r.job.abs);
                    if (r.chunks.len > 0) self.alloc.free(r.chunks);
                },
                .manifest => |r| {
                    freeManifestJob(self.alloc, &r.job);
                    if (r.chunks.len > 0) self.alloc.free(r.chunks);
                },
                .copy => |r| freeCopyJob(self.alloc, &r.job),
            }
            return;
        };
        _ = posix.write(self.wake_wr, "x") catch {};
    }

    fn takeResults(self: *CompletionWorker, out: *std.ArrayList(CompResult)) void {
        self.res_mutex.lock();
        defer self.res_mutex.unlock();
        out.appendSlice(self.alloc, self.results.items) catch return;
        self.results.clearRetainingCapacity();
    }
};

/// Thread entry for the completion worker (spawned by Daemon.run).
pub fn completionEntry(comp: *CompletionWorker) void {
    completionMain(comp);
}

fn completionMain(comp: *CompletionWorker) void {
    const kq = kqueue();
    if (kq < 0) {
        log(.err, "completion worker: kqueue failed — installs will stall", .{});
        return;
    }
    var reg = [1]KEvent{makeKevent(@intCast(comp.kick_rd), c_event.EVFILT_READ, c_event.EV_ADD, null)};
    var nchanges: c_int = 1; // registration + wait in ONE kevent (house rule)
    var evlist: [4]KEvent = undefined;
    var alive = true;
    while (alive) {
        const nev = kevent(kq, if (nchanges > 0) &reg else null, nchanges, &evlist, evlist.len, null);
        nchanges = 0;
        if (nev < 0) continue;
        for (evlist[0..@intCast(nev)]) |*ev| {
            // close(kick_wr) sets a PERSISTENT EV_EOF: drain what remains
            // and exit (no new jobs can arrive — the core is shutting down).
            if (ev.flags & c_event.EV_EOF != 0) alive = false;
        }
        var trash: [64]u8 = undefined;
        while (true) {
            const n = posix.read(comp.kick_rd, &trash) catch break;
            if (n == 0) break;
        }
        while (comp.popJob()) |job| {
            switch (job) {
                .complete => |j| {
                    var jj = j;
                    // res.job must capture jj AFTER finishComplete: the
                    // worker mutates the job (quarantined copy pointer,
                    // D37 rdc_chunks) — a pre-mutation copy silently
                    // dropped the quarantine restore and the chunk index
                    // seeding (rig-proven: installs left the rdc index
                    // empty).
                    var err0: ?anyerror = null;
                    if (comp.inst.finishComplete(&jj)) |_| {} else |e| {
                        err0 = e;
                    }
                    comp.pushResult(.{ .complete = .{ .job = jj, .err = err0 } });
                },
                .hash => |j| {
                    // Pure read of live-tree content; may observe a torn
                    // mix under a racing writer — the core detects that via
                    // its snapshot compare before announcing.
                    var res = HashResult{ .job = j };
                    blk: {
                        if (j.chunk) {
                            if (rdc.hashAndChunkFile(comp.alloc, j.abs)) |dig| {
                                res.sha256 = dig.sha256;
                                res.chunks = dig.chunks;
                                break :blk;
                            } else |_| {}
                            // Chunk pass failed: fall through to plain hash
                            // (index misses beat no announce).
                        }
                        if (installer.hashFile(j.abs)) |sha| {
                            res.sha256 = sha;
                        } else |e| {
                            res.err = e;
                        }
                    }
                    comp.pushResult(.{ .hash = res });
                },
                .manifest => |j| {
                    // Serving-side D37: cut the manifest for the requested
                    // version.  Same torn-read caveat as the hash job; the
                    // core compares sha/size against the stored record.
                    var res = ManifestResult{ .job = j };
                    if (rdc.hashAndChunkFile(comp.alloc, j.abs)) |dig| {
                        res.sha256 = dig.sha256;
                        res.size = dig.size;
                        res.chunks = dig.chunks;
                        if (installer.statPath(j.abs)) |st| {
                            res.fileid = @intCast(st.ino);
                            res.gen = @intCast(st.gen);
                        } else |_| {}
                    } else |e| {
                        res.err = e;
                    }
                    comp.pushResult(.{ .manifest = res });
                },
                .copy => |j| {
                    // Receiver-side D37: verified local chunk copies into
                    // the staging file.  Disjoint offsets per ent; failures
                    // land back on the core as literal requests.
                    var res = CopyResult{ .job = j };
                    var scratch: [4096]u8 = undefined;
                    const spath = comp.inst.stagingPath(&scratch, j.path, j.ver) catch {
                        comp.pushResult(.{ .copy = res });
                        continue;
                    };
                    const sfd = posix.open(spath, .{ .ACCMODE = .RDWR }, 0) catch {
                        comp.pushResult(.{ .copy = res });
                        continue;
                    };
                    defer posix.close(sfd);
                    for (j.ents[0..j.n_ents], 0..) |e, ei| {
                        var wrote = false;
                        for (e.srcs[0..e.n_srcs]) |s| {
                            const src_abs = std.fs.path.join(comp.alloc, &.{ comp.inst.root, s.path }) catch continue;
                            defer comp.alloc.free(src_abs);
                            const bytes = rdc.readChunkVerified(comp.alloc, src_abs, s.off, e.len, &e.hash) catch null orelse continue;
                            defer comp.alloc.free(bytes);
                            var off: usize = 0;
                            while (off < bytes.len) {
                                const n = posix.pwrite(sfd, bytes[off..], @intCast(e.dst_off + off)) catch break;
                                off += n;
                            }
                            if (off == bytes.len) {
                                res.ok_mask |= @as(u64, 1) << @intCast(ei);
                                wrote = true;
                                break;
                            }
                        }
                    }
                    comp.pushResult(.{ .copy = res });
                },
            }
        }
    }
}

pub const Daemon = struct {
    alloc: Allocator,
    /// The startup config.  Settings that SIGHUP can change are copied into
    /// the fields below; read those instead.
    cfg: *const config.Config,
    /// Configured members, kept up to date by SIGHUP.
    table: members.Table,
    pool: ?*offload.Pool = null,
    cs: ContentSet,
    jr: Journal,
    inst: installer.Installer,
    dev_fd: posix.fd_t,
    kq: c_int = -1,
    listen_fd: posix.fd_t = -1,
    /// Accepting is paused until then; 0 = not paused.
    accept_resume_ms: i64 = 0,
    /// The unauthenticated limit was reached; logged once until it clears.
    accept_full: bool = false,
    ctl_fd: posix.fd_t = -1,
    wake_rd: posix.fd_t = -1,
    evq: EventQueue,
    peers: std.ArrayList(*Peer) = .empty,
    changes: std.ArrayList(KEvent) = .empty, // staged changelist
    batch: std.ArrayList(events.Event) = .empty, // drained kernel events
    incoming: std.StringHashMap(Incoming),
    /// Per-source-peer FIFOs of queued fetch map keys (indexed node pool)
    /// and the retry heap ordered by retry deadline.
    queue_nodes: std.ArrayList(QueueNode) = .empty,
    queue_free: u32 = none_u32,
    source_queues: std.AutoHashMap(u64, SourceQueue),
    retry_heap: std.ArrayList(RetryItem) = .empty,
    orphan_owners: std.ArrayList(u64) = .empty,
    activating_queue: bool = false,
    queue_dirty: bool = false,
    activation_work: bool = false,
    dead: std.ArrayList(*Peer) = .empty,
    move_cookie: u32 = 0,
    /// The replicated tree's fsid in kmod encoding (f_fsid pair — NOT
    /// st_dev).  One fs per watched tree (no sub-mounts, documented POC
    /// limitation).
    tree_fsid: u64 = 0,
    need_rescan: bool = false,
    /// Gap #17 mass-delete guard (guard.zig): local tombstone storm latch.
    guard: guard_mod.Guard = .{},
    /// Set by main for SIGHUP reload (gap #19); null in unit tests.
    cfg_path: ?[*:0]const u8 = null,
    /// Gap #16: the watched fs is not the one the content set was stamped
    /// against (forced unmount / rebuilt fs) — scans, the root re-push,
    /// and the watch registration are frozen until the mount is fixed and
    /// the daemon restarted.
    fs_frozen: bool = false,
    last_rescan_ms: i64 = 0,
    last_checkpoint_ms: i64 = 0,
    last_gc_ms: i64 = 0,
    last_repush_ms: i64 = 0,
    comp: CompletionWorker,
    comp_thread: ?std.Thread = null,
    /// In-flight async content hashes (processUpsert offload), rel path ->
    /// true when a newer local event arrived while the worker was reading.
    /// The result pass announces only a hash taken on bytes that still
    /// match a fresh stat with the flag clear; otherwise it re-submits.
    pending_hash: std.StringHashMap(bool),
    running: bool = true,
    /// Undefined in plaintext builds.
    tls_ctx: tls_mod.TlsContext = undefined,
    tls_loading: bool = false,
    tls_files_loading: tls_mod.Files = undefined,
    /// Files of a SIGHUP that arrived while a load was running.
    tls_load_next: ?tls_mod.Files = null,
    /// D36: live egress limit per peer conn (bytes/sec; 0 = unlimited) and
    /// the fetch pipelining depth (bytes requested ahead of staging).
    /// Both start from config and are SIGHUP-reloadable; the consts are
    /// never re-read after init (reloadConfig replaces these).
    rate_limit: u64 = 0,
    fetch_window: u64 = fetch_window_bytes_default,
    /// D37 RDC deltas: transfer mode for files >= rdc_min (chunk manifests
    /// + verified local-seed copies + literal ranges through the ordinary
    /// fetch window).  Both SIGHUP-reloadable.  rdc_index is the
    /// cross-file seed store (null = no seeds: big files still replicate,
    /// just as all-literal manifests).  rdc_index_ro latches on
    /// MDB_MAP_FULL: reads continue, inserts stop, transfers degrade.
    rdc_enabled: bool = true,
    rdc_min: u64 = rdc_min_default,
    rdc_index: ?rdc.Index = null,
    rdc_index_ro: bool = false,
    /// Sender-side manifest cache (fan-out: announce a big file to N
    /// peers, ChunkReq answers come from cache after the first cut).
    manifest_cache: std.AutoHashMap(ManifestKey, CachedManifest),
    manifest_cache_order: std.ArrayList(ManifestKey) = .empty,
    /// Paths with a manifest job on the completion worker, and the node IDs
    /// waiting for it (peers can disconnect mid-compute).
    manifest_inflight: std.StringHashMap(PendingManifest),
    /// D37 observability counters.
    rdc_lit_bytes: u64 = 0,
    rdc_copy_bytes: u64 = 0,
    rdc_manifests_served: u64 = 0,
    /// Fresh-id source for RdcFetch plans (see CopyJob.plan_id).
    rdc_plan_seq: u64 = 1,

    pub fn init(alloc: Allocator, cfg: *const config.Config, dev_fd: posix.fd_t, wake_rd: posix.fd_t, wake_wr: posix.fd_t) !Daemon {
        // Before anything is created: a node that cannot prove who it is
        // must not start.
        var tls_ctx: tls_mod.TlsContext = undefined;
        if (!plaintext) {
            tls_ctx = tls_mod.TlsContext.init(tlsFiles(cfg)) catch |err| {
                log(.err, "{s}", .{tls_mod.explain(err)});
                return error.TlsInitFailed;
            };
        }
        errdefer if (!plaintext) tls_ctx.deinit();

        var cs = try ContentSet.open(alloc, cfg.state_dir);
        errdefer cs.close();

        // D37: the chunk index is a rebuildable cache — corruption moves
        // the env aside and retries once; any other failure runs without
        // seeds (big files still replicate as all-literal manifests).
        var rdc_ix: ?rdc.Index = rdc.Index.open(alloc, cfg.state_dir) catch |e1| blk: {
            log(.warn, "rdc index open failed ({s}); attempting rebuild", .{@errorName(e1)});
            rdc.Index.moveAside(alloc, cfg.state_dir) catch {};
            break :blk rdc.Index.open(alloc, cfg.state_dir) catch |e2| {
                log(.warn, "rdc index unavailable ({s}); running without cross-file seeds", .{@errorName(e2)});
                break :blk null;
            };
        };
        errdefer if (rdc_ix) |*ix| ix.close();

        const inst = try installer.Installer.init(alloc, cfg.replicated_path, cfg.state_dir);

        // Completion-worker kick pipe (both ends non-blocking; the worker
        // drops wakeups on a full pipe — one is already pending).
        const kpfds = try posix.pipe();
        var fl = fcntl(kpfds[0], F_GETFL, @as(c_int, 0));
        _ = fcntl(kpfds[0], F_SETFL, fl | O_NONBLOCK);
        fl = fcntl(kpfds[1], F_GETFL, @as(c_int, 0));
        _ = fcntl(kpfds[1], F_SETFL, fl | O_NONBLOCK);

        return .{
            .alloc = alloc,
            .cfg = cfg,
            .table = members.Table.init(alloc),
            .cs = cs,
            .jr = Journal.init(alloc, 250),
            .inst = inst,
            .dev_fd = dev_fd,
            .evq = .{ .alloc = alloc, .wake_wr = wake_wr },
            .wake_rd = wake_rd,
            .incoming = std.StringHashMap(Incoming).init(alloc),
            .source_queues = std.AutoHashMap(u64, SourceQueue).init(alloc),
            .pending_hash = std.StringHashMap(bool).init(alloc),
            .manifest_inflight = std.StringHashMap(PendingManifest).init(alloc),
            .manifest_cache = std.AutoHashMap(ManifestKey, CachedManifest).init(alloc),
            .tls_ctx = tls_ctx,
            .rate_limit = cfg.rate_limit,
            .fetch_window = if (cfg.fetch_window > 0) cfg.fetch_window else fetch_window_bytes_default,
            .rdc_enabled = cfg.rdc,
            .rdc_min = if (cfg.rdc_min > 0) cfg.rdc_min else rdc_min_default,
            .rdc_index = rdc_ix,
            // inst back-pointer is wired in run() (the Daemon is moved by
            // value out of init — &self.inst here would dangle).
            .comp = .{ .alloc = alloc, .inst = undefined, .kick_rd = kpfds[0], .kick_wr = kpfds[1], .wake_wr = wake_wr },
        };
    }

    fn tlsFiles(cfg: *const config.Config) tls_mod.Files {
        return .{
            .name = cfg.name,
            .cert = cfg.tls_cert,
            .key = cfg.tls_key,
            .ca = cfg.tls_ca,
            .ktls = cfg.tls_ktls,
        };
    }

    fn stageChange(self: *Daemon, ident: usize, filter: c_short, flags: c_ushort, udata: ?*anyopaque) void {
        self.changes.append(self.alloc, makeKevent(ident, filter, flags, udata)) catch {};
    }

    /// Forget staged changes for a descriptor about to be closed: close(2)
    /// removes live filters, but a staged one would hit whatever connection
    /// gets the same number next.
    fn purgeChanges(self: *Daemon, fd: posix.fd_t) void {
        var i: usize = 0;
        while (i < self.changes.items.len) {
            const ev = &self.changes.items[i];
            const is_fd = ev.filter == c_event.EVFILT_READ or ev.filter == c_event.EVFILT_WRITE;
            if (is_fd and ev.ident == @as(usize, @intCast(fd)))
                _ = self.changes.orderedRemove(i)
            else
                i += 1;
        }
    }

    fn registerPeerFd(self: *Daemon, p: *Peer) void {
        // READ is armed only once the socket is actually connected: reading
        // a connecting socket whose dial was refused yields the pending
        // connect error (ECONNREFUSED), poisoning the conn for no reason.
        if (p.state != .connecting)
            self.stageChange(@intCast(p.fd), c_event.EVFILT_READ, c_event.EV_ADD | c_event.EV_CLEAR, p);
        if (p.state == .connecting or p.state == .tls_handshake or p.wantsWrite())
            self.stageChange(@intCast(p.fd), c_event.EVFILT_WRITE, c_event.EV_ADD | c_event.EV_CLEAR, p);
    }

    fn onPeerLost(self: *Daemon, p: *Peer) void {
        const source_id = p.node_id;
        while (p.active_fetches.items.len > 0) {
            var pbuf: [contentset.max_path_len]u8 = undefined;
            const held = p.active_fetches.items[0];
            if (held.len > pbuf.len) {
                const rm = p.active_fetches.orderedRemove(0);
                self.alloc.free(rm);
                continue;
            }
            @memcpy(pbuf[0..held.len], held);
            const path = pbuf[0..held.len];
            if (self.incoming.getPtr(path)) |inc| {
                if (inc.completing) {
                    _ = self.releaseActiveSlot(path, inc, false);
                } else {
                    self.failFetch(path, source_id, "peer lost");
                }
            } else {
                const rm = p.active_fetches.orderedRemove(0);
                self.alloc.free(rm);
            }
            if (p.active_fetches.items.len > 0 and std.mem.eql(u8, p.active_fetches.items[0], path)) {
                // Defensive progress guarantee: never spin on one path.
                const rm = p.active_fetches.orderedRemove(0);
                self.alloc.free(rm);
            }
        }
    }

    fn dropPeer(self: *Daemon, p: *Peer, now_ms: i64, why: []const u8) void {
        if (p.state == .closed) return;
        var abuf: [64]u8 = undefined;
        log(.warn, "peer {s} dropped: {s} ({s} {s})", .{
            p.name(), why, if (p.outbound) "outbound" else "inbound", p.remoteText(&abuf),
        });
        if (p.fd >= 0) self.purgeChanges(p.fd);
        p.state = .closed; // keep scheduler callbacks from reusing the dying conn
        if (p.active_fetches.items.len > 0) self.onPeerLost(p);
        p.disconnected(now_ms);
        // Inbound peers are ephemeral.
        if (!p.outbound) self.forgetPeer(p);
    }

    /// Remove from the active set.  Destruction waits for the end of the
    /// dispatch round: callers and harvested events may still hold `p`.
    fn forgetPeer(self: *Daemon, p: *Peer) void {
        for (self.peers.items, 0..) |q, i| {
            if (q == p) {
                _ = self.peers.swapRemove(i);
                break;
            }
        }
        self.dead.append(self.alloc, p) catch {};
    }

    /// Admit a configured member: it is dialed as soon as its TLSA lookup
    /// has finished, and counted for tombstone retention from now on.
    fn addMember(self: *Daemon, peer: config.PeerName) !void {
        const m = try self.table.add(peer.name, peer.port);
        errdefer self.table.remove(m);
        // Nothing is verified in a plaintext build, so nothing is looked up.
        if (plaintext) m.tlsa = .none;
        const p = try self.alloc.create(Peer);
        errdefer self.alloc.destroy(p);
        p.* = Peer.init(self.alloc);
        p.outbound = true;
        p.target = m;
        try self.peers.append(self.alloc, p);
    }

    /// Revoke a member: close its connections, stop dialing it, and pull
    /// what it was sending from someone else.
    fn removeMember(self: *Daemon, m: *members.Member, now: i64) void {
        const id = m.id;
        var i: usize = 0;
        while (i < self.peers.items.len) {
            const p = self.peers.items[i];
            if (!p.refersTo(m)) {
                i += 1;
                continue;
            }
            // Dropping removes an inbound peer from the list; an outbound
            // one is removed here.  Either way slot i has a new occupant.
            const outbound = p.outbound;
            self.dropPeer(p, now, "no longer configured");
            if (outbound) self.forgetPeer(p);
            p.target = null;
        }
        self.table.remove(m);
        self.moveFetches(id);
    }

    /// Retry/continue fetches after a member removal.  Queued fetches are
    /// source-independent; active ones on the peer were requeued by
    /// dropPeer, so just pump activation with the remaining peers.
    fn moveFetches(self: *Daemon, id: u64) void {
        _ = id;
        self.activateAll();
    }

    fn reapDead(self: *Daemon) void {
        for (self.dead.items) |p| {
            var victim = p;
            victim.deinit();
            self.alloc.destroy(victim);
        }
        self.dead.clearRetainingCapacity();
    }

    /// Join the mesh: from here on the local tree is scanned and announced.
    /// Peers that asked for our records before now get their answer.
    fn joinMesh(self: *Daemon) void {
        self.cs.setJoined() catch |err| {
            log(.err, "cannot record that this node joined: {s}", .{@errorName(err)});
            return;
        };
        self.scanTree("join");
        var i: usize = 0;
        while (i < self.peers.items.len) {
            const p = self.peers.items[i];
            const wm = p.rs_deferred orelse {
                i += 1;
                continue;
            };
            p.rs_deferred = null;
            self.serveResync(p, wm); // may drop p, so look at slot i again
        }
    }

    fn scanTree(self: *Daemon, what: []const u8) void {
        if (self.fs_frozen) return; // gap #16: no scan against the wrong fs
        const stats = resync.scan(self.alloc, self.cfg.replicated_path, &self.cs, &self.jr, peer_mod.nowMs(), self.scanInflight()) catch |err| {
            log(.err, "{s} scan failed: {s}; will retry", .{ what, @errorName(err) });
            self.need_rescan = true;
            return;
        };
        log(.info, "{s} scan: seen={d} new={d} mod={d} del={d} same={d}", .{
            what, stats.seen, stats.announced_new, stats.announced_modified, stats.announced_deleted, stats.unchanged,
        });
    }

    pub fn run(self: *Daemon) !void {
        // The Daemon's address is stable here (init moved it into the
        // caller's frame): wire the worker's installer pointer and spawn.
        self.comp.inst = &self.inst;
        self.comp_thread = try std.Thread.spawn(.{}, completionEntry, .{&self.comp});

        self.kq = kqueue();
        if (self.kq < 0) return error.KqueueFailed;

        var mask = posix.sigemptyset();
        _ = std.c.sigaddset(&mask, 15);
        _ = std.c.sigaddset(&mask, 2);
        _ = std.c.sigaddset(&mask, 1); // SIGHUP: config reload (gap #19)
        _ = std.c.sigprocmask(std.c.SIG.BLOCK, &mask, null);
        // nohup(1)/daemon(8) supervisors start us with SIGHUP set to
        // SIG_IGN, and EVFILT_SIGNAL never reports an ignored signal —
        // reset the disposition to SIG_DFL (it stays blocked, so there is
        // still no synchronous delivery; the knote fires).
        const dfl = posix.Sigaction{
            .handler = .{ .handler = posix.SIG.DFL },
            .mask = posix.sigemptyset(),
            .flags = 0,
        };
        posix.sigaction(1, &dfl, null);
        self.stageChange(15, c_event.EVFILT_SIGNAL, c_event.EV_ADD, null);
        self.stageChange(2, c_event.EVFILT_SIGNAL, c_event.EV_ADD, null);
        self.stageChange(1, c_event.EVFILT_SIGNAL, c_event.EV_ADD, null);
        self.stageChange(@intCast(self.wake_rd), c_event.EVFILT_READ, c_event.EV_ADD | c_event.EV_CLEAR, null);

        // Root dir index entry so events under the root resolve.
        const root_st = try installer.statPath(self.cfg.replicated_path);
        self.tree_fsid = try installer.fsidOf(self.cfg.replicated_path);
        try self.cs.indexRoot(self.tree_fsid, @intCast(root_st.ino));

        // Gap #16 forced-unmount guard, startup half: the content set is
        // married to the fsid stamped on first start.  A mismatch means
        // the path no longer resolves to the watched filesystem (umount -f
        // leaves the bare mountpoint on the parent fs; a rebuilt fs has a
        // new fsid) — everything under it would LOOK deleted.  Freeze:
        // drop the watch registration (it would flag the WRONG fs), run no
        // scans, announce nothing local.  Recovery: fix the mount, restart
        // (fsids are mount-stable on UFS/ZFS); wipe state_dir only when
        // the fs was legitimately rebuilt.
        if (self.cs.root_fsid == 0) {
            self.cs.setRootFsid(self.tree_fsid) catch {};
        } else if (self.cs.root_fsid != self.tree_fsid) {
            self.fs_frozen = true;
            self.cs.frozen = true; // never write the wrong fs's env again
            events.delRoot(self.dev_fd, self.cfg.replicated_path) catch {};
            log(.err, "watched root fsid {x} != stamped {x}: filesystem unmounted/rebuilt — replication FROZEN until restart with the correct mount", .{ self.tree_fsid, self.cs.root_fsid });
        }

        // Orphaned staging files from a kill -9 (T8) are garbage.
        self.cleanStaging();

        // Listener + outbound dials.
        if (self.cfg.listen.len > 0) {
            const addr = server.parseHostPort(self.cfg.listen) catch {
                log(.err, "bad listen address {s}", .{self.cfg.listen});
                return error.BadAddress;
            };
            self.listen_fd = try server.listen(addr);
            self.stageChange(@intCast(self.listen_fd), c_event.EVFILT_READ, c_event.EV_ADD | c_event.EV_CLEAR, null);
            log(.info, "listening on {s}", .{self.cfg.listen});
        }
        self.pool = try offload.Pool.create(self.alloc, self.comp.wake_wr);
        for (self.cfg.peerList()) |peer| try self.addMember(peer);

        // Operator control socket (non-fatal: brfsctl degrades to stats).
        if (ctl.listen(ctl.sock_path)) |fd| {
            self.ctl_fd = fd;
            self.stageChange(@intCast(fd), c_event.EVFILT_READ, c_event.EV_ADD | c_event.EV_CLEAR, null);
            log(.info, "control socket: {s}", .{ctl.sock_path});
        } else |err| {
            log(.warn, "control socket {s} unavailable: {s}", .{ ctl.sock_path, @errorName(err) });
        }

        // Startup reconciliation (gap #8): a node with blank state pulls
        // before it announces, or an outdated tree could overwrite the mesh.
        log(.info, "node {s} id={x} transport={s}", .{ self.cfg.name, self.cs.local_origin, transport });
        if (self.cs.joined)
            self.scanTree("startup")
        else
            log(.info, "waiting to join: local files are held back until a peer has sent its records (first node of a new mesh: run 'brfsctl seed')", .{});
        try self.cs.flush();

        while (self.running) self.loopOnce(checkpoint_interval_ms);

        // Clean shutdown: stop the completion worker first — its pending
        // results write the content set, so they must land BEFORE the
        // final checkpoint.  close(kick_wr) = persistent EV_EOF: the worker
        // drains remaining jobs and exits.
        log(.info, "shutting down: completion worker drain, checkpoint", .{});
        if (self.pool) |pool| pool.stop();
        posix.close(self.comp.kick_wr);
        self.comp.kick_wr = -1;
        if (self.comp_thread) |th| {
            th.join();
            self.comp_thread = null;
        }
        self.drainCompletions();
        self.cs.checkpoint(self.jr.high_seq) catch {};
        self.cs.snapshot() catch {};
        events.delRoot(self.dev_fd, self.cfg.replicated_path) catch {};
        if (self.ctl_fd >= 0) {
            posix.close(self.ctl_fd);
            std.fs.cwd().deleteFile(ctl.sock_path) catch {};
            self.ctl_fd = -1;
        }
    }

    /// Submit the staged changes, wait for events (at most `wait_max_ms`),
    /// and handle them and whatever is due.
    fn loopOnce(self: *Daemon, wait_max_ms: i64) void {
        var evlist: [16]KEvent = undefined;
        const timeout_ms = @min(self.nextTimeout(peer_mod.nowMs()), wait_max_ms);
        var ts = std.c.timespec{ .sec = @intCast(@divTrunc(timeout_ms, 1000)), .nsec = @intCast(@rem(timeout_ms, 1000) * 1_000_000) };
        const nchanges: c_int = @intCast(self.changes.items.len);
        const changelist: ?[*]const KEvent = if (nchanges > 0) self.changes.items.ptr else null;
        const nev = kevent(self.kq, changelist, nchanges, &evlist, evlist.len, &ts);
        self.changes.clearRetainingCapacity();
        if (nev < 0) {
            if (std.c._errno().* != 4)
                log(.err, "kevent failed errno={d}", .{std.c._errno().*});
            return;
        }
        for (evlist[0..@intCast(nev)]) |*ev| self.onEvent(ev);
        self.timerPass();
        self.reapDead();
    }

    fn onEvent(self: *Daemon, ev: *const KEvent) void {
        if (ev.filter == c_event.EVFILT_SIGNAL) {
            if (ev.ident == 1) {
                log(.info, "SIGHUP: reloading config", .{});
                self.reloadConfig();
            } else {
                log(.info, "signal {d}: shutting down", .{ev.ident});
                self.running = false;
            }
            return;
        }
        const fd: posix.fd_t = @intCast(ev.ident);
        if (ev.udata) |ud| {
            if (ud == @as(*anyopaque, @ptrCast(&ctl_conn_tag))) {
                if (ev.filter == c_event.EVFILT_READ) self.onCtlReadable(fd);
                return;
            }
            const p: *Peer = @ptrCast(@alignCast(ud));
            if (ev.filter == c_event.EVFILT_READ) self.onPeerReadable(p);
            if (ev.filter == c_event.EVFILT_WRITE) self.onPeerWritable(p);
        } else if (ev.filter == c_event.EVFILT_READ) {
            if (fd == self.wake_rd) self.onWakePipe();
            if (fd == self.listen_fd) self.onAccept();
            if (fd == self.ctl_fd) self.onCtlAccept();
        }
    }

    fn nextTimeout(self: *Daemon, now: i64) i64 {
        var best: i64 = checkpoint_interval_ms;
        if (self.cs.joined) {
            if (self.jr.nextDeadlineIn(now)) |d| best = @min(best, @max(d, 0));
        }
        if (self.accept_resume_ms > 0)
            best = @min(best, @max(self.accept_resume_ms - now, 0));
        for (self.table.items.items) |m| {
            if (!plaintext and !m.tlsa_in_flight)
                best = @min(best, @max(m.tlsa_refresh_ms - now, 0));
        }
        for (self.peers.items) |p| {
            switch (p.state) {
                // While a lookup runs, its result is the wakeup.
                .closed => if (p.outbound and !p.resolving and p.target.?.tlsa != .pending) {
                    best = @min(best, @max(p.next_retry_ms - now, 0));
                },
                .connecting, .tls_handshake, .handshake => best = @min(best, @max(p.deadline_ms - now, 0)),
                .ready => {},
            }
            var it = p.moves.iterator();
            while (it.next()) |e|
                best = @min(best, @max(e.value_ptr.deadline_ms - now, 0));
            // Credit-parked conn with queued bytes: wake for the refill
            // pass, not for a kqueue event (EVFILT_WRITE only fires on
            // space transitions, so a parked peer gets none).
            if (p.parked(self.rate_limit)) best = @min(best, rl_wake_ms);
            if (p.state == .ready and p.active_fetches.items.len > 0) {
                self.refreshPeerOwed(p, now);
                if (p.owed_since_ms != 0) {
                    const owed_from = @max(p.last_rx_ms, p.owed_since_ms);
                    const due = owed_from + fetch_timeout_ms;
                    best = @min(best, if (due > now) due - now else 1);
                }
                for (p.active_fetches.items) |path| {
                    const inc = self.incoming.getPtr(path) orelse continue;
                    if (!inc.active or inc.completing) continue;
                    if (inc.deadline_ms > now) best = @min(best, inc.deadline_ms - now);
                }
            }
        }
        if (self.retry_heap.items.len > 0) {
            const due = self.retry_heap.items[0].at_ms;
            best = @min(best, if (due > now) due - now else 1);
        }
        if (self.activation_work) best = @min(best, 1);
        var mit = self.manifest_inflight.iterator();
        while (mit.next()) |e| {
            for (e.value_ptr.waiters.items) |w| {
                const due = w.last_ms + manifest_heartbeat_ms;
                if (due > now) best = @min(best, due - now);
            }
        }
        if (self.need_rescan)
            best = @min(best, @max(self.last_rescan_ms + rescan_cooldown_ms - now, 0));
        return @max(best, 1);
    }

    // ---- kernel event intake ----

    fn onWakePipe(self: *Daemon) void {
        var trash: [256]u8 = undefined;
        while (true) {
            const n = posix.read(self.wake_rd, &trash) catch break;
            if (n == 0) break;
        }
        // Completions BEFORE kernel events: the install result updates the
        // content set so the install's own ATTRIB shadow event (which the
        // echo marker may already have consumed once) still finds the
        // record in place and gets absorbed instead of re-announced.
        self.drainCompletions();
        self.drainOffload();
        self.batch.clearRetainingCapacity();
        self.evq.take(&self.batch);
        const now = peer_mod.nowMs();
        for (self.batch.items) |*bev| self.onKernelEvent(bev, now);
    }

    // ---- lookups and certificate loading (offload pool) ----

    fn drainOffload(self: *Daemon) void {
        const pool = self.pool orelse return;
        var results: std.ArrayList(offload.Result) = .empty;
        defer results.deinit(pool.alloc);
        pool.take(&results) catch |err| {
            // The results stay in the pool for the next wakeup.
            log(.err, "cannot collect lookup results: {s}", .{@errorName(err)});
            return;
        };
        const now = peer_mod.nowMs();
        for (results.items) |*res| {
            switch (res.*) {
                .resolve => |*r| {
                    self.onResolved(r.target, r.addrs, now);
                    res.deinit(self.alloc);
                },
                .tlsa => |*r| {
                    self.onTlsa(r.target, &r.answer, now);
                    res.deinit(self.alloc);
                },
                .tls_load => |loaded| self.onTlsLoaded(loaded, now),
            }
        }
    }

    /// The member may have been removed, or removed and added again, while
    /// the lookup ran; in both cases this result has no taker.
    fn onResolved(self: *Daemon, target: offload.Target, addrs: offload.Addrs, now: i64) void {
        const m = self.table.findPort(target.name, target.port) orelse return;
        for (self.peers.items) |p| {
            if (p.target != m or !p.resolving) continue;
            p.resolving = false;
            if (addrs.len == 0) {
                log(.warn, "peer {s}: name does not resolve", .{m.name});
                p.disconnected(now);
                return;
            }
            p.addrs = addrs;
            p.addr_next = 0;
            p.next_retry_ms = now;
            return;
        }
    }

    /// Takes the records out of `answer`.
    fn onTlsa(self: *Daemon, target: offload.Target, answer: *offload.TlsaAnswer, now: i64) void {
        const m = self.table.findPort(target.name, target.port) orelse return;
        if (!m.tlsa_in_flight) return;
        m.tlsa_in_flight = false;
        const wait_ms: i64 = switch (answer.tlsa) {
            .records => std.math.clamp(@as(i64, answer.ttl_sec) * 1000, tlsa_ttl_min_ms, tlsa_ttl_max_ms),
            .none => tlsa_none_ms,
            .pending, .unavailable => tlsa_unavailable_ms,
        };
        m.tlsa_refresh_ms = now + wait_ms;
        // A failed refresh says nothing about the records: dropping known
        // ones would let an outage turn DANE into plain CA trust.
        if (answer.tlsa == .unavailable and (m.tlsa == .records or m.tlsa == .none)) {
            log(.warn, "peer {s}: TLSA lookup failed; keeping the previous answer", .{m.name});
            return;
        }
        if (std.meta.activeTag(m.tlsa) != std.meta.activeTag(answer.tlsa)) {
            switch (answer.tlsa) {
                .records => |r| log(.info, "peer {s}: {d} TLSA records", .{ m.name, r.items.len }),
                .none => log(.info, "peer {s}: no TLSA records; the CA decides", .{m.name}),
                .pending, .unavailable => log(.warn, "peer {s}: DANE unavailable (TLSA lookup failed); the CA decides", .{m.name}),
            }
        }
        m.tlsa.deinit(self.alloc);
        m.tlsa = answer.tlsa;
        answer.tlsa = .none;
    }

    /// Load certificate, key and CA off the loop.  One load runs at a time;
    /// a request made meanwhile runs afterwards.
    fn requestTlsLoad(self: *Daemon, files: tls_mod.Files) void {
        if (self.tls_loading) {
            self.tls_load_next = files;
            return;
        }
        const pool = self.pool orelse return;
        pool.submit(.{ .tls_load = files }) catch |err| {
            log(.err, "SIGHUP: cannot load certificates: {s}; keeping the running ones", .{@errorName(err)});
            return;
        };
        self.tls_loading = true;
        self.tls_files_loading = files;
    }

    fn onTlsLoaded(self: *Daemon, loaded: tls_mod.TlsError!tls_mod.TlsContext, now: i64) void {
        self.tls_loading = false;
        const files = self.tls_files_loading;
        if (loaded) |ctx| {
            const ca_changed = !std.mem.eql(u8, &ctx.ca_digest, &self.tls_ctx.ca_digest);
            self.tls_ctx.deinit(); // connections keep their own reference
            self.tls_ctx = ctx;
            log(.info, "SIGHUP: certificate {s} loaded (applies to new connections)", .{files.cert});
            if (ca_changed) self.dropAllPeers(now, "tls_ca changed");
        } else |err| {
            log(.err, "SIGHUP: {s}; keeping the running certificates", .{tls_mod.explain(err)});
        }
        if (self.tls_load_next) |next| {
            self.tls_load_next = null;
            self.requestTlsLoad(next);
        }
    }

    fn dropAllPeers(self: *Daemon, now: i64, why: []const u8) void {
        var i: usize = 0;
        while (i < self.peers.items.len) {
            const p = self.peers.items[i];
            const stays = p.outbound;
            if (stays) p.backoff_ms = peer_mod.backoff_initial_ms;
            self.dropPeer(p, now, why);
            if (stays) i += 1;
        }
    }

    fn onKernelEvent(self: *Daemon, bev: *const events.Event, now: i64) void {
        if (bev.abi != events.abi_version) return;
        const op: events.Op = @enumFromInt(bev.op);
        if (op == .overflow) {
            log(.warn, "ring overflow seq={d}: scheduling tree rescan", .{bev.seq});
            self.need_rescan = true;
            if (bev.seq > self.jr.high_seq) self.jr.high_seq = bev.seq;
            return;
        }
        // Gap #11 selective filtering: configured op classes drop here,
        // before path resolution.  high_seq still advances — the events
        // ARE consumed (deliberately dropped) — so the ring checkpoint
        // doesn't pin the drain window on them.
        if ((self.cfg.events_drop & events.opBit(op)) != 0) {
            if (bev.seq > self.jr.high_seq) self.jr.high_seq = bev.seq;
            return;
        }
        const name = bev.nameSlice();
        var pathbuf: [4096]u8 = undefined;
        var rel: []const u8 = undefined;
        if (name.len > 0) {
            // Named event: resolve parent dir + last component.
            const dir = self.cs.dirPath(bev.fsid, bev.dir_fileid) orelse {
                // Directory unknown to us (created while down, or index
                // gap): the scan floor recovers it.
                self.need_rescan = true;
                return;
            };
            rel = if (dir.len == 0)
                std.fmt.bufPrint(&pathbuf, "{s}", .{name}) catch return
            else
                std.fmt.bufPrint(&pathbuf, "{s}/{s}", .{ dir, name }) catch return;
            // Learn the subject's identity: later self events (MODIFY/
            // ATTRIB) arrive NAMELESS and resolve through the id index.
            switch (op) {
                .create, .attrib, .move_to, .modify => self.cs.learnId(bev.fsid, bev.fileid, bev.gen, rel) catch {},
                else => {},
            }
        } else {
            // Nameless self event: resolve the subject by identity.  A
            // nonzero gen mismatch = inode reuse = we don't know this
            // file — scan floor.
            rel = self.cs.idPath(bev.fsid, bev.fileid, bev.gen) orelse {
                self.need_rescan = true;
                return;
            };
            if (rel.len == 0) return; // the root itself: nothing to do
            if (rel.len > pathbuf.len) return;
            @memcpy(pathbuf[0..rel.len], rel);
            rel = pathbuf[0..rel.len];
        }
        // Feed visibility (the tap regression suite greps this line).
        log(.info, "seq={d} op={s} fsid={x} dir={d} file={d} gen={d} cookie={x} {s}{s}", .{
            bev.seq,
            events.opName(bev.op),
            bev.fsid,
            bev.dir_fileid,
            bev.fileid,
            bev.gen,
            bev.cookie,
            if (name.len > 0) name else rel,
            if (bev.isDir()) " (dir)" else "",
        });

        // Self-echo suppression (rule 6): swallow our own install/rename
        // events, but ONLY if the file still matches what we installed.
        if (self.jr.peekEcho(rel)) |echo| {
            const swallowed = switch (echo.kind) {
                .install => blk: {
                    // Identity-marked echo (async completion): the event's
                    // subject must BE the staged file — O(1), never re-hashes
                    // a big install on the core loop.
                    if (echo.fileid != 0)
                        break :blk bev.fileid == echo.fileid and
                            (echo.gen == 0 or bev.gen == 0 or bev.gen == echo.gen);
                    break :blk self.verifyInstallEcho(rel, echo);
                },
                .move_from => blk: {
                    const abs = self.inst.absPath(rel) catch break :blk false;
                    defer self.alloc.free(abs);
                    _ = installer.statPath(abs) catch break :blk true; // gone: our rename
                    break :blk false;
                },
            };
            if (swallowed) {
                // Identity-marked install echoes persist until onInstalled
                // clears them: one install emits TWO events (MOVE_TO +
                // ATTRIB) and both must swallow.  A delete matching the
                // identity closes the window instead: the subject is dead
                // (a superseded install's revert), nothing more can come.
                // auto_clear echoes (rename-applied moves) are consumed on
                // first swallow — a rename emits only MOVE_TO (no ATTRIB).
                if (echo.fileid == 0 or op == .delete or echo.auto_clear) self.jr.clearEcho(rel);
                if (bev.seq > self.jr.high_seq) self.jr.high_seq = bev.seq;
                return;
            }
            self.jr.clearEcho(rel); // raced a genuine edit: process normally
        }

        self.jr.add(.{
            .path = rel,
            .op = op,
            .cookie = bev.cookie,
            .is_dir = bev.isDir(),
            .seq = bev.seq,
        }, now) catch {};
        // Deletes forget the subject mapping.  Renames keep it: the
        // MOVE_TO half's learnId remaps fileid -> new path.
        if (op == .delete)
            self.cs.dropId(bev.fsid, bev.fileid);
    }

    fn verifyInstallEcho(self: *Daemon, rel: []const u8, echo: journal.Echo) bool {
        const abs = self.inst.absPath(rel) catch return false;
        defer self.alloc.free(abs);
        const st = installer.statPath(abs) catch return false;
        if (st.size < 0 or @as(u64, @intCast(st.size)) != echo.size) return false;
        const sha = installer.hashFile(abs) catch return false;
        return std.mem.eql(u8, &sha, &echo.sha256);
    }

    // ---- journal work: the announce path ----

    fn processWork(self: *Daemon, work: *journal.Work) void {
        if (!self.csGate()) return; // fs gone: staged events dissolve; the post-restart scan converges
        switch (work.*) {
            .upsert => |*e| self.processUpsert(e),
            .delete => |*e| self.processDelete(e),
            .rename => |*r| self.processRename(r),
        }
    }

    fn processUpsert(self: *Daemon, e: *journal.Entry) void {
        const abs = self.inst.absPath(e.path) catch return;
        defer self.alloc.free(abs);
        const st = installer.statPath(abs) catch {
            // Vanished between event and processing: treat as a delete.
            var del = journal.Entry{ .path = e.path, .is_dir = e.is_dir, .last_seq = e.last_seq };
            self.processDelete(&del);
            return;
        };
        const is_dir = installer.isDir(st);
        const mode: u16 = @intCast(@as(u32, @intCast(st.mode)) & 0o7777);
        const size: u64 = @intCast(@max(st.size, 0));
        const mtime_nsec: u32 = @intCast(@max(st.mtim.nsec, 0));
        const fileid: u64 = @intCast(st.ino);
        const gen: u64 = @intCast(st.gen);

        if (self.cs.lookup(e.path)) |rec| {
            // Unchanged WITHOUT reading content: dirs compare mode only
            // (size/mtime churn with every child), files compare the full
            // stat identity (size, mode, mtime, inode).  A local edit
            // bumps at least one; the write-temp + rename style moves the
            // inode, which the fileid/gen compare catches.  Anything
            // suspicious goes to the completion worker for an off-loop
            // content hash.
            const unchanged = rec.state == .live and rec.is_dir == is_dir and
                rec.mode == mode and
                (is_dir or
                    (rec.size == size and
                        rec.mtime_sec == st.mtim.sec and rec.mtime_nsec == mtime_nsec and
                        rec.id.fileid == fileid and
                        (rec.id.gen == 0 or gen == 0 or rec.id.gen == gen)));
            if (unchanged) {
                // Spurious event (attrib-only or echo we didn't mark):
                // refresh identity silently, announce nothing.
                var r = rec.*;
                r.id = .{ .fsid = self.tree_fsid, .fileid = fileid, .gen = gen };
                r.mtime_sec = @intCast(st.mtim.sec);
                r.mtime_nsec = mtime_nsec;
                r.mode = mode;
                self.cs.upsert(e.path, r) catch {};
                return;
            }
        }

        if (is_dir) {
            self.announceLocal(e.path, true, size, mode, @intCast(st.mtim.sec), mtime_nsec, fileid, gen, [_]u8{0} ** 32);
            return;
        }
        self.submitHashJob(e.path, abs, st) catch {}; // OOM: next event resubmits
    }

    /// Take a version, record, and broadcast a locally-observed state.
    /// Shared by the dir path (sync, content-free) and the file path
    /// (onHashed, content hash in hand).
    fn announceLocal(self: *Daemon, path: []const u8, is_dir: bool, size: u64, mode: u16, mtime_sec: i64, mtime_nsec: u32, fileid: u64, gen: u64, sha: [32]u8) void {
        const ver = self.cs.nextVersion();
        const rec = contentset.Record{
            .id = .{ .fsid = self.tree_fsid, .fileid = fileid, .gen = gen },
            .ver = ver,
            .size = size,
            .mtime_sec = mtime_sec,
            .mtime_nsec = mtime_nsec,
            .mode = mode,
            .is_dir = is_dir,
            .state = .live,
            .sha256 = sha,
        };
        self.cs.upsert(path, rec) catch return;
        self.broadcast(.{ .announce = .{
            .ver = ver,
            .is_dir = is_dir,
            .mode = rec.mode,
            .size = rec.size,
            .mtime_sec = rec.mtime_sec,
            .mtime_nsec = rec.mtime_nsec,
            .path = path,
            .sha256 = sha,
        } });
        log(.info, "announce {s} v=({x},{d}) size={d}{s}", .{ path, ver.origin, ver.seq, rec.size, if (is_dir) " dir" else "" });

        // The winning local change aborts a losing in-flight fetch
        // (saves the transfer; a completing fetch is the worker's — the
        // pre-landing discard and the superseded-revert cover it).
        if (self.incoming.get(path)) |inf| {
            const iv = inf.ver;
            const completing = inf.completing;
            if (!completing) switch (contentset.relate(ver, iv)) {
                .newer, .conflict_incoming_wins => {
                    log(.info, "aborting losing fetch {s} v=({x},{d})", .{ path, iv.origin, iv.seq });
                    self.abortIncoming(path);
                },
                else => {},
            };
        }
    }

    /// Hand a content hash to the completion worker.  Per-path single
    /// flight: a second change while hashing just dirties the pending
    /// entry — the result pass announces only a hash taken on bytes that
    /// still match a fresh stat, and re-submits once otherwise.
    fn submitHashJob(self: *Daemon, path: []const u8, abs: []const u8, st: posix.Stat) !void {
        if (self.pending_hash.getPtr(path)) |dirty| {
            dirty.* = true;
            return;
        }
        // Errdefer-free ownership: submit() consumes job_path/job_abs even
        // on failure, so they must be freed exactly once, by exactly one
        // side, on every arm.
        const job_path = try self.alloc.dupe(u8, path);
        const job_abs = self.alloc.dupe(u8, abs) catch |e| {
            self.alloc.free(job_path);
            return e;
        };
        const key = self.alloc.dupe(u8, path) catch |e| {
            self.alloc.free(job_abs);
            self.alloc.free(job_path);
            return e;
        };
        self.pending_hash.put(key, false) catch |e| {
            self.alloc.free(key);
            self.alloc.free(job_abs);
            self.alloc.free(job_path);
            return e;
        };
        if (!self.comp.submit(.{ .hash = .{
            .path = job_path,
            .abs = job_abs,
            .size = @intCast(@max(st.size, 0)),
            .mtime_sec = @intCast(st.mtim.sec),
            .mtime_nsec = @intCast(@max(st.mtim.nsec, 0)),
            .mode = @intCast(@as(u32, @intCast(st.mode)) & 0o7777),
            .fileid = @intCast(st.ino),
            .gen = @intCast(st.gen),
            .chunk = self.rdc_enabled and @as(u64, @intCast(@max(st.size, 0))) >= self.rdc_min,
        } })) {
            // submit() freed the job strings; retract the pending entry.
            _ = self.pending_hash.fetchRemove(path);
            self.alloc.free(key);
            return error.SubmitFailed;
        }
    }

    /// Completion worker -> core: a local content hash finished.  Version
    /// issuance happens HERE (never at submit time): the announce must
    /// describe bytes the hash was computed over, so a file that moved
    /// during (or after) the read is re-driven instead of announced.
    fn onHashed(self: *Daemon, res: *HashResult) void {
        const job = &res.job;
        defer self.alloc.free(job.path);
        defer self.alloc.free(job.abs);
        // Indexed (or rejected) chunks are cleared by the index arms;
        // anything else exits through here.
        defer if (res.chunks.len > 0) self.alloc.free(res.chunks);
        const kv = self.pending_hash.fetchRemove(job.path) orelse return;
        if (!self.csGate()) {
            self.alloc.free(kv.key);
            return;
        }
        const dirtied = kv.value;
        self.alloc.free(kv.key);

        const abs = self.inst.absPath(job.path) catch return;
        defer self.alloc.free(abs);
        const st = installer.statPath(abs) catch {
            // Vanished behind the hash: run the delete path (a delete
            // event may already have; both are idempotent).
            var del = journal.Entry{ .path = job.path, .is_dir = false, .last_seq = 0 };
            self.processDelete(&del);
            return;
        };
        const is_dir = installer.isDir(st);
        const mode: u16 = @intCast(@as(u32, @intCast(st.mode)) & 0o7777);
        const size: u64 = @intCast(@max(st.size, 0));
        const mtime_nsec: u32 = @intCast(@max(st.mtim.nsec, 0));
        const fileid: u64 = @intCast(st.ino);
        const gen: u64 = @intCast(st.gen);

        if (res.err) |err| {
            // Unreadable content (vanished mid-read, EACCES): keep the old
            // record; the next event (or the rescan floor) re-drives.
            log(.warn, "hash {s} failed: {s}", .{ job.path, @errorName(err) });
            return;
        }

        const stable = !is_dir and !dirtied and
            size == job.size and mode == job.mode and
            st.mtim.sec == job.mtime_sec and mtime_nsec == job.mtime_nsec and
            fileid == job.fileid and
            (job.gen == 0 or gen == 0 or job.gen == gen);
        if (!stable) {
            if (is_dir) {
                // Became a directory mid-flight: plain dir decision.
                if (self.cs.lookup(job.path)) |rec| {
                    if (rec.state == .live and rec.is_dir and rec.mode == mode) return;
                }
                self.announceLocal(job.path, true, size, mode, @intCast(st.mtim.sec), mtime_nsec, fileid, gen, [_]u8{0} ** 32);
                return;
            }
            // Moved under the hash: re-drive from the fresh state.
            self.submitHashJob(job.path, abs, st) catch {};
            return;
        }

        // Stable: res.sha256 is the hash of the current bytes.
        if (self.cs.lookup(job.path)) |rec| {
            if (rec.state == .live and !rec.is_dir and
                rec.size == size and rec.mode == mode and
                std.mem.eql(u8, &rec.sha256, &res.sha256))
            {
                // Same bytes under fresh metadata (a touch): absorb
                // silently, refresh identity/mtime.  The index entries
                // (if any) describe proven-identical bytes — refresh
                // harmlessly in both arms below.
                var r = rec.*;
                r.id = .{ .fsid = self.tree_fsid, .fileid = fileid, .gen = gen };
                r.mtime_sec = @intCast(st.mtim.sec);
                r.mtime_nsec = mtime_nsec;
                r.mode = mode;
                self.cs.upsert(job.path, r) catch {};
                if (res.chunks.len > 0) {
                    self.rdcIndexAdd(job.path, res.chunks);
                    self.alloc.free(res.chunks);
                    res.chunks = &.{};
                }
                return;
            }
        }
        self.announceLocal(job.path, false, size, mode, @intCast(st.mtim.sec), mtime_nsec, fileid, gen, res.sha256);
        // D37: the same read pass cut chunk entries — seed the index so
        // peers can delta against this content (cross-file too).
        if (res.chunks.len > 0) {
            self.rdcIndexAdd(job.path, res.chunks);
            self.alloc.free(res.chunks);
            res.chunks = &.{};
        }
    }

    fn processDelete(self: *Daemon, e: *journal.Entry) void {
        if (!self.csGate()) return;
        const rec = self.cs.lookup(e.path) orelse return;
        if (rec.state == .deleted) return;
        // Gap #17 mass-delete guard (guard.zig): covers BOTH the live
        // event feed and the rescan floor (scan deletes are journaled
        // through this same point).  Peer tombstones never pass here.
        // Directory deletes are weighted by live-descendant count: a dir
        // tombstone cascades to the whole subtree on receivers.
        const weight: u64 = if (rec.is_dir) 1 + self.cs.liveDescendants(e.path) else 1;
        switch (self.guard.gate(peer_mod.nowMs(), weight)) {
            .allow => {},
            .check_live => if (!self.guard.checkLive(self.cs.liveCount())) {
                log(.err, "MASS-DELETE GUARD TRIPPED: {d} local deletes inside {d}ms — local tombstones suppressed until 'brfsctl massdelete resume'", .{ self.guard.count, guard_mod.window_ms });
                return;
            },
            .suppress => return,
        }
        const ver = self.cs.nextVersion();
        var r = rec.*;
        r.state = .deleted;
        r.ver = ver;
        const is_dir = r.is_dir;
        // NOTE: rec is a pointer into the hashmap's internal storage;
        // upsert may resize the map (even for existing keys getOrPut
        // checks load factor first), so rec is potentially dangling after
        // this call.  Use the stack-local copy `r` for any field access.
        self.cs.upsert(e.path, r) catch return;
        self.broadcast(.{ .tombstone = .{ .ver = ver, .is_dir = is_dir, .path = e.path } });
        log(.info, "tombstone {s} v=({x},{d})", .{ e.path, ver.origin, ver.seq });
    }

    fn processRename(self: *Daemon, r: *journal.Rename) void {
        const rec = self.cs.lookup(r.from) orelse {
            // Source unknown: treat as a plain upsert of the destination.
            var up = journal.Entry{ .path = r.to, .is_dir = r.is_dir, .last_seq = r.last_seq };
            self.processUpsert(&up);
            return;
        };
        const ver = self.cs.nextVersion();
        // Copy the record by value BEFORE any upsert: rec is a pointer
        // into the hashmap's internal storage and may be invalidated by
        // upsert (getOrPut can resize even for existing keys).
        var dst = rec.*;
        dst.ver = ver;
        dst.state = .live;
        const is_dir = dst.is_dir;
        // Refresh identity from the destination.
        if (self.inst.absPath(r.to)) |abs| {
            defer self.alloc.free(abs);
            if (installer.statPath(abs)) |st| {
                dst.id = .{ .fsid = self.tree_fsid, .fileid = @intCast(st.ino), .gen = @intCast(st.gen) };
                dst.size = @intCast(@max(st.size, 0));
                dst.mtime_sec = @intCast(st.mtim.sec);
                dst.mtime_nsec = @intCast(@max(st.mtim.nsec, 0));
                dst.mode = @intCast(@as(u32, @intCast(st.mode)) & 0o7777);
            } else |_| {}
        } else |_| {}
        self.cs.upsert(r.to, dst) catch return;
        // rec is now potentially dangling — use dst (stack copy) only.
        var tomb = dst;
        tomb.state = .deleted;
        tomb.ver = ver;
        self.cs.upsert(r.from, tomb) catch return;
        // Dir rename: descendant records move too, journaled like any
        // other mutation — a joiner's diff stream must carry the child
        // translations, not just the top-level move pair (rig-proven
        // 2026-09-10: an offline member fetching the OLD child path got
        // NACK-missing and never learned rdir2/f.txt at all).
        if (is_dir) self.renameSubtreeRecords(null, r.from, r.to, ver);
        // D37: the content didn't move — re-key seed chunks instead of
        // paying a re-chunk.  (A dirty rename re-hashes/re-indexes via
        // processUpsert below; its stale old entries sweep out hourly.)
        if (is_dir) {
            self.rdcRenamePrefix(r.from, r.to);
        } else if (!r.dirty and dst.size >= self.rdc_min) {
            self.rdcRenamePath(r.from, r.to);
        }

        self.move_cookie +%= 1;
        const cookie = self.move_cookie;
        self.broadcast(.{ .move_from = .{ .ver = ver, .is_dir = is_dir, .cookie = cookie, .path = r.from } });
        self.broadcast(.{ .move_to = .{ .ver = ver, .is_dir = is_dir, .cookie = cookie, .path = r.to } });
        log(.info, "rename {s} -> {s} v=({x},{d})", .{ r.from, r.to, ver.origin, ver.seq });

        if (r.dirty) {
            var up = journal.Entry{ .path = r.to, .is_dir = r.is_dir, .last_seq = r.last_seq };
            self.processUpsert(&up);
        }
    }

    // ---- peer connections ----

    fn onAccept(self: *Daemon) void {
        if (self.accept_resume_ms > 0) return; // paused
        while (true) {
            const now = peer_mod.nowMs();
            const fd = server.acceptOne(self.listen_fd) catch |err| switch (err) {
                error.ConnectionAborted, error.ProtocolFailure => continue, // gone before we got to it
                else => {
                    // Out of descriptors or buffers: retrying at once would
                    // spin, so stop listening for a moment.
                    log(.err, "accept: {s}; pausing for {d} ms", .{ @errorName(err), accept_pause_ms });
                    self.accept_resume_ms = now + accept_pause_ms;
                    self.stageChange(@intCast(self.listen_fd), c_event.EVFILT_READ, c_event.EV_DELETE, null);
                    return;
                },
            } orelse return;
            if (self.unauthenticatedCount() >= max_unauthenticated) {
                posix.close(fd);
                if (!self.accept_full) log(.warn, "{d} connections without a verified peer: refusing more", .{max_unauthenticated});
                self.accept_full = true;
                continue;
            }
            self.accept_full = false;
            self.adoptInbound(fd, now) catch |err|
                log(.err, "accept: {s}", .{@errorName(err)});
        }
    }

    fn resumeAccept(self: *Daemon) void {
        self.accept_resume_ms = 0;
        self.stageChange(@intCast(self.listen_fd), c_event.EVFILT_READ, c_event.EV_ADD | c_event.EV_CLEAR, null);
    }

    fn unauthenticatedCount(self: *const Daemon) usize {
        var n: usize = 0;
        for (self.peers.items) |p| {
            if (!p.outbound and p.state != .closed and p.state != .ready) n += 1;
        }
        return n;
    }

    /// Takes over `fd`, also on failure.
    fn adoptInbound(self: *Daemon, fd: posix.fd_t, now: i64) !void {
        const p = self.alloc.create(Peer) catch |err| {
            posix.close(fd);
            return err;
        };
        p.* = Peer.init(self.alloc);
        p.adopt(fd, now);
        self.peers.append(self.alloc, p) catch |err| {
            p.deinit();
            self.alloc.destroy(p);
            return err;
        };
        if (!plaintext) {
            p.startTls(self.tls_ctx, &self.table) catch |err| {
                self.dropPeer(p, now, @errorName(err));
                return;
            };
        }
        self.registerPeerFd(p);
        if (plaintext) self.sendHello(p);
    }

    fn onConnected(self: *Daemon, p: *Peer) void {
        const now = peer_mod.nowMs();
        p.connectResult(now) catch |err| {
            self.dialFailed(p, now, @errorName(err));
            return;
        };
        log(.info, "connected to peer {s}", .{p.name()});
        self.stageChange(@intCast(p.fd), c_event.EVFILT_READ, c_event.EV_ADD | c_event.EV_CLEAR, p);
        if (plaintext) return self.sendHello(p);
        p.startTls(self.tls_ctx, &self.table) catch |err| {
            self.dropPeer(p, now, @errorName(err));
            return;
        };
        self.driveTlsHandshake(p);
    }

    fn dialFailed(self: *Daemon, p: *Peer, now: i64, why: []const u8) void {
        log(.warn, "peer {s}: connect to {f} failed: {s}", .{ p.name(), p.addrs.items[p.addr_next - 1], why });
        self.purgeChanges(p.fd);
        p.connectFailed(now);
    }

    fn onPeerWritable(self: *Daemon, p: *Peer) void {
        if (p.state == .closed) return; // harvested before it was dropped
        if (p.state == .connecting) return self.onConnected(p);
        if (p.state == .tls_handshake) {
            self.driveTlsHandshake(p);
            return;
        }
        p.writeReady(self.rate_limit) catch {
            self.dropPeer(p, peer_mod.nowMs(), "write failed");
        };
    }

    fn onPeerReadable(self: *Daemon, p: *Peer) void {
        if (p.state == .closed) return; // harvested before it was dropped
        if (p.state == .connecting) return; // completion is the WRITE event
        if (p.state == .tls_handshake) {
            self.driveTlsHandshake(p);
            return;
        }
        while (true) {
            const more = p.readReady() catch |err| {
                self.dropPeer(p, peer_mod.nowMs(), @errorName(err));
                return;
            };
            if (!more) return;
            self.handleFrames(p);
            if (p.state == .closed) return;
        }
    }

    /// Handle every complete frame in rbuf.  `p` may be closed afterwards.
    fn handleFrames(self: *Daemon, p: *Peer) void {
        while (p.state != .closed) {
            const frame = p.popFrame() catch |err| {
                self.dropPeer(p, peer_mod.nowMs(), @errorName(err));
                return;
            } orelse return;
            defer self.alloc.free(frame);
            const msg = protocol.decode(frame[4..]) catch |err| {
                self.dropPeer(p, peer_mod.nowMs(), @errorName(err));
                return;
            };
            self.onMessage(p, msg);
        }
    }

    /// Queue + optimistically flush.  CRITICAL kqueue semantics: on an
    /// idle, fully-writable socket, re-adding an already-armed EVFILT_WRITE
    /// filter does NOT re-fire (no space-available transition happens), so
    /// frames would sit in wbuf indefinitely.  Always attempt the write
    /// synchronously; the armed WRITE filter is only the backpressure
    /// continuation for when the socket buffer is genuinely full.
    fn pushTo(self: *Daemon, p: *Peer, msg: protocol.Message) void {
        p.send(msg) catch {
            self.dropPeer(p, peer_mod.nowMs(), "send queue saturated");
            return;
        };
        self.flushPeer(p);
    }

    fn flushPeer(self: *Daemon, p: *Peer) void {
        if (p.state == .connecting or p.state == .tls_handshake or p.state == .closed) return;
        // Seed the credit bucket on the first write of a rate-limited conn
        // (refillTokens also runs on the timer; without this the HELLO
        // would sit parked until it).
        if (self.rate_limit > 0) _ = p.refillTokens(self.rate_limit, peer_mod.nowMs());
        p.writeReady(self.rate_limit) catch {
            self.dropPeer(p, peer_mod.nowMs(), "write failed");
            return;
        };
        if (p.wantsWrite() and !p.parked(self.rate_limit))
            self.stageChange(@intCast(p.fd), c_event.EVFILT_WRITE, c_event.EV_ADD | c_event.EV_CLEAR, p);
    }

    /// Drive the TLS handshake forward, on read and write events.  When it
    /// completes, the other end is a verified member and gets our HELLO.
    fn driveTlsHandshake(self: *Daemon, p: *Peer) void {
        const result = p.tlsHandshake() catch |err| {
            const refusal = if (p.tls_conn) |tc| tc.refusal else null;
            self.dropPeer(p, peer_mod.nowMs(), refusal orelse @errorName(err));
            return;
        };
        switch (result) {
            .complete => {
                const tc = p.tls_conn.?;
                const kernel = tc.ktls();
                log(.info, "TLS with {s}: {s}, {s}, ktls_tx={d} ktls_rx={d}", .{
                    p.name(), tc.trust.text(), tc.cipher(), @intFromBool(kernel.tx), @intFromBool(kernel.rx),
                });
                self.sendHello(p);
                // The peer's HELLO may have arrived with its last handshake
                // message; EV_CLEAR will not report those bytes again.
                self.onPeerReadable(p);
            },
            .want_read => {
                // EV_CLEAR on the READ filter is already armed.
            },
            .want_write => {
                self.stageChange(@intCast(p.fd), c_event.EVFILT_WRITE, c_event.EV_ADD | c_event.EV_CLEAR, p);
            },
        }
    }

    fn sendHello(self: *Daemon, p: *Peer) void {
        self.pushTo(p, .{ .hello = .{
            .proto = protocol.protocol_version,
            .node_id = self.cs.local_origin,
            .name = self.cfg.name,
        } });
    }

    fn onMessage(self: *Daemon, p: *Peer, msg: protocol.Message) void {
        const now = peer_mod.nowMs();
        if (p.state != .ready and msg != .hello) {
            self.dropPeer(p, now, "message before HELLO");
            return;
        }
        switch (msg) {
            .hello => |m| {
                p.checkHello(m, self.cs.local_origin, &self.table) catch |err| {
                    self.dropPeer(p, now, @errorName(err));
                    return;
                };
                log(.info, "peer {s} handshake OK ({s}, id={x})", .{ p.name(), if (p.outbound) "outbound" else "inbound", p.node_id });
                if (self.dedupMesh(p, now)) return; // p lost the dedup
                self.sendResyncReq(p, false);
                self.activateAll();
            },
            .announce => |m| self.onAnnounce(p, m),
            .fetch_req => |m| self.onFetchReq(p, m),
            .fetch_data => |m| self.onFetchData(p, m),
            .fetch_ack => |m| self.onFetchAck(p, m),
            .chunk_req => |m| self.onChunkReq(p, m),
            .manifest => |m| self.onManifest(p, m),
            .tombstone => |m| self.onTombstone(p, m),
            .resync_req => |m| self.onResyncReq(p, m),
            .resync_entry => |m| self.onResyncEntry(p, m),
            .resync_done => |m| self.onResyncDone(p, m),
            .wm_echo => |m| onWmEcho(p, m),
            .move_from => |m| {
                if (p.state != .ready) return;
                p.noteRemoteMove(m.cookie, m.path, m.ver, m.is_dir, now) catch {};
            },
            .move_to => |m| self.onMoveTo(p, m),
            .nack => |m| {
                log(.warn, "NACK from {s}: {s} v=({x},{d}) code={d}", .{ p.name(), m.path, m.ver.origin, m.ver.seq, m.code });
                // Only act on a NACK for the CURRENT attempt: a stale NACK
                // from a superseded fetch must not kill a fresh one, and a
                // completing fetch belongs to the worker.
                const cur = self.incoming.get(m.path) orelse return;
                if (!cur.ver.eql(m.ver) or cur.completing) return;
                if (!cur.active or cur.source() != p.node_id) return;
                // D37: the source refused to cut a manifest — restart the
                // SAME attempt as a plain whole-file pull.
                if (m.code == nack_no_rdc) {
                    if (self.incoming.getPtr(m.path)) |mp| {
                        if (mp.rdc != null) {
                            log(.info, "rdc {s}: source declined manifest; downgrading to whole-file pull", .{m.path});
                            p.fetch_outstanding -|= mp.outstanding;
                            mp.outstanding = 0;
                            if (mp.rdc) |*rs| rs.deinit(self.alloc);
                            mp.rdc = null;
                            mp.rdc_disabled = true;
                            self.inst.abortFetch(m.path);
                            self.inst.beginFetch(m.path, mp.*, false) catch {
                                self.failFetch(m.path, p.node_id, "beginFetch after no-rdc failed");
                                return;
                            };
                            mp.req_hi = 0;
                            self.noteFetchProgress(p, mp);
                            self.pumpPeer(p);
                        }
                    }
                    return;
                }
                // Gap #10 source-selection: try another source first, then
                // retry this file.  Never a mesh-wide RESYNC.
                if (m.code == nack_missing or m.code == nack_stale)
                    self.failFetch(m.path, p.node_id, if (m.code == nack_missing) "NACK missing" else "NACK stale");
            },
        }
    }

    /// One TCP conn per pair: the larger node ID keeps its OUTBOUND conn.
    /// Returns true if p itself was dropped (caller must stop using p —
    /// inbound peers are queued for destruction).
    fn dedupMesh(self: *Daemon, p: *Peer, now: i64) bool {
        var i: usize = 0;
        while (i < self.peers.items.len) {
            const q = self.peers.items[i];
            if (q == p or q.state != .ready or q.member != p.member) {
                i += 1;
                continue;
            }
            // A second connection in the same direction, or from a new node
            // ID, means the member restarted or was replaced and q is dead.
            const superseded = q.outbound == p.outbound or q.node_id != p.node_id;
            const keep_outbound = self.cs.local_origin > p.node_id;
            if (!superseded and p.outbound != keep_outbound) {
                self.dropPeer(p, now, "mesh dedup");
                return true;
            }
            const stays = q.outbound; // an inbound peer leaves the list
            self.dropPeer(q, now, if (superseded) "superseded by a newer connection" else "mesh dedup");
            if (stays) i += 1;
        }
        return false;
    }

    fn broadcast(self: *Daemon, msg: protocol.Message) void {
        var i: usize = 0;
        while (i < self.peers.items.len) : (i += 1) {
            const p = self.peers.items[i];
            if (p.state != .ready) continue;
            const before = p;
            self.pushTo(p, msg);
            // pushTo may dropPeer (swapRemove): re-examine slot i.
            if (before.state == .closed and i < self.peers.items.len and self.peers.items[i] != before)
                i -%= 1;
        }
    }

    // ---- replication message handlers ----

    fn onAnnounce(self: *Daemon, p: *Peer, m: protocol.Announce) void {
        if (p.state != .ready) return;
        log(.info, "recv announce {s} v=({x},{d}) size={d} from {s}", .{
            m.path, m.ver.origin, m.ver.seq, m.size, p.name(),
        });
        // A fetch already in flight for this path+ver (the unpaired-MOVE_TO
        // fallback): the sender's pre-chunk ANNOUNCE carries the real meta.
        if (self.inst.fetchInProgress(m.path)) {
            if (self.incoming.getPtr(m.path)) |meta| {
                if (meta.ver.eql(m.ver)) {
                    meta.size = m.size;
                    meta.sha256 = m.sha256;
                    meta.mode = m.mode;
                    meta.mtime_sec = m.mtime_sec;
                    meta.mtime_nsec = m.mtime_nsec;
                    self.inst.updateFetchMeta(m.path, m.size, m.sha256, m.mode, m.mtime_sec, m.mtime_nsec);
                    if (p.state == .ready) self.noteFetchProgress(p, meta);
                    return;
                }
            }
        }
        // An in-flight or completing fetch is the effective stored version:
        // an announce that would LOSE to it must not restart the fetch —
        // async completion reopened the same-path ordering the synchronous
        // complete() gave for free (V1 installing while V2 is announced).
        if (self.incoming.get(m.path)) |inc| {
            switch (contentset.relate(m.ver, inc.ver)) {
                .same => {
                    self.noteFetchDemand(p, m.path);
                    return;
                },
                .older => return,
                .conflict_stored_wins => return,
                else => {},
            }
        }
        const stored = self.cs.lookup(m.path);
        if (stored) |rec| {
            switch (contentset.relate(m.ver, rec.ver)) {
                .same, .older => return,
                .conflict_stored_wins => return, // we win; peer converges via our ANNOUNCE
                .newer => {},
                .conflict_incoming_wins => {
                    // Don't quarantine eagerly: a divergent local file is
                    // moved aside atomically at install time (installer.
                    // complete), which keeps the kernel from seeing a
                    // spurious delete/rename of the loser.
                    //
                    // Gap #9 (LOCKED): a stored TOMBSTONE that loses here
                    // resurrects the path — the offline modify M > tombstone
                    // N case falls through to the fetch/install below, and
                    // the deleting side has no local copy to quarantine.
                    if (rec.state == .deleted)
                        log(.info, "resurrect {s}: peer {s} v=({x},{d}) wins over tombstone", .{
                            m.path, p.name(), m.ver.origin, m.ver.seq,
                        })
                    else
                        log(.info, "conflict {s}: peer {s} v=({x},{d}) wins over local", .{
                            m.path, p.name(), m.ver.origin, m.ver.seq,
                        });
                },
            }
        }
        if (m.is_dir) {
            const abs = self.inst.absPath(m.path) catch return;
            defer self.alloc.free(abs);
            std.fs.cwd().makePath(abs) catch {};
            installer.setMeta(abs, m.mode, m.mtime_sec, m.mtime_nsec);
            self.upsertFromWire(m.path, m.ver, true, m.mode, 0, m.mtime_sec, m.mtime_nsec, m.sha256);
            return;
        }
        // Metadata-only announce (ATTRIB path): identical content needs no
        // transfer — just apply mode/mtime and adopt the version.
        if (stored) |rec| {
            if (rec.state == .live and !rec.is_dir and
                std.mem.eql(u8, &rec.sha256, &m.sha256) and rec.size == m.size)
            {
                const abs = self.inst.absPath(m.path) catch return;
                defer self.alloc.free(abs);
                installer.setMeta(abs, m.mode, m.mtime_sec, m.mtime_nsec);
                self.upsertFromWire(m.path, m.ver, false, m.mode, m.size, m.mtime_sec, m.mtime_nsec, m.sha256);
                return;
            }
        }
        self.startFetch(p, m.path, m.ver, m.size, m.sha256, m.mode, m.mtime_sec, m.mtime_nsec);
    }

    fn startFetch(self: *Daemon, p: *Peer, path: []const u8, ver: Version, size: u64, sha: [32]u8, mode: u16, mtime_sec: i64, mtime_nsec: u32) void {
        self.startFetchHold(p, path, ver, size, sha, mode, mtime_sec, mtime_nsec, 0);
    }

    /// Queue fetch metadata only.  Source selection, staging descriptor and
    /// RDC plan happen on activation.
    fn startFetchHold(self: *Daemon, p: *Peer, path: []const u8, ver: Version, size: u64, sha: [32]u8, mode: u16, mtime_sec: i64, mtime_nsec: u32, hold_seq: u64) void {
        if (!self.holdEntry(p, path, hold_seq, ver)) return;
        var old_pump: ?*Peer = null;
        var restarted = false;
        var was_completing = false;
        if (self.incoming.getPtr(path)) |old| {
            restarted = old.ver.eql(ver) or old.restarted;
            was_completing = old.completing;
            if (old.active) {
                old_pump = self.cancelActiveFetch(path, old);
            } else if (old.rdc) |*rs| {
                rs.deinit(self.alloc);
                old.rdc = null;
            }
            self.detachFetch(path, old);
        }
        if (!was_completing and self.inst.fetchInProgress(path))
            self.inst.abortFetch(path);

        const gop = self.incoming.getOrPut(path) catch return;
        if (!gop.found_existing)
            gop.key_ptr.* = self.alloc.dupe(u8, path) catch return;
        const key = gop.key_ptr.*;
        gop.value_ptr.* = Incoming{
            .ver = ver,
            .size = size,
            .sha256 = sha,
            .mode = mode,
            .mtime_sec = mtime_sec,
            .mtime_nsec = mtime_nsec,
            .deadline_ms = 0,
            .active = false,
            .hint_id = p.node_id,
            .restarted = restarted,
        };
        self.dispatchFetch(path, key);
        self.activateAll();
        if (old_pump) |q| {
            if (q.state == .ready) self.pumpPeer(q);
        }
    }

    /// Retarget a queued, active or completing fetch to a renamed path,
    /// keeping its metadata and moving the watermark hold with it.  A
    /// completing install keeps the worker's old-path result; that result
    /// is superseded and reverted when it lands, and the content is fetched
    /// again under the new name at the rename version.
    fn retargetFetch(self: *Daemon, p: *Peer, old_path: []const u8, new_path: []const u8, new_ver: Version) bool {
        const inc = self.incoming.getPtr(old_path) orelse return false;
        const meta = inc.*;
        self.abortIncoming(old_path);
        self.moveWmHolds(old_path, new_path, new_ver);
        self.startFetch(p, new_path, new_ver, meta.size, meta.sha256, meta.mode, meta.mtime_sec, meta.mtime_nsec);
        if (self.incoming.getPtr(new_path)) |ni| {
            ni.retries = meta.retries;
            ni.rdc_disabled = meta.rdc_disabled;
        }
        return true;
    }

    fn storedKey(self: *Daemon, path: []const u8) []const u8 {
        return self.incoming.getKey(path) orelse path;
    }

    fn newQueueNode(self: *Daemon, owner_id: u64, path: []const u8) !u32 {
        if (self.queue_free != none_u32) {
            const idx = self.queue_free;
            self.queue_free = self.queue_nodes.items[idx].next;
            self.queue_nodes.items[idx] = .{ .path = path, .owner_id = owner_id };
            return idx;
        }
        const idx: u32 = @intCast(self.queue_nodes.items.len);
        try self.queue_nodes.append(self.alloc, .{ .path = path, .owner_id = owner_id });
        return idx;
    }

    fn freeQueueNode(self: *Daemon, idx: u32) void {
        self.queue_nodes.items[idx] = .{ .next = self.queue_free };
        self.queue_free = idx;
    }

    fn enqueueFetch(self: *Daemon, owner_id: u64, inc: *Incoming, path: []const u8) bool {
        if (inc.queue_node != none_u32) return true;
        const key = self.storedKey(path);
        const node = self.newQueueNode(owner_id, key) catch return false;
        const gop = self.source_queues.getOrPut(owner_id) catch {
            self.freeQueueNode(node);
            return false;
        };
        if (!gop.found_existing) gop.value_ptr.* = .{};
        const q = gop.value_ptr;
        self.queue_nodes.items[node].prev = q.tail;
        if (q.tail != none_u32)
            self.queue_nodes.items[q.tail].next = node
        else
            q.head = node;
        q.tail = node;
        q.count += 1;
        inc.queue_node = node;
        return true;
    }

    fn removeQueueNodeRaw(self: *Daemon, idx: u32) void {
        if (idx == none_u32) return;
        const node = self.queue_nodes.items[idx];
        if (self.source_queues.getPtr(node.owner_id)) |q| {
            if (node.prev != none_u32)
                self.queue_nodes.items[node.prev].next = node.next
            else
                q.head = node.next;
            if (node.next != none_u32)
                self.queue_nodes.items[node.next].prev = node.prev
            else
                q.tail = node.prev;
            q.count -= 1;
            if (q.count == 0) _ = self.source_queues.remove(node.owner_id);
        }
        self.freeQueueNode(idx);
    }

    fn popQueuePath(self: *Daemon, owner_id: u64) ?[]const u8 {
        const q = self.source_queues.getPtr(owner_id) orelse return null;
        const idx = q.head;
        if (idx == none_u32) return null;
        const path = self.queue_nodes.items[idx].path;
        self.removeQueueNodeRaw(idx);
        return path;
    }

    fn retryUpdateIndex(self: *Daemon, item: RetryItem, idx: usize) void {
        if (self.incoming.getPtr(item.path)) |p| p.retry_index = @intCast(idx);
    }

    fn retrySiftUp(self: *Daemon, start: usize) void {
        var i = start;
        const item = self.retry_heap.items[i];
        while (i > 0) {
            const parent = (i - 1) >> 1;
            const pit = self.retry_heap.items[parent];
            if (item.at_ms >= pit.at_ms) break;
            self.retry_heap.items[i] = pit;
            self.retryUpdateIndex(pit, i);
            i = parent;
        }
        self.retry_heap.items[i] = item;
        self.retryUpdateIndex(item, i);
    }

    fn retrySiftDown(self: *Daemon, start: usize) void {
        var i = start;
        const n = self.retry_heap.items.len;
        const item = self.retry_heap.items[i];
        while (true) {
            var child = 2 * i + 1;
            if (child >= n) break;
            if (child + 1 < n and self.retry_heap.items[child + 1].at_ms < self.retry_heap.items[child].at_ms)
                child += 1;
            const cit = self.retry_heap.items[child];
            if (cit.at_ms >= item.at_ms) break;
            self.retry_heap.items[i] = cit;
            self.retryUpdateIndex(cit, i);
            i = child;
        }
        self.retry_heap.items[i] = item;
        self.retryUpdateIndex(item, i);
    }

    fn retryArm(self: *Daemon, path: []const u8, inc: *Incoming, at_ms: i64) bool {
        if (inc.retry_index != none_u32) return true;
        const key = self.storedKey(path);
        const idx = self.retry_heap.items.len;
        self.retry_heap.append(self.alloc, .{ .at_ms = at_ms, .path = key }) catch return false;
        inc.retry_index = @intCast(idx);
        inc.retry_at_ms = at_ms;
        self.retrySiftUp(idx);
        return true;
    }

    fn retryRemoveIndexRaw(self: *Daemon, idx: usize, removed_path: []const u8) void {
        if (idx >= self.retry_heap.items.len) return;
        if (self.incoming.getPtr(removed_path)) |p| {
            if (p.retry_index == idx) {
                p.retry_index = none_u32;
                p.retry_at_ms = 0;
            }
        }
        const last = self.retry_heap.items.len - 1;
        if (idx != last)
            self.retry_heap.items[idx] = self.retry_heap.items[last];
        self.retry_heap.shrinkRetainingCapacity(last);
        if (idx == last) return;
        self.retryUpdateIndex(self.retry_heap.items[idx], idx);
        if (idx > 0 and self.retry_heap.items[idx].at_ms < self.retry_heap.items[(idx - 1) >> 1].at_ms)
            self.retrySiftUp(idx)
        else
            self.retrySiftDown(idx);
    }

    fn retryPopMin(self: *Daemon) ?RetryItem {
        if (self.retry_heap.items.len == 0) return null;
        const item = self.retry_heap.items[0];
        if (self.incoming.getPtr(item.path)) |p| {
            p.retry_index = none_u32;
            p.retry_at_ms = 0;
        }
        const last = self.retry_heap.items.len - 1;
        if (last > 0) {
            self.retry_heap.items[0] = self.retry_heap.items[last];
            self.retry_heap.shrinkRetainingCapacity(last);
            self.retryUpdateIndex(self.retry_heap.items[0], 0);
            self.retrySiftDown(0);
        } else {
            self.retry_heap.shrinkRetainingCapacity(0);
        }
        return item;
    }

    fn detachFetch(self: *Daemon, path: []const u8, inc: *Incoming) void {
        if (inc.queue_node != none_u32) {
            self.removeQueueNodeRaw(inc.queue_node);
            inc.queue_node = none_u32;
        }
        if (inc.retry_index != none_u32) {
            self.retryRemoveIndexRaw(inc.retry_index, path);
            inc.retry_index = none_u32;
            inc.retry_at_ms = 0;
        }
    }

    fn knownHolder(self: *Daemon, p: *Peer, path: []const u8, ver: Version) bool {
        _ = self;
        if (p.wm_holds.get(path)) |h| return h.ver.eql(ver);
        return false;
    }

    /// Choose the source peer for a queued fetch.  The announcing peer wins
    /// whenever it is still ready and untried; other peers are used while it
    /// is busy only if one is a known holder (matching watermark hold), and
    /// any untried ready peer is allowed once it failed or is gone.
    fn chooseSourceFor(self: *Daemon, inc: *Incoming, path: []const u8) ?*Peer {
        if (inc.hint_id != 0 and !inc.wasTried(inc.hint_id)) {
            if (self.readyPeer(inc.hint_id)) |hint| {
                if (hint.active_fetches.items.len < max_active_fetches_per_peer) return hint;
                for (self.peers.items) |p| {
                    if (p == hint or p.state != .ready) continue;
                    if (inc.wasTried(p.node_id)) continue;
                    if (p.active_fetches.items.len >= max_active_fetches_per_peer) continue;
                    if (self.knownHolder(p, path, inc.ver)) return p;
                }
                return hint;
            }
        }
        var fallback: ?*Peer = null;
        for (self.peers.items) |p| {
            if (p.state != .ready) continue;
            if (inc.wasTried(p.node_id)) continue;
            if (self.knownHolder(p, path, inc.ver)) {
                if (p.active_fetches.items.len < max_active_fetches_per_peer) return p;
                if (fallback == null) fallback = p;
            } else if (fallback == null) {
                fallback = p;
            } else if (fallback.?.active_fetches.items.len >= max_active_fetches_per_peer and
                p.active_fetches.items.len < max_active_fetches_per_peer)
            {
                fallback = p;
            }
        }
        return fallback;
    }

    fn armRetry(self: *Daemon, path: []const u8, why: []const u8) void {
        const inc = self.incoming.getPtr(path) orelse return;
        const now = peer_mod.nowMs();
        inc.retry_at_ms = now + inc.retry_backoff_ms;
        inc.retry_backoff_ms = @min(inc.retry_backoff_ms * 2, retry_delay_max_ms);
        if (self.retryArm(path, inc, inc.retry_at_ms)) {
            log(.warn, "fetch {s} failed ({s}); retry in {d}ms", .{ path, why, inc.retry_at_ms - now });
        } else {
            log(.err, "fetch {s}: cannot arm retry", .{path});
        }
    }

    /// Put an eligible (not active, not queued, not armed) fetch into its
    /// chosen source peer's FIFO, or schedule its backoff.
    fn dispatchFetch(self: *Daemon, path: []const u8, key: []const u8) void {
        const inc = self.incoming.getPtr(path) orelse return;
        if (inc.active or inc.completing) return;
        if (inc.queue_node != none_u32 or inc.retry_index != none_u32) return;
        if (self.chooseSourceFor(inc, path)) |src| {
            if (!self.enqueueFetch(src.node_id, inc, key)) {
                log(.err, "fetch {s}: cannot queue metadata", .{path});
                self.armRetry(path, "queue allocation failed");
            }
            return;
        }
        var any_ready = false;
        for (self.peers.items) |q| {
            if (q.state == .ready) {
                any_ready = true;
                break;
            }
        }
        if (any_ready) {
            self.armRetry(path, "all sources tried");
            return;
        }
        const owner = if (inc.hint_id != 0) inc.hint_id else inc.source();
        if (owner != 0 and self.enqueueFetch(owner, inc, key)) return;
        self.armRetry(path, "no source available");
    }

    /// A repeated announce or RESYNC entry for a queued fetch is a retry
    /// event; an active/completing fetch is left running unchanged.
    fn noteFetchDemand(self: *Daemon, p: *Peer, path: []const u8) void {
        const inc = self.incoming.getPtr(path) orelse return;
        if (inc.active or inc.completing) return;
        self.detachFetch(path, inc);
        inc.retry_at_ms = 0;
        inc.tried_n = 0;
        inc.hint_id = p.node_id;
        const key = self.storedKey(path);
        self.dispatchFetch(path, key);
        self.activateAll();
    }

    fn activateAll(self: *Daemon) void {
        if (self.activating_queue) {
            self.queue_dirty = true;
            return;
        }
        self.activating_queue = true;
        defer self.activating_queue = false;
        var budget = max_activations_per_pass;
        while (true) {
            self.queue_dirty = false;
            const before = budget;
            self.activatePass(&budget);
            if (budget == 0) {
                self.activation_work = true;
                return;
            }
            if (!self.queue_dirty or budget == before) break;
        }
        self.activation_work = false;
    }

    fn activatePass(self: *Daemon, budget: *usize) void {
        // Each ready peer drains its own source FIFO up to active capacity.
        for (self.peers.items) |p| {
            if (p.state != .ready) continue;
            while (budget.* > 0 and p.state == .ready and
                p.active_fetches.items.len < max_active_fetches_per_peer)
            {
                const path = self.popQueuePath(p.node_id) orelse break;
                const inc = self.incoming.getPtr(path) orelse continue;
                if (inc.active or inc.completing) continue;
                inc.queue_node = none_u32;
                budget.* -= 1;
                _ = self.activateFetch(p, inc, path);
            }
            if (budget.* == 0) return;
        }
        // Orphaned source queues (announcing/source peer gone) may drain
        // onto any ready peer with capacity.
        while (budget.* > 0) {
            self.orphan_owners.clearRetainingCapacity();
            var it = self.source_queues.iterator();
            while (it.next()) |e| {
                const owner = e.key_ptr.*;
                if (self.readyPeer(owner) == null)
                    self.orphan_owners.append(self.alloc, owner) catch {};
            }
            if (self.orphan_owners.items.len == 0) return;
            var progressed = false;
            for (self.orphan_owners.items) |owner| {
                const q = self.source_queues.getPtr(owner) orelse continue;
                const head_idx = q.head;
                if (head_idx == none_u32) continue;
                const path = self.queue_nodes.items[head_idx].path;
                const inc = self.incoming.getPtr(path) orelse {
                    self.removeQueueNodeRaw(head_idx);
                    progressed = true;
                    break;
                };
                if (inc.active or inc.completing) {
                    self.removeQueueNodeRaw(head_idx);
                    inc.queue_node = none_u32;
                    progressed = true;
                    break;
                }
                const target = self.chooseSourceFor(inc, path) orelse continue;
                if (target.state != .ready or target.active_fetches.items.len >= max_active_fetches_per_peer) continue;
                self.removeQueueNodeRaw(head_idx);
                inc.queue_node = none_u32;
                budget.* -= 1;
                _ = self.activateFetch(target, inc, path);
                progressed = true;
                break;
            }
            if (!progressed) return;
        }
    }

    fn activateFetch(self: *Daemon, p: *Peer, inc: *Incoming, path: []const u8) bool {
        if (inc.active or inc.completing) return false;
        if (p.state != .ready or p.active_fetches.items.len >= max_active_fetches_per_peer) {
            self.armRetry(path, "source unavailable at activation");
            return false;
        }
        const owned = self.alloc.dupe(u8, path) catch {
            self.armRetry(path, "activate path allocation failed");
            return false;
        };
        const now = peer_mod.nowMs();
        const was_empty = p.active_fetches.items.len == 0;
        p.active_fetches.append(self.alloc, owned) catch {
            self.alloc.free(owned);
            self.armRetry(path, "activate active-list allocation failed");
            return false;
        };
        if (was_empty) p.last_rx_ms = now;
        if (inc.rdc) |*rs| rs.deinit(self.alloc);
        inc.rdc = null;
        inc.active = true;
        inc.outstanding = 0;
        inc.req_hi = 0;
        inc.markTried(p.node_id);
        inc.deadline_ms = now + fetch_timeout_ms;
        inc.progress_rx_bytes = p.rx_bytes_total;
        inc.retry_at_ms = 0;
        const use_rdc = self.rdc_enabled and !inc.rdc_disabled and
            inc.size != std.math.maxInt(u64) and inc.size >= self.rdc_min;
        self.inst.beginFetch(path, inc.*, use_rdc) catch {
            self.removeActivePath(p, path, inc);
            inc.active = false;
            inc.restarted = true;
            self.armRetry(path, "beginFetch failed");
            return false;
        };
        if (use_rdc) {
            inc.rdc = RdcFetch{ .plan_id = self.rdc_plan_seq, .restarted = inc.restarted };
            self.rdc_plan_seq +%= 1;
            log(.info, "rdc fetch {s} v=({x},{d}) size={d}: requesting manifest", .{ path, inc.ver.origin, inc.ver.seq, inc.size });
            self.noteFetchRequest(p, inc);
            if (p.state == .ready) self.pushTo(p, .{ .chunk_req = .{ .ver = inc.ver, .path = path } });
        } else {
            self.pumpPeer(p);
        }
        return p.state == .ready and inc.active;
    }

    fn removeActivePath(self: *Daemon, p: *Peer, path: []const u8, inc: *Incoming) void {
        var idx: usize = 0;
        while (idx < p.active_fetches.items.len) : (idx += 1) {
            if (std.mem.eql(u8, p.active_fetches.items[idx], path)) {
                const rm = p.active_fetches.orderedRemove(idx);
                self.alloc.free(rm);
                break;
            }
        }
        p.fetch_outstanding -|= inc.outstanding;
        inc.outstanding = 0;
        if (p.active_fetches.items.len == 0 or p.fetch_rr >= p.active_fetches.items.len) p.fetch_rr = 0;
        self.refreshPeerOwed(p, peer_mod.nowMs());
    }

    /// Remove the fetch from its peer's active list and release its byte
    /// budget.  Returns the peer so the caller can pump the next request.
    fn releaseActiveSlot(self: *Daemon, path: []const u8, inc: *Incoming, deinit_plan: bool) ?*Peer {
        var found: ?*Peer = null;
        for (self.peers.items) |q| {
            var idx: usize = 0;
            while (idx < q.active_fetches.items.len) : (idx += 1) {
                if (std.mem.eql(u8, q.active_fetches.items[idx], path)) {
                    const rm = q.active_fetches.orderedRemove(idx);
                    self.alloc.free(rm);
                    q.fetch_outstanding -|= inc.outstanding;
                    if (q.active_fetches.items.len == 0 or q.fetch_rr >= q.active_fetches.items.len) q.fetch_rr = 0;
                    found = q;
                    break;
                }
            }
            if (found != null) break;
        }
        inc.outstanding = 0;
        inc.active = false;
        if (deinit_plan) {
            if (inc.rdc) |*rs| rs.deinit(self.alloc);
            inc.rdc = null;
        }
        if (found) |q| self.refreshPeerOwed(q, peer_mod.nowMs());
        return found;
    }

    fn cancelActiveFetch(self: *Daemon, path: []const u8, inc: *Incoming) ?*Peer {
        if (!inc.active) {
            if (inc.rdc) |*rs| rs.deinit(self.alloc);
            inc.rdc = null;
            return null;
        }
        const q = self.releaseActiveSlot(path, inc, true);
        self.inst.abortFetch(path);
        return q;
    }

    fn peerFetchBudget(self: *const Daemon) u64 {
        return @max(@as(u64, installer.chunk_size), self.fetch_window);
    }

    fn fetchOwesAnswer(inc: *const Incoming) bool {
        if (!inc.active or inc.completing) return false;
        if (inc.outstanding > 0) return true;
        if (inc.rdc) |rs| if (!rs.manifest_done) return true;
        return false;
    }

    fn peerOwesAnswer(self: *Daemon, p: *const Peer) bool {
        for (p.active_fetches.items) |path| {
            const inc = self.incoming.getPtr(path) orelse continue;
            if (fetchOwesAnswer(inc)) return true;
        }
        return false;
    }

    fn refreshPeerOwed(self: *Daemon, p: *Peer, now: i64) void {
        if (p.state != .ready) {
            p.owed_since_ms = 0;
            return;
        }
        if (self.peerOwesAnswer(p)) {
            if (p.owed_since_ms == 0) p.owed_since_ms = now;
        } else {
            p.owed_since_ms = 0;
        }
    }

    fn moveWmHolds(self: *Daemon, from: []const u8, to: []const u8, ver: Version) void {
        for (self.peers.items) |q| {
            if (q.state != .ready) continue;
            const h = q.wm_holds.get(from) orelse continue;
            q.addWmHold(to, h.seq, ver) catch {
                log(.err, "cannot move watermark hold {s} -> {s}", .{ from, to });
                continue;
            };
            _ = q.removeWmHold(from);
        }
    }

    fn noteFetchRequest(self: *Daemon, p: *Peer, inc: *Incoming) void {
        inc.progress_rx_bytes = p.rx_bytes_total;
        self.refreshPeerOwed(p, peer_mod.nowMs());
    }

    fn noteFetchProgress(self: *Daemon, p: *Peer, inc: *Incoming) void {
        _ = self;
        const now = peer_mod.nowMs();
        inc.deadline_ms = now + fetch_timeout_ms;
        inc.progress_rx_bytes = p.rx_bytes_total;
    }

    fn noteFetchDelivered(self: *Daemon, p: *Peer, inc: *Incoming, len: usize) void {
        const n = @min(inc.outstanding, @as(u64, len));
        inc.outstanding -= n;
        p.fetch_outstanding -|= n;
        self.refreshPeerOwed(p, peer_mod.nowMs());
    }

    /// Round-robin chunk pump under the per-peer byte budget and fair
    /// per-fetch share.
    fn pumpPeer(self: *Daemon, p: *Peer) void {
        if (p.state != .ready) return;
        const budget = self.peerFetchBudget();
        var rounds: usize = 0;
        while (p.state == .ready and p.fetch_outstanding < budget and p.active_fetches.items.len > 0 and rounds < 4096) : (rounds += 1) {
            const active_n = p.active_fetches.items.len;
            const share = @max(@as(u64, installer.chunk_size), budget / @as(u64, @intCast(active_n)));
            var issued = false;
            var tries: usize = 0;
            while (tries < active_n and p.state == .ready and p.fetch_outstanding < budget) : (tries += 1) {
                if (p.active_fetches.items.len == 0) break;
                if (p.fetch_rr >= p.active_fetches.items.len) p.fetch_rr = 0;
                const idx = p.fetch_rr;
                const path = p.active_fetches.items[idx];
                p.fetch_rr = if (idx + 1 >= p.active_fetches.items.len) 0 else idx + 1;
                const inc = self.incoming.getPtr(path) orelse continue;
                if (!inc.active or inc.completing or inc.source() != p.node_id) continue;
                if (inc.outstanding >= share) continue;
                const cap = @min(budget - p.fetch_outstanding, share - inc.outstanding);
                if (cap == 0) continue;
                if (self.issueNextChunk(p, inc, path, cap) > 0) issued = true;
            }
            if (!issued) break;
        }
    }

    fn issueNextChunk(self: *Daemon, p: *Peer, inc: *Incoming, path: []const u8, cap: u64) u64 {
        if (cap == 0 or p.state != .ready) return 0;
        if (inc.rdc) |*rs| {
            if (!rs.manifest_done) return 0;
            while (rs.lit_plan.items.len > 0 and rs.lit_plan.items[0].next >= rs.lit_plan.items[0].end)
                _ = rs.lit_plan.orderedRemove(0);
            if (rs.lit_plan.items.len == 0) return 0;
            const range = &rs.lit_plan.items[0];
            const remain = range.end - range.next;
            const piece_u64 = @min(@min(@as(u64, installer.chunk_size), remain), cap);
            if (piece_u64 == 0) return 0;
            const piece: u32 = @intCast(piece_u64);
            const off = range.next;
            rs.lit_out.append(self.alloc, .{ .off = off, .len = piece }) catch return 0;
            range.next += piece;
            if (range.next == range.end) _ = rs.lit_plan.orderedRemove(0);
            rs.lit_out_bytes += piece;
            inc.outstanding += piece;
            p.fetch_outstanding += piece;
            self.noteFetchRequest(p, inc);
            self.pushTo(p, .{ .fetch_req = .{ .ver = inc.ver, .offset = off, .len = piece, .path = path } });
            return if (p.state == .ready) piece else 0;
        }
        if (inc.size != std.math.maxInt(u64) and inc.req_hi >= inc.size) return 0;
        const remain = if (inc.size == std.math.maxInt(u64)) std.math.maxInt(u64) else inc.size - inc.req_hi;
        const piece_u64 = @min(@min(@as(u64, installer.chunk_size), remain), cap);
        if (piece_u64 == 0) return 0;
        const piece: u32 = @intCast(piece_u64);
        const off = inc.req_hi;
        inc.req_hi += piece;
        inc.outstanding += piece;
        p.fetch_outstanding += piece;
        self.noteFetchRequest(p, inc);
        self.pushTo(p, .{ .fetch_req = .{ .ver = inc.ver, .offset = off, .len = piece, .path = path } });
        return if (p.state == .ready) piece else 0;
    }

    /// Requeue a failed fetch with source fallback first, then a growing
    /// capped delay.  Caller has already released any active slot and
    /// cleared the completing flag.
    fn requeueFailedFetch(self: *Daemon, path: []const u8, source_id: u64, why: []const u8) void {
        const inc = self.incoming.getPtr(path) orelse return;
        if (inc.completing or inc.active) return;
        self.detachFetch(path, inc);
        if (source_id != 0) inc.markTried(source_id);
        inc.restarted = true;
        inc.outstanding = 0;
        inc.deadline_ms = 0;
        inc.req_hi = 0;
        if (inc.rdc) |*rs| rs.deinit(self.alloc);
        inc.rdc = null;
        inc.retries +|= 1;
        log(.warn, "fetch {s} failed ({s}); requeueing (attempt {d})", .{ path, why, inc.retries });
        const key = self.storedKey(path);
        self.dispatchFetch(path, key);
        self.activateAll();
    }

    /// Fail one fetch: release its active slot, try another source, then
    /// requeue/retry that file on a growing capped delay.  Never triggers
    /// a full mesh RESYNC.
    fn failFetch(self: *Daemon, path: []const u8, source_id: u64, why: []const u8) void {
        const inc = self.incoming.getPtr(path) orelse return;
        if (inc.completing) return;
        if (inc.active) {
            if (self.cancelActiveFetch(path, inc)) |q| {
                if (q.state == .ready) self.pumpPeer(q);
            }
        } else if (self.inst.fetchInProgress(path)) {
            self.inst.abortFetch(path);
        }
        self.requeueFailedFetch(path, source_id, why);
    }

    /// Retry a completing fetch whose worker install failed.
    fn retryCompletingFetch(self: *Daemon, path: []const u8, ver: Version, source_id: u64, why: []const u8) void {
        const inc = self.incoming.getPtr(path) orelse return;
        if (!inc.ver.eql(ver) or !inc.completing) return;
        inc.completing = false;
        inc.active = false;
        inc.outstanding = 0;
        if (self.inst.fetchInProgress(path)) self.inst.abortFetch(path);
        self.requeueFailedFetch(path, source_id, why);
    }

    const nack_stale: u16 = 1;
    const nack_missing: u16 = 2;

    fn onFetchReq(self: *Daemon, p: *Peer, m: protocol.FetchReq) void {
        if (p.state != .ready) return;
        const rec = self.cs.lookup(m.path) orelse {
            log(.info, "fetch_req {s} v=({x},{d}) off={d} from {s}: NACK missing (no record)", .{
                m.path, m.ver.origin, m.ver.seq, m.offset, p.name(),
            });
            self.sendNack(p, m.path, m.ver, nack_missing);
            return;
        };
        if (rec.state != .live or rec.is_dir) {
            log(.info, "fetch_req {s} v=({x},{d}) off={d} from {s}: NACK missing (state)", .{
                m.path, m.ver.origin, m.ver.seq, m.offset, p.name(),
            });
            self.sendNack(p, m.path, m.ver, nack_missing);
            return;
        }
        if (!rec.ver.eql(m.ver)) {
            // Stale request: the requester will re-fetch from the fresh
            // ANNOUNCE we proactively emit.
            self.sendNack(p, m.path, m.ver, nack_stale);
            self.announceRecord(p, m.path, rec);
            return;
        }
        if (m.offset > rec.size) {
            self.sendNack(p, m.path, m.ver, nack_stale);
            return;
        }
        // Meta first: the unpaired-MOVE_TO fetch path on the receiver has
        // no ANNOUNCE yet; in the normal flow this is an idempotent no-op.
        // (Only before the FIRST chunk — per-chunk prefaces waste frames.)
        if (m.offset == 0) self.announceRecord(p, m.path, rec);

        // Serve exactly one requested chunk (receiver-driven pacing).
        const abs = self.inst.absPath(m.path) catch |err| {
            log(.warn, "fetch_req {s}: absPath failed: {s}", .{ m.path, @errorName(err) });
            self.sendNack(p, m.path, m.ver, nack_missing);
            return;
        };
        defer self.alloc.free(abs);
        const fd = posix.open(abs, .{ .ACCMODE = .RDONLY }, 0) catch {
            self.sendNack(p, m.path, m.ver, nack_missing);
            return;
        };
        defer posix.close(fd);
        var buf: [installer.chunk_size]u8 = undefined;
        // Clamp to the buffer: a hostile FETCH_REQ may ask past 1 MiB
        // (protocol allows up to max_frame) — never slice past buf.
        const want: usize = @intCast(@min(@as(u64, m.len), @min(rec.size - m.offset, buf.len)));
        var data: []const u8 = &.{};
        if (want > 0) {
            const n = posix.pread(fd, buf[0..want], @intCast(m.offset)) catch |err| {
                log(.warn, "fetch_req {s}: pread failed: {s}", .{ m.path, @errorName(err) });
                self.sendNack(p, m.path, m.ver, nack_missing);
                return;
            };
            data = buf[0..n];
        }
        log(.info, "fetch_req {s} v=({x},{d}) off={d} from {s}: serving {d} bytes", .{
            m.path, m.ver.origin, m.ver.seq, m.offset, p.name(), data.len,
        });
        self.pushTo(p, .{ .fetch_data = .{ .ver = m.ver, .offset = m.offset, .path = m.path, .data = data } });
    }

    fn announceRecord(self: *Daemon, p: *Peer, path: []const u8, rec: *const contentset.Record) void {
        self.pushTo(p, .{ .announce = .{
            .ver = rec.ver,
            .is_dir = false,
            .mode = rec.mode,
            .size = rec.size,
            .mtime_sec = rec.mtime_sec,
            .mtime_nsec = rec.mtime_nsec,
            .path = path,
            .sha256 = rec.sha256,
        } });
    }

    fn onFetchData(self: *Daemon, p: *Peer, m: protocol.FetchData) void {
        if (p.state != .ready) return;
        var restarted = false;
        if (self.incoming.get(m.path)) |inc| {
            if (!inc.ver.eql(m.ver)) return; // stale attempt
            if (inc.completing or !inc.active) return;
            if (inc.source() != p.node_id) return; // previous source
            if (inc.rdc != null) {
                self.onFetchDataRdc(p, m);
                return;
            }
            restarted = inc.restarted;
        } else if (!self.inst.fetchInProgress(m.path)) {
            // D36 window tail after fetch removal: trailing empty DATA.
            return;
        }
        self.inst.writeChunk(m.path, m.ver, m.offset, m.data) catch |err| {
            if (restarted and err == error.GapInFetch) {
                // Late frame from the previous attempt of this same version.
                if (self.incoming.getPtr(m.path)) |inc| self.noteFetchProgress(p, inc);
                return;
            }
            log(.warn, "writeChunk {s}: {s}", .{ m.path, @errorName(err) });
            self.failFetch(m.path, p.node_id, "writeChunk failed");
            return;
        };
        const inc = self.incoming.getPtr(m.path) orelse return;
        self.noteFetchDelivered(p, inc, m.data.len);
        if (!self.inst.fetchComplete(m.path)) {
            if (m.data.len == 0) {
                log(.warn, "fetch {s}: short file at offset {d}; retrying", .{ m.path, m.offset });
                self.failFetch(m.path, p.node_id, "short file");
                return;
            }
            self.noteFetchProgress(p, inc);
            self.pumpPeer(p);
            return;
        }

        const meta = inc.*;
        const source_id = p.node_id;
        var job = self.inst.beginComplete(m.path) catch |err| {
            log(.warn, "install {s} failed: {s}", .{ m.path, @errorName(err) });
            self.failFetch(m.path, source_id, if (err == error.HashMismatch) "hash mismatch" else @errorName(err));
            return;
        };
        const source_q = self.releaseActiveSlot(m.path, inc, false);
        self.activateAll();
        if (source_q) |q| {
            if (q.state == .ready) self.pumpPeer(q);
        }
        // Never land a losing install (T5 cascade, rig-proven 2026-08-26):
        // a local upsert that beat this fetch while it was transferring
        // would have the worker quarantine the WINNER's content and the
        // superseded-install revert then lose the file on disk entirely.
        // Discard the staging file instead: the tree is never touched.
        if (self.cs.lookup(m.path)) |rec| {
            switch (contentset.relate(m.ver, rec.ver)) {
                .same, .older, .conflict_stored_wins => {
                    log(.info, "install {s} v=({x},{d}) lost the race before landing; discarding", .{ m.path, m.ver.origin, m.ver.seq });
                    self.inst.discardComplete(&job);
                    self.alloc.free(job.path);
                    self.dropIncoming(m.path, m.ver);
                    self.releaseWmHolds(m.path, rec.ver);
                    return;
                },
                .newer, .conflict_incoming_wins => {},
            }
        }
        self.ensureInstallParent(m.path) catch |err| {
            log(.warn, "install {s}: cannot create parent: {s}", .{ m.path, @errorName(err) });
            self.inst.discardComplete(&job);
            self.alloc.free(job.path);
            self.failFetch(m.path, source_id, "install parent failed");
            return;
        };
        // Identity echo marker BEFORE the worker's rename: the resulting
        // kernel events (MOVE_TO + ATTRIB) must find it (rule 6), and the
        // fileid/gen swallow never re-hashes a big install on this loop.
        self.jr.noteEchoFile(m.path, job.sha256, job.size, job.fileid, job.gen) catch {};
        // Resolve the install's own nameless self events from the first
        // moment they can arrive (they may beat the completion result).
        self.cs.learnId(self.tree_fsid, job.fileid, job.gen, m.path) catch {};
        job.ack_peer = source_id;
        if (self.incoming.getPtr(m.path)) |e| e.completing = true;
        _ = self.comp.submit(.{ .complete = job });
        log(.info, "install queued {s} v=({x},{d}) size={d}", .{ m.path, m.ver.origin, m.ver.seq, meta.size });
    }

    /// FETCH_DATA for an RDC fetch = one outstanding literal piece.
    /// Ordered conn + request order == arrival order, so an arrival must
    /// match the head of the outstanding FIFO.
    fn onFetchDataRdc(self: *Daemon, p: *Peer, m: protocol.FetchData) void {
        const inc = self.incoming.getPtr(m.path) orelse return;
        if (!inc.ver.eql(m.ver)) return;
        if (!inc.active or inc.completing) return;
        if (inc.source() != p.node_id) return;
        const rs = &(inc.rdc orelse return);
        if (rs.lit_out.items.len == 0) {
            if (rs.restarted) {
                self.noteFetchProgress(p, inc);
                return;
            }
            log(.warn, "rdc fetch {s}: unsolicited literal at off={d}; retrying", .{ m.path, m.offset });
            self.failFetch(m.path, p.node_id, "rdc unsolicited literal");
            return;
        }
        const head = rs.lit_out.items[0];
        if (m.offset != head.off or m.data.len > head.len) {
            if (rs.restarted) {
                self.noteFetchProgress(p, inc);
                return;
            }
            log(.warn, "rdc fetch {s}: literal desync (got off={d} len={d}, want off={d} len<={d}); retrying", .{
                m.path, m.offset, m.data.len, head.off, head.len,
            });
            self.failFetch(m.path, p.node_id, "rdc literal desync");
            return;
        }
        if (m.data.len == 0) {
            if (rs.restarted) {
                self.noteFetchProgress(p, inc);
                return;
            }
            log(.warn, "rdc fetch {s}: empty literal (shrank at sender?); retrying", .{m.path});
            self.failFetch(m.path, p.node_id, "rdc empty literal");
            return;
        }
        self.inst.writeChunkRdc(m.path, m.ver, m.offset, m.data) catch |err| {
            log(.warn, "rdc writeChunk {s}: {s}", .{ m.path, @errorName(err) });
            self.failFetch(m.path, p.node_id, "rdc writeChunk failed");
            return;
        };
        self.noteFetchDelivered(p, inc, m.data.len);
        self.rdc_lit_bytes += m.data.len;
        rs.lit_out_bytes -|= m.data.len;
        if (m.data.len == head.len)
            _ = rs.lit_out.orderedRemove(0)
        else
            rs.lit_out.items[0] = .{ .off = head.off + m.data.len, .len = head.len - @as(u32, @intCast(m.data.len)) };
        self.noteFetchProgress(p, inc);
        self.driveRdc(p, m.path);
        if (p.state == .ready) self.pumpPeer(p);
        if (p.state == .ready) self.refreshPeerOwed(p, peer_mod.nowMs());
    }

    // ---- D37: RDC chunk-manifest fetch path ----
    //
    // Index maintenance hooks.  All failures are performance-only
    // (transfers degrade toward literal pulls); MapFull latches read-only.

    /// Insert/replace path's chunk entries (local hash job announce or
    /// RDC install completion).  Delete-before-insert inside addPath
    /// keeps same-path replaces bounded.
    fn rdcIndexAdd(self: *Daemon, path: []const u8, chunks: []const rdc.ChunkEnt) void {
        if (!self.rdc_enabled or self.rdc_index_ro or chunks.len == 0) return;
        const ix = &(self.rdc_index orelse return);
        ix.addPath(path, chunks) catch |e| {
            if (e == error.MapFull) {
                self.rdc_index_ro = true;
                log(.err, "rdc index full (4 GiB map): inserts disabled, reads continue — recovery: stop brfsd, remove state_dir/rdcdb, restart", .{});
            } else {
                log(.warn, "rdc index add {s}: {s}", .{ path, @errorName(e) });
            }
        };
    }

    fn rdcRenamePath(self: *Daemon, from: []const u8, to: []const u8) void {
        if (!self.rdc_enabled) return;
        const ix = &(self.rdc_index orelse return);
        ix.renamePath(self.alloc, from, to) catch |e|
            log(.warn, "rdc index rename {s} -> {s}: {s}", .{ from, to, @errorName(e) });
    }

    fn rdcRenamePrefix(self: *Daemon, from: []const u8, to: []const u8) void {
        if (!self.rdc_enabled) return;
        const ix = &(self.rdc_index orelse return);
        ix.renamePrefix(self.alloc, from, to) catch |e|
            log(.warn, "rdc index rename {s}/ -> {s}/: {s}", .{ from, to, @errorName(e) });
    }

    // ---- D37: RDC chunk-manifest fetch path ----
    //
    // Big-file transfer: the sender streams a CHUNK manifest (ordered
    // content-defined entries); the receiver resolves each chunk against
    // its local content-addressed index (verified copies on the
    // completion worker) and pulls what it lacks as literal ranges via
    // the ordinary FETCH_REQ/FETCH_DATA pipelined window.  Fallback at
    // every level is today's whole-file pull: no index (all literals),
    // CHUNK_REQ refused (downgrade), stale seeds (per-chunk verify
    // fails -> literal), anything at all (final whole-file hash).

    /// Sender side: a peer wants the manifest for an announced version.
    fn onChunkReq(self: *Daemon, p: *Peer, m: protocol.PathVer) void {
        if (p.state != .ready) return;
        const rec = self.cs.lookup(m.path) orelse {
            self.sendNack(p, m.path, m.ver, nack_missing);
            return;
        };
        if (rec.state != .live or rec.is_dir) {
            self.sendNack(p, m.path, m.ver, nack_missing);
            return;
        }
        if (!rec.ver.eql(m.ver)) {
            // Same convention as onFetchReq: answer with the fresh record.
            self.sendNack(p, m.path, m.ver, nack_stale);
            self.announceRecord(p, m.path, rec);
            return;
        }
        if (!self.rdc_enabled or rec.size < self.rdc_min) {
            self.sendNack(p, m.path, m.ver, nack_no_rdc);
            return;
        }

        // Cached manifest?  Identity + content guard: serve only when the
        // stored record still describes the cached cut exactly.
        const key = ManifestKey{ .fileid = rec.id.fileid, .gen = rec.id.gen };
        if (rec.id.fileid != 0) {
            if (self.manifest_cache.get(key)) |cached| {
                if (cached.size == rec.size and std.mem.eql(u8, &cached.sha256, &rec.sha256)) {
                    if (!self.streamManifest(p, m.path, rec, cached.raw))
                        self.sendNack(p, m.path, m.ver, nack_no_rdc);
                    return;
                }
                self.evictManifest(key);
            }
        }

        // One chunk pass per content version in flight; later requesters
        // wait by node_id (a disconnect simply never gets its stream).
        if (self.manifest_inflight.getPtr(m.path)) |pending| {
            // A repeated request must not queue a second stream.
            var have = false;
            for (pending.waiters.items) |*w| {
                if (w.node_id == p.node_id) {
                    w.last_ms = peer_mod.nowMs();
                    have = true;
                    break;
                }
            }
            if (!have) {
                pending.waiters.append(self.alloc, .{ .node_id = p.node_id, .last_ms = peer_mod.nowMs() }) catch {
                    self.sendNack(p, m.path, m.ver, nack_no_rdc);
                };
            }
            return;
        }
        self.addInflight(m.path, m.ver, rec.size, p.node_id) catch {
            self.sendNack(p, m.path, m.ver, nack_no_rdc);
            return;
        };

        const abs = self.inst.absPath(m.path) catch |err| {
            log(.warn, "chunk_req {s}: absPath failed: {s}", .{ m.path, @errorName(err) });
            self.sendNack(p, m.path, m.ver, nack_no_rdc);
            self.freeInflight(m.path);
            return;
        };
        const job_path = self.alloc.dupe(u8, m.path) catch {
            self.alloc.free(abs);
            self.sendNack(p, m.path, m.ver, nack_no_rdc);
            self.freeInflight(m.path);
            return;
        };
        log(.info, "chunk_req {s} v=({x},{d}): computing manifest (worker)", .{ m.path, m.ver.origin, m.ver.seq });
        if (!self.comp.submit(.{ .manifest = .{ .path = job_path, .abs = abs, .ver = m.ver } })) {
            // submit failed: tell waiters to use a whole-file pull.
            if (self.manifest_inflight.get(m.path)) |pending| {
                for (pending.waiters.items) |w| {
                    const q = self.readyPeer(w.node_id) orelse continue;
                    self.sendNack(q, m.path, m.ver, nack_no_rdc);
                }
            }
            self.freeInflight(m.path);
        }
    }

    fn addInflight(self: *Daemon, path: []const u8, ver: Version, size: u64, waiter: u64) !void {
        const key = try self.alloc.dupe(u8, path);
        errdefer self.alloc.free(key);
        var pending = PendingManifest{ .ver = ver, .size = size };
        errdefer pending.deinit(self.alloc);
        try pending.waiters.append(self.alloc, .{ .node_id = waiter, .last_ms = peer_mod.nowMs() });
        try self.manifest_inflight.put(key, pending);
    }

    fn freeInflight(self: *Daemon, path: []const u8) void {
        if (self.manifest_inflight.fetchRemove(path)) |kv0| {
            var kv = kv0;
            kv.value.deinit(self.alloc);
            self.alloc.free(kv.key);
        }
    }

    /// Worker -> core: a manifest is cut.  Validate against the CURRENT
    /// record, cache, then stream to every waiting ready peer.
    fn onManifestReady(self: *Daemon, res: *ManifestResult) void {
        const path = res.job.path;
        const abs = res.job.abs;
        defer self.alloc.free(path);
        defer self.alloc.free(abs);
        defer if (res.chunks.len > 0) self.alloc.free(res.chunks);

        const kv = self.manifest_inflight.fetchRemove(path) orelse return;
        defer {
            var v = kv.value;
            v.deinit(self.alloc);
            self.alloc.free(kv.key);
        }
        const waiters = kv.value.waiters.items;

        if (res.err) |err| {
            log(.warn, "manifest {s}: chunk pass failed: {s}", .{ path, @errorName(err) });
            // Tell waiters to downgrade to a whole-file pull instead of
            // leaving them to time out.
            for (waiters) |w| {
                const q = self.readyPeer(w.node_id) orelse continue;
                self.sendNack(q, path, res.job.ver, nack_no_rdc);
            }
            return;
        }
        if (!self.csGate()) {
            for (waiters) |w| {
                const q = self.readyPeer(w.node_id) orelse continue;
                self.sendNack(q, path, res.job.ver, nack_no_rdc);
            }
            return;
        }
        const rec = self.cs.lookup(path) orelse {
            for (waiters) |w| {
                const q = self.readyPeer(w.node_id) orelse continue;
                self.sendNack(q, path, res.job.ver, nack_stale);
            }
            return;
        };
        const fresh = res.fileid != 0 and rec.state == .live and !rec.is_dir and
            rec.ver.eql(res.job.ver) and
            rec.size == res.size and std.mem.eql(u8, &rec.sha256, &res.sha256);
        if (!fresh) {
            log(.info, "manifest {s}: record moved during chunking; waiters get stale-nack", .{path});
            for (waiters) |w| {
                const q = self.readyPeer(w.node_id) orelse continue;
                self.sendNack(q, path, res.job.ver, nack_stale);
                if (rec.state == .live and !rec.is_dir)
                    self.announceRecord(q, path, rec);
            }
            return;
        }

        // Cache by vnode identity for fan-out and reconnects.
        var raw: std.ArrayList(u8) = .empty;
        defer raw.deinit(self.alloc);
        var raw_ok = true;
        for (res.chunks) |ch| {
            var hdr: [4]u8 = undefined;
            std.mem.writeInt(u32, &hdr, ch.len, .big);
            raw.appendSlice(self.alloc, &hdr) catch {
                raw_ok = false;
                break;
            };
            raw.appendSlice(self.alloc, &ch.hash) catch {
                raw_ok = false;
                break;
            };
        }
        if (!raw_ok or raw.items.len == 0) {
            log(.err, "manifest {s}: cannot build cache payload", .{path});
            for (waiters) |w| {
                const q = self.readyPeer(w.node_id) orelse continue;
                self.sendNack(q, path, res.job.ver, nack_no_rdc);
            }
            return;
        }
        const key = ManifestKey{ .fileid = res.fileid, .gen = res.gen };
        self.cacheManifest(key, .{ .size = res.size, .sha256 = res.sha256, .raw = raw.items }) catch {
            // Cache is advisory: serve the fresh cut even without it.
            for (waiters) |w| {
                const q = self.readyPeer(w.node_id) orelse continue;
                if (!self.streamManifestRaw(q, path, rec, res.chunks))
                    self.sendNack(q, path, res.job.ver, nack_no_rdc);
            }
            return;
        };
        for (waiters) |w| {
            const q = self.readyPeer(w.node_id) orelse continue;
            if (!self.streamManifest(q, path, rec, self.manifest_cache.get(key).?.raw))
                self.sendNack(q, path, res.job.ver, nack_no_rdc);
        }
    }

    fn readyPeer(self: *Daemon, id: u64) ?*Peer {
        for (self.peers.items) |q| {
            if (q.state == .ready and q.node_id == id) return q;
        }
        return null;
    }

    fn cacheManifest(self: *Daemon, key: ManifestKey, val: CachedManifest) !void {
        const owned = try self.alloc.dupe(u8, val.raw);
        errdefer self.alloc.free(owned);
        if (self.manifest_cache.fetchRemove(key)) |old| self.alloc.free(old.value.raw);
        try self.manifest_cache.put(key, .{ .size = val.size, .sha256 = val.sha256, .raw = owned });
        self.manifest_cache_order.append(self.alloc, key) catch {};
        while (self.manifest_cache_order.items.len > manifest_cache_max) {
            const victim = self.manifest_cache_order.orderedRemove(0);
            if (self.manifest_cache.fetchRemove(victim)) |old| self.alloc.free(old.value.raw);
        }
    }

    fn evictManifest(self: *Daemon, key: ManifestKey) void {
        if (self.manifest_cache.fetchRemove(key)) |old| self.alloc.free(old.value.raw);
    }

    /// Stream a cached (packed) manifest at a waiting peer.
    fn streamManifest(self: *Daemon, p: *Peer, path: []const u8, rec: *const contentset.Record, raw: []const u8) bool {
        if (raw.len == 0) return false;
        var cursor: u64 = 0;
        var off: usize = 0;
        // Frame payload cap rounded down to a whole entry count.
        const frame_cap = manifest_frame_bytes / protocol.manifest_entry_len * protocol.manifest_entry_len;
        while (off < raw.len) {
            const n = @min(frame_cap, raw.len - off);
            const slice = raw[off .. off + n];
            self.pushTo(p, .{ .manifest = .{
                .ver = rec.ver,
                .path = path,
                .total_size = rec.size,
                .start_off = cursor,
                .entries_raw = slice,
            } });
            if (p.state != .ready) return false;
            var eit = protocol.manifestEntries(slice);
            while (eit.next()) |e| cursor += e.len;
            off += n;
        }
        self.rdc_manifests_served += 1;
        return true;
    }

    /// Streaming variant straight from a fresh worker cut (cache miss on
    /// capacity): pack and send without retaining.
    fn streamManifestRaw(self: *Daemon, p: *Peer, path: []const u8, rec: *const contentset.Record, chunks: []rdc.ChunkEnt) bool {
        if (chunks.len == 0) return false;
        const entries_per_frame = manifest_frame_bytes / protocol.manifest_entry_len;
        var idx: usize = 0;
        var cursor: u64 = 0;
        while (idx < chunks.len) {
            const n = @min(entries_per_frame, chunks.len - idx);
            var raw: std.ArrayList(u8) = .empty;
            defer raw.deinit(self.alloc);
            for (chunks[idx .. idx + n]) |ch| {
                var hdr: [4]u8 = undefined;
                std.mem.writeInt(u32, &hdr, ch.len, .big);
                raw.appendSlice(self.alloc, &hdr) catch return false;
                raw.appendSlice(self.alloc, &ch.hash) catch return false;
            }
            self.pushTo(p, .{ .manifest = .{
                .ver = rec.ver,
                .path = path,
                .total_size = rec.size,
                .start_off = cursor,
                .entries_raw = raw.items,
            } });
            if (p.state != .ready) return false;
            for (chunks[idx .. idx + n]) |ch| cursor += ch.len;
            idx += n;
        }
        self.rdc_manifests_served += 1;
        return true;
    }

    /// Validate a MANIFEST frame's entries even when the frame is an ignored
    /// duplicate or a late frame from a restarted fetch.
    fn manifestEntriesFit(start_off: u64, raw: []const u8, total: u64) bool {
        if (start_off > total) return false;
        var sum: u64 = 0;
        var eit = protocol.manifestEntries(raw);
        while (eit.next()) |e| {
            if (e.len == 0 or e.len > rdc.max_chunk) return false;
            sum +|= e.len;
            if (sum > total - start_off) return false;
        }
        return true;
    }

    /// Receiver side: one frame of the manifest stream for an in-flight
    /// RDC fetch.  Frames below the cursor are duplicates and frames above
    /// it are late frames from the previous stream only when the fetch
    /// restarted; everything malformed still drops the connection.
    fn onManifest(self: *Daemon, p: *Peer, m: protocol.Manifest) void {
        if (p.state != .ready) return;
        const inc = self.incoming.getPtr(m.path) orelse return;
        if (!inc.ver.eql(m.ver)) return; // superseded
        if (!inc.active or inc.completing) return;
        const rs = &(inc.rdc orelse return); // plain fetch: unexpected
        if (m.total_size != inc.size) {
            log(.warn, "manifest {s}: total_size {d} != announced {d}; dropping connection", .{ m.path, m.total_size, inc.size });
            self.dropPeer(p, peer_mod.nowMs(), "manifest stream desync");
            return;
        }
        if (!manifestEntriesFit(m.start_off, m.entries_raw, inc.size)) {
            log(.warn, "manifest {s}: malformed entries (start_off={d}, total={d}); dropping connection", .{ m.path, m.start_off, inc.size });
            self.dropPeer(p, peer_mod.nowMs(), "manifest stream desync");
            return;
        }
        if (inc.source() != p.node_id) return; // previous source stream
        if (m.start_off < rs.manifest_cursor) {
            // Duplicate frame for an already-applied range.
            self.noteFetchProgress(p, inc);
            return;
        }
        if (m.start_off > rs.manifest_cursor) {
            if (rs.restarted) {
                // Late frame from the previous stream; the new stream
                // starts at offset 0 and follows.
                self.noteFetchProgress(p, inc);
                return;
            }
            self.dropPeer(p, peer_mod.nowMs(), "manifest stream desync");
            return;
        }
        var eit = protocol.manifestEntries(m.entries_raw);
        while (eit.next()) |e| {
            rs.segs.append(self.alloc, .{
                .off = rs.manifest_cursor,
                .len = e.len,
                .hash = e.hash,
            }) catch return;
            rs.manifest_cursor += e.len;
        }
        self.noteFetchProgress(p, inc);
        // An empty keepalive frame never finishes a nonempty file.
        if (inc.size > 0 and rs.manifest_cursor == inc.size) rs.manifest_done = true;
        self.driveRdc(p, m.path);
        if (p.state == .ready) self.pumpPeer(p);
        if (p.state == .ready) self.refreshPeerOwed(p, peer_mod.nowMs());
    }

    /// Classify newly arrived segs (local-seed copy vs literal), launch
    /// copies onto the worker, and slice literal ranges into the fetch
    /// window.  Called on manifest frames, copy results, and source
    /// changes.
    fn driveRdc(self: *Daemon, p: *Peer, path: []const u8) void {
        const inc = self.incoming.getPtr(path) orelse return;
        const rs = &(inc.rdc orelse return);

        // Classify: unresolved segs become copy_wait (seed found, copy
        // job to the worker) or literal ranges (merged into lit_plan).
        var job_ents: [max_copy_ents]CopyEnt = undefined;
        var job_n: usize = 0;
        var i: usize = 0;
        while (i < rs.segs.items.len) : (i += 1) {
            const seg = &rs.segs.items[i];
            if (seg.state != .unresolved) continue;

            // Answer from local seeds?
            var ce = CopyEnt{ .seg_idx = @intCast(i), .dst_off = seg.off, .len = seg.len, .hash = seg.hash };
            if (self.rdc_index) |*ix| {
                var cands: [max_copy_srcs]rdc.Cand = undefined;
                const nc = ix.lookup(&seg.hash, &cands) catch 0;
                for (cands[0..nc]) |cand| {
                    if (cand.len != seg.len) continue;
                    if (ce.n_srcs >= max_copy_srcs) break;
                    const owned = self.alloc.dupe(u8, cand.path) catch break;
                    ce.srcs[ce.n_srcs] = .{ .path = owned, .off = cand.off };
                    ce.n_srcs += 1;
                }
            }
            if (ce.n_srcs > 0) {
                job_ents[job_n] = ce;
                job_n += 1;
                seg.state = .copy_wait;
                if (job_n == max_copy_ents) {
                    self.submitCopyJob(path, inc.ver, rs.plan_id, job_ents[0..job_n]);
                    job_n = 0;
                }
                continue;
            }
            // No seed: literal range (coalesces into the open tail run).
            // Completion is tracked by lit_plan/lit_out, so the seg is
            // handed off here (re-watch: a failed copy re-adds a range).
            self.rdcLitPlanAdd(rs, seg.off, seg.len);
            seg.state = .done;
        }
        if (job_n > 0) self.submitCopyJob(path, inc.ver, rs.plan_id, job_ents[0..job_n]);

        // Literal chunk requests are issued by the per-peer pump.
        self.maybeCompleteRdc(p, path);
    }

    fn rdcLitPlanAdd(self: *Daemon, rs: *RdcFetch, off: u64, len: u32) void {
        if (rs.lit_plan.items.len > 0) {
            const last = &rs.lit_plan.items[rs.lit_plan.items.len - 1];
            if (last.end == off) {
                last.end += len;
                return;
            }
        }
        rs.lit_plan.append(self.alloc, .{ .off = off, .end = off + len, .next = off }) catch {};
    }

    fn submitCopyJob(self: *Daemon, path: []const u8, ver: Version, plan_id: u64, ents: []CopyEnt) void {
        var job = CopyJob{
            .path = self.alloc.dupe(u8, path) catch {
                for (ents) |e| for (e.srcs[0..e.n_srcs]) |s| self.alloc.free(s.path);
                return;
            },
            .ver = ver,
            .plan_id = plan_id,
            .n_ents = @intCast(ents.len),
            .ents = undefined,
        };
        @memcpy(job.ents[0..ents.len], ents);
        if (!self.comp.submit(.{ .copy = job })) {
            // submit() freed the job (OOM): these segs resolve as
            // literals instead — delta opportunity lost, never bytes.
            if (self.incoming.getPtr(path)) |inc| {
                if (inc.rdc) |*rs| {
                    for (ents) |e| {
                        const seg = &rs.segs.items[e.seg_idx];
                        self.rdcLitPlanAdd(rs, seg.off, seg.len);
                        seg.state = .done;
                    }
                }
            }
        }
    }

    /// All segs resolved + all literals landed?
    fn maybeCompleteRdc(self: *Daemon, p: *Peer, path: []const u8) void {
        const inc = self.incoming.getPtr(path) orelse return;
        const rs = &(inc.rdc orelse return);
        if (!rs.manifest_done) return;
        if (rs.lit_plan.items.len != 0 or rs.lit_out.items.len != 0) return;
        for (rs.segs.items) |seg| {
            if (seg.state == .unresolved or seg.state == .copy_wait) return;
        }
        // Every byte has landed (literal regions disjoint from verified
        // copies by construction).
        self.landFetch(p, path);
    }

    /// Shared fetch-completion tail (the old onFetchData body after
    /// staging): beginComplete + LWW race guard + echo marker + submit.
    fn landFetch(self: *Daemon, p: *Peer, path: []const u8) void {
        const meta = self.incoming.get(path) orelse {
            self.inst.abortFetch(path);
            return;
        };
        if (!meta.active) return;
        const source_id = p.node_id;
        var job = self.inst.beginComplete(path) catch |err| {
            log(.warn, "install {s} failed: {s}", .{ path, @errorName(err) });
            self.failFetch(path, source_id, if (err == error.HashMismatch) "hash mismatch" else @errorName(err));
            return;
        };
        if (self.incoming.getPtr(path)) |incp| {
            if (self.releaseActiveSlot(path, incp, false)) |q| {
                self.activateAll();
                if (q.state == .ready) self.pumpPeer(q);
            }
        }
        // Never land a losing install (T5 cascade, rig-proven 2026-08-26):
        // a local upsert that beat this fetch while it was transferring
        // would have the worker quarantine the WINNER's content and the
        // superseded-install revert then lose the file on disk entirely.
        // Discard the staging file instead: the tree is never touched.
        if (self.cs.lookup(path)) |rec| {
            switch (contentset.relate(meta.ver, rec.ver)) {
                .same, .older, .conflict_stored_wins => {
                    log(.info, "install {s} v=({x},{d}) lost the race before landing; discarding", .{ path, meta.ver.origin, meta.ver.seq });
                    self.inst.discardComplete(&job);
                    self.alloc.free(job.path);
                    self.dropIncoming(path, meta.ver);
                    self.releaseWmHolds(path, rec.ver);
                    return;
                },
                .newer, .conflict_incoming_wins => {},
            }
        }
        self.ensureInstallParent(path) catch |err| {
            log(.warn, "install {s}: cannot create parent: {s}", .{ path, @errorName(err) });
            self.inst.discardComplete(&job);
            self.alloc.free(job.path);
            self.failFetch(path, source_id, "install parent failed");
            return;
        };
        // Identity echo marker BEFORE the worker's rename: the resulting
        // kernel events (MOVE_TO + ATTRIB) must find it (rule 6), and the
        // fileid/gen swallow never re-hashes a big install on this loop.
        self.jr.noteEchoFile(path, job.sha256, job.size, job.fileid, job.gen) catch {};
        // Resolve the install's own nameless self events from the first
        // moment they can arrive (they may beat the completion result).
        self.cs.learnId(self.tree_fsid, job.fileid, job.gen, path) catch {};
        job.ack_peer = source_id;
        if (self.incoming.getPtr(path)) |e| e.completing = true;
        _ = self.comp.submit(.{ .complete = job });
        log(.info, "install queued {s} v=({x},{d}) size={d}", .{ path, meta.ver.origin, meta.ver.seq, meta.size });
    }

    /// Abort an in-flight fetch and drop its incoming entry (superseded or
    /// deleted).  Fetch failures use failFetch instead so the file retries.
    fn abortIncoming(self: *Daemon, path: []const u8) void {
        var old_peer: ?*Peer = null;
        if (self.incoming.getPtr(path)) |inc| {
            if (inc.active) {
                old_peer = self.cancelActiveFetch(path, inc);
            } else if (inc.rdc) |*rs| {
                rs.deinit(self.alloc);
                inc.rdc = null;
            }
        }
        self.inst.abortFetch(path);
        if (self.incoming.fetchRemove(path)) |kv| self.freeIncoming(kv);
        if (old_peer) |q| {
            self.activateAll();
            if (q.state == .ready) self.pumpPeer(q);
        }
    }

    /// Cancel a queued or active fetch superseded by an applied record.
    fn supersedeFetch(self: *Daemon, path: []const u8, ver: Version) void {
        if (self.incoming.get(path)) |inc| {
            if (inc.completing) return;
            switch (contentset.relate(ver, inc.ver)) {
                .same, .newer, .conflict_incoming_wins => self.abortIncoming(path),
                .older, .conflict_stored_wins => {},
            }
        }
    }

    /// Worker -> core: chunk-copy batch finished.  Verified chunks book
    /// their bytes; failures fall back to literal requests.  Worker
    /// results carry no peer, so literal re-drives use any ready peer:
    /// the manifest is content-derived — every converged v4 peer streams
    /// the identical plan for the same version (onFetchReq revalidates
    /// the record/version regardless).
    fn onCopyResult(self: *Daemon, res: *CopyResult) void {
        defer freeCopyJob(self.alloc, &res.job);
        const inc = self.incoming.getPtr(res.job.path) orelse return;
        if (!inc.ver.eql(res.job.ver)) return;
        if (!inc.active) return;
        const rs = &(inc.rdc orelse return);
        if (res.job.plan_id != rs.plan_id) return; // pre-restart batch: stale
        for (res.job.ents[0..res.job.n_ents], 0..) |e, ei| {
            const seg = &rs.segs.items[e.seg_idx];
            const ok = (res.ok_mask >> @intCast(ei)) & 1 == 1;
            if (ok) {
                seg.state = .done;
                self.inst.noteRdcCopied(res.job.path, e.len);
                rs.copied_bytes += e.len;
                self.rdc_copy_bytes += e.len;
            } else {
                // Stale seed or vanished source: literal fallback.
                self.rdcLitPlanAdd(rs, seg.off, seg.len);
                seg.state = .done;
            }
        }
        if (self.readyPeer(inc.source())) |q| {
            self.noteFetchProgress(q, inc);
        } else {
            inc.deadline_ms = peer_mod.nowMs() + fetch_timeout_ms;
        }
        self.driveRdcFor(res.job.path);
    }

    /// Continue an RDC fetch after worker copy results: classify and pump
    /// its current source peer.
    fn driveRdcFor(self: *Daemon, path: []const u8) void {
        const inc = self.incoming.getPtr(path) orelse return;
        const source_id = inc.source();
        const q = self.readyPeer(source_id) orelse {
            self.failFetch(path, source_id, "source gone");
            return;
        };
        self.refreshPeerOwed(q, peer_mod.nowMs());
        self.driveRdc(q, path);
        if (q.state == .ready) self.pumpPeer(q);
        if (q.state == .ready) self.refreshPeerOwed(q, peer_mod.nowMs());
    }

    const nack_no_rdc: u16 = 3;

    /// Create the install parent on the core before submitting.  The worker
    /// only renames into an existing directory.
    fn ensureInstallParent(self: *Daemon, path: []const u8) !void {
        const dir = std.fs.path.dirname(path) orelse return;
        if (dir.len == 0) return;
        const abs = try self.inst.absPath(dir);
        defer self.alloc.free(abs);
        try std.fs.cwd().makePath(abs);
    }

    /// Completion worker -> core: an install finished (or failed).
    fn onInstalled(self: *Daemon, res: *installer.CompleteResult) void {
        const path = res.job.path;
        defer self.alloc.free(path);
        defer if (res.job.quarantined) |q| self.alloc.free(q);
        // Indexed on success (arm clears the slice); dropped otherwise.
        defer if (res.job.rdc_chunks.len > 0) self.alloc.free(res.job.rdc_chunks);

        // fs gone mid-install: drop the result; the wire side recovers on
        // the post-restart resync.
        if (!self.csGate()) return;

        if (res.err) |err| {
            log(.warn, "install {s} failed: {s}", .{ path, @errorName(err) });
            self.cs.dropId(self.tree_fsid, res.job.fileid);
            self.jr.clearEcho(path);
            // Restore only onto a live record; deleted paths keep the
            // quarantined copy in conflicts.
            if (self.cs.lookup(path)) |rec| {
                if (rec.state == .live) self.restoreQuarantined(path, res.job.quarantined);
                switch (contentset.relate(res.job.ver, rec.ver)) {
                    .same, .older, .conflict_stored_wins => {
                        self.dropIncoming(path, res.job.ver);
                        self.releaseWmHolds(path, rec.ver);
                        return;
                    },
                    .newer, .conflict_incoming_wins => {},
                }
            }
            self.retryCompletingFetch(path, res.job.ver, res.job.ack_peer, @errorName(err));
            return;
        }

        // A newer tombstone/record may have landed while the worker was
        // fsyncing: the set is the authority — undo the on-disk install.
        if (self.cs.lookup(path)) |rec| {
            switch (contentset.relate(res.job.ver, rec.ver)) {
                .same => {
                    // Idempotent duplicate; already recorded.
                    self.jr.clearEcho(path);
                    self.dropIncoming(path, res.job.ver);
                    self.releaseWmHolds(path, rec.ver);
                    return;
                },
                .older, .conflict_stored_wins => {
                    log(.info, "install {s} v=({x},{d}) superseded mid-flight; reverting", .{
                        path, res.job.ver.origin, res.job.ver.seq,
                    });
                    // NO clearEcho / NO marker replacement: the install's
                    // identity marker (set pre-submit) covers our revert
                    // too — the MOVE_TO + ATTRIB of the landing AND the
                    // DELETE of the revert all carry the loser's fileid
                    // (a delete-swallow closes the marker).  Keep the
                    // id-index mapping so the late nameless ATTRIB still
                    // resolves to the path and finds the marker.
                    self.inst.tombstone(path, false) catch {};
                    // Restore the divergent copy only when the winning
                    // record is live; a deleted path keeps it in conflicts.
                    if (rec.state == .live) self.restoreQuarantined(path, res.job.quarantined);
                    self.dropIncoming(path, res.job.ver);
                    self.releaseWmHolds(path, rec.ver);
                    return;
                },
                .newer, .conflict_incoming_wins => {},
            }
        }

        self.upsertFromWire(path, res.job.ver, false, res.job.mode, res.job.size, res.job.mtime_sec, res.job.mtime_nsec, res.job.sha256);
        // D37: an RDC install's staged bytes were chunk-cut during the
        // worker hash — seed the cross-file index from them.
        if (res.job.rdc_chunks.len > 0) {
            self.rdcIndexAdd(path, res.job.rdc_chunks);
            self.alloc.free(res.job.rdc_chunks);
            res.job.rdc_chunks = &.{};
        }
        // ACK the serving node if still connected (advisory; a missing ACK
        // is a no-op on the sender).
        if (self.readyPeer(res.job.ack_peer)) |q|
            self.pushTo(q, .{ .fetch_ack = .{ .ver = res.job.ver, .path = path, .sha256 = res.job.sha256 } });
        // The install's echo window closes here (both kernel events of the
        // install had their chance to swallow on the identity marker).
        self.jr.clearEcho(path);
        self.dropIncoming(path, res.job.ver);
        log(.info, "installed {s} v=({x},{d}) size={d}", .{ path, res.job.ver.origin, res.job.ver.seq, res.job.size });
    }

    /// Rename a quarantined divergent copy back into the tree (revert of
    /// a superseded install).  No echo marker: the restored content either
    /// matches the winning stored record byte-for-byte (the journal's
    /// unchanged-check absorbs the events) or it is a genuinely newer
    /// local edit, which MUST announce forward.
    fn restoreQuarantined(self: *Daemon, path: []const u8, qname: ?[]const u8) void {
        const qn = qname orelse return;
        const src = std.fs.path.join(self.alloc, &.{ self.inst.conflicts, qn }) catch return;
        defer self.alloc.free(src);
        const dst = self.inst.absPath(path) catch return;
        defer self.alloc.free(dst);
        posix.rename(src, dst) catch |err| {
            log(.warn, "restore {s} from quarantine failed: {s}", .{ path, @errorName(err) });
        };
    }

    /// Free a removed incoming entry: the key + any RDC chunk plan.
    fn freeIncoming(self: *Daemon, kv0: std.StringHashMap(Incoming).KV) void {
        var v = kv0.value;
        if (v.queue_node != none_u32) self.removeQueueNodeRaw(v.queue_node);
        if (v.retry_index != none_u32) self.retryRemoveIndexRaw(v.retry_index, kv0.key);
        if (v.rdc) |*r| r.deinit(self.alloc);
        self.alloc.free(kv0.key);
    }

    /// Drop the incoming entry IF it still belongs to this version (a newer
    /// fetch may have replaced it while the worker installed the old one).
    fn dropIncoming(self: *Daemon, path: []const u8, ver: Version) void {
        if (self.incoming.getPtr(path)) |e| {
            if (!e.ver.eql(ver)) return;
        }
        if (self.incoming.fetchRemove(path)) |kv| self.freeIncoming(kv);
    }

    fn drainCompletions(self: *Daemon) void {
        var results: std.ArrayList(CompResult) = .empty;
        defer results.deinit(self.alloc);
        self.comp.takeResults(&results);
        for (results.items) |*res| switch (res.*) {
            .complete => |*cr| self.onInstalled(cr),
            .hash => |*hr| self.onHashed(hr),
            .manifest => |*mr| self.onManifestReady(mr),
            .copy => |*cr| self.onCopyResult(cr),
        };
    }

    fn onFetchAck(self: *Daemon, p: *Peer, m: protocol.FetchAck) void {
        if (p.state != .ready) return;
        const rec = self.cs.lookup(m.path) orelse return;
        if (!rec.ver.eql(m.ver)) return; // we've moved on
        if (std.mem.eql(u8, &rec.sha256, &m.sha256)) return;
        // Receiver installed different bytes: re-serve once it re-requests.
        log(.warn, "FETCH_ACK hash mismatch for {s} from {s}; expecting re-fetch", .{ m.path, p.name() });
    }

    fn onTombstone(self: *Daemon, p: *Peer, m: protocol.Tombstone) void {
        if (p.state != .ready) return;
        if (!self.csGate()) return;
        var quarantine_loser = false;
        if (self.cs.lookup(m.path)) |rec| {
            switch (contentset.relate(m.ver, rec.ver)) {
                .same, .older, .conflict_stored_wins => return,
                .newer => {},
                .conflict_incoming_wins => {
                    // Loser content is preserved (DFSR ConflictAndDeleted).
                    quarantine_loser = true;
                },
            }
        }
        // T19 race: a same-origin tombstone applies cleanly per the stored
        // record, but a local edit can sit UNCOMMITTED in either half of
        // the announce pipeline — the journal debounce window or the
        // pending off-loop content hash (rig-proven 2026-09-10: the async
        // hash moved the window out of hasPending's sight and T19's loser
        // was deleted, not quarantined).  Quarantine before the delete.
        if (!quarantine_loser and !m.is_dir and
            (self.jr.hasPending(m.path) or self.pending_hash.contains(m.path)))
            quarantine_loser = true;
        // Echo suppression BEFORE the fs mutations: the deletes we perform
        // (and a quarantine move) must not re-enter the journal as local
        // changes.  A dir tombstone removes the subtree: mark every live
        // descendant we know about.
        self.markEchoSubtree(m.path, m.is_dir);
        if (quarantine_loser) {
            if (self.inst.quarantine(m.path) catch null) |qn|
                self.alloc.free(qn); // informational; nothing to restore here
        }
        self.inst.tombstone(m.path, m.is_dir) catch |err| {
            log(.warn, "tombstone {s}: {s}", .{ m.path, @errorName(err) });
        };
        var rec = contentset.Record{ .ver = m.ver, .is_dir = m.is_dir, .state = .deleted };
        if (self.cs.lookup(m.path)) |old| rec.id = old.id;
        self.cs.upsert(m.path, rec) catch {};
        self.releaseWmHolds(m.path, m.ver);
        self.supersedeFetch(m.path, m.ver);
        // Tombstone the subtree records too (same version — the sender's
        // per-file tombstones relate as same/older and no-op).
        if (m.is_dir) {
            self.tombstoneSubtree(m.path, m.ver);
            self.dropPendingUnder(m.path, m.ver);
        }
        log(.info, "applied tombstone {s} v=({x},{d})", .{ m.path, m.ver.origin, m.ver.seq });
    }

    /// Drop pending fetches below a deleted directory whose version loses
    /// to the tombstone, in any scheduler state, and release their holds.
    fn dropPendingUnder(self: *Daemon, path: []const u8, ver: Version) void {
        var victims: std.ArrayList([]u8) = .empty;
        defer {
            for (victims.items) |p| self.alloc.free(p);
            victims.deinit(self.alloc);
        }
        var it = self.incoming.iterator();
        while (it.next()) |e| {
            const p = e.key_ptr.*;
            if (!pathUnderPrefix(p, path)) continue;
            switch (contentset.relate(e.value_ptr.ver, ver)) {
                .same, .older, .conflict_stored_wins => {
                    const owned = self.alloc.dupe(u8, p) catch continue;
                    victims.append(self.alloc, owned) catch self.alloc.free(owned);
                },
                .newer, .conflict_incoming_wins => {},
            }
        }
        for (victims.items) |p| {
            self.abortIncoming(p);
            self.releaseWmHolds(p, ver);
            if (self.cs.lookup(p) == null)
                self.cs.upsert(p, .{ .ver = ver, .is_dir = false, .state = .deleted }) catch {};
        }
    }

    /// Echo-mark a path and (for dirs) every live descendant in the set.
    fn markEchoSubtree(self: *Daemon, path: []const u8, is_dir: bool) void {
        self.jr.noteEcho(path, .move_from, [_]u8{0} ** 32, 0) catch {};
        if (!is_dir) return;
        var it = self.cs.map.iterator();
        while (it.next()) |e| {
            const p2 = e.key_ptr.*;
            if (e.value_ptr.state != .live) continue;
            if (p2.len > path.len and std.mem.startsWith(u8, p2, path) and p2[path.len] == '/')
                self.jr.noteEcho(p2, .move_from, [_]u8{0} ** 32, 0) catch {};
        }
    }

    /// Tombstone all live descendants of a dir (applied dir delete).
    fn tombstoneSubtree(self: *Daemon, path: []const u8, ver: Version) void {
        var descendants: std.ArrayList(struct { p: []const u8, is_dir: bool, id: contentset.Id }) = .empty;
        defer descendants.deinit(self.alloc);
        var it = self.cs.map.iterator();
        while (it.next()) |e| {
            const p2 = e.key_ptr.*;
            if (e.value_ptr.state != .live) continue;
            if (p2.len > path.len and std.mem.startsWith(u8, p2, path) and p2[path.len] == '/')
                descendants.append(self.alloc, .{ .p = p2, .is_dir = e.value_ptr.is_dir, .id = e.value_ptr.id }) catch return;
        }
        for (descendants.items) |d| {
            self.cs.upsert(d.p, .{ .id = d.id, .ver = ver, .is_dir = d.is_dir, .state = .deleted }) catch {};
        }
    }

    fn pathUnderPrefix(path: []const u8, prefix: []const u8) bool {
        return path.len > prefix.len and std.mem.startsWith(u8, path, prefix) and path[prefix.len] == '/';
    }

    fn renamePathWithEcho(self: *Daemon, from: []const u8, to: []const u8) bool {
        const abs_from = self.inst.absPath(from) catch return false;
        defer self.alloc.free(abs_from);
        const abs_to = self.inst.absPath(to) catch return false;
        defer self.alloc.free(abs_to);
        var fileid: u64 = 0;
        var gen: u64 = 0;
        var size: u64 = 0;
        if (installer.statPath(abs_from)) |st| {
            size = @intCast(@max(st.size, 0));
            fileid = @intCast(st.ino);
            gen = @intCast(st.gen);
        } else |_| {}
        self.jr.noteEcho(from, .move_from, [_]u8{0} ** 32, 0) catch {};
        if (fileid != 0) {
            self.jr.noteEchoRename(to, size, fileid, gen) catch {};
        } else {
            self.jr.noteEcho(to, .install, [_]u8{0} ** 32, 0) catch {};
        }
        posix.rename(abs_from, abs_to) catch {
            self.jr.clearEcho(from);
            self.jr.clearEcho(to);
            return false;
        };
        return true;
    }

    fn applyDirRenameMove(self: *Daemon, p: ?*Peer, from: []const u8, to: []const u8, ver: Version) void {
        const rec_copy: ?contentset.Record = if (self.cs.lookup(from)) |r| r.* else null;
        if (!self.renamePathWithEcho(from, to)) {
            if (p) |peer| {
                if (!self.retargetFetch(peer, from, to, ver))
                    self.startFetchVer(peer, to, ver);
            }
            return;
        }
        if (rec_copy) |rc| {
            var dst = rc;
            dst.ver = ver;
            dst.state = .live;
            if (self.inst.absPath(to)) |abs_to| {
                defer self.alloc.free(abs_to);
                if (installer.statPath(abs_to)) |st| {
                    dst.id = .{ .fsid = self.tree_fsid, .fileid = @intCast(st.ino), .gen = @intCast(st.gen) };
                    dst.size = @intCast(@max(st.size, 0));
                    dst.mtime_sec = @intCast(st.mtim.sec);
                    dst.mtime_nsec = @intCast(@max(st.mtim.nsec, 0));
                } else |_| {}
            } else |_| {}
            self.cs.upsert(to, dst) catch {};
            self.releaseWmHolds(to, ver);
            var tomb = dst;
            tomb.state = .deleted;
            tomb.ver = ver;
            self.cs.upsert(from, tomb) catch {};
            self.releaseWmHolds(from, ver);
        } else {
            var tomb = contentset.Record{ .ver = ver, .is_dir = true, .state = .deleted };
            if (self.cs.lookup(from)) |old| tomb.id = old.id;
            self.cs.upsert(from, tomb) catch {};
            self.releaseWmHolds(from, ver);
        }
        self.renameSubtreeRecords(p, from, to, ver);
        self.rdcRenamePrefix(from, to);
        log(.info, "applied rename {s} -> {s} v=({x},{d})", .{ from, to, ver.origin, ver.seq });
    }

    /// Applied dir rename: rewrite every live descendant's record to the
    /// new path under the rename's version, tombstone the old path, and
    /// re-drive content fetches for descendants whose bytes never landed.
    /// Pending child fetches keep a placeholder old-version record at the
    /// new path until their new bytes land under the rename version.
    fn renameSubtreeRecords(self: *Daemon, p: ?*Peer, from: []const u8, to: []const u8, ver: Version) void {
        const Desc = struct { p: []u8, rec: contentset.Record };
        var descendants: std.ArrayList(Desc) = .empty;
        defer {
            for (descendants.items) |d| self.alloc.free(d.p);
            descendants.deinit(self.alloc);
        }
        var it = self.cs.map.iterator();
        while (it.next()) |e| {
            const p2 = e.key_ptr.*;
            if (e.value_ptr.state != .live) continue;
            if (pathUnderPrefix(p2, from)) {
                const owned = self.alloc.dupe(u8, p2) catch return;
                descendants.append(self.alloc, .{ .p = owned, .rec = e.value_ptr.* }) catch {
                    self.alloc.free(owned);
                    return;
                };
            }
        }
        for (descendants.items) |d| {
            const suffix = d.p[from.len + 1 ..];
            const newp = std.fmt.allocPrint(self.alloc, "{s}/{s}", .{ to, suffix }) catch return;
            defer self.alloc.free(newp);

            if (d.rec.is_dir) {
                var nr = d.rec;
                nr.ver = ver;
                nr.state = .live;
                self.cs.upsert(newp, nr) catch continue;
                var old = nr;
                old.state = .deleted;
                old.ver = ver;
                self.cs.upsert(d.p, old) catch {};
                self.releaseWmHolds(newp, ver);
                self.releaseWmHolds(d.p, ver);
                continue;
            }

            const pending = self.incoming.contains(d.p);
            if (pending) {
                // The stored bytes at the new path are still the old
                // content; keep the old record version until the retargeted
                // fetch lands at the rename version.
                var nr = d.rec;
                nr.state = .live;
                self.cs.upsert(newp, nr) catch continue;
                var old = nr;
                old.state = .deleted;
                old.ver = ver;
                self.cs.upsert(d.p, old) catch {};
                if (p) |peer| {
                    if (self.retargetFetch(peer, d.p, newp, ver)) continue;
                    if (self.incoming.get(d.p)) |inf2| {
                        if (!inf2.completing) {
                            self.inst.abortFetch(d.p);
                            if (self.incoming.fetchRemove(d.p)) |kv| self.freeIncoming(kv);
                        }
                    }
                    self.moveWmHolds(d.p, newp, ver);
                    self.releaseWmHolds(d.p, ver);
                    self.startFetch(peer, newp, ver, d.rec.size, d.rec.sha256, d.rec.mode, d.rec.mtime_sec, d.rec.mtime_nsec);
                }
                continue;
            }

            // Did the child's content survive os-side at the NEW path?
            // (settled children moved with the renamed dir; an in-flight
            // fetch staged bytes that never landed anywhere).
            var exists = false;
            if (self.inst.absPath(newp)) |abs_new| {
                defer self.alloc.free(abs_new);
                if (installer.statPath(abs_new)) |st| {
                    exists = @as(u64, @intCast(@max(st.size, 0))) == d.rec.size;
                } else |_| {}
            } else |_| {}
            if (exists) {
                var nr = d.rec;
                nr.ver = ver;
                nr.state = .live;
                self.cs.upsert(newp, nr) catch continue;
                var old = nr;
                old.state = .deleted;
                old.ver = ver;
                self.cs.upsert(d.p, old) catch {};
                self.releaseWmHolds(newp, ver);
                self.releaseWmHolds(d.p, ver);
                continue;
            }

            // Content is missing: write a placeholder old-version record at
            // the new path and fetch the content at the rename version.
            var nr = d.rec;
            nr.state = .live;
            if (p) |peer| {
                self.cs.upsert(newp, nr) catch continue;
                var old = nr;
                old.state = .deleted;
                old.ver = ver;
                self.cs.upsert(d.p, old) catch {};
                self.moveWmHolds(d.p, newp, ver);
                self.releaseWmHolds(d.p, ver);
                self.startFetch(peer, newp, ver, d.rec.size, d.rec.sha256, d.rec.mode, d.rec.mtime_sec, d.rec.mtime_nsec);
            } else {
                nr.ver = ver;
                self.cs.upsert(newp, nr) catch continue;
                var old = nr;
                old.state = .deleted;
                old.ver = ver;
                self.cs.upsert(d.p, old) catch {};
                self.releaseWmHolds(newp, ver);
            }
        }
        // Pending fetches for children not in the content set yet follow
        // the rename too (queued and active fetches retarget rather than
        // being dropped).
        if (p) |peer| {
            var old_paths: std.ArrayList([]u8) = .empty;
            defer {
                for (old_paths.items) |op| self.alloc.free(op);
                old_paths.deinit(self.alloc);
            }
            var iit = self.incoming.iterator();
            while (iit.next()) |e| {
                const rp = e.key_ptr.*;
                if (!pathUnderPrefix(rp, from)) continue;
                old_paths.append(self.alloc, self.alloc.dupe(u8, rp) catch return) catch return;
            }
            for (old_paths.items) |rp| {
                const suffix = rp[from.len + 1 ..];
                const newp = std.fmt.allocPrint(self.alloc, "{s}/{s}", .{ to, suffix }) catch continue;
                defer self.alloc.free(newp);
                if (self.cs.lookup(rp)) |oldr| {
                    if (oldr.state != .deleted) {
                        var tomb = oldr.*;
                        tomb.state = .deleted;
                        tomb.ver = ver;
                        self.cs.upsert(rp, tomb) catch {};
                    }
                } else {
                    self.cs.upsert(rp, .{ .ver = ver, .is_dir = false, .state = .deleted }) catch {};
                }
                _ = self.retargetFetch(peer, rp, newp, ver);
            }
        }
    }

    fn onMoveTo(self: *Daemon, p: *Peer, m: protocol.Move) void {
        if (p.state != .ready) return;
        if (!self.csGate()) return;
        var mv = p.takeRemoteMove(m.cookie) orelse {
            // Unpaired TO: sender moved it in from outside its tree; we
            // need the content.
            self.startFetchVer(p, m.path, m.ver);
            return;
        };
        defer p.freeMove(&mv);

        const from_rec = self.cs.lookup(mv.path);
        if (from_rec == null) {
            if (self.incoming.getPtr(mv.path)) |inc| {
                if (inc.completing) {
                    // The old worker result must be superseded even though
                    // there was no prior record to reuse as a tombstone.
                    const tomb = contentset.Record{ .ver = m.ver, .is_dir = m.is_dir, .state = .deleted };
                    self.cs.upsert(mv.path, tomb) catch {};
                }
            }
            if (!(p.state == .ready and self.retargetFetch(p, mv.path, m.path, m.ver)))
                self.startFetchVer(p, m.path, m.ver);
            return;
        }
        if (m.is_dir) {
            self.applyDirRenameMove(p, mv.path, m.path, m.ver);
            return;
        }

        // File rename: a pending fetch for the old path carries content for
        // the rename version, so the new path only gets a placeholder
        // record at the old content version until the fetch lands.
        const pending = self.incoming.contains(mv.path);
        if (!self.renamePathWithEcho(mv.path, m.path)) {
            if (!(p.state == .ready and self.retargetFetch(p, mv.path, m.path, m.ver)))
                self.startFetchVer(p, m.path, m.ver);
            return;
        }
        var dst = from_rec.?.*;
        if (!pending) dst.ver = m.ver;
        dst.state = .live;
        if (self.inst.absPath(m.path)) |abs_to| {
            defer self.alloc.free(abs_to);
            if (installer.statPath(abs_to)) |st| {
                dst.id = .{ .fsid = self.tree_fsid, .fileid = @intCast(st.ino), .gen = @intCast(st.gen) };
                dst.size = @intCast(@max(st.size, 0));
                dst.mtime_sec = @intCast(st.mtim.sec);
                dst.mtime_nsec = @intCast(@max(st.mtim.nsec, 0));
            } else |_| {}
        } else |_| {}
        self.cs.upsert(m.path, dst) catch {};
        if (!pending) self.releaseWmHolds(m.path, m.ver);
        var tomb = dst;
        tomb.state = .deleted;
        tomb.ver = m.ver;
        self.cs.upsert(mv.path, tomb) catch {};
        if (pending) {
            if (!self.retargetFetch(p, mv.path, m.path, m.ver)) {
                log(.err, "rename {s} -> {s}: cannot retarget pending fetch", .{ mv.path, m.path });
            }
            self.releaseWmHolds(mv.path, m.ver);
        } else {
            self.releaseWmHolds(mv.path, m.ver);
            _ = self.retargetFetch(p, mv.path, m.path, m.ver);
        }
        if (dst.size >= self.rdc_min) self.rdcRenamePath(mv.path, m.path);
        log(.info, "applied rename {s} -> {s} v=({x},{d})", .{ mv.path, m.path, m.ver.origin, m.ver.seq });
    }

    fn startFetchVer(self: *Daemon, p: *Peer, path: []const u8, ver: Version) void {
        // Content unknown (unpaired MOVE_TO): we have no announced meta;
        // request and take whatever meta the FETCH serves.  mode/mtime
        // default; a subsequent ANNOUNCE refreshes them.
        self.startFetch(p, path, ver, std.math.maxInt(u64), [_]u8{0} ** 32, 0o644, 0, 0);
    }

    fn sendNack(self: *Daemon, p: *Peer, path: []const u8, ver: Version, code: u16) void {
        self.pushTo(p, .{ .nack = .{ .ver = ver, .code = code, .path = path } });
    }

    fn upsertFromWire(self: *Daemon, path: []const u8, ver: Version, is_dir: bool, mode: u16, size: u64, mtime_sec: i64, mtime_nsec: u32, sha: [32]u8) void {
        if (!self.csGate()) return;
        var rec = contentset.Record{
            .ver = ver,
            .size = size,
            .mtime_sec = mtime_sec,
            .mtime_nsec = mtime_nsec,
            .mode = mode,
            .is_dir = is_dir,
            .state = .live,
            .sha256 = sha,
        };
        // Identity from disk (present after install/mkdir).
        if (self.inst.absPath(path)) |abs| {
            defer self.alloc.free(abs);
            if (installer.statPath(abs)) |st| {
                rec.id = .{ .fsid = self.tree_fsid, .fileid = @intCast(st.ino), .gen = @intCast(st.gen) };
                if (is_dir) {
                    rec.size = 0;
                } else {
                    rec.size = @intCast(@max(st.size, 0));
                }
            } else |_| {}
        } else |_| {}
        self.cs.upsert(path, rec) catch return;
        self.releaseWmHolds(path, ver);
        self.supersedeFetch(path, ver);
    }

    // ---- resync ----

    /// Record a hold before applying a RESYNC entry or starting a fetch.
    /// If the hold allocation fails the persisted watermark is still safe:
    /// drop the peer so the next diff replays the entry.
    fn holdEntry(self: *Daemon, p: *Peer, path: []const u8, seq: u64, ver: Version) bool {
        if (p.state != .ready) return true;
        p.addWmHold(path, seq, ver) catch |err| {
            log(.err, "cannot hold watermark for {s}: {s}; dropping {s}", .{ path, @errorName(err), p.name() });
            self.dropPeer(p, peer_mod.nowMs(), "cannot hold resync watermark");
            return false;
        };
        return true;
    }

    /// Process retry-heap deadlines in bounded batches.
    fn processRetries(self: *Daemon, now: i64) void {
        var budget = max_retries_per_pass;
        var popped = false;
        while (budget > 0 and self.retry_heap.items.len > 0) {
            if (self.retry_heap.items[0].at_ms > now) break;
            const item = self.retryPopMin() orelse break;
            budget -= 1;
            popped = true;
            if (self.incoming.getPtr(item.path)) |inc| {
                if (!inc.active and !inc.completing and inc.queue_node == none_u32) {
                    inc.tried_n = 0;
                    inc.retry_at_ms = 0;
                    self.dispatchFetch(item.path, item.path);
                }
            }
        }
        if (popped) self.activateAll();
    }

    /// Deadline-driven fetch failure checks: retry deadlines, peer silence
    /// (any bytes), and the single-fetch queue-bound rule over active lists.
    fn checkFetchDeadlines(self: *Daemon, now: i64) void {
        self.processRetries(now);

        // Peer silent: the peer owes an answer (requested bytes outstanding
        // or a manifest pending) and no bytes of any kind arrived for
        // fetch_timeout_ms since max(last received byte, owed start).
        var silent: std.ArrayList(*Peer) = .empty;
        defer silent.deinit(self.alloc);
        for (self.peers.items) |p| {
            if (p.state != .ready) continue;
            self.refreshPeerOwed(p, now);
            if (p.owed_since_ms == 0) continue;
            const owed_from = @max(p.last_rx_ms, p.owed_since_ms);
            if (now - owed_from >= fetch_timeout_ms)
                silent.append(self.alloc, p) catch break;
        }
        for (silent.items) |p| {
            if (p.state != .ready) continue;
            log(.warn, "peer {s} fetch silent (no bytes {d}ms); dropping and retrying active fetches", .{ p.name(), fetch_timeout_ms });
            self.dropPeer(p, now, "fetch silent");
        }

        // Single fetch unanswered: both 30s without its own progress or
        // heartbeat AND more bytes of any kind delivered since then than the
        // sender's queue plus one maximum frame could hold ahead of it.
        const Expired = struct { path: []u8, source: u64 };
        var expired: std.ArrayList(Expired) = .empty;
        defer {
            for (expired.items) |ex| self.alloc.free(ex.path);
            expired.deinit(self.alloc);
        }
        for (self.peers.items) |p| {
            if (p.state != .ready) continue;
            for (p.active_fetches.items) |path| {
                const inc = self.incoming.getPtr(path) orelse continue;
                if (!inc.active or inc.completing) continue;
                if (now < inc.deadline_ms) continue;
                // Only fetches with an answer actually queued at the peer
                // can be starved by traffic ahead: outstanding data bytes,
                // or a manifest request still waiting for its stream.
                const has_pending_answer = inc.outstanding > 0 or
                    (inc.rdc != null and !inc.rdc.?.manifest_done);
                if (!has_pending_answer) continue;
                const delivered = p.rx_bytes_total -| inc.progress_rx_bytes;
                if (delivered > fetch_answer_queue_bound) {
                    const owned = self.alloc.dupe(u8, path) catch break;
                    expired.append(self.alloc, .{ .path = owned, .source = p.node_id }) catch {
                        self.alloc.free(owned);
                        break;
                    };
                }
            }
        }
        for (expired.items) |ex| {
            log(.warn, "fetch {s} stalled (no progress {d}ms); retrying", .{ ex.path, fetch_timeout_ms });
            self.failFetch(ex.path, ex.source, "stalled");
        }
    }

    /// Sender keepalive: empty MANIFEST frames while a cut is pending so
    /// a slow worker does not look like a silent peer.  Existing format.
    fn sendManifestHeartbeats(self: *Daemon, now: i64) void {
        var it = self.manifest_inflight.iterator();
        while (it.next()) |e| {
            const pending = e.value_ptr;
            for (pending.waiters.items) |*w| {
                if (now - w.last_ms < manifest_heartbeat_ms) continue;
                w.last_ms = now;
                const q = self.readyPeer(w.node_id) orelse continue;
                self.pushTo(q, .{ .manifest = .{
                    .ver = pending.ver,
                    .path = e.key_ptr.*,
                    .total_size = pending.size,
                    .start_off = 0,
                    .entries_raw = &.{},
                } });
            }
        }
    }

    /// Publish the safe journal watermark for a peer and echo it as our
    /// ack claim.  A watermark never moves past an unfinished fetch: known
    /// entry seqs cap it below the earliest hold, and an unknown-seq hold
    /// (announce outside RESYNC, full-pull entry) freezes it at the
    /// persisted value until that fetch resolves.
    fn publishWm(self: *Daemon, p: *Peer, force: bool) void {
        if (p.state != .ready or p.wm_no_seq_holds > 0) return;
        const persisted = self.cs.journalWm(p.node_id);
        var safe = p.wm_candidate;
        var blocking = false;
        if (p.minWmHoldSeq()) |min_seq| {
            if (min_seq <= p.wm_candidate) {
                blocking = true;
                safe = @min(safe, min_seq - 1);
            }
        }
        if (safe <= persisted) return;
        if (!force and blocking and safe - persisted < wm_persist_every) return;
        self.cs.setJournalWm(p.node_id, safe) catch |err| {
            log(.err, "cannot persist journal watermark for {s}: {s}", .{ p.name(), @errorName(err) });
            return;
        };
        self.pushTo(p, .{ .wm_echo = .{ .journal_wm = safe } });
        log(.info, "journal watermark for {s} settled at seq {d}", .{ p.name(), safe });
    }

    /// Release holds superseded by an applied record (installed, adopted,
    /// tombstoned or renamed) and advance the affected peers' watermarks.
    fn releaseWmHolds(self: *Daemon, path: []const u8, ver: Version) void {
        var i: usize = 0;
        while (i < self.peers.items.len) {
            const q = self.peers.items[i];
            if (q.state == .ready) {
                if (q.wm_holds.get(path)) |h| {
                    switch (contentset.relate(ver, h.ver)) {
                        .same, .newer, .conflict_incoming_wins => {
                            if (q.removeWmHold(path)) self.publishWm(q, false);
                        },
                        .older, .conflict_stored_wins => {},
                    }
                }
            }
            if (i < self.peers.items.len and self.peers.items[i] == q) i += 1;
        }
    }

    /// RESYNC_REQ with the routine watermark-diff hint (full=false) or as
    /// an explicit FULL pull (full=true).  Recovery paths (stall re-drive,
    /// operator `brfsctl resync`) must full-pull: a watermark diff streams
    /// only NEW rows and would never re-evaluate a record whose content
    /// fetch failed (T15 rig-proven: NoSpaceLeft'd file stranded forever).
    fn sendResyncReq(self: *Daemon, p: *Peer, full: bool) void {
        // Phase 3b watermark diff: the journal seq we last applied from
        // THIS sender asks for a contiguous tail instead of a full-record
        // pull.  Hole-safety by construction: journal seqs are per-sender
        // monotonic and stream in order over TCP — a conn drop mid-burst
        // can only truncate, and the persisted watermark resumes exactly
        // at the cut.  The value doubles as our ack-horizon claim TO that
        // peer (D35).  entryAction idempotently ignores anything replayed.
        var rr = protocol.ResyncReq{ .journal_wm = 0 };
        p.wm_candidate = self.cs.journalWm(p.node_id);
        if (!full) rr.journal_wm = p.wm_candidate;
        self.pushTo(p, .{ .resync_req = rr });
    }

    /// D35 horizon predicate: true when every configured member has claimed
    /// a watermark covering the record's journal_seq.  A member never
    /// heard from keeps TTL as the only retention bound (a wiped member
    /// rejoining later resurrects — accepted; that is the TTL window's
    /// documented failure mode).
    fn ackCovers(ctx: *const anyopaque, rec: contentset.Record) bool {
        const self: *const Daemon = @ptrCast(@alignCast(ctx));
        return self.table.covers(rec.journal_seq);
    }

    fn onResyncReq(self: *Daemon, p: *Peer, m: protocol.ResyncReq) void {
        if (p.state != .ready) return;
        // D35: the requester's watermark doubles as its ack-horizon claim.
        p.member.?.claim = m.journal_wm;
        // Before joining, our set is empty or incomplete.  Answering would
        // make another blank node believe it has joined the mesh.
        if (!self.cs.joined) {
            p.rs_deferred = m.journal_wm;
            return;
        }
        self.serveResync(p, m.journal_wm);
    }

    fn serveResync(self: *Daemon, p: *Peer, wm: u64) void {
        if (self.cs.journalDiffable(wm)) {
            self.serveResyncDiff(p, wm);
        } else {
            self.serveFullPull(p);
        }
    }

    /// D35: a peer we serve reports its settled watermark for OUR journal
    /// — ack-horizon evidence at par with the RESYNC_REQ claim, but
    /// flowing with stream activity instead of reconnects.
    fn onWmEcho(p: *Peer, m: protocol.WmEcho) void {
        p.member.?.claim = m.journal_wm;
    }

    /// Full-record pull: no usable watermark (first contact, GC'd range,
    /// or the sender's journal was rebuilt).  entryAction idempotently
    /// ignores what the requester already holds.
    fn serveFullPull(self: *Daemon, p: *Peer) void {
        var count: u64 = 0;
        var it = self.cs.map.iterator();
        while (it.next()) |e| {
            const rec = e.value_ptr.*;
            p.send(.{ .resync_entry = .{
                .ver = rec.ver,
                .is_dir = rec.is_dir,
                .state = rec.state,
                .mode = rec.mode,
                .size = rec.size,
                .mtime_sec = rec.mtime_sec,
                .mtime_nsec = rec.mtime_nsec,
                .path = e.key_ptr.*,
                .sha256 = rec.sha256,
            } }) catch return;
            count += 1;
        }
        // The committed head rides along even on a full pull: the streamed
        // map IS every record up to it, so the requester can journal-diff
        // from here next time.
        const head = self.cs.journalCommitted();
        p.rs_served = head;
        p.rs_served_valid = true;
        self.pushTo(p, .{ .resync_done = .{ .count = count, .journal_head = head } });
        log(.info, "served RESYNC to {s}: {d} entries (full pull)", .{ p.name(), count });
    }

    /// Phase 3b: stream only what the requester's watermark misses, in
    /// contiguous journal order.  Chunked: each tail call is a fresh short
    /// read txn, so a long stream never pins LMDB's freelist and never
    /// stalls writers on the serving node.  Saturation mid-stream aborts
    /// WITHOUT a RESYNC_DONE (same as the full-pull path): the requester's
    /// persisted watermark restarts the diff exactly at the cut.
    fn serveResyncDiff(self: *Daemon, p: *Peer, wm: u64) void {
        // Only DURABLE entries may serve: read txns can't see the pending
        // write txn, so a serve capped at journalHead would read an empty
        // tail yet still settle the peer's watermark past it.  The
        // checkpoint-follow pass re-serves the newly committed tail.
        const head = self.cs.journalCommitted();
        // Start line is also the resume-progress evidence the rig test
        // parses (a killed stream's completion line never prints).
        if (wm < head)
            log(.info, "serving RESYNC diff to {s} from journal seq {d} (head {d})", .{ p.name(), wm + 1, head });
        const Ctx = struct {
            p: *Peer,
            ok: bool = true,
            count: u64 = 0,
            last: u64 = 0,
            fn push(ctx: *@This(), e: ContentSet.JournalEntry) bool {
                const r = &e.rec;
                ctx.p.send(.{ .resync_entry = .{
                    .ver = r.ver,
                    .is_dir = r.is_dir,
                    .state = r.state,
                    .mode = r.mode,
                    .size = r.size,
                    .mtime_sec = r.mtime_sec,
                    .mtime_nsec = r.mtime_nsec,
                    .path = e.path,
                    .sha256 = r.sha256,
                    .jseq = e.seq,
                } }) catch {
                    ctx.ok = false;
                    return false;
                };
                ctx.last = e.seq;
                ctx.count += 1;
                return true;
            }
        };
        var ctx = Ctx{ .p = p };
        var from: u64 = wm + 1;
        while (from <= head) {
            const n = self.cs.journalTail(from, journal_stream_chunk, &ctx, Ctx.push);
            if (!ctx.ok) {
                log(.warn, "RESYNC diff to {s} truncated at journal seq {d} (send); peer resumes from its watermark", .{ p.name(), ctx.last });
                return;
            }
            if (n < journal_stream_chunk) break; // drained
            from = ctx.last + 1;
        }
        p.rs_served = head; // committed head as served — checkpoint-follow baseline
        p.rs_served_valid = true;
        self.pushTo(p, .{ .resync_done = .{ .count = ctx.count, .journal_head = head } });
        if (ctx.count > 0)
            log(.info, "served RESYNC diff to {s}: {d} entries from journal seq {d}..{d}", .{ p.name(), ctx.count, wm + 1, head });
    }

    fn onResyncEntry(self: *Daemon, p: *Peer, m: protocol.ResyncEntry) void {
        if (p.state != .ready) return;
        if (!self.csGate()) return;
        // Highest contiguous journal seq seen in this stream (full-pull
        // entries carry jseq 0 and only advance it at DONE).
        if (m.jseq > p.wm_candidate) p.wm_candidate = m.jseq;
        const action = resync.entryAction(&self.cs, m);
        if (action != .ignore) {
            if (!self.holdEntry(p, m.path, m.jseq, m.ver)) return;
        }
        switch (action) {
            .ignore => {
                if (self.cs.lookup(m.path)) |rec| self.releaseWmHolds(m.path, rec.ver);
            },
            .tombstone => {
                self.inst.tombstone(m.path, m.is_dir) catch {};
                var rec = contentset.Record{ .ver = m.ver, .is_dir = m.is_dir, .state = .deleted };
                if (self.cs.lookup(m.path)) |old| rec.id = old.id;
                self.cs.upsert(m.path, rec) catch return;
                self.releaseWmHolds(m.path, m.ver);
                self.supersedeFetch(m.path, m.ver);
            },
            .adopt => {
                self.upsertFromWire(m.path, m.ver, m.is_dir, m.mode, m.size, m.mtime_sec, m.mtime_nsec, m.sha256);
            },
            .fetch => {
                // An in-flight or completing fetch already covers this
                // entry (the same record streams from every ready peer on
                // a multi-peer RESYNC — without this, C's pull from A and B
                // double-fetched and the two completion jobs shared one
                // staging path: the second rename found it gone).  The
                // entry's own hold was taken above even when an older
                // entry loses to that in-flight fetch.
                var have_fetch = false;
                if (self.incoming.get(m.path)) |inc| {
                    switch (contentset.relate(m.ver, inc.ver)) {
                        .same => {
                            have_fetch = true;
                            self.noteFetchDemand(p, m.path);
                        },
                        .older, .conflict_stored_wins => have_fetch = true,
                        else => {},
                    }
                }
                if (!have_fetch) {
                    if (m.is_dir) {
                        const abs = self.inst.absPath(m.path) catch return;
                        defer self.alloc.free(abs);
                        std.fs.cwd().makePath(abs) catch return;
                        self.upsertFromWire(m.path, m.ver, true, m.mode, 0, m.mtime_sec, m.mtime_nsec, m.sha256);
                    } else {
                        self.startFetchHold(p, m.path, m.ver, m.size, m.sha256, m.mode, m.mtime_sec, m.mtime_nsec, m.jseq);
                    }
                }
            },
        }
        if (m.jseq > 0 and p.wm_candidate >= self.cs.journalWm(p.node_id) + wm_persist_every)
            self.publishWm(p, false);
    }

    fn onResyncDone(self: *Daemon, p: *Peer, done: protocol.ResyncDone) void {
        if (p.state != .ready) return;
        if (done.journal_head > p.wm_candidate) p.wm_candidate = done.journal_head;
        log(.info, "RESYNC from {s} complete: {d} entries", .{ p.name(), done.count });
        self.publishWm(p, true);
        // Local-only files enter the mesh now, as fresh local content.
        if (!self.cs.joined) self.joinMesh();
    }

    // ---- periodic ----

    /// Rescan-floor in-flight guard (resync.InFlight): the fetch/install
    /// machinery owns these paths; the scan must not re-origin them.
    fn incomingContains(ctx: *const anyopaque, rel: []const u8) bool {
        const self: *const Daemon = @ptrCast(@alignCast(ctx));
        return self.incoming.contains(rel);
    }

    fn scanInflight(self: *Daemon) resync.InFlight {
        return .{ .ctx = self, .contains = incomingContains };
    }

    /// Start the TLSA lookups that are due.
    fn refreshTlsa(self: *Daemon, now: i64) void {
        const pool = self.pool orelse return;
        for (self.table.items.items) |m| {
            if (m.tlsa_in_flight or now < m.tlsa_refresh_ms) continue;
            pool.submitTarget(.tlsa, m.name, m.port) catch |err| {
                log(.err, "peer {s}: cannot start TLSA lookup: {s}", .{ m.name, @errorName(err) });
                m.tlsa_refresh_ms = now + tlsa_unavailable_ms;
                continue;
            };
            m.tlsa_in_flight = true;
        }
    }

    /// Give up on connections that did not become ready in time.
    fn dropLatePeers(self: *Daemon, now: i64) void {
        var i: usize = 0;
        while (i < self.peers.items.len) {
            const p = self.peers.items[i];
            const late = switch (p.state) {
                .closed, .ready => false,
                .connecting, .tls_handshake, .handshake => now >= p.deadline_ms,
            };
            if (late and p.state == .connecting) {
                self.dialFailed(p, now, "timed out");
            } else if (late) {
                const stays = p.outbound;
                self.dropPeer(p, now, "handshake timed out");
                if (!stays) continue; // slot i has a new occupant
            }
            i += 1;
        }
    }

    /// One step towards a connection to p's target: resolve the name, or
    /// connect to the next address.
    fn dialNext(self: *Daemon, p: *Peer, now: i64) void {
        const m = p.target.?;
        // Without a TLSA answer no certificate could be verified.
        if (p.resolving or m.tlsa == .pending) return;
        // Mesh dedup is per pair: one ready connection is enough.
        for (self.peers.items) |q| {
            if (q.state == .ready and q.member == m) {
                p.next_retry_ms = now + peer_mod.backoff_max_ms;
                return;
            }
        }
        if (p.addr_next == p.addrs.len) {
            const pool = self.pool orelse return;
            pool.submitTarget(.resolve, m.name, m.port) catch |err| {
                log(.err, "peer {s}: cannot start name lookup: {s}", .{ m.name, @errorName(err) });
                p.disconnected(now);
                return;
            };
            p.resolving = true;
            return;
        }
        const fd = p.dial(now) catch |err| {
            log(.warn, "peer {s}: connect to {f} failed: {s}", .{ m.name, p.addrs.items[p.addr_next - 1], @errorName(err) });
            p.connectFailed(now);
            return;
        };
        self.stageChange(@intCast(fd), c_event.EVFILT_WRITE, c_event.EV_ADD | c_event.EV_CLEAR, p);
    }

    fn timerPass(self: *Daemon) void {
        const now = peer_mod.nowMs();

        // Rate-limit refills (D36): top up every conn's egress bucket.
        // A peer parked with an empty bucket re-drives from here — kqueue
        // never wakes it (EV_CLEAR only fires on space transitions).
        // flushPeer can drop a peer mid-loop (swapRemove): rewind when
        // the slot's occupant changed, mirroring broadcast().
        if (self.rate_limit > 0) {
            var i: usize = 0;
            while (i < self.peers.items.len) : (i += 1) {
                const p = self.peers.items[i];
                const woke = p.refillTokens(self.rate_limit, now);
                if (woke and p.wantsWrite()) {
                    const before = p;
                    self.flushPeer(p);
                    if (before.state == .closed and i < self.peers.items.len and self.peers.items[i] != before)
                        i -%= 1;
                }
            }
        }

        // Journal debounce expiries -> announce.
        if (self.cs.joined) {
            var works: std.ArrayList(journal.Work) = .empty;
            self.jr.collectReady(now, &works) catch {};
            for (works.items) |*w| self.processWork(w);
            for (works.items) |*w| self.jr.freeWork(w);
            works.deinit(self.alloc);
        }

        if (self.accept_resume_ms > 0 and now >= self.accept_resume_ms) self.resumeAccept();
        if (!plaintext) self.refreshTlsa(now);
        self.dropLatePeers(now);

        for (self.peers.items) |p| {
            if (p.outbound and p.state == .closed and now >= p.next_retry_ms) self.dialNext(p, now);
            // Expired unpaired remote MOVE_FROMs = moved out of tree.
            var expired: std.ArrayList(peer_mod.RemoteMove) = .empty;
            p.sweepRemoteMoves(now, &expired) catch {};
            for (expired.items) |*mv| {
                self.inst.tombstone(mv.path, mv.is_dir) catch {};
                var rec = contentset.Record{ .ver = mv.ver, .is_dir = mv.is_dir, .state = .deleted };
                if (self.cs.lookup(mv.path)) |old| rec.id = old.id;
                self.cs.upsert(mv.path, rec) catch {};
                p.freeMove(mv);
            }
            expired.deinit(self.alloc);
        }

        // Rescan floor (ring overflow / unknown-dir events).
        if (self.need_rescan and now - self.last_rescan_ms >= rescan_cooldown_ms and self.cs.joined) {
            if (!self.csGate()) {
                // Gap #16, runtime half: a forced unmount mid-run swapped
                // the path to the parent fs's mountpoint — the tree LOOKS
                // empty.  Keep need_rescan set instead of tombstoning the
                // mesh (the transition logs once; recovery = restart, the
                // revoked env mappings can never serve a remount).
                self.last_rescan_ms = now;
            } else {
                self.need_rescan = false;
                self.last_rescan_ms = now;
                const stats = resync.scan(self.alloc, self.cfg.replicated_path, &self.cs, &self.jr, now, self.scanInflight()) catch return;
                log(.info, "rescan: seen={d} new={d} mod={d} del={d}", .{
                    stats.seen, stats.announced_new, stats.announced_modified, stats.announced_deleted,
                });
            }
        }

        // Fetch progress deadlines, peer silence, retries and manifest
        // keepalives.  No full RESYNC on a fetch failure.
        if (self.activation_work) self.activateAll();
        self.checkFetchDeadlines(now);
        self.sendManifestHeartbeats(now);

        // Ring-seq checkpoint (USN analog resume point).
        if (now - self.last_checkpoint_ms >= checkpoint_interval_ms and self.csGate()) {
            self.last_checkpoint_ms = now;
            const committed_before = self.cs.journalCommitted();
            self.cs.checkpoint(self.jr.high_seq) catch {};
            self.cs.flush() catch {};
            // D37: the rdc index runs MDB_NOSYNC (rebuildable); ride the
            // checkpoint cadence for durability.
            if (self.rdc_index) |*ix| ix.sync();
            const committed_now = self.cs.journalCommitted();
            // Diff-serves cap at the committed head (read txns can't see
            // the pending txn), so entries appended DURING a serve window
            // need a follow-up: push the newly durable tail to every peer
            // we've served.  A peer whose last-served watermark went
            // unusable (GC'd range, rebuilt journal) gets a full reseed
            // instead — same fallback the requester-driven path takes.
            if (committed_now > committed_before) {
                for (self.peers.items) |q| {
                    if (q.state != .ready or !q.rs_served_valid or q.rs_served >= committed_now) continue;
                    if (self.cs.journalDiffable(q.rs_served)) {
                        self.serveResyncDiff(q, q.rs_served);
                    } else {
                        self.serveFullPull(q);
                    }
                }
            }
        }

        // Tombstone GC (gap #7/D35): collect when the 7-day TTL expired
        // OR every configured member's claimed journal watermark covers
        // the tombstone (the all-member-ack horizon — early collection
        // for a healthy mesh).
        if (now - self.last_gc_ms >= gc_interval_ms and self.csGate()) {
            self.last_gc_ms = now;
            _ = self.gcPass(now);
        }

        // Watch-root re-push (watch-removal flag-strip mitigation).
        // Removing the last genuine inotify watch on a directory strips
        // VIRF_INOTIFY under it (vfs_inotify.c) even when the flag was
        // ours, leaving a silent coverage gap; a kernel-side refcount is
        // infeasible (struct inotify_softc is opaque, watch removal
        // cannot be interposed).  ADDROOT is idempotent: re-resolve,
        // re-flag, re-patch.  Also re-flags the root after it was
        // renamed out of the tree and back.
        if (now - self.last_repush_ms >= repush_interval_ms) {
            self.last_repush_ms = now;
            // Gap #16: never re-push while the root resolves to the wrong
            // fs (forced unmount) — that would flag the parent fs's tree.
            if (self.rootFsidOk()) {
                events.addRoot(self.dev_fd, self.cfg.replicated_path, 0) catch |err|
                    log(.warn, "watch-root re-push failed: {s}", .{@errorName(err)});
            }
        }
    }

    const GcResult = struct { tombstones: u64 = 0, journaled: u64 = 0 };

    /// One GC pass: tombstones (TTL or ack-horizon early collection) plus
    /// the journal trim.  Runs hourly from timerPass and on demand via
    /// `brfsctl gc`.  Caller holds the cadence; the csGate is checked here.
    fn gcPass(self: *Daemon, now_ms: i64) GcResult {
        var out = GcResult{};
        if (!self.csGate()) return out;
        const horizon = contentset.AckHorizon{ .ctx = self, .covers = ackCovers };
        out.tombstones = self.cs.gcTombstones(@intCast(@divFloor(now_ms, 1000)), horizon) catch 0;
        if (out.tombstones > 0)
            log(.info, "tombstone GC: {d} collected", .{out.tombstones});
        // Journal GC: keep the last journal_retain_count entries; if the
        // journal head is above the retention floor, trim everything
        // below it.  The floor is conservative: even a long-offline peer
        // can still catch up via the journal.
        const jhead = self.cs.journalHead();
        if (jhead > journal_retain_count) {
            const jfloor = jhead - journal_retain_count;
            out.journaled = self.cs.journalGc(jfloor) catch 0;
            if (out.journaled > 0)
                log(.info, "journal GC: {d} entries trimmed (floor={d})", .{ out.journaled, jfloor });
        }
        // D37 chunk-index sweep: drop seed chunks of tombstoned/vanished
        // paths (bounded growth; same-path replace self-heals via
        // delete-before-insert, so only deletes accumulate).
        // (Runs even when the index is MapFull-latched: deletes free
        // space; insert-latching is a separate concern.)
        if (self.rdc_index) |*ix| {
            const n = ix.sweep(self.alloc, self, rdcIsLive) catch 0;
            if (n > 0) log(.info, "rdc index sweep: {d} dead paths evicted", .{n});
        }
        return out;
    }

    /// Sweep predicate: chunks stay only for live big files.
    fn rdcIsLive(ctx: *const anyopaque, path: []const u8) bool {
        const self: *Daemon = @ptrCast(@alignCast(@constCast(ctx)));
        const rec = self.cs.lookup(path) orelse return false;
        return rec.state == .live and !rec.is_dir and rec.size >= self.rdc_min;
    }

    /// Operator GC trigger (`brfsctl gc`) — the hourly tombstone/journal
    /// pass on demand.  Exists so operators and rig tests can observe
    /// ack-horizon behavior without an hour-long wait.
    fn ctlGc(self: *Daemon, out: *std.ArrayList(u8)) void {
        const r = self.gcPass(peer_mod.nowMs());
        self.ctlPrint(out, "gc: tombstones={d} journal_trimmed={d}\n", .{ r.tombstones, r.journaled });
    }

    /// Runtime half of the gap #16 forced-unmount guard: the CURRENT fsid
    /// of the watched root must match what we indexed at start.  UFS/ZFS
    /// fsids are mount-stable, so a remount restores the match.
    fn rootFsidOk(self: *Daemon) bool {
        if (self.fs_frozen) return false;
        const cur = installer.fsidOf(self.cfg.replicated_path) catch return false;
        return cur == self.tree_fsid;
    }

    /// Content-set admission gate.  The csdb env lives on the watched fs;
    /// once the root stops resolving to the stamped fsid (forced unmount),
    /// the env's mappings are revoked and ANY LMDB touch is an assert or
    /// SIGBUS.  Every mutation/commit/GC/env-read path funnels through
    /// here.  The first failing check aborts the pending write batch
    /// (memory-only) and latches cs.frozen; recovery needs a restart.
    fn csGate(self: *Daemon) bool {
        if (self.cs.frozen) return false;
        if (self.rootFsidOk()) return true;
        self.cs.abortTxn();
        self.cs.frozen = true;
        log(.err, "watched root fsid changed (forced unmount?) — csdb access frozen (rescan deferred, tombstones frozen); restart after remount", .{});
        return false;
    }

    fn cleanStaging(self: *Daemon) void {
        var dir = std.fs.cwd().openDir(self.inst.staging, .{ .iterate = true }) catch return;
        defer dir.close();
        var it = dir.iterate();
        while (it.next() catch return) |ent| {
            if (std.mem.endsWith(u8, ent.name, ".part"))
                dir.deleteFile(ent.name) catch {};
        }
    }

    // ---- control socket (/var/run/brfsd.sock, brfsctl backend) ----

    fn onCtlAccept(self: *Daemon) void {
        // Edge-triggered (EV_CLEAR): drain the accept queue.
        while (true) {
            const cfd = ctl.accept(self.ctl_fd) catch return; // WouldBlock = drained
            self.stageChange(@intCast(cfd), c_event.EVFILT_READ, c_event.EV_ADD | c_event.EV_CLEAR, @ptrCast(&ctl_conn_tag));
        }
    }

    fn onCtlReadable(self: *Daemon, cfd: posix.fd_t) void {
        defer posix.close(cfd); // close removes the knote
        var buf: [ctl.max_request]u8 = undefined;
        const n = posix.read(cfd, &buf) catch return;
        if (n == 0) return;

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.alloc);
        self.handleCtl(buf[0..n], &out);
        if (out.items.len > ctl.max_response) {
            out.shrinkRetainingCapacity(ctl.max_response);
            out.appendSlice(self.alloc, "\n... (truncated)\n") catch {};
        }
        var off: usize = 0;
        while (off < out.items.len) {
            const w = posix.write(cfd, out.items[off..]) catch return;
            if (w == 0) return;
            off += w;
        }
    }

    fn ctlPrint(self: *Daemon, out: *std.ArrayList(u8), comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.allocPrint(self.alloc, fmt, args) catch return;
        defer self.alloc.free(s);
        out.appendSlice(self.alloc, s) catch {};
    }

    fn handleCtl(self: *Daemon, req: []const u8, out: *std.ArrayList(u8)) void {
        switch (ctl.parseCommand(req)) {
            .status => self.ctlStatus(out),
            .peers => self.ctlPeers(out),
            .backlog => self.ctlBacklog(out),
            .journal => self.ctlJournal(out),
            .resync => self.ctlResync(out),
            .gc => self.ctlGc(out),
            .seed => self.ctlSeed(out),
            .conflicts_list => self.ctlConflictsList(out),
            .conflicts_restore => |name| self.ctlConflictsRestore(out, name),
            .conflicts_prune => |filter| self.ctlConflictsPrune(out, filter),
            .metrics => self.ctlMetrics(out),
            .massdelete => self.ctlMassdelete(out, false),
            .massdelete_resume => self.ctlMassdelete(out, true),
            .unknown => out.appendSlice(self.alloc, "ERR unknown command (status|peers|backlog|journal|resync|gc|seed|metrics|conflicts list|restore <name>|prune [substr]|massdelete [resume])\n") catch {},
        }
    }

    /// SIGHUP runtime reconfig (gap #19).  Reloadable without restart: the
    /// certificate files (new handshakes use them; a changed CA also drops
    /// the established connections), the peer list (removing a peer closes
    /// its connections at once), and the transfer settings.  name,
    /// replicated_path, state_dir, listen and events_drop are not: a change
    /// logs a warning and keeps the running value.
    fn reloadConfig(self: *Daemon) void {
        const path = self.cfg_path orelse return;
        const fresh = config.load(path) orelse {
            log(.err, "SIGHUP: reload of {s} failed; keeping running config", .{path});
            return;
        };
        const cfg = self.cfg;
        if (!std.ascii.eqlIgnoreCase(fresh.name, cfg.name))
            log(.warn, "SIGHUP: name change ({s} -> {s}) requires restart; ignored", .{ cfg.name, fresh.name });
        if (!std.mem.eql(u8, fresh.replicated_path, cfg.replicated_path))
            log(.warn, "SIGHUP: replicated_path change ({s} -> {s}) requires restart; ignored", .{ cfg.replicated_path, fresh.replicated_path });
        if (!std.mem.eql(u8, fresh.state_dir, cfg.state_dir))
            log(.warn, "SIGHUP: state_dir change ({s} -> {s}) requires restart; ignored", .{ cfg.state_dir, fresh.state_dir });
        if (!std.mem.eql(u8, fresh.listen, cfg.listen))
            log(.warn, "SIGHUP: listen change ({s} -> {s}) requires restart; ignored", .{ cfg.listen, fresh.listen });
        if (fresh.events_drop != cfg.events_drop)
            log(.warn, "SIGHUP: events_drop change requires restart; ignored", .{});
        // D36: compared against the RUNTIME value (the startup cfg is
        // never swapped, so repeated SIGHUPs must not be measured against
        // it).  Rates down clamp live buckets at once; rates up free
        // parked conns from the next refill tick.
        if (fresh.rate_limit != self.rate_limit) {
            log(.info, "SIGHUP: rate_limit {d} -> {d} bytes/sec", .{ self.rate_limit, fresh.rate_limit });
            self.rate_limit = fresh.rate_limit;
            if (self.rate_limit > 0) {
                for (self.peers.items) |p| {
                    p.rl_tokens = @min(p.rl_tokens, self.rate_limit);
                }
            }
        }
        const fresh_window = if (fresh.fetch_window > 0) fresh.fetch_window else fetch_window_bytes_default;
        if (fresh_window != self.fetch_window) {
            log(.info, "SIGHUP: fetch_window {d} -> {d} bytes", .{ self.fetch_window, fresh_window });
            self.fetch_window = fresh_window;
        }
        // D37 knobs: apply to NEW fetches/manifests; in-flight transfers
        // run to completion under the mode they started with.
        if (fresh.rdc != self.rdc_enabled) {
            log(.info, "SIGHUP: rdc {} -> {}", .{ self.rdc_enabled, fresh.rdc });
            self.rdc_enabled = fresh.rdc;
        }
        const fresh_rdc_min = if (fresh.rdc_min > 0) fresh.rdc_min else rdc_min_default;
        if (fresh_rdc_min != self.rdc_min) {
            log(.info, "SIGHUP: rdc_min {d} -> {d} bytes", .{ self.rdc_min, fresh_rdc_min });
            self.rdc_min = fresh_rdc_min;
        }

        // Re-read even when the paths are unchanged: renewal replaces the
        // contents.
        if (!plaintext) {
            var files = tlsFiles(&fresh);
            files.name = cfg.name; // a new name needs a restart
            self.requestTlsLoad(files);
        }
        self.reloadPeers(&fresh);
    }

    /// Bring the member table in line with the configured peers.  A changed
    /// port is a removal and an addition: its TLSA records differ too.
    fn reloadPeers(self: *Daemon, fresh: *const config.Config) void {
        const now = peer_mod.nowMs();
        var removed: usize = 0;
        var added: usize = 0;
        var i: usize = 0;
        while (i < self.table.items.items.len) {
            const m = self.table.items.items[i];
            const kept = for (fresh.peerList()) |peer| {
                if (std.ascii.eqlIgnoreCase(peer.name, m.name) and peer.port == m.port) break true;
            } else false;
            if (kept) {
                m.tlsa_refresh_ms = 0; // a reload also refreshes DANE
                i += 1;
                continue;
            }
            log(.info, "SIGHUP: peer {s}:{d} removed", .{ m.name, m.port });
            self.removeMember(m, now);
            removed += 1;
        }
        for (fresh.peerList()) |peer| {
            if (self.table.find(peer.name) != null) continue;
            self.addMember(peer) catch |err| {
                log(.err, "SIGHUP: cannot add peer {s}: {s}", .{ peer.name, @errorName(err) });
                continue;
            };
            log(.info, "SIGHUP: new peer {s}:{d}", .{ peer.name, peer.port });
            added += 1;
        }
        log(.info, "SIGHUP: reload done ({d} new peers, {d} removed, {d} configured total)", .{ added, removed, self.table.items.items.len });
    }

    fn ctlStatus(self: *Daemon, out: *std.ArrayList(u8)) void {
        var live: u64 = 0;
        var tombs: u64 = 0;
        var it = self.cs.map.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.state == .live) live += 1 else tombs += 1;
        }
        var completing: u64 = 0;
        var iit = self.incoming.iterator();
        while (iit.next()) |e| {
            if (e.value_ptr.completing) completing += 1;
        }
        self.ctlPrint(out, "name: {s}\n", .{self.cfg.name});
        self.ctlPrint(out, "node_id: {x}\n", .{self.cs.local_origin});
        self.ctlPrint(out, "version: {s}\n", .{version_text});
        self.ctlPrint(out, "transport: {s}\n", .{transport});
        if (!plaintext) {
            const days = @divFloor(self.tls_ctx.expires_at - std.time.timestamp(), std.time.s_per_day);
            self.ctlPrint(out, "certificate: expires in {d} days\n", .{days});
        }
        self.ctlPrint(out, "joined: {s}\n", .{if (self.cs.joined) "yes" else "no (waiting for a peer's records; first node of a new mesh: brfsctl seed)"});
        self.ctlPrint(out, "tree: {s}\n", .{self.cfg.replicated_path});
        self.ctlPrint(out, "state_dir: {s}\n", .{self.cfg.state_dir});
        self.ctlPrint(out, "records: {d} live, {d} tombstones\n", .{ live, tombs });
        self.ctlPrint(out, "local_next_seq: {d}\n", .{self.cs.local_next_seq});
        self.ctlPrint(out, "ring_seq: {d}\n", .{self.cs.ring_seq});
        self.ctlPrint(out, "state_at_open: {s}\n", .{if (self.cs.needs_scan) "empty/corrupt (rebuilt via scan floor)" else "loaded"});
        self.ctlPrint(out, "incoming: {d} fetches ({d} completing)\n", .{ self.incoming.count(), completing });
        self.ctlPrint(out, "rate_limit: {d} B/s egress per peer conn (0 = unlimited)\n", .{self.rate_limit});
        self.ctlPrint(out, "fetch_window: {d} B per fetch\n", .{self.fetch_window});
        self.ctlPrint(out, "rdc: {s} (min {d} B)\n", .{ if (self.rdc_enabled) "on" else "off", self.rdc_min });
        if (self.rdc_index) |*ix| {
            self.ctlPrint(out, "rdc index: {d} chunks{s} (copied {d} B, literal {d} B, manifests {d})\n", .{
                ix.chunkCount(),
                if (self.rdc_index_ro) " READ-ONLY (map full — see log)" else "",
                self.rdc_copy_bytes,
                self.rdc_lit_bytes,
                self.rdc_manifests_served,
            });
        } else {
            self.ctlPrint(out, "rdc index: unavailable (whole-file literal transfer in effect)\n", .{});
        }
        self.ctlPrint(out, "mass-delete guard: {s} ({d} deletes in window)\n", .{
            if (self.guard.latched) "LATCHED — local tombstones suppressed" else "clear",
            self.guard.count,
        });
        self.ctlPrint(out, "fs: {s}\n", .{if (self.fs_frozen or self.cs.frozen) "FROZEN (fsid mismatch — see log)" else "ok"});
        if (self.csGate()) {
            self.ctlPrint(out, "journal: seq={d} entries={d}\n", .{ self.cs.journalHead(), self.cs.journalCount() });
        } else {
            // env revoked: entry count lives behind dead mappings.
            self.ctlPrint(out, "journal: seq={d} entries=frozen\n", .{self.cs.journalHead()});
        }
    }

    /// Prometheus text exposition (gauges; brfsctl prepends the kernel
    /// counters).  brfs_journal_wm is our applied watermark per serving
    /// member; brfs_member_ack_wm is the mesh's claimed watermark for OUR
    /// journal (the D35 ack horizon — head minus claim = how far a member
    /// trails before its next stream covers it).
    fn ctlMetrics(self: *Daemon, out: *std.ArrayList(u8)) void {
        var live: u64 = 0;
        var tombs: u64 = 0;
        var it = self.cs.map.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.state == .live) live += 1 else tombs += 1;
        }
        var completing: u64 = 0;
        var active: u64 = 0;
        var queued: u64 = 0;
        var iit = self.incoming.iterator();
        while (iit.next()) |e| {
            if (e.value_ptr.completing) {
                completing += 1;
            } else if (e.value_ptr.active) {
                active += 1;
            } else {
                queued += 1;
            }
        }
        var peers_ready: u64 = 0;
        for (self.peers.items) |p| {
            if (p.state == .ready) peers_ready += 1;
        }
        self.comp.mutex.lock();
        const comp_jobs = self.comp.jobs.items.len;
        self.comp.mutex.unlock();

        self.ctlPrint(out, "# TYPE brfs_records gauge\n", .{});
        self.ctlPrint(out, "brfs_records{{node=\"{s}\",state=\"live\"}} {d}\n", .{ self.cfg.name, live });
        self.ctlPrint(out, "brfs_records{{node=\"{s}\",state=\"tombstone\"}} {d}\n", .{ self.cfg.name, tombs });
        self.ctlPrint(out, "# TYPE brfs_incoming_fetches gauge\n", .{});
        self.ctlPrint(out, "brfs_incoming_fetches{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.incoming.count() });
        self.ctlPrint(out, "# TYPE brfs_incoming_completing gauge\n", .{});
        self.ctlPrint(out, "brfs_incoming_completing{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, completing });
        self.ctlPrint(out, "# TYPE brfs_fetch_queued gauge\n", .{});
        self.ctlPrint(out, "brfs_fetch_queued{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, queued });
        self.ctlPrint(out, "# TYPE brfs_fetch_active gauge\n", .{});
        self.ctlPrint(out, "brfs_fetch_active{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, active });
        self.ctlPrint(out, "# TYPE brfs_journal_pending gauge\n", .{});
        self.ctlPrint(out, "brfs_journal_pending{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.jr.pendingCount() });
        self.ctlPrint(out, "# TYPE brfs_completion_queue gauge\n", .{});
        self.ctlPrint(out, "brfs_completion_queue{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, comp_jobs });
        self.ctlPrint(out, "# TYPE brfs_peers gauge\n", .{});
        self.ctlPrint(out, "brfs_peers{{node=\"{s}\",state=\"ready\"}} {d}\n", .{ self.cfg.name, peers_ready });
        self.ctlPrint(out, "brfs_peers{{node=\"{s}\",state=\"total\"}} {d}\n", .{ self.cfg.name, self.peers.items.len });
        self.ctlPrint(out, "# TYPE brfs_massdelete_latched gauge\n", .{});
        self.ctlPrint(out, "brfs_massdelete_latched{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, @intFromBool(self.guard.latched) });
        self.ctlPrint(out, "# TYPE brfs_fs_frozen gauge\n", .{});
        self.ctlPrint(out, "brfs_fs_frozen{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, @intFromBool(self.fs_frozen) });
        self.ctlPrint(out, "# TYPE brfs_journal_seq counter\n", .{});
        self.ctlPrint(out, "brfs_journal_seq{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.cs.journalHead() });
        self.ctlPrint(out, "# TYPE brfs_journal_entries gauge\n", .{});
        if (self.csGate())
            self.ctlPrint(out, "brfs_journal_entries{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.cs.journalCount() });
        // Phase 3b: per-peer applied journal watermark (drives the RESYNC
        // diff; a peer stuck low while our head climbs is a sick pull).
        self.ctlPrint(out, "# TYPE brfs_journal_wm gauge\n", .{});
        for (self.table.items.items) |m| {
            if (m.id == 0) continue;
            self.ctlPrint(out, "brfs_journal_wm{{node=\"{s}\",peer=\"{s}\"}} {d}\n", .{ self.cfg.name, m.name, self.cs.journalWm(m.id) });
        }
        self.ctlPrint(out, "# TYPE brfs_joined gauge\n", .{});
        self.ctlPrint(out, "brfs_joined{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, @intFromBool(self.cs.joined) });
        if (!plaintext) {
            self.ctlPrint(out, "# TYPE brfs_certificate_expiry_seconds gauge\n", .{});
            self.ctlPrint(out, "brfs_certificate_expiry_seconds{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.tls_ctx.expires_at });
        }
        self.ctlPrint(out, "# TYPE brfs_ring_seq gauge\n", .{});
        self.ctlPrint(out, "brfs_ring_seq{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.cs.ring_seq });

        self.ctlPrint(out, "# TYPE brfs_member_ack_wm gauge\n", .{});
        for (self.table.items.items) |m| {
            const claim = m.claim orelse continue;
            self.ctlPrint(out, "brfs_member_ack_wm{{node=\"{s}\",member=\"{s}\"}} {d}\n", .{ self.cfg.name, m.name, claim });
        }

        // D36: egress shaping — the configured per-conn limit and each
        // conn's current credit balance (a conn pinned at 0 with wbuf
        // depth is rate-limited, not stalled).
        self.ctlPrint(out, "# TYPE brfs_rate_limit_bytes_per_second gauge\n", .{});
        self.ctlPrint(out, "brfs_rate_limit_bytes_per_second{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.rate_limit });
        self.ctlPrint(out, "# TYPE brfs_rate_tokens gauge\n", .{});
        for (self.peers.items) |q| {
            if (q.state == .ready)
                self.ctlPrint(out, "brfs_rate_tokens{{node=\"{s}\",peer=\"{s}\"}} {d}\n", .{ self.cfg.name, q.name(), q.rl_tokens });
        }

        // D37: replication efficiency — bytes landed via verified local
        // chunk copies vs literal network pulls; index state.
        self.ctlPrint(out, "# TYPE brfs_rdc_copy_bytes counter\n", .{});
        self.ctlPrint(out, "brfs_rdc_copy_bytes{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.rdc_copy_bytes });
        self.ctlPrint(out, "# TYPE brfs_rdc_literal_bytes counter\n", .{});
        self.ctlPrint(out, "brfs_rdc_literal_bytes{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.rdc_lit_bytes });
        self.ctlPrint(out, "# TYPE brfs_rdc_manifests_served counter\n", .{});
        self.ctlPrint(out, "brfs_rdc_manifests_served{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, self.rdc_manifests_served });
        self.ctlPrint(out, "# TYPE brfs_rdc_index_chunks gauge\n", .{});
        if (self.rdc_index) |*ix|
            self.ctlPrint(out, "brfs_rdc_index_chunks{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, ix.chunkCount() });
        self.ctlPrint(out, "# TYPE brfs_rdc_index_readonly gauge\n", .{});
        self.ctlPrint(out, "brfs_rdc_index_readonly{{node=\"{s}\"}} {d}\n", .{ self.cfg.name, @intFromBool(self.rdc_index_ro) });
    }

    /// `brfsctl seed`: start a new mesh from this node's tree.
    fn ctlSeed(self: *Daemon, out: *std.ArrayList(u8)) void {
        if (self.cs.joined)
            return self.ctlPrint(out, "ERR this node has already joined a mesh\n", .{});
        if (!self.csGate() or self.fs_frozen)
            return self.ctlPrint(out, "ERR the watched filesystem is not mounted (see log)\n", .{});
        log(.info, "seeding: the local tree becomes the mesh's content", .{});
        self.joinMesh();
        if (!self.cs.joined)
            return self.ctlPrint(out, "ERR cannot record the change (see log)\n", .{});
        self.ctlPrint(out, "seeded: this node's files are now announced to the mesh\n", .{});
    }

    fn ctlMassdelete(self: *Daemon, out: *std.ArrayList(u8), do_resume: bool) void {
        if (!do_resume) {
            self.ctlPrint(out, "mass-delete guard: {s}\n", .{if (self.guard.latched) "LATCHED (local tombstones suppressed)" else "clear"});
            self.ctlPrint(out, "window: {d} deletes / {d}ms (trips at >= {d} deletes AND > 50% of the live tree)\n", .{
                self.guard.count, guard_mod.window_ms, guard_mod.floor,
            });
            return;
        }
        const was = self.guard.latched;
        self.guard.release(peer_mod.nowMs());
        // The rescan floor re-derives the suppressed deletes as honest
        // tombstones: an intentional rm -rf still converges, one
        // confirmation later.
        self.need_rescan = true;
        self.ctlPrint(out, "mass-delete guard released ({s}); rescan scheduled\n", .{if (was) "was latched" else "was not latched"});
    }

    fn ctlPeers(self: *Daemon, out: *std.ArrayList(u8)) void {
        for (self.peers.items) |p| {
            var abuf: [64]u8 = undefined;
            // D35 ack-horizon claim this member last made about us.
            var cbuf: [24]u8 = undefined;
            const claim: ?u64 = if (p.member) |m| m.claim else null;
            const claim_s: []const u8 = if (claim) |wm| std.fmt.bufPrint(&cbuf, "{d}", .{wm}) catch "?" else "-";
            const trust_s: []const u8 = if (plaintext) "none" else blk: {
                const tc = p.tls_conn orelse break :blk "-";
                break :blk if (tc.member == null) "-" else @tagName(tc.trust);
            };
            self.ctlPrint(out, "{s}\t{s}\t{s}\t{s}\twbuf={d}\tclaim={s}\tid={x}\ttrust={s}\n", .{
                p.name(),
                @tagName(p.state),
                if (p.outbound) "outbound" else "inbound",
                p.remoteText(&abuf),
                p.wbuf.items.len,
                claim_s,
                p.node_id,
                trust_s,
            });
        }
    }

    fn ctlBacklog(self: *Daemon, out: *std.ArrayList(u8)) void {
        self.comp.mutex.lock();
        const comp_jobs = self.comp.jobs.items.len;
        self.comp.mutex.unlock();
        self.ctlPrint(out, "journal pending: {d}\n", .{self.jr.pendingCount()});
        self.ctlPrint(out, "incoming fetches: {d}\n", .{self.incoming.count()});
        self.ctlPrint(out, "completion queue: {d}\n", .{comp_jobs});
    }

    fn ctlJournal(self: *Daemon, out: *std.ArrayList(u8)) void {
        self.ctlPrint(out, "pending: {d}\n", .{self.jr.pendingCount()});
        self.ctlPrint(out, "moves in flight: {d}\n", .{self.jr.moves.count()});
        self.ctlPrint(out, "echo markers: {d}\n", .{self.jr.echoes.count()});
        self.ctlPrint(out, "high_seq: {d}\n", .{self.jr.high_seq});
    }

    fn ctlResync(self: *Daemon, out: *std.ArrayList(u8)) void {
        var n: u64 = 0;
        for (self.peers.items) |p| {
            if (p.state == .ready) {
                // Operator-driven resync = the recovery valve: FULL pull,
                // so records whose content fetch once failed re-evaluate
                // (a watermark diff streams only new rows — see T15).
                self.sendResyncReq(p, true);
                n += 1;
            }
        }
        self.need_rescan = true; // local floor too
        self.ctlPrint(out, "resync requested: {d} peers, local rescan scheduled\n", .{n});
    }

    fn ctlConflictsList(self: *Daemon, out: *std.ArrayList(u8)) void {
        var dir = std.fs.cwd().openDir(self.inst.conflicts, .{ .iterate = true }) catch {
            out.appendSlice(self.alloc, "ERR cannot open conflicts dir\n") catch {};
            return;
        };
        defer dir.close();
        var it = dir.iterate();
        while (it.next() catch null) |ent| {
            const st = dir.statFile(ent.name) catch null;
            self.ctlPrint(out, "{s}\t{s}\t{d}\n", .{
                ent.name,
                @tagName(ent.kind),
                if (st) |s| s.size else 0,
            });
        }
    }

    fn ctlConflictsRestore(self: *Daemon, out: *std.ArrayList(u8), name: []const u8) void {
        // Quarantined names are "{path}.{ms-stamp}": restore strips the
        // stamp.  No echo marker: the rename INTO the tree is announced as
        // fresh local content (the operator's intent).
        if (!contentset.validRelPath(name)) {
            out.appendSlice(self.alloc, "ERR bad conflicts name\n") catch {};
            return;
        }
        const dot = std.mem.lastIndexOfScalar(u8, name, '.') orelse {
            out.appendSlice(self.alloc, "ERR name has no timestamp suffix\n") catch {};
            return;
        };
        const suffix = name[dot + 1 ..];
        if (suffix.len == 0) {
            out.appendSlice(self.alloc, "ERR name has no timestamp suffix\n") catch {};
            return;
        }
        for (suffix) |ch| {
            if (!std.ascii.isDigit(ch)) {
                out.appendSlice(self.alloc, "ERR name has no timestamp suffix\n") catch {};
                return;
            }
        }
        const target = name[0..dot];
        if (!contentset.validRelPath(target)) {
            out.appendSlice(self.alloc, "ERR bad restore target\n") catch {};
            return;
        }
        const src = std.fs.path.join(self.alloc, &.{ self.inst.conflicts, name }) catch return;
        defer self.alloc.free(src);
        const dst = std.fs.path.join(self.alloc, &.{ self.inst.root, target }) catch return;
        defer self.alloc.free(dst);
        if (std.fs.path.dirname(dst)) |dir| {
            const abs = std.fs.path.join(self.alloc, &.{ self.inst.root, dir }) catch return;
            defer self.alloc.free(abs);
            std.fs.cwd().makePath(abs) catch {};
        }
        posix.rename(src, dst) catch |err| {
            self.ctlPrint(out, "ERR restore failed: {s}\n", .{@errorName(err)});
            return;
        };
        self.ctlPrint(out, "restored {s} -> {s}\n", .{ name, target });
    }

    fn ctlConflictsPrune(self: *Daemon, out: *std.ArrayList(u8), filter: ?[]const u8) void {
        var dir = std.fs.cwd().openDir(self.inst.conflicts, .{ .iterate = true }) catch {
            out.appendSlice(self.alloc, "ERR cannot open conflicts dir\n") catch {};
            return;
        };
        defer dir.close();
        var pruned: u64 = 0;
        var it = dir.iterate();
        while (it.next() catch null) |ent| {
            if (filter) |f| {
                if (std.mem.indexOf(u8, ent.name, f) == null) continue;
            }
            if (ent.kind == .directory)
                dir.deleteTree(ent.name) catch continue
            else
                dir.deleteFile(ent.name) catch continue;
            pruned += 1;
        }
        self.ctlPrint(out, "pruned {d}\n", .{pruned});
    }
};

// ---- tests ----

const testing = std.testing;
const testpki = @import("testpki.zig");

/// A daemon without kernel module, DNS and worker threads, stepped by the
/// test.  Its memory comes from an arena, because a Daemon lives as long as
/// its process.
const TestNode = struct {
    arena: std.heap.ArenaAllocator,
    tmp: std.testing.TmpDir,
    cfg: config.Config,
    d: Daemon,

    fn create(pki: *testpki.Dir, name: []const u8, peers: []const []const u8) !*TestNode {
        const self = try std.heap.page_allocator.create(TestNode);
        self.arena = .init(std.heap.page_allocator);
        const a = self.arena.allocator();
        self.tmp = std.testing.tmpDir(.{});
        try self.tmp.dir.makeDir("tree");
        try self.tmp.dir.makeDir("state");
        const base = try self.tmp.dir.realpathAlloc(a, ".");
        self.cfg = .{
            .name = name,
            .replicated_path = try std.fmt.allocPrint(a, "{s}/tree", .{base}),
            .state_dir = try std.fmt.allocPrint(a, "{s}/state", .{base}),
        };
        if (!plaintext) {
            try pki.makeLeaf(name, .{ .san = try std.fmt.allocPrint(a, "DNS:{s}", .{name}) });
            self.cfg.tls_cert = try a.dupeZ(u8, try pkiPath(pki, a, name, "pem"));
            self.cfg.tls_key = try a.dupeZ(u8, try pkiPath(pki, a, name, "key"));
            self.cfg.tls_ca = try a.dupeZ(u8, try pkiPath(pki, a, "ca", "pem"));
            self.cfg.tls_ktls = false; // both ends share this host
        }
        const wake = try posix.pipe2(.{ .NONBLOCK = true, .CLOEXEC = true });
        self.d = try Daemon.init(a, &self.cfg, -1, wake[0], wake[1]);
        const d = &self.d;
        d.comp.inst = &d.inst;
        d.kq = kqueue();
        d.last_repush_ms = peer_mod.nowMs(); // there is no device to talk to
        d.tree_fsid = try installer.fsidOf(self.cfg.replicated_path);
        const st = try installer.statPath(self.cfg.replicated_path);
        try d.cs.indexRoot(d.tree_fsid, @intCast(st.ino));
        d.listen_fd = try server.listen(try server.parseHostPort("127.0.0.1:0"));
        d.stageChange(@intCast(d.listen_fd), c_event.EVFILT_READ, c_event.EV_ADD | c_event.EV_CLEAR, null);
        d.stageChange(@intCast(d.wake_rd), c_event.EVFILT_READ, c_event.EV_ADD | c_event.EV_CLEAR, null);
        for (peers) |p| try d.addMember(.{ .name = p, .port = 1 });
        return self;
    }

    fn pkiPath(pki: *testpki.Dir, a: Allocator, name: []const u8, ext: []const u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/{s}.{s}", .{ pki.path, name, ext });
    }

    fn destroy(self: *TestNode) void {
        const d = &self.d;
        for (d.peers.items) |p| p.deinit();
        d.reapDead();
        if (!plaintext) d.tls_ctx.deinit();
        for ([_]posix.fd_t{ d.kq, d.listen_fd, d.comp.kick_rd, d.comp.kick_wr }) |fd| posix.close(fd);
        d.cs.close();
        self.tmp.cleanup();
        self.arena.deinit();
        std.heap.page_allocator.destroy(self);
    }

    fn address(self: *TestNode) !std.net.Address {
        var addr = try std.net.Address.parseIp4("127.0.0.1", 0);
        var len: posix.socklen_t = addr.getOsSockLen();
        try posix.getsockname(self.d.listen_fd, &addr.any, &len);
        return addr;
    }

    /// Stand in for DNS: `other` has no TLSA records and this address.
    fn wire(self: *TestNode, other: *TestNode) !void {
        const m = self.d.table.find(other.cfg.name).?;
        m.tlsa = .none;
        m.tlsa_refresh_ms = std.math.maxInt(i64);
        for (self.d.peers.items) |p| {
            if (p.target != m or p.state != .closed) continue;
            p.addrs.items[0] = try other.address();
            p.addrs.len = 1;
            p.addr_next = 0;
            p.next_retry_ms = 0;
        }
    }

    fn ready(self: *TestNode) usize {
        var n: usize = 0;
        for (self.d.peers.items) |p| n += @intFromBool(p.state == .ready);
        return n;
    }

    /// Plain TCP connection to this node.
    fn connect(self: *TestNode) !posix.fd_t {
        const addr = try self.address();
        const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM, 0);
        errdefer posix.close(fd);
        try posix.connect(fd, &addr.any, addr.getOsSockLen());
        return fd;
    }
};

/// Step the nodes until nothing has happened for a while.
fn settle(nodes: []const *TestNode, ms: i64) void {
    const end = peer_mod.nowMs() + ms;
    while (peer_mod.nowMs() < end) {
        for (nodes) |n| n.d.loopOnce(2);
    }
}

fn linkedPair(pki: *testpki.Dir) ![2]*TestNode {
    const a = try TestNode.create(pki, "node-a", &.{"node-b"});
    errdefer a.destroy();
    const b = try TestNode.create(pki, "node-b", &.{"node-a"});
    errdefer b.destroy();
    try a.wire(b);
    try b.wire(a);
    settle(&.{ a, b }, 300);
    // Both dialed; one connection per pair survives.
    try testing.expectEqual(@as(usize, 1), a.ready());
    try testing.expectEqual(@as(usize, 1), b.ready());
    return .{ a, b };
}

test "blank nodes wait for a seeded one, then share its tree" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    try a.tmp.dir.makePath("tree/from-a");
    try b.tmp.dir.makePath("tree/from-b");
    settle(&.{ a, b }, 100);
    try testing.expect(!a.d.cs.joined and !b.d.cs.joined);
    try testing.expectEqual(@as(usize, 0), a.d.cs.map.count());

    var out: std.ArrayList(u8) = .empty;
    a.d.handleCtl("seed\n", &out);
    try testing.expect(std.mem.startsWith(u8, out.items, "seeded"));
    settle(&.{ a, b }, 800); // two journal debounce periods
    try testing.expect(a.d.cs.joined and b.d.cs.joined);
    try b.tmp.dir.access("tree/from-a", .{});
    try a.tmp.dir.access("tree/from-b", .{});

    out.clearRetainingCapacity();
    a.d.handleCtl("seed\n", &out);
    try testing.expect(std.mem.startsWith(u8, out.items, "ERR"));
}

test "a removed peer is cut off, and a re-added one holds tombstones back" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const d = &a.d;

    // A fetch from node-b has no other source; removing node-b leaves
    // the file queued for retry instead of forgetting it.
    const from_b = for (d.peers.items) |p| {
        if (p.state == .ready) break p;
    } else unreachable;
    const rec = contentset.Record{ .ver = .{ .origin = 9, .seq = 1 }, .journal_seq = 5 };
    d.startFetch(from_b, "f", rec.ver, 10, @splat(1), 0o644, 0, 0);
    try testing.expectEqual(@as(usize, 1), d.incoming.count());
    d.table.find("node-b").?.claim = 7;
    try testing.expect(Daemon.ackCovers(d, rec));

    var fresh = config.Config{};
    fresh.peers[0] = .{ .name = "node-c", .port = 1 };
    fresh.num_peers = 1;
    d.reloadPeers(&fresh);
    try testing.expectEqual(@as(usize, 0), a.ready());
    try testing.expectEqual(@as(usize, 1), d.incoming.count());
    try testing.expectEqual(@as(?*members.Member, null), d.table.find("node-b"));
    try testing.expect(!Daemon.ackCovers(d, rec)); // node-c has not claimed
    d.table.find("node-c").?.tlsa_refresh_ms = std.math.maxInt(i64);

    // node-b still knows node-a and keeps dialing, in vain.
    try b.wire(a);
    settle(&.{ a, b }, 200);
    try testing.expectEqual(@as(usize, 0), a.ready());

    fresh.peers[0] = .{ .name = "node-b", .port = 1 };
    d.reloadPeers(&fresh);
    try testing.expect(!Daemon.ackCovers(d, rec));
    try a.wire(b);
    settle(&.{ a, b }, 300);
    try testing.expectEqual(@as(usize, 1), a.ready());
}

test "certificates are replaced on reload only when the new ones are good" {
    if (plaintext) return error.SkipZigTest;
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const d = &a.d;
    const pool = try offload.Pool.create(testing.allocator, d.comp.wake_wr);
    defer pool.destroy();
    d.pool = pool;
    defer d.pool = null;
    const old = d.tls_ctx.ctx;

    var files = Daemon.tlsFiles(&a.cfg);
    files.cert = b.cfg.tls_cert;
    d.requestTlsLoad(files); // not this node's key
    settle(&.{ a, b }, 100);
    try testing.expect(d.tls_ctx.ctx == old);

    try pki.makeLeaf("node-a", .{ .san = "DNS:node-a" });
    d.requestTlsLoad(Daemon.tlsFiles(&a.cfg));
    settle(&.{ a, b }, 100);
    try testing.expect(d.tls_ctx.ctx != old);
    try testing.expectEqual(@as(usize, 1), a.ready()); // undisturbed

    // Without the old CA, node-b is no longer trusted.
    try pki.makeCa("ca2");
    try pki.concat("ca.pem", &.{"ca2.pem"});
    d.requestTlsLoad(Daemon.tlsFiles(&a.cfg));
    d.requestTlsLoad(Daemon.tlsFiles(&a.cfg)); // queued behind the first
    settle(&.{ a, b }, 100);
    try testing.expectEqual(@as(usize, 0), a.ready());
    try testing.expect(!d.tls_loading and d.tls_load_next == null);
    try a.wire(b);
    try b.wire(a);
    settle(&.{ a, b }, 200);
    try testing.expectEqual(@as(usize, 0), a.ready());
}

test "a stranger gets no HELLO, a deadline and a limited number of slots" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a = try TestNode.create(&pki, "node-a", &.{"node-b"});
    defer a.destroy();
    a.d.table.items.items[0].tlsa_refresh_ms = std.math.maxInt(i64);

    // An unencrypted HELLO, or in a plaintext build one of another version.
    {
        const fd = try a.connect();
        defer posix.close(fd);
        const frame = try protocol.encode(testing.allocator, .{ .hello = .{
            .proto = protocol.protocol_version + @intFromBool(plaintext),
            .node_id = 1,
            .name = "node-b",
        } });
        defer testing.allocator.free(frame);
        _ = try posix.write(fd, frame);
        settle(&.{a}, 50);
        try testing.expectEqual(@as(usize, 0), a.d.unauthenticatedCount());
        var buf: [512]u8 = undefined;
        const n = posix.read(fd, &buf) catch 0;
        if (!plaintext) try testing.expect(std.mem.indexOf(u8, buf[0..n], "node-a") == null);
    }

    var fds: [max_unauthenticated + 4]posix.fd_t = undefined;
    for (&fds) |*fd| {
        fd.* = try a.connect();
        a.d.loopOnce(2);
    }
    defer for (fds) |fd| posix.close(fd);
    settle(&.{a}, 50);
    try testing.expectEqual(max_unauthenticated, a.d.unauthenticatedCount());
    var abuf: [64]u8 = undefined;
    const last = a.d.peers.getLast();
    try testing.expect(std.mem.startsWith(u8, last.remoteText(&abuf), "127.0.0.1:"));

    const late = peer_mod.nowMs() + peer_mod.auth_timeout_ms;
    a.d.dropLatePeers(late - 5_000);
    try testing.expectEqual(max_unauthenticated, a.d.unauthenticatedCount());
    a.d.dropLatePeers(late);
    try testing.expectEqual(@as(usize, 0), a.d.unauthenticatedCount());
}

test "a failed TLSA refresh keeps the earlier answer" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a = try TestNode.create(&pki, "node-a", &.{"node-b"});
    defer a.destroy();
    const m = a.d.table.items.items[0];
    m.tlsa = .pending;
    const target = offload.Target{ .name = m.name, .port = m.port };
    const Case = struct { answer: members.Tlsa, want: std.meta.Tag(members.Tlsa), wait_ms: i64 };
    for ([_]Case{
        .{ .answer = .unavailable, .want = .unavailable, .wait_ms = tlsa_unavailable_ms },
        .{ .answer = .{ .records = .{} }, .want = .records, .wait_ms = tlsa_ttl_min_ms },
        .{ .answer = .unavailable, .want = .records, .wait_ms = tlsa_unavailable_ms },
        .{ .answer = .none, .want = .none, .wait_ms = tlsa_none_ms },
        .{ .answer = .unavailable, .want = .none, .wait_ms = tlsa_unavailable_ms },
    }) |case| {
        m.tlsa_in_flight = true;
        var answer = offload.TlsaAnswer{ .tlsa = case.answer };
        a.d.onTlsa(target, &answer, 1000);
        try testing.expectEqual(case.want, std.meta.activeTag(m.tlsa));
        try testing.expectEqual(1000 + case.wait_ms, m.tlsa_refresh_ms);
    }
}

test "incoming tried-list dedups and bounds source fallbacks" {
    const t = std.testing;
    var inc = Incoming{
        .ver = .{},
        .size = 0,
        .sha256 = [_]u8{0} ** 32,
        .mode = 0,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .deadline_ms = 0,
    };
    try t.expect(!inc.wasTried(100));
    try t.expectEqual(@as(u64, 0), inc.source());
    inc.markTried(100);
    try t.expect(inc.wasTried(100));
    try t.expect(!inc.wasTried(200));
    inc.markTried(100); // no duplicate growth
    try t.expectEqual(@as(u8, 1), inc.tried_n);
    inc.markTried(200);
    try t.expectEqual(@as(u64, 200), inc.source());
    // Bounded: never grows past max_peers.
    for (0..config.max_peers + 4) |i| inc.markTried(i + 1);
    try t.expectEqual(@as(u8, config.max_peers), inc.tried_n);
}

test "resync done holds the watermark behind a pending fetch" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    try b.d.cs.setJoined();

    const p = for (b.d.peers.items) |q| {
        if (q.state == .ready) break q;
    } else unreachable;
    const sender = p.node_id;
    try testing.expect(sender != 0);

    const entry = protocol.ResyncEntry{
        .ver = .{ .origin = sender, .seq = 1 },
        .is_dir = false,
        .state = .live,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "held.txt",
        .sha256 = [_]u8{0xaa} ** 32,
        .jseq = 7,
    };
    b.d.onResyncEntry(p, entry);
    try testing.expect(b.d.incoming.contains("held.txt"));
    b.d.onResyncDone(p, .{ .count = 1, .journal_head = 7 });

    // The entry's fetch has not finished, so the persisted watermark must
    // stay behind seq 7 (a diff from it must replay the entry after a crash).
    try testing.expect(b.d.cs.journalWm(sender) < 7);
    try testing.expectEqual(@as(u64, 6), b.d.cs.journalWm(sender));

    // Completing the fetch releases the hold and advances the watermark.
    b.d.upsertFromWire("held.txt", entry.ver, false, entry.mode, entry.size, 0, 0, entry.sha256);
    try testing.expectEqual(@as(u64, 7), b.d.cs.journalWm(sender));
}

test "full-pull entry without a journal seq holds the watermark until its fetch finishes" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    try b.d.cs.setJoined();

    const p = for (b.d.peers.items) |q| {
        if (q.state == .ready) break q;
    } else unreachable;
    const sender = p.node_id;
    const entry = protocol.ResyncEntry{
        .ver = .{ .origin = sender, .seq = 3 },
        .is_dir = false,
        .state = .live,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "full.txt",
        .sha256 = [_]u8{0xbb} ** 32,
        .jseq = 0,
    };
    b.d.onResyncEntry(p, entry);
    try testing.expect(b.d.incoming.contains("full.txt"));
    b.d.onResyncDone(p, .{ .count = 1, .journal_head = 9 });
    try testing.expectEqual(@as(u64, 0), b.d.cs.journalWm(sender));

    b.d.upsertFromWire("full.txt", entry.ver, false, entry.mode, entry.size, 0, 0, entry.sha256);
    try testing.expectEqual(@as(u64, 9), b.d.cs.journalWm(sender));
}

test "announce hold upgrades to the journal seq and a given-up fetch keeps it" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    try b.d.cs.setJoined();

    const p = for (b.d.peers.items) |q| {
        if (q.state == .ready) break q;
    } else unreachable;
    const sender = p.node_id;
    const ver = contentset.Version{ .origin = sender, .seq = 1 };
    const sha = [_]u8{0xcc} ** 32;
    b.d.onAnnounce(p, .{
        .ver = ver,
        .is_dir = false,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "ann.txt",
        .sha256 = sha,
    });
    try testing.expect(b.d.incoming.contains("ann.txt"));

    const entry = protocol.ResyncEntry{
        .ver = ver,
        .is_dir = false,
        .state = .live,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "ann.txt",
        .sha256 = sha,
        .jseq = 5,
    };
    b.d.onResyncEntry(p, entry);
    b.d.onResyncDone(p, .{ .count = 1, .journal_head = 5 });
    try testing.expectEqual(@as(u64, 4), b.d.cs.journalWm(sender));

    // Giving up the fetch leaves the hold in place.
    b.d.abortIncoming("ann.txt");
    try testing.expect(!b.d.incoming.contains("ann.txt"));
    try testing.expectEqual(@as(u64, 4), b.d.cs.journalWm(sender));

    // A winning tombstone supersedes the hold and lets the watermark pass.
    const tomb = protocol.Tombstone{
        .ver = .{ .origin = sender, .seq = 2 },
        .is_dir = false,
        .path = "ann.txt",
    };
    b.d.onTombstone(p, tomb);
    try testing.expectEqual(@as(u64, 5), b.d.cs.journalWm(sender));
}

test "an older resync entry still holds that peer's watermark" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a = try TestNode.create(&pki, "node-a", &.{"node-b"});
    defer a.destroy();
    const b = try TestNode.create(&pki, "node-b", &.{ "node-a", "node-c" });
    defer b.destroy();
    const c = try TestNode.create(&pki, "node-c", &.{"node-b"});
    defer c.destroy();
    try a.wire(b);
    try b.wire(a);
    try b.wire(c);
    try c.wire(b);
    settle(&.{ a, b, c }, 500);
    try b.d.cs.setJoined();

    const ma = b.d.table.find("node-a").?;
    const mc = b.d.table.find("node-c").?;
    var pa: ?*Peer = null;
    var pc: ?*Peer = null;
    for (b.d.peers.items) |q| {
        if (q.state != .ready) continue;
        if (q.member == ma) pa = q;
        if (q.member == mc) pc = q;
    }
    const p_a = pa orelse return error.NoPeerA;
    const p_c = pc orelse return error.NoPeerC;

    const sha = [_]u8{0xdd} ** 32;
    const va = contentset.Version{ .origin = a.d.cs.local_origin, .seq = 2 };
    const vc = contentset.Version{ .origin = c.d.cs.local_origin, .seq = 1 };
    b.d.onResyncEntry(p_a, .{
        .ver = va,
        .is_dir = false,
        .state = .live,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "x.bin",
        .sha256 = sha,
        .jseq = 10,
    });
    try testing.expect(b.d.incoming.contains("x.bin"));
    b.d.onResyncDone(p_a, .{ .count = 1, .journal_head = 10 });
    try testing.expectEqual(@as(u64, 9), b.d.cs.journalWm(p_a.node_id));

    // C's diff lists the older v1 while A's v2 fetch is still pending.
    b.d.onResyncEntry(p_c, .{
        .ver = vc,
        .is_dir = false,
        .state = .live,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "x.bin",
        .sha256 = sha,
        .jseq = 4,
    });
    b.d.onResyncDone(p_c, .{ .count = 1, .journal_head = 4 });
    try testing.expectEqual(@as(u64, 3), b.d.cs.journalWm(p_c.node_id));

    // Installing v2 supersedes C's v1 entry and releases both holds.
    b.d.upsertFromWire("x.bin", va, false, 0o644, 4096, 0, 0, sha);
    try testing.expectEqual(@as(u64, 10), b.d.cs.journalWm(p_a.node_id));
    try testing.expectEqual(@as(u64, 4), b.d.cs.journalWm(p_c.node_id));
}

fn readyPeerOf(node: *TestNode) *Peer {
    for (node.d.peers.items) |p| {
        if (p.state == .ready) return p;
    }
    unreachable;
}

test "small fetches run in parallel and the peer byte budget bounds requests" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x11} ** 32;

    var name_buf: [32]u8 = undefined;
    for (0..16) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "p-{d}", .{i});
        b.d.startFetch(p, name, .{ .origin = p.node_id, .seq = @intCast(i + 1) }, 64 * 1024, sha, 0o644, 0, 0);
    }
    try testing.expectEqual(@as(usize, 16), p.active_fetches.items.len);
    try testing.expect(p.fetch_outstanding <= b.d.peerFetchBudget());
    try testing.expectEqual(@as(u64, 16 * 64 * 1024), p.fetch_outstanding);
    var with_requests: usize = 0;
    var it = b.d.incoming.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.active and e.value_ptr.req_hi == 64 * 1024) with_requests += 1;
    }
    try testing.expectEqual(@as(usize, 16), with_requests);
}

test "active cap queues overflow and failure starts the next queued fetch" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x22} ** 32;

    var name_buf: [32]u8 = undefined;
    for (0..max_active_fetches_per_peer) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "a-{d}", .{i});
        b.d.startFetch(p, name, .{ .origin = p.node_id, .seq = @intCast(i + 1) }, 64, sha, 0o644, 0, 0);
    }
    b.d.startFetch(p, "overflow", .{ .origin = p.node_id, .seq = 500 }, 64, sha, 0o644, 0, 0);
    try testing.expectEqual(max_active_fetches_per_peer, p.active_fetches.items.len);
    try testing.expect(!b.d.incoming.getPtr("overflow").?.active);
    try testing.expect(b.d.incoming.getPtr("overflow").?.queue_node != none_u32);

    // A timer pass with no failure does not start the queued fetch.
    b.d.checkFetchDeadlines(peer_mod.nowMs());
    try testing.expect(!b.d.incoming.getPtr("overflow").?.active);

    // Failure of an active fetch frees a slot and starts the queued one.
    b.d.failFetch("a-0", p.node_id, "test");
    try testing.expect(b.d.incoming.getPtr("overflow").?.active);
    try testing.expectEqual(max_active_fetches_per_peer, p.active_fetches.items.len);
}

test "a large active fetch cannot starve a small one of the peer budget" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x33} ** 32;
    const big_ver = contentset.Version{ .origin = p.node_id, .seq = 1 };
    const small_ver = contentset.Version{ .origin = p.node_id, .seq = 2 };
    b.d.startFetch(p, "big", big_ver, 16 * 1024 * 1024, sha, 0o644, 0, 0);
    try testing.expectEqual(b.d.peerFetchBudget(), p.fetch_outstanding);
    b.d.startFetch(p, "small", small_ver, 64, sha, 0o644, 0, 0);
    try testing.expect(!b.d.incoming.getPtr("small").?.active or b.d.incoming.getPtr("small").?.req_hi == 0);

    const chunk = try testing.allocator.alloc(u8, 1024 * 1024);
    defer testing.allocator.free(chunk);
    @memset(chunk, 0);
    b.d.onFetchData(p, .{ .ver = big_ver, .offset = 0, .path = "big", .data = chunk });

    const small = b.d.incoming.getPtr("small").?;
    try testing.expect(small.req_hi > 0);
    try testing.expect(p.fetch_outstanding <= b.d.peerFetchBudget());
    try testing.expect(b.d.incoming.getPtr("big").?.req_hi < 16 * 1024 * 1024);
}

test "peer silence counts any received bytes, not only fetch bytes" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const peer_a = readyPeerOf(a);
    const p = readyPeerOf(b);
    b.d.rdc_enabled = false;
    const sha = [_]u8{0x45} ** 32;
    b.d.startFetch(p, "quiet", .{ .origin = p.node_id, .seq = 1 }, 1024 * 1024, sha, 0o644, 0, 0);
    const now = peer_mod.nowMs();
    p.last_rx_ms = now - fetch_timeout_ms - 1;
    const before = p.rx_bytes_total;
    a.d.pushTo(peer_a, .{ .wm_echo = .{ .journal_wm = 1 } });
    var waited: usize = 0;
    while (p.rx_bytes_total == before and waited < 100) : (waited += 1) settle(&.{b}, 10);
    try testing.expect(p.rx_bytes_total > before);
    b.d.checkFetchDeadlines(peer_mod.nowMs());
    try testing.expect(p.state == .ready);
}

test "single fetch waits past the sender queue bound before failing" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x46} ** 32;
    b.d.startFetch(p, "bound", .{ .origin = p.node_id, .seq = 1 }, 4 * 1024 * 1024, sha, 0o644, 0, 0);
    const now = peer_mod.nowMs();
    p.last_rx_ms = now;
    b.d.incoming.getPtr("bound").?.deadline_ms = now - 1;
    const bound: u64 = fetch_answer_queue_bound;
    p.rx_bytes_total = b.d.incoming.getPtr("bound").?.progress_rx_bytes + bound;
    b.d.checkFetchDeadlines(now);
    try testing.expect(b.d.incoming.getPtr("bound").?.active);
    p.rx_bytes_total = b.d.incoming.getPtr("bound").?.progress_rx_bytes + bound + 1;
    b.d.checkFetchDeadlines(now);
    try testing.expect(!b.d.incoming.getPtr("bound").?.active);
    try testing.expect(b.d.incoming.getPtr("bound") != null);
}

test "active fetch waiting for peer budget does not hit the stall bound" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x49} ** 32;
    b.d.startFetch(p, "big", .{ .origin = p.node_id, .seq = 1 }, 16 * 1024 * 1024, sha, 0o644, 0, 0);
    try testing.expectEqual(b.d.peerFetchBudget(), p.fetch_outstanding);
    b.d.startFetch(p, "waiting", .{ .origin = p.node_id, .seq = 2 }, 64, sha, 0o644, 0, 0);
    const waiting = b.d.incoming.getPtr("waiting").?;
    try testing.expect(waiting.active);
    try testing.expectEqual(@as(u64, 0), waiting.outstanding);
    const now = peer_mod.nowMs();
    waiting.deadline_ms = now - 1;
    p.last_rx_ms = now;
    p.rx_bytes_total = waiting.progress_rx_bytes + fetch_answer_queue_bound + 1;
    b.d.checkFetchDeadlines(now);
    try testing.expect(b.d.incoming.getPtr("waiting").?.active);
}

test "source fallback waits for the announcing peer instead of an unknown peer" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a = try TestNode.create(&pki, "node-a", &.{"node-b"});
    defer a.destroy();
    const b = try TestNode.create(&pki, "node-b", &.{ "node-a", "node-c" });
    defer b.destroy();
    const c = try TestNode.create(&pki, "node-c", &.{"node-b"});
    defer c.destroy();
    try a.wire(b);
    try b.wire(a);
    try b.wire(c);
    try c.wire(b);
    settle(&.{ a, b, c }, 500);
    b.d.rdc_enabled = false;

    const ma = b.d.table.find("node-a").?;
    const mc = b.d.table.find("node-c").?;
    var pa: ?*Peer = null;
    var pc: ?*Peer = null;
    for (b.d.peers.items) |q| {
        if (q.state != .ready) continue;
        if (q.member == ma) pa = q;
        if (q.member == mc) pc = q;
    }
    const peer_a = pa orelse return error.NoPeerA;
    const peer_c = pc orelse return error.NoPeerC;
    const sha = [_]u8{0x47} ** 32;
    var name_buf: [32]u8 = undefined;
    for (0..max_active_fetches_per_peer) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "fill-{d}", .{i});
        b.d.startFetch(peer_a, name, .{ .origin = peer_a.node_id, .seq = @intCast(i + 1) }, 64, sha, 0o644, 0, 0);
    }
    try testing.expectEqual(max_active_fetches_per_peer, peer_a.active_fetches.items.len);
    b.d.startFetch(peer_a, "unknown", .{ .origin = peer_a.node_id, .seq = 500 }, 64, sha, 0o644, 0, 0);
    try testing.expect(!b.d.incoming.getPtr("unknown").?.active);
    try testing.expect(b.d.incoming.getPtr("unknown").?.queue_node != none_u32);
    try testing.expectEqual(@as(usize, 0), peer_c.active_fetches.items.len);

    const known_ver = contentset.Version{ .origin = peer_a.node_id, .seq = 501 };
    try peer_c.addWmHold("known", 0, known_ver);
    b.d.startFetch(peer_a, "known", known_ver, 64, sha, 0o644, 0, 0);
    try testing.expect(b.d.incoming.getPtr("known").?.active);
    try testing.expect(b.d.incoming.getPtr("known").?.source() == peer_c.node_id);
    try testing.expectEqual(@as(usize, 1), peer_c.active_fetches.items.len);
}

test "queue work per completed fetch does not scale with queued entries" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x48} ** 32;
    var name_buf: [32]u8 = undefined;
    for (0..max_active_fetches_per_peer - 1) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "fill-a-{d}", .{i});
        b.d.startFetch(p, name, .{ .origin = p.node_id, .seq = @intCast(i + 1) }, 64, sha, 0o644, 0, 0);
    }
    b.d.startFetch(p, "blocked", .{ .origin = p.node_id, .seq = 1000 }, 64, sha, 0o644, 0, 0);
    b.d.failFetch("blocked", p.node_id, "test");
    try testing.expect(b.d.incoming.getPtr("blocked").?.retry_index != none_u32);
    b.d.startFetch(p, "fill-z", .{ .origin = p.node_id, .seq = 1001 }, 64, sha, 0o644, 0, 0);
    try testing.expectEqual(max_active_fetches_per_peer, p.active_fetches.items.len);
    const tcheck = peer_mod.nowMs();

    var added: usize = 0;
    while (added < 1000) : (added += 1) {
        const name = try std.fmt.bufPrint(&name_buf, "q-{d}", .{added});
        b.d.startFetch(p, name, .{ .origin = p.node_id, .seq = @intCast(2000 + added) }, 64, sha, 0o644, 0, 0);
    }

    const Measure = struct {
        fn complete(bn: *TestNode, now: i64, count: usize) i128 {
            const peer = readyPeerOf(bn);
            var buf: [contentset.max_path_len]u8 = undefined;
            const t0 = std.time.nanoTimestamp();
            var done: usize = 0;
            for (0..count) |_| {
                if (peer.active_fetches.items.len == 0) break;
                const src = peer.active_fetches.items[0];
                if (src.len > buf.len) break;
                @memcpy(buf[0..src.len], src);
                const len = src.len;
                _ = bn.d.nextTimeout(now);
                bn.d.checkFetchDeadlines(now);
                bn.d.abortIncoming(buf[0..len]);
                done += 1;
            }
            return @divTrunc(std.time.nanoTimestamp() - t0, @as(i128, @intCast(done)));
        }
    };
    const small_ns = Measure.complete(b, tcheck, 1000);
    try testing.expect(b.d.incoming.getPtr("blocked").?.retry_index != none_u32);

    while (added < 201_000) : (added += 1) {
        const name = try std.fmt.bufPrint(&name_buf, "q-{d}", .{added});
        b.d.startFetch(p, name, .{ .origin = p.node_id, .seq = @intCast(2000 + added) }, 64, sha, 0o644, 0, 0);
    }
    try testing.expectEqual(@as(usize, 200_000), b.d.source_queues.get(p.node_id).?.count);
    const big_ns = Measure.complete(b, tcheck, 1000);
    try testing.expect(b.d.incoming.getPtr("blocked").?.retry_index != none_u32);
    std.debug.print("queue work per completion: 1000={d}ns 200000={d}ns\n", .{ small_ns, big_ns });
    try testing.expect(big_ns <= small_ns * 5 + 20_000);
}

test "slow peer waits longer than 30s without abort; silence and starvation fail bounded" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x44} ** 32;
    b.d.startFetch(p, "s1", .{ .origin = p.node_id, .seq = 1 }, 1024 * 1024, sha, 0o644, 0, 0);
    b.d.startFetch(p, "s2", .{ .origin = p.node_id, .seq = 2 }, 1024 * 1024, sha, 0o644, 0, 0);
    try testing.expectEqual(@as(usize, 2), p.active_fetches.items.len);

    const now = peer_mod.nowMs();
    p.rx_bytes_total = b.d.incoming.getPtr("s1").?.progress_rx_bytes + 1024 * 1024;
    p.last_rx_ms = now;
    b.d.incoming.getPtr("s1").?.deadline_ms = now - 1;
    b.d.incoming.getPtr("s2").?.deadline_ms = now - 1;
    b.d.checkFetchDeadlines(now);
    try testing.expect(b.d.incoming.getPtr("s1").?.active);
    try testing.expect(b.d.incoming.getPtr("s2").?.active);

    // Peer delivered more than the sender queue bound for s1; s2's own
    // deadline is still fresh, so only s1 fails.
    const s1 = b.d.incoming.getPtr("s1").?;
    b.d.incoming.getPtr("s2").?.deadline_ms = now + 10_000;
    p.rx_bytes_total = s1.progress_rx_bytes + fetch_answer_queue_bound + 1;
    p.last_rx_ms = now;
    b.d.checkFetchDeadlines(now);
    try testing.expect(!b.d.incoming.getPtr("s1").?.active);
    try testing.expect(b.d.incoming.getPtr("s1") != null);
    try testing.expect(b.d.incoming.getPtr("s2").?.active);

    // Peer silent: no bytes of any kind for 30s drops and retries s2.
    p.last_rx_ms = now - fetch_timeout_ms - 1;
    p.owed_since_ms = now - fetch_timeout_ms - 1;
    b.d.checkFetchDeadlines(now);
    try testing.expect(p.state == .closed);
    try testing.expect(b.d.incoming.get("s2") != null);
    try testing.expect(!b.d.incoming.get("s2").?.active);
}

fn testManifestRaw(entries: []const u32) ![]u8 {
    var raw: std.ArrayList(u8) = .empty;
    errdefer raw.deinit(testing.allocator);
    for (entries, 0..) |len, i| {
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, len, .big);
        try raw.appendSlice(testing.allocator, &hdr);
        var h: [rdc.hash_len]u8 = undefined;
        @memset(&h, @intCast((i * 17 + 1) & 0xff));
        try raw.appendSlice(testing.allocator, &h);
    }
    return raw.toOwnedSlice(testing.allocator);
}

test "manifest duplicate, heartbeat and restarted late frames are tolerated" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const p = readyPeerOf(b);
    b.d.rdc_enabled = true;
    b.d.rdc_min = 64 * 1024;
    const sha = [_]u8{0x55} ** 32;
    const ver = contentset.Version{ .origin = p.node_id, .seq = 10 };
    const size: u64 = 128 * 1024;
    b.d.startFetch(p, "m.bin", ver, size, sha, 0o644, 0, 0);
    try testing.expect(b.d.incoming.getPtr("m.bin").?.active);
    try testing.expect(b.d.incoming.getPtr("m.bin").?.rdc != null);
    try testing.expect(!b.d.incoming.getPtr("m.bin").?.restarted);

    const raw1 = try testManifestRaw(&.{64 * 1024});
    defer testing.allocator.free(raw1);
    const m1 = protocol.Manifest{
        .ver = ver,
        .path = "m.bin",
        .total_size = size,
        .start_off = 0,
        .entries_raw = raw1,
    };
    b.d.onManifest(p, m1);
    {
        const inc = b.d.incoming.getPtr("m.bin").?;
        try testing.expectEqual(@as(u64, 64 * 1024), inc.rdc.?.manifest_cursor);
        try testing.expectEqual(@as(usize, 1), inc.rdc.?.segs.items.len);
        try testing.expect(!inc.rdc.?.manifest_done);
        inc.deadline_ms = 0;
    }

    // Duplicate frame below the cursor is ignored, not appended.
    b.d.onManifest(p, m1);
    {
        const inc = b.d.incoming.getPtr("m.bin").?;
        try testing.expectEqual(@as(u64, 64 * 1024), inc.rdc.?.manifest_cursor);
        try testing.expectEqual(@as(usize, 1), inc.rdc.?.segs.items.len);
        try testing.expect(inc.deadline_ms > 0);
        try testing.expect(p.state == .ready);
        inc.deadline_ms = 0;
    }

    // Zero-entry keepalive keeps the fetch alive and never finishes it.
    b.d.onManifest(p, .{
        .ver = ver,
        .path = "m.bin",
        .total_size = size,
        .start_off = 0,
        .entries_raw = &.{},
    });
    {
        const inc = b.d.incoming.getPtr("m.bin").?;
        try testing.expectEqual(@as(u64, 64 * 1024), inc.rdc.?.manifest_cursor);
        try testing.expectEqual(@as(usize, 1), inc.rdc.?.segs.items.len);
        try testing.expect(!inc.rdc.?.manifest_done);
        try testing.expect(inc.deadline_ms > 0);
        try testing.expect(p.state == .ready);
    }

    // Fail and retry on the same peer: a late frame above the new cursor is
    // ignored because the fetch restarted.
    b.d.failFetch("m.bin", p.node_id, "test restart");
    try testing.expect(!b.d.incoming.getPtr("m.bin").?.active);
    const retry_at = b.d.incoming.getPtr("m.bin").?.retry_at_ms;
    try testing.expect(retry_at > 0);
    b.d.checkFetchDeadlines(retry_at);
    {
        const inc = b.d.incoming.getPtr("m.bin").?;
        try testing.expect(inc.active);
        try testing.expect(inc.rdc != null);
        try testing.expect(inc.rdc.?.restarted);
        try testing.expectEqual(@as(u64, 0), inc.rdc.?.manifest_cursor);
        try testing.expectEqual(@as(usize, 0), inc.rdc.?.segs.items.len);
    }
    const raw2 = try testManifestRaw(&.{64 * 1024});
    defer testing.allocator.free(raw2);
    b.d.onManifest(p, .{
        .ver = ver,
        .path = "m.bin",
        .total_size = size,
        .start_off = 64 * 1024,
        .entries_raw = raw2,
    });
    {
        const inc = b.d.incoming.getPtr("m.bin").?;
        try testing.expect(p.state == .ready);
        try testing.expect(inc.rdc != null);
        try testing.expectEqual(@as(u64, 0), inc.rdc.?.manifest_cursor);
        try testing.expectEqual(@as(usize, 0), inc.rdc.?.segs.items.len);
    }

    const rawfull = try testManifestRaw(&.{ 64 * 1024, 64 * 1024 });
    defer testing.allocator.free(rawfull);
    b.d.onManifest(p, .{
        .ver = ver,
        .path = "m.bin",
        .total_size = size,
        .start_off = 0,
        .entries_raw = rawfull,
    });
    {
        const inc = b.d.incoming.getPtr("m.bin").?;
        try testing.expect(inc.rdc.?.manifest_done);
        try testing.expectEqual(size, inc.rdc.?.manifest_cursor);
    }
}

test "manifest frames above the cursor without a restart drop the connection" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const p = readyPeerOf(b);
    b.d.rdc_enabled = true;
    b.d.rdc_min = 64 * 1024;
    const sha = [_]u8{0x66} ** 32;
    const ver = contentset.Version{ .origin = p.node_id, .seq = 1 };
    const size: u64 = 128 * 1024;
    b.d.startFetch(p, "d.bin", ver, size, sha, 0o644, 0, 0);
    const raw = try testManifestRaw(&.{64 * 1024});
    defer testing.allocator.free(raw);
    b.d.onManifest(p, .{
        .ver = ver,
        .path = "d.bin",
        .total_size = size,
        .start_off = 1,
        .entries_raw = raw,
    });
    try testing.expect(p.state == .closed);
}

test "malformed manifest frames still drop even below the cursor" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const p = readyPeerOf(b);
    b.d.rdc_enabled = true;
    b.d.rdc_min = 64 * 1024;
    const sha = [_]u8{0x77} ** 32;
    const ver = contentset.Version{ .origin = p.node_id, .seq = 2 };
    const size: u64 = 128 * 1024;
    b.d.startFetch(p, "x.bin", ver, size, sha, 0o644, 0, 0);
    const raw1 = try testManifestRaw(&.{64 * 1024});
    defer testing.allocator.free(raw1);
    b.d.onManifest(p, .{
        .ver = ver,
        .path = "x.bin",
        .total_size = size,
        .start_off = 0,
        .entries_raw = raw1,
    });
    try testing.expect(p.state == .ready);
    const rawbad = try testManifestRaw(&.{ 64 * 1024, 64 * 1024, 1 });
    defer testing.allocator.free(rawbad);
    b.d.onManifest(p, .{
        .ver = ver,
        .path = "x.bin",
        .total_size = size,
        .start_off = 0,
        .entries_raw = rawbad,
    });
    try testing.expect(p.state == .closed);
}

test "sender heartbeats pending manifest cuts without finishing them" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const peer_a = readyPeerOf(a); // A -> B, id = B
    const peer_b = readyPeerOf(b); // B -> A, id = A
    b.d.rdc_enabled = true;
    b.d.rdc_min = 64 * 1024;
    const sha = [_]u8{0x88} ** 32;
    const ver = contentset.Version{ .origin = peer_b.node_id, .seq = 6 };
    const size: u64 = 128 * 1024;
    b.d.startFetch(peer_b, "hb.bin", ver, size, sha, 0o644, 0, 0);
    try testing.expect(b.d.incoming.getPtr("hb.bin").?.rdc != null);
    b.d.incoming.getPtr("hb.bin").?.deadline_ms = 1;

    try a.d.addInflight("hb.bin", ver, size, peer_a.node_id);
    defer a.d.freeInflight("hb.bin");
    const now = peer_mod.nowMs();
    a.d.manifest_inflight.getPtr("hb.bin").?.waiters.items[0].last_ms = now - manifest_heartbeat_ms;
    a.d.sendManifestHeartbeats(now);
    try testing.expect(a.d.manifest_inflight.getPtr("hb.bin").?.waiters.items[0].last_ms >= now);

    // Only B runs: it reads the heartbeat while A never processes B's
    // CHUNK_REQ.
    settle(&.{b}, 100);
    const inc = b.d.incoming.getPtr("hb.bin").?;
    try testing.expect(inc.active);
    try testing.expectEqual(@as(u64, 0), inc.rdc.?.manifest_cursor);
    try testing.expect(!inc.rdc.?.manifest_done);
    try testing.expect(inc.deadline_ms > 1);
}

test "manifest cut failure NACKs waiters and downgrades to a whole-file pull" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const peer_a = readyPeerOf(a);
    const peer_b = readyPeerOf(b);
    b.d.rdc_enabled = true;
    b.d.rdc_min = 64 * 1024;
    const sha = [_]u8{0x99} ** 32;
    const ver = contentset.Version{ .origin = peer_b.node_id, .seq = 7 };
    const size: u64 = 128 * 1024;
    b.d.startFetch(peer_b, "nf.bin", ver, size, sha, 0o644, 0, 0);
    try testing.expect(b.d.incoming.getPtr("nf.bin").?.rdc != null);

    try a.d.addInflight("nf.bin", ver, size, peer_a.node_id);
    var res = ManifestResult{
        .job = .{
            .path = try a.d.alloc.dupe(u8, "nf.bin"),
            .abs = try a.d.alloc.dupe(u8, "/nonexistent"),
            .ver = ver,
        },
        .err = error.InputOutput,
    };
    a.d.onManifestReady(&res);
    settle(&.{b}, 100);

    const inc = b.d.incoming.getPtr("nf.bin").?;
    try testing.expect(inc.rdc == null);
    try testing.expect(inc.rdc_disabled);
    try testing.expect(inc.active);
    try testing.expect(peer_b.state == .ready);
}

test "sender serves fetch data while another path's manifest cut is pending" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const peer_a = readyPeerOf(a);
    const peer_b = readyPeerOf(b);
    const sha = [_]u8{0xaa} ** 32;
    const ver = contentset.Version{ .origin = peer_a.node_id, .seq = 11 };
    const cut_ver = contentset.Version{ .origin = peer_a.node_id, .seq = 12 };
    try a.tmp.dir.writeFile(.{ .sub_path = "tree/small.bin", .data = "hello served fetch" });
    a.d.upsertFromWire("small.bin", ver, false, 0o644, 19, 0, 0, sha);
    try a.d.addInflight("cut.bin", cut_ver, 100, peer_a.node_id);
    a.d.onMessage(peer_a, .{ .fetch_req = .{
        .ver = ver,
        .offset = 1,
        .len = 10,
        .path = "small.bin",
    } });
    settle(&.{b}, 50);
    try testing.expect(peer_b.rx_bytes_total > 0);
    a.d.freeInflight("cut.bin");
}

test "retrying a failed fetch works without reconnect and advances the watermark" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    try b.d.cs.setJoined();
    const p = readyPeerOf(b);
    const sender = p.node_id;
    const sha = [_]u8{0xab} ** 32;
    const ver = contentset.Version{ .origin = sender, .seq = 1 };
    const entry = protocol.ResyncEntry{
        .ver = ver,
        .is_dir = false,
        .state = .live,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "retry.txt",
        .sha256 = sha,
        .jseq = 7,
    };
    b.d.onResyncEntry(p, entry);
    try testing.expect(b.d.incoming.getPtr("retry.txt").?.active);
    b.d.onResyncDone(p, .{ .count = 1, .journal_head = 7 });
    try testing.expectEqual(@as(u64, 6), b.d.cs.journalWm(sender));

    // Source NACK-missing: the only peer is marked tried and the fetch
    // waits for the capped retry delay instead of dropping the peer.
    b.d.onMessage(p, .{ .nack = .{ .ver = ver, .code = Daemon.nack_missing, .path = "retry.txt" } });
    {
        const inc = b.d.incoming.getPtr("retry.txt").?;
        try testing.expect(!inc.active);
        try testing.expect(inc.retry_at_ms > 0);
    }
    try testing.expectEqual(@as(usize, 1), b.ready());
    try testing.expect(p.state == .ready);
    try testing.expectEqual(@as(u64, 6), b.d.cs.journalWm(sender));

    const retry_at = b.d.incoming.getPtr("retry.txt").?.retry_at_ms;
    b.d.checkFetchDeadlines(retry_at);
    {
        const inc = b.d.incoming.getPtr("retry.txt").?;
        try testing.expect(inc.active);
        try testing.expectEqual(@as(usize, 1), p.active_fetches.items.len);
        try testing.expectEqual(@as(u64, 1), inc.retries);
    }
    try testing.expectEqual(@as(usize, 1), b.ready());
    try testing.expect(p == readyPeerOf(b));

    // Applying the retried version releases the resync hold.
    b.d.upsertFromWire("retry.txt", ver, false, entry.mode, entry.size, 0, 0, sha);
    try testing.expectEqual(@as(u64, 7), b.d.cs.journalWm(sender));
    try testing.expect(!b.d.incoming.contains("retry.txt"));
}

test "rename retargets an active fetch instead of cancelling it" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0xcd} ** 32;
    const old_ver = contentset.Version{ .origin = p.node_id, .seq = 1 };
    const new_ver = contentset.Version{ .origin = p.node_id, .seq = 2 };
    b.d.startFetch(p, "old.txt", old_ver, 4096, sha, 0o600, 123, 456);
    try testing.expect(b.d.incoming.getPtr("old.txt").?.active);

    try p.noteRemoteMove(1, "old.txt", new_ver, false, peer_mod.nowMs());
    b.d.onMoveTo(p, .{ .ver = new_ver, .is_dir = false, .cookie = 1, .path = "new.txt" });
    try testing.expect(!b.d.incoming.contains("old.txt"));
    const inc = b.d.incoming.getPtr("new.txt") orelse return error.NoRetargetedFetch;
    try testing.expect(inc.active);
    try testing.expect(inc.ver.eql(new_ver));
    try testing.expectEqual(@as(u64, 4096), inc.size);
    try testing.expectEqual(sha, inc.sha256);
    try testing.expectEqual(@as(u16, 0o600), inc.mode);
    try testing.expectEqual(@as(i64, 123), inc.mtime_sec);
    try testing.expectEqual(@as(u32, 456), inc.mtime_nsec);
    try testing.expectEqual(@as(usize, 1), p.active_fetches.items.len);
    try testing.expect(std.mem.eql(u8, p.active_fetches.items[0], "new.txt"));
}

test "rename retargets a queued fetch and a tombstone cancels it" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0xde} ** 32;
    var name_buf: [32]u8 = undefined;
    for (0..max_active_fetches_per_peer) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "f-{d}", .{i});
        b.d.startFetch(p, name, .{ .origin = p.node_id, .seq = @intCast(i + 10) }, 64, sha, 0o644, 0, 0);
    }
    try testing.expectEqual(max_active_fetches_per_peer, p.active_fetches.items.len);
    const old_ver = contentset.Version{ .origin = p.node_id, .seq = 1 };
    const new_ver = contentset.Version{ .origin = p.node_id, .seq = 2 };
    b.d.startFetch(p, "oldq", old_ver, 4096, sha, 0o640, 77, 88);
    try testing.expect(!b.d.incoming.getPtr("oldq").?.active);
    try testing.expect(b.d.incoming.getPtr("oldq").?.queue_node != none_u32);

    try p.noteRemoteMove(2, "oldq", new_ver, false, peer_mod.nowMs());
    b.d.onMoveTo(p, .{ .ver = new_ver, .is_dir = false, .cookie = 2, .path = "newq" });
    try testing.expect(!b.d.incoming.contains("oldq"));
    const inc = b.d.incoming.getPtr("newq") orelse return error.NoRetargetedQueue;
    try testing.expect(!inc.active);
    try testing.expect(inc.queue_node != none_u32);
    try testing.expect(inc.ver.eql(new_ver));
    try testing.expectEqual(@as(u64, 4096), inc.size);
    try testing.expectEqual(sha, inc.sha256);
    try testing.expectEqual(@as(u16, 0o640), inc.mode);
    try testing.expectEqual(@as(i64, 77), inc.mtime_sec);
    try testing.expectEqual(@as(u32, 88), inc.mtime_nsec);

    b.d.onTombstone(p, .{
        .ver = .{ .origin = p.node_id, .seq = 99 },
        .is_dir = false,
        .path = "newq",
    });
    try testing.expect(!b.d.incoming.contains("newq"));
}

test "the fetch queue is unbounded metadata and reports queued and active gauges" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0xef} ** 32;
    const total = 9000;
    var name_buf: [32]u8 = undefined;
    for (0..total) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "q-{d}", .{i});
        b.d.startFetch(p, name, .{ .origin = p.node_id, .seq = @intCast(i + 1) }, 64, sha, 0o644, 0, 0);
    }
    try testing.expectEqual(@as(usize, total), b.d.incoming.count());
    try testing.expectEqual(max_active_fetches_per_peer, p.active_fetches.items.len);
    var queued: usize = 0;
    var it = b.d.incoming.iterator();
    while (it.next()) |e| {
        if (!e.value_ptr.active and !e.value_ptr.completing and e.value_ptr.queue_node != none_u32) queued += 1;
    }
    try testing.expectEqual(@as(usize, total - max_active_fetches_per_peer), queued);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(b.d.alloc);
    b.d.handleCtl("metrics\n", &out);
    try testing.expect(std.mem.indexOf(u8, out.items, "brfs_fetch_queued{node=\"node-b\"} 8872\n") != null);
    try testing.expect(std.mem.indexOf(u8, out.items, "brfs_fetch_active{node=\"node-b\"} 128\n") != null);
}

test "queued and active fetches survive a peer disconnect" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0xfa} ** 32;
    var name_buf: [32]u8 = undefined;
    for (0..max_active_fetches_per_peer + 1) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "d-{d}", .{i});
        b.d.startFetch(p, name, .{ .origin = p.node_id, .seq = @intCast(i + 1) }, 64, sha, 0o644, 0, 0);
    }
    try testing.expectEqual(@as(usize, max_active_fetches_per_peer), p.active_fetches.items.len);
    try testing.expect(!b.d.incoming.getPtr("d-128").?.active);
    try testing.expect(b.d.incoming.getPtr("d-128").?.queue_node != none_u32);

    b.d.dropPeer(p, peer_mod.nowMs(), "test link down");
    try testing.expect(p.state == .closed);
    try testing.expectEqual(@as(usize, max_active_fetches_per_peer + 1), b.d.incoming.count());
    try testing.expect(!b.d.incoming.getPtr("d-0").?.active);
    try testing.expect(b.d.incoming.getPtr("d-0").?.queue_node != none_u32);
    try testing.expect(!b.d.incoming.getPtr("d-128").?.active);
    try testing.expect(b.d.incoming.getPtr("d-128").?.queue_node != none_u32);
}

// ---- review follow-up tests ----

fn finishTestInstalls(node: *TestNode) void {
    while (node.d.comp.popJob()) |job| switch (job) {
        .complete => |j| {
            var jj = j;
            var err0: ?anyerror = null;
            if (node.d.inst.finishComplete(&jj)) |_| {} else |e| err0 = e;
            node.d.comp.pushResult(.{ .complete = .{ .job = jj, .err = err0 } });
        },
        else => {},
    };
    node.d.drainCompletions();
}

test "review: failed fetch retry delay grows with progress and resets on a new version" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const data = [_]u8{0x5a} ** 4096;
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&data, &sha, .{});
    const ver = contentset.Version{ .origin = p.node_id, .seq = 1 };
    const delays = [_]i64{ 1000, 2000, 4000, 8000, 16000, 30000, 30000 };

    b.d.startFetch(p, "bad.bin", ver, data.len, sha, 0o644, 0, 0);
    for (delays) |want| {
        const inc = b.d.incoming.getPtr("bad.bin") orelse return error.MissingFetch;
        try testing.expect(inc.active);
        b.d.onFetchData(p, .{ .ver = ver, .offset = 0, .path = "bad.bin", .data = data[0..1024] });
        const before = peer_mod.nowMs();
        b.d.failFetch("bad.bin", p.node_id, "install failed");
        const failed = b.d.incoming.getPtr("bad.bin") orelse return error.MissingFailedFetch;
        const got = failed.retry_at_ms - before;
        try testing.expect(got >= want - 5 and got <= want + 500);
        const at = failed.retry_at_ms;
        b.d.processRetries(at);
        try testing.expect(b.d.incoming.getPtr("bad.bin").?.active);
    }

    const ver2 = contentset.Version{ .origin = p.node_id, .seq = 2 };
    b.d.startFetch(p, "bad.bin", ver2, data.len, sha, 0o644, 0, 0);
    try testing.expect(b.d.incoming.getPtr("bad.bin").?.active);
    b.d.onFetchData(p, .{ .ver = ver2, .offset = 0, .path = "bad.bin", .data = data[0..1024] });
    const before2 = peer_mod.nowMs();
    b.d.failFetch("bad.bin", p.node_id, "install failed");
    const failed2 = b.d.incoming.getPtr("bad.bin") orelse return error.MissingFailedFetch2;
    const got2 = failed2.retry_at_ms - before2;
    try testing.expect(got2 >= 995 and got2 <= 1500);
}

test "REVIEW a fetch copying local chunks does not make its peer silent" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const p = readyPeerOf(b);
    b.d.rdc_enabled = true;
    b.d.rdc_min = 64 * 1024;
    const ver = contentset.Version{ .origin = p.node_id, .seq = 10 };
    b.d.startFetch(p, "copy.bin", ver, 128 * 1024, [_]u8{0x55} ** 32, 0o644, 0, 0);
    const inc = b.d.incoming.getPtr("copy.bin") orelse return error.MissingFetch;
    const rs = &(inc.rdc orelse return error.MissingRdc);
    // Manifest complete, every chunk is with the local copy worker, and the
    // worker reported progress just now.  The peer owes nothing.
    try rs.segs.append(b.d.alloc, .{ .state = .copy_wait, .off = 0, .len = 128 * 1024, .hash = [_]u8{1} ** rdc.hash_len });
    rs.manifest_cursor = 128 * 1024;
    rs.manifest_done = true;
    const now = peer_mod.nowMs();
    b.d.noteFetchProgress(p, inc);
    p.last_rx_ms = now - fetch_timeout_ms - 1;
    b.d.checkFetchDeadlines(now);
    try testing.expect(p.state == .ready);
}

test "review: peer silence waits from the moment the peer owes an answer" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    const p = readyPeerOf(b);
    b.d.rdc_enabled = true;
    b.d.rdc_min = 64 * 1024;
    const ver = contentset.Version{ .origin = p.node_id, .seq = 11 };
    b.d.startFetch(p, "copy2.bin", ver, 128 * 1024, [_]u8{0x56} ** 32, 0o644, 0, 0);
    const inc = b.d.incoming.getPtr("copy2.bin") orelse return error.MissingFetch;
    const rs = &(inc.rdc orelse return error.MissingRdc);
    try rs.segs.append(b.d.alloc, .{ .state = .copy_wait, .off = 0, .len = 128 * 1024, .hash = [_]u8{2} ** rdc.hash_len });
    rs.manifest_cursor = 128 * 1024;
    rs.manifest_done = true;
    const now = peer_mod.nowMs();
    b.d.noteFetchProgress(p, inc);
    p.last_rx_ms = now - fetch_timeout_ms - 5000;

    // Isolate nextTimeout from unrelated remote-move and reconnect timers.
    for (b.d.peers.items) |q| {
        var move_it = q.moves.iterator();
        while (move_it.next()) |e| q.alloc.free(e.value_ptr.path);
        q.moves.clearRetainingCapacity();
        q.next_retry_ms = std.math.maxInt(i64);
    }

    // No pending answer: not silent, and nextTimeout does not count the old
    // received-byte stamp as an expiry.
    b.d.checkFetchDeadlines(now);
    try testing.expect(p.state == .ready);
    const nt0 = b.d.nextTimeout(now);
    try testing.expect(nt0 >= 1000);

    // A literal request after the long local copy makes the peer owe an
    // answer now; the silence window starts now, not at last_rx_ms.
    try rs.lit_plan.append(b.d.alloc, .{ .off = 0, .end = 4096, .next = 0 });
    const issued = b.d.issueNextChunk(p, inc, "copy2.bin", 4096);
    try testing.expectEqual(@as(u64, 4096), issued);
    const t2 = peer_mod.nowMs();
    b.d.checkFetchDeadlines(t2 + 1000);
    try testing.expect(p.state == .ready);
    const nt = b.d.nextTimeout(t2 + fetch_timeout_ms - 1000);
    try testing.expect(nt >= 500 and nt <= 1500);
    b.d.checkFetchDeadlines(t2 + fetch_timeout_ms + 1000);
    try testing.expect(p.state == .closed);
}

test "review: older announce does not reset fetch demand or backoff" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x57} ** 32;
    const newer = contentset.Version{ .origin = p.node_id, .seq = 20 };
    const older = contentset.Version{ .origin = p.node_id, .seq = 10 };
    b.d.startFetch(p, "older-ann.bin", newer, 4096, sha, 0o644, 0, 0);
    b.d.failFetch("older-ann.bin", p.node_id, "test");
    const before = b.d.incoming.getPtr("older-ann.bin").?;
    try testing.expect(!before.active);
    try testing.expect(before.retry_index != none_u32);
    const tried_n = before.tried_n;
    const retry_at = before.retry_at_ms;
    const backoff = before.retry_backoff_ms;
    const retries = before.retries;
    const hint = before.hint_id;

    b.d.onAnnounce(p, .{
        .ver = older,
        .is_dir = false,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "older-ann.bin",
        .sha256 = sha,
    });
    const after = b.d.incoming.getPtr("older-ann.bin") orelse return error.MissingFetch;
    try testing.expect(!after.active);
    try testing.expect(after.retry_index != none_u32);
    try testing.expectEqual(tried_n, after.tried_n);
    try testing.expectEqual(retry_at, after.retry_at_ms);
    try testing.expectEqual(backoff, after.retry_backoff_ms);
    try testing.expectEqual(retries, after.retries);
    try testing.expectEqual(hint, after.hint_id);
}

test "review: losing resync entries do not reset fetch demand or backoff" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x58} ** 32;

    // Older entry for the same origin while a newer fetch is armed.
    const newer = contentset.Version{ .origin = p.node_id, .seq = 20 };
    const older = contentset.Version{ .origin = p.node_id, .seq = 10 };
    b.d.startFetch(p, "older-res.bin", newer, 4096, sha, 0o644, 0, 0);
    b.d.failFetch("older-res.bin", p.node_id, "test");
    const ob = b.d.incoming.getPtr("older-res.bin").?;
    const otried = ob.tried_n;
    const oretry = ob.retry_at_ms;
    const obackoff = ob.retry_backoff_ms;
    const ohint = ob.hint_id;
    b.d.onResyncEntry(p, .{
        .ver = older,
        .is_dir = false,
        .state = .live,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "older-res.bin",
        .sha256 = sha,
        .jseq = 7,
    });
    const oa = b.d.incoming.getPtr("older-res.bin") orelse return error.MissingFetch;
    try testing.expect(!oa.active);
    try testing.expect(oa.retry_index != none_u32);
    try testing.expectEqual(otried, oa.tried_n);
    try testing.expectEqual(oretry, oa.retry_at_ms);
    try testing.expectEqual(obackoff, oa.retry_backoff_ms);
    try testing.expectEqual(ohint, oa.hint_id);

    // Losing conflict entry (stored/in-flight fetch has higher version).
    const fetch_ver = contentset.Version{ .origin = 0x2000, .seq = 20 };
    const lose_ver = contentset.Version{ .origin = 0x1000, .seq = 10 };
    try testing.expect(contentset.relate(lose_ver, fetch_ver) == .conflict_stored_wins);
    b.d.startFetch(p, "lose-res.bin", fetch_ver, 4096, sha, 0o644, 0, 0);
    b.d.failFetch("lose-res.bin", p.node_id, "test");
    const lb = b.d.incoming.getPtr("lose-res.bin").?;
    const ltried = lb.tried_n;
    const lretry = lb.retry_at_ms;
    const lbackoff = lb.retry_backoff_ms;
    const lhint = lb.hint_id;
    b.d.onResyncEntry(p, .{
        .ver = lose_ver,
        .is_dir = false,
        .state = .live,
        .mode = 0o644,
        .size = 4096,
        .mtime_sec = 0,
        .mtime_nsec = 0,
        .path = "lose-res.bin",
        .sha256 = sha,
        .jseq = 8,
    });
    const la = b.d.incoming.getPtr("lose-res.bin") orelse return error.MissingFetch;
    try testing.expect(!la.active);
    try testing.expect(la.retry_index != none_u32);
    try testing.expectEqual(ltried, la.tried_n);
    try testing.expectEqual(lretry, la.retry_at_ms);
    try testing.expectEqual(lbackoff, la.retry_backoff_ms);
    try testing.expectEqual(lhint, la.hint_id);
}

test "review: late fetch data after restart is ignored, before restart still fails" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const data = [_]u8{'z'} ** 4096;
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&data, &sha, .{});
    const ver = contentset.Version{ .origin = p.node_id, .seq = 1 };

    // Not restarted: an out-of-order chunk is still a fetch failure.
    b.d.startFetch(p, "fresh-late.bin", ver, data.len, sha, 0o644, 0, 0);
    try testing.expect(b.d.incoming.getPtr("fresh-late.bin").?.active);
    b.d.onFetchData(p, .{ .ver = ver, .offset = 1024, .path = "fresh-late.bin", .data = "junk" });
    try testing.expect(!b.d.incoming.getPtr("fresh-late.bin").?.active);

    // Restarted same version: a late chunk from the old attempt is ignored.
    b.d.startFetch(p, "restart-late.bin", ver, data.len, sha, 0o644, 0, 0);
    b.d.failFetch("restart-late.bin", p.node_id, "restart");
    const at = b.d.incoming.getPtr("restart-late.bin").?.retry_at_ms;
    b.d.checkFetchDeadlines(at);
    const inc = b.d.incoming.getPtr("restart-late.bin") orelse return error.MissingFetch;
    try testing.expect(inc.active);
    try testing.expect(inc.restarted);
    b.d.onFetchData(p, .{ .ver = ver, .offset = 1024, .path = "restart-late.bin", .data = "junk" });
    const after = b.d.incoming.getPtr("restart-late.bin") orelse return error.LostFetch;
    try testing.expect(after.active);
    try testing.expectEqual(@as(u64, 0), b.d.inst.fetchOffset("restart-late.bin"));

    // The current attempt's in-order data still lands.
    b.d.onFetchData(p, .{ .ver = ver, .offset = 0, .path = "restart-late.bin", .data = &data });
    try testing.expect(b.d.incoming.getPtr("restart-late.bin").?.completing);
}

test "review: late rdc literal after restart is ignored, before restart still fails" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = true;
    b.d.rdc_min = 64 * 1024;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x59} ** 32;
    const size: u64 = 128 * 1024;
    const ver = contentset.Version{ .origin = p.node_id, .seq = 1 };

    // Not restarted: an unsolicited literal still fails the fetch.
    b.d.startFetch(p, "rdc-fresh.bin", ver, size, sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = ver, .offset = 0, .path = "rdc-fresh.bin", .data = "x" });
    try testing.expect(!b.d.incoming.getPtr("rdc-fresh.bin").?.active);

    // Not restarted: a literal desync still fails the fetch.
    b.d.startFetch(p, "rdc-desync.bin", ver, size, sha, 0o644, 0, 0);
    {
        const inc = b.d.incoming.getPtr("rdc-desync.bin").?;
        try inc.rdc.?.lit_out.append(b.d.alloc, .{ .off = 0, .len = 64 });
    }
    b.d.onFetchData(p, .{ .ver = ver, .offset = 10, .path = "rdc-desync.bin", .data = "x" });
    try testing.expect(!b.d.incoming.getPtr("rdc-desync.bin").?.active);

    // Restarted same version: a late literal mismatch is ignored.
    b.d.startFetch(p, "rdc-late.bin", ver, size, sha, 0o644, 0, 0);
    b.d.failFetch("rdc-late.bin", p.node_id, "restart");
    const at = b.d.incoming.getPtr("rdc-late.bin").?.retry_at_ms;
    b.d.checkFetchDeadlines(at);
    const inc = b.d.incoming.getPtr("rdc-late.bin") orelse return error.MissingFetch;
    try testing.expect(inc.active);
    try testing.expect(inc.rdc != null);
    try testing.expect(inc.rdc.?.restarted);
    try inc.rdc.?.lit_out.append(b.d.alloc, .{ .off = 0, .len = 64 });
    b.d.onFetchData(p, .{ .ver = ver, .offset = 10, .path = "rdc-late.bin", .data = "x" });
    const after = b.d.incoming.getPtr("rdc-late.bin") orelse return error.LostFetch;
    try testing.expect(after.active);
    try testing.expectEqual(@as(usize, 1), after.rdc.?.lit_out.items.len);
}

test "review: failed activation arms a retry instead of losing the fetch" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sha = [_]u8{0x5b} ** 32;
    var name_buf: [32]u8 = undefined;
    for (0..max_active_fetches_per_peer) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "fill-{d}", .{i});
        b.d.startFetch(p, name, .{ .origin = p.node_id, .seq = @intCast(i + 1) }, 64, sha, 0o644, 0, 0);
    }
    b.d.startFetch(p, "lost.bin", .{ .origin = p.node_id, .seq = 500 }, 64, sha, 0o644, 0, 0);
    const inc = b.d.incoming.getPtr("lost.bin") orelse return error.MissingFetch;
    try testing.expect(!inc.active);
    try testing.expect(inc.queue_node != none_u32);
    // Simulate the queue pop right before activateFetch fails (peer full or
    // allocation failure): the fetch must be left armed for retry.
    b.d.removeQueueNodeRaw(inc.queue_node);
    inc.queue_node = none_u32;
    const ok = b.d.activateFetch(p, inc, "lost.bin");
    try testing.expect(!ok);
    const after = b.d.incoming.getPtr("lost.bin") orelse return error.LostFetch;
    try testing.expect(!after.active);
    try testing.expect(after.retry_index != none_u32 or after.queue_node != none_u32);
}

const RenameFetchCase = enum { queued, active, completing };

fn runRenameFetchCase(case: RenameFetchCase, is_dir: bool) !void {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sender = p.node_id;
    const old_data = "old-content-0123456789";
    const new_data = "new-content-abcdefghijklmnopqrstuvwxyz";
    var old_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(old_data, &old_sha, .{});
    var new_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(new_data, &new_sha, .{});
    const dir_ver = contentset.Version{ .origin = sender, .seq = 1 };
    const old_ver = contentset.Version{ .origin = sender, .seq = 2 };
    const new_ver = contentset.Version{ .origin = sender, .seq = 3 };
    const ren_ver = contentset.Version{ .origin = sender, .seq = 4 };
    const old_path = if (is_dir) "d/f" else "r1";
    const new_path = if (is_dir) "d2/f" else "r2";
    const mv_from = if (is_dir) "d" else "r1";
    const mv_to = if (is_dir) "d2" else "r2";

    if (is_dir) {
        try b.tmp.dir.makePath("tree/d");
        try b.tmp.dir.writeFile(.{ .sub_path = "tree/d/f", .data = old_data });
        b.d.upsertFromWire("d", dir_ver, true, 0o755, 0, 0, 0, [_]u8{0} ** 32);
    } else {
        try b.tmp.dir.writeFile(.{ .sub_path = "tree/r1", .data = old_data });
    }
    b.d.upsertFromWire(old_path, old_ver, false, 0o644, old_data.len, 0, 0, old_sha);
    const stored = b.d.cs.lookup(new_path);
    try testing.expect(stored == null);

    var name_buf: [32]u8 = undefined;
    if (case == .queued) {
        for (0..max_active_fetches_per_peer) |i| {
            const name = try std.fmt.bufPrint(&name_buf, "fill-{d}", .{i});
            b.d.startFetch(p, name, .{ .origin = sender, .seq = @intCast(100 + i) }, 64, [_]u8{0x77} ** 32, 0o644, 0, 0);
        }
    }
    b.d.startFetch(p, old_path, new_ver, new_data.len, new_sha, 0o644, 0, 0);
    const old_inc = b.d.incoming.getPtr(old_path) orelse return error.MissingFetch;
    if (case == .queued) {
        try testing.expect(!old_inc.active);
        try testing.expect(old_inc.queue_node != none_u32);
    } else {
        try testing.expect(old_inc.active);
        if (case == .completing) {
            b.d.onFetchData(p, .{ .ver = new_ver, .offset = 0, .path = old_path, .data = new_data });
            try testing.expect(b.d.incoming.getPtr(old_path).?.completing);
        }
    }

    try p.noteRemoteMove(42, mv_from, ren_ver, is_dir, peer_mod.nowMs());
    b.d.onMoveTo(p, .{ .ver = ren_ver, .is_dir = is_dir, .cookie = 42, .path = mv_to });

    // The watermark hold must follow the rename while the new content is
    // still pending.
    try testing.expect(p.wm_holds.get(new_path) != null);

    if (case == .queued) {
        b.d.abortIncoming("fill-0");
    }
    // The rename applies at once and starts a fresh fetch at the new name,
    // including when the old install was already completing.
    const moved = b.d.incoming.getPtr(new_path) orelse return error.MissingRetargetedFetch;
    try testing.expect(moved.active);
    b.d.onFetchData(p, .{ .ver = ren_ver, .offset = 0, .path = new_path, .data = new_data });
    const completing = b.d.incoming.getPtr(new_path) orelse return error.MissingCompletingFetch;
    try testing.expect(completing.completing);

    finishTestInstalls(b);

    const new_abs = try b.d.inst.absPath(new_path);
    defer b.d.alloc.free(new_abs);
    const got = try std.fs.cwd().readFileAlloc(testing.allocator, new_abs, 1 << 20);
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, new_data, got);
    const old_abs = try b.d.inst.absPath(old_path);
    defer b.d.alloc.free(old_abs);
    try testing.expectError(error.FileNotFound, installer.statPath(old_abs));
    if (is_dir) {
        const old_dir_abs = try b.d.inst.absPath(mv_from);
        defer b.d.alloc.free(old_dir_abs);
        try testing.expectError(error.FileNotFound, installer.statPath(old_dir_abs));
    }
    const rec = b.d.cs.lookup(new_path) orelse return error.MissingNewRecord;
    try testing.expect(rec.state == .live and !rec.is_dir);
    try testing.expectEqualSlices(u8, &new_sha, &rec.sha256);
    try testing.expect(rec.ver.eql(ren_ver));
    const old_rec = b.d.cs.lookup(old_path) orelse return error.MissingOldRecord;
    try testing.expect(old_rec.state == .deleted);
    try testing.expect(p.wm_holds.get(new_path) == null);
}

test "review: file rename while queued lands new content at new name" {
    try runRenameFetchCase(.queued, false);
}

test "review: file rename while active lands new content at new name" {
    try runRenameFetchCase(.active, false);
}

test "review: file rename while completing lands new content at new name" {
    try runRenameFetchCase(.completing, false);
}

test "review: directory rename with queued child lands new content at new name" {
    try runRenameFetchCase(.queued, true);
}

test "review: directory rename with active child lands new content at new name" {
    try runRenameFetchCase(.active, true);
}

test "review: directory rename with completing child lands new content at new name" {
    try runRenameFetchCase(.completing, true);
}

test "review: failed old completing install does not disturb the retargeted fetch" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sender = p.node_id;
    const old_data = "old-rename-retry-content";
    const new_data = "new-rename-retry-content";
    var old_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(old_data, &old_sha, .{});
    var new_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(new_data, &new_sha, .{});
    const old_ver = contentset.Version{ .origin = sender, .seq = 1 };
    const new_ver = contentset.Version{ .origin = sender, .seq = 2 };
    const ren_ver = contentset.Version{ .origin = sender, .seq = 3 };
    try b.tmp.dir.writeFile(.{ .sub_path = "tree/r1", .data = old_data });
    b.d.upsertFromWire("r1", old_ver, false, 0o644, old_data.len, 0, 0, old_sha);
    b.d.startFetch(p, "r1", new_ver, new_data.len, new_sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = new_ver, .offset = 0, .path = "r1", .data = new_data });
    try testing.expect(b.d.incoming.getPtr("r1").?.completing);
    try p.noteRemoteMove(77, "r1", ren_ver, false, peer_mod.nowMs());
    b.d.onMoveTo(p, .{ .ver = ren_ver, .is_dir = false, .cookie = 77, .path = "r2" });
    try testing.expect(p.wm_holds.get("r2") != null);
    try testing.expect(b.d.incoming.getPtr("r2").?.active);

    const popped = b.d.comp.popJob() orelse return error.NoJob;
    switch (popped) {
        .complete => |j| {
            posix.close(j.fd);
            var scratch: [4096]u8 = undefined;
            if (b.d.inst.stagingPath(&scratch, j.path, j.ver)) |sp| {
                std.fs.cwd().deleteFile(sp) catch {};
            } else |_| {}
            b.d.comp.pushResult(.{ .complete = .{ .job = j, .err = error.InputOutput } });
        },
        else => return error.UnexpectedJob,
    }
    b.d.drainCompletions();
    const fresh = b.d.incoming.getPtr("r2") orelse return error.MissingRetry;
    try testing.expect(fresh.ver.eql(ren_ver));
    try testing.expect(fresh.active);
    try testing.expect(fresh.retry_index == none_u32);
    try testing.expect(p.wm_holds.get("r2") != null);
    b.d.onFetchData(p, .{ .ver = ren_ver, .offset = 0, .path = "r2", .data = new_data });
    try testing.expect(b.d.incoming.getPtr("r2").?.completing);
    finishTestInstalls(b);
    const r2_abs = try b.d.inst.absPath("r2");
    defer b.d.alloc.free(r2_abs);
    const got = try std.fs.cwd().readFileAlloc(testing.allocator, r2_abs, 1 << 20);
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, new_data, got);
    const r1_abs = try b.d.inst.absPath("r1");
    defer b.d.alloc.free(r1_abs);
    try testing.expectError(error.FileNotFound, installer.statPath(r1_abs));
    const rec = b.d.cs.lookup("r2") orelse return error.MissingNewRecord;
    try testing.expect(rec.ver.eql(ren_ver));
    try testing.expectEqualSlices(u8, &new_sha, &rec.sha256);
    try testing.expect(p.wm_holds.get("r2") == null);
}

test "REVIEW2 local edit of a renamed path survives a late old install" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const old_data = "old-local-edit-race";
    const new_data = "new-local-edit-race";
    const local_data = "local-edit-wins";
    var old_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(old_data, &old_sha, .{});
    var new_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(new_data, &new_sha, .{});
    var local_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(local_data, &local_sha, .{});
    const old_ver = contentset.Version{ .origin = p.node_id, .seq = 1 };
    const new_ver = contentset.Version{ .origin = p.node_id, .seq = 2 };
    const ren_ver = contentset.Version{ .origin = p.node_id, .seq = 3 };
    try b.tmp.dir.writeFile(.{ .sub_path = "tree/r1", .data = old_data });
    b.d.upsertFromWire("r1", old_ver, false, 0o644, old_data.len, 0, 0, old_sha);
    b.d.startFetch(p, "r1", new_ver, new_data.len, new_sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = new_ver, .offset = 0, .path = "r1", .data = new_data });
    try testing.expect(b.d.incoming.getPtr("r1").?.completing);
    try p.noteRemoteMove(78, "r1", ren_ver, false, peer_mod.nowMs());
    b.d.onMoveTo(p, .{ .ver = ren_ver, .is_dir = false, .cookie = 78, .path = "r2" });
    try b.tmp.dir.writeFile(.{ .sub_path = "tree/r2", .data = local_data });
    const local_ver = contentset.Version{ .origin = b.d.cs.local_origin, .seq = 1000 };
    b.d.upsertFromWire("r2", local_ver, false, 0o644, local_data.len, 0, 0, local_sha);
    finishTestInstalls(b);
    const r2_abs = try b.d.inst.absPath("r2");
    defer b.d.alloc.free(r2_abs);
    const got = try std.fs.cwd().readFileAlloc(testing.allocator, r2_abs, 1 << 20);
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, local_data, got);
    try testing.expect(!onDisk(b, "r1"));
    const rec = b.d.cs.lookup("r2") orelse return error.MissingNewRecord;
    try testing.expect(rec.ver.eql(local_ver));
    try testing.expectEqualSlices(u8, &local_sha, &rec.sha256);
}

// Installs new content for `from`, renames it to `to` while the install is
// still with the worker, and leaves the worker result pending.
fn renameWhileCompleting(b: *TestNode, p: *Peer, from: []const u8, mv_from: []const u8, mv_to: []const u8, is_dir: bool) !void {
    const data = "new-content";
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sha, .{});
    const v3 = contentset.Version{ .origin = p.node_id, .seq = 3 };
    b.d.startFetch(p, from, v3, data.len, sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = v3, .offset = 0, .path = from, .data = data });
    try testing.expect(b.d.incoming.getPtr(from).?.completing);
    try p.noteRemoteMove(42, mv_from, .{ .origin = p.node_id, .seq = 4 }, is_dir, peer_mod.nowMs());
    b.d.onMoveTo(p, .{ .ver = .{ .origin = p.node_id, .seq = 4 }, .is_dir = is_dir, .cookie = 42, .path = mv_to });
}

fn onDisk(b: *TestNode, path: []const u8) bool {
    const abs = b.d.inst.absPath(path) catch return false;
    defer b.d.alloc.free(abs);
    _ = installer.statPath(abs) catch return false;
    return true;
}

test "REVIEW2 delete after a rename during install stays deleted" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    try renameWhileCompleting(b, p, "r1", "r1", "r2", false);
    b.d.onTombstone(p, .{ .ver = .{ .origin = p.node_id, .seq = 5 }, .is_dir = false, .path = "r2" });
    finishTestInstalls(b);
    try testing.expect(!onDisk(b, "r2"));
    try testing.expect(b.d.cs.lookup("r2").?.state == .deleted);
}

test "REVIEW2 second rename during install leaves only the last name" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    try renameWhileCompleting(b, p, "r1", "r1", "r2", false);
    try p.noteRemoteMove(43, "r2", .{ .origin = p.node_id, .seq = 5 }, false, peer_mod.nowMs());
    b.d.onMoveTo(p, .{ .ver = .{ .origin = p.node_id, .seq = 5 }, .is_dir = false, .cookie = 43, .path = "r3" });
    finishTestInstalls(b);
    try testing.expect(!onDisk(b, "r2"));
}

test "REVIEW2 new file in a renamed directory during a child install" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    try b.tmp.dir.makePath("tree/d");
    b.d.upsertFromWire("d", .{ .origin = p.node_id, .seq = 1 }, true, 0o755, 0, 0, 0, [_]u8{0} ** 32);
    try renameWhileCompleting(b, p, "d/f", "d", "d2", true);
    const renamed = "new-content";
    var rsha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(renamed, &rsha, .{});
    const v4 = contentset.Version{ .origin = p.node_id, .seq = 4 };
    b.d.onFetchData(p, .{ .ver = v4, .offset = 0, .path = "d2/f", .data = renamed });
    const data = "added-after-rename";
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sha, .{});
    const v5 = contentset.Version{ .origin = p.node_id, .seq = 5 };
    b.d.startFetch(p, "d2/new", v5, data.len, sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = v5, .offset = 0, .path = "d2/new", .data = data });
    finishTestInstalls(b);
    try testing.expect(onDisk(b, "d2/new"));
    try testing.expect(onDisk(b, "d2/f"));
    try testing.expect(!onDisk(b, "d"));
}

const Review3Pending = struct { job: installer.CompleteJob };

// Installs new content over an existing `path` on disk, with the worker's
// result not yet delivered to the core.
fn review3InstallOnDisk(b: anytype, p: *Peer, path: []const u8) !Review3Pending {
    const data = "new-content";
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sha, .{});
    const v3 = contentset.Version{ .origin = p.node_id, .seq = 3 };
    b.d.startFetch(p, path, v3, data.len, sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = v3, .offset = 0, .path = path, .data = data });
    const popped = b.d.comp.popJob() orelse return error.NoJob;
    switch (popped) {
        .complete => |j| {
            var jj = j;
            try b.d.inst.finishComplete(&jj);
            return .{ .job = jj };
        },
        else => return error.UnexpectedJob,
    }
}

fn review3Deliver(b: anytype, r: Review3Pending) void {
    b.d.comp.pushResult(.{ .complete = .{ .job = r.job, .err = null } });
    b.d.drainCompletions();
}

const review3_old_data = "old-content-longer";

fn review3SeedOld(b: anytype, p: *Peer, path: []const u8) !void {
    const old = review3_old_data;
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(old, &sha, .{});
    var buf: [128]u8 = undefined;
    try b.tmp.dir.writeFile(.{ .sub_path = try std.fmt.bufPrint(&buf, "tree/{s}", .{path}), .data = old });
    b.d.upsertFromWire(path, .{ .origin = p.node_id, .seq = 2 }, false, 0o644, old.len, 0, 0, sha);
}

fn review3OnDisk(b: anytype, path: []const u8) bool {
    const abs = b.d.inst.absPath(path) catch return false;
    defer b.d.alloc.free(abs);
    _ = installer.statPath(abs) catch return false;
    return true;
}

fn review3ConflictsHave(b: anytype, want: []const u8) bool {
    var dir = std.fs.cwd().openDir(b.d.inst.conflicts, .{ .iterate = true }) catch return false;
    defer dir.close();
    var it = dir.iterate();
    while (it.next() catch null) |ent| {
        if (ent.kind != .file) continue;
        var buf: [256]u8 = undefined;
        const got = dir.readFile(ent.name, &buf) catch continue;
        if (std.mem.eql(u8, got, want)) return true;
    }
    return false;
}

test "REVIEW3 rename after the worker landed the file does not bring back the old name" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    try review3SeedOld(b, p, "r1");
    const r = try review3InstallOnDisk(b, p, "r1");
    try p.noteRemoteMove(42, "r1", .{ .origin = p.node_id, .seq = 4 }, false, peer_mod.nowMs());
    b.d.onMoveTo(p, .{ .ver = .{ .origin = p.node_id, .seq = 4 }, .is_dir = false, .cookie = 42, .path = "r2" });
    review3Deliver(b, r);
    try testing.expect(b.d.cs.lookup("r1").?.state == .deleted);
    try testing.expect(!review3OnDisk(b, "r1"));
    try testing.expect(review3ConflictsHave(b, review3_old_data));
}

test "REVIEW3 delete after the worker landed the file does not bring it back" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    try review3SeedOld(b, p, "r1");
    const r = try review3InstallOnDisk(b, p, "r1");
    b.d.onTombstone(p, .{ .ver = .{ .origin = p.node_id, .seq = 4 }, .is_dir = false, .path = "r1" });
    review3Deliver(b, r);
    try testing.expect(b.d.cs.lookup("r1").?.state == .deleted);
    try testing.expect(!review3OnDisk(b, "r1"));
    try testing.expect(review3ConflictsHave(b, review3_old_data));
}

test "REVIEW3 child install fails when its directory was renamed away" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    try b.tmp.dir.makePath("tree/d");
    b.d.upsertFromWire("d", .{ .origin = p.node_id, .seq = 1 }, true, 0o755, 0, 0, 0, [_]u8{0} ** 32);
    const data = "new-content";
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sha, .{});
    const v3 = contentset.Version{ .origin = p.node_id, .seq = 3 };
    b.d.startFetch(p, "d/f", v3, data.len, sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = v3, .offset = 0, .path = "d/f", .data = data });
    try p.noteRemoteMove(42, "d", .{ .origin = p.node_id, .seq = 4 }, true, peer_mod.nowMs());
    b.d.onMoveTo(p, .{ .ver = .{ .origin = p.node_id, .seq = 4 }, .is_dir = true, .cookie = 42, .path = "d2" });
    const popped = b.d.comp.popJob() orelse return error.NoJob;
    var job = switch (popped) {
        .complete => |j| j,
        else => return error.UnexpectedJob,
    };
    var fin_err: ?anyerror = null;
    if (b.d.inst.finishComplete(&job)) |_| {} else |e| fin_err = e;
    // The worker does not create the renamed-away parent; the rename fails.
    try testing.expect(fin_err != null);
    b.d.comp.pushResult(.{ .complete = .{ .job = job, .err = fin_err } });
    b.d.drainCompletions();
    try testing.expect(b.d.cs.lookup("d").?.state == .deleted);
    try testing.expect(!review3OnDisk(b, "d"));
}

test "REVIEW3 failed worker install removes staging and keeps quarantined copy" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const old = review3_old_data;
    var old_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(old, &old_sha, .{});
    try b.tmp.dir.writeFile(.{ .sub_path = "tree/r1", .data = old });
    b.d.upsertFromWire("r1", .{ .origin = p.node_id, .seq = 2 }, false, 0o644, old.len, 0, 0, old_sha);
    const data = "new-content";
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sha, .{});
    const v3 = contentset.Version{ .origin = p.node_id, .seq = 3 };
    b.d.startFetch(p, "r1", v3, data.len, sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = v3, .offset = 0, .path = "r1", .data = data });
    const popped = b.d.comp.popJob() orelse return error.NoJob;
    var job = switch (popped) {
        .complete => |j| j,
        else => return error.UnexpectedJob,
    };
    var scratch: [4096]u8 = undefined;
    const spath = try b.d.inst.stagingPath(&scratch, job.path, job.ver);
    std.fs.cwd().deleteFile(spath) catch {};
    var fin_err: ?anyerror = null;
    if (b.d.inst.finishComplete(&job)) |_| {} else |e| fin_err = e;
    try testing.expect(fin_err != null);
    try testing.expect(job.quarantined != null);
    try testing.expectError(error.FileNotFound, installer.statPath(spath));
    b.d.comp.pushResult(.{ .complete = .{ .job = job, .err = fin_err } });
    b.d.drainCompletions();
    const r1_abs = try b.d.inst.absPath("r1");
    defer b.d.alloc.free(r1_abs);
    const got = try std.fs.cwd().readFileAlloc(testing.allocator, r1_abs, 1 << 20);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(old, got);
    try testing.expect(!review3ConflictsHave(b, old));
}

test "REVIEW3 missing parent retries and parent without a record installs" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const data = "new-content";
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sha, .{});
    const v3 = contentset.Version{ .origin = p.node_id, .seq = 3 };

    // Parent has no record yet, but the core creates it before submitting.
    b.d.startFetch(p, "newdir/f", v3, data.len, sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = v3, .offset = 0, .path = "newdir/f", .data = data });
    finishTestInstalls(b);
    try testing.expect(review3OnDisk(b, "newdir/f"));
    try testing.expect(b.d.cs.lookup("newdir") == null);

    // Worker does not create directories: if the parent vanishes before the
    // worker runs, the install fails, staging is removed, and the wanted
    // fetch retries until it installs.
    b.d.startFetch(p, "d/f", v3, data.len, sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = v3, .offset = 0, .path = "d/f", .data = data });
    const popped = b.d.comp.popJob() orelse return error.NoJob;
    var job = switch (popped) {
        .complete => |j| j,
        else => return error.UnexpectedJob,
    };
    var scratch: [4096]u8 = undefined;
    const spath = try b.d.inst.stagingPath(&scratch, job.path, job.ver);
    try b.tmp.dir.deleteDir("tree/d");
    var fin_err: ?anyerror = null;
    if (b.d.inst.finishComplete(&job)) |_| {} else |e| fin_err = e;
    try testing.expect(fin_err != null);
    try testing.expectError(error.FileNotFound, installer.statPath(spath));
    b.d.comp.pushResult(.{ .complete = .{ .job = job, .err = fin_err } });
    b.d.drainCompletions();
    const inc = b.d.incoming.getPtr("d/f") orelse return error.MissingRetry;
    try testing.expect(inc.retry_index != none_u32);
    const at = inc.retry_at_ms;
    b.d.processRetries(at);
    try testing.expect(b.d.incoming.getPtr("d/f").?.active);
    b.d.onFetchData(p, .{ .ver = v3, .offset = 0, .path = "d/f", .data = data });
    finishTestInstalls(b);
    try testing.expect(review3OnDisk(b, "d/f"));
    try testing.expect(b.d.cs.lookup("d/f").?.state == .live);
}

fn review4DirDelete(known_child: bool, file_tomb_first: bool) !void {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    try b.tmp.dir.makePath("tree/d");
    b.d.upsertFromWire("d", .{ .origin = p.node_id, .seq = 1 }, true, 0o755, 0, 0, 0, [_]u8{0} ** 32);
    if (known_child) try review3SeedOld(b, p, "d/f");
    const data = "new-content";
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sha, .{});
    const v3 = contentset.Version{ .origin = p.node_id, .seq = 3 };
    b.d.startFetch(p, "d/f", v3, data.len, sha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = v3, .offset = 0, .path = "d/f", .data = data });
    if (file_tomb_first)
        b.d.onTombstone(p, .{ .ver = .{ .origin = p.node_id, .seq = 4 }, .is_dir = false, .path = "d/f" });
    b.d.onTombstone(p, .{ .ver = .{ .origin = p.node_id, .seq = 5 }, .is_dir = true, .path = "d" });
    finishTestInstalls(b);
    try testing.expect(!review3OnDisk(b, "d"));
    if (b.d.incoming.getPtr("d/f")) |inc| {
        std.debug.print("REVIEW4 still wanted: retries={d} retry_index_set={}\n", .{ inc.retries, inc.retry_index != none_u32 });
        b.d.processRetries(inc.retry_at_ms);
        if (b.d.incoming.getPtr("d/f")) |again| {
            if (again.active) return error.DeletedFileRequestedAgain;
        }
        return error.DeletedFetchStillPending;
    }
}

test "REVIEW4 known child, file then dir deleted" {
    try review4DirDelete(true, true);
}
test "REVIEW4 known child, dir deleted" {
    try review4DirDelete(true, false);
}
test "REVIEW4 new child, file then dir deleted" {
    try review4DirDelete(false, true);
}
test "REVIEW4 new child, dir deleted" {
    try review4DirDelete(false, false);
}

test "REVIEW4 dir tombstone drops child fetches in every state" {
    var pki = try testpki.Dir.init(testing.allocator);
    defer pki.deinit();
    const a, const b = try linkedPair(&pki);
    defer a.destroy();
    defer b.destroy();
    b.d.rdc_enabled = false;
    const p = readyPeerOf(b);
    const sender = p.node_id;
    const sha = [_]u8{0x44} ** 32;
    try b.tmp.dir.makePath("tree/d");
    b.d.upsertFromWire("d", .{ .origin = sender, .seq = 1 }, true, 0o755, 0, 0, 0, [_]u8{0} ** 32);

    // Active child.
    b.d.startFetch(p, "d/a", .{ .origin = sender, .seq = 2 }, 64, sha, 0o644, 0, 0);
    try testing.expect(b.d.incoming.getPtr("d/a").?.active);

    // Retrying child.
    b.d.startFetch(p, "d/r", .{ .origin = sender, .seq = 3 }, 64, sha, 0o644, 0, 0);
    b.d.failFetch("d/r", sender, "test");
    try testing.expect(b.d.incoming.getPtr("d/r").?.retry_index != none_u32);

    // Completing child (worker result still pending).
    const data = "new-content";
    var csha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &csha, .{});
    b.d.startFetch(p, "d/c", .{ .origin = sender, .seq = 4 }, data.len, csha, 0o644, 0, 0);
    b.d.onFetchData(p, .{ .ver = .{ .origin = sender, .seq = 4 }, .offset = 0, .path = "d/c", .data = data });
    try testing.expect(b.d.incoming.getPtr("d/c").?.completing);

    // Queued child: fill the peer active capacity first.
    var name_buf: [32]u8 = undefined;
    for (0..max_active_fetches_per_peer) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "fill-{d}", .{i});
        b.d.startFetch(p, name, .{ .origin = sender, .seq = @intCast(100 + i) }, 64, sha, 0o644, 0, 0);
    }
    b.d.startFetch(p, "d/q", .{ .origin = sender, .seq = 6 }, 64, sha, 0o644, 0, 0);
    try testing.expect(!b.d.incoming.getPtr("d/q").?.active);
    try testing.expect(b.d.incoming.getPtr("d/q").?.queue_node != none_u32);

    try testing.expect(p.wm_holds.get("d/a") != null);
    try testing.expect(p.wm_holds.get("d/r") != null);
    try testing.expect(p.wm_holds.get("d/c") != null);
    try testing.expect(p.wm_holds.get("d/q") != null);

    b.d.onTombstone(p, .{ .ver = .{ .origin = sender, .seq = 10 }, .is_dir = true, .path = "d" });
    for ([_][]const u8{ "d/a", "d/r", "d/c", "d/q" }) |path| {
        try testing.expect(b.d.incoming.get(path) == null);
        try testing.expect(p.wm_holds.get(path) == null);
    }
    finishTestInstalls(b);
    try testing.expect(b.d.incoming.get("d/c") == null);
}
