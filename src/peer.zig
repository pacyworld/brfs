//! peer.zig — one mesh peer connection.
//!
//! Deliberately kqueue-agnostic: the daemon core owns the event loop and
//! calls readReady/writeReady when the fd fires.  This object owns the
//! frame buffers, the handshake state, and reconnect backoff.
//!
//! The transport is fixed when brfsd is built: mutual TLS, or with
//! -Dplaintext=true unencrypted TCP for a lab.  A normal build has no code
//! that sends or accepts unencrypted peer traffic.
//!
//! Until HELLO has been checked the peer is limited: it must finish within
//! auth_timeout_ms, may send only small frames, and `member` stays null until
//! its certificate has been verified.
//!
//! Mesh dedup: full mesh with both sides dialing yields two connections
//! per pair.  Deterministic rule: the node with the larger node ID keeps its
//! OUTBOUND connection and drops the inbound duplicate; both sides compute
//! the same outcome.
//!
//! Backpressure: a peer that stops reading fills wbuf; past wbuf_cap the
//! connection is dropped (stale peer) — catch-up after reconnect comes
//! from RESYNC, so nothing is lost.

const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;
const protocol = @import("protocol.zig");
const contentset = @import("contentset.zig");
const tls = @import("tls.zig");
const members = @import("members.zig");
const offload = @import("offload.zig");
const plaintext = @import("build_options").plaintext;

pub const wbuf_cap: usize = 64 * 1024 * 1024;
pub const rbuf_cap: usize = protocol.max_frame + 4 + 4096;
const read_chunk: usize = 64 * 1024;

pub const backoff_initial_ms: i64 = 1_000;
pub const backoff_max_ms: i64 = 30_000;

/// Time allowed for a TCP connect, and again from there until ready.
pub const connect_timeout_ms: i64 = 10_000;
pub const auth_timeout_ms: i64 = 10_000;

/// TLS write bounce-buffer size (writeReady).  64KB matches the read-side
/// drain buffer; large enough to keep syscall count low on 1MiB frames.
pub const tls_scratch_size: usize = 64 * 1024;

pub const State = enum {
    connecting, // outbound, non-blocking connect in flight
    tls_handshake, // TCP connected; TLS handshake in progress
    handshake, // certificate verified; HELLO sent, peer HELLO pending
    ready,
    closed,
};

/// A MOVE_FROM received from this peer, awaiting its MOVE_TO (they share
/// the sender's rename cookie).  Unpaired past the deadline = the file
/// moved out of the tree on the sender (delete).
pub const RemoteMove = struct {
    path: []u8, // owned
    ver: contentset.Version,
    is_dir: bool,
    deadline_ms: i64,
};

pub const remote_move_timeout_ms: i64 = 2_000;

/// One fetch hold on this peer's journal watermark.  seq is the entry's
/// journal sequence; 0 means unknown (announce outside a RESYNC, or a full
/// pull entry) and blocks any advance past the persisted watermark.
pub const WmHold = struct {
    seq: u64,
    ver: contentset.Version,
};

fn wmSeqOrder(_: void, a: u64, b: u64) std.math.Order {
    return std.math.order(a, b);
}

const WmSeqQueue = std.PriorityQueue(u64, void, wmSeqOrder);

pub const Peer = struct {
    alloc: Allocator,
    fd: posix.fd_t = -1,
    state: State = .closed,
    outbound: bool = false,
    /// Outbound: the member this connection dials.
    target: ?*members.Member = null,
    /// The member at the other end, once proven (plaintext builds: claimed).
    member: ?*members.Member = null,
    /// The other end's node ID; 0 until its HELLO was accepted.
    node_id: u64 = 0,
    /// When a connection that is not ready yet is given up.
    deadline_ms: i64 = 0,
    /// Outbound: addresses of the target, tried in order.
    addrs: offload.Addrs = .{},
    addr_next: usize = 0,
    resolving: bool = false,
    /// Inbound: where the connection came from.
    from: ?std.net.Address = null,
    rbuf: std.ArrayList(u8) = .empty,
    wbuf: std.ArrayList(u8) = .empty,
    violations: u32 = 0, // path-validation strikes; demote threshold
    next_retry_ms: i64 = 0,
    backoff_ms: i64 = backoff_initial_ms,
    moves: std.AutoHashMap(u32, RemoteMove), // cookie -> pending MOVE_FROM
    /// Phase 3b: highest journal seq applied/seen from this peer in the
    /// current RESYNC stream ignoring fetch holds.  Published watermarks
    /// and WM_ECHO are derived from this minus pending holds.
    wm_candidate: u64 = 0,
    /// Per-path fetch holds blocking this peer's watermark.
    wm_holds: std.StringHashMap(WmHold),
    /// Reference counts over held seqs for lazy min lookup.
    wm_seq_counts: std.AutoHashMap(u64, u32),
    wm_seq_heap: WmSeqQueue,
    wm_no_seq_holds: u32 = 0,
    /// All bytes read from the connection so far and when the last byte
    /// arrived.  Peer silence and single-fetch stall bounds use any traffic,
    /// not only fetch payloads.
    rx_bytes_total: u64 = 0,
    last_rx_ms: i64 = 0,
    /// When this peer started owing a fetch answer (outstanding request
    /// bytes or an unfinished manifest); 0 while it owes nothing.  Peer
    /// silence is counted from max(last_rx_ms, owed_since_ms).
    owed_since_ms: i64 = 0,
    /// Active fetch scheduler state for this peer.  Paths are owned copies
    /// of the in-flight fetch keys.
    active_fetches: std.ArrayList([]u8) = .empty,
    fetch_rr: usize = 0,
    fetch_outstanding: u64 = 0,
    /// Phase 3b, serve side: this peer was served through this committed
    /// journal head (the DONE it got).  The checkpoint-follow pass
    /// re-serves the newly durable tail without waiting for a reconnect.
    rs_served: u64 = 0,
    /// False until the first RESYNC serve of any kind (rs_served == 0 is
    /// a real serve-through value when the journal was empty at join).
    rs_served_valid: bool = false,
    /// A RESYNC_REQ that arrived before this node joined the mesh; answered
    /// once it has.
    rs_deferred: ?u64 = null,
    /// Null until startTls, and always in plaintext builds.
    tls_conn: ?*tls.TlsConn = null,
    /// Stable bounce buffer for TLS writes (see writeTls).  Empty until
    /// first use; allocated once, never reallocated.
    tls_scratch: []u8 = &.{},
    /// Length of the TLS write that must be retried unchanged; 0 = none.
    tls_retry_len: usize = 0,
    /// Rate-limit bucket (egress credits on this conn; the daemon owns the
    /// limit and refills on the timer pass; writeReady spends).  Capacity
    /// is one second of rate, so steady shaping still allows bursts.
    rl_tokens: u64 = 0,
    rl_last_refill_ms: i64 = 0,

    pub fn init(alloc: Allocator) Peer {
        return .{
            .alloc = alloc,
            .moves = std.AutoHashMap(u32, RemoteMove).init(alloc),
            .wm_holds = std.StringHashMap(WmHold).init(alloc),
            .wm_seq_counts = std.AutoHashMap(u64, u32).init(alloc),
            .wm_seq_heap = WmSeqQueue.init(alloc, {}),
        };
    }

    pub fn deinit(self: *Peer) void {
        self.clearWmHolds();
        self.wm_holds.deinit();
        self.wm_seq_counts.deinit();
        self.wm_seq_heap.deinit();
        for (self.active_fetches.items) |path| self.alloc.free(path);
        self.active_fetches.deinit(self.alloc);
        self.closeFd();
        self.rbuf.deinit(self.alloc);
        self.wbuf.deinit(self.alloc);
        var mit = self.moves.iterator();
        while (mit.next()) |e| self.alloc.free(e.value_ptr.path);
        self.moves.deinit();
        if (self.tls_scratch.len > 0) self.alloc.free(self.tls_scratch);
    }

    pub fn clearWmHolds(self: *Peer) void {
        var hit = self.wm_holds.iterator();
        while (hit.next()) |e| self.alloc.free(e.key_ptr.*);
        self.wm_holds.clearRetainingCapacity();
        self.wm_seq_counts.clearRetainingCapacity();
        while (self.wm_seq_heap.removeOrNull()) |_| {}
        self.wm_no_seq_holds = 0;
    }

    fn maybeCompactWmHeap(self: *Peer) void {
        if (self.wm_seq_heap.items.len <= 2 * self.wm_seq_counts.count() + 64) return;
        var fresh = WmSeqQueue.init(self.alloc, {});
        var it = self.wm_seq_counts.keyIterator();
        while (it.next()) |k| fresh.add(k.*) catch {
            fresh.deinit();
            return;
        };
        self.wm_seq_heap.deinit();
        self.wm_seq_heap = fresh;
    }

    fn addWmSeq(self: *Peer, seq: u64) !void {
        const gop = try self.wm_seq_counts.getOrPut(seq);
        if (gop.found_existing) {
            gop.value_ptr.* += 1;
            self.maybeCompactWmHeap();
            return;
        }
        gop.value_ptr.* = 1;
        errdefer _ = self.wm_seq_counts.remove(seq);
        try self.wm_seq_heap.add(seq);
        self.maybeCompactWmHeap();
    }

    fn dropWmSeq(self: *Peer, seq: u64) void {
        const c = self.wm_seq_counts.getPtr(seq) orelse return;
        if (c.* > 1) {
            c.* -= 1;
        } else {
            _ = self.wm_seq_counts.remove(seq);
        }
        self.maybeCompactWmHeap();
    }

    /// Record that this peer's watermark must wait for path@ver.  seq 0
    /// blocks all advancement; a known seq replaces an unknown hold for
    /// the same path+ver, and the earliest known seq wins.
    pub fn addWmHold(self: *Peer, path: []const u8, seq: u64, ver: contentset.Version) !void {
        if (self.wm_holds.getPtr(path)) |h| {
            if (h.ver.eql(ver)) {
                if (h.seq == 0 and seq > 0) {
                    try self.addWmSeq(seq);
                    self.wm_no_seq_holds -|= 1;
                    h.seq = seq;
                } else if (h.seq > 0 and seq > 0 and seq < h.seq) {
                    try self.addWmSeq(seq);
                    self.dropWmSeq(h.seq);
                    h.seq = seq;
                }
                return;
            }
            _ = self.removeWmHold(path);
        }
        const owned = try self.alloc.dupe(u8, path);
        errdefer self.alloc.free(owned);
        try self.wm_holds.put(owned, .{ .seq = seq, .ver = ver });
        if (seq == 0) {
            self.wm_no_seq_holds += 1;
        } else {
            errdefer _ = self.wm_holds.remove(owned);
            try self.addWmSeq(seq);
        }
    }

    pub fn removeWmHold(self: *Peer, path: []const u8) bool {
        const kv = self.wm_holds.fetchRemove(path) orelse return false;
        self.alloc.free(kv.key);
        if (kv.value.seq == 0) {
            self.wm_no_seq_holds -|= 1;
        } else {
            self.dropWmSeq(kv.value.seq);
        }
        return true;
    }

    /// Lowest known held seq, popping stale heap entries.
    pub fn minWmHoldSeq(self: *Peer) ?u64 {
        while (self.wm_seq_heap.peek()) |seq| {
            if (self.wm_seq_counts.contains(seq)) return seq;
            _ = self.wm_seq_heap.remove();
        }
        return null;
    }

    pub fn noteRemoteMove(self: *Peer, cookie: u32, path: []const u8, ver: contentset.Version, is_dir: bool, now_ms: i64) !void {
        if (self.moves.fetchRemove(cookie)) |old| self.alloc.free(old.value.path);
        const owned = try self.alloc.dupe(u8, path);
        try self.moves.put(cookie, .{
            .path = owned,
            .ver = ver,
            .is_dir = is_dir,
            .deadline_ms = now_ms + remote_move_timeout_ms,
        });
    }

    pub fn takeRemoteMove(self: *Peer, cookie: u32) ?RemoteMove {
        const kv = self.moves.fetchRemove(cookie) orelse return null;
        return kv.value; // caller owns path
    }

    /// Expired unpaired MOVE_FROMs (moved out of tree).  Caller frees
    /// each returned path with freeMove.
    pub fn sweepRemoteMoves(self: *Peer, now_ms: i64, out: *std.ArrayList(RemoteMove)) !void {
        var expired: std.ArrayList(u32) = .empty;
        defer expired.deinit(self.alloc);
        var it = self.moves.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.deadline_ms <= now_ms)
                try expired.append(self.alloc, e.key_ptr.*);
        }
        for (expired.items) |cookie| {
            const kv = self.moves.fetchRemove(cookie).?;
            try out.append(self.alloc, kv.value);
        }
    }

    pub fn freeMove(self: *Peer, m: *RemoteMove) void {
        self.alloc.free(m.path);
    }

    pub fn closeFd(self: *Peer) void {
        if (self.tls_conn) |tc| {
            tc.destroy(self.alloc);
            self.tls_conn = null;
        }
        self.tls_retry_len = 0;
        if (self.fd >= 0) {
            posix.close(self.fd);
            self.fd = -1;
        }
        self.state = .closed;
    }

    /// Mark the connection dead and arm the retry timer (outbound only;
    /// inbound peers are forgotten and re-accepted when they dial).
    pub fn disconnected(self: *Peer, now_ms: i64) void {
        self.closeFd();
        self.rbuf.clearRetainingCapacity();
        self.wbuf.clearRetainingCapacity();
        var mit = self.moves.iterator();
        while (mit.next()) |e| self.alloc.free(e.value_ptr.path);
        self.moves.clearRetainingCapacity();
        self.node_id = 0;
        self.member = null;
        self.violations = 0;
        self.clearWmHolds();
        self.wm_candidate = 0;
        self.rx_bytes_total = 0;
        self.last_rx_ms = 0;
        self.owed_since_ms = 0;
        for (self.active_fetches.items) |path| self.alloc.free(path);
        self.active_fetches.clearRetainingCapacity();
        self.fetch_rr = 0;
        self.fetch_outstanding = 0;
        self.rs_served = 0;
        self.rs_served_valid = false;
        self.rs_deferred = null;
        self.rl_last_refill_ms = 0;
        if (self.outbound) {
            self.addrs = .{};
            self.addr_next = 0;
            self.next_retry_ms = now_ms + self.backoff_ms;
            self.backoff_ms = @min(self.backoff_ms * 2, backoff_max_ms);
        }
    }

    /// The TCP connect failed: go on to the target's next address, or back
    /// off when there is none.
    pub fn connectFailed(self: *Peer, now_ms: i64) void {
        if (self.addr_next == self.addrs.len) return self.disconnected(now_ms);
        self.closeFd();
        self.next_retry_ms = now_ms;
    }

    /// True while this connection could still involve `m`.
    pub fn refersTo(self: *const Peer, m: *const members.Member) bool {
        if (self.target == m or self.member == m) return true;
        const tc = self.tls_conn orelse return false;
        return tc.member == m;
    }

    /// The best name for the log: proven, or merely dialed.
    pub fn name(self: *const Peer) []const u8 {
        const m = self.member orelse self.target orelse return "?";
        return m.name;
    }

    /// The other end's address as text; "-" while there is none.
    pub fn remoteText(self: *const Peer, buf: *[64]u8) []const u8 {
        const addr = if (!self.outbound)
            self.from orelse return "-"
        else if (self.addr_next > 0)
            self.addrs.items[self.addr_next - 1]
        else
            return "-";
        return std.fmt.bufPrint(buf, "{f}", .{addr}) catch "?";
    }

    /// Begin a non-blocking dial of the next address.  Returns the fd to
    /// register (EVFILT_WRITE for connect completion).
    pub fn dial(self: *Peer, now_ms: i64) !posix.fd_t {
        std.debug.assert(self.addr_next < self.addrs.len);
        const addr = self.addrs.items[self.addr_next];
        self.addr_next += 1;
        const fd = try posix.socket(addr.any.family, posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0);
        errdefer posix.close(fd);
        // std.c.connect directly: std.posix.connect's error mapping prints
        // "unexpected errno" noise for immediate failures (ECONNREFUSED on
        // a peer that isn't up yet is NORMAL during mesh startup).
        if (std.c.connect(fd, &addr.any, addr.getOsSockLen()) != 0) {
            const e = std.c._errno().*;
            if (e != @intFromEnum(std.c.E.INPROGRESS) and e != @intFromEnum(std.c.E.AGAIN))
                return error.ConnectFailed; // retried via backoff
        }
        self.fd = fd;
        self.outbound = true;
        self.state = .connecting;
        self.deadline_ms = now_ms + connect_timeout_ms;
        return fd;
    }

    /// Adopt an accepted inbound connection.
    pub fn adopt(self: *Peer, fd: posix.fd_t, now_ms: i64) void {
        self.fd = fd;
        self.outbound = false;
        self.state = .handshake;
        self.deadline_ms = now_ms + auth_timeout_ms;
        var addr: std.net.Address = undefined;
        var len: posix.socklen_t = @sizeOf(std.net.Address);
        // Fails when the other end is already gone; it is only for the log.
        self.from = if (posix.getpeername(fd, &addr.any, &len)) |_| addr else |_| null;
    }

    /// Start TLS on a connected socket.  The daemon calls tlsHandshake()
    /// whenever the socket becomes readable or writable.
    pub fn startTls(self: *Peer, ctx: tls.TlsContext, table: *const members.Table) !void {
        std.debug.assert(!self.outbound or self.target != null);
        self.tls_conn = try tls.TlsConn.create(self.alloc, ctx, self.fd, table, self.target);
        self.state = .tls_handshake;
    }

    /// Continue the TLS handshake.  On .complete the other end is a verified
    /// member and HELLO may be sent.
    pub fn tlsHandshake(self: *Peer) !tls.HandshakeResult {
        const tc = self.tls_conn orelse return error.NoTlsConn;
        const result = try tc.doHandshake();
        if (result == .complete) {
            self.member = tc.member;
            self.state = .handshake;
        }
        return result;
    }

    /// EVFILT_WRITE fired on a connecting socket: check SO_ERROR.  On
    /// success the daemon starts TLS (plaintext builds: sends HELLO).
    pub fn connectResult(self: *Peer, now_ms: i64) !void {
        var err: c_int = 0;
        var len: posix.socklen_t = @sizeOf(c_int);
        if (std.c.getsockopt(self.fd, posix.SOL.SOCKET, posix.SO.ERROR, &err, &len) != 0)
            return error.SocketError;
        if (err != 0) return error.ConnectFailed;
        self.state = .handshake;
        self.deadline_ms = now_ms + auth_timeout_ms;
    }

    /// Queue a frame for sending.  error.PeerSaturated = drop the conn.
    pub fn send(self: *Peer, msg: protocol.Message) !void {
        const frame = try protocol.encode(self.alloc, msg);
        defer self.alloc.free(frame);
        try self.sendRaw(frame);
    }

    pub fn sendRaw(self: *Peer, frame: []const u8) !void {
        // Bytes queued on a closed connection would open the next one.
        if (self.state == .closed) return error.PeerGone;
        if (self.wbuf.items.len + frame.len > wbuf_cap)
            return error.PeerSaturated;
        try self.wbuf.appendSlice(self.alloc, frame);
    }

    pub fn wantsWrite(self: *const Peer) bool {
        return self.state != .closed and self.wbuf.items.len > 0;
    }

    /// Refill the rate bucket against elapsed time.  First call after
    /// connect starts a FULL bucket (a fresh conn burst is deliberate).
    /// Returns true when the bucket transitioned empty -> spendable, so
    /// the caller can re-drive a parked wbuf.
    pub fn refillTokens(self: *Peer, limit: u64, now: i64) bool {
        if (limit == 0) return false; // unlimited: no bucket state
        if (self.rl_last_refill_ms == 0) {
            self.rl_tokens = limit;
            self.rl_last_refill_ms = now;
            return self.wbuf.items.len > 0;
        }
        const dt = now - self.rl_last_refill_ms;
        if (dt <= 0) return false;
        const add = limit * @as(u64, @intCast(dt)) / 1000;
        if (add == 0) return false; // sub-resolution: stamp only when it yields
        const old = self.rl_tokens;
        self.rl_last_refill_ms = now;
        self.rl_tokens = @min(self.rl_tokens +| add, limit);
        return old == 0 and self.rl_tokens > 0;
    }

    /// True when the conn has outbound bytes queued but no spendable
    /// credits (the daemon tightens its wake cadence while any peer
    /// reports this).
    pub fn parked(self: *const Peer, limit: u64) bool {
        return limit > 0 and self.state != .closed and
            self.wbuf.items.len > 0 and self.rl_tokens == 0;
    }

    /// Drain the outbound buffer (called on EVFILT_WRITE).
    /// rl_limit caps egress in bytes/sec (0 = unlimited): writes clip at
    /// the remaining credits and the conn parks (wbuf kept) until the
    /// daemon's refill pass re-drives it.
    pub fn writeReady(self: *Peer, rl_limit: u64) !void {
        while (self.wbuf.items.len > 0) {
            // Egress credits: clip this pass at the bucket.  Zero tokens
            // parks the conn — kqueue EV_CLEAR only fires WRITE on a
            // space-available transition, so parking costs nothing and
            // the daemon's refill timer is the wake source.
            var budget: usize = self.wbuf.items.len;
            if (rl_limit > 0) {
                if (self.rl_tokens == 0) return;
                budget = @intCast(@min(self.rl_tokens, budget));
            }
            const n = (if (plaintext)
                try self.writePlain(budget)
            else
                try self.writeTls(budget)) orelse return;
            if (n == 0) return error.PeerGone;
            // A retried TLS write may exceed the current budget.
            if (rl_limit > 0) self.rl_tokens -|= n;
            try self.wbuf.replaceRange(self.alloc, 0, n, &.{});
        }
    }

    /// null = the socket is full.
    fn writePlain(self: *Peer, budget: usize) !?usize {
        return posix.write(self.fd, self.wbuf.items[0..budget]) catch |err| switch (err) {
            error.WouldBlock => return null,
            else => return err,
        };
    }

    /// null = the socket is full.  With kernel TLS, OpenSSL keeps the
    /// caller's pointer after WANT_WRITE, and wbuf moves when it grows.  So
    /// writes go through a buffer that never moves, and a retry repeats the
    /// same bytes, pointer and length.
    fn writeTls(self: *Peer, budget: usize) !?usize {
        const tc = self.tls_conn orelse return error.NoTlsConn;
        if (self.tls_scratch.len == 0)
            self.tls_scratch = try self.alloc.alloc(u8, tls_scratch_size);
        if (self.tls_retry_len == 0) {
            self.tls_retry_len = @min(budget, self.tls_scratch.len);
            @memcpy(self.tls_scratch[0..self.tls_retry_len], self.wbuf.items[0..self.tls_retry_len]);
        }
        switch (try tc.write(self.tls_scratch[0..self.tls_retry_len])) {
            .ok => |n| {
                self.tls_retry_len = 0;
                return n;
            },
            .want_read, .want_write => return null,
        }
    }

    /// Move one chunk from the socket into rbuf; false when the socket is
    /// empty.  With EV_CLEAR the caller must repeat this until false, and
    /// handles the complete frames after each chunk so rbuf stays small.
    pub fn readReady(self: *Peer) !bool {
        var tmp: [read_chunk]u8 = undefined;
        const n = (if (plaintext)
            try self.readPlain(&tmp)
        else
            try self.readTls(&tmp)) orelse return false;
        if (n == 0) return error.PeerGone;
        if (self.rbuf.items.len + n > rbuf_cap) return error.PeerSaturated;
        self.rx_bytes_total += n;
        self.last_rx_ms = nowMs();
        try self.rbuf.appendSlice(self.alloc, tmp[0..n]);
        return true;
    }

    /// null = nothing left to read.
    fn readPlain(self: *Peer, buf: []u8) !?usize {
        return posix.read(self.fd, buf) catch |err| switch (err) {
            error.WouldBlock => return null,
            else => return err,
        };
    }

    /// null = nothing left to read.
    fn readTls(self: *Peer, buf: []u8) !?usize {
        const tc = self.tls_conn orelse return error.NoTlsConn;
        return switch (try tc.read(buf)) {
            .ok => |n| n,
            .want_read, .want_write => null,
        };
    }

    /// Pop one complete frame (owned copy; caller frees).  null = need
    /// more bytes.  error on protocol garbage = drop the peer.
    pub fn popFrame(self: *Peer) !?[]u8 {
        const limit = if (self.state == .ready) protocol.max_frame else protocol.max_frame_unready;
        const total = protocol.frameReady(self.rbuf.items, limit) catch |err| {
            self.violations += 1;
            return err;
        };
        if (total == 0) return null;
        const frame = try self.alloc.dupe(u8, self.rbuf.items[0..total]);
        try self.rbuf.replaceRange(self.alloc, 0, total, &.{});
        return frame;
    }

    pub const HelloError = error{ RepeatedHello, BadNodeId, UnknownName, WrongName, OurOwnId, IdInUse };

    /// Accept or refuse the peer's HELLO.  On success the peer is ready.
    /// The name must be the member the certificate proved; a plaintext build
    /// has no proof and takes a configured name at its word.
    pub fn checkHello(self: *Peer, h: protocol.Hello, our_id: u64, table: *const members.Table) HelloError!void {
        if (self.state != .handshake) return error.RepeatedHello;
        if (h.node_id == 0) return error.BadNodeId;
        const named = table.find(h.name) orelse return error.UnknownName;
        const m = if (plaintext) named else self.member orelse return error.UnknownName;
        if (named != m) return error.WrongName;
        if (self.target) |want| {
            if (want != m) return error.WrongName;
        }
        // A node ID belongs to one copy of the state.  Seeing it twice means
        // a state_dir was copied between nodes.
        if (h.node_id == our_id) return error.OurOwnId;
        if (table.findId(h.node_id)) |owner| {
            if (owner != m) return error.IdInUse;
        }
        m.setId(h.node_id);
        self.member = m;
        self.node_id = h.node_id;
        self.state = .ready;
        self.violations = 0;
        self.backoff_ms = backoff_initial_ms;
        self.last_rx_ms = nowMs();
        self.owed_since_ms = 0;
    }
};

/// Monotonic clock in milliseconds (all journal/backoff/debounce math).
pub fn nowMs() i64 {
    const ts = posix.clock_gettime(.MONOTONIC) catch return 0;
    return @as(i64, ts.sec) * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

// ---- tests ----

const t = std.testing;
const dane = @import("dane");
const testpki = @import("testpki.zig");

fn socketPair() ![2]posix.fd_t {
    var fds: [2]c_int = undefined;
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0, &fds) != 0)
        return error.SocketpairFailed;
    return .{ fds[0], fds[1] };
}

/// One connection seen from both ends: `a` (node-a) dialed `b` (node-b), and
/// each end has verified the other.  Both know node-a, node-b and node-c.
const Link = struct {
    pki: testpki.Dir,
    table: members.Table,
    a: Peer,
    b: Peer,

    fn create() !*Link {
        const alloc = t.allocator;
        const self = try alloc.create(Link);
        self.* = .{
            .pki = try testpki.Dir.init(alloc),
            .table = members.Table.init(alloc),
            .a = Peer.init(alloc),
            .b = Peer.init(alloc),
        };
        errdefer self.destroy();
        for ([_][]const u8{ "node-a", "node-b", "node-c" }) |n|
            (try self.table.add(n, 1)).tlsa = .none;
        const fds = try socketPair();
        self.a.adopt(fds[0], 0);
        self.a.outbound = true;
        self.a.target = self.table.find("node-b");
        self.b.adopt(fds[1], 0);
        if (plaintext) return self;

        try self.pki.makeLeaf("a", .{ .san = "DNS:node-a" });
        try self.pki.makeLeaf("b", .{ .san = "DNS:node-b" });
        var ctx_a = try self.pki.context("a", "node-a", "ca");
        defer ctx_a.deinit();
        var ctx_b = try self.pki.context("b", "node-b", "ca");
        defer ctx_b.deinit();
        try self.a.startTls(ctx_a, &self.table);
        try self.b.startTls(ctx_b, &self.table);
        for (0..8) |_| {
            if (self.a.state == .tls_handshake) _ = try self.a.tlsHandshake();
            if (self.b.state == .tls_handshake) _ = try self.b.tlsHandshake();
        }
        try t.expect(self.a.state == .handshake and self.b.state == .handshake);
        try t.expectEqual(self.table.find("node-b"), self.a.member);
        try t.expectEqual(self.table.find("node-a"), self.b.member);
        return self;
    }

    fn destroy(self: *Link) void {
        self.a.deinit();
        self.b.deinit();
        self.table.deinit();
        self.pki.deinit();
        t.allocator.destroy(self);
    }
};

fn helloFrom(name: []const u8, id: u64) protocol.Hello {
    return .{ .proto = protocol.protocol_version, .node_id = id, .name = name };
}

fn expectFrame(p: *Peer) !protocol.Message {
    const f = (try p.popFrame()) orelse return error.NoFrame;
    defer t.allocator.free(f);
    return protocol.decode(f[4..]);
}

test "loopback frame exchange via peer buffers" {
    const link = try Link.create();
    defer link.destroy();
    try link.a.send(.{ .wm_echo = .{ .journal_wm = 77 } });
    try link.a.send(.{ .resync_req = .{ .journal_wm = 88 } });
    try link.a.writeReady(0);
    while (try link.b.readReady()) {}
    try t.expectEqual(@as(u64, 77), (try expectFrame(&link.b)).wm_echo.journal_wm);
    try t.expectEqual(@as(u64, 88), (try expectFrame(&link.b)).resync_req.journal_wm);
    try t.expectEqual(@as(?[]u8, null), try link.b.popFrame());
}

test "fragmented delivery reassembles" {
    const link = try Link.create();
    defer link.destroy();
    // One credit per pass sends one byte at a time.
    try link.a.send(.{ .wm_echo = .{ .journal_wm = 99 } });
    while (link.a.wbuf.items.len > 0) {
        try t.expectEqual(@as(?[]u8, null), try link.b.popFrame());
        link.a.rl_tokens = 1;
        try link.a.writeReady(1);
        while (try link.b.readReady()) {}
    }
    try t.expectEqual(@as(u64, 99), (try expectFrame(&link.b)).wm_echo.journal_wm);
}

test "a full socket and a growing queue keep the byte stream intact" {
    const link = try Link.create();
    defer link.destroy();
    link.a.state = .ready;
    link.b.state = .ready;
    const chunk = try t.allocator.alloc(u8, 256 * 1024);
    defer t.allocator.free(chunk);
    var got: usize = 0;
    const total = 24;
    for (0..total) |i| {
        @memset(chunk, @intCast(i + 1));
        // Queueing more moves wbuf while a write is waiting to be retried.
        try link.a.send(.{ .fetch_data = .{ .ver = .{}, .offset = i, .path = "f", .data = chunk } });
        try link.a.writeReady(0);
    }
    try t.expect(link.a.wbuf.items.len > 0); // the socket did fill up
    while (got < total) {
        _ = try link.b.readReady();
        while (try link.b.popFrame()) |f| {
            defer t.allocator.free(f);
            const m = (try protocol.decode(f[4..])).fetch_data;
            try t.expectEqual(@as(u64, got), m.offset);
            try t.expect(std.mem.allEqual(u8, m.data, @intCast(got + 1)));
            got += 1;
        }
        try link.a.writeReady(0);
    }
}

test "HELLO must match the authenticated member" {
    const link = try Link.create();
    defer link.destroy();
    const table = &link.table;
    const c_id = 0xc;
    table.find("node-c").?.setId(c_id);
    const us = 0xa;

    // `a` dialed node-b.
    const a = &link.a;
    try t.expectError(error.WrongName, a.checkHello(helloFrom("node-c", 0xb), us, table));
    try t.expectError(error.UnknownName, a.checkHello(helloFrom("node-x", 0xb), us, table));
    try t.expectError(error.BadNodeId, a.checkHello(helloFrom("node-b", 0), us, table));
    try t.expectError(error.OurOwnId, a.checkHello(helloFrom("node-b", us), us, table));
    try t.expectError(error.IdInUse, a.checkHello(helloFrom("node-b", c_id), us, table));
    try t.expect(a.state == .handshake);
    try t.expectEqual(@as(u64, 0), a.node_id);

    try a.checkHello(helloFrom("Node-B", 0xb), us, table);
    try t.expect(a.state == .ready);
    try t.expectEqual(@as(u64, 0xb), a.node_id);
    try t.expectEqual(a.member, table.findId(0xb));
    try t.expectError(error.RepeatedHello, a.checkHello(helloFrom("node-b", 0xb), us, table));

    // `b` accepted node-a, whose certificate does not cover node-c.  A
    // plaintext build has nothing to compare the name with.
    const claimed = link.b.checkHello(helloFrom("node-c", 0xd), 0xb, table);
    if (plaintext) try claimed else try t.expectError(error.WrongName, claimed);
}

test "a peer that is not ready may send only small frames" {
    const link = try Link.create();
    defer link.destroy();
    var header: [4]u8 = undefined;
    std.mem.writeInt(u32, &header, protocol.max_frame_unready + 1, .big);
    try link.b.rbuf.appendSlice(t.allocator, &header);
    try t.expectError(error.FrameTooLarge, link.b.popFrame());
    link.b.state = .ready;
    try t.expectEqual(@as(?[]u8, null), try link.b.popFrame());
}

// ---- who gets in ----

const Decision = struct {
    /// null = refused.
    trust: ?tls.Trust,
    member: ?*members.Member,
    refusal: ?[]const u8,
};

/// Connect a Peer of node-a, which trusts "ca", to someone who presents
/// `cert` and follows no rules.  `target` null: they dial us.
fn decide(pki: *testpki.Dir, table: *const members.Table, cert: ?[]const u8, target: ?*members.Member) !Decision {
    const alloc = t.allocator;
    var ctx = try pki.context("a", "node-a", "ca");
    defer ctx.deinit();
    var bad_ctx = try pki.attacker(cert);
    defer bad_ctx.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var p = Peer.init(alloc);
    defer p.deinit();
    p.adopt(fds[0], 0);
    p.outbound = target != null;
    p.target = target;
    try p.startTls(ctx, table);
    // Any member will do for the other side: it verifies nothing.
    const their_target = if (target == null) table.items.items[0] else null;
    const them = try tls.TlsConn.create(alloc, bad_ctx, fds[1], table, their_target);
    defer them.destroy(alloc);

    var refused = false;
    for (0..8) |_| {
        _ = them.doHandshake() catch {};
        if (p.state != .tls_handshake) break;
        _ = p.tlsHandshake() catch {
            refused = true;
            break;
        };
    }
    var buf: [64]u8 = undefined;
    if (them.read(&buf)) |r| try t.expect(r != .ok) else |_| {}
    if (refused) {
        try t.expect(p.state == .tls_handshake); // sendHello is never reached
        try t.expectEqual(@as(?*members.Member, null), p.member);
        return .{ .trust = null, .member = null, .refusal = p.tls_conn.?.refusal };
    }
    try t.expect(p.state == .handshake);
    return .{ .trust = p.tls_conn.?.trust, .member = p.member, .refusal = null };
}

/// The mesh the admission tests run in.
const Mesh = struct {
    pki: testpki.Dir,
    table: members.Table,
    b: *members.Member,
    c: *members.Member,

    fn init() !Mesh {
        var pki = try testpki.Dir.init(t.allocator);
        errdefer pki.deinit();
        try pki.makeLeaf("a", .{ .san = "DNS:node-a" });
        try pki.makeLeaf("b", .{ .san = "DNS:node-b" });
        var table = members.Table.init(t.allocator);
        errdefer table.deinit();
        const b = try table.add("node-b", 1);
        const c = try table.add("node-c", 1);
        b.tlsa = .none;
        c.tlsa = .none;
        return .{ .pki = pki, .table = table, .b = b, .c = c };
    }

    fn deinit(self: *Mesh) void {
        self.table.deinit();
        self.pki.deinit();
    }

    /// Both directions must accept `cert` as node-b.
    fn accepts(self: *Mesh, cert: []const u8, trust: tls.Trust) !void {
        for ([_]?*members.Member{ null, self.b }) |target| {
            const d = try decide(&self.pki, &self.table, cert, target);
            if (d.refusal) |why| std.debug.print("{s} refused: {s}\n", .{ cert, why });
            try t.expectEqual(@as(?tls.Trust, trust), d.trust);
            try t.expectEqual(@as(?*members.Member, self.b), d.member);
        }
    }

    /// Both directions must refuse `cert` for this reason.
    fn refuses(self: *Mesh, cert: []const u8, why: []const u8) !void {
        for ([_]?*members.Member{ null, self.b }) |target| {
            const d = try decide(&self.pki, &self.table, cert, target);
            try t.expectEqual(@as(?tls.Trust, null), d.trust);
            try t.expectEqualStrings(why, d.refusal orelse "none");
        }
    }

    fn publish(self: *Mesh, usage: dane.Usage, digest: [32]u8) !void {
        const data = try t.allocator.dupe(u8, &digest);
        errdefer t.allocator.free(data);
        const items = try t.allocator.alloc(dane.Record, 1);
        items[0] = .{ .usage = usage, .selector = .cert, .matching_type = .sha256, .data = data };
        self.b.tlsa.deinit(t.allocator);
        self.b.tlsa = .{ .records = .{ .items = items, .data = data } };
    }
};

const untrusted = "self-signed certificate in certificate chain";
const wrong_usage = "certificate does not allow both serverAuth and clientAuth";

test "a member certificate from the CA is accepted in both directions" {
    if (plaintext) return error.SkipZigTest;
    var mesh = try Mesh.init();
    defer mesh.deinit();
    try mesh.accepts("b", .ca_no_records);
}

test "no certificate, an untrusted one and a stranger's are refused" {
    if (plaintext) return error.SkipZigTest;
    var mesh = try Mesh.init();
    defer mesh.deinit();
    try mesh.pki.makeCa("ca2");
    try mesh.pki.makeLeaf("foreign", .{ .san = "DNS:node-b", .ca = "ca2" });
    try mesh.pki.makeLeaf("stranger", .{ .san = "DNS:node-x" });
    try t.expectEqual(@as(?tls.Trust, null), (try decide(&mesh.pki, &mesh.table, null, null)).trust);
    try mesh.refuses("foreign", untrusted);
    try mesh.refuses("stranger", "certificate names no configured member");
}

test "a dialed peer must present the dialed name" {
    if (plaintext) return error.SkipZigTest;
    var mesh = try Mesh.init();
    defer mesh.deinit();
    const inbound = try decide(&mesh.pki, &mesh.table, "b", null);
    try t.expectEqual(@as(?*members.Member, mesh.b), inbound.member);
    const dialed = try decide(&mesh.pki, &mesh.table, "b", mesh.c);
    try t.expectEqualStrings("certificate belongs to a different member", dialed.refusal.?);
}

test "wrong usage, expired, wildcard and ambiguous certificates are refused" {
    if (plaintext) return error.SkipZigTest;
    var mesh = try Mesh.init();
    defer mesh.deinit();
    // Covered by the wildcard, which needs two labels to match anything.
    (try mesh.table.add("d.mesh.example", 1)).tlsa = .none;
    const p = &mesh.pki;
    try p.makeLeaf("server-only", .{ .san = "DNS:node-b", .eku = "serverAuth" });
    try p.makeLeaf("client-only", .{ .san = "DNS:node-b", .eku = "clientAuth" });
    try p.makeLeaf("expired", .{ .san = "DNS:node-b", .expired = true });
    try p.makeLeaf("wildcard", .{ .san = "DNS:*.mesh.example" });
    try p.makeLeaf("two", .{ .san = "DNS:node-b,DNS:node-c" });
    try mesh.refuses("server-only", wrong_usage);
    try mesh.refuses("client-only", wrong_usage);
    try mesh.refuses("expired", "certificate has expired");
    try mesh.refuses("wildcard", "certificate names no configured member");
    try mesh.refuses("two", "certificate names more than one member");
}

test "usable TLSA records decide alone" {
    if (plaintext) return error.SkipZigTest;
    var mesh = try Mesh.init();
    defer mesh.deinit();
    try mesh.pki.makeCa("ca2");
    try mesh.pki.makeLeaf("foreign", .{ .san = "DNS:node-b", .ca = "ca2" });

    // A pinned leaf and a pinned private root need no CA.
    try mesh.publish(.dane_ee, try mesh.pki.certSha256("foreign.pem"));
    try mesh.accepts("foreign", .dane);
    try mesh.publish(.dane_ta, try mesh.pki.certSha256("ca2.pem"));
    try mesh.accepts("foreign", .dane);

    // The CA would accept "b"; the records do not.
    for ([_]?*members.Member{ null, mesh.b }) |target| {
        const d = try decide(&mesh.pki, &mesh.table, "b", target);
        try t.expectEqual(@as(?tls.Trust, null), d.trust);
        try t.expect(d.refusal != null);
    }
}

test "without a usable TLSA record the CA decides" {
    if (plaintext) return error.SkipZigTest;
    var mesh = try Mesh.init();
    defer mesh.deinit();
    try mesh.pki.makeCa("ca2");
    try mesh.pki.makeLeaf("foreign", .{ .san = "DNS:node-b", .ca = "ca2" });

    try mesh.publish(.dane_ee, @splat(0));
    mesh.b.tlsa.records.items[0] = dane.Record.malformed;
    try mesh.accepts("b", .ca_no_usable_records);
    try mesh.refuses("foreign", untrusted);

    mesh.b.tlsa.deinit(t.allocator);
    mesh.b.tlsa = .unavailable;
    try mesh.accepts("b", .ca_dane_unavailable);
    try mesh.refuses("foreign", untrusted);

    // Not looked up yet: nobody can be verified.
    mesh.b.tlsa = .pending;
    try mesh.refuses("b", "TLSA lookup for this member has not finished");
}

test "rate bucket clips writes and parks until refill" {
    const link = try Link.create();
    defer link.destroy();
    const p = &link.a;

    const now: i64 = 1_000_000;
    const limit: u64 = 1000; // bytes/sec
    // First refill starts a full bucket.
    try t.expectEqual(@as(u64, 0), p.rl_tokens);
    _ = p.refillTokens(limit, now);
    try t.expectEqual(limit, p.rl_tokens);

    const blob = try t.allocator.alloc(u8, 4000);
    defer t.allocator.free(blob);
    @memset(blob, 0xAB);
    try p.sendRaw(blob);

    // The full bucket (1000) is spent up front; the conn parks.
    try p.writeReady(limit);
    try t.expectEqual(@as(u64, 0), p.rl_tokens);
    try t.expect(p.wbuf.items.len >= 3000); // at most 1000 written
    try t.expect(p.parked(limit));
    try t.expect(!p.parked(0)); // unlimited never reports parked

    // Parked: a second pass writes nothing.
    const left = p.wbuf.items.len;
    try p.writeReady(limit);
    try t.expectEqual(left, p.wbuf.items.len);

    // 500 ms later: +500 credits, exactly that much moves.
    _ = p.refillTokens(limit, now + 500);
    try t.expectEqual(@as(u64, 500), p.rl_tokens);
    try p.writeReady(limit);
    try t.expectEqual(left - 500, p.wbuf.items.len);

    // Bucket cap = one second of rate: a long idle stretch never
    // stockpiles more.
    _ = p.refillTokens(limit, now + 500_000);
    try t.expectEqual(limit, p.rl_tokens);

    // Unlimited: the remainder drains in one pass.
    try p.writeReady(0);
    try t.expectEqual(@as(usize, 0), p.wbuf.items.len);
}

test "refill sub-resolution stamps only when it yields" {
    var p = Peer.init(t.allocator);
    defer p.deinit();
    p.rl_tokens = 0;
    p.rl_last_refill_ms = 1000;
    // 10 bytes/s: a 50ms delta yields 0 — the stamp must NOT move or the
    // remainder flakes away.
    try t.expect(!p.refillTokens(10, 1050));
    try t.expectEqual(@as(i64, 1000), p.rl_last_refill_ms);
    // At 200ms the accrued 2 bytes land and the stamp moves; the 0 -> 2
    // transition is reported (parked-consumers need it).
    try t.expect(p.refillTokens(10, 1200));
    try t.expectEqual(@as(u64, 2), p.rl_tokens);
    try t.expectEqual(@as(i64, 1200), p.rl_last_refill_ms);
}

test "wbuf cap saturates" {
    var p = Peer.init(t.allocator);
    defer p.deinit();
    p.state = .ready;
    const big = try t.allocator.alloc(u8, wbuf_cap);
    defer t.allocator.free(big);
    @memset(big, 0);
    try p.sendRaw(big[0..1000]);
    // Force wbuf near cap without 64MB of test churn: simulate full buffer.
    try p.wbuf.resize(t.allocator, wbuf_cap);
    try t.expectError(error.PeerSaturated, p.sendRaw("x"));
}

test "backoff schedule" {
    var p = Peer.init(t.allocator);
    defer p.deinit();
    p.outbound = true;
    p.disconnected(10_000);
    try t.expectEqual(@as(i64, 11_000), p.next_retry_ms);
    try t.expectEqual(@as(i64, 2_000), p.backoff_ms);
    p.disconnected(20_000);
    try t.expectEqual(@as(i64, 22_000), p.next_retry_ms);
    p.backoff_ms = backoff_max_ms;
    p.disconnected(50_000);
    try t.expectEqual(@as(i64, 50_000 + backoff_max_ms), p.next_retry_ms);
}

test "wm seq heap stays bounded across hold churn" {
    var p = Peer.init(t.allocator);
    defer p.deinit();
    const ver = contentset.Version{ .origin = 1, .seq = 1 };
    var buf: [32]u8 = undefined;
    for (0..500) |i| {
        const path = try std.fmt.bufPrint(&buf, "p-{d}", .{i});
        try p.addWmHold(path, @intCast(i + 2), ver);
        try p.addWmHold(path, @intCast(i + 1), ver);
        _ = p.removeWmHold(path);
    }
    try t.expect(p.wm_seq_heap.items.len <= 64);
    try p.addWmHold("a", 100, ver);
    try t.expectEqual(@as(?u64, 100), p.minWmHoldSeq());
}
