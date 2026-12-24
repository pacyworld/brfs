//! offload.zig: blocking lookups and certificate loading, off the event loop.
//!
//! A small thread pool takes jobs from a queue and pushes results to another;
//! each result writes one byte to the core loop's wake pipe.  The core submits
//! at most one job of each kind per member, which bounds both queues.
//!
//! Workers can sit in libc's resolver for many seconds, so shutdown does not
//! wait for them: stop() lets idle workers exit and process exit ends the
//! rest.  The pool is therefore never freed by the daemon.

const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;
const dane = @import("dane");
const members = @import("members.zig");
const tls = @import("tls.zig");

const c = @cImport({
    @cInclude("netinet/in.h");
    @cInclude("tlsa_query.h");
});

const worker_count = 4;
pub const max_addrs = 8;

pub const Target = struct {
    name: [:0]u8, // owned by the job, then by its result
    port: u16,
};

pub const Job = union(enum) {
    resolve: Target,
    tlsa: Target,
    /// Paths borrow config strings, which live as long as the process.
    tls_load: tls.Files,
};

pub const Addrs = struct {
    items: [max_addrs]std.net.Address = undefined,
    len: usize = 0, // 0 = the name did not resolve
};

pub const TlsaAnswer = struct {
    tlsa: members.Tlsa,
    ttl_sec: u32 = 0,
};

pub const Result = union(enum) {
    resolve: struct { target: Target, addrs: Addrs },
    tlsa: struct { target: Target, answer: TlsaAnswer },
    tls_load: tls.TlsError!tls.TlsContext,

    pub fn deinit(self: *Result, alloc: Allocator) void {
        switch (self.*) {
            .resolve => |*r| alloc.free(r.target.name),
            .tlsa => |*r| {
                alloc.free(r.target.name);
                r.answer.tlsa.deinit(alloc);
            },
            .tls_load => |*r| {
                if (r.*) |*ctx| ctx.deinit() else |_| {}
            },
        }
    }
};

pub const Pool = struct {
    alloc: Allocator,
    wake_wr: posix.fd_t,
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    jobs: std.ArrayList(Job) = .empty,
    results: std.ArrayList(Result) = .empty,
    stopping: bool = false,
    threads: [worker_count]std.Thread = undefined,

    pub fn create(alloc: Allocator, wake_wr: posix.fd_t) !*Pool {
        const self = try alloc.create(Pool);
        errdefer alloc.destroy(self);
        self.* = .{ .alloc = alloc, .wake_wr = wake_wr };
        var started: usize = 0;
        errdefer {
            self.stop();
            for (self.threads[0..started]) |th| th.join();
        }
        while (started < worker_count) : (started += 1)
            self.threads[started] = try std.Thread.spawn(.{}, worker, .{self});
        return self;
    }

    pub fn stop(self: *Pool) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.stopping = true;
        self.cond.broadcast();
    }

    /// Wait for the workers and free everything (tests).
    pub fn destroy(self: *Pool) void {
        self.stop();
        for (self.threads) |th| th.join();
        for (self.jobs.items) |*j| self.freeJob(j);
        self.jobs.deinit(self.alloc);
        for (self.results.items) |*r| r.deinit(self.alloc);
        self.results.deinit(self.alloc);
        self.alloc.destroy(self);
    }

    fn freeJob(self: *Pool, job: *Job) void {
        switch (job.*) {
            .resolve, .tlsa => |target| self.alloc.free(target.name),
            .tls_load => {},
        }
    }

    pub fn submitTarget(self: *Pool, comptime kind: std.meta.Tag(Job), name: []const u8, port: u16) !void {
        const owned = try self.alloc.dupeZ(u8, name);
        errdefer self.alloc.free(owned);
        try self.submit(@unionInit(Job, @tagName(kind), .{ .name = owned, .port = port }));
    }

    pub fn submit(self: *Pool, job: Job) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        // Every job yields one result: reserve it now, so a finished job
        // always has room to report.
        try self.results.ensureTotalCapacity(self.alloc, self.results.items.len + self.jobs.items.len + 1 + worker_count);
        try self.jobs.append(self.alloc, job);
        self.cond.signal();
    }

    /// Move finished results to `out`, which grows with the pool's allocator
    /// (core thread).
    pub fn take(self: *Pool, out: *std.ArrayList(Result)) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        try out.appendSlice(self.alloc, self.results.items);
        self.results.clearRetainingCapacity();
    }

    fn worker(self: *Pool) void {
        while (true) {
            const job = blk: {
                self.mutex.lock();
                defer self.mutex.unlock();
                while (self.jobs.items.len == 0 and !self.stopping) self.cond.wait(&self.mutex);
                if (self.stopping) return;
                break :blk self.jobs.orderedRemove(0);
            };
            const result: Result = switch (job) {
                .resolve => |target| .{ .resolve = .{ .target = target, .addrs = resolve(target.name, target.port) } },
                .tlsa => |target| .{ .tlsa = .{
                    .target = target,
                    .answer = lookupTlsa(self.alloc, target.name, target.port, null),
                } },
                .tls_load => |files| .{ .tls_load = tls.TlsContext.init(files) },
            };
            self.mutex.lock();
            defer self.mutex.unlock();
            self.results.appendAssumeCapacity(result);
            // A full pipe already has a wakeup pending.
            _ = posix.write(self.wake_wr, "x") catch {};
        }
    }
};

fn resolve(name: [:0]const u8, port: u16) Addrs {
    var out = Addrs{};
    var hints = std.mem.zeroes(std.c.addrinfo);
    hints.family = posix.AF.UNSPEC;
    hints.socktype = posix.SOCK.STREAM;
    var list: ?*std.c.addrinfo = null;
    if (@intFromEnum(std.c.getaddrinfo(name.ptr, null, &hints, &list)) != 0) return out;
    const head = list orelse return out;
    defer std.c.freeaddrinfo(head);
    var it: ?*std.c.addrinfo = head;
    while (it) |ai| : (it = ai.next) {
        if (out.len == max_addrs) break;
        const sa = ai.addr orelse continue;
        if (sa.family != posix.AF.INET and sa.family != posix.AF.INET6) continue;
        var addr = std.net.Address.initPosix(@alignCast(sa));
        addr.setPort(port);
        out.items[out.len] = addr;
        out.len += 1;
    }
    return out;
}

/// `server` replaces the system's nameservers (tests).
fn lookupTlsa(alloc: Allocator, name: []const u8, port: u16, server: ?*const c.struct_sockaddr_in) TlsaAnswer {
    var qbuf: [dane.max_name_len + 1]u8 = undefined;
    const qname = dane.queryName(qbuf[0..dane.max_name_len], port, .tcp, name) catch return .{ .tlsa = .unavailable };
    qbuf[qname.len] = 0;

    var wire: [8192]u8 = undefined;
    var ttl: c_uint = 0;
    const n = c.brfs_tlsa_query(@ptrCast(&qbuf), server, &wire, wire.len, &ttl);
    if (n < 0) return .{ .tlsa = .unavailable };
    if (n == 0) return .{ .tlsa = .none };
    const records = parseAnswer(alloc, wire[0..], @intCast(n)) catch return .{ .tlsa = .unavailable };
    return .{ .tlsa = .{ .records = records }, .ttl_sec = ttl };
}

fn parseAnswer(alloc: Allocator, wire: []const u8, count: usize) !members.Records {
    var total: usize = 0;
    for (0..count) |_| total += 2 + std.mem.readInt(u16, wire[total..][0..2], .big);
    const data = try alloc.dupe(u8, wire[0..total]);
    errdefer alloc.free(data);
    const items = try alloc.alloc(dane.Record, count);
    var off: usize = 0;
    for (items) |*r| {
        const len = std.mem.readInt(u16, data[off..][0..2], .big);
        // A malformed record stays in the set so the verifier can tell an
        // unusable set from an empty one.
        r.* = dane.parseRdata(data[off + 2 ..][0..len]) catch dane.Record.malformed;
        off += 2 + @as(usize, len);
    }
    return .{ .items = items, .data = data };
}

// ---- tests ----

const t = std.testing;

/// A nameserver on 127.0.0.1 that answers one query with fixed RDATA.
const FakeDns = struct {
    fd: posix.fd_t,
    addr: c.struct_sockaddr_in,
    rdatas: []const []const u8,
    rcode: u8 = 0,
    asked: [256]u8 = undefined,
    asked_len: usize = 0,

    fn init(rdatas: []const []const u8, rcode: u8) !FakeDns {
        const fd = try posix.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
        errdefer posix.close(fd);
        var addr = try std.net.Address.parseIp4("127.0.0.1", 0);
        try posix.bind(fd, &addr.any, addr.getOsSockLen());
        var len: posix.socklen_t = addr.getOsSockLen();
        try posix.getsockname(fd, &addr.any, &len);
        const wait = posix.timeval{ .sec = 10, .usec = 0 };
        try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&wait));
        return .{
            .fd = fd,
            .addr = @as(*const c.struct_sockaddr_in, @ptrCast(@alignCast(&addr.any))).*,
            .rdatas = rdatas,
            .rcode = rcode,
        };
    }

    fn serve(self: *FakeDns) void {
        self.serveOne() catch {};
    }

    fn serveOne(self: *FakeDns) !void {
        var q: [512]u8 = undefined;
        var from: posix.sockaddr.storage = undefined;
        var from_len: posix.socklen_t = @sizeOf(@TypeOf(from));
        const n = try posix.recvfrom(self.fd, &q, 0, @ptrCast(&from), &from_len);
        var end: usize = 12;
        while (q[end] != 0) {
            const label = q[end + 1 ..][0..q[end]];
            if (self.asked_len > 0) {
                self.asked[self.asked_len] = '.';
                self.asked_len += 1;
            }
            @memcpy(self.asked[self.asked_len..][0..label.len], label);
            self.asked_len += label.len;
            end += 1 + label.len;
        }
        end += 5; // root label, type, class
        std.debug.assert(end <= n);
        var resp: [2048]u8 = undefined;
        var w: std.Io.Writer = .fixed(&resp);
        try w.writeAll(q[0..2]);
        try w.writeAll(&.{ 0x81, 0x80 | self.rcode, 0, 1 });
        try w.writeInt(u16, @intCast(self.rdatas.len), .big);
        try w.writeAll(&.{ 0, 0, 0, 0 });
        try w.writeAll(q[12..end]);
        for (self.rdatas, 0..) |rd, i| {
            try w.writeAll(&.{ 0xc0, 12, 0, 52, 0, 1 });
            try w.writeInt(u32, @intCast(300 + i), .big);
            try w.writeInt(u16, @intCast(rd.len), .big);
            try w.writeAll(rd);
        }
        _ = try posix.sendto(self.fd, w.buffered(), 0, @ptrCast(&from), from_len);
    }
};

test "TLSA lookup returns every published record, malformed ones included" {
    const good = [_]u8{ 3, 1, 1 } ++ [_]u8{0xab} ** 32;
    var dns = try FakeDns.init(&.{ &good, &.{ 2, 1 } }, 0);
    defer posix.close(dns.fd);
    const th = try std.Thread.spawn(.{}, FakeDns.serve, .{&dns});
    var ans = lookupTlsa(t.allocator, "Node-B.example.net", 4590, &dns.addr);
    defer ans.tlsa.deinit(t.allocator);
    th.join();
    try t.expectEqualStrings("_4590._tcp.node-b.example.net", dns.asked[0..dns.asked_len]);
    try t.expect(ans.tlsa == .records);
    const recs = ans.tlsa.records.items;
    try t.expectEqual(@as(usize, 2), recs.len);
    try t.expect(recs[0].isUsable());
    try t.expectEqual(dane.Usage.dane_ee, recs[0].usage);
    try t.expect(!recs[1].isUsable());
    try t.expectEqual(@as(u32, 300), ans.ttl_sec);
}

test "TLSA lookup tells a missing name from a failed lookup" {
    {
        var dns = try FakeDns.init(&.{}, 3); // NXDOMAIN
        defer posix.close(dns.fd);
        const th = try std.Thread.spawn(.{}, FakeDns.serve, .{&dns});
        const ans = lookupTlsa(t.allocator, "nope.example.net", 1, &dns.addr);
        th.join();
        try t.expect(ans.tlsa == .none);
    }
    {
        // A closed port: the resolver gives up within its bounded retries.
        var dns = try FakeDns.init(&.{}, 0);
        posix.close(dns.fd);
        const ans = lookupTlsa(t.allocator, "node-b.example.net", 1, &dns.addr);
        try t.expect(ans.tlsa == .unavailable);
    }
}

test "pool resolves names and reports failures through the wake pipe" {
    const pipe = try posix.pipe();
    defer posix.close(pipe[0]);
    defer posix.close(pipe[1]);
    const pool = try Pool.create(t.allocator, pipe[1]);
    defer pool.destroy();
    try pool.submitTarget(.resolve, "localhost", 4590);

    var out: std.ArrayList(Result) = .empty;
    defer out.deinit(t.allocator);
    var b: [1]u8 = undefined;
    _ = try posix.read(pipe[0], &b);
    try pool.take(&out);
    try t.expectEqual(@as(usize, 1), out.items.len);
    defer out.items[0].deinit(t.allocator);
    const addrs = out.items[0].resolve.addrs;
    try t.expect(addrs.len > 0);
    try t.expectEqual(@as(u16, 4590), addrs.items[0].getPort());
}
