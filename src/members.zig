//! members.zig: the runtime table of configured mesh members.
//!
//! A member is a name and a port from the config.  Everything else here is
//! learned while running: the node ID it currently presents, how far it has
//! acknowledged our journal, and its TLSA records.  Dialing, admission of
//! inbound connections, mesh dedup and tombstone retention all use this
//! table.
//!
//! Owned by the core thread.  Members are heap-allocated, so a *Member stays
//! valid until remove().

const std = @import("std");
const Allocator = std.mem.Allocator;
const dane = @import("dane");

/// TLSA records with the memory they borrow from.
pub const Records = struct {
    items: []dane.Record = &.{},
    data: []u8 = &.{},

    pub fn dupe(self: *const Records, alloc: Allocator) !Records {
        const data = try alloc.dupe(u8, self.data);
        errdefer alloc.free(data);
        const items = try alloc.dupe(dane.Record, self.items);
        for (items) |*r| {
            if (r.data.len == 0) continue;
            const off = @intFromPtr(r.data.ptr) - @intFromPtr(self.data.ptr);
            r.data = data[off..][0..r.data.len];
        }
        return .{ .items = items, .data = data };
    }

    pub fn deinit(self: *Records, alloc: Allocator) void {
        alloc.free(self.items);
        alloc.free(self.data);
        self.* = .{};
    }
};

/// Outcome of the latest TLSA lookup for a member.
pub const Tlsa = union(enum) {
    /// No lookup has finished yet.  Nobody is verified in this state.
    pending,
    /// The name publishes no TLSA records.
    none,
    records: Records,
    /// The lookup failed after its bounded retries.
    unavailable,

    pub fn deinit(self: *Tlsa, alloc: Allocator) void {
        switch (self.*) {
            .records => |*r| r.deinit(alloc),
            else => {},
        }
        self.* = .pending;
    }
};

pub const Member = struct {
    /// Lowercase DNS name, NUL-terminated for libc.
    name: [:0]u8,
    port: u16,
    /// The node ID last presented under this name; 0 until first contact.
    id: u64 = 0,
    /// Latest watermark of OUR journal this node claims to have applied.
    /// LATEST wins, never the max: a lower claim means the member rebuilt
    /// its state, and honoring it holds tombstone collection back.
    claim: ?u64 = null,
    tlsa: Tlsa = .pending,
    tlsa_refresh_ms: i64 = 0,
    tlsa_in_flight: bool = false,

    /// Record the node ID presented by an authenticated connection.  A new
    /// ID is a new copy of the state, so the old claim says nothing about it.
    pub fn setId(self: *Member, id: u64) void {
        if (self.id == id) return;
        self.id = id;
        self.claim = null;
    }
};

pub const Table = struct {
    alloc: Allocator,
    items: std.ArrayList(*Member) = .empty,

    pub fn init(alloc: Allocator) Table {
        return .{ .alloc = alloc };
    }

    pub fn deinit(self: *Table) void {
        for (self.items.items) |m| self.destroy(m);
        self.items.deinit(self.alloc);
    }

    fn destroy(self: *Table, m: *Member) void {
        m.tlsa.deinit(self.alloc);
        self.alloc.free(m.name);
        self.alloc.destroy(m);
    }

    pub fn add(self: *Table, name: []const u8, port: u16) !*Member {
        std.debug.assert(self.find(name) == null);
        const m = try self.alloc.create(Member);
        errdefer self.alloc.destroy(m);
        const owned = try self.alloc.allocSentinel(u8, name.len, 0);
        errdefer self.alloc.free(owned);
        _ = std.ascii.lowerString(owned, name);
        m.* = .{ .name = owned, .port = port };
        try self.items.append(self.alloc, m);
        return m;
    }

    /// The caller has already dropped every connection that refers to `m`.
    pub fn remove(self: *Table, m: *Member) void {
        for (self.items.items, 0..) |q, i| {
            if (q != m) continue;
            _ = self.items.orderedRemove(i);
            self.destroy(m);
            return;
        }
        unreachable;
    }

    pub fn find(self: *const Table, name: []const u8) ?*Member {
        for (self.items.items) |m| {
            if (std.ascii.eqlIgnoreCase(m.name, name)) return m;
        }
        return null;
    }

    pub fn findPort(self: *const Table, name: []const u8, port: u16) ?*Member {
        const m = self.find(name) orelse return null;
        return if (m.port == port) m else null;
    }

    pub fn findId(self: *const Table, id: u64) ?*Member {
        if (id == 0) return null;
        for (self.items.items) |m| {
            if (m.id == id) return m;
        }
        return null;
    }

    /// Tombstone retention: true when every configured member has claimed
    /// our journal through `jseq`.  0 means the record has no journal
    /// provenance, which nothing covers.
    pub fn covers(self: *const Table, jseq: u64) bool {
        if (jseq == 0) return false;
        for (self.items.items) |m| {
            const claim = m.claim orelse return false;
            if (claim < jseq) return false;
        }
        return true;
    }
};

// ---- tests ----

const t = std.testing;

test "every configured member must claim before a journal seq is covered" {
    var table = Table.init(t.allocator);
    defer table.deinit();
    const b = try table.add("node-b", 1);
    const c = try table.add("node-c", 1);

    try t.expect(!table.covers(5));
    b.claim = 10;
    try t.expect(!table.covers(5)); // node-c has not claimed
    c.claim = 20;
    try t.expect(table.covers(10));
    try t.expect(!table.covers(11));
    try t.expect(!table.covers(0));

    // A member added later holds collection back until it claims.
    const d = try table.add("node-d", 1);
    try t.expect(!table.covers(5));
    d.claim = 30;
    try t.expect(table.covers(10));

    // A regressed claim is honored.
    d.claim = 3;
    try t.expect(!table.covers(4));

    // A removed member no longer counts.
    table.remove(d);
    try t.expect(table.covers(10));
}

test "a new node ID under the same name clears the old claim" {
    var table = Table.init(t.allocator);
    defer table.deinit();
    const b = try table.add("node-b", 1);
    b.setId(7);
    b.claim = 99;
    b.setId(7);
    try t.expectEqual(@as(?u64, 99), b.claim);
    b.setId(8);
    try t.expectEqual(@as(?u64, null), b.claim);
    try t.expectEqual(@as(?*Member, b), table.findId(8));
    try t.expectEqual(@as(?*Member, null), table.findId(7));
    try t.expectEqual(@as(?*Member, null), table.findId(0));
}

test "names match without regard to case" {
    var table = Table.init(t.allocator);
    defer table.deinit();
    const b = try table.add("Node-B.Example.net", 4590);
    try t.expectEqualStrings("node-b.example.net", b.name);
    try t.expectEqual(@as(?*Member, b), table.find("NODE-B.example.NET"));
    try t.expectEqual(@as(?*Member, null), table.findPort("node-b.example.net", 4591));
}

test "duplicated records do not borrow from the original" {
    const alloc = t.allocator;
    const data = try alloc.dupe(u8, "aabbbb");
    const items = try alloc.alloc(dane.Record, 3);
    items[0] = .{ .usage = .dane_ee, .selector = .spki, .matching_type = .sha256, .data = data[0..2] };
    items[1] = dane.Record.malformed;
    items[2] = .{ .usage = .dane_ta, .selector = .cert, .matching_type = .sha256, .data = data[2..6] };
    var orig = Records{ .items = items, .data = data };
    var copy = try orig.dupe(alloc);
    defer copy.deinit(alloc);
    orig.deinit(alloc);
    try t.expectEqualStrings("aa", copy.items[0].data);
    try t.expectEqual(@as(usize, 0), copy.items[1].data.len);
    try t.expectEqualStrings("bbbb", copy.items[2].data);
}
