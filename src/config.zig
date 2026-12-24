//! brfsd configuration: UCL parsing (base-system privateucl).
//!
//! One source of truth: /usr/local/etc/brfs.conf.  The kernel module never
//! reads this file; brfsd pushes what the kmod needs via ioctl at startup.

const std = @import("std");
const ucl = @import("ucl");
const events = @import("events.zig");
const plaintext = @import("build_options").plaintext;

pub const max_peers = 16;

/// A mesh member as configured: "name:port".
pub const PeerName = struct {
    name: []const u8,
    port: u16,

    pub fn parse(text: []const u8) error{BadPeer}!PeerName {
        const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.BadPeer;
        const port = std.fmt.parseInt(u16, text[colon + 1 ..], 10) catch return error.BadPeer;
        if (port == 0 or !validName(text[0..colon])) return error.BadPeer;
        return .{ .name = text[0..colon], .port = port };
    }
};

/// A DNS host name, as a certificate would carry it.  IP addresses are
/// refused: a node is known by the name in its certificate.
pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > 253) return false;
    var last: []const u8 = "";
    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        if (label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return false;
        }
        last = label;
    }
    for (last) |ch| {
        if (!std.ascii.isDigit(ch)) return true;
    }
    return false; // all digits: an IPv4 address
}

pub const Error = error{
    MissingName,
    BadName,
    BadReplicatedPath,
    BadStateDir,
    StateDirInsideTree,
    NoPeers,
    TooManyPeers,
    BadPeer,
    DuplicatePeer,
    PeerIsSelf,
    MissingTlsCert,
    MissingTlsKey,
};

fn explain(err: Error) []const u8 {
    return switch (err) {
        error.MissingName => "'name' is missing: set it to this node's host name",
        error.BadName => "'name' is not a host name",
        error.BadReplicatedPath => "'replicated_path' must be an absolute path",
        error.BadStateDir => "'state_dir' must be an absolute path",
        error.StateDirInsideTree => "'state_dir' must not be inside 'replicated_path'",
        error.NoPeers => "'peers' is empty",
        error.TooManyPeers => std.fmt.comptimePrint("'peers' has more than {d} entries", .{max_peers}),
        error.BadPeer => "an entry in 'peers' is not \"name:port\"",
        error.DuplicatePeer => "'peers' lists the same name twice",
        error.PeerIsSelf => "'peers' contains this node's own 'name'",
        error.MissingTlsCert => "'tls_cert' is missing",
        error.MissingTlsKey => "'tls_key' is missing",
    };
}

pub const Config = struct {
    /// This node's host name: what its certificate and the other nodes'
    /// 'peers' lists call it.
    name: []const u8 = "",
    replicated_path: []const u8 = "",
    state_dir: []const u8 = "/var/db/brfs",
    listen: []const u8 = "",
    peers: [max_peers]PeerName = undefined,
    num_peers: usize = 0,
    rate_limit: u64 = 0, // bytes/sec egress per peer conn, 0 = unlimited
    /// D36: fetch pipelining depth in bytes (requested ahead of staging),
    /// per fetch.  0 = the built-in default (8 MiB).
    fetch_window: u64 = 0,
    /// D37: chunk-manifest deltas (cross-file seeds).  rdc_min is the
    /// file-size threshold for manifest mode; 0 = built-in default
    /// (64 KiB).  Both SIGHUP-reloadable.
    rdc: bool = true,
    rdc_min: u64 = 0,
    /// PEM files: this node's certificate chain, its key, and the CA that
    /// signs the other nodes (empty = the system trust store).  A plaintext
    /// build ignores all tls_* settings.
    tls_cert: [:0]const u8 = "",
    tls_key: [:0]const u8 = "",
    tls_ca: [:0]const u8 = "",
    /// Kernel offload of the encryption, not encryption itself.
    tls_ktls: bool = true,
    /// Gap #11: op classes to drop at event intake (selective filtering;
    /// bitmask of events.opBit).  The kmod tap stays emit-all — kernel-side
    /// per-root attribution would need the lineage walk the emit-all
    /// decision rejected — so the filter lives here in the daemon.  Dropped
    /// content classes are recovered by the scan floor, not in real time:
    /// this knob is for shedding noisy classes like ATTRIB (mode/mtime
    /// churn), not for content filtering.  OVERFLOW is never droppable.
    events_drop: u32 = 0,

    pub fn peerList(self: *const Config) []const PeerName {
        return self.peers[0..self.num_peers];
    }

    fn addPeer(self: *Config, text: []const u8) Error!void {
        if (self.num_peers == max_peers) return error.TooManyPeers;
        self.peers[self.num_peers] = try PeerName.parse(text);
        self.num_peers += 1;
    }

    /// Validate cross-field rules that parsing alone cannot catch.
    pub fn validate(self: *const Config) Error!void {
        if (self.name.len == 0) return error.MissingName;
        if (!validName(self.name)) return error.BadName;
        if (self.replicated_path.len == 0 or self.replicated_path[0] != '/')
            return error.BadReplicatedPath;
        if (self.state_dir.len == 0 or self.state_dir[0] != '/')
            return error.BadStateDir;
        // state_dir inside the watched tree = staging events feed the
        // journal = self-echo storm.  Reject by prefix at component
        // granularity ("/data/x" must not match "/data/xyz").
        if (std.mem.eql(u8, self.state_dir, self.replicated_path))
            return error.StateDirInsideTree;
        if (std.mem.startsWith(u8, self.state_dir, self.replicated_path)) {
            const rest = self.state_dir[self.replicated_path.len..];
            if (rest.len > 0 and rest[0] == '/')
                return error.StateDirInsideTree;
        }
        // Same-filesystem rule (staging rename(2) must not EXDEV) is
        // checked at startup via statfs — it cannot be evaluated here.

        if (self.num_peers == 0) return error.NoPeers;
        for (self.peerList(), 0..) |p, i| {
            if (std.ascii.eqlIgnoreCase(p.name, self.name)) return error.PeerIsSelf;
            for (self.peers[0..i]) |q| {
                if (std.ascii.eqlIgnoreCase(p.name, q.name)) return error.DuplicatePeer;
            }
        }
        if (!plaintext) {
            if (self.tls_cert.len == 0) return error.MissingTlsCert;
            if (self.tls_key.len == 0) return error.MissingTlsKey;
        }
    }
};

fn getString(root: ucl.Object, key: [*:0]const u8) ?[:0]const u8 {
    const obj = root.lookup(key) orelse return null;
    return obj.toString();
}

fn getUnsigned(root: ucl.Object, key: [*:0]const u8) u64 {
    const obj = root.lookup(key) orelse return 0;
    return switch (obj.objectType()) {
        .int_ => @intCast(@max(obj.toInt(), 0)),
        .string => std.fmt.parseInt(u64, obj.toString() orelse return 0, 10) catch 0,
        else => 0,
    };
}

/// Parse and validate a config file.  Returns null on any failure, after
/// printing the reason (caller logs and exits); UCL objects stay owned by the
/// parser, which outlives the returned Config (static lifetime in practice).
pub fn load(path: [*:0]const u8) ?Config {
    const parser = ucl.Parser.init(0) orelse return null;
    if (!parser.addFile(path)) {
        if (parser.getError()) |e|
            std.debug.print("brfsd: config {s}: {s}\n", .{ path, e });
        return null;
    }
    const root = parser.getObject() orelse return null;

    var cfg = Config{};

    if (getString(root, "name")) |v| cfg.name = v;
    if (getString(root, "replicated_path")) |v| cfg.replicated_path = v;
    if (getString(root, "state_dir")) |v| cfg.state_dir = v;
    if (getString(root, "listen")) |v| cfg.listen = v;
    if (getString(root, "tls_cert")) |v| cfg.tls_cert = v;
    if (getString(root, "tls_key")) |v| cfg.tls_key = v;
    if (getString(root, "tls_ca")) |v| cfg.tls_ca = v;
    if (root.lookup("tls_ktls")) |obj| cfg.tls_ktls = obj.toBool();
    cfg.rate_limit = getUnsigned(root, "rate_limit");
    cfg.fetch_window = getUnsigned(root, "fetch_window");
    if (root.lookup("rdc")) |obj| cfg.rdc = obj.toBool();
    cfg.rdc_min = getUnsigned(root, "rdc_min");

    if (root.lookup("events_drop")) |obj| {
        if (obj.objectType() == .array) {
            var it = obj.iterate();
            while (it.next()) |item| {
                const name = item.toString() orelse continue;
                const op = events.opFromName(name) orelse {
                    std.debug.print("brfsd: config {s}: unknown events_drop op '{s}'\n", .{ path, name });
                    return null;
                };
                if (op == .overflow) {
                    std.debug.print("brfsd: config {s}: events_drop cannot include 'overflow'\n", .{path});
                    return null;
                }
                cfg.events_drop |= events.opBit(op);
            }
        }
    }

    if (root.lookup("peers")) |obj| {
        if (obj.objectType() == .array) {
            var it = obj.iterate();
            while (it.next()) |item| {
                const text = item.toString() orelse "";
                cfg.addPeer(text) catch |err| {
                    std.debug.print("brfsd: config {s}: {s} (at \"{s}\")\n", .{ path, explain(err), text });
                    return null;
                };
            }
        }
    }

    cfg.validate() catch |err| {
        std.debug.print("brfsd: config {s}: {s}\n", .{ path, explain(err) });
        return null;
    };
    return cfg;
}

// ---- tests ----

const t = std.testing;

fn goodConfig() Config {
    var cfg = Config{
        .name = "node-a.example.net",
        .replicated_path = "/data/replicated",
        .tls_cert = "/etc/node.crt",
        .tls_key = "/etc/node.key",
    };
    cfg.addPeer("node-b.example.net:4590") catch unreachable;
    cfg.addPeer("node-c.example.net:4590") catch unreachable;
    return cfg;
}

test "a complete config is accepted" {
    const cfg = goodConfig();
    try cfg.validate();
    try t.expectEqualStrings("node-b.example.net", cfg.peerList()[0].name);
    try t.expectEqual(@as(u16, 4590), cfg.peerList()[0].port);
}

test "each invalid setting is refused with its own error" {
    var cfg = goodConfig();
    cfg.name = "";
    try t.expectError(error.MissingName, cfg.validate());
    cfg = goodConfig();
    cfg.name = "10.0.0.1";
    try t.expectError(error.BadName, cfg.validate());
    cfg = goodConfig();
    cfg.replicated_path = "data";
    try t.expectError(error.BadReplicatedPath, cfg.validate());
    cfg = goodConfig();
    cfg.state_dir = "db";
    try t.expectError(error.BadStateDir, cfg.validate());
    cfg = goodConfig();
    cfg.num_peers = 0;
    try t.expectError(error.NoPeers, cfg.validate());
    cfg = goodConfig();
    try cfg.addPeer("NODE-B.example.net:4591");
    try t.expectError(error.DuplicatePeer, cfg.validate());
    cfg = goodConfig();
    try cfg.addPeer("Node-A.example.net:4590");
    try t.expectError(error.PeerIsSelf, cfg.validate());
}

test "certificate settings are required unless the build is plaintext" {
    var cfg = goodConfig();
    cfg.tls_cert = "";
    if (plaintext) try cfg.validate() else try t.expectError(error.MissingTlsCert, cfg.validate());
    cfg = goodConfig();
    cfg.tls_key = "";
    if (plaintext) try cfg.validate() else try t.expectError(error.MissingTlsKey, cfg.validate());
}

test "peers must be name:port" {
    const bad = [_][]const u8{
        "",             "node-b",         "node-b:",       "node-b:0",
        "node-b:70000", ":4590",          "10.0.0.2:4590", "[::1]:4590",
        "::1:4590",     "*.example:4590", ".example:4590", "node-b.:4590",
        "no de-b:4590", "-node:4590",     "node..b:4590",  "a" ** 64 ++ ":4590",
    };
    for (bad) |text| try t.expectError(error.BadPeer, PeerName.parse(text));
    const good = try PeerName.parse("3com.example:1");
    try t.expectEqualStrings("3com.example", good.name);

    var cfg = Config{};
    for (0..max_peers) |_| try cfg.addPeer("x:1");
    try t.expectError(error.TooManyPeers, cfg.addPeer("x:1"));
}

test "state_dir inside the watched tree is refused" {
    var cfg = goodConfig();
    cfg.state_dir = "/data/replicated/.brfs";
    try t.expectError(error.StateDirInsideTree, cfg.validate());

    // Same name, exact match:
    cfg.state_dir = "/data/replicated";
    try t.expectError(error.StateDirInsideTree, cfg.validate());

    // Component-granularity: "/data/replicated2" is NOT inside the tree:
    cfg.state_dir = "/data/replicated2/.brfs";
    try cfg.validate();
}

test "load reads a file and refuses a bad one" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const base = try tmp.dir.realpathAlloc(t.allocator, ".");
    defer t.allocator.free(base);
    const path = try std.fmt.allocPrintSentinel(t.allocator, "{s}/brfs.conf", .{base}, 0);
    defer t.allocator.free(path);
    const base_conf =
        \\name = "node-a"
        \\replicated_path = "/data/replicated"
        \\listen = "0.0.0.0:4590"
        \\tls_cert = "/etc/a.crt"
        \\tls_key = "/etc/a.key"
        \\rate_limit = 1000
        \\
    ;
    const good = base_conf ++ "peers = [ \"node-b:4590\", \"node-c:4591\" ]\n";
    try tmp.dir.writeFile(.{ .sub_path = "brfs.conf", .data = good });
    const cfg = load(path).?;
    try t.expectEqualStrings("node-a", cfg.name);
    try t.expectEqual(@as(usize, 2), cfg.num_peers);
    try t.expectEqual(@as(u16, 4591), cfg.peerList()[1].port);
    try t.expectEqual(@as(u64, 1000), cfg.rate_limit);

    for ([_][]const u8{
        "",
        "peers = [ \"10.0.0.1:4590\" ]\n",
        "peers = [ 4590 ]\n",
        "peers = [ \"node-a:4590\" ]\n",
    }) |peers| {
        const text = try std.mem.concat(t.allocator, u8, &.{ base_conf, peers });
        defer t.allocator.free(text);
        try tmp.dir.writeFile(.{ .sub_path = "brfs.conf", .data = text });
        try t.expect(load(path) == null);
    }
}
