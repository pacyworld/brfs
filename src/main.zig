//! brfsd — BrFS replication daemon.
//!
//! Thin entry point: config, device setup, then the daemon core
//! (daemon.zig): one kqueue loop + one drainer thread owning the ring pop.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const config = @import("config.zig");
const events = @import("events.zig");
const daemon = @import("daemon.zig");

const default_config_path = "/usr/local/etc/brfs.conf";

const plaintext = @import("build_options").plaintext;

var debug_allocator: std.heap.DebugAllocator(.{}) = .init;

pub fn main() !void {
    const alloc = if (builtin.mode == .Debug) debug_allocator.allocator() else std.heap.smp_allocator;

    // Block process-directed signals BEFORE any thread spawns: the kernel
    // delivers a process signal to ANY thread not masking it, and the
    // drainer/completion threads inherit this mask — without it a HUP/TERM
    // can land on a worker and kill the process outright (rig-proven: the
    // SIGHUP reload was logged on the core thread in one race and the
    // process died silently in another).  nohup/daemon(8) supervision
    // starts us with SIGHUP=SIG_IGN, which EVFILT_SIGNAL never reports —
    // reset the disposition to DFL; the mask keeps delivery deferred.
    var sigmask = posix.sigemptyset();
    _ = std.c.sigaddset(&sigmask, 15);
    _ = std.c.sigaddset(&sigmask, 2);
    _ = std.c.sigaddset(&sigmask, 1);
    _ = std.c.sigprocmask(std.c.SIG.BLOCK, &sigmask, null);
    const dfl = posix.Sigaction{
        .handler = .{ .handler = posix.SIG.DFL },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(1, &dfl, null);

    var config_path: [*:0]const u8 = default_config_path;

    var args = std.process.args();
    _ = args.skip();
    while (args.next()) |arg| {
        if (std.mem.startsWith(u8, arg, "--config=")) {
            config_path = arg[9.. :0];
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            const help =
                "usage: brfsd [options]\n" ++
                "\n" ++
                "Options:\n" ++
                "  --config=PATH   Config file (default: " ++ default_config_path ++ ")\n" ++
                "  --version       Show the version\n" ++
                "  --help          Show this help\n";
            _ = posix.write(1, help) catch {};
            return;
        } else if (std.mem.eql(u8, arg, "--version")) {
            _ = posix.write(1, "brfsd " ++ daemon.version_text ++ "\n") catch {};
            return;
        }
    }

    const cfg = config.load(config_path) orelse {
        daemon.log(.err, "cannot load config {s}", .{config_path});
        return error.ConfigFailed;
    };
    daemon.log(.info, "brfsd {s} name={s} path={s} peers={d}", .{
        daemon.version_text, cfg.name, cfg.replicated_path, cfg.num_peers,
    });
    if (plaintext)
        daemon.log(.warn, "PLAINTEXT BUILD: peers are neither authenticated nor encrypted; lab use only", .{});

    const dev_fd = events.openDevice() catch |err| {
        daemon.log(.err, "cannot open {s}: {s} (is brfs.ko loaded? stale brfsd?)", .{
            events.dev_path, @errorName(err),
        });
        return err;
    };
    // Not closed on the error paths below on purpose: process exit does it.

    events.addRoot(dev_fd, cfg.replicated_path, 0) catch |err| {
        daemon.log(.err, "ADDROOT {s}: {s}", .{ cfg.replicated_path, @errorName(err) });
        return err;
    };
    daemon.log(.info, "watch root registered: {s}", .{cfg.replicated_path});

    // Drainer wakeup pipe (both ends non-blocking; the core loop drains
    // with EV_CLEAR, the drainer drops wakeups on a full pipe).
    const pfds = try posix.pipe();
    var fl = std.c.fcntl(pfds[0], 3, @as(c_int, 0)); // F_GETFL
    _ = std.c.fcntl(pfds[0], 4, fl | @as(c_int, 0x0004)); // F_SETFL | O_NONBLOCK
    fl = std.c.fcntl(pfds[1], 3, @as(c_int, 0));
    _ = std.c.fcntl(pfds[1], 4, fl | @as(c_int, 0x0004));

    var d = try daemon.Daemon.init(alloc, &cfg, dev_fd, pfds[0], pfds[1]);
    d.cfg_path = config_path; // SIGHUP reload (gap #19)

    const drainer = try std.Thread.spawn(.{}, daemon.drainerEntry, .{ dev_fd, &d.evq });
    drainer.detach();

    try d.run();
}

test {
    std.testing.refAllDecls(@import("config.zig"));
    std.testing.refAllDecls(@import("events.zig"));
    std.testing.refAllDecls(@import("contentset.zig"));
    std.testing.refAllDecls(@import("journal.zig"));
    std.testing.refAllDecls(@import("protocol.zig"));
    std.testing.refAllDecls(@import("peer.zig"));
    std.testing.refAllDecls(@import("installer.zig"));
    std.testing.refAllDecls(@import("resync.zig"));
    std.testing.refAllDecls(@import("server.zig"));
    std.testing.refAllDecls(@import("ctl.zig"));
    std.testing.refAllDecls(@import("daemon.zig"));
    std.testing.refAllDecls(@import("tls.zig"));
    std.testing.refAllDecls(@import("guard.zig"));
    std.testing.refAllDecls(@import("members.zig"));
    std.testing.refAllDecls(@import("offload.zig"));
    std.testing.refAllDecls(@import("testpki.zig"));
}
