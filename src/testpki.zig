//! testpki.zig: throwaway certificates for unit tests, made with openssl(1).

const std = @import("std");
const Allocator = std.mem.Allocator;
const tls = @import("tls.zig");
const c = @cImport(@cInclude("openssl/ssl.h"));

pub const Leaf = struct {
    /// subjectAltName value, for example "DNS:node-a".
    san: []const u8,
    eku: ?[]const u8 = "serverAuth,clientAuth",
    /// CA that signs it: files `<ca>.key` and `<ca>.pem`.
    ca: []const u8 = "ca",
    expired: bool = false,
};

pub const Dir = struct {
    alloc: Allocator,
    tmp: std.testing.TmpDir,
    path: []u8,

    /// A directory with one CA named "ca".
    pub fn init(alloc: Allocator) !Dir {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();
        var self = Dir{ .alloc = alloc, .tmp = tmp, .path = try tmp.dir.realpathAlloc(alloc, ".") };
        errdefer alloc.free(self.path);
        try self.makeCa("ca");
        return self;
    }

    pub fn deinit(self: *Dir) void {
        self.alloc.free(self.path);
        self.tmp.cleanup();
    }

    pub fn openssl(self: *Dir, args: []const []const u8) !void {
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(self.alloc);
        try argv.append(self.alloc, "openssl");
        try argv.appendSlice(self.alloc, args);
        const res = try std.process.Child.run(.{
            .allocator = self.alloc,
            .argv = argv.items,
            .cwd = self.path,
            .max_output_bytes = 1 << 20,
        });
        defer self.alloc.free(res.stdout);
        defer self.alloc.free(res.stderr);
        if (res.term != .Exited or res.term.Exited != 0) {
            std.debug.print("openssl {s} failed: {s}\n", .{ args[0], res.stderr });
            return error.OpensslFailed;
        }
    }

    fn fmt(self: *Dir, comptime f: []const u8, args: anytype) ![]u8 {
        return std.fmt.allocPrint(self.alloc, f, args);
    }

    pub fn makeCa(self: *Dir, name: []const u8) !void {
        const key = try self.fmt("{s}.key", .{name});
        defer self.alloc.free(key);
        const pem = try self.fmt("{s}.pem", .{name});
        defer self.alloc.free(pem);
        const subject = try self.fmt("/CN=Test {s}", .{name});
        defer self.alloc.free(subject);
        try self.openssl(&.{
            "req",                                   "-x509",
            "-newkey",                               "ec",
            "-pkeyopt",                              "ec_paramgen_curve:P-256",
            "-nodes",                                "-keyout",
            key,                                     "-out",
            pem,                                     "-days",
            "2",                                     "-subj",
            subject,                                 "-addext",
            "basicConstraints=critical,CA:TRUE",     "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        });
    }

    /// Writes `<name>.key` and `<name>.pem` (leaf followed by its CA).
    pub fn makeLeaf(self: *Dir, name: []const u8, leaf: Leaf) !void {
        const a = self.alloc;
        const key = try self.fmt("{s}.key", .{name});
        defer a.free(key);
        const csr = try self.fmt("{s}.csr", .{name});
        defer a.free(csr);
        const crt = try self.fmt("{s}.crt", .{name});
        defer a.free(crt);
        const ext_name = try self.fmt("{s}.ext", .{name});
        defer a.free(ext_name);
        const pem = try self.fmt("{s}.pem", .{name});
        defer a.free(pem);
        const ca_key = try self.fmt("{s}.key", .{leaf.ca});
        defer a.free(ca_key);
        const ca_pem = try self.fmt("{s}.pem", .{leaf.ca});
        defer a.free(ca_pem);

        try self.openssl(&.{
            "req",    "-newkey",  "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout",  key,  "-out",     csr,
            "-subj",  "/CN=leaf",
        });
        const eku = if (leaf.eku) |e| try self.fmt("extendedKeyUsage={s}\n", .{e}) else try a.dupe(u8, "");
        defer a.free(eku);
        const ext = try self.fmt("basicConstraints=critical,CA:FALSE\n" ++
            "keyUsage=critical,digitalSignature\n{s}subjectAltName={s}\n", .{ eku, leaf.san });
        defer a.free(ext);
        try self.tmp.dir.writeFile(.{ .sub_path = ext_name, .data = ext });

        var args: std.ArrayList([]const u8) = .empty;
        defer args.deinit(a);
        try args.appendSlice(a, &.{
            "x509", "-req", "-in", csr, "-CA", ca_pem, "-CAkey", ca_key, "-CAcreateserial", "-out", crt, "-extfile", ext_name,
        });
        try args.appendSlice(a, if (leaf.expired)
            &.{ "-not_before", "20200101000000Z", "-not_after", "20200102000000Z" }
        else
            &.{ "-days", "1" });
        try self.openssl(args.items);
        try self.concat(pem, &.{ crt, ca_pem });
    }

    pub fn concat(self: *Dir, out: []const u8, parts: []const []const u8) !void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.alloc);
        for (parts) |p| {
            const data = try self.tmp.dir.readFileAlloc(self.alloc, p, 1 << 20);
            defer self.alloc.free(data);
            try buf.appendSlice(self.alloc, data);
        }
        try self.tmp.dir.writeFile(.{ .sub_path = out, .data = buf.items });
    }

    /// SHA-256 of the first certificate in `pem`.
    pub fn certSha256(self: *Dir, pem: []const u8) ![32]u8 {
        try self.openssl(&.{ "x509", "-in", pem, "-outform", "DER", "-out", "digest.der" });
        const der = try self.tmp.dir.readFileAlloc(self.alloc, "digest.der", 1 << 20);
        defer self.alloc.free(der);
        var out: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(der, &out, .{});
        return out;
    }

    /// Absolute NUL-terminated path; caller frees.
    pub fn file(self: *Dir, comptime f: []const u8, args: anytype) ![:0]u8 {
        const rel = try self.fmt(f, args);
        defer self.alloc.free(rel);
        return std.fmt.allocPrintSentinel(self.alloc, "{s}/{s}", .{ self.path, rel }, 0);
    }

    /// Context of a peer that ignores the rules: it presents `<name>.pem`
    /// (null: no certificate) without checking it, and verifies nobody.
    pub fn attacker(self: *Dir, name: ?[]const u8) !tls.TlsContext {
        const ctx = c.SSL_CTX_new(c.TLS_method()) orelse return error.InitFailed;
        errdefer c.SSL_CTX_free(ctx);
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
        if (name) |n| {
            const cert = try self.file("{s}.pem", .{n});
            defer self.alloc.free(cert);
            const key = try self.file("{s}.key", .{n});
            defer self.alloc.free(key);
            if (c.SSL_CTX_use_certificate_chain_file(ctx, cert.ptr) != 1) return error.CertLoadFailed;
            if (c.SSL_CTX_use_PrivateKey_file(ctx, key.ptr, c.SSL_FILETYPE_PEM) != 1) return error.KeyLoadFailed;
        }
        return .{ .ctx = @ptrCast(ctx), .expires_at = 0, .ca_digest = @splat(0) };
    }

    /// Context for `<name>.pem` that expects the node to be called `node`
    /// and trusts `<ca>.pem`.  kTLS is off: both ends share this host.
    pub fn context(self: *Dir, name: []const u8, node: []const u8, ca: []const u8) !tls.TlsContext {
        const cert = try self.file("{s}.pem", .{name});
        defer self.alloc.free(cert);
        const key = try self.file("{s}.key", .{name});
        defer self.alloc.free(key);
        const ca_file = try self.file("{s}.pem", .{ca});
        defer self.alloc.free(ca_file);
        return tls.TlsContext.init(.{ .name = node, .cert = cert, .key = key, .ca = ca_file, .ktls = false });
    }
};
