//! OpenSSL TLS wrapper for brfsd peer transport.
//!
//! Provides non-blocking TLS handshake, read and write over kqueue-driven
//! sockets. When KTLS is available (FreeBSD KERN_TLS and OpenSSL 3.x with
//! SSL_OP_ENABLE_KTLS), the kernel handles symmetric crypto after the
//! handshake while the framed byte stream stays on plain nonblocking
//! kqueue sockets.
//!
//! Peer verification uses the shared dane module's OpenSSL backend when a
//! connection supplies TLSA records and reference identifiers; otherwise
//! the connection verifies the chain against the context's CA trust store.
//!
//! mTLS: both server and client contexts present certificates for mutual
//! authentication. The PSK-based HELLO handshake still runs over the TLS
//! channel (defense in depth: TLS proves identity and encrypts; PSK proves
//! cluster membership).

const std = @import("std");
const posix = std.posix;
const dane = @import("dane");
const dane_openssl = @import("dane-openssl");

const c = @cImport({
    @cInclude("openssl/ssl.h");
    @cInclude("openssl/err.h");
    @cInclude("openssl/x509.h");
});

/// SSL_OP_ENABLE_KTLS: enables kernel TLS offload on FreeBSD.
/// After handshake, OpenSSL hands session keys to the kernel via
/// TCP_TXTLS_ENABLE/TCP_RXTLS_ENABLE.  Symmetric crypto moves to
/// the kernel and SSL_read/SSL_write become thin wrappers over
/// read/write on the socket.  Silently ignored if unsupported.
const SSL_OP_ENABLE_KTLS: c_ulong = 0x8;

/// Non-blocking event-loop modes.  Without PARTIAL_WRITE an SSL_write
/// that hits backpressure returns WANT_* with an internal pending state
/// pointing at the CALLER's buffer, and the retry must pass the identical
/// pointer — the peer wbuf is an ArrayList that reallocs on append, so a
/// frame queued between attempts moved the pointer and corrupted the TLS
/// record stream (bad record MAC -> mutual conn drop).  Rig-proven
/// 2026-08-29: TLS bursts through delayed links (dummynet/ng_pipe)
/// flapped every 30s while plain TCP was healthy.  PARTIAL_WRITE makes
/// SSL_write consume-and-report like write(2); MOVING_WRITE_BUFFER makes
/// retries safe after a realloc.
const SSL_MODE_ENABLE_PARTIAL_WRITE: c_ulong = 0x1;
const SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER: c_ulong = 0x2;

/// Result of a non-blocking TLS handshake attempt.
pub const HandshakeResult = enum {
    complete,
    want_read,
    want_write,
};

/// Result of a non-blocking TLS read or write.
pub const IoResult = union(enum) {
    ok: usize,
    want_read,
    want_write,
};

pub const TlsError = error{
    InitFailed,
    CertLoadFailed,
    KeyLoadFailed,
    KeyMismatch,
    HandshakeFailed,
    CertRejected,
    TlsaLookupFailed,
    ReadFailed,
    WriteFailed,
    ConnectionClosed,
    OutOfMemory,
};

// ============================================================================
// TlsContext: shared across all peer connections, created once at startup
// ============================================================================

pub const TlsContext = struct {
    ctx: *c.SSL_CTX,

    /// Initialize a TLS context for both server (accepting) and client
    /// (dialing) roles. Uses TLS_method() which supports both directions.
    ///
    /// cert_path / key_path: PEM-encoded node certificate and private key.
    /// ca_path: optional fallback trust anchor file. When null the system
    ///          trust store is loaded; an empty store fails closed for PKIX.
    pub fn init(
        cert_path: [*:0]const u8,
        key_path: [*:0]const u8,
        ca_path: ?[*:0]const u8,
        enable_ktls: bool,
    ) TlsError!TlsContext {
        const method = c.TLS_method() orelse return TlsError.InitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return TlsError.InitFailed;
        errdefer c.SSL_CTX_free(ctx);

        // Load node certificate (full chain if available)
        if (c.SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1)
            return TlsError.CertLoadFailed;

        // Load private key
        if (c.SSL_CTX_use_PrivateKey_file(ctx, key_path, c.SSL_FILETYPE_PEM) != 1)
            return TlsError.KeyLoadFailed;

        // Verify key matches cert
        if (c.SSL_CTX_check_private_key(ctx) != 1)
            return TlsError.KeyMismatch;

        // Fallback trust store for PKIX verification and PKIX TLSA usages.
        if (ca_path) |cap| {
            if (c.SSL_CTX_load_verify_locations(ctx, cap, null) != 1)
                return TlsError.CertLoadFailed;
        } else {
            dane_openssl.pkixFallbackContext(@ptrCast(ctx)) catch {};
        }

        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
        dane_openssl.enableContext(@ptrCast(ctx)) catch return TlsError.InitFailed;

        // Session ID context (required with SSL_VERIFY_PEER active)
        const sid_ctx = "brfsd";
        _ = c.SSL_CTX_set_session_id_context(ctx, sid_ctx, sid_ctx.len);

        // TLS 1.3 minimum (strongest available; supported by our rig)
        _ = c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION);

        // Non-blocking partial-write modes (see constants above).
        _ = c.SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

        // Enable KTLS: offloads symmetric crypto to kernel after handshake.
        // Silently ignored if kernel or library lacks support.
        if (enable_ktls)
            _ = c.SSL_CTX_set_options(ctx, SSL_OP_ENABLE_KTLS);

        return TlsContext{ .ctx = ctx };
    }

    pub fn deinit(self: *TlsContext) void {
        c.SSL_CTX_free(self.ctx);
        self.ctx = undefined;
    }
};

// ============================================================================
// TlsConn: per-peer TLS connection state
// ============================================================================

/// Caller-supplied TLSA lookup outcome for a connection.
pub const TlsaSource = union(enum) {
    /// No TLSA lookup is wired for this connection; use the CA path.
    none,
    /// Records returned by the caller's resolver.
    records: []const dane.Record,
    /// The caller's TLSA lookup failed or returned a bogus answer.
    failed,
};

/// Per-connection verification inputs. `records` and `names` must outlive
/// the handshake.
pub const Auth = struct {
    tlsa: TlsaSource = .none,
    names: []const []const u8 = &.{},
    policy: dane.Policy = .{ .dane_ee_name_check = true },
};

pub const TlsConn = struct {
    ssl: *c.SSL,
    auth_set: dane.RecordSet = undefined,
    auth_policy: dane.Policy = .{ .dane_ee_name_check = true },
    auth_prepared: dane_openssl.Prepared = .no_usable_records,
    auth_module: bool = false,

    /// Create a server-side (accepting) TLS connection.
    /// The fd must already be connected and non-blocking.
    pub fn initServer(ctx: TlsContext, fd: posix.fd_t) TlsError!TlsConn {
        return initServerAuth(ctx, fd, .{});
    }

    pub fn initServerAuth(ctx: TlsContext, fd: posix.fd_t, auth: Auth) TlsError!TlsConn {
        const ssl = c.SSL_new(ctx.ctx) orelse return TlsError.InitFailed;
        errdefer c.SSL_free(ssl);
        if (c.SSL_set_fd(ssl, @intCast(fd)) != 1)
            return TlsError.InitFailed;
        c.SSL_set_accept_state(ssl);
        var tc = TlsConn{ .ssl = ssl };
        try tc.applyAuth(auth);
        return tc;
    }

    /// Create a client-side (dialing) TLS connection.
    pub fn initClient(ctx: TlsContext, fd: posix.fd_t) TlsError!TlsConn {
        return initClientAuth(ctx, fd, .{});
    }

    pub fn initClientAuth(ctx: TlsContext, fd: posix.fd_t, auth: Auth) TlsError!TlsConn {
        const ssl = c.SSL_new(ctx.ctx) orelse return TlsError.InitFailed;
        errdefer c.SSL_free(ssl);
        if (c.SSL_set_fd(ssl, @intCast(fd)) != 1)
            return TlsError.InitFailed;
        c.SSL_set_connect_state(ssl);
        var tc = TlsConn{ .ssl = ssl };
        try tc.applyAuth(auth);
        return tc;
    }

    fn applyAuth(self: *TlsConn, auth: Auth) TlsError!void {
        switch (auth.tlsa) {
            .failed => return TlsError.TlsaLookupFailed,
            .none => {
                if (auth.names.len == 0) return;
                self.auth_set = dane.RecordSet.init(&.{}) catch return TlsError.InitFailed;
            },
            .records => |records| {
                if (auth.names.len == 0) return TlsError.InitFailed;
                self.auth_set = dane.RecordSet.init(records) catch return TlsError.InitFailed;
            },
        }
        const refs: dane.ReferenceIds = .{ .names = auth.names };
        self.auth_policy = auth.policy;
        self.auth_prepared = dane_openssl.prepare(@ptrCast(self.ssl), &self.auth_set, refs, auth.policy) catch |err| switch (err) {
            error.UnusableRecords => return TlsError.CertRejected,
            else => return TlsError.InitFailed,
        };
        self.auth_module = true;
    }

    /// Perform or continue the TLS handshake (non-blocking).
    /// Returns want_read/want_write when the socket isn't ready;
    /// the caller re-arms the appropriate kqueue filter and retries.
    pub fn doHandshake(self: *TlsConn) TlsError!HandshakeResult {
        const ret = c.SSL_do_handshake(self.ssl);
        if (ret == 1) {
            if (self.auth_module) {
                const verdict = dane_openssl.verdict(@ptrCast(self.ssl), self.auth_prepared, &self.auth_set, self.auth_policy);
                if (verdict.outcome != .verified) {
                    drainErrorQueue();
                    return TlsError.CertRejected;
                }
            }
            return .complete;
        }

        const err = c.SSL_get_error(self.ssl, ret);
        switch (err) {
            c.SSL_ERROR_WANT_READ => return .want_read,
            c.SSL_ERROR_WANT_WRITE => return .want_write,
            else => {
                if (self.auth_module) {
                    const verdict = dane_openssl.verdict(@ptrCast(self.ssl), self.auth_prepared, &self.auth_set, self.auth_policy);
                    if (verdict.outcome == .failed) {
                        const failure = verdict.failure orelse .backend_error;
                        if (failure != .backend_error) {
                            drainErrorQueue();
                            return TlsError.CertRejected;
                        }
                    }
                }
                drainErrorQueue();
                return TlsError.HandshakeFailed;
            },
        }
    }

    /// Read decrypted data.  With KTLS active this is a thin wrapper
    /// over kernel recvmsg; without KTLS it decrypts in userspace.
    pub fn read(self: *TlsConn, buf: []u8) TlsError!IoResult {
        const ret = c.SSL_read(self.ssl, buf.ptr, @intCast(buf.len));
        if (ret > 0) return .{ .ok = @intCast(ret) };

        const err = c.SSL_get_error(self.ssl, ret);
        return switch (err) {
            c.SSL_ERROR_WANT_READ => .want_read,
            c.SSL_ERROR_WANT_WRITE => .want_write,
            c.SSL_ERROR_ZERO_RETURN => TlsError.ConnectionClosed,
            else => {
                logSslError("read", err);
                return TlsError.ReadFailed;
            },
        };
    }

    /// Write data.  With KTLS active this is a thin wrapper over
    /// kernel sendmsg; without KTLS it encrypts in userspace.
    pub fn write(self: *TlsConn, data: []const u8) TlsError!IoResult {
        const ret = c.SSL_write(self.ssl, data.ptr, @intCast(data.len));
        if (ret > 0) return .{ .ok = @intCast(ret) };

        const err = c.SSL_get_error(self.ssl, ret);
        return switch (err) {
            c.SSL_ERROR_WANT_READ => .want_read,
            c.SSL_ERROR_WANT_WRITE => .want_write,
            else => {
                logSslError("write", err);
                return TlsError.WriteFailed;
            },
        };
    }

    /// Bytes already decrypted in the SSL internal buffer.
    pub fn pending(self: *TlsConn) usize {
        const ret = c.SSL_pending(self.ssl);
        return if (ret > 0) @intCast(ret) else 0;
    }

    /// Extract the peer's leaf certificate as DER-encoded bytes.
    /// Caller owns the returned memory; null if no peer cert.
    pub fn getPeerCertDer(self: *TlsConn, alloc: std.mem.Allocator) TlsError!?[]u8 {
        const x509 = c.SSL_get0_peer_certificate(self.ssl) orelse return null;
        const der_len = c.i2d_X509(x509, null);
        if (der_len <= 0) return null;

        const buf = alloc.alloc(u8, @intCast(der_len)) catch return TlsError.OutOfMemory;
        errdefer alloc.free(buf);

        var ptr: [*c]u8 = buf.ptr;
        const written = c.i2d_X509(x509, &ptr);
        if (written != der_len) {
            alloc.free(buf);
            return null;
        }
        return buf;
    }

    /// Initiate a clean TLS shutdown (close_notify).
    pub fn shutdown(self: *TlsConn) void {
        _ = c.SSL_shutdown(self.ssl);
    }

    pub fn deinit(self: *TlsConn) void {
        c.SSL_free(self.ssl);
        self.ssl = undefined;
    }
};

fn drainErrorQueue() void {
    while (c.ERR_get_error() != 0) {}
}

/// Rig diagnostics: surface the OpenSSL error behind a failed SSL_read/
/// SSL_write (stderr -> daemon log).  Without this, "read failed"/
/// "write failed" drops are opaque.
fn logSslError(comptime op: []const u8, ssl_err: c_int) void {
    var ebuf: [256]u8 = undefined;
    const code = c.ERR_get_error();
    if (code != 0) {
        c.ERR_error_string_n(code, &ebuf, ebuf.len);
        std.debug.print("brfsd[tls] {s} failed: ssl_err={d} {s}\n", .{ op, ssl_err, std.mem.sliceTo(&ebuf, 0) });
    } else {
        std.debug.print("brfsd[tls] {s} failed: ssl_err={d} (no ssl error queued)\n", .{ op, ssl_err });
    }
    drainErrorQueue();
}

// ============================================================================
// Tests
// ============================================================================

const t = std.testing;

const CertDir = struct {
    tmp: std.testing.TmpDir,
    path_buf: [std.fs.max_path_bytes]u8 = undefined,
    path_len: usize = 0,

    fn init() !CertDir {
        var self = CertDir{ .tmp = std.testing.tmpDir(.{}) };
        const p = try self.tmp.dir.realpath(".", &self.path_buf);
        self.path_len = p.len;
        return self;
    }

    fn path(self: *const CertDir) []const u8 {
        return self.path_buf[0..self.path_len];
    }

    fn deinit(self: *CertDir) void {
        self.tmp.cleanup();
    }
};

fn openssl(alloc: std.mem.Allocator, cwd: []const u8, args: []const []const u8) !void {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(alloc);
    try argv.append(alloc, "openssl");
    try argv.appendSlice(alloc, args);
    const res = try std.process.Child.run(.{
        .allocator = alloc,
        .argv = argv.items,
        .cwd = cwd,
        .max_output_bytes = 1 << 20,
    });
    defer alloc.free(res.stdout);
    defer alloc.free(res.stderr);
    switch (res.term) {
        .Exited => |code| if (code != 0) {
            std.debug.print("openssl {s} failed ({d}): {s}\n", .{ args[0], code, res.stderr });
            return error.OpensslFailed;
        },
        else => return error.OpensslFailed,
    }
}

fn makeCa(
    alloc: std.mem.Allocator,
    dir: *const CertDir,
    key_name: []const u8,
    cert_name: []const u8,
    cn: []const u8,
) !void {
    const subject = try std.fmt.allocPrint(alloc, "/CN={s}", .{cn});
    defer alloc.free(subject);
    try openssl(alloc, dir.path(), &.{
        "req",                                   "-x509",   "-newkey", "ec",      "-pkeyopt",                          "ec_paramgen_curve:P-256",
        "-nodes",                                "-keyout", key_name,  "-out",    cert_name,                           "-days",
        "1",                                     "-subj",   subject,   "-addext", "basicConstraints=critical,CA:TRUE", "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    });
}

fn makeLeafSignedBy(
    alloc: std.mem.Allocator,
    dir: *const CertDir,
    ca_key: []const u8,
    ca_cert: []const u8,
    key_name: []const u8,
    cert_name: []const u8,
    cn: []const u8,
    san: []const u8,
) !void {
    const subject = try std.fmt.allocPrint(alloc, "/CN={s}", .{cn});
    defer alloc.free(subject);
    const csr_name = try std.fmt.allocPrint(alloc, "{s}.csr", .{cert_name});
    defer alloc.free(csr_name);
    try openssl(alloc, dir.path(), &.{
        "req",    "-newkey", "ec",     "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", key_name, "-out",     csr_name,
        "-subj",  subject,
    });
    const ext_name = try std.fmt.allocPrint(alloc, "{s}.ext", .{cert_name});
    defer alloc.free(ext_name);
    const ext = try std.fmt.allocPrint(alloc, "basicConstraints=critical,CA:FALSE\n" ++
        "keyUsage=critical,digitalSignature\n" ++
        "extendedKeyUsage=serverAuth,clientAuth\n" ++
        "subjectAltName=DNS:{s}\n", .{san});
    defer alloc.free(ext);
    try dir.tmp.dir.writeFile(.{ .sub_path = ext_name, .data = ext });
    try openssl(alloc, dir.path(), &.{
        "x509",            "-req", "-in",     csr_name, "-CA", ca_cert,    "-CAkey", ca_key,
        "-CAcreateserial", "-out", cert_name, "-days",  "1",   "-extfile", ext_name,
    });
}

fn makeChain(
    alloc: std.mem.Allocator,
    dir: *const CertDir,
    out_name: []const u8,
    leaf_name: []const u8,
    ca_name: []const u8,
) !void {
    const leaf = try dir.tmp.dir.readFileAlloc(alloc, leaf_name, 1 << 20);
    defer alloc.free(leaf);
    const ca = try dir.tmp.dir.readFileAlloc(alloc, ca_name, 1 << 20);
    defer alloc.free(ca);
    const out = try std.mem.concat(alloc, u8, &.{ leaf, ca });
    defer alloc.free(out);
    try dir.tmp.dir.writeFile(.{ .sub_path = out_name, .data = out });
}

fn certSha256(alloc: std.mem.Allocator, dir: *const CertDir, pem_name: []const u8) ![32]u8 {
    const der_name = try std.fmt.allocPrint(alloc, "{s}.der", .{pem_name});
    defer alloc.free(der_name);
    try openssl(alloc, dir.path(), &.{
        "x509", "-in", pem_name, "-outform", "DER", "-out", der_name,
    });
    const der = try dir.tmp.dir.readFileAlloc(alloc, der_name, 1 << 20);
    defer alloc.free(der);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(der, &out, .{});
    return out;
}

/// Real test PKI: CA, leaf (SAN localhost), and leaf+CA chain.
const RealPki = struct {
    ca_sha256: [32]u8,
    leaf_sha256: [32]u8,
};

fn makeReal(alloc: std.mem.Allocator, dir: *const CertDir) !RealPki {
    try makeCa(alloc, dir, "ca.key", "ca.pem", "Test Root");
    try makeLeafSignedBy(alloc, dir, "ca.key", "ca.pem", "leaf.key", "leaf.pem", "leaf", "localhost");
    try makeChain(alloc, dir, "chain.pem", "leaf.pem", "ca.pem");
    return .{
        .ca_sha256 = try certSha256(alloc, dir, "ca.pem"),
        .leaf_sha256 = try certSha256(alloc, dir, "leaf.pem"),
    };
}

fn makeCtx(dir: *const CertDir, cert_name: []const u8, key_name: []const u8) !TlsContext {
    var cert_buf: [std.fs.max_path_bytes]u8 = undefined;
    var key_buf: [std.fs.max_path_bytes]u8 = undefined;
    var ca_buf: [std.fs.max_path_bytes]u8 = undefined;
    const cert_z = try std.fmt.bufPrintZ(&cert_buf, "{s}/{s}", .{ dir.path(), cert_name });
    const key_z = try std.fmt.bufPrintZ(&key_buf, "{s}/{s}", .{ dir.path(), key_name });
    const ca_z = try std.fmt.bufPrintZ(&ca_buf, "{s}/ca.pem", .{dir.path()});
    return TlsContext.init(cert_z.ptr, key_z.ptr, ca_z.ptr, false);
}

const Pair = struct {
    fds: [2]c_int,
    server: TlsConn,
    client: TlsConn,

    fn init(
        server_ctx: *TlsContext,
        client_ctx: *TlsContext,
        server_auth: Auth,
        client_auth: Auth,
    ) !Pair {
        var fds: [2]c_int = undefined;
        try t.expectEqual(@as(c_int, 0), std.c.socketpair(
            std.posix.AF.UNIX,
            std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC,
            0,
            &fds,
        ));
        errdefer posix.close(fds[0]);
        errdefer posix.close(fds[1]);
        var pair: Pair = undefined;
        pair.fds = fds;
        pair.server = try TlsConn.initServerAuth(server_ctx.*, fds[0], server_auth);
        errdefer pair.server.deinit();
        pair.client = try TlsConn.initClientAuth(client_ctx.*, fds[1], client_auth);
        return pair;
    }

    fn deinit(self: *Pair) void {
        self.client.deinit();
        self.server.deinit();
        posix.close(self.fds[0]);
        posix.close(self.fds[1]);
    }

    fn handshake(self: *Pair) !void {
        var server_done = false;
        var client_done = false;
        var guard: usize = 0;
        while ((!server_done or !client_done) and guard < 500) : (guard += 1) {
            if (!client_done) switch (try self.client.doHandshake()) {
                .complete => client_done = true,
                .want_read, .want_write => {},
            };
            if (!server_done) switch (try self.server.doHandshake()) {
                .complete => server_done = true,
                .want_read, .want_write => {},
            };
        }
        if (!server_done or !client_done) return error.HandshakeIncomplete;
    }
};

test "DANE-EE accepts a matching leaf and refuses a mismatching record" {
    const alloc = std.testing.allocator;
    var dir = try CertDir.init();
    defer dir.deinit();
    const pki = try makeReal(alloc, &dir);
    var server_ctx = try makeCtx(&dir, "chain.pem", "leaf.key");
    defer server_ctx.deinit();
    var client_ctx = try makeCtx(&dir, "leaf.pem", "leaf.key");
    defer client_ctx.deinit();

    const names = [_][]const u8{"localhost"};
    const records = [_]dane.Record{.{
        .usage = .dane_ee,
        .selector = .cert,
        .matching_type = .sha256,
        .data = &pki.leaf_sha256,
    }};
    var ok_pair = try Pair.init(&server_ctx, &client_ctx, .{}, .{
        .tlsa = .{ .records = &records },
        .names = &names,
    });
    defer ok_pair.deinit();
    try ok_pair.handshake();

    const wrong: [32]u8 = @splat(0xaa);
    const bad_records = [_]dane.Record{.{
        .usage = .dane_ee,
        .selector = .cert,
        .matching_type = .sha256,
        .data = &wrong,
    }};
    var bad_pair = try Pair.init(&server_ctx, &client_ctx, .{}, .{
        .tlsa = .{ .records = &bad_records },
        .names = &names,
    });
    defer bad_pair.deinit();
    try t.expectError(TlsError.CertRejected, bad_pair.handshake());

    const other_names = [_][]const u8{"other.example"};
    var name_pair = try Pair.init(&server_ctx, &client_ctx, .{}, .{
        .tlsa = .{ .records = &records },
        .names = &other_names,
    });
    defer name_pair.deinit();
    try t.expectError(TlsError.CertRejected, name_pair.handshake());
}

test "DANE-TA accepts a chain anchored at the matching CA" {
    const alloc = std.testing.allocator;
    var dir = try CertDir.init();
    defer dir.deinit();
    const pki = try makeReal(alloc, &dir);
    var server_ctx = try makeCtx(&dir, "chain.pem", "leaf.key");
    defer server_ctx.deinit();
    var client_ctx = try makeCtx(&dir, "leaf.pem", "leaf.key");
    defer client_ctx.deinit();

    const names = [_][]const u8{"localhost"};
    const records = [_]dane.Record{.{
        .usage = .dane_ta,
        .selector = .cert,
        .matching_type = .sha256,
        .data = &pki.ca_sha256,
    }};
    var pair = try Pair.init(&server_ctx, &client_ctx, .{}, .{
        .tlsa = .{ .records = &records },
        .names = &names,
    });
    defer pair.deinit();
    try pair.handshake();
}

test "DANE-TA refuses an unrelated leaf next to a copy of the anchor" {
    const alloc = std.testing.allocator;
    var dir = try CertDir.init();
    defer dir.deinit();
    const pki = try makeReal(alloc, &dir);
    try makeCa(alloc, &dir, "other.key", "other-ca.pem", "Other Root");
    try makeLeafSignedBy(alloc, &dir, "other.key", "other-ca.pem", "other-leaf.key", "other-leaf.pem", "leaf", "localhost");
    try makeChain(alloc, &dir, "forged-chain.pem", "other-leaf.pem", "ca.pem");

    var server_ctx = try makeCtx(&dir, "forged-chain.pem", "other-leaf.key");
    defer server_ctx.deinit();
    var client_ctx = try makeCtx(&dir, "leaf.pem", "leaf.key");
    defer client_ctx.deinit();
    const names = [_][]const u8{"localhost"};
    const records = [_]dane.Record{.{
        .usage = .dane_ta,
        .selector = .cert,
        .matching_type = .sha256,
        .data = &pki.ca_sha256,
    }};
    var pair = try Pair.init(&server_ctx, &client_ctx, .{}, .{
        .tlsa = .{ .records = &records },
        .names = &names,
    });
    defer pair.deinit();
    try t.expectError(TlsError.CertRejected, pair.handshake());
}

test "DANE-TA refuses a leaf whose name differs from the reference" {
    const alloc = std.testing.allocator;
    var dir = try CertDir.init();
    defer dir.deinit();
    const pki = try makeReal(alloc, &dir);
    var server_ctx = try makeCtx(&dir, "chain.pem", "leaf.key");
    defer server_ctx.deinit();
    var client_ctx = try makeCtx(&dir, "leaf.pem", "leaf.key");
    defer client_ctx.deinit();
    const names = [_][]const u8{"other.example"};
    const records = [_]dane.Record{.{
        .usage = .dane_ta,
        .selector = .cert,
        .matching_type = .sha256,
        .data = &pki.ca_sha256,
    }};
    var pair = try Pair.init(&server_ctx, &client_ctx, .{}, .{
        .tlsa = .{ .records = &records },
        .names = &names,
    });
    defer pair.deinit();
    try t.expectError(TlsError.CertRejected, pair.handshake());
}

test "no TLSA records use the CA path and refuse an untrusted chain" {
    const alloc = std.testing.allocator;
    var dir = try CertDir.init();
    defer dir.deinit();
    _ = try makeReal(alloc, &dir);
    var trusted_server = try makeCtx(&dir, "chain.pem", "leaf.key");
    defer trusted_server.deinit();
    var client_ctx = try makeCtx(&dir, "leaf.pem", "leaf.key");
    defer client_ctx.deinit();
    const names = [_][]const u8{"localhost"};
    var trusted_pair = try Pair.init(&trusted_server, &client_ctx, .{}, .{
        .tlsa = .none,
        .names = &names,
    });
    defer trusted_pair.deinit();
    try trusted_pair.handshake();

    try makeCa(alloc, &dir, "other.key", "other-ca.pem", "Other Root");
    try makeLeafSignedBy(alloc, &dir, "other.key", "other-ca.pem", "other-leaf.key", "other-leaf.pem", "leaf", "localhost");
    try makeChain(alloc, &dir, "untrusted-chain.pem", "other-leaf.pem", "other-ca.pem");
    var untrusted_server = try makeCtx(&dir, "untrusted-chain.pem", "other-leaf.key");
    defer untrusted_server.deinit();
    var untrusted_pair = try Pair.init(&untrusted_server, &client_ctx, .{}, .{
        .tlsa = .none,
        .names = &names,
    });
    defer untrusted_pair.deinit();
    try t.expectError(TlsError.CertRejected, untrusted_pair.handshake());
}

test "failed TLSA lookup refuses the connection" {
    const alloc = std.testing.allocator;
    var dir = try CertDir.init();
    defer dir.deinit();
    _ = try makeReal(alloc, &dir);
    var server_ctx = try makeCtx(&dir, "chain.pem", "leaf.key");
    defer server_ctx.deinit();
    var client_ctx = try makeCtx(&dir, "leaf.pem", "leaf.key");
    defer client_ctx.deinit();
    const names = [_][]const u8{"localhost"};
    try t.expectError(TlsError.TlsaLookupFailed, Pair.init(&server_ctx, &client_ctx, .{}, .{
        .tlsa = .failed,
        .names = &names,
    }));
}

test "TlsContext: init fails with bad cert path" {
    const result = TlsContext.init("/nonexistent/cert.pem", "/nonexistent/key.pem", null, true);
    try t.expectError(TlsError.CertLoadFailed, result);
}
