//! Mutual TLS for the peer transport.
//!
//! Non-blocking TLS 1.3 over kqueue-driven sockets.  With kernel TLS the
//! kernel does the symmetric crypto after the handshake; SSL_read must still
//! be used, because the kernel returns control records next to data.
//!
//! Both ends present a certificate, and both directions are verified the
//! same way, inside the handshake: the certificate must name exactly one
//! configured member (the dialed one, when dialing), and it must verify
//! against that member's TLSA records or, when there is no usable record,
//! against the CA store.  Usable records that do not match refuse the peer.
//! A certificate that is merely signed by the CA is not enough, since the CA
//! also signs unrelated services.

const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;
const dane = @import("dane");
const dane_openssl = @import("dane-openssl");
const members = @import("members.zig");
const Member = members.Member;

const c = @cImport({
    @cInclude("openssl/ssl.h");
    @cInclude("openssl/err.h");
    @cInclude("openssl/x509.h");
    @cInclude("openssl/x509v3.h");
});

// The header's SSL_OP_BIT macro does not translate.
const SSL_OP_ENABLE_KTLS: u64 = 1 << 3;
const SSL_OP_NO_TICKET: u64 = 1 << 14;

/// Longest certificate chain a peer may send.
const max_chain = 10;

const name_flags = c.X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | c.X509_CHECK_FLAG_NO_WILDCARDS;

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
    CaLoadFailed,
    OwnCertUsage,
    OwnCertExpired,
    OwnCertName,
    HandshakeFailed,
    CertRejected,
    ReadFailed,
    WriteFailed,
    ConnectionClosed,
};

/// What to tell the operator when loading the node's certificate fails.
pub fn explain(err: TlsError) []const u8 {
    return switch (err) {
        error.CertLoadFailed => "cannot read tls_cert",
        error.KeyLoadFailed => "cannot read tls_key",
        error.KeyMismatch => "tls_key does not belong to tls_cert",
        error.CaLoadFailed => "cannot load tls_ca (or the system trust store, when tls_ca is not set)",
        error.OwnCertUsage => "tls_cert must allow both serverAuth and clientAuth, with no nsCertType restriction",
        error.OwnCertExpired => "tls_cert is expired or not yet valid",
        error.OwnCertName => "tls_cert has no DNS name equal to 'name'",
        else => @errorName(err),
    };
}

/// PEM files of one node.  `ca` may be empty: use the system trust store.
pub const Files = struct {
    name: []const u8,
    cert: [:0]const u8,
    key: [:0]const u8,
    ca: [:0]const u8 = "",
    ktls: bool = true,
};

/// Shared by all connections in both directions.  Connections hold their own
/// reference, so a context can be replaced while they live.
pub const TlsContext = struct {
    ctx: *c.SSL_CTX,
    /// Wall-clock second at which the node's certificate expires.
    expires_at: i64,
    /// SHA-256 of the CA file, to notice when a reload changes who is
    /// trusted.  Zero for the system trust store.
    ca_digest: [32]u8,

    /// Load the files and check that this certificate can serve this node.
    pub fn init(files: Files) TlsError!TlsContext {
        c.ERR_clear_error();
        defer c.ERR_clear_error();
        const ctx = c.SSL_CTX_new(c.TLS_method()) orelse return error.InitFailed;
        errdefer c.SSL_CTX_free(ctx);

        if (c.SSL_CTX_use_certificate_chain_file(ctx, files.cert.ptr) != 1) return error.CertLoadFailed;
        if (c.SSL_CTX_use_PrivateKey_file(ctx, files.key.ptr, c.SSL_FILETYPE_PEM) != 1) {
            // Loading a key also compares it with the certificate.
            const mismatch = c.ERR_GET_REASON(c.ERR_peek_last_error()) == c.X509_R_KEY_VALUES_MISMATCH;
            return if (mismatch) error.KeyMismatch else error.KeyLoadFailed;
        }
        if (c.SSL_CTX_check_private_key(ctx) != 1) return error.KeyMismatch;
        var ca_digest = [_]u8{0} ** 32;
        if (files.ca.len > 0) {
            ca_digest = digestFile(files.ca) catch return error.CaLoadFailed;
            if (c.SSL_CTX_load_verify_locations(ctx, files.ca.ptr, null) != 1) return error.CaLoadFailed;
        } else {
            dane_openssl.pkixFallbackContext(@ptrCast(ctx)) catch return error.CaLoadFailed;
        }
        const expires_at = try checkOwnCertificate(ctx, files.name);

        if (c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION) != 1) return error.InitFailed;
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        c.SSL_CTX_set_cert_verify_callback(ctx, verifyCallback, null);
        dane_openssl.enableContext(@ptrCast(ctx)) catch return error.InitFailed;

        // No resumption: a resumed session skips certificate verification.
        _ = c.SSL_CTX_set_session_cache_mode(ctx, c.SSL_SESS_CACHE_OFF);
        if (c.SSL_CTX_set_num_tickets(ctx, 0) != 1) return error.InitFailed;
        var options: u64 = SSL_OP_NO_TICKET;

        _ = c.SSL_CTX_set_mode(ctx, c.SSL_MODE_ENABLE_PARTIAL_WRITE);
        // A request: OpenSSL silently stays in userland when the kernel or
        // the cipher does not support it.  See TlsConn.ktls().
        if (files.ktls) options |= SSL_OP_ENABLE_KTLS;
        _ = c.SSL_CTX_set_options(ctx, options);

        return .{ .ctx = ctx, .expires_at = expires_at, .ca_digest = ca_digest };
    }

    pub fn deinit(self: *TlsContext) void {
        c.SSL_CTX_free(self.ctx);
        self.ctx = undefined;
    }
};

fn digestFile(path: []const u8) ![32]u8 {
    const file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = try file.read(&buf);
        if (n == 0) return hash.finalResult();
        hash.update(buf[0..n]);
    }
}

/// Every node dials and accepts, so its certificate needs both purposes.
fn allowsBothRoles(leaf: *c.X509) bool {
    return c.X509_check_purpose(leaf, c.X509_PURPOSE_SSL_SERVER, 0) == 1 and
        c.X509_check_purpose(leaf, c.X509_PURPOSE_SSL_CLIENT, 0) == 1;
}

fn hasName(leaf: *c.X509, name: []const u8) bool {
    return c.X509_check_host(leaf, name.ptr, name.len, name_flags, null) == 1;
}

fn checkOwnCertificate(ctx: *c.SSL_CTX, name: []const u8) TlsError!i64 {
    const leaf = c.SSL_CTX_get0_certificate(ctx) orelse return error.CertLoadFailed;
    if (!allowsBothRoles(leaf)) return error.OwnCertUsage;
    if (c.X509_cmp_current_time(c.X509_get0_notBefore(leaf)) >= 0) return error.OwnCertExpired;
    if (c.X509_cmp_current_time(c.X509_get0_notAfter(leaf)) <= 0) return error.OwnCertExpired;
    if (!hasName(leaf, name)) return error.OwnCertName;
    var days: c_int = 0;
    var seconds: c_int = 0;
    if (c.ASN1_TIME_diff(&days, &seconds, null, c.X509_get0_notAfter(leaf)) != 1) return error.CertLoadFailed;
    return std.time.timestamp() + @as(i64, days) * std.time.s_per_day + seconds;
}

/// Why a verified peer was accepted.
pub const Trust = enum {
    dane,
    ca_no_records,
    ca_no_usable_records,
    ca_dane_unavailable,

    pub fn text(self: Trust) []const u8 {
        return switch (self) {
            .dane => "DANE verified",
            .ca_no_records => "CA verified (no TLSA records)",
            .ca_no_usable_records => "CA verified (no usable TLSA record)",
            .ca_dane_unavailable => "CA verified (DANE unavailable: TLSA lookup failed)",
        };
    }
};

pub const TlsConn = struct {
    ssl: *c.SSL,
    table: *const members.Table,
    /// The member being dialed; null when accepting.
    expected: ?*Member,
    /// Set by the handshake once the certificate has been verified.
    member: ?*Member = null,
    trust: Trust = .dane,
    /// Why the certificate was refused.
    refusal: ?[]const u8 = null,
    established: bool = false,

    /// Heap-allocated: the verify callback holds a pointer to it.  `fd` is
    /// connected and non-blocking.
    pub fn create(
        alloc: Allocator,
        ctx: TlsContext,
        fd: posix.fd_t,
        table: *const members.Table,
        expected: ?*Member,
    ) (TlsError || Allocator.Error)!*TlsConn {
        c.ERR_clear_error();
        const self = try alloc.create(TlsConn);
        errdefer alloc.destroy(self);
        const ssl = c.SSL_new(ctx.ctx) orelse return error.InitFailed;
        errdefer c.SSL_free(ssl);
        self.* = .{ .ssl = ssl, .table = table, .expected = expected };
        if (c.SSL_set_ex_data(ssl, 0, self) != 1) return error.InitFailed;
        if (c.SSL_set_fd(ssl, fd) != 1) return error.InitFailed;
        if (expected) |m| {
            if (c.SSL_ctrl(
                ssl,
                c.SSL_CTRL_SET_TLSEXT_HOSTNAME,
                c.TLSEXT_NAMETYPE_host_name,
                @ptrCast(@constCast(m.name.ptr)),
            ) != 1) return error.InitFailed;
            c.SSL_set_connect_state(ssl);
        } else {
            c.SSL_set_accept_state(ssl);
        }
        return self;
    }

    pub fn destroy(self: *TlsConn, alloc: Allocator) void {
        // One close_notify, never waited for.
        if (self.established) {
            c.ERR_clear_error();
            _ = c.SSL_shutdown(self.ssl);
        }
        c.SSL_free(self.ssl);
        c.ERR_clear_error();
        alloc.destroy(self);
    }

    /// Perform or continue the handshake.  On .complete, `member` is set.
    pub fn doHandshake(self: *TlsConn) TlsError!HandshakeResult {
        c.ERR_clear_error();
        const ret = c.SSL_do_handshake(self.ssl);
        if (ret == 1) {
            if (self.member == null) return error.CertRejected;
            self.established = true;
            return .complete;
        }
        const err = c.SSL_get_error(self.ssl, ret);
        switch (err) {
            c.SSL_ERROR_WANT_READ => return .want_read,
            c.SSL_ERROR_WANT_WRITE => return .want_write,
            else => {
                if (self.refusal != null) return error.CertRejected;
                logSslError("handshake", err);
                return error.HandshakeFailed;
            },
        }
    }

    pub fn read(self: *TlsConn, buf: []u8) TlsError!IoResult {
        c.ERR_clear_error();
        const ret = c.SSL_read(self.ssl, buf.ptr, @intCast(buf.len));
        if (ret > 0) return .{ .ok = @intCast(ret) };
        const err = c.SSL_get_error(self.ssl, ret);
        switch (err) {
            c.SSL_ERROR_WANT_READ => return .want_read,
            c.SSL_ERROR_WANT_WRITE => return .want_write,
            c.SSL_ERROR_ZERO_RETURN => return error.ConnectionClosed,
            else => {
                // Alerts are fatal; no close_notify may follow.
                self.established = false;
                logSslError("read", err);
                return error.ReadFailed;
            },
        }
    }

    /// After want_*, the retry must pass the identical pointer and length:
    /// with kernel TLS OpenSSL keeps using the caller's buffer.
    pub fn write(self: *TlsConn, data: []const u8) TlsError!IoResult {
        c.ERR_clear_error();
        const ret = c.SSL_write(self.ssl, data.ptr, @intCast(data.len));
        if (ret > 0) return .{ .ok = @intCast(ret) };
        const err = c.SSL_get_error(self.ssl, ret);
        switch (err) {
            c.SSL_ERROR_WANT_READ => return .want_read,
            c.SSL_ERROR_WANT_WRITE => return .want_write,
            else => {
                self.established = false;
                logSslError("write", err);
                return error.WriteFailed;
            },
        }
    }

    pub const Ktls = struct { tx: bool, rx: bool };

    /// Whether the kernel took over each direction.
    pub fn ktls(self: *TlsConn) Ktls {
        return .{
            .tx = c.BIO_ctrl(c.SSL_get_wbio(self.ssl), c.BIO_CTRL_GET_KTLS_SEND, 0, null) > 0,
            .rx = c.BIO_ctrl(c.SSL_get_rbio(self.ssl), c.BIO_CTRL_GET_KTLS_RECV, 0, null) > 0,
        };
    }

    pub fn cipher(self: *TlsConn) []const u8 {
        return std.mem.span(c.SSL_get_cipher_name(self.ssl));
    }

    /// Verify the peer's certificate.  Returns the member it belongs to, or
    /// null with `refusal` set.
    fn verify(self: *TlsConn, store_ctx: *c.X509_STORE_CTX) ?*Member {
        const leaf = c.X509_STORE_CTX_get0_cert(store_ctx) orelse return self.refuse("no certificate");
        const m = self.selectMember(leaf) orelse return null;
        if (!allowsBothRoles(leaf))
            return self.refuse("certificate does not allow both serverAuth and clientAuth");
        switch (m.tlsa) {
            .pending => return self.refuse("TLSA lookup for this member has not finished"),
            .none => self.trust = .ca_no_records,
            .unavailable => self.trust = .ca_dane_unavailable,
            .records => |records| switch (self.verifyDane(store_ctx, m, records.items)) {
                .verified => {
                    self.trust = .dane;
                    return m;
                },
                .failed => return null,
                .no_usable_records => self.trust = .ca_no_usable_records,
            },
        }

        const param = c.X509_STORE_CTX_get0_param(store_ctx) orelse return self.refuse("internal error");
        c.X509_VERIFY_PARAM_set_hostflags(param, name_flags);
        if (c.X509_VERIFY_PARAM_set1_host(param, m.name.ptr, m.name.len) != 1) return self.refuse("internal error");
        if (c.X509_verify_cert(store_ctx) != 1)
            return self.refuse(std.mem.span(c.X509_verify_cert_error_string(c.X509_STORE_CTX_get_error(store_ctx))));
        return m;
    }

    /// The one configured member named by the certificate.  This only decides
    /// which member to verify against; it authenticates nothing.
    fn selectMember(self: *TlsConn, leaf: *c.X509) ?*Member {
        var found: ?*Member = null;
        for (self.table.items.items) |m| {
            if (!hasName(leaf, m.name)) continue;
            if (found != null) return self.refuse("certificate names more than one member");
            found = m;
        }
        const m = found orelse return self.refuse("certificate names no configured member");
        if (self.expected) |e| {
            if (e != m) return self.refuse("certificate belongs to a different member");
        }
        return m;
    }

    const DaneOutcome = enum { verified, failed, no_usable_records };

    fn verifyDane(
        self: *TlsConn,
        store_ctx: *c.X509_STORE_CTX,
        m: *const Member,
        records: []const dane.Record,
    ) DaneOutcome {
        const set = dane.RecordSet.init(records) catch {
            _ = self.refuse("too many TLSA records");
            return .failed;
        };
        var chain = DerChain{};
        defer chain.deinit();
        if (!chain.load(store_ctx)) {
            _ = self.refuse("certificate chain is too long or malformed");
            return .failed;
        }
        const names = [_][]const u8{m.name};
        const verdict = dane_openssl.verifyDerChain(
            @ptrCast(c.SSL_get_SSL_CTX(self.ssl).?),
            &set,
            .{ .names = &names },
            .{ .dane_ee_name_check = true },
            chain.items[0],
            chain.items[1..chain.len],
        );
        switch (verdict.outcome) {
            .verified => return .verified,
            .no_usable_records => return .no_usable_records,
            .failed => {
                _ = self.refuse(if (verdict.failure) |f| @tagName(f) else "DANE verification failed");
                return .failed;
            },
        }
    }

    fn refuse(self: *TlsConn, why: []const u8) ?*Member {
        self.refusal = why;
        return null;
    }
};

/// DER copies of the peer's certificates, leaf first.
const DerChain = struct {
    items: [max_chain + 1][]const u8 = undefined,
    len: usize = 0,

    fn load(self: *DerChain, store_ctx: *c.X509_STORE_CTX) bool {
        if (!self.push(c.X509_STORE_CTX_get0_cert(store_ctx))) return false;
        const sent = c.X509_STORE_CTX_get0_untrusted(store_ctx);
        var i: c_int = 0;
        while (i < c.OPENSSL_sk_num(@ptrCast(sent))) : (i += 1) {
            const x: ?*c.X509 = @ptrCast(@alignCast(c.OPENSSL_sk_value(@ptrCast(sent), i)));
            // OpenSSL lists the leaf here as well.
            if (x == c.X509_STORE_CTX_get0_cert(store_ctx)) continue;
            if (!self.push(x)) return false;
        }
        return true;
    }

    fn push(self: *DerChain, x: ?*c.X509) bool {
        if (self.len == self.items.len) return false;
        var der: [*c]u8 = null;
        const n = c.i2d_X509(x, &der);
        if (n <= 0) return false;
        self.items[self.len] = der[0..@intCast(n)];
        self.len += 1;
        return true;
    }

    fn deinit(self: *DerChain) void {
        for (self.items[0..self.len]) |der|
            c.CRYPTO_free(@ptrCast(@constCast(der.ptr)), "tls.zig", 0);
    }
};

/// Replaces X509_verify_cert for every handshake in both directions.
fn verifyCallback(store_ctx: ?*c.X509_STORE_CTX, _: ?*anyopaque) callconv(.c) c_int {
    const sc = store_ctx orelse return 0;
    const ssl = c.X509_STORE_CTX_get_ex_data(sc, c.SSL_get_ex_data_X509_STORE_CTX_idx());
    const conn = c.SSL_get_ex_data(@ptrCast(ssl), 0) orelse return 0;
    const self: *TlsConn = @ptrCast(@alignCast(conn));
    if (self.verify(sc)) |m| {
        self.member = m;
        c.X509_STORE_CTX_set_error(sc, c.X509_V_OK);
        return 1;
    }
    if (c.X509_STORE_CTX_get_error(sc) == c.X509_V_OK)
        c.X509_STORE_CTX_set_error(sc, c.X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
}

/// The OpenSSL error behind a failed call (stderr -> daemon log).
fn logSslError(comptime op: []const u8, ssl_err: c_int) void {
    const errno = std.c._errno().*;
    var ebuf: [256]u8 = undefined;
    const code = c.ERR_get_error();
    if (code != 0) {
        c.ERR_error_string_n(code, &ebuf, ebuf.len);
        std.debug.print("brfsd[tls] {s} failed: ssl_err={d} {s}\n", .{ op, ssl_err, std.mem.sliceTo(&ebuf, 0) });
    } else {
        std.debug.print("brfsd[tls] {s} failed: ssl_err={d} errno={d}\n", .{ op, ssl_err, errno });
    }
    c.ERR_clear_error();
}

// ---- tests ----
//
// Refusals are tested through Peer.startTls in peer.zig; these cover loading
// the node's own certificate.

const t = std.testing;
const testpki = @import("testpki.zig");

test "sessions cannot be resumed" {
    // A resumed session would skip the certificate check.
    const alloc = t.allocator;
    var pki = try testpki.Dir.init(alloc);
    defer pki.deinit();
    try pki.makeLeaf("a", .{ .san = "DNS:node-a" });
    try pki.makeLeaf("b", .{ .san = "DNS:node-b" });
    var ctx_a = try pki.context("a", "node-a", "ca");
    defer ctx_a.deinit();
    var ctx_b = try pki.context("b", "node-b", "ca");
    defer ctx_b.deinit();
    var table = members.Table.init(alloc);
    defer table.deinit();
    (try table.add("node-a", 1)).tlsa = .none;
    (try table.add("node-b", 1)).tlsa = .none;

    var fds: [2]c_int = undefined;
    const kind = posix.SOCK.STREAM | posix.SOCK.NONBLOCK;
    try t.expectEqual(@as(c_int, 0), std.c.socketpair(posix.AF.UNIX, kind, 0, &fds));
    defer for (fds) |fd| posix.close(fd);
    const client = try TlsConn.create(alloc, ctx_a, fds[0], &table, table.find("node-b"));
    defer client.destroy(alloc);
    const server = try TlsConn.create(alloc, ctx_b, fds[1], &table, null);
    defer server.destroy(alloc);
    for (0..8) |_| {
        if (!client.established) _ = try client.doHandshake();
        if (!server.established) _ = try server.doHandshake();
    }
    try t.expect(client.established and server.established);

    // A ticket would arrive before the first application data.
    try t.expectEqual(@as(usize, 1), (try server.write("x")).ok);
    var buf: [8]u8 = undefined;
    try t.expectEqual(@as(usize, 1), (try client.read(&buf)).ok);
    try t.expectEqual(@as(c_int, 0), c.SSL_SESSION_is_resumable(c.SSL_get_session(client.ssl)));
}

test "the node's own certificate is checked when it is loaded" {
    const alloc = t.allocator;
    var pki = try testpki.Dir.init(alloc);
    defer pki.deinit();
    try pki.makeLeaf("good", .{ .san = "DNS:node-a" });
    try pki.makeLeaf("server-only", .{ .san = "DNS:node-a", .eku = "serverAuth" });
    try pki.makeLeaf("client-only", .{ .san = "DNS:node-a", .eku = "clientAuth" });
    try pki.makeLeaf("expired", .{ .san = "DNS:node-a", .expired = true });
    try pki.makeLeaf("wildcard", .{ .san = "DNS:*.example" });

    var ctx = try pki.context("good", "node-a", "ca");
    defer ctx.deinit();
    const left = ctx.expires_at - std.time.timestamp();
    try t.expect(left > 23 * 3600 and left <= 24 * 3600);

    try t.expectError(error.OwnCertUsage, pki.context("server-only", "node-a", "ca"));
    try t.expectError(error.OwnCertUsage, pki.context("client-only", "node-a", "ca"));
    try t.expectError(error.OwnCertExpired, pki.context("expired", "node-a", "ca"));
    try t.expectError(error.OwnCertName, pki.context("good", "node-b", "ca"));
    try t.expectError(error.OwnCertName, pki.context("wildcard", "a.example", "ca"));
    try t.expectError(error.CaLoadFailed, pki.context("good", "node-a", "missing"));
    try t.expectError(error.CertLoadFailed, pki.context("missing", "node-a", "ca"));

    const cert = try pki.file("good.pem", .{});
    defer alloc.free(cert);
    const other_key = try pki.file("expired.key", .{});
    defer alloc.free(other_key);
    try t.expectError(error.KeyMismatch, TlsContext.init(.{ .name = "node-a", .cert = cert, .key = other_key }));
    try t.expectError(error.KeyLoadFailed, TlsContext.init(.{ .name = "node-a", .cert = cert, .key = "/nonexistent" }));
}
