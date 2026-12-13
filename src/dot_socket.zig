//! A DNS over TLS session's socket, from connect to close.

edge: *Edge,
token: u32,
fd: posix.fd_t,
link: union(enum) { connecting, tls: dot.Session, alerted } = .connecting,
held: stream.Held = .{},
next_id: u16 = 0,
unsent: stream.Unsent = .{},
why: []const u8 = "silence",

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const mem = std.mem;
const crypto = std.crypto;
const na = @import("net_address.zig");
const sys = @import("sys.zig");
const dot = @import("dot.zig");
const tls13 = @import("tls13.zig");
const Edge = @import("edge.zig");
const carrier = @import("carrier.zig");
const stream = @import("stream.zig");

const Socket = @This();

pub const dial_rounds = 3;

pub const Shared = struct {
    rx: [dot.Rx.min_buf]u8 = undefined,
    read: dot.Rx = undefined,
    out: [16 * 1024]u8 = undefined,
    out_len: usize = 0,
};

const News = carrier.News;
const Event = carrier.Event;

pub fn open(edge: *Edge, _: *Shared, server: na.Address, port: u16, token: u32) !Socket {
    const fd = try sys.socket(sys.afU32(server), posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0);
    errdefer sys.close(fd);
    const on: i32 = 1;
    _ = linux.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, mem.asBytes(&on), @sizeOf(i32));
    var to = server;
    to.setPort(port);
    sys.connectTo(fd, &to) catch |err| switch (err) {
        error.WouldBlock => {},
        else => return err,
    };
    try edge.ctl(linux.EPOLL.CTL_ADD, fd, linux.EPOLL.OUT, Edge.session_tag | token);
    return .{ .edge = edge, .token = token, .fd = fd };
}

pub fn close(sock: *Socket) void {
    const e = sock.edge;
    if (sock.established() and !sock.unsent.owing()) {
        var out: [tls13.overhead + 2]u8 = undefined;
        const alert = sock.link.tls.alert(&out, .close_notify);
        _ = linux.write(sock.fd, alert.ptr, alert.len);
    }
    sys.close(sock.fd);
    if (sock.link == .tls) sock.link.tls.deinit();
    sock.unsent.deinit(e.gpa);
    sock.held.deinit(e.work);
}

pub fn heard(sock: *const Socket) bool {
    return sock.link != .connecting;
}

pub fn stage(sock: *const Socket) []const u8 {
    return switch (sock.link) {
        .connecting, .alerted => @tagName(sock.link),
        .tls => |*s| if (s.established()) "established" else "handshaking",
    };
}

pub fn fault(sock: *const Socket) []const u8 {
    return sock.why;
}

pub fn due(_: *const Socket) ?i64 {
    return null;
}

pub fn fire(_: *Socket, _: *Shared) !carrier.News {
    return .nothing;
}

pub fn cancel(_: *Socket, _: carrier.QueryId) void {}

pub fn unflush(_: *const Socket, sh: *Shared) void {
    sh.out_len = 0;
}

pub fn established(sock: *const Socket) bool {
    return sock.link == .tls and sock.link.tls.established();
}

pub fn rounds(sock: *const Socket) u32 {
    return switch (sock.link) {
        .connecting, .alerted => dial_rounds,
        .tls => |*s| if (s.established()) 1 else dial_rounds - 1,
    };
}

pub fn spent(sock: *const Socket) bool {
    return sock.link == .tls and sock.link.tls.spent();
}

pub fn ready(sock: *Socket, sh: *Shared, events: u32) !News {
    if (sock.link == .connecting) return sock.connected();
    if (sock.unsent.owing() and events & linux.EPOLL.OUT != 0) switch (sock.unsent.flush(sock.edge.gpa, sock.fd)) {
        .owing => {},
        .drained => if (!sock.rewatch(linux.EPOLL.IN)) return .{ .ended = .closed },
        .failed => |err| {
            sock.sawErrno(err);
            return .{ .ended = .closed };
        },
    };
    if (events & (linux.EPOLL.IN | linux.EPOLL.HUP | linux.EPOLL.ERR | linux.EPOLL.RDHUP) == 0) return .nothing;
    const got = switch (sock.held.read(sock.edge.work, sock.fd, &sh.rx)) {
        .bytes => |b| b,
        .wait => return .nothing,
        .ended => {
            sock.why = "eof";
            return .{ .ended = .closed };
        },
        .failed => |err| {
            sock.sawErrno(err);
            return .{ .ended = .closed };
        },
    };
    sh.read = sock.link.tls.reader(&sh.rx, got.len);
    return .read;
}

fn sawErrno(sock: *Socket, err: linux.E) void {
    sock.why = std.enums.tagName(linux.E, err) orelse "unnamed errno";
}

fn connected(sock: *Socket) !News {
    var err: i32 = 0;
    var len: posix.socklen_t = @sizeOf(i32);
    if (linux.errno(linux.getsockopt(sock.fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&err), &len)) != .SUCCESS or err != 0) {
        sock.sawErrno(@fromBackingInt(@intCast(err)));
        return .{ .ended = .failed };
    }
    var entropy: [tls13.entropy_len]u8 = undefined;
    sys.random.bytes(&entropy);
    defer crypto.secureZero(u8, &entropy);
    var hello: [tls13.header_len + tls13.max_hello]u8 = undefined;
    const session, const bytes = dot.Session.begin(sock.edge.work, &hello, &entropy) catch return .{ .ended = .failed };
    sock.link = .{ .tls = session };
    if (!sock.rewatch(linux.EPOLL.IN) or !try sock.put(bytes)) return .{ .ended = .failed };
    return .nothing;
}

pub fn next(sock: *Socket, sh: *Shared) !?Event {
    std.debug.assert(sh.out_len == 0);
    const session = &sock.link.tls;
    while (true) {
        const ev = (session.next(&sh.read, &sh.out) catch |err| {
            sock.why = @errorName(err);
            if (err != error.AlertHeard) _ = sock.put(session.alert(&sh.out, tls13.alert(@errorCast(err)))) catch {};
            session.deinit();
            sock.link = .alerted;
            return .{ .ended = .failed };
        }) orelse {
            try sock.held.keep(sock.edge.work, session.leftover(&sh.read));
            return null;
        };
        switch (ev) {
            .established => |flight| {
                std.debug.assert(flight.ptr == &sh.out);
                sh.out_len = flight.len;
                return .established;
            },
            .send => |bytes| if (!try sock.put(bytes)) return .{ .ended = .closed },
            .closed => {
                sock.why = "close_notify";
                return .{ .ended = .closed };
            },
            .reply => |m| return .{ .reply = .{ .id = mem.readInt(u16, m[0..2], .big), .bytes = m } },
        }
    }
}

/// Inside TLS an unpredictable message id guards nothing, so ids count up.
pub fn query(sock: *Socket, sh: *Shared, wire: []const u8, outstanding: anytype) !carrier.Taken {
    if (outstanding.count() > std.math.maxInt(u16)) return .later;
    if (sh.out_len + dot.max_sealed > sh.out.len and !try sock.flush(sh)) return .gone;
    while (outstanding.contains(sock.next_id)) sock.next_id +%= 1;
    const id = sock.next_id;
    sock.next_id +%= 1;
    sh.out_len += sock.link.tls.query(sh.out[sh.out_len..], wire, id).len;
    return .{ .sent = id };
}

pub fn flush(sock: *Socket, sh: *Shared) !bool {
    if (sh.out_len == 0) return true;
    defer sh.out_len = 0;
    return sock.put(sh.out[0..sh.out_len]);
}

fn put(sock: *Socket, bytes: []const u8) !bool {
    switch (sock.unsent.put(sock.edge.gpa, sock.fd, bytes) catch |err| switch (err) {
        error.Unread => {
            sock.why = "unread";
            return false;
        },
        error.OutOfMemory => |e| return e,
    }) {
        .done => return true,
        .began => return sock.rewatch(linux.EPOLL.IN | linux.EPOLL.OUT),
        .failed => |err| {
            sock.sawErrno(err);
            return false;
        },
    }
}

/// A socket whose watch can't change would sleep through its replies or
/// wake for nothing, so it ends.
fn rewatch(sock: *Socket, events: u32) bool {
    sock.edge.ctl(linux.EPOLL.CTL_MOD, sock.fd, events, Edge.session_tag | sock.token) catch {
        sock.why = "epoll_ctl";
        return false;
    };
    return true;
}
