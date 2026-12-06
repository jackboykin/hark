//! DNS cookies to authorities (RFC 7873, RFC 9018 §3): what a query to a
//! server carries, and what its reply must echo to be read.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;
const dns = @import("dns.zig");
const na = @import("net_address.zig");
const ns_rtt = @import("ns_rtt.zig");

const badcookie: u12 = 23;

/// RFC 9018 §3: how long a server that answered without a cookie is sent none.
const quiet_ms: i64 = 5 * std.time.ms_per_min;

/// RFC 7873 §7.1: a client cookie's life.
const life_ms: i64 = std.time.ms_per_day;

pub const Jar = ns_rtt.ServerTable(Held);

/// What is known of a server, until `until_ms`.
const Held = struct {
    until_ms: i64 = 0,
    is: union(enum) {
        unknown,
        /// It answered without a cookie, and is sent none.
        quiet,
        pair: Pair,
    } = .unknown,

    pub const unknown: Held = .{};

    fn quiet(now_ms: i64) Held {
        return .{ .until_ms = now_ms + quiet_ms, .is = .quiet };
    }
};

const Pair = struct {
    client: [8]u8,
    server_len: u8,
    server: [32]u8,
    local: na.AddressKey,

    fn keep(p: *Pair, server: []const u8) void {
        p.server_len = @intCast(server.len);
        @memcpy(p.server[0..server.len], server);
    }
};

/// A pair is bound to the host's address it was learned at, and never leaves
/// from another (RFC 9018 §3).
pub const From = union(enum) {
    any,
    learn,
    only: na.AddressKey,
};

pub const Sent = union(enum) {
    none,
    fresh: [8]u8,
    paired: [8]u8,
};

pub const Offer = struct {
    sent: Sent = .none,
    from: From = .any,
    len: u8 = 0,
    data: [40]u8 = undefined,

    pub fn option(o: *const Offer) ?dns.EdnsOption {
        return if (o.len == 0) null else .{ .code = dns.edns_opt_cookie, .data = o.data[0..o.len] };
    }
};

pub fn offer(jar: *Jar, server: na.AddressKey, now_ms: i64, rng: std.Random) Offer {
    if (jar.get(server)) |h| if (now_ms < h.until_ms) switch (h.is) {
        .unknown => {},
        .quiet => return .{},
        .pair => |p| {
            var o: Offer = .{ .sent = .{ .paired = p.client }, .from = .{ .only = p.local }, .len = 8 + p.server_len };
            o.data[0..8].* = p.client;
            @memcpy(o.data[8..o.len], p.server[0..p.server_len]);
            return o;
        },
    };
    var o: Offer = .{ .from = .learn, .len = 8 };
    rng.bytes(o.data[0..8]);
    o.sent = .{ .fresh = o.data[0..8].* };
    return o;
}

pub const Verdict = enum { kept, learned, quieted, forged };

pub fn judge(jar: *Jar, server: na.AddressKey, sent: Sent, reply: []const u8, stream: bool, local: ?na.AddressKey, now_ms: i64) dns.Error!Verdict {
    const ours, const paired = switch (sent) {
        .none => return .kept,
        .fresh => |c| .{ c, false },
        .paired => |c| .{ c, true },
    };
    const opt = try dns.option(reply, dns.edns_opt_cookie);
    // Some servers copy an option they do not know: ours alone is no cookie.
    const got = if (opt != null and !mem.eql(u8, opt.?, &ours)) opt.? else {
        // RFC 7873 §5.3: a server that gave a pair answers with a cookie,
        // so a reply without one is discarded. Only a stream, which no
        // forger can follow, shows the server has stopped.
        if (paired) {
            if (stream) if (holding(jar, server, ours)) |h| {
                h.* = .quiet(now_ms);
            };
            return .forged;
        }
        if (jar.get(server)) |h| if (h.is == .pair and now_ms < h.until_ms) return .kept;
        jar.write(server, now_ms).* = .quiet(now_ms);
        return .quieted;
    };
    // RFC 7873 §4: ours and the server's make 16 to 40 octets.
    if (got.len < 16 or got.len > 40 or !mem.eql(u8, got[0..8], &ours)) return .forged;
    if (paired) {
        if (holding(jar, server, ours)) |h| h.is.pair.keep(got[8..]);
        return .kept;
    }
    const at = local orelse return .kept;
    var p: Pair = .{ .client = ours, .server_len = 0, .server = undefined, .local = at };
    p.keep(got[8..]);
    jar.write(server, now_ms).* = .{ .until_ms = now_ms + life_ms, .is = .{ .pair = p } };
    return .learned;
}

pub fn rehomed(jar: *Jar, server: na.AddressKey, sent: Sent) void {
    const ours = switch (sent) {
        .none, .fresh => return,
        .paired => |c| c,
    };
    if (holding(jar, server, ours)) |h| h.* = .unknown;
}

pub fn isBadCookie(reply: []const u8) bool {
    if (reply.len < 12 or reply[3] & 0x0f != badcookie & 0x0f) return false;
    return (dns.rcodeOf(reply) catch return false) == badcookie;
}

/// The server's entry when it is the pair whose client cookie is `ours`.
fn holding(jar: *Jar, server: na.AddressKey, ours: [8]u8) ?*Held {
    const h = jar.get(server) orelse return null;
    return if (h.is == .pair and mem.eql(u8, &h.is.pair.client, &ours)) h else null;
}

const Fixture = struct {
    jar: *Jar,
    prng: std.Random.DefaultPrng = .init(1),
    buf: [80]u8 = undefined,

    const server: na.AddressKey = .ip4(.{ 192, 0, 2, 53 }, 53);
    const here: na.AddressKey = .ip4(.{ 198, 51, 100, 1 }, 0);
    const there: na.AddressKey = .ip4(.{ 198, 51, 100, 2 }, 0);

    fn init() !Fixture {
        return .{ .jar = try Jar.create(testing.allocator) };
    }

    fn deinit(f: *Fixture) void {
        testing.allocator.destroy(f.jar);
    }

    fn ask(f: *Fixture, now_ms: i64) Offer {
        return offer(f.jar, server, now_ms, f.prng.random());
    }

    fn hear(f: *Fixture, sent: Sent, client: ?[8]u8, server_cookie: []const u8, stream: bool, local: na.AddressKey) Verdict {
        const head = "\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00\x00";
        const b = &f.buf;
        @memcpy(b[0..head.len], head);
        const c = client orelse {
            b[head.len] = 0;
            return judge(f.jar, server, sent, b[0..12], stream, local, 0) catch unreachable;
        };
        b[head.len] = 1;
        const len = 8 + server_cookie.len;
        const opt: dns.OptRecord = .{ .udp_payload_size = 1232, .extended_rcode = 0, .version = 0, .do_bit = false, .options = &.{} };
        b[12..23].* = opt.fixed(@intCast(4 + len));
        mem.writeInt(u16, b[23..25], dns.edns_opt_cookie, .big);
        mem.writeInt(u16, b[25..27], @intCast(len), .big);
        b[27..35].* = c;
        @memcpy(b[35..][0..server_cookie.len], server_cookie);
        return judge(f.jar, server, sent, b[0 .. 27 + len], stream, local, 0) catch unreachable;
    }

    fn pair(f: *Fixture, server_cookie: []const u8, local: na.AddressKey) Sent {
        const sent = f.ask(0).sent;
        std.debug.assert(f.hear(sent, sent.fresh, server_cookie, false, local) == .learned);
        return f.ask(0).sent;
    }
};

test "a server's cookie rides every query to it from where it was learned, for a day" {
    var f: Fixture = try .init();
    defer f.deinit();
    const first = f.ask(0);
    try testing.expect(first.from == .learn);
    try testing.expectEqual(8, first.len);
    const next = f.ask(0);
    try testing.expect(next.from == .learn);
    try testing.expectEqual(.learned, f.hear(first.sent, first.sent.fresh, "\x01\x00\x00\x00ffffeeeedddd", false, Fixture.here));
    const paired = f.ask(1);
    try testing.expectEqualSlices(u8, &first.sent.fresh ++ "\x01\x00\x00\x00ffffeeeedddd", paired.option().?.data);
    try testing.expect(paired.from.only.eql(Fixture.here));
    try testing.expect(f.ask(life_ms).from == .learn);
}

test "a client cookie is never offered twice to a server that has not answered with its own" {
    var f: Fixture = try .init();
    defer f.deinit();
    try testing.expect(!mem.eql(u8, &f.ask(0).sent.fresh, &f.ask(0).sent.fresh));
}

test "a server that answers without a cookie, or with only ours, is sent none for five minutes" {
    for ([_]bool{ false, true }) |ours| {
        var f: Fixture = try .init();
        defer f.deinit();
        const sent = f.ask(0).sent;
        try testing.expectEqual(.quieted, f.hear(sent, if (ours) sent.fresh else null, "", false, Fixture.here));
        try testing.expect(f.ask(quiet_ms - 1).option() == null);
        try testing.expect(f.ask(quiet_ms).from == .learn);
    }
}

test "a pair's reply without its cookie is discarded, and unpairs only over a stream" {
    var f: Fixture = try .init();
    defer f.deinit();
    const paired = f.pair("sssssssssssssss1", Fixture.here);
    try testing.expectEqual(.forged, f.hear(paired, null, "", false, Fixture.here));
    try testing.expectEqual(paired.paired, f.ask(0).sent.paired);
    try testing.expectEqual(.forged, f.hear(paired, null, "", true, Fixture.here));
    try testing.expect(f.ask(0).option() == null);
}

test "an echo of another client cookie, or of an illegal length, is forged" {
    var f: Fixture = try .init();
    defer f.deinit();
    const sent = f.ask(0).sent;
    var other = sent.fresh;
    other[0] ^= 1;
    try testing.expectEqual(.forged, f.hear(sent, other, "sssssssssssssss1", false, Fixture.here));
    const s: [33]u8 = @splat('s');
    for ([_]usize{ 1, 7, 33 }) |n| try testing.expectEqual(.forged, f.hear(sent, sent.fresh, s[0..n], false, Fixture.here));
    try testing.expectEqual(.learned, f.hear(sent, sent.fresh, s[0..32], false, Fixture.here));
}

test "a server's renewed cookie replaces the one held" {
    var f: Fixture = try .init();
    defer f.deinit();
    const paired = f.pair("old-old-old-old-", Fixture.here);
    try testing.expectEqual(.kept, f.hear(paired, paired.paired, "new-new-new-new-new-", false, Fixture.here));
    try testing.expectEqualSlices(u8, &paired.paired ++ "new-new-new-new-new-", f.ask(0).option().?.data);
}

test "a pair rehomed is forgotten, but not one learned after it" {
    var f: Fixture = try .init();
    defer f.deinit();
    const stale = f.pair("sssssssssssssss1", Fixture.here);
    rehomed(f.jar, Fixture.server, stale);
    _ = f.pair("sssssssssssssss2", Fixture.there);
    rehomed(f.jar, Fixture.server, stale);
    try testing.expect(f.ask(0).from.only.eql(Fixture.there));
}
