//! The simulator: network, clock and randomness from a seed; stands in for
//! the edge. Serves RANGE entries after a seeded per-server latency and
//! logs every upstream query.
const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const dns = @import("../dns.zig");
const na = @import("../net_address.zig");
const rpl = @import("rpl.zig");
const sign = @import("sign.zig");
const graph = @import("../graph.zig");
const model = @import("../model.zig");
const chaos = @import("../chaos.zig");

const Need = graph.Need;
const Exchange = graph.Exchange;
const Completion = graph.Completion;

pub const LogRow = struct {
    server: na.Address,
    qname: dns.Name,
    qtype: dns.RType,
};

const Event = struct {
    at_ns: i64,
    tie: u64,
    seq: u32,
    id: u32,
    completion: Completion,

    fn before(_: void, a: Event, b: Event) std.math.Order {
        return switch (std.math.order(a.at_ns, b.at_ns)) {
            .eq => switch (std.math.order(a.tie, b.tie)) {
                .eq => std.math.order(a.seq, b.seq),
                else => |o| o,
            },
            else => |o| o,
        };
    }
};

const now0_ns: i64 = 1_000_000_000_000;
const wall0_sec: i64 = 1_800_000_000;

pub const Sim = struct {
    arena: Allocator,
    gpa: Allocator,
    signer: sign.Signer,
    ranges: []const rpl.Range,
    prng: std.Random.DefaultPrng,
    seed: u64,
    sent: std.AutoHashMapUnmanaged(u64, u32) = .empty,
    now_ns: i64 = now0_ns,
    wall_sec: i64 = wall0_sec,
    step: u32 = 0,
    pending_unsent: u32 = 0,
    events: std.PriorityQueue(Event, void, Event.before) = .empty,
    seq: u32 = 0,
    log: std.ArrayList(LogRow) = .empty,
    heard: Heard = .empty,
    /// A chaos run's reference. Once this run hears what that one never did, or
    /// at another step, or a limit ends an answer of one alone where the world
    /// changes by step, the two no longer share a world and answers may differ.
    known: ?*const Heard = null,
    departed: bool = false,
    /// Some server serves only at some steps, or some step refuses sends, so
    /// what a run holds from an earlier step is part of the world it answers
    /// from.
    shifts: bool = false,
    chaos: ?*chaos.Chaos = null,
    reply_buf: [65535]u8 = undefined,

    pub const Heard = std.array_hash_map.Auto(u64, void);

    pub fn init(arena: Allocator, gpa: Allocator, scenario: *const rpl.Scenario, mint: *sign.Mint, seed: u64) !Sim {
        var s: Sim = .{
            .arena = arena,
            .signer = undefined,
            .ranges = undefined,
            .prng = std.Random.DefaultPrng.init(seed),
            .seed = seed,
            .gpa = gpa,
        };
        s.signer = sign.Signer.init(arena, scenario, mint, s.wall_sec);
        s.ranges = try s.signer.bake(scenario.ranges);
        for (scenario.steps) |st| {
            s.shifts = s.shifts or st.kind == .unsent;
            for (s.ranges) |r| s.shifts = s.shifts or st.n < r.start or st.n > r.end;
        }
        return s;
    }

    pub fn deinit(s: *Sim) void {
        s.events.deinit(s.gpa);
        s.log.deinit(s.gpa);
        s.sent.deinit(s.gpa);
        s.heard.deinit(s.gpa);
    }

    pub fn edge(s: *Sim) graph.Edge {
        return .{ .ctx = s, .now_ns = &s.now_ns, .wall_sec = &s.wall_sec, .rng = s.prng.random(), .sendFn = sendErased, .wakeFn = wakeErased };
    }

    fn sendErased(ctx: *anyopaque, ex: Exchange) graph.Error!graph.Left {
        const s: *Sim = @ptrCast(@alignCast(ctx));
        const unsent = s.pending_unsent > 0;
        try s.send(ex);
        return .{ .exposure = if (unsent) .none else .cleartext, .from = if (ex.from == .learn) hereFor(ex.server) else null };
    }

    fn wakeErased(ctx: *anyopaque, id: u32, gen: u32, at_ns: i64) graph.Error!void {
        const s: *Sim = @ptrCast(@alignCast(ctx));
        return s.schedule(id, at_ns, try s.tieOf((@as(u64, id) << 32) | gen), .{ .wake = gen });
    }

    fn send(s: *Sim, ex: Exchange) !void {
        const query = dns.parseMessage(s.arena, ex.wire) catch return s.schedule(ex.id, ex.deadline_ns, 0, .timeout);
        const q = query.question orelse return s.schedule(ex.id, ex.deadline_ns, 0, .timeout);
        if (s.pending_unsent > 0) {
            s.pending_unsent -= 1;
            try s.hear(q, silence);
            return s.schedule(ex.id, s.now_ns, 0, .unsent);
        }
        if (s.chaos) |ch| if (ch.live(.carrier)) {
            const key = model.Key.of(.rrset, q.name, q.qtype);
            const event = ch.peek(.carrier, key);
            try ch.spend(.carrier, key);
            switch (try ch.choose(.carrier, event, 4, .{ .key = key })) {
                0 => {},
                3 => if (ex.from == .only) {
                    // The pair is forgotten, so replies are no longer judged
                    // as the reference's run judges them.
                    s.departed = true;
                    return s.schedule(ex.id, s.now_ns, 0, .rehomed);
                } else return s.schedule(ex.id, s.now_ns, 0, .moved),
                else => return s.schedule(ex.id, s.now_ns, 0, .moved),
            }
        };
        // RFC 8109 root priming is not logged.
        if (!(q.name.isRoot() and q.qtype == .ns))
            try s.log.append(s.gpa, .{ .server = ex.server, .qname = try q.name.clone(s.arena), .qtype = q.qtype });
        var asked = try s.ask(ex.server, q, ex.need);
        const tie = try s.tieOf(asked.final());
        const delay = s.latency(ex.server, asked);
        const offered = dns.option(ex.wire, dns.edns_opt_cookie) catch null;
        const entry = s.findEntry(ex.server, q, ex.need, offered) orelse {
            if (!s.serves(ex.server)) {
                try s.hear(q, silence);
                return s.schedule(ex.id, ex.deadline_ns, tie, .timeout);
            }
            var reply: Reply = .{ .header = .{ .id = query.header.id, .flags = .{ .qr = true, .rd = query.header.flags.rd, .rcode = .refused } }, .question = q };
            // Unmatched is REFUSED, not silence, so a coverage gap can't pass for a blackhole.
            if (try s.signer.dnskeyAnswer(ex.server, q)) |records| {
                reply.header.flags.aa = true;
                reply.header.flags.rcode = .no_error;
                reply.sections[0] = records;
            }
            return s.deliver(ex, query, reply, delay, tie);
        };
        if (entry.drop) {
            try s.hear(q, silence);
            return s.schedule(ex.id, ex.deadline_ns, tie, .timeout);
        }
        if (entry.bounce) {
            try s.hear(q, silence);
            const at = s.now_ns + delay;
            if (ex.need == .stream or at > ex.deadline_ns) return s.schedule(ex.id, ex.deadline_ns, tie, .timeout);
            return s.schedule(ex.id, at, tie, .bounced);
        }

        var flags = entry.flags;
        flags.qr = true;
        flags.rd = query.header.flags.rd;
        if (entry.badcookie) flags.rcode = @fromBackingInt(7);
        var question = q;
        switch (entry.echo) {
            .copy, .none => {},
            .upper => {
                const spelled = try s.arena.dupe(u8, q.spelled.?);
                for (spelled) |*c| c.* = std.ascii.toUpper(c.*);
                question.spelled = spelled;
            },
        }
        const reply: Reply = .{
            .header = .{ .id = query.header.id, .flags = flags },
            .question = if (entry.echo == .none) null else question,
            .sections = .{ entry.answers, entry.authorities, entry.additionals },
            .opt = try s.optOf(entry, ex.server, offered),
        };
        return s.deliver(ex, query, reply, delay, tie);
    }

    fn optOf(s: *Sim, e: *const rpl.Entry, server: na.Address, offered: ?[]const u8) !?rpl.Record {
        if (e.cookie == .none and !e.badcookie) return null;
        var rdata: []u8 = &.{};
        if (e.cookie != .none) if (offered) |o| if (o.len >= 8) {
            const theirs = serverCookie(server, o[0..8].*);
            const given: usize = if (e.cookie == .bare) 0 else theirs.len;
            rdata = try s.arena.alloc(u8, 4 + 8 + given);
            mem.writeInt(u16, rdata[0..2], dns.edns_opt_cookie, .big);
            mem.writeInt(u16, rdata[2..4], @intCast(8 + given), .big);
            rdata[4..12].* = o[0..8].*;
            if (e.cookie == .forged) rdata[4] ^= 1;
            @memcpy(rdata[12..], theirs[0..given]);
        };
        const opt: dns.ResourceRecord = .{ .name = .root, .rtype = .opt, .rclass = @fromBackingInt(dns.edns_udp_payload), .ttl = if (e.badcookie) 1 << 24 else 0, .rdata = rdata };
        return .of(opt);
    }

    fn serverCookie(server: na.Address, client: [8]u8) [16]u8 {
        var h = std.hash.Wyhash.init(0);
        hashServer(&h, server);
        h.update(&client);
        return mem.toBytes(h.final()) ++ "hark-sim".*;
    }

    const Reply = struct {
        header: dns.Header,
        question: ?dns.Question,
        sections: [3][]const rpl.Record = .{ &.{}, &.{}, &.{} },
        /// Echoes the query's client cookie, so it is no part of what the
        /// server is known to say.
        opt: ?rpl.Record = null,
    };

    fn serve(s: *Sim, r: Reply) !?[]const u8 {
        var sections = r.sections;
        if (r.opt) |o| sections[2] = try mem.concat(s.arena, rpl.Record, &.{ sections[2], &.{o} });
        return rpl.serve(s.arena, &s.reply_buf, r.header, r.question, sections) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => null,
        };
    }

    fn deliver(s: *Sim, ex: Exchange, query: dns.Message, reply: Reply, latency_ns: i64, tie: u64) !void {
        var said = reply;
        said.header.id = 0;
        said.question = null;
        said.opt = null;
        const content = try s.serve(said) orelse return s.schedule(ex.id, ex.deadline_ns, tie, .timeout);
        try s.hear(query.question.?, std.hash.Wyhash.hash(0, content));
        var wire = try s.serve(reply) orelse return s.schedule(ex.id, ex.deadline_ns, tie, .timeout);
        const payload: usize = if (query.opt) |o| o.udp_payload_size else 512;
        if (ex.need == .datagram and wire.len > payload) {
            var hdr = reply.header;
            hdr.flags.tc = true;
            wire = try s.serve(.{ .header = hdr, .question = reply.question }) orelse return s.schedule(ex.id, ex.deadline_ns, tie, .timeout);
        }
        const at = s.now_ns + latency_ns;
        if (at > ex.deadline_ns) return s.schedule(ex.id, ex.deadline_ns, tie, .timeout);
        return s.schedule(ex.id, at, tie, .{ .reply = .{ .bytes = try s.arena.dupe(u8, wire), .stream = ex.need == .stream } });
    }

    const silence: u64 = 0;

    fn hereFor(server: na.Address) na.AddressKey {
        return switch (server) {
            .ip4 => .ip4(.{ 198, 51, 100, 1 }, 0),
            .ip6 => .ip6(.{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([11]u8, @splat(0)) ++ .{1}, 0),
        };
    }

    fn hear(s: *Sim, q: dns.Question, content: u64) !void {
        var nb: [dns.max_dotted_len + 1]u8 = undefined;
        var h = std.hash.Wyhash.init(content);
        h.update(q.name.formatInto(&nb));
        h.update(mem.asBytes(&q.qtype));
        h.update(mem.asBytes(&s.step));
        const k = h.final();
        try s.heard.put(s.gpa, k, {});
        if (s.known) |known| s.departed = s.departed or !known.contains(k);
    }

    fn schedule(s: *Sim, id: u32, at_ns: i64, tie: u64, completion: Completion) !void {
        s.seq += 1;
        try s.events.push(s.gpa, .{ .at_ns = at_ns, .tie = tie, .seq = s.seq, .id = id, .completion = completion });
    }

    fn tieOf(s: *const Sim, event: u64) !u64 {
        const ch = s.chaos orelse return 0;
        if (!ch.live(.tie)) return 0;
        return ch.choose(.tie, ch.named(.tie, event), std.math.maxInt(u64), .none);
    }

    fn ask(s: *Sim, server: na.Address, q: dns.Question, need: Need) !std.hash.Wyhash {
        var h = std.hash.Wyhash.init(0);
        hashServer(&h, server);
        var nb: [dns.max_dotted_len + 1]u8 = undefined;
        h.update(q.name.formatInto(&nb));
        h.update(mem.asBytes(&q.qtype));
        h.update(mem.asBytes(&need));
        const nth = try s.sent.getOrPut(s.gpa, h.final());
        if (!nth.found_existing) nth.value_ptr.* = 0;
        nth.value_ptr.* += 1;
        h.update(mem.asBytes(nth.value_ptr));
        return h;
    }

    pub fn next(s: *Sim, until_ns: i64) ?struct { id: u32, completion: Completion } {
        const due = if (s.events.peek()) |ev| ev.at_ns <= until_ns else false;
        const ev = if (due) s.events.pop() else null;
        s.now_ns = @max(s.now_ns, if (ev) |e| e.at_ns else until_ns);
        s.syncWall();
        const e = ev orelse return null;
        return .{ .id = e.id, .completion = e.completion };
    }

    fn syncWall(s: *Sim) void {
        s.wall_sec = wall0_sec + @divFloor(s.now_ns - now0_ns, std.time.ns_per_s);
    }

    /// Keyed by the query, not draw order: a run that asks in another order meets the same network.
    fn latency(s: *Sim, server: na.Address, asked: std.hash.Wyhash) i64 {
        var h = std.hash.Wyhash.init(0);
        hashServer(&h, server);
        const base_ms: i64 = 2 + @as(i64, @intCast(h.final() % 39));
        const quarter = @divTrunc(base_ms, 4);
        const span: u64 = @intCast(2 * quarter + 1);
        var drawn = asked;
        drawn.update(mem.asBytes(&s.seed));
        const draw = drawn.final();
        const jitter = @as(i64, @intCast(std.math.mulWide(u64, draw, span) >> 64)) - quarter;
        return (base_ms + jitter) * std.time.ns_per_ms;
    }

    /// By field: the struct has padding, and AddressKey's own hash folds in a
    /// per-process seed.
    fn hashServer(h: *std.hash.Wyhash, server: na.Address) void {
        const key = na.AddressKey.fromAddress(server);
        h.update(&key.addr);
        h.update(mem.asBytes(&key.port));
        h.update(mem.asBytes(&key.family));
    }

    fn serves(s: *const Sim, server: na.Address) bool {
        for (s.ranges) |r| if (na.ipEqual(r.address, server)) return true;
        return false;
    }

    fn findEntry(s: *const Sim, server: na.Address, q: dns.Question, need: Need, offered: ?[]const u8) ?*const rpl.Entry {
        const paired = if (offered) |o| o.len >= 16 and mem.eql(u8, o[8..], &serverCookie(server, o[0..8].*)) else false;
        for (s.ranges) |*r| {
            if (!na.ipEqual(r.address, server)) continue;
            if (s.step < r.start or s.step > r.end) continue;
            for (r.entries) |*e| if (entryMatches(e, q, need) and (paired or !e.match.cookie)) return e;
        }
        return null;
    }

    fn entryMatches(e: *const rpl.Entry, q: dns.Question, need: Need) bool {
        const eq = e.question orelse return false;
        var m = e.match;
        if (m.isEmpty()) m.question = true;
        if (m.question) {
            m.qname = true;
            m.qtype = true;
            m.qclass = true;
        }
        if (m.tcp and need != .stream) return false;
        if (m.udp and need != .datagram) return false;
        if (m.qtype and eq.qtype != q.qtype) return false;
        if (m.qname and !eq.name.eql(q.name)) return false;
        if (m.subdomain and !q.name.isSubdomainOf(eq.name)) return false;
        return true;
    }
};
