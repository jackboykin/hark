//! The resolver as a graph of typed DNS facts.
//!
//! A cell is a fact with a TTL: a zone cut with its NS names, a host's
//! addresses, an RRset, or one exchange with a server; or a failure, which
//! is none.
//! A rule settles a cell kind; it runs when the cell is first demanded and
//! again whenever an input settles.
//! Rules are pure over their inputs, scratch, now and rng; the exchange cell
//! is the only impure leaf, settled by the edge.
//!
//! The rules live beside it: the delegation walk in walk.zig, the chain of
//! trust in trust.zig, aggressive denial in denial.zig; one core.
//! What a cell is keyed by and holds is model.zig, which the store reads too.
const std = @import("std");
const builtin = @import("builtin");
const Arena = @import("arena.zig");
const Share = @import("share.zig");
const mem = std.mem;
const Allocator = mem.Allocator;
const dns = @import("dns.zig");
const na = @import("net_address.zig");
const delegation = @import("delegation.zig");
const rrsig = @import("rrsig.zig");
const dnssec = @import("dnssec.zig");
const ns_rtt = @import("ns_rtt.zig");
const cookie = @import("cookie.zig");
const trust = @import("trust.zig");
const denial = @import("denial.zig");
const keyed = @import("keyed.zig");
const store = @import("store.zig");
const walk = @import("walk.zig");
const stub = @import("stub.zig");
const chaos = @import("chaos.zig");
const model = @import("model.zig");
const CellId = model.CellId;
const OptionalCellId = model.OptionalCellId;
const Kind = model.Kind;
const Key = model.Key;
const Reply = model.Reply;
const Outcome = model.Outcome;
const Failure = model.Failure;
const Value = model.Value;
const log = std.log.scoped(.graph);

pub const Need = enum {
    datagram,
    stream,

    pub fn plainRounds(n: Need) u32 {
        return switch (n) {
            .datagram => 1,
            .stream => 2,
        };
    }
};

pub const Exchange = struct {
    id: CellId,
    server: na.Address,
    need: Need,
    /// Held by the cell until the exchange completes.
    wire: []const u8,
    deadline_ns: i64,
    /// The payer's deadline comes before the wait the server is owed, so a
    /// timeout says nothing about the server.
    cut_short: bool = false,
    from: cookie.From = .any,
};

pub const Exposure = enum(u2) {
    none,
    encrypted,
    cleartext,

    pub fn max(a: Exposure, b: Exposure) Exposure {
        return if (@backingInt(a) >= @backingInt(b)) a else b;
    }
};

pub const Left = struct {
    exposure: Exposure,
    /// The host's address the exchange left from, when it asked to learn that.
    from: ?na.AddressKey = null,
};

pub const Quote = struct {
    rounds: u32,
    exposure: Exposure,
};

pub const Heard = struct {
    /// Borrowed for the call: the cell parses its own copy.
    bytes: []const u8,
    stream: bool = false,
    queued_ns: i64 = 0,
};

pub const Completion = union(enum) {
    reply: Heard,
    bounced,
    timeout,
    unsent,
    moved,
    /// Its pair is bound to an address it would not leave from: unsent.
    rehomed,
    unheld,
    /// The cell's generation, since ids recycle.
    wake: u32,
};

/// All a rule or an edge may fail with. Anything else that goes wrong is
/// one question's to answer, so it is settled where it happens.
pub const Error = error{OutOfMemory};

pub const Edge = struct {
    ctx: *anyopaque,
    now_ns: *const i64,
    wall_sec: *const i64,
    rng: std.Random,
    sendFn: *const fn (*anyopaque, Exchange) Error!Left,
    wakeFn: *const fn (*anyopaque, CellId, u32, i64) Error!void,
    quoteFn: ?*const fn (*anyopaque, na.AddressKey, Need) Quote = null,
    chaos: ?*chaos.Chaos = null,

    pub fn send(e: Edge, ex: Exchange) Error!Left {
        return e.sendFn(e.ctx, ex);
    }

    pub fn wake(e: Edge, id: CellId, gen: u32, at_ns: i64) Error!void {
        return e.wakeFn(e.ctx, id, gen, at_ns);
    }

    pub fn quote(e: Edge, server: na.AddressKey, need: Need) Quote {
        const f = e.quoteFn orelse return .{ .rounds = need.plainRounds(), .exposure = .cleartext };
        return f(e.ctx, server, need);
    }
};

const Asked = struct {
    key: Key,
    as_of: i64,

    fn hash(a: Asked) u32 {
        return @truncate(a.key.hash() ^ (@as(u64, @bitCast(a.as_of)) *% 0x9e3779b97f4a7c15));
    }
};

pub const Config = struct {
    qmin: bool = true,
    root_hints: []const na.Address,
    stub_zones: []const stub.Zone = &.{},
    addr_policy: delegation.AddrPolicy = .{},
    max_queries: u32 = 100,
    resolve_ms: u32 = 7000,
    stagger_ms: u32 = 150,
    max_resolve_depth: u8 = 3,
    max_flights: u32 = std.math.maxInt(u32),
    owed: ?*const Share = null,
    servfail_ttl: u32 = 5,
    prefetch: bool = false,
    trust_anchors: ?[]const dns.DsData = null,
    store_bytes: usize = 12 << 20,
    facts: ?store.Facts = null,
    trace: bool = false,
};

/// Plain goes only by stream, where a forger cannot follow.
pub const Case = enum { random, plain };

pub const Budget = struct {
    queries: u32 = 0,
    deadline_ns: i64,
    refs: u32 = 1,
    validation: rrsig.ValidationBudget = .{},
    starved: bool = false,

    pub fn validationStop(b: *const Budget) ?Failure {
        return switch (b.validation.stopped orelse return null) {
            .nsec3 => .of(.nsec3_spent),
            .verify => .of(.verifies_spent),
        };
    }
};

pub const Stats = struct {
    resolver: struct {
        exchanges: struct { datagram: u64 = 0, stream: u64 = 0 } = .{},
        faults: struct {
            timeout: u64 = 0,
            unsent: u64 = 0,
            moved: u64 = 0,
        } = .{},
        early: struct { refresh: u64 = 0 } = .{},
        detail: struct {
            retry: u64 = 0,
            unrefreshed: u64 = 0,
            ahead: u64 = 0,
        } = .{},
    } = .{},
    trust: struct { secure: u64 = 0, insecure: u64 = 0, bogus: u64 = 0 } = .{},
    cookies: struct {
        learned: u64 = 0,
        quieted: u64 = 0,
        forged: u64 = 0,
        badcookie: u64 = 0,
        rehomed: u64 = 0,
    } = .{},
};

const refresh_jitter_ns = std.time.ns_per_s;

const ExchangeScratch = struct {
    id: u16,
    sent: []const u8,
    qtype: dns.RType,
    server: na.Address,
    need: Need,
    case: Case,
    cookie: cookie.Sent,
    left: ?na.AddressKey = null,
    sent_ns: i64,
    /// The payer's deadline came before the wait the server is owed, so a
    /// timeout says nothing about the server or its zone.
    cut_short: bool,
    outcome: *Value,
};

pub const Scratch = union(enum) {
    none,
    cut: *walk.CutScratch,
    rrset: *walk.RrsetScratch,
    stub: *stub.Scratch,
    answer: *walk.AnswerScratch,
    ds: *trust.DsScratch,
    secure: *trust.SecureScratch,
    exchange: *ExchangeScratch,
    ahead: *trust.AheadScratch,

    fn init(kind: Kind, arena: Allocator) !Scratch {
        return switch (kind) {
            .exchange, .dnskey, .addr => .none,
            .refresh => init(.answer, arena),
            .span => unreachable,
            inline else => |k| blk: {
                const p = try arena.create(@typeInfo(@FieldType(Scratch, @tagName(k))).pointer.child);
                p.* = .{};
                break :blk @unionInit(Scratch, @tagName(k), p);
            },
        };
    }
};

pub fn Step(comptime k: Kind) type {
    return union(enum) {
        pending,
        fact: struct { value: model.Payload(k), expires_ns: i64 },
        adopted: if (k == .rrset) *store.Blob else noreturn,
        failure: Failure,
        remembered: Failure,

        pub fn settle(value: model.Payload(k), expires_ns: i64) @This() {
            return .{ .fact = .{ .value = value, .expires_ns = expires_ns } };
        }

        pub fn fail(why: Failure) @This() {
            return .{ .failure = why };
        }

        pub fn failRemembered(why: Failure) @This() {
            return .{ .remembered = why };
        }

        /// Takes `blob`'s reference.
        pub fn adopt(blob: *store.Blob) @This() {
            return .{ .adopted = blob };
        }
    };
}

pub fn Input(comptime k: Kind) type {
    return struct {
        id: CellId,
        cell: *Cell,

        pub fn read(i: @This()) Cell.Read(model.Payload(k)) {
            return i.cell.read(k);
        }

        pub fn of(g: *Graph, id: CellId) @This() {
            std.debug.assert(g.cell(id).key.kind == k);
            return .{ .id = id, .cell = g.cell(id) };
        }
    };
}

pub const Cell = struct {
    key: Key,
    name: dns.Name,
    /// The instant whose facts the cell reads: 0 is now, a client's; a refresh's
    /// is when the life it renews lapses. The two never share a cell.
    as_of: i64,
    orphan: bool = false,
    seen: u64 = 0,
    settlement: Settlement = .pending,
    bare_expires_ns: i64 = 0,
    waiters: std.DoublyLinkedList = .{},
    inputs: std.SinglyLinkedList = .{},
    holds: u32 = 0,
    backers: u32 = 0,
    scratch: Scratch = .none,
    blob: ?*store.Blob = null,
    arena: Arena,

    comptime {
        std.debug.assert(@sizeOf(Cell) <= 176);
    }

    const Settlement = union(enum) { pending, fact: *Value, failure: Failure };

    pub fn Read(comptime T: type) type {
        return union(enum) { pending, failure: Failure, fact: *const T };
    }

    pub fn read(c: *const Cell, comptime k: Kind) Read(model.Payload(k)) {
        std.debug.assert(c.key.kind == k);
        return switch (c.settlement) {
            .pending => .pending,
            .failure => |why| .{ .failure = why },
            .fact => |v| .{ .fact = &@field(v.*, @tagName(k)) },
        };
    }

    pub fn reply(c: *const Cell) Read(Reply) {
        return switch (c.key.kind) {
            inline .rrset, .stub => |k| switch (c.read(k)) {
                .pending => .pending,
                .failure => |why| .{ .failure = why },
                .fact => |r| .{ .fact = r },
            },
            .cut, .addr, .answer, .ds, .dnskey, .secure, .exchange, .refresh, .ahead, .span => unreachable,
        };
    }

    pub fn expires(c: *const Cell) i64 {
        return if (c.blob) |b| b.expires_ns else c.bare_expires_ns;
    }

    pub fn settled(c: *const Cell) bool {
        return c.settlement != .pending;
    }

    pub fn failure(c: *const Cell) ?Failure {
        return if (c.settlement == .failure) c.settlement.failure else null;
    }

    fn own(c: *Cell, v: anytype) !*@TypeOf(v) {
        const p = try c.arena.allocator().create(@TypeOf(v));
        p.* = v;
        return p;
    }

    fn inFlight(c: *const Cell, g: *Graph) bool {
        var it = c.inputIds();
        while (it.next()) |i| {
            const in = g.cell(i);
            if (in.key.kind == .exchange and !in.settled()) return true;
        }
        return false;
    }

    fn waiterIds(c: *const Cell) Pin.Waiters {
        return .{ .at = c.waiters.first };
    }

    fn inputIds(c: *const Cell) Pin.Inputs {
        return .{ .at = c.inputs.first };
    }
};

const Pin = struct {
    on: CellId,
    by: CellId,
    waiter: std.DoublyLinkedList.Node = .{},
    input: std.SinglyLinkedList.Node = .{},

    fn ofWaiter(n: *std.DoublyLinkedList.Node) *Pin {
        return @fieldParentPtr("waiter", n);
    }

    fn ofInput(n: *std.SinglyLinkedList.Node) *Pin {
        return @fieldParentPtr("input", n);
    }

    const Waiters = struct {
        at: ?*std.DoublyLinkedList.Node,

        fn next(w: *Waiters) ?CellId {
            const n = w.at orelse return null;
            w.at = n.next;
            return ofWaiter(n).by;
        }
    };

    const Inputs = struct {
        at: ?*std.SinglyLinkedList.Node,

        fn next(i: *Inputs) ?CellId {
            const n = i.at orelse return null;
            i.at = n.next;
            return ofInput(n).on;
        }
    };
};

const Slot = struct {
    cell: ?*Cell = null,
    /// Bumped at each free, so a held id can tell its cell from the slot's next.
    gen: u32 = 0,
    next: OptionalCellId = .none,
};

pub const Graph = struct {
    gpa: Allocator,
    work: Allocator,
    cfg: Config,
    edge: Edge,
    scratch: Arena,
    cells: std.ArrayList(Slot) = .empty,
    empty: OptionalCellId = .none,
    checks: u64 = 0,
    live: u32 = 0,
    budgets: u32 = 0,
    payer: *Budget = undefined,
    as_of: i64 = 0,
    unpaid: Budget = undefined,
    flights: u32 = 0,
    failed: keyed.Memory(Key, Failure.Name, Key.Context) = .{},
    stats: Stats = .{},
    index: std.array_hash_map.Custom(CellId, void, struct {}, true) = .empty,
    /// The top of the ready stack, which threads through the slots: a queued
    /// slot's `next` is the one below it, and the bottom one names itself.
    ready: OptionalCellId = .none,
    answered: std.ArrayList(CellId) = .empty,
    /// Answer cells not yet settled: `answered` keeps room for each.
    answering: u32 = 0,
    rtt: *ns_rtt.Table,
    cookies: *cookie.Jar,
    schedule: if (builtin.is_test) u64 else void = if (builtin.is_test) 0 else {},
    runs: if (builtin.is_test) u64 else void = if (builtin.is_test) 0 else {},
    /// Hops recall read from the denial index.
    reads: if (builtin.is_test) u64 else void = if (builtin.is_test) 0 else {},
    denial: denial.Index = .{},
    verify_memo: rrsig.VerifyMemo = .{},
    store: store.Store,

    pub fn init(gpa: Allocator, work: Allocator, cfg: Config, edge: Edge) !Graph {
        const rtt = try ns_rtt.Table.create(gpa);
        const cookies = cookie.Jar.create(gpa) catch |err| {
            gpa.destroy(rtt);
            return err;
        };
        var g: Graph = .{ .gpa = gpa, .work = work, .cfg = cfg, .edge = edge, .scratch = .init(gpa), .rtt = rtt, .cookies = cookies, .store = if (cfg.facts) |f| .init(f.allocator, cfg.store_bytes, f.share) else .init(gpa, cfg.store_bytes, null) };
        errdefer g.deinit();
        g.scratch = try .withFloor(gpa, Arena.scratch_floor);
        g.store.on_evict = evicted;
        const forgoes = if (g.chaosAt(.memo)) |ch| try ch.choose(.memo, ch.named(.memo, 0), 2, .none) == 1 else false;
        if (cfg.trust_anchors != null and !forgoes) g.verify_memo = try .init(gpa);
        // The root cut is an axiom; `runCut` re-derives it if evicted.
        _ = try g.fact(.zone(.cut, .root), .{ .cut = .{ .zone = .root } }, std.math.maxInt(i64));
        return g;
    }

    fn evicted(s: *store.Store, blob: *store.Blob) void {
        denial.evicted(@fieldParentPtr("store", s), blob);
    }

    pub fn deinit(g: *Graph) void {
        // Not `free`: in slot order a cell would unpin from inputs gone first.
        for (g.cells.items) |s| if (s.cell) |c| {
            while (c.inputs.popFirst()) |n| g.work.destroy(Pin.ofInput(n));
            g.unrefBlobs(c);
            if (budgetOf(c)) |b| g.unref(b);
            c.arena.deinit();
            g.work.destroy(c);
        };
        g.cells.deinit(g.gpa);
        g.scratch.deinit();
        g.index.deinit(g.gpa);
        g.answered.deinit(g.gpa);
        g.gpa.destroy(g.rtt);
        g.gpa.destroy(g.cookies);
        g.failed.deinit(g.gpa);
        g.denial.deinit(g.store.gpa, &g.store);
        g.verify_memo.deinit(g.gpa);
        g.store.deinit();
    }

    pub fn now(g: *const Graph) i64 {
        return g.edge.now_ns.*;
    }

    /// Truncated on purpose: signature times are serials, wall seconds mod 2^32 (RFC 4034 §3.1.5).
    pub fn wallNow(g: *const Graph) u32 {
        return @truncate(@as(u64, @bitCast(g.edge.wall_sec.*)));
    }

    pub fn cell(g: *Graph, id: CellId) *Cell {
        return g.cells.items[id].cell.?;
    }

    pub fn alive(g: *Graph, id: CellId) ?*Cell {
        return g.cells.items[id].cell;
    }

    pub fn gen(g: *const Graph, id: CellId) u32 {
        return g.cells.items[id].gen;
    }

    pub const Admit = enum { join, new };

    pub fn demandRoot(g: *Graph, name: dns.Name, qtype: dns.RType, admit: Admit) !CellId {
        const key = Key.of(.answer, name, qtype);
        if (g.asking(.{ .key = key, .as_of = 0 })) |id| if (!g.cell(id).settled() or g.fresh(id)) {
            if (!g.cell(id).settled() and g.atDoor()) return error.Full;
            g.cell(id).holds += 1;
            return id;
        };
        if (admit != .new) return error.Novel;
        if (g.flights >= g.cfg.max_flights or g.atDoor()) return error.Full;
        try g.answered.ensureTotalCapacity(g.gpa, g.answered.items.len + g.answering + 1);
        const id = try g.newRoot(key, name, 0, .{ .deadline_ns = g.now() + @as(i64, g.cfg.resolve_ms) * std.time.ns_per_ms });
        g.answering += 1;
        g.cell(id).holds += 1;
        g.enqueue(id);
        return id;
    }

    pub fn atDoor(g: *const Graph) bool {
        const o = g.cfg.owed orelse return false;
        return o.atDoor();
    }

    fn pastHalf(g: *const Graph) bool {
        const o = g.cfg.owed orelse return false;
        return o.crowded(1, 2);
    }

    pub fn unhold(g: *Graph, id: CellId) void {
        g.cell(id).holds -= 1;
        g.release(id);
    }

    pub fn fetchKeys(g: *Graph, zone: dns.Name) !void {
        _ = try g.ahead(Key.of(.rrset, zone, .dnskey), zone);
    }

    fn ahead(g: *Graph, key: Key, name: dns.Name) !?CellId {
        if (g.spent(g.payer) or try g.skips(.ahead, key)) return null;
        const akey = key.at(.ahead, key.rtype);
        if (g.indexed(akey)) |id| if (!g.cell(id).settled()) return id;
        const id = try g.newCell(akey, name, g.as_of);
        g.cell(id).scratch.ahead.budget = g.payer;
        g.payer.refs += 1;
        g.cell(id).holds += 1;
        errdefer g.unhold(id);
        g.enqueue(id);
        g.stats.resolver.detail.ahead += 1;
        if (g.cfg.trace) {
            var nb: [dns.max_dotted_len + 1]u8 = undefined;
            log.debug("ahead {s} {f}", .{ key.shown(&nb), dns.tag(key.rtype) });
        }
        return id;
    }

    pub fn refresh(g: *Graph, key: Key, name: dns.Name, lapses_ns: i64) !void {
        std.debug.assert(lapses_ns > 0);
        const rkey = key.at(.refresh, key.rtype);
        if (g.asking(.{ .key = rkey, .as_of = lapses_ns }) != null or try g.skips(.prefetch, rkey)) return;
        if (g.flights >= g.cfg.max_flights / 2 or g.pastHalf()) {
            g.stats.resolver.detail.unrefreshed += 1;
            return;
        }
        const jitter = @min(refresh_jitter_ns, @divTrunc(lapses_ns - g.now(), 2));
        const at = g.now() + if (jitter > 0) @as(i64, @intCast(try g.uniform(.prefetch, rkey, @intCast(jitter)))) else 0;
        const id = try g.newRoot(rkey, name, lapses_ns, .{ .deadline_ns = at + @as(i64, g.cfg.resolve_ms) * std.time.ns_per_ms });
        g.cell(id).holds += 1;
        errdefer g.unhold(id);
        try g.wake(id, at);
        g.stats.resolver.early.refresh += 1;
        if (g.cfg.trace) {
            var nb: [dns.max_dotted_len + 1]u8 = undefined;
            log.debug("refresh {s} {f} in {d} ms", .{ key.shown(&nb), dns.tag(key.rtype), @divTrunc(at - g.now(), std.time.ns_per_ms) });
        }
    }

    pub fn enqueue(g: *Graph, id: CellId) void {
        const s = &g.cells.items[id];
        if (s.next != .none) return;
        s.next = if (g.ready == .none) .wrap(id) else g.ready;
        g.ready = .wrap(id);
    }

    pub fn drain(g: *Graph) void {
        while (g.nextReady()) |id| {
            if (g.alive(id) == null) {
                g.cells.items[id].next = g.empty;
                g.empty = .wrap(id);
            } else g.run(id);
        }
    }

    fn below(g: *const Graph, id: CellId) ?CellId {
        const n = g.cells.items[id].next.unwrap().?;
        return if (n == id) null else n;
    }

    fn unqueue(g: *Graph, id: CellId, above: ?CellId) void {
        const under = g.below(id);
        if (above) |a| g.cells.items[a].next = .wrap(under orelse a) else g.ready = .wrap(under);
        g.cells.items[id].next = .none;
    }

    fn nextReady(g: *Graph) ?CellId {
        const top = g.ready.unwrap() orelse return null;
        const ch = g.chaosAt(.settle) orelse {
            g.unqueue(top, null);
            return top;
        };
        var above: ?CellId = null;
        var at: ?CellId = top;
        while (at) |id| : (at = g.below(id)) {
            const c = g.alive(id) orelse return g.unqueued(id, above);
            if (c.settled()) return g.unqueued(id, above);
            above = id;
        }
        var pick = top;
        var pick_above: ?CellId = null;
        if (g.below(top) != null) {
            var best: ?u64 = null;
            above = null;
            at = top;
            while (at) |id| : (at = g.below(id)) {
                const key = g.cell(id).key;
                const draw = ch.choose(.settle, ch.peek(.settle, key), std.math.maxInt(u64), .{ .key = key }) catch 0;
                if (best == null or draw > best.?) {
                    pick = id;
                    pick_above = above;
                    best = draw;
                }
                above = id;
            }
        }
        g.unqueue(pick, pick_above);
        ch.spend(.settle, g.cell(pick).key) catch {};
        return pick;
    }

    fn unqueued(g: *Graph, id: CellId, above: ?CellId) CellId {
        g.unqueue(id, above);
        return id;
    }

    fn chaosAt(g: *const Graph, site: chaos.Site) ?*chaos.Chaos {
        if (!builtin.is_test) return null;
        const ch = g.edge.chaos orelse return null;
        return if (ch.live(site)) ch else null;
    }

    fn decide(g: *Graph, site: chaos.Site, key: Key, n: u64) !u64 {
        const ch = g.chaosAt(site) orelse return 0;
        const event = ch.peek(site, key);
        try ch.spend(site, key);
        return ch.choose(site, event, n, .{ .key = key });
    }

    pub fn uniform(g: *Graph, site: chaos.Site, key: Key, n: usize) !usize {
        if (g.chaosAt(site) == null) return g.edge.rng.uintLessThan(usize, n);
        return @intCast(try g.decide(site, key, n));
    }

    pub fn stretch(g: *Graph, site: chaos.Site, key: Key, ms: u32) !u32 {
        const v = try g.decide(site, key, 4 * @as(u64, ms));
        return if (v == 0) ms else @intCast(v);
    }

    pub fn skips(g: *Graph, site: chaos.Site, key: Key) !bool {
        return try g.decide(site, key, 2) == 1;
    }

    pub fn forgets(g: *Graph, site: chaos.Site, key: Key) !bool {
        if (try g.decide(site, key, 2) == 0) return false;
        g.edge.chaos.?.forgot = true;
        return true;
    }

    pub fn shuffle(g: *Graph, site: chaos.Site, key: Key, comptime T: type, items: []T) !void {
        if (g.chaosAt(site) == null) return g.edge.rng.shuffle(T, items);
        var i = items.len;
        while (i > 1) {
            i -= 1;
            mem.swap(T, &items[i], &items[i - try g.decide(site, key, i + 1)]);
        }
    }

    pub fn wake(g: *Graph, id: CellId, at_ns: i64) !void {
        std.debug.assert(g.alive(id) != null);
        return g.edge.wake(id, g.gen(id), at_ns);
    }

    pub fn complete(g: *Graph, id: CellId, completion: Completion) void {
        if (completion == .wake) {
            if (g.gen(id) == completion.wake) g.enqueue(id);
            return g.drain();
        }
        const c = g.cell(id);
        std.debug.assert(c.key.kind == .exchange);
        const sc = c.scratch.exchange;
        c.holds -= 1;
        g.flights -= 1;
        const outcome = g.outcomeOf(c, completion) catch |err| switch (err) {
            error.OutOfMemory => {
                g.fail(id, .of(.memory));
                return g.drain();
            },
        };
        if (g.cfg.trace) {
            const over: []const u8 = if (completion == .reply and completion.reply.stream) " over a session" else "";
            log.debug("{f} {f} {f} {t}{s} -> {t}", .{ sc.server, c.name, dns.tag(sc.qtype), sc.need, over, std.meta.activeTag(outcome) });
            if (outcome == .reply) {
                const h = dns.Header.parse(outcome.reply.wire[0..12]);
                log.debug("    aa={} tc={} ra={} rcode={f} an={d} ns={d} ar={d}", .{ h.flags.aa, h.flags.tc, h.flags.ra, dns.tag(h.flags.rcode), h.an_count, h.ns_count, h.ar_count });
            }
        }
        switch (outcome) {
            .reply => |r| g.observe(sc.server, r.rtt_ns),
            .timeout => {
                g.stats.resolver.faults.timeout += 1;
                if (!sc.cut_short) g.observeTimeout(sc.server);
            },
            .unsent => g.stats.resolver.faults.unsent += 1,
            .moved => g.stats.resolver.faults.moved += 1,
            .mismatch, .malformed, .oversized, .bounced => {},
        }
        g.settleExchange(id, outcome);
        g.drain();
    }

    fn outcomeOf(g: *Graph, c: *Cell, completion: Completion) Error!Outcome {
        const sc = c.scratch.exchange;
        return switch (completion) {
            .wake => unreachable,
            .unheld => error.OutOfMemory,
            .bounced => .bounced,
            .timeout => .timeout,
            .unsent => .unsent,
            .moved => .moved,
            .rehomed => {
                cookie.rehomed(g.cookies, .fromAddress(sc.server), sc.cookie);
                g.stats.cookies.rehomed += 1;
                return .moved;
            },
            .reply => |heard| blk: {
                const m = dns.parseHead(g.scratch.allocator(), heard.bytes) catch |err| switch (err) {
                    error.OutOfMemory => |e| return e,
                    else => break :blk .malformed,
                };
                if (m.header.id != sc.id) break :blk .mismatch;
                dns.validateResponse(m, sc.sent, sc.qtype, sc.case == .random) catch break :blk .mismatch;
                switch (cookie.judge(g.cookies, .fromAddress(sc.server), sc.cookie, heard.bytes, heard.stream, sc.left, g.nowMs()) catch break :blk .malformed) {
                    .kept => {},
                    .learned => g.stats.cookies.learned += 1,
                    .quieted => g.stats.cookies.quieted += 1,
                    .forged => {
                        g.stats.cookies.forged += 1;
                        break :blk .mismatch;
                    },
                }
                if (cookie.isBadCookie(heard.bytes)) g.stats.cookies.badcookie += 1;
                // After the match, so a forger gains nothing over a mismatch.
                if (!heard.stream and heard.bytes.len > dns.edns_udp_payload) break :blk .oversized;
                break :blk .{ .reply = .{ .wire = try c.arena.allocator().dupe(u8, heard.bytes), .rtt_ns = g.now() - sc.sent_ns - heard.queued_ns, .stream = heard.stream } };
            },
        };
    }

    pub fn read(g: *Graph, exchange_id: CellId) Error!?dns.Message {
        const c = g.cell(exchange_id);
        const scratch = g.scratch.allocator();
        var p = dns.parse(scratch, c.read(.exchange).fact.reply.wire) catch |err| switch (err) {
            error.OutOfMemory => |e| return e,
            else => return null,
        };
        inline for (.{ &p.answers, &p.authorities, &p.additionals }) |section| {
            var n: usize = 0;
            for (section.*) |rr| if (rr.rclass == .in) {
                section.*[n] = rr;
                n += 1;
            };
            section.* = section.*[0..n];
        }
        p.answers = try dnssec.bindSets(scratch, p.answers, c.scratch.exchange.qtype == .rrsig);
        p.authorities = try dnssec.bindSets(scratch, p.authorities, false);
        p.additionals = try dnssec.bindSets(scratch, p.additionals, false);
        return p.message();
    }

    fn newRoot(g: *Graph, key: Key, name: dns.Name, as_of: i64, budget: Budget) !CellId {
        const b = try g.work.create(Budget);
        errdefer g.work.destroy(b);
        b.* = budget;
        b.queries += @intCast(try g.decide(.budget, key, @as(u64, g.cfg.max_queries) + 1));
        const v = &b.validation;
        v.max_sig_verify -= @intCast(try g.decide(.budget, key, v.max_sig_verify + 1));
        v.max_nsec3_blocks -= @intCast(try g.decide(.budget, key, v.max_nsec3_blocks + 1));
        if (b.deadline_ns > g.now()) b.deadline_ns -= @intCast(try g.decide(.budget, key, @intCast(b.deadline_ns - g.now())));
        const id = try g.newCell(key, name, as_of);
        g.cell(id).scratch.answer.budget = b;
        g.budgets += 1;
        return id;
    }

    fn newCell(g: *Graph, key: Key, name: dns.Name, as_of: i64) !CellId {
        if (g.empty == .none) {
            try g.cells.append(g.gpa, .{});
            g.empty = .wrap(@intCast(g.cells.items.len - 1));
        }
        const id = g.empty.unwrap().?;
        const c = try g.work.create(Cell);
        errdefer g.work.destroy(c);
        var arena: Arena = .init(g.work);
        errdefer arena.deinit();
        const scratch = try Scratch.init(key.kind, arena.allocator());
        std.debug.assert(key.kind == .exchange or mem.eql(u8, key.name, name.wire));
        const own_name = try name.clone(arena.allocator());
        var own_key = key;
        if (key.kind != .exchange) {
            own_key.name = own_name.wire;
            // A cell in progress keeps the index entry; a settled one yields it.
            const gop = try g.index.getOrPutAdapted(g.gpa, Asked{ .key = key, .as_of = as_of }, Indexed{ .g = g });
            if (!gop.found_existing or g.cell(gop.key_ptr.*).settled()) gop.key_ptr.* = id;
        }
        // Nothing fallible past here: the errdefers assume `c` unbuilt.
        const s = &g.cells.items[id];
        g.empty = s.next;
        s.next = .none;
        s.cell = c;
        c.* = .{
            .key = own_key,
            .name = own_name,
            .as_of = as_of,
            .arena = arena,
            .scratch = scratch,
        };
        g.live += 1;
        return id;
    }

    pub fn newInput(g: *Graph, key: Key, name: dns.Name, by: CellId) !CellId {
        const id = try g.newCell(key, name, g.as_of);
        errdefer g.free(id);
        try g.pin(id, by);
        return id;
    }

    pub fn pin(g: *Graph, id: CellId, by: CellId) !void {
        const c = g.cell(id);
        const b = g.cell(by);
        std.debug.assert(c.as_of == b.as_of);
        if (g.holdsInput(by, id)) return;
        const p = try g.work.create(Pin);
        p.* = .{ .on = id, .by = by };
        c.waiters.append(&p.waiter);
        b.inputs.prepend(&p.input);
        if (b.orphan) return;
        c.backers += 1;
        g.adopt(id);
    }

    pub fn holdsInput(g: *Graph, by: CellId, id: CellId) bool {
        var it = g.cell(by).inputIds();
        while (it.next()) |i| if (i == id) return true;
        return false;
    }

    /// Takes the cell, not its id: `free` has already emptied its slot.
    fn unpinAll(g: *Graph, by: *Cell) void {
        while (by.inputs.popFirst()) |n| g.unpin(by, Pin.ofInput(n));
    }

    fn unpin(g: *Graph, by: *const Cell, p: *Pin) void {
        const on = p.on;
        const c = g.cell(on);
        c.waiters.remove(&p.waiter);
        if (!by.orphan) c.backers -= 1;
        g.work.destroy(p);
        g.release(on);
    }

    pub fn input(g: *Graph, by: CellId, key: Key) ?CellId {
        var it = g.cell(by).inputIds();
        while (it.next()) |i| if (g.cell(i).key.eql(key)) return i;
        return null;
    }

    /// The input `by` holds under the key, else a new demand. Only for keys
    /// derived from facts read, so every run finds the same cell. Null on a
    /// cycle, or on new work for an orphan.
    pub fn need(g: *Graph, by: CellId, comptime k: Kind, name: dns.Name, rtype: model.Rtype(k)) !?Input(k) {
        const key: Key = if (model.Rtype(k) == void) .zone(k, name) else .of(k, name, rtype);
        return .of(g, g.input(by, key) orelse try g.demand(by, key, name) orelse return null);
    }

    pub fn drop(g: *Graph, by: CellId, id: CellId) void {
        const b = g.cell(by);
        var it = b.inputs.first;
        const n = while (it) |n| : (it = n.next) {
            if (Pin.ofInput(n).on == id) break n;
        } else unreachable;
        b.inputs.remove(n);
        g.unpin(b, Pin.ofInput(n));
    }

    fn release(g: *Graph, id: CellId) void {
        const c = g.cell(id);
        if (c.holds + c.backers > 0) return;
        if (!c.orphan) {
            c.orphan = true;
            var it = c.inputIds();
            while (it.next()) |i| {
                g.cell(i).backers -= 1;
                g.release(i);
            }
        }
        if (c.holds == 0 and c.waiters.first == null and (c.settled() or !c.inFlight(g))) g.free(id);
    }

    fn adopt(g: *Graph, id: CellId) void {
        const c = g.cell(id);
        if (!c.orphan) return;
        c.orphan = false;
        var it = c.inputIds();
        while (it.next()) |i| {
            g.cell(i).backers += 1;
            g.adopt(i);
        }
    }

    fn free(g: *Graph, id: CellId) void {
        const c = g.cell(id);
        _ = g.index.swapRemoveAdapted(Asked{ .key = c.key, .as_of = c.as_of }, Own{ .id = id });
        const s = &g.cells.items[id];
        const queued = s.next != .none;
        s.* = .{ .gen = s.gen +% 1, .next = if (queued) s.next else g.empty };
        if (!queued) g.empty = .wrap(id);
        g.live -= 1;
        if (c.key.kind == .answer and !c.settled()) g.answering -= 1;
        g.unpinAll(c);
        g.unrefBlobs(c);
        if (budgetOf(c)) |b| {
            // A question gone, the key fetches its walk began end too.
            if (c.scratch == .answer) b.deadline_ns = @min(b.deadline_ns, g.now());
            g.unref(b);
        }
        c.arena.deinit();
        g.work.destroy(c);
    }

    fn unrefBlobs(g: *Graph, c: *Cell) void {
        if (c.blob) |b| g.store.unref(b);
        if (c.scratch == .rrset) {
            var it = c.scratch.rrset.superseded;
            while (it) |h| : (it = h.next) g.store.unref(h.blob);
        }
    }

    pub fn settle(g: *Graph, id: CellId, value: Value, expires_ns: i64) !void {
        const c = g.cell(id);
        std.debug.assert(!c.settled() and std.meta.activeTag(value) == c.key.kind);
        if (g.cfg.trace) switch (value) {
            .ds, .dnskey, .secure => |chain| log.debug("{t}({f}) -> {t} for {d} s", .{ std.meta.activeTag(value), c.name, chain.status, @divTrunc(expires_ns - g.now(), std.time.ns_per_s) }),
            .cut, .addr, .rrset, .stub, .answer, .exchange, .refresh, .ahead, .span => {},
        };
        switch (value) {
            .cut, .rrset, .stub, .ds, .dnskey => {
                try g.attach(c, try g.store.build(c.key, value, expires_ns));
                if (!g.awaitsVerdict(c.key.kind)) g.keep(id);
            },
            .exchange => |o| return g.settleExchange(id, o),
            .addr, .answer, .refresh, .ahead => {
                const owned = try c.own(value);
                c.bare_expires_ns = expires_ns;
                c.settlement = .{ .fact = owned };
            },
            .span => unreachable,
            .secure => |v| {
                const owned = try c.own(value);
                c.bare_expires_ns = expires_ns;
                c.settlement = .{ .fact = owned };
                if (v.status == .secure) g.stats.trust.secure += 1 else g.stats.trust.insecure += 1;
                const t = c.scratch.secure.target;
                if (g.cell(t).blob) |b| b.verdict.stamp(v, expires_ns, g.now());
                g.keep(t);
            },
        }
        g.woken(id, value == .answer);
    }

    fn settleExchange(g: *Graph, id: CellId, outcome: Outcome) void {
        const c = g.cell(id);
        std.debug.assert(!c.settled());
        const owned = c.scratch.exchange.outcome;
        owned.* = .{ .exchange = outcome };
        c.bare_expires_ns = g.now();
        c.settlement = .{ .fact = owned };
        g.woken(id, false);
    }

    /// Takes `v`'s reference.
    fn settleAs(g: *Graph, id: CellId, v: *store.Blob) !void {
        const c = g.cell(id);
        std.debug.assert(!c.settled() and c.key.kind == .rrset);
        std.debug.assert(!g.awaitsVerdict(c.key.kind) or v.verdict.judged());
        const blob = if (v.key().eql(c.key)) v else copy: {
            defer g.store.unref(v);
            const b = try g.store.build(c.key, try store.Store.parse(g.scratch.allocator(), v), v.end());
            b.verdict = v.verdict;
            break :copy b;
        };
        try g.attach(c, blob);
        g.woken(id, false);
    }

    /// Takes `blob`'s reference: from here it is the cell's fact, or released.
    fn attach(g: *Graph, c: *Cell, blob: *store.Blob) !void {
        errdefer g.store.unref(blob);
        // Owned before the cell is touched: a failed parse leaves it unsettled.
        const owned = try c.own(try store.Store.parse(c.arena.allocator(), blob));
        c.settlement = .{ .fact = owned };
        c.blob = blob;
    }

    pub fn narrow(g: *Graph, id: CellId, reply: Reply) !void {
        const c = g.cell(id);
        std.debug.assert(c.key.kind == .rrset);
        const blob = try g.store.build(c.key, .{ .rrset = reply }, c.expires());
        errdefer g.store.unref(blob);
        const parsed = try store.Store.parse(c.arena.allocator(), blob);
        if (c.blob) |old| {
            const kept = try c.arena.allocator().create(walk.RrsetScratch.Held);
            kept.* = .{ .blob = old, .next = c.scratch.rrset.superseded };
            c.scratch.rrset.superseded = kept;
        }
        c.blob = blob;
        c.settlement.fact.* = parsed;
    }

    /// With DNSSEC on, an rrset is no fact until judged: its bytes wait in
    /// their cell and die with it unless their judge keeps them.
    pub fn awaitsVerdict(g: *const Graph, kind: Kind) bool {
        return kind == .rrset and g.cfg.trust_anchors != null;
    }

    pub fn keep(g: *Graph, id: CellId) void {
        const c = g.cell(id);
        const blob = c.blob orelse return;
        std.debug.assert(blob.key().eql(c.key));
        g.keepBlob(blob);
    }

    pub fn keepBlob(g: *Graph, blob: *store.Blob) void {
        if (blob.expires_ns <= g.now()) return;
        const key = blob.key();
        if (g.store.any(key) == blob) return;
        if (g.forgets(.keep, key) catch false) return;
        // Refused or short of memory, the bytes are not kept: the fact stands.
        g.store.put(blob.ref()) catch g.store.unref(blob);
    }

    pub fn fail(g: *Graph, id: CellId, why: Failure) void {
        const c = g.cell(id);
        std.debug.assert(!c.settled());
        if (g.cfg.trace) log.debug("{t}({f}) failed: {t} {s}", .{ c.key.kind, c.name, why.code(), why.text() });
        if (c.key.kind == .secure and why.code() == .dnssec_bogus) g.stats.trust.bogus += 1;
        c.settlement = .{ .failure = why };
        c.bare_expires_ns = g.now();
        g.woken(id, false);
    }

    fn woken(g: *Graph, id: CellId, keep_inputs: bool) void {
        const c = g.cell(id);
        var it = c.waiterIds();
        while (it.next()) |w| g.enqueue(w);
        if (c.key.kind == .answer) {
            g.answered.appendAssumeCapacity(id);
            g.answering -= 1;
        }
        // An answer serves from its hops; everything else has copied out.
        if (!keep_inputs) g.unpinAll(c);
        // The run's hold still pins a self-held root; the one release is below.
        if (c.key.kind == .refresh or c.key.kind == .ahead) c.holds -= 1;
        g.release(id);
    }

    /// Remembered (RFC 9520 §3.2) unless the asker may have caused it: its
    /// limits, an orphan, a refresh, an address lookup's depth, a send that never left.
    /// Remembering only makes a failure quicker, so a shortage forgoes it.
    pub fn failRemembered(g: *Graph, id: CellId, why: Failure) void {
        const c = g.cell(id);
        if (why.cause() == .zone and !why.remembered and !c.orphan and c.as_of == 0 and (g.level(id) catch 1) == 0) g.remember(c.key, why) catch {};
        g.fail(id, why);
    }

    pub fn remember(g: *Graph, key: Key, why: Failure) !void {
        try g.failed.put(g.gpa, key, .{ .until_ns = g.now() + @as(i64, g.cfg.servfail_ttl) * std.time.ns_per_s, .is = why.name });
    }

    fn refused(g: *Graph, key: Key) !?Failure {
        const why = g.failed.get(key, g.now()) orelse return null;
        if (try g.forgets(.forget, key)) return null;
        return .{ .name = why, .remembered = true };
    }

    /// An rrset accepted as authentic ends with the signatures that authenticated it (RFC 4035 §5.3.3).
    pub fn authenticUntil(g: *Graph, id: CellId, until_ns: i64) void {
        g.cell(id).blob.?.shorten(until_ns);
    }

    pub fn fresh(g: *Graph, id: CellId) bool {
        const c = g.cell(id);
        return c.settled() and c.expires() > g.now();
    }

    pub fn instant(g: *const Graph) i64 {
        return @max(g.now(), g.as_of);
    }

    pub fn indexed(g: *const Graph, key: Key) ?CellId {
        return g.asking(.{ .key = key, .as_of = g.as_of });
    }

    fn asking(g: *const Graph, asked: Asked) ?CellId {
        return g.index.getKeyAdapted(asked, Indexed{ .g = g });
    }

    const Indexed = struct {
        g: *const Graph,
        pub fn hash(_: Indexed, a: Asked) u32 {
            return a.hash();
        }
        pub fn eql(x: Indexed, a: Asked, id: CellId, _: usize) bool {
            const c = x.g.cells.items[id].cell.?;
            return a.as_of == c.as_of and a.key.eql(c.key);
        }
    };

    const Own = struct {
        id: CellId,
        pub fn hash(_: Own, a: Asked) u32 {
            return a.hash();
        }
        pub fn eql(o: Own, _: Asked, id: CellId, _: usize) bool {
            return id == o.id;
        }
    };

    fn lookup(g: *Graph, key: Key, name: dns.Name, live: ?CellId, found: ?Served) !?CellId {
        if (found) |s| return switch (s) {
            .stored => |e| g.liveVersion(live, e) orelse try g.materialise(key, name, e),
            .live => |id| id,
        };
        const id = live orelse return null;
        return if (g.cell(id).settled()) null else id;
    }

    const Served = union(enum) { stored: *store.Blob, live: CellId };

    fn served(g: *Graph, key: Key, live: ?CellId) ?Served {
        if (g.stored(key)) |e| return .{ .stored = e };
        return .{ .live = g.liveServed(live) orelse return null };
    }

    fn liveServed(g: *Graph, live: ?CellId) ?CellId {
        const id = live orelse return null;
        return if (g.fresh(id)) id else null;
    }

    fn liveVersion(g: *Graph, live: ?CellId, b: *store.Blob) ?CellId {
        const id = live orelse return null;
        return if (g.cell(id).blob == b) id else null;
    }

    fn stored(g: *Graph, key: Key) ?*store.Blob {
        const e = g.store.get(key, g.now()) orelse return null;
        return if (e.expires_ns > g.instant()) e else null;
    }

    pub fn proven(g: *Graph, key: Key) ?*store.Blob {
        std.debug.assert(key.kind == .rrset);
        const e = g.stored(key) orelse return null;
        if (g.cfg.trust_anchors != null and e.verdict.standing(g.instant()) == null) return null;
        return e;
    }

    pub fn holds(g: *Graph, key: Key) bool {
        return g.held(key) != null;
    }

    pub fn held(g: *Graph, key: Key) ?*store.Blob {
        return switch (g.served(key, g.indexed(key)) orelse return null) {
            .stored => |e| e,
            .live => |id| if (g.cell(id).settlement == .fact) g.cell(id).blob.? else null,
        };
    }

    fn factOf(g: *Graph, live: ?CellId, e: *store.Blob) !Fact {
        if (g.liveVersion(live, e)) |id| if (g.liveFact(id)) |f| return .{ .value = f.value, .expires_ns = e.expires_ns };
        return .{ .value = try store.Store.parse(g.scratch.allocator(), e), .expires_ns = e.expires_ns };
    }

    fn liveFact(g: *Graph, id: CellId) ?Fact {
        const c = g.cell(id);
        return if (c.settlement == .fact) .{ .value = c.settlement.fact.*, .expires_ns = c.expires() } else null;
    }

    fn materialise(g: *Graph, key: Key, name: dns.Name, e: *store.Blob) !CellId {
        const id = try g.newCell(key, name, g.as_of);
        errdefer g.free(id);
        try g.attach(g.cell(id), e.ref());
        return id;
    }

    pub const Fact = struct { value: Value, expires_ns: i64 };

    const Recalled = struct { blob: *store.Blob, rrset: store.Rrset, standing: ?model.Chain };

    fn readHop(g: *Graph, arena: Allocator, name: dns.Name, qtype: dns.RType) !?*store.Blob {
        const r = try denial.read(g, arena, name, qtype) orelse return null;
        if (builtin.is_test) g.reads += 1;
        const key: Key = .of(.rrset, name, qtype);
        const blob = try g.store.build(key, .{ .rrset = r.reply }, r.expires_ns);
        r.stamp(blob, g.now());
        if (g.forgets(.keep, key) catch false) return blob;
        g.store.put(blob.ref()) catch g.store.unref(blob);
        return blob;
    }

    fn lost(g: *Graph, hops: []const Recalled) ?[]const Recalled {
        g.letGo(hops);
        return null;
    }

    pub fn letGo(g: *Graph, hops: []const Recalled) void {
        for (hops) |h| g.store.unref(h.blob);
    }

    /// The caller refs what it keeps, then lets the hops go.
    pub fn recall(g: *Graph, arena: Allocator, name: dns.Name, qtype: dns.RType, age: Age) !?[]const Recalled {
        var hops: std.ArrayList(Recalled) = .empty;
        var links: walk.Links = .{};
        var next = name;
        var kind: ?Kind = null;
        errdefer g.letGo(hops.items);
        while (true) {
            kind = g.hopKind(kind, next, qtype) orelse return g.lost(hops.items);
            try hops.ensureUnusedCapacity(arena, 1);
            const kept = if (g.storedHop(kind.?, next, qtype, age)) |b| b.ref() else null;
            const drawn = if (kept == null and age == .fresh and g.awaitsVerdict(kind.?)) try g.readHop(arena, next, qtype) else null;
            const e = kept orelse drawn orelse return g.lost(hops.items);
            // Listed before any return, so every way out lets it go.
            hops.appendAssumeCapacity(.{ .blob = e, .rrset = .of(e), .standing = null });
            const hop = &hops.items[hops.items.len - 1];
            if (g.awaitsVerdict(kind.?)) {
                hop.standing = e.verdict.standing(g.now());
                if (if (age == .fresh) hop.standing == null else !e.verdict.judged()) return g.lost(hops.items);
            }
            const r = hop.rrset;
            const target: dns.Name = if (r.kind == .alias) .of(r.target) else .root;
            var it = r.section(0).iterator();
            while (it.next()) |rr| if (rr.rtype == .cname) {
                if (links.pass(rr.name) != null) return g.lost(hops.items);
            };
            switch (links.end(r.kind, target, qtype)) {
                .done => return hops.items,
                .next => |nx| next = nx,
                .broken => return g.lost(hops.items),
            }
        }
    }

    const Age = enum { fresh, any };

    pub inline fn storedHop(g: *Graph, kind: Kind, name: dns.Name, qtype: dns.RType, age: Age) ?*store.Blob {
        const own = @call(.always_inline, Key.of, .{ kind, name, qtype });
        if (g.entry(own, age)) |e| return e;
        if (!walk.cnameAnswers(qtype)) return null;
        const e = g.entry(own.at(kind, .cname), age) orelse return null;
        return if (store.Rrset.of(e).kind == .alias) e else null;
    }

    pub fn hopKind(g: *const Graph, from: ?Kind, name: dns.Name, qtype: dns.RType) ?Kind {
        const kind: Kind = if (stub.of(g.cfg.stub_zones, name, qtype) != null) .stub else .rrset;
        return if (from == .rrset and kind == .stub) null else kind;
    }

    inline fn entry(g: *Graph, key: Key, age: Age) ?*store.Blob {
        return if (age == .fresh) g.store.get(key, g.now()) else g.store.any(key);
    }

    /// Pins nothing and reads the store as of now: good for a speedup's guess,
    /// never as the cause of a fact. The bytes are the store's: read them
    /// before the store next changes.
    pub fn peek(g: *Graph, key: Key) !?Fact {
        const live = g.indexed(key);
        if (g.store.get(key, g.now())) |e| return try g.factOf(live, e);
        const id = live orelse return null;
        return if (g.fresh(id)) g.liveFact(id) else null;
    }

    /// Null on a cycle, or on new work for an orphan. New work that failed
    /// recently settles as that failure, its rule never run.
    pub fn demand(g: *Graph, by: CellId, key: Key, name: dns.Name) !?CellId {
        const live = g.indexed(key);
        return g.demandFound(by, key, name, live, g.served(key, live));
    }

    pub fn demandHop(g: *Graph, by: CellId, own: Key, name: dns.Name) !?CellId {
        const live = g.indexed(own);
        const found = g.served(own, live);
        const holds_own = if (found) |s| s == .stored or g.cell(s.live).settlement == .fact else false;
        if (!holds_own and walk.cnameAnswers(own.rtype)) {
            const alias = own.at(own.kind, .cname);
            const alias_live = g.indexed(alias);
            if (g.served(alias, alias_live)) |s| if (switch (s) {
                .stored => |e| store.Rrset.of(e).kind == .alias,
                .live => |id| g.cell(id).reply() == .fact and g.cell(id).reply().fact.kind == .alias,
            }) return g.demandFound(by, alias, name, alias_live, s);
        }
        return g.demandFound(by, own, name, live, found);
    }

    fn demandFound(g: *Graph, by: CellId, key: Key, name: dns.Name, live: ?CellId, found: ?Served) !?CellId {
        if (try g.lookup(key, name, live, found)) |id| return g.join(by, id);
        if (g.cell(by).orphan) return null;
        const id = try g.newInput(key, name, by);
        if (try g.refused(key)) |why| g.fail(id, why) else g.enqueue(id);
        return id;
    }

    pub fn join(g: *Graph, by: CellId, id: CellId) !?CellId {
        errdefer g.release(id);
        if (!g.fresh(id) and try g.reaches(by, id)) return null;
        try g.pin(id, by);
        return id;
    }

    fn payerOf(g: *Graph, id: CellId) !?*Budget {
        g.checks += 1;
        var first: ?*Budget = null;
        var roomy: std.ArrayList(*Budget) = .empty;
        const ch = g.chaosAt(.payer);
        var stack: std.ArrayList(CellId) = .empty;
        try stack.append(g.scratch.allocator(), id);
        while (stack.pop()) |i| {
            const c = g.cell(i);
            if (c.seen == g.checks or c.orphan) continue;
            c.seen = g.checks;
            if (budgetOf(c)) |b| {
                if (!g.spent(b)) {
                    if (ch == null) return b;
                    try roomy.append(g.scratch.allocator(), b);
                }
                first = first orelse b;
                continue;
            }
            // Last first, so the stack pops them in pin order.
            var n = c.waiters.last;
            while (n) |w| : (n = w.prev) try stack.append(g.scratch.allocator(), Pin.ofWaiter(w).by);
        }
        if (roomy.items.len > 0) return roomy.items[@intCast(try g.decide(.payer, g.cell(id).key, roomy.items.len))];
        return first;
    }

    fn budgetOf(c: *const Cell) ?*Budget {
        return switch (c.scratch) {
            .answer => |a| a.budget,
            .ahead => |k| k.budget,
            .none, .cut, .rrset, .stub, .ds, .secure, .exchange => null,
        };
    }

    fn unref(g: *Graph, b: *Budget) void {
        b.refs -= 1;
        if (b.refs > 0) return;
        g.work.destroy(b);
        g.budgets -= 1;
    }

    pub fn limit(g: *const Graph, b: *const Budget) ?Failure {
        if (g.now() >= b.deadline_ns) return .of(.deadline_passed);
        if (b.queries >= g.cfg.max_queries) return .of(.queries_spent);
        if (b.starved) return .of(.memory);
        return null;
    }

    pub fn spent(g: *const Graph, b: *const Budget) bool {
        return g.limit(b) != null or b.validation.exhausted();
    }

    /// NS-address sub-resolutions between `id` and its nearest question, along
    /// the shortest demand chain; 0 for an orphan.
    pub fn level(g: *Graph, id: CellId) Allocator.Error!u8 {
        g.checks += 1;
        const gpa = g.scratch.allocator();
        var here: std.ArrayList(CellId) = .empty;
        var next: std.ArrayList(CellId) = .empty;
        try here.append(gpa, id);
        var d: u8 = 0;
        while (true) : (d +|= 1) {
            while (here.pop()) |i| {
                const c = g.cell(i);
                if (c.seen == g.checks or c.orphan) continue;
                c.seen = g.checks;
                if (budgetOf(c) != null) return d;
                var it = c.waiterIds();
                while (it.next()) |w| {
                    const list = if (c.key.kind == .rrset and g.cell(w).key.kind == .addr) &next else &here;
                    try list.append(gpa, w);
                }
            }
            if (next.items.len == 0) return 0;
            std.mem.swap(std.ArrayList(CellId), &here, &next);
        }
    }

    fn reaches(g: *Graph, from: CellId, target: CellId) !bool {
        g.checks += 1;
        var stack: std.ArrayList(CellId) = .empty;
        try stack.append(g.scratch.allocator(), from);
        while (stack.pop()) |id| {
            if (id == target) return true;
            const c = g.cell(id);
            if (c.seen == g.checks) continue;
            c.seen = g.checks;
            var it = c.waiterIds();
            while (it.next()) |w| try stack.append(g.scratch.allocator(), w);
        }
        return false;
    }

    pub fn publish(g: *Graph, key: Key, name: dns.Name, by: CellId, value: Value, expires_ns: i64) !void {
        if (g.indexed(key)) |id| if (id != by and !g.cell(id).settled()) return g.settle(id, value, expires_ns);
        if (!g.awaitsVerdict(key.kind)) {
            _ = try g.fact(key, value, expires_ns);
            return;
        }
        // A served version stands: bytes nobody judged displace none.
        if (expires_ns <= g.now() or g.holds(key)) return;
        const root = try g.ahead(key, name) orelse return;
        const s = g.cell(root).scratch.ahead;
        if (s.rrset != .none) return;
        const id = try g.newInput(key, name, root);
        // Unsettled, it must still run, or whoever joined it waits for good.
        errdefer g.enqueue(id);
        try g.settle(id, value, expires_ns);
        s.rrset = .wrap(id);
    }

    pub fn fact(g: *Graph, key: Key, value: Value, expires_ns: i64) !?*store.Blob {
        if (expires_ns <= g.now()) return null;
        const blob = try g.store.build(key, value, expires_ns);
        g.store.put(blob) catch |err| {
            g.store.unref(blob);
            return switch (err) {
                error.Refused => null,
                error.OutOfMemory => |e| e,
            };
        };
        // A put may evict what it lands as it lands.
        const e = g.store.any(key) orelse return null;
        return if (e == blob) blob else null;
    }

    /// Held for the run: what it publishes may settle and free its own readers
    /// while the rule still has the cell in hand.
    fn run(g: *Graph, id: CellId) void {
        const c = g.cell(id);
        if (c.settled()) return;
        c.holds += 1;
        defer {
            c.holds -= 1;
            g.release(id);
        }
        g.scratch.reset();
        g.unpaid = .{ .deadline_ns = 0, .validation = .{ .max_sig_verify = 0, .max_nsec3_blocks = 0 } };
        defer g.payer = &g.unpaid;
        g.as_of = c.as_of;
        defer g.as_of = 0;
        g.rule(id) catch |err| switch (err) {
            error.OutOfMemory => {
                g.payer.starved = true;
                if (!g.cell(id).settled()) g.fail(id, .of(.memory));
            },
        };
    }

    fn rule(g: *Graph, id: CellId) Error!void {
        g.payer = &g.unpaid;
        g.payer = try g.payerOf(id) orelse &g.unpaid;
        if (builtin.is_test) {
            g.runs += 1;
            g.schedule = std.hash.Wyhash.hash(g.schedule, mem.asBytes(&g.cell(id).key.hash()));
        }
        switch (g.cell(id).key.kind) {
            .cut => try g.take(.cut, id, try walk.runCut(g, id)),
            .rrset => try g.take(.rrset, id, try walk.runRrset(g, id)),
            .stub => try g.take(.stub, id, try stub.run(g, id)),
            .addr => try g.take(.addr, id, try walk.runAddr(g, id)),
            inline .answer, .refresh => |k| try g.take(k, id, try walk.runAnswer(k, g, id)),
            .ds => try g.take(.ds, id, try trust.runDs(g, id)),
            .dnskey => try g.take(.dnskey, id, try trust.runDnskey(g, id)),
            .secure => try g.take(.secure, id, try trust.runSecure(g, id)),
            .ahead => try g.take(.ahead, id, try trust.runAhead(g, id)),
            .exchange => {},
            .span => unreachable,
        }
    }

    fn take(g: *Graph, comptime k: Kind, id: CellId, step: Step(k)) !void {
        switch (step) {
            .pending => {},
            .fact => |f| try g.settle(id, @unionInit(Value, @tagName(k), f.value), f.expires_ns),
            .adopted => |blob| try g.settleAs(id, blob),
            .failure => |why| g.fail(id, why),
            .remembered => |why| g.failRemembered(id, why),
        }
    }

    fn observe(g: *Graph, server: na.Address, rtt_ns: i64) void {
        g.rtt.write(.fromAddress(server), g.nowMs()).observe(@divTrunc(rtt_ns, std.time.ns_per_us), g.nowMs());
    }

    fn observeTimeout(g: *Graph, server: na.Address) void {
        g.rtt.write(.fromAddress(server), g.nowMs()).observeTimeout(g.nowMs());
    }

    fn nowMs(g: *const Graph) i64 {
        return @divTrunc(g.now(), std.time.ns_per_ms);
    }

    pub fn track(g: *Graph, server: na.AddressKey) ns_rtt.Track {
        return g.estimate(server).track;
    }

    const Estimate = struct { track: ns_rtt.Track, est: ?*const ns_rtt.RttState };

    pub fn estimate(g: *Graph, server: na.AddressKey) Estimate {
        if (g.chaosAt(.dead)) |ch| {
            const event = ch.named(.dead, std.hash.Wyhash.hash(0, &server.addr) ^ server.port);
            if ((ch.choose(.dead, event, 4, .{ .server = server }) catch 0) == 1) return .{ .track = .dead, .est = null };
        }
        const s = g.rtt.get(server) orelse return .{ .track = ns_rtt.RttState.unknown.track(g.nowMs()), .est = null };
        return .{ .track = s.track(g.nowMs()), .est = s };
    }

    pub fn isDead(g: *Graph, server: na.AddressKey) bool {
        return g.track(server) == .dead;
    }

    pub fn wait(g: *Graph, est: *const ns_rtt.RttState, rounds: u32, bits: u64) u64 {
        if (g.chaosAt(.pick) != null) return 0;
        const hold_ms = if (est.loss == 0) 0 else g.holdMs(est.*, rounds);
        return est.wait(g.nowMs(), rounds, hold_ms, ns_rtt.normal(bits));
    }

    pub fn noise(g: *Graph, out: []u64) void {
        if (g.chaosAt(.pick) != null) return @memset(out, 0);
        g.edge.rng.bytes(mem.sliceAsBytes(out));
    }

    pub fn holdMs(g: *const Graph, est: ns_rtt.RttState, rounds: u32) u32 {
        if (g.cfg.stagger_ms == 0) return est.timeout(false, rounds);
        return (est.hedgeStagger() orelse g.cfg.stagger_ms) * rounds;
    }

    pub const Sent = struct { id: CellId, est: ns_rtt.RttState, rounds: u32, exposure: Exposure };

    /// One question as it goes to a server.
    pub const Query = struct { name: dns.Name, qtype: dns.RType, need: Need, case: Case };

    pub fn exchange(g: *Graph, by: CellId, server: na.AddressKey, q: Query, uncapped: bool) !?Sent {
        const qname = q.name;
        const qtype = q.qtype;
        const transport = q.need;
        const case = q.case;
        std.debug.assert(case == .random or transport == .stream);
        // The run's payer may spend itself mid-run while another waiter still has
        // room: the shared work goes on at that one's cost.
        if (g.limit(g.payer) != null) g.payer = try g.payerOf(by) orelse g.payer;
        const budget = g.payer;
        const stop: ?[]const u8 = if (g.cell(by).orphan) "orphan" else if (g.limit(budget)) |why| why.text() else null;
        if (stop) |why| {
            if (g.cfg.trace) log.debug("{f} {f} refused: {s}", .{ qname, dns.tag(qtype), why });
            return null;
        }
        const id = try g.newInput(.init(.exchange, "", .a), qname, by);
        const rng = g.edge.rng;
        const qid = rng.int(u16);
        const arena = g.cell(id).arena.allocator();
        const offer = cookie.offer(g.cookies, server, g.nowMs(), rng);
        const query = try dns.buildQuery(arena, qid, qname, qtype, g.cfg.trust_anchors != null, if (case == .random) rng else null, offer.option());
        const sc = try arena.create(ExchangeScratch);
        const outcome = try arena.create(Value);
        const est = g.rtt.get(server);
        const state = if (est) |s| s.* else ns_rtt.RttState.unknown;
        const patience: i64 = 1 + @as(i64, @intCast(try g.decide(.rto, g.cell(by).key, 4)));
        const addr = server.toAddress();
        const rounds = g.edge.quote(server, transport).rounds;
        // Silent past the capped wait is silent, however long this send waits.
        const owed_at = g.now() + patience * state.timeout(false, rounds) * std.time.ns_per_ms;
        const timeout_at = g.now() + patience * state.timeout(uncapped, rounds) * std.time.ns_per_ms;
        const deadline_ns = @min(budget.deadline_ns, timeout_at);
        const cut_short = budget.deadline_ns <= owed_at;
        sc.* = .{ .id = qid, .sent = query.spelled, .qtype = qtype, .server = addr, .need = transport, .case = case, .cookie = offer.sent, .sent_ns = g.now(), .cut_short = cut_short, .outcome = outcome };
        g.cell(id).scratch = .{ .exchange = sc };
        const left = try g.edge.send(.{
            .id = id,
            .server = addr,
            .need = transport,
            .wire = query.wire,
            .deadline_ns = deadline_ns,
            .cut_short = cut_short,
            .from = offer.from,
        });
        sc.left = left.from;
        // Counted only once sent, so a refusal above leaves nothing in flight.
        budget.queries += 1;
        g.cell(id).holds += 1;
        g.flights += 1;
        if (est) |s| s.sent(@divTrunc(deadline_ns, std.time.ns_per_ms) + 1);
        if (transport == .datagram) g.stats.resolver.exchanges.datagram += 1 else g.stats.resolver.exchanges.stream += 1;
        return .{ .id = id, .est = state, .rounds = rounds, .exposure = left.exposure };
    }
};

pub const Quiet = struct {
    now: i64 = std.time.ns_per_s,
    wall: i64 = 0,
    prng: std.Random.DefaultPrng = .init(0),

    pub fn graph(q: *Quiet, cfg: Config) !Graph {
        return q.graphOn(std.testing.allocator, std.testing.allocator, cfg);
    }

    fn graphOn(q: *Quiet, gpa: Allocator, work: Allocator, cfg: Config) !Graph {
        return .init(gpa, work, cfg, .{ .ctx = q, .now_ns = &q.now, .wall_sec = &q.wall, .rng = q.prng.random(), .sendFn = send, .wakeFn = wake });
    }

    fn send(_: *anyopaque, _: Exchange) Error!Left {
        return .{ .exposure = .none };
    }
    fn wake(_: *anyopaque, _: CellId, _: u32, _: i64) Error!void {}
};

test "a cell replacing an expired one keeps the index entry when the old one goes" {
    const testing = std.testing;
    var q: Quiet = .{};
    var g = try q.graph(.{ .root_hints = &.{} });
    defer g.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const name = try dns.parseDottedName(arena.allocator(), "example.");
    const first = try g.demandRoot(name, .a, .new);
    try g.settle(first, .{ .answer = .{ .hops = &.{} } }, q.now);
    const second = try g.demandRoot(name, .a, .new);
    try testing.expect(first != second);
    g.unhold(first);
    try testing.expect(g.alive(first) == null);
    try testing.expectEqual(second, g.indexed(Key.of(.answer, name, .a)).?);
    g.unhold(second);
}

test "a slot freed while queued takes no tenant until it leaves the queue" {
    const testing = std.testing;
    var q: Quiet = .{};
    var g = try q.graph(.{ .root_hints = &.{} });
    defer g.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const name = try dns.parseDottedName(arena.allocator(), "example.");
    const gone = try g.demandRoot(name, .a, .new);
    g.unhold(gone);
    try testing.expect(g.alive(gone) == null);
    try g.refresh(Key.of(.answer, name, .a), name, q.now + 60 * std.time.ns_per_s);
    try testing.expect(g.alive(gone) == null);
    const tenant = g.cell(@intCast(g.cells.items.len - 1));
    try testing.expectEqual(.refresh, tenant.key.kind);
    g.drain();
    try testing.expect(!tenant.settled());
    try testing.expectEqual(gone, try g.newCell(.init(.exchange, "", .a), name, 0));
}

test "a published cell that cannot settle is queued, never left waiting on nothing" {
    const testing = std.testing;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const zone = try dns.parseDottedName(arena.allocator(), "example.");
    const key: Key = .of(.rrset, zone, .ds);
    var refused: usize = 0;
    var nth: usize = 0;
    while (true) : (nth += 1) {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        var q: Quiet = .{};
        var g = try q.graphOn(failing.allocator(), failing.allocator(), .{ .root_hints = &.{}, .trust_anchors = &.{} });
        defer g.deinit();
        const root = try g.demandRoot(zone, .a, .new);
        g.payer = g.cell(root).scratch.answer.budget;
        failing.fail_index = failing.alloc_index + nth;
        const published = g.publish(key, zone, root, .{ .rrset = .{ .kind = .nodata, .target = zone, .zone = zone, .stored_ns = q.now } }, q.now + std.time.ns_per_s);
        failing.fail_index = std.math.maxInt(usize);
        published catch {
            refused += 1;
            if (g.indexed(key)) |id| if (!g.cell(id).settled()) try testing.expect(g.cells.items[id].next != .none);
            continue;
        };
        break;
    }
    try testing.expect(refused > 0);
}

test "an exchange holds a reply as it arrived, whatever its names expand to" {
    const testing = std.testing;
    var counted: testing.FailingAllocator = .init(testing.allocator, .{});
    var q: Quiet = .{};
    var g = try q.graphOn(testing.allocator, counted.allocator(), .{ .root_hints = &.{} });
    defer g.deinit();
    var long: [253]u8 = @splat('z');
    for (0..4) |i| long[i * 63] = 62;
    long[252] = 0;
    const name: dns.Name = .of(&long);
    const root = try g.demandRoot(name, .a, .new);
    g.payer = g.cell(root).scratch.answer.budget;
    const asker = try g.newInput(Key.of(.rrset, name, .a), name, root);
    const sent = (try g.exchange(asker, .fromAddress(na.initIp4(.{ 127, 0, 0, 1 }, 53)), .{ .name = name, .qtype = .a, .need = .stream, .case = .random }, true)).?;
    const sc = g.cell(sent.id).scratch.exchange;

    var wire: [dns.max_message_len]u8 = @splat(0);
    mem.writeInt(u16, wire[0..2], sc.id, .big);
    mem.writeInt(u16, wire[2..4], 0x8400, .big);
    mem.writeInt(u16, wire[4..6], 1, .big);
    @memcpy(wire[12..][0..sc.sent.len], sc.sent);
    var at: usize = 12 + sc.sent.len;
    wire[at..][0..4].* = .{ 0, 1, 0, 1 };
    at += 4;
    var records: u16 = 0;
    // Each owner and each NS target is one label and a pointer to the question.
    const record = [_]u8{ 1, 'o', 0xc0, 12, 0, 2, 0, 1, 0, 0, 0, 60, 0, 4, 1, 't', 0xc0, 12 };
    while (at + record.len <= wire.len) : (records += 1) {
        @memcpy(wire[at..][0..record.len], &record);
        at += record.len;
    }
    mem.writeInt(u16, wire[6..8], records, .big);

    const before = counted.allocated_bytes - counted.freed_bytes;
    const outcome = try g.outcomeOf(g.cell(sent.id), .{ .reply = .{ .bytes = wire[0..at], .stream = true } });
    try testing.expectEqual(at, outcome.reply.wire.len);
    try testing.expect(counted.allocated_bytes - counted.freed_bytes - before < 2 * at);
}

test "a joiner starts nothing, and past the work ceiling joins only what is settled" {
    const testing = std.testing;
    var q: Quiet = .{};
    var owed: Share = .{ .limit = 8 };
    var g = try q.graph(.{ .root_hints = &.{}, .owed = &owed });
    defer g.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const name = try dns.parseDottedName(arena.allocator(), "example.");
    try testing.expectError(error.Novel, g.demandRoot(name, .a, .join));
    const first = try g.demandRoot(name, .a, .new);
    owed.held = 7;
    try testing.expectError(error.Full, g.demandRoot(name, .a, .join));
    try testing.expectError(error.Full, g.demandRoot(try dns.parseDottedName(arena.allocator(), "other."), .a, .new));
    try g.settle(first, .{ .answer = .{ .hops = &.{} } }, q.now + std.time.ns_per_s);
    try testing.expectEqual(first, try g.demandRoot(name, .a, .join));
    g.unhold(first);
    g.unhold(first);
}

test "an evicted root cut is re-derived, not walked" {
    const testing = std.testing;
    var q: Quiet = .{};
    var g = try q.graph(.{ .root_hints = &.{} });
    defer g.deinit();
    const root_cut: Key = .zone(.cut, .root);
    g.store.drop(g.store.any(root_cut).?);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const root = try g.demandRoot(try dns.parseDottedName(arena.allocator(), "com."), .a, .new);
    g.drain();
    try testing.expect(g.store.get(root_cut, q.now) != null);
    g.unhold(root);
}

test "a version shortened through one instant's cell ends for every cell holding it" {
    const testing = std.testing;
    var q: Quiet = .{};
    var g = try q.graph(.{ .root_hints = &.{} });
    defer g.deinit();
    const name: dns.Name = .lit("example");
    const key = Key.of(.rrset, name, .a);
    const rrs = [_]dns.ResourceRecord{.fixture(.{ .name = name, .rtype = .a, .rclass = .in, .ttl = 300, .rdata = .{ .a = .{ 192, 0, 2, 1 } } })};
    const now = try g.newCell(key, name, 0);
    g.cell(now).holds += 1;
    defer g.unhold(now);
    try g.settle(now, .{ .rrset = .{ .kind = .answer, .answers = &rrs, .target = name, .zone = .root, .stored_ns = q.now, .ttl = 300 } }, q.now + 300 * std.time.ns_per_s);
    const version = g.cell(now).blob.?;
    const lapse = q.now + 200 * std.time.ns_per_s;
    const refresh = try g.newCell(Key.of(.refresh, name, .a), name, lapse);
    g.cell(refresh).holds += 1;
    defer g.unhold(refresh);
    g.as_of = lapse;
    const later = (try g.demand(refresh, key, name)).?;
    try testing.expectEqual(version, g.cell(later).blob.?);
    g.authenticUntil(later, q.now + 250 * std.time.ns_per_s);
    g.as_of = 0;
    g.store.drop(version);
    try testing.expectEqual(version, g.held(key).?);
    try testing.expectEqual(q.now + 250 * std.time.ns_per_s, g.cell(now).expires());
}

test "a shared cell is paid by a waiting question with room, not its first demander" {
    const testing = std.testing;
    var q: Quiet = .{};
    var g = try q.graph(.{ .root_hints = &.{} });
    defer g.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const host = try dns.parseDottedName(arena.allocator(), "ns.example.");
    const first = try g.demandRoot(try dns.parseDottedName(arena.allocator(), "a.example."), .a, .new);
    const second = try g.demandRoot(host, .a, .new);
    const shared = try g.newCell(Key.of(.rrset, host, .a), host, 0);
    try g.pin(shared, first);
    try g.pin(shared, second);
    g.cell(first).scratch.answer.budget.queries = g.cfg.max_queries;
    try testing.expectEqual(g.cell(second).scratch.answer.budget, (try g.payerOf(shared)).?);
    g.cell(second).scratch.answer.budget.queries = g.cfg.max_queries;
    try testing.expectEqual(g.cell(first).scratch.answer.budget, (try g.payerOf(shared)).?);
    g.payer = g.cell(first).scratch.answer.budget;
    try testing.expectEqual(null, try g.exchange(shared, .fromAddress(na.initIp4(.{ 127, 0, 0, 1 }, 53)), .{ .name = host, .qtype = .a, .need = .datagram, .case = .random }, true));
    g.cell(second).scratch.answer.budget.queries = 0;
    g.payer = g.cell(first).scratch.answer.budget;
    try testing.expect(try g.exchange(shared, .fromAddress(na.initIp4(.{ 127, 0, 0, 1 }, 53)), .{ .name = host, .qtype = .a, .need = .datagram, .case = .random }, true) != null);
    try testing.expectEqual(1, g.cell(second).scratch.answer.budget.queries);
    g.payer = &g.unpaid;
    g.unhold(first);
    g.unhold(second);
}

test "a recalled chain holds an earlier hop a later denial read evicts" {
    const testing = std.testing;
    var q: Quiet = .{};
    var g = try q.graph(.{ .root_hints = &.{}, .trust_anchors = &.{} });
    defer g.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    const zone: dns.Name = .lit("example");
    const www: dns.Name = .lit("www.example");
    const target: dns.Name = .lit("t.example");
    const until = q.now + 3600 * std.time.ns_per_s;

    // With the store empty, the alias is the first the clock hand reaches.
    g.store.drop(g.store.any(.zone(.cut, .root)).?);

    const cname: dns.ResourceRecord = .fixture(.{ .name = www, .rtype = .cname, .rclass = .in, .ttl = 3600, .rdata = .{ .cname = target } });
    const alias = (try g.fact(.of(.rrset, www, .a), .{ .rrset = .{ .kind = .alias, .answers = &.{cname}, .target = target, .zone = zone, .stored_ns = q.now, .ttl = 3600 } }, until)).?;
    alias.verdict.stamp(.{ .status = .secure, .proven_until_ns = until }, until, q.now);

    const soa: dns.ResourceRecord = .fixture(.{ .name = zone, .rtype = .soa, .rclass = .in, .ttl = 3600, .rdata = .{ .soa = .{ .mname = zone, .rname = zone, .serial = 1, .refresh = 1, .retry = 1, .expire = 1, .minimum = 3600 } } });
    const nsec: dns.ResourceRecord = .fixture(.{ .name = zone, .rtype = .nsec, .rclass = .in, .ttl = 3600, .rdata = .{ .nsec = .{ .next_domain_name = zone, .type_bit_maps = &.{ 0x00, 0x01, 0x02 } } } });
    try denial.absorb(&g, zone, q.now, .{ .rrs = &.{ soa, nsec }, .until = &.{ until, until } }, until);

    _ = (try g.fact(.of(.rrset, target, .a), .{ .rrset = .{ .kind = .nodata, .target = target, .zone = zone, .stored_ns = q.now } }, q.now + 1)).?;
    q.now += 1;
    g.store.cap = g.store.held;

    const chain = (try g.recall(arena.allocator(), www, .a, .fresh)).?;
    defer g.letGo(chain);
    try testing.expectEqual(2, chain.len);
    try testing.expectEqual(null, g.store.any(.of(.rrset, www, .a)));
    try testing.expectEqual(1, chain[0].blob.refs);
    var it = chain[0].rrset.section(0).iterator();
    try testing.expect(it.next().?.cname().eql(target));
}

test "narrowing a cell keeps slices borrowed from its earlier blobs alive until it dies" {
    const testing = std.testing;
    var q: Quiet = .{};
    var g = try q.graph(.{ .root_hints = &.{} });
    defer g.deinit();
    const name: dns.Name = .lit("www.example");
    const zone: dns.Name = .lit("example");
    const key = Key.of(.rrset, name, .a);
    const a_rr: dns.ResourceRecord = .fixture(.{ .name = name, .rtype = .a, .rclass = .in, .ttl = 300, .rdata = .{ .a = .{ 192, 0, 2, 1 } } });
    const id = try g.newCell(key, name, 0);
    g.cell(id).holds += 1;
    defer g.unhold(id);
    const first_reply: Reply = .{ .kind = .answer, .answers = &.{a_rr}, .target = name, .zone = zone, .stored_ns = q.now, .ttl = 300 };
    try g.settle(id, .{ .rrset = first_reply }, q.now + 300 * std.time.ns_per_s);
    g.store.drop(g.cell(id).blob.?);
    const held_zone = g.cell(id).read(.rrset).fact.zone;
    const held_owner = g.cell(id).read(.rrset).fact.answers[0].name;
    try g.narrow(id, first_reply);
    const second_zone = g.cell(id).read(.rrset).fact.zone;
    try g.narrow(id, first_reply);
    try testing.expect(held_zone.eql(zone));
    try testing.expect(held_owner.eql(name));
    try testing.expect(second_zone.eql(zone));
}

test "a cell settled from another blob outlives that blob" {
    const testing = std.testing;
    var q: Quiet = .{};
    var g = try q.graph(.{ .root_hints = &.{} });
    defer g.deinit();
    const above: dns.Name = .lit("a.example");
    const below: dns.Name = .lit("b.a.example");
    const zone: dns.Name = .lit("example");
    const src = try g.store.build(Key.of(.rrset, above, .a), .{ .rrset = .{ .kind = .nxdomain, .target = above, .zone = zone, .stored_ns = q.now, .ttl = 300 } }, q.now + 300 * std.time.ns_per_s);
    const id = try g.newCell(Key.of(.rrset, below, .a), below, 0);
    g.cell(id).holds += 1;
    defer g.unhold(id);
    try g.settleAs(id, src.ref());
    g.store.unref(src);
    try testing.expect(g.cell(id).read(.rrset).fact.zone.eql(zone));
    try testing.expect(g.cell(id).read(.rrset).fact.target.eql(above));
}
