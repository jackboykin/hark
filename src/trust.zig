//! The chain of trust as cells: `ds(zone)`, `dnskey(zone)` and
//! `secure(rrset)`. The verdicts are decided here; the verification itself
//! is dnssec.zig's.
const std = @import("std");
const dns = @import("dns.zig");
const dnssec = @import("dnssec.zig");
const proof = @import("proof.zig");
const rrsig = @import("rrsig.zig");
const graph = @import("graph.zig");
const model = @import("model.zig");
const denial = @import("denial.zig");
const walk = @import("walk.zig");

const Graph = graph.Graph;
const CellId = model.CellId;
const OptionalCellId = model.OptionalCellId;
const Failure = model.Failure;
const RR = dns.ResourceRecord;

const Proof = model.Proof;
const Kind = model.Kind;
const Step = graph.Step;
const Chain = model.Chain;

pub const DsScratch = struct {
    parent: OptionalCellId = .none,
    keys: OptionalCellId = .none,
    rrset: OptionalCellId = .none,
    signer: OptionalCellId = .none,
    fault: ?Fault = null,
    probe: Probe = .{},
};
pub const DnskeyScratch = struct { ds: OptionalCellId = .none, rrset: OptionalCellId = .none };
pub const AheadScratch = struct {
    budget: *graph.Budget = undefined,
    rrset: OptionalCellId = .none,
    judge: OptionalCellId = .none,
};
pub const SecureScratch = struct {
    target: CellId = 0,
    target_gen: u32 = 0,
    zone_ds: OptionalCellId = .none,
    key: OptionalCellId = .none,
    fetched: bool = false,
    status: Proof = .secure,
    next: u8 = 0,
    expires: i64 = std.math.maxInt(i64),
    proven: i64 = std.math.maxInt(i64),
    /// The claim at `next` must be signed by a zone shallower than this: the
    /// deeper signers it named are proven no zone.
    below: u8 = no_bound,
    /// Per proof claim, the depth of the zone its set verified under.
    proved: [max_proof_claims]u8 = @splat(unproved),
    proved_until: [max_proof_claims]i64 = @splat(std.math.maxInt(i64)),
    fault: ?Fault = null,
    probe: Probe = .{},
};

const no_bound = std.math.maxInt(u8);
const unproved = std.math.maxInt(u8);

const Fault = union(enum) {
    bogus,
    input: CellId,
    unreachable_authority,
    no_cut,

    fn failure(f: Fault, g: *Graph) ?Failure {
        return switch (f) {
            .bogus => null,
            .input => |i| g.cell(i).failure().?,
            .unreachable_authority => .unreachable_authority,
            .no_cut => no_cut,
        };
    }
};

const bogus: Failure = .of(.bogus);
const no_cut: Failure = .of(.no_insecure_cut);

fn spent(comptime k: Kind, g: *Graph, err: (proof.Stop || graph.Error)) graph.Error!Step(k) {
    return switch (err) {
        error.OutOfMemory => |e| e,
        error.ValidationBudgetExhausted => .fail(g.payer.validationStop().?),
    };
}

/// Bogus bytes leave the store now: their TTL was the forger's to set (RFC
/// 4035 §4.7).
fn failBogus(comptime k: Kind, g: *Graph, rid: CellId) Step(k) {
    if (g.limit(g.payer) == null) {
        const b = g.cell(rid).blob.?;
        b.shorten(g.now());
        g.store.drop(b);
    }
    return .fail(bogus);
}

/// A bogus DS or keyset is remembered (RFC 9520 §3.4): judging it again per
/// question is KeyTrap's lever.
fn failChain(comptime k: Kind, g: *Graph, id: CellId, rid: CellId) !Step(k) {
    if (g.limit(g.payer) == null) try g.remember(g.cell(id).key, bogus);
    return failBogus(k, g, rid);
}

fn Judged(comptime k: Kind) type {
    return union(enum) { step: Step(k), fault: Fault };
}

fn capExpiry(g: *Graph, cap: rrsig.Cap, stored_ns: i64) i64 {
    const ns = std.time.ns_per_s;
    return @min(stored_ns + @as(i64, cap.original_ttl) * ns, g.now() + @as(i64, cap.window_s) * ns);
}

pub fn runDs(g: *Graph, id: CellId) !Step(.ds) {
    const zone = g.cell(id).name;
    const s = g.cell(id).scratch.ds;
    const anchors = g.cfg.trust_anchors orelse return .settle(.{ .status = .insecure }, std.math.maxInt(i64));
    const parent_name = zone.parent() orelse {
        const rrs = try g.scratch.allocator().alloc(RR, anchors.len);
        for (rrs, anchors) |*rr, ds| rr.* = try .init(g.scratch.allocator(), .{ .name = zone, .rtype = .ds, .rclass = .in, .ttl = 0, .rdata = .{ .ds = ds } });
        return .settle(.{ .status = .secure, .records = rrs }, std.math.maxInt(i64));
    };
    const parent_zone = switch (try walk.start(g, id, zone, parent_name, &s.parent)) {
        .pending => return .pending,
        .none => return .fail(.unreachable_authority),
        .failed => |why| return .fail(why),
        .cut => |cid| g.cell(cid).read(.cut).fact.zone,
    };
    if (s.keys == .none) s.keys = .wrap(try g.demand(id, model.Key.of(.dnskey, parent_zone, .a), parent_zone) orelse
        return .fail(.unreachable_authority));
    const parent_keys = g.cell(s.keys.unwrap().?);
    switch (switch (parent_keys.read(.dnskey)) {
        .pending => return .pending,
        .failed => |why| return .fail(why),
        .fact => |keys| keys.status,
    }) {
        // `absent`: the walked parent is no zone, so a zone above it signs
        // this DS. `judgeDs` finds which.
        .secure, .absent => {},
        .insecure => return .settle(.{ .status = .insecure }, parent_keys.expires()),
    }
    if (s.rrset == .none) s.rrset = .wrap(try g.demand(id, model.Key.of(.rrset, zone, .ds), zone) orelse
        return .fail(.unreachable_authority));
    const rs = g.cell(s.rrset.unwrap().?);
    if (!rs.settled()) return .pending;
    if (s.fault == null) switch (judgeDs(g, id, s, zone, rs) catch |err| return spent(.ds, g, err)) {
        .step => |step| return step,
        .fault => |f| s.fault = f,
    };
    return switch (try s.probe.run(g, id, parent_zone, parent_name)) {
        .pending => .pending,
        .stopped => |why| .fail(why),
        .insecure => |until| {
            g.keep(s.rrset.unwrap().?);
            return .settle(.{ .status = .insecure }, until);
        },
        // Remembered: otherwise every probe below judges this zone again,
        // doubling per label.
        .none => if (s.fault.?.failure(g)) |why| .failRemembered(why) else failChain(.ds, g, id, s.rrset.unwrap().?),
    };
}

fn judgeDs(g: *Graph, id: CellId, s: *DsScratch, zone: dns.Name, rs: *const graph.Cell) !Judged(.ds) {
    const r = switch (rs.read(.rrset)) {
        .pending => unreachable,
        .failed => return .{ .fault = .{ .input = s.rrset.unwrap().? } },
        .fact => |r| r,
    };
    const keys = while (true) {
        var below: usize = no_bound;
        if (s.signer.unwrap()) |kid| {
            const keys = g.cell(kid);
            const status = switch (keys.read(.dnskey)) {
                .pending => return .{ .step = .pending },
                .failed => return .{ .fault = .{ .input = kid } },
                .fact => |k| k.status,
            };
            // A signer proven no zone holds nothing: retry with the next one up.
            if (r.kind != .answer or status != .absent) break keys;
            below = keys.name.depth();
        }
        const signer = switch (r.kind) {
            .answer => dnssec.signerBelow(r.answers, zone, .ds, below),
            .nodata, .nxdomain => proof.denialZone(r.authorities, zone),
            // A hidden-cut probe may land on a name that is an alias, not a cut.
            .alias => return .{ .fault = .no_cut },
            .yxdomain => null,
        } orelse return .{ .fault = .bogus };
        if (!proof.isProperAncestor(signer, zone)) return .{ .fault = .bogus };
        s.signer = .wrap(try g.demand(id, model.Key.of(.dnskey, signer, .a), signer) orelse
            return .{ .fault = .unreachable_authority });
    };
    const signer = keys.name;
    const budget = &g.payer.validation;
    const now = g.wallNow();
    switch (r.kind) {
        .answer => {
            const sig = (try dnssec.validateRrset(g.scratch.allocator(), r.answers, zone, .ds, false, keys.read(.dnskey).fact.records, .{ .now = now, .budget = budget, .memo = &g.verify_memo }) orelse
                return .{ .fault = .bogus }).sig;
            g.authenticUntil(s.rrset.unwrap().?, capExpiry(g, .of(sig, now), r.stored_ns));
            const status: Proof = if (dnssec.anySupportedDs(r.answers)) .secure else .insecure;
            g.keep(s.rrset.unwrap().?);
            return .{ .step = .settle(.{ .status = status, .records = r.answers }, @min(rs.expires(), keys.expires())) };
        },
        .nodata, .nxdomain => {
            for (r.authorities) |rr| if ((rr.rtype == .nsec or rr.rtype == .nsec3) and !rr.name.isSubdomainOf(signer))
                return .{ .fault = .bogus };
            const verified = try dnssec.verifyAuthorityProofSigs(g.scratch.allocator(), r.authorities, keys.read(.dnskey).fact.records, .{ .now = now, .budget = budget, .memo = &g.verify_memo }) orelse
                return .{ .fault = .bogus };
            const cap_until = capExpiry(g, verified.cap, r.stored_ns);
            g.authenticUntil(s.rrset.unwrap().?, cap_until);
            const until = @min(rs.expires(), keys.expires());
            const proven = try g.scratch.allocator().alloc(i64, verified.rrs.len);
            @memset(proven, cap_until);
            const shown: ?Chain = switch (try proof.classifyDelegation(verified.rrs, zone, signer, budget)) {
                .unsigned => .{ .status = .insecure },
                // A signed denial of the DS that shows no delegation either: no zone.
                .unproven => if (try proof.validateNegativeProof(verified.rrs, zone, .ds, r.kind == .nxdomain, signer, budget) == .secure) .{ .status = .absent, .records = verified.rrs } else null,
                .bogus => null,
            };
            const ds = shown orelse return .{ .step = .fail(no_cut) };
            try denial.absorb(g, signer, r.stored_ns, .{ .rrs = verified.rrs, .until = proven }, keys.expires());
            g.keep(s.rrset.unwrap().?);
            return .{ .step = .settle(ds, until) };
        },
        .alias, .yxdomain => unreachable,
    }
}

pub fn runAhead(g: *Graph, id: CellId) !Step(.ahead) {
    const s = g.cell(id).scratch.ahead;
    const name = g.cell(id).name;
    const done: Step(.ahead) = .settle({}, g.now());
    if (s.judge == .none) s.judge = .wrap(switch (g.cell(id).key.rtype) {
        .dnskey => try g.demand(id, model.Key.of(.dnskey, name, .a), name),
        .ds => try g.demand(id, model.Key.of(.ds, name, .a), name),
        else => try demandSecure(g, id, s.rrset.unwrap() orelse return done),
    } orelse return done);
    return if (g.cell(s.judge.unwrap().?).settled()) done else .pending;
}

pub fn signedDown(g: *Graph, zone: dns.Name) !bool {
    var z = zone;
    while (true) {
        if (try g.peek(model.Key.of(.ds, z, .a))) |f| return f.value.ds.status == .secure;
        if (z.isRoot()) return true;
        const ds = try g.peek(model.Key.of(.rrset, z, .ds)) orelse return false;
        if (ds.value.rrset.kind != .answer or !dnssec.anySupportedDs(ds.value.rrset.answers)) return false;
        const above = ds.value.rrset.zone;
        if (!proof.isProperAncestor(above, z)) return false;
        z = above;
    }
}

pub fn runDnskey(g: *Graph, id: CellId) !Step(.dnskey) {
    const zone = g.cell(id).name;
    const s = g.cell(id).scratch.dnskey;
    if (s.ds == .none) s.ds = .wrap(try g.demand(id, model.Key.of(.ds, zone, .a), zone) orelse
        return .fail(.unreachable_authority));
    // Looks redundant with the demand below, but this one runs before the
    // DS settles: a zone likely to be signed gets its keys fetched alongside.
    if (s.rrset == .none and try signedDown(g, zone))
        s.rrset = .wrap(try g.demand(id, model.Key.of(.rrset, zone, .dnskey), zone));
    const dc = g.cell(s.ds.unwrap().?);
    const ds = switch (dc.read(.ds)) {
        .pending => return .pending,
        .failed => |why| return .fail(why),
        .fact => |ds| ds,
    };
    if (ds.status != .secure) return .settle(.{ .status = ds.status }, dc.expires());
    if (s.rrset == .none) s.rrset = .wrap(try g.demand(id, model.Key.of(.rrset, zone, .dnskey), zone) orelse
        return .fail(.unreachable_authority));
    const rs = g.cell(s.rrset.unwrap().?);
    const r = switch (rs.read(.rrset)) {
        .pending => return .pending,
        .failed => |why| return .fail(why),
        .fact => |r| r,
    };
    if (r.kind != .answer) return failChain(.dnskey, g, id, s.rrset.unwrap().?);
    var ds_data: std.ArrayList(dns.DsData) = .empty;
    for (ds.records) |rr| if (rr.rtype == .ds) try ds_data.append(g.scratch.allocator(), rr.ds());
    const budget = &g.payer.validation;
    const now = g.wallNow();
    const sig = (dnssec.validateDnskeyRrset(g.scratch.allocator(), r.answers, ds_data.items, zone, .{ .now = now, .budget = budget, .memo = &g.verify_memo }) catch |err| return spent(.dnskey, g, err)) orelse
        return failChain(.dnskey, g, id, s.rrset.unwrap().?);
    g.authenticUntil(s.rrset.unwrap().?, capExpiry(g, .of(sig, now), r.stored_ns));
    const keys = try dnssec.usableKeys(g.scratch.allocator(), r.answers, ds_data.items);
    g.keep(s.rrset.unwrap().?);
    return .settle(.{ .status = .secure, .records = keys }, @min(rs.expires(), dc.expires()));
}

pub fn demandSecure(g: *Graph, by: CellId, rid: CellId) !?CellId {
    const t = g.cell(rid);
    std.debug.assert(t.read(.rrset) == .fact);
    const key = model.Key.of(.secure, t.name, t.key.rtype);
    if (g.indexed(key)) |sid| {
        const c = g.cell(sid);
        const same = c.scratch.secure.target == rid and c.scratch.secure.target_gen == g.gen(rid);
        if (same and (!c.settled() or g.fresh(sid))) return g.join(by, sid);
    }
    const sid = try g.newInput(key, t.name, by);
    g.cell(sid).scratch.secure.* = .{ .target = rid, .target_gen = g.gen(rid) };
    if (t.blob) |b| if (b.verdict.standing(g.instant())) |v| {
        try g.settle(sid, .{ .secure = v }, b.verdict.until_ns);
        return sid;
    };
    try g.pin(rid, sid);
    g.enqueue(sid);
    return sid;
}

pub fn runSecure(g: *Graph, id: CellId) !Step(.secure) {
    const s = g.cell(id).scratch.secure;
    const t = g.cell(s.target);
    const zone = t.read(.rrset).fact.zone;
    if (s.zone_ds == .none) s.zone_ds = .wrap(try g.demand(id, model.Key.of(.ds, zone, .a), zone) orelse
        return .fail(.unreachable_authority));
    const zd = g.cell(s.zone_ds.unwrap().?);
    switch (switch (zd.read(.ds)) {
        .pending => return .pending,
        .failed => |why| return .fail(why),
        .fact => |ds| ds.status,
    }) {
        .secure, .absent => {},
        .insecure => return .settle(.{ .status = .insecure }, zd.expires()),
    }
    while (true) {
        if (s.fault == null) switch (judge(g, id, s, t, @min(t.expires(), zd.expires())) catch |err| return spent(.secure, g, err)) {
            .step => |step| return step,
            .fault => |f| s.fault = f,
        };
        const r = t.read(.rrset).fact;
        const c = Claims.at(r, t.key.rtype, s.next);
        // A proof may sit below an insecure cut only where the data it speaks
        // for does: the name denied, if that is the zone's, else its own owner.
        const deepest = if (c.is == .proof and r.target.isSubdomainOf(zone)) proof.deepestApex(r.target, t.key.rtype) else proof.deepestApex(c.owner, c.rtype);
        switch (try s.probe.run(g, id, zone, deepest)) {
            .pending => return .pending,
            .stopped => |why| return .fail(why),
            .insecure => |until| {
                s.expires = @min(s.expires, until);
                s.status = .insecure;
                s.next += 1;
                s.below = no_bound;
                s.fault = null;
                s.probe = .{};
            },
            .none => return if (s.fault.?.failure(g)) |why| .fail(why) else failBogus(.secure, g, s.target),
        }
    }
}

fn judge(g: *Graph, id: CellId, s: *SecureScratch, t: *const graph.Cell, until: i64) !Judged(.secure) {
    const r = t.read(.rrset).fact;
    const qtype = t.key.rtype;
    const zd = g.cell(s.zone_ds.unwrap().?).read(.ds).fact;
    // A name proven no zone belongs to the zone whose denial proved it.
    const within = if (zd.status == .absent) proof.denialZone(zd.records, r.zone).? else r.zone;
    if (!s.fetched) {
        if (flooded(r, qtype)) return .{ .step = failBogus(.secure, g, s.target) };
        s.fetched = true;
        var it: Claims = .{ .r = r, .qtype = qtype };
        while (it.next()) |c| {
            const signer = signerOf(r, c, within, no_bound) orelse continue;
            const key = model.Key.of(.dnskey, signer, .a);
            if (!g.holds(key) and g.indexed(key) == null) try g.fetchKeys(signer);
        }
    }
    const budget = &g.payer.validation;
    const now = g.wallNow();
    var it: Claims = .{ .r = r, .qtype = qtype };
    while (it.next()) |c| {
        if (c.slot < s.next) continue;
        const fault: ?Fault = f: switch (c.is) {
            .synthesised => |x| {
                const target = try dns.substituteSuffix(g.scratch.allocator(), c.owner, x.dname.name, x.dname.dname()) orelse break :f .bogus;
                break :f if (target.eql(x.cname.cname())) null else .bogus;
            },
            .rrset, .proof, .denial => {
                const signer = signerOf(r, c, within, s.below) orelse break :f .bogus;
                if (!keysOf(g, s.key, signer)) s.key = .wrap(try g.demand(id, model.Key.of(.dnskey, signer, .a), signer));
                const kid = s.key.unwrap() orelse break :f .unreachable_authority;
                const kc = g.cell(kid);
                const keys = switch (kc.read(.dnskey)) {
                    .pending => {
                        s.next = c.slot;
                        return .{ .step = .pending };
                    },
                    .failed => break :f .{ .input = kid },
                    .fact => |keys| keys,
                };
                s.expires = @min(s.expires, kc.expires());
                switch (keys.status) {
                    .secure => {},
                    .insecure => {
                        // Insecure keys above a zone whose DS is secure contradict that DS.
                        if (!signer.isSubdomainOf(r.zone)) break :f .bogus;
                        s.status = .insecure;
                        break :f null;
                    },
                    // The signer is proven no zone. A set may be signed by one
                    // above it; a denial naming it is forged.
                    .absent => {
                        if (c.is == .denial) break :f .bogus;
                        s.below = signer.depth();
                        continue :f c.is;
                    },
                }
                if (c.is == .denial) {
                    const own = try verifiedProofs(g, r, qtype, s, signer);
                    switch (try proof.validateNegativeProof(own.rrs, c.owner, c.rtype, r.kind == .nxdomain, signer, budget)) {
                        .secure => try denial.absorb(g, signer, r.stored_ns, own, kc.expires()),
                        .insecure => s.status = .insecure,
                        .bogus, .unchecked => break :f .bogus,
                    }
                    break :f null;
                }
                const records = if (c.is == .proof) r.authorities else r.answers;
                const v = try dnssec.validateRrset(g.scratch.allocator(), records, c.owner, c.rtype, c.is == .proof, keys.records, .{ .now = now, .budget = budget, .memo = &g.verify_memo }) orelse
                    break :f .bogus;
                const verified = v.sig;
                const cap = capExpiry(g, .of(verified, now), r.stored_ns);
                s.expires = @min(s.expires, cap);
                s.proven = @min(s.proven, cap);
                if (c.is == .proof) {
                    s.proved[c.slot] = signer.depth();
                    s.proved_until[c.slot] = cap;
                } else if (verified.labels < rrsig.signedLabels(c.owner)) {
                    const own = try verifiedProofs(g, r, qtype, s, verified.signer_name);
                    switch (try proof.proveNoCloserMatch(own.rrs, c.owner, verified.labels, verified.signer_name, budget)) {
                        .secure => {
                            try denial.absorb(g, verified.signer_name, r.stored_ns, own, kc.expires());
                            try publishSource(g, r, &c, verified, @min(cap, kc.expires()));
                        },
                        .insecure => s.status = .insecure,
                        .bogus, .unchecked => break :f .bogus,
                    }
                }
                if (v.unweighed) try keepWeighed(g, s.target, r, &c, keys.records, now);
                break :f null;
            },
        };
        if (fault) |why| {
            s.next = c.slot;
            return .{ .fault = why };
        }
        s.below = no_bound;
    }
    const chain: Chain = if (s.status == .secure) .{ .status = .secure, .proven_until_ns = s.proven } else .{ .status = .insecure };
    if (s.status == .secure) g.authenticUntil(s.target, s.proven);
    return .{ .step = .settle(chain, @min(until, s.expires)) };
}

fn keysOf(g: *Graph, key: OptionalCellId, signer: dns.Name) bool {
    const kid = key.unwrap() orelse return false;
    return g.cell(kid).name.eql(signer);
}

const max_claims = 2 * model.max_links + 2 + max_proof_claims;
/// `Claims` yields proof claims first, so their slots stay below this and
/// may index `proved`.
const max_proof_claims = proof.max_proof_records + 1;

fn flooded(r: *const model.Reply, qtype: dns.RType) bool {
    if (proof.proofFlood(r.authorities)) return true;
    var it: Claims = .{ .r = r, .qtype = qtype };
    var n: usize = 0;
    var proofs: usize = 0;
    while (it.next()) |c| {
        n += 1;
        proofs += @intFromBool(c.is == .proof);
        if (n > max_claims or proofs > max_proof_claims) return true;
    }
    return false;
}

const Claims = struct {
    r: *const model.Reply,
    qtype: dns.RType,
    /// The head of the set last yielded. The next call steps past it, since
    /// narrowing may have shortened that set in between.
    pos: union(enum) {
        start,
        auth: usize,
        answer: usize,
        done,
    } = .start,
    slot: u8 = 0,

    const Claim = struct {
        slot: u8,
        owner: dns.Name,
        rtype: dns.RType,
        head: usize,
        is: union(enum) {
            rrset,
            proof,
            synthesised: struct { cname: RR, dname: RR },
            denial,
        },
    };

    fn next(it: *Claims) ?Claim {
        const auth = it.r.authorities;
        var p: usize = switch (it.pos) {
            .start => 0,
            .auth => |head| head + dnssec.setFrom(auth, head).len,
            .answer => auth.len,
            .done => return null,
        };
        while (p < auth.len) {
            const head = p;
            p += dnssec.setFrom(auth, head).len;
            const rr = auth[head];
            switch (rr.rtype) {
                .nsec, .nsec3, .soa => {
                    it.pos = .{ .auth = head };
                    return it.claim(rr.name, rr.rtype, head, .proof);
                },
                else => {},
            }
        }
        const answers = it.r.answers;
        var i: usize = if (it.pos == .answer) it.pos.answer + dnssec.setFrom(answers, it.pos.answer).len else 0;
        while (i < answers.len) {
            const head = i;
            i += dnssec.setFrom(answers, head).len;
            const rr = answers[head];
            if (rr.rtype == .rrsig) continue;
            var dname: ?RR = null;
            if (rr.rtype == .cname) for (answers) |d| {
                if (d.rtype == .dname and proof.isProperAncestor(d.name, rr.name) and (dname == null or d.name.depth() > dname.?.name.depth())) dname = d;
            };
            it.pos = .{ .answer = head };
            if (dname) |d| return it.claim(rr.name, rr.rtype, head, .{ .synthesised = .{ .cname = rr, .dname = d } });
            return it.claim(rr.name, rr.rtype, head, .rrset);
        }
        it.pos = .done;
        return switch (it.r.kind) {
            .nodata, .nxdomain => it.claim(it.r.target, it.qtype, 0, .denial),
            .answer, .alias, .yxdomain => null,
        };
    }

    fn claim(it: *Claims, owner: dns.Name, rtype: dns.RType, head: usize, is: @FieldType(Claim, "is")) Claim {
        std.debug.assert(it.slot <= max_claims);
        defer it.slot += 1;
        return .{ .slot = it.slot, .owner = owner, .rtype = rtype, .head = head, .is = is };
    }

    fn at(r: *const model.Reply, qtype: dns.RType, slot: u8) Claim {
        var it: Claims = .{ .r = r, .qtype = qtype };
        while (it.next()) |c| if (c.slot == slot) return c;
        unreachable;
    }
};

fn signerOf(r: *const model.Reply, c: Claims.Claim, within: dns.Name, below: u8) ?dns.Name {
    const signer = switch (c.is) {
        .rrset => dnssec.signerBelow(r.answers, c.owner, c.rtype, below),
        .proof => dnssec.signerBelow(r.authorities, c.owner, c.rtype, below),
        .denial => proof.denialZone(r.authorities, r.target),
        .synthesised => null,
    } orelse return null;
    if (!proof.deepestApex(c.owner, c.rtype).isSubdomainOf(signer)) return null;
    if (c.is == .rrset and !signer.isSubdomainOf(within)) return null;
    return signer;
}

const Probe = struct {
    cell: OptionalCellId = .none,
    depth: u8 = 0,

    fn run(p: *Probe, g: *Graph, id: CellId, above: dns.Name, deepest: dns.Name) !union(enum) { pending, insecure: i64, none, stopped: Failure } {
        while (true) {
            if (p.cell.unwrap()) |pid| {
                const c = g.cell(pid);
                switch (c.read(.ds)) {
                    .pending => return .pending,
                    .failed => |why| if (why.cause() == .asker) return .{ .stopped = why },
                    .fact => |ds| if (ds.status == .insecure) return .{ .insecure = c.expires() },
                }
                p.cell = .none;
            }
            p.depth = @max(p.depth, above.depth()) + 1;
            if (p.depth > deepest.depth()) return .none;
            const candidate = deepest.ancestor(p.depth);
            p.cell = .wrap(try g.demand(id, model.Key.of(.ds, candidate, .a), candidate) orelse return .{ .stopped = .unreachable_authority });
        }
    }
};

/// RFC 4035 §5.3.2: a verified expansion verified the wildcard's own set.
fn publishSource(g: *Graph, r: *const model.Reply, c: *const Claims.Claim, verified: dns.RrsigData, until: i64) !void {
    var buf: dns.Name.Buf = undefined;
    const source = dns.Name.child(&buf, "*", c.owner.ancestor(verified.labels)) orelse return;
    var rrs: std.ArrayList(RR) = .empty;
    var fact: model.Reply = .{ .kind = .answer, .zone = verified.signer_name, .stored_ns = r.stored_ns, .ttl = std.math.maxInt(u32) };
    for (dnssec.setFrom(r.answers, c.head)) |rr| {
        if (rr.rtype == .rrsig and !std.mem.eql(u8, rr.rrsig().signature, verified.signature)) continue;
        var at = rr;
        at.name = source;
        try rrs.append(g.scratch.allocator(), at);
        fact.ttl = @min(fact.ttl, rr.ttl);
        if (rr.rtype != .cname) continue;
        fact.kind = .alias;
        fact.target = rr.cname();
    }
    fact.answers = rrs.items;
    const expires = @min(until, walk.replyExpiry(fact));
    const blob = try g.fact(model.Key.of(.rrset, source, c.rtype), .{ .rrset = fact }, expires) orelse return;
    blob.verdict.stamp(.{ .status = .secure, .proven_until_ns = until }, expires, g.now());
}

fn verifiedProofs(g: *Graph, r: *const model.Reply, qtype: dns.RType, s: *const SecureScratch, signer: dns.Name) !denial.Proofs {
    const a = g.scratch.allocator();
    var keep: std.ArrayList(RR) = .empty;
    var until: std.ArrayList(i64) = .empty;
    var it: Claims = .{ .r = r, .qtype = qtype };
    while (it.next()) |c| {
        // Proof claims come first, and all are judged before any claim that
        // reads them. Sets excused or passed under insecure keys stay out.
        if (c.is != .proof) break;
        if (s.proved[c.slot] != signer.depth() or !c.owner.isSubdomainOf(signer)) continue;
        for (dnssec.setFrom(r.authorities, c.head)) |rr| if (rr.rtype != .rrsig or rr.rrsig().signer_name.eql(signer)) {
            try keep.append(a, rr);
            try until.append(a, s.proved_until[c.slot]);
        };
    }
    return .{ .rrs = keep.items, .until = until.items };
}

/// Drops the signatures the verifier did not weigh before a verdict is
/// stamped on the bytes.
fn keepWeighed(g: *Graph, target: CellId, r: *const model.Reply, c: *const Claims.Claim, keys: []const RR, now: u32) !void {
    const section = if (c.is == .proof) r.authorities else r.answers;
    const kept = try dnssec.narrowSet(g.scratch.allocator(), section, c.head, c.is == .proof, keys, now);
    var narrowed = r.*;
    if (c.is == .proof) narrowed.authorities = kept else narrowed.answers = kept;
    try g.narrow(target, narrowed);
}

/// On a denial only the NSEC or NSEC3 proof is kept: the child's NS in a
/// denial's authority would read as a referral.
pub fn referralDs(g: *Graph, msg: dns.Message, zone: dns.Name, child: dns.Name) !?model.Reply {
    const ds = dnssec.setAt(msg.authorities, child, .ds);
    if (ds.len > 0) {
        var reply: model.Reply = .{ .kind = .answer, .answers = ds, .zone = zone, .stored_ns = g.now() };
        reply.ttl = walk.replyTtl(reply);
        return reply;
    }
    var ttl: u32 = std.math.maxInt(u32);
    var proofs: std.ArrayList(RR) = .empty;
    for (msg.authorities) |rr| switch (dnssec.covers(rr)) {
        .nsec, .nsec3 => {
            try proofs.append(g.scratch.allocator(), rr);
            if (rr.rtype != .rrsig) ttl = @min(ttl, rr.ttl);
        },
        else => {},
    };
    if (proofs.items.len == 0) return null;
    return .{ .kind = .nodata, .authorities = proofs.items, .target = child, .zone = zone, .stored_ns = g.now(), .ttl = ttl };
}
