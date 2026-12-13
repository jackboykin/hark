//! hark's own lint, on the compiler's parser: what `zig fmt` leaves alone
//! and hark holds itself to. `zig build lint` runs it; `zig build test` runs
//! each rule on its samples.
//!
//! - Every file opens with a `//!` naming what it holds.
//! - No comment trails code outside a test.
//! - A switch over a closed enum or union of hark's own names every tag.
//! - Nothing std marks deprecated is used.
//! - No `@constCast`.
//! - No `anyerror` outside a test.
//! - Nothing under src/ names what `bans` forbids it: std's fixed-seed string
//!   hashes, std's allocators outside slab.zig, and the OS outside the shell.
//! - A field a file owns is reached only from that file.
//! - A function or test is at most 100 lines of code, nests control flow at
//!   most 4 deep, and takes at most 7 parameters.
//! - Nothing private goes unused, and a `pub` declaration is named by
//!   another file.
//! - No import cycle outside the named knots, and no file under src/ but a
//!   shell file imports one, outside a test.
//! - Every file under src/ is listed in root.zig, or its tests never run.
//! - Every file a list here names is there.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const Ast = std.zig.Ast;
const Io = std.Io;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    var args = std.process.Args.Iterator.init(init.minimal.args);
    _ = args.next();
    var lib: Std = .{ .arena = arena, .io = io, .dir = try Io.Dir.path.join(arena, &.{ args.next().?, "std" }) };

    var paths: std.ArrayList([]const u8) = .empty;
    while (args.next()) |root| try collect(arena, io, root, &paths);
    mem.sort([]const u8, paths.items, {}, lessThan);
    const files = try arena.alloc(File, paths.items.len);
    for (files, paths.items) |*f, path| f.* = try .init(arena, path, try load(arena, io, path));

    var l: Lint = .{ .arena = arena, .files = files, .enums = try ownEnums(arena, files), .lib = &lib };
    for (rules) |rule| try rule.run(&l);
    for (l.problems.items) |p| std.debug.print("{s}\n", .{p});
    if (l.problems.items.len > 0) {
        std.debug.print("lint: {d} problem{s}\n", .{ l.problems.items.len, if (l.problems.items.len == 1) "" else "s" });
        std.process.exit(1);
    }
}

const Error = Std.Error;

const Rule = union(enum) {
    each: *const fn (l: *Lint, f: *const File) Error!void,
    across: *const fn (l: *Lint) Error!void,

    fn run(r: Rule, l: *Lint) !void {
        switch (r) {
            .each => |rule| for (l.files) |*f| try rule(l, f),
            .across => |rule| try rule(l),
        }
    }
};

const rules = [_]Rule{
    .{ .each = header },
    .{ .each = trailing },
    .{ .each = switches },
    .{ .each = deprecated },
    .{ .each = constCast },
    .{ .each = anyError },
    .{ .each = banned },
    .{ .each = owned },
    .{ .each = shape },
    .{ .each = unused },
    .{ .each = shellImports },
    .{ .across = needlessPub },
    .{ .across = cycles },
    .{ .across = listed },
    .{ .across = named },
};

const Lint = struct {
    arena: Allocator,
    files: []const File,
    enums: []const Tags,
    lib: *Std,
    problems: std.ArrayList([]const u8) = .empty,

    fn report(l: *Lint, f: *const File, token: Ast.TokenIndex, comptime fmt: []const u8, args: anytype) !void {
        const at = f.tree.tokenLocation(0, token);
        try l.say("{s}:{d}:{d}: " ++ fmt, .{ f.path, at.line + 1, at.column + 1 } ++ args);
    }

    fn say(l: *Lint, comptime fmt: []const u8, args: anytype) !void {
        try l.problems.append(l.arena, try l.arena.print(fmt, args));
    }
};

const File = struct {
    path: []const u8,
    tree: Ast,
    tests: []const [2]Ast.TokenIndex,
    aliases: Aliases,

    fn init(arena: Allocator, path: []const u8, tree: Ast) !File {
        var tests: std.ArrayList([2]Ast.TokenIndex) = .empty;
        for (0..tree.nodes.len) |n| {
            const node: Ast.Node.Index = @fromBackingInt(@intCast(n));
            if (tree.nodeTag(node) == .test_decl) try tests.append(arena, .{ tree.firstToken(node), tree.lastToken(node) });
        }
        return .{ .path = path, .tree = tree, .tests = tests.items, .aliases = try stdAliases(arena, tree) };
    }

    fn inTest(f: *const File, token: Ast.TokenIndex) bool {
        for (f.tests) |r| if (token >= r[0] and token <= r[1]) return true;
        return false;
    }

    fn inSrc(f: *const File) bool {
        return mem.startsWith(u8, f.path, "src/");
    }
};

fn header(l: *Lint, f: *const File) !void {
    if (f.tree.tokenTag(0) != .container_doc_comment) try l.report(f, 0, "the file opens with no //! naming what it holds", .{});
}

/// A trailing comment labels what a name, or the line above, should say.
fn trailing(l: *Lint, f: *const File) !void {
    const t = f.tree;
    const starts = t.tokens.items(.start);
    for (0..t.tokens.len - 1) |i| {
        const token: Ast.TokenIndex = @intCast(i);
        if (f.inTest(token)) continue;
        const gap = t.source[starts[i] + t.tokenSlice(token).len .. starts[i + 1]];
        const line = gap[0 .. mem.findScalar(u8, gap, '\n') orelse gap.len];
        if (mem.find(u8, line, "//") != null) try l.report(f, token, "a comment trails this line", .{});
    }
}

const Tags = struct { open: bool, names: std.StringHashMapUnmanaged(void) };

fn ownEnums(arena: Allocator, files: []const File) ![]const Tags {
    var all: std.ArrayList(Tags) = .empty;
    for (files) |f| {
        const t = f.tree;
        for (0..t.nodes.len) |n| {
            var buf: [2]Ast.Node.Index = undefined;
            const decl = t.fullContainerDecl(&buf, @fromBackingInt(@intCast(n))) orelse continue;
            switch (t.tokenTag(decl.ast.main_token)) {
                .keyword_enum, .keyword_union => {},
                else => continue,
            }
            var tags: Tags = .{ .open = false, .names = .empty };
            for (decl.ast.members) |m| {
                const field = t.fullContainerField(m) orelse continue;
                const name = t.tokenSlice(field.ast.main_token);
                if (mem.eql(u8, name, "_")) tags.open = true else try tags.names.put(arena, name, {});
            }
            try all.append(arena, tags);
        }
    }
    return all.items;
}

/// An `else` takes any tag added later without asking. Without types, a
/// switch's tag literals say what it is over. Tags that fit an open enum of
/// hark's (a wire type) need the `else`; tags that fit none are std's. Only
/// tags that fit closed enums alone are judged.
fn switches(l: *Lint, f: *const File) !void {
    const t = f.tree;
    for (0..t.nodes.len) |n| {
        const sw = t.fullSwitch(@fromBackingInt(@intCast(n))) orelse continue;
        var else_token: ?Ast.TokenIndex = null;
        var tags: std.ArrayList([]const u8) = .empty;
        var literals = true;
        for (sw.ast.cases) |c| {
            const case = t.fullSwitchCase(c).?;
            if (case.ast.values.len == 0) {
                if (case.inline_token == null) else_token = case.ast.arrow_token - 1;
                continue;
            }
            for (case.ast.values) |v| {
                if (t.nodeTag(v) != .enum_literal) literals = false else try tags.append(l.arena, t.tokenSlice(t.nodeMainToken(v)));
            }
        }
        const at = else_token orelse continue;
        if (literals and tags.items.len > 0 and closedOnly(l.enums, tags.items)) try l.report(f, at, "an else over a closed enum or union: name its tags", .{});
    }
}

fn closedOnly(enums: []const Tags, tags: []const []const u8) bool {
    var closed = false;
    for (enums) |e| {
        const fits = for (tags) |tag| {
            if (!e.names.contains(tag)) break false;
        } else true;
        if (fits and e.open) return false;
        closed = closed or fits;
    }
    return closed;
}

/// std marks deprecations in doc comments only, so the compiler never warns
/// before they go.
fn deprecated(l: *Lint, f: *const File) !void {
    const t = f.tree;
    for (0..t.nodes.len) |n| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(n));
        if (t.nodeTag(node) != .field_access) continue;
        const path = try chain(l.arena, t, node, f.aliases) orelse continue;
        // Reported where the deprecated name is, not again on what follows.
        if (try l.lib.deprecation(path)) |d| if (d.step == path.len - 1) try l.report(f, t.nodeData(node).node_and_token[1], "{s}", .{d.why});
    }
}

const Aliases = std.StringHashMapUnmanaged([]const []const u8);

fn stdAliases(arena: Allocator, t: Ast) !Aliases {
    var aliases: Aliases = .empty;
    for (t.rootDecls()) |d| {
        const v = t.fullVarDecl(d) orelse continue;
        const init = v.ast.init_node.unwrap() orelse continue;
        const name = t.tokenSlice(v.ast.mut_token + 1);
        if (isImport(t, init, "std")) {
            try aliases.put(arena, name, &.{});
        } else if (try chain(arena, t, init, aliases)) |path| try aliases.put(arena, name, path);
    }
    return aliases;
}

fn chain(arena: Allocator, t: Ast, node: Ast.Node.Index, aliases: Aliases) !?[]const []const u8 {
    return switch (t.nodeTag(node)) {
        .identifier => aliases.get(t.tokenSlice(t.nodeMainToken(node))),
        .field_access => {
            const lhs, const field = t.nodeData(node).node_and_token;
            const head = try chain(arena, t, lhs, aliases) orelse return null;
            return try mem.concat(arena, []const u8, &.{ head, &.{t.tokenSlice(field)} });
        },
        else => null,
    };
}

fn isImport(t: Ast, node: Ast.Node.Index, target: []const u8) bool {
    return mem.eql(u8, importTarget(t, node) orelse return false, target);
}

fn importTarget(t: Ast, node: Ast.Node.Index) ?[]const u8 {
    var buf: [2]Ast.Node.Index = undefined;
    const params = t.builtinCallParams(&buf, node) orelse return null;
    if (!mem.eql(u8, t.tokenSlice(t.nodeMainToken(node)), "@import") or params.len != 1) return null;
    if (t.nodeTag(params[0]) != .string_literal) return null;
    const quoted = t.tokenSlice(t.nodeMainToken(params[0]));
    return quoted[1 .. quoted.len - 1];
}

const Std = struct {
    arena: Allocator,
    io: Io,
    dir: []const u8,
    trees: std.StringHashMapUnmanaged(*const Ast) = .empty,

    const Error = Io.Dir.ReadFileAllocError;

    const Scope = struct { path: []const u8, tree: *const Ast, members: []const Ast.Node.Index };

    fn file(s: *Std, path: []const u8) Std.Error!Scope {
        const entry = try s.trees.getOrPut(s.arena, path);
        if (!entry.found_existing) {
            const tree = try s.arena.create(Ast);
            tree.* = try load(s.arena, s.io, path);
            entry.value_ptr.* = tree;
        }
        return .{ .path = path, .tree = entry.value_ptr.*, .members = entry.value_ptr.*.rootDecls() };
    }

    fn deprecation(s: *Std, path: []const []const u8) !?struct { step: usize, why: []const u8 } {
        var at = try s.file(try Io.Dir.path.join(s.arena, &.{ s.dir, "std.zig" }));
        for (path, 0..) |name, step| {
            const decl = find(at, name) orelse return null;
            if (docDeprecated(at.tree.*, decl)) |why| return .{ .step = step, .why = why };
            at = try s.into(at, decl, 0) orelse return null;
        }
        return null;
    }

    fn into(s: *Std, at: Scope, decl: Ast.Node.Index, depth: u8) Std.Error!?Scope {
        if (depth > 8) return null;
        const t = at.tree.*;
        const v = t.fullVarDecl(decl) orelse return null;
        const init = v.ast.init_node.unwrap() orelse return null;
        if (importTarget(t, init)) |target| {
            if (!mem.endsWith(u8, target, ".zig")) return null;
            return try s.file(try Io.Dir.path.join(s.arena, &.{ Io.Dir.path.dirname(at.path).?, target }));
        }
        var buf: [2]Ast.Node.Index = undefined;
        if (t.fullContainerDecl(&buf, init)) |c| return .{ .path = at.path, .tree = at.tree, .members = c.ast.members };
        return switch (t.nodeTag(init)) {
            .identifier => {
                const root: Scope = .{ .path = at.path, .tree = at.tree, .members = t.rootDecls() };
                return try s.into(root, find(root, t.tokenSlice(t.nodeMainToken(init))) orelse return null, depth + 1);
            },
            .field_access => {
                const lhs, const field = t.nodeData(init).node_and_token;
                const lhs_decl = try s.resolve(at, lhs, depth + 1) orelse return null;
                return try s.into(lhs_decl, find(lhs_decl, t.tokenSlice(field)) orelse return null, depth + 1);
            },
            else => null,
        };
    }

    fn resolve(s: *Std, at: Scope, node: Ast.Node.Index, depth: u8) Std.Error!?Scope {
        const t = at.tree.*;
        const root: Scope = .{ .path = at.path, .tree = at.tree, .members = t.rootDecls() };
        return switch (t.nodeTag(node)) {
            .identifier => try s.into(root, find(root, t.tokenSlice(t.nodeMainToken(node))) orelse return null, depth),
            .field_access => {
                const lhs, const name = t.nodeData(node).node_and_token;
                const outer = try s.resolve(at, lhs, depth + 1) orelse return null;
                return try s.into(outer, find(outer, t.tokenSlice(name)) orelse return null, depth + 1);
            },
            else => if (importTarget(t, node)) |target| try s.file(try Io.Dir.path.join(s.arena, &.{ Io.Dir.path.dirname(at.path).?, target })) else null,
        };
    }
};

fn find(at: Std.Scope, name: []const u8) ?Ast.Node.Index {
    const t = at.tree.*;
    for (at.members) |m| {
        var buf: [1]Ast.Node.Index = undefined;
        const name_token = if (t.fullVarDecl(m)) |v| v.ast.mut_token + 1 else if (t.fullFnProto(&buf, m)) |p| p.name_token orelse continue else continue;
        if (mem.eql(u8, t.tokenSlice(name_token), name)) return m;
    }
    return null;
}

fn docDeprecated(t: Ast, decl: Ast.Node.Index) ?[]const u8 {
    var i = t.firstToken(decl);
    while (i > 0 and t.tokenTag(i - 1) == .doc_comment) {
        i -= 1;
        const line = mem.trimStart(u8, t.tokenSlice(i)[3..], " ");
        if (mem.startsWith(u8, line, "Deprecated")) return line;
    }
    return null;
}

/// What is typed const stays const.
fn constCast(l: *Lint, f: *const File) !void {
    for (0..f.tree.tokens.len) |i| {
        const token: Ast.TokenIndex = @intCast(i);
        if (f.tree.tokenTag(token) == .builtin and mem.eql(u8, f.tree.tokenSlice(token), "@constCast"))
            try l.report(f, token, "@constCast: what is typed const stays const", .{});
    }
}

/// An error set the compiler can't list hides what escapes through it.
fn anyError(l: *Lint, f: *const File) !void {
    for (0..f.tree.tokens.len) |i| {
        const token: Ast.TokenIndex = @intCast(i);
        if (f.tree.tokenTag(token) == .identifier and mem.eql(u8, f.tree.tokenSlice(token), "anyerror") and !f.inTest(token))
            try l.report(f, token, "anyerror: name the errors that can escape", .{});
    }
}

const Ban = struct {
    paths: []const []const []const u8,
    exempt: []const []const u8 = &.{},
    tests: bool = false,
    why: []const u8,
};

const bans = [_]Ban{
    // Under a known seed, whoever picks the keys grinds collisions offline.
    .{ .paths = &.{
        &.{"StringHashMap"},
        &.{"StringHashMapUnmanaged"},
        &.{"StringArrayHashMapUnmanaged"},
        &.{"BufMap"},
        &.{"BufSet"},
        &.{ "hash_map", "StringHashMap" },
        &.{ "hash_map", "StringHashMapUnmanaged" },
        &.{ "hash_map", "StringContext" },
        &.{ "hash_map", "StringIndexContext" },
        &.{ "hash_map", "StringIndexAdapter" },
        &.{ "hash_map", "hashString" },
        &.{ "array_hash_map", "String" },
        &.{ "array_hash_map", "StringContext" },
        &.{ "array_hash_map", "hashString" },
    }, .tests = true, .why = "hashes with a fixed seed: key with keyed.Strings" },
    // The reserve sees all hark holds only if all of it comes through the slab.
    .{ .paths = &.{
        &.{ "heap", "page_allocator" },
        &.{ "heap", "smp_allocator" },
        &.{ "heap", "c_allocator" },
        &.{ "heap", "raw_c_allocator" },
        &.{ "heap", "wasm_allocator" },
        &.{ "heap", "PageAllocator" },
        &.{ "heap", "DebugAllocator" },
        &.{ "heap", "GeneralPurposeAllocator" },
    }, .exempt = &.{"src/slab.zig"}, .why = "is memory the reserve never counts: take it from a slab tenant" },
    // A pure file is handed what it needs.
    .{ .paths = &.{
        &.{"posix"},
        &.{"os"},
        &.{"c"},
        &.{"fs"},
        &.{"process"},
        &.{"Thread"},
        &.{ "Io", "Dir" },
        &.{ "Io", "File" },
    }, .exempt = &shell, .why = "is the OS: only a shell file names it" },
};

fn banned(l: *Lint, f: *const File) !void {
    if (!f.inSrc()) return;
    const t = f.tree;
    for (0..t.nodes.len) |n| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(n));
        if (t.nodeTag(node) != .field_access) continue;
        const path = try chain(l.arena, t, node, f.aliases) orelse continue;
        const at = t.nodeData(node).node_and_token[1];
        for (bans) |ban| if (bannedHere(ban, f, at, path))
            try l.report(f, at, "std.{s} {s}", .{ try mem.join(l.arena, ".", path), ban.why });
    }
}

fn bannedHere(ban: Ban, f: *const File, at: Ast.TokenIndex, path: []const []const u8) bool {
    if (holds(ban.exempt, f.path) or (!ban.tests and f.inTest(at))) return false;
    for (ban.paths) |p| if (samePath(path, p)) return true;
    return false;
}

fn samePath(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| if (!mem.eql(u8, x, y)) return false;
    return true;
}

const owned_fields = [_]struct { field: []const u8, owner: []const u8 }{
    .{ .field = "settlement", .owner = "src/graph.zig" },
};

fn owned(l: *Lint, f: *const File) !void {
    for (1..f.tree.tokens.len) |i| {
        const token: Ast.TokenIndex = @intCast(i);
        if (f.tree.tokenTag(token) != .identifier or f.tree.tokenTag(token - 1) != .period) continue;
        for (owned_fields) |o| if (!mem.eql(u8, f.path, o.owner) and mem.eql(u8, f.tree.tokenSlice(token), o.field))
            try l.report(f, token, "{s} is {s}'s: reach it through what that file offers", .{ o.field, o.owner });
    }
}

const max_lines = 100;
const max_depth = 4;
const max_params = 7;

/// Length finds the outlier; depth finds the stacked cases a count of lines
/// cannot see.
fn shape(l: *Lint, f: *const File) !void {
    const t = f.tree;
    const line_of = try l.arena.alloc(u32, t.tokens.len);
    var line: u32 = 0;
    var at: usize = 0;
    for (line_of, t.tokens.items(.start)) |*n, start| {
        line += @intCast(mem.countScalar(u8, t.source[at..start], '\n'));
        at = start;
        n.* = line;
    }
    const spans = try flow(l.arena, t);
    for (0..t.nodes.len) |n| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(n));
        const body = switch (t.nodeTag(node)) {
            .fn_decl => t.nodeData(node).node_and_node[1],
            .test_decl => t.nodeData(node).opt_token_and_node[1],
            else => continue,
        };
        const name = t.nodeMainToken(node);
        const first = t.firstToken(body) + 1;
        const last = t.lastToken(body);
        var lines: u32 = 0;
        var seen: ?u32 = null;
        for (line_of[first..last]) |at_line| if (seen != at_line) {
            seen = at_line;
            lines += 1;
        };
        if (lines > max_lines) try l.report(f, name, "{d} lines of code, over {d}", .{ lines, max_lines });
        const depth = nesting(spans, first, last);
        if (depth > max_depth) try l.report(f, name, "control flow nests {d} deep, over {d}", .{ depth, max_depth });
        if (t.nodeTag(node) != .fn_decl) continue;
        var buf: [1]Ast.Node.Index = undefined;
        const params = t.fullFnProto(&buf, t.nodeData(node).node_and_node[0]).?.ast.params.len;
        if (params > max_params) try l.report(f, name, "{d} parameters, over {d}", .{ params, max_params });
    }
}

/// An `else if` continues its chain, it does not nest.
fn flow(arena: Allocator, t: Ast) ![]const [2]Ast.TokenIndex {
    var spans: std.ArrayList([2]Ast.TokenIndex) = .empty;
    for (0..t.nodes.len) |n| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(n));
        var end = t.lastToken(node);
        if (t.fullIf(node)) |full| {
            if (full.ast.else_expr.unwrap()) |e| if (t.fullIf(e) != null) {
                end = t.lastToken(full.ast.then_expr);
            };
        } else if (t.fullWhile(node) == null and t.fullFor(node) == null and t.fullSwitch(node) == null) continue;
        try spans.append(arena, .{ t.firstToken(node), end });
    }
    return spans.items;
}

fn nesting(spans: []const [2]Ast.TokenIndex, first: Ast.TokenIndex, last: Ast.TokenIndex) u32 {
    var deepest: u32 = 0;
    for (spans) |inner| {
        if (!within(inner, first, last)) continue;
        var depth: u32 = 0;
        for (spans) |outer| depth += @intFromBool(within(outer, first, last) and within(inner, outer[0], outer[1]));
        deepest = @max(deepest, depth);
    }
    return deepest;
}

fn within(span: [2]Ast.TokenIndex, first: Ast.TokenIndex, last: Ast.TokenIndex) bool {
    return span[0] >= first and span[1] <= last;
}

/// The compiler never analyses what nothing reaches, so it never reports it.
fn unused(l: *Lint, f: *const File) !void {
    const t = f.tree;
    var said: std.StringHashMapUnmanaged(u32) = .empty;
    for (0..t.tokens.len) |i| if (t.tokenTag(@intCast(i)) == .identifier) {
        const entry = try said.getOrPutValue(l.arena, t.tokenSlice(@intCast(i)), 0);
        entry.value_ptr.* += 1;
    };
    for (0..t.nodes.len) |n| {
        var buf: [2]Ast.Node.Index = undefined;
        const c = t.fullContainerDecl(&buf, @fromBackingInt(@intCast(n))) orelse continue;
        try unsaid(l, f, &said, c.ast.members);
    }
}

fn unsaid(l: *Lint, f: *const File, said: *const std.StringHashMapUnmanaged(u32), decls: []const Ast.Node.Index) !void {
    for (decls) |d| {
        const name = private(f.tree, d) orelse continue;
        if (said.get(f.tree.tokenSlice(name)).? == 1) try l.report(f, name, "{s} is never used", .{f.tree.tokenSlice(name)});
    }
}

fn private(t: Ast, decl: Ast.Node.Index) ?Ast.TokenIndex {
    if (t.fullVarDecl(decl)) |v| {
        if (v.visib_token != null or v.extern_export_token != null) return null;
        return v.ast.mut_token + 1;
    }
    if (t.nodeTag(decl) != .fn_decl) return null;
    var buf: [1]Ast.Node.Index = undefined;
    const p = t.fullFnProto(&buf, t.nodeData(decl).node_and_node[0]).?;
    if (p.visib_token != null or p.extern_export_inline_token != null) return null;
    return p.name_token;
}

/// Names std calls by convention, which no file of hark's needs to name.
const called_by_std = [_][]const u8{ "main", "std_options", "panic", "format" };

/// A name another file never says is a private name.
fn needlessPub(l: *Lint) !void {
    const said = try l.arena.alloc(std.StringHashMapUnmanaged(void), l.files.len);
    for (said, l.files) |*names, f| {
        names.* = .empty;
        for (0..f.tree.tokens.len) |i| {
            const token: Ast.TokenIndex = @intCast(i);
            if (f.tree.tokenTag(token) == .identifier) try names.put(l.arena, f.tree.tokenSlice(token), {});
        }
    }
    for (l.files, 0..) |*f, own| {
        const t = f.tree;
        for (0..t.tokens.len) |i| {
            if (t.tokenTag(@intCast(i)) != .keyword_pub) continue;
            var token: Ast.TokenIndex = @intCast(i + 1);
            while (t.tokenTag(token) != .identifier) token += 1;
            const name = t.tokenSlice(token);
            if (holds(&called_by_std, name) or saidElsewhere(said, own, name)) continue;
            try l.report(f, token, "pub {s} is named by no other file", .{name});
        }
    }
}

fn saidElsewhere(said: []const std.StringHashMapUnmanaged(void), own: usize, name: []const u8) bool {
    for (said, 0..) |names, other| if (other != own and names.contains(name)) return true;
    return false;
}

const shell = [_][]const u8{
    "src/batch.zig",
    "src/carrier.zig",
    "src/doq_socket.zig",
    "src/dot_socket.zig",
    "src/edge.zig",
    "src/log.zig",
    "src/main.zig",
    "src/root.zig",
    "src/serve.zig",
    "src/sessions.zig",
    "src/sim/replay.zig",
    "src/slab.zig",
    "src/stream.zig",
    "src/sys.zig",
    "src/sys_linux.zig",
};

fn shellImports(l: *Lint, f: *const File) !void {
    if (!f.inSrc() or holds(&shell, f.path)) return;
    const t = f.tree;
    for (0..t.nodes.len) |n| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(n));
        const target = importTarget(t, node) orelse continue;
        const path = try Io.Dir.path.resolveAlloc(l.arena, &.{ Io.Dir.path.dirname(f.path) orelse ".", target });
        if (holds(&shell, path) and !f.inTest(t.firstToken(node)))
            try l.report(f, t.firstToken(node), "imports {s}, which touches the OS: a pure file is handed what it needs", .{path});
    }
}

/// Files that are one module by design: each imports the others freely.
const knots = [_][]const []const u8{
    &.{ "src/denial.zig", "src/graph.zig", "src/stub.zig", "src/trust.zig", "src/walk.zig" },
    &.{ "src/carrier.zig", "src/doq_socket.zig", "src/dot_socket.zig", "src/edge.zig", "src/sessions.zig" },
};

/// A cycle makes its files one unit; outside a named knot that is an accident.
fn cycles(l: *Lint) !void {
    const reach = try reaches(l.arena, try imports(l.arena, l.files));
    for (l.files, 0..) |*f, i| for (l.files[i + 1 ..], i + 1..) |g, j| {
        if (!reach[i].isSet(j) or !reach[j].isSet(i)) continue;
        if (!knotted(f.path, g.path)) try l.report(f, 0, "in an import cycle with {s}, outside a named knot", .{g.path});
    };
}

fn knotted(a: []const u8, b: []const u8) bool {
    for (knots) |knot| if (holds(knot, a) and holds(knot, b)) return true;
    return false;
}

fn holds(paths: []const []const u8, path: []const u8) bool {
    for (paths) |p| if (mem.eql(u8, p, path)) return true;
    return false;
}

/// Tests are found by reachability from root.zig alone.
fn listed(l: *Lint) !void {
    const edges = try imports(l.arena, l.files);
    const root = for (l.files, 0..) |f, i| {
        if (mem.eql(u8, f.path, "src/root.zig")) break i;
    } else return;
    for (l.files, 0..) |*f, i| {
        if (i == root or !f.inSrc() or mem.eql(u8, f.path, "src/main.zig")) continue;
        if (mem.findScalar(usize, edges[root], i) == null) try l.report(f, 0, "not listed in src/root.zig: its tests never run", .{});
    }
}

fn named(l: *Lint) !void {
    var lists: std.ArrayList([]const u8) = .empty;
    try lists.appendSlice(l.arena, &shell);
    for (knots) |knot| try lists.appendSlice(l.arena, knot);
    for (bans) |ban| try lists.appendSlice(l.arena, ban.exempt);
    for (owned_fields) |o| try lists.append(l.arena, o.owner);
    for (lists.items, 0..) |path, i| {
        if (holds(lists.items[0..i], path)) continue;
        for (l.files) |f| {
            if (mem.eql(u8, f.path, path)) break;
        } else try l.say("lint.zig: names {s}, which is not there", .{path});
    }
}

/// Per file, the files of hark's it imports.
fn imports(arena: Allocator, files: []const File) ![]const []const usize {
    const edges = try arena.alloc([]const usize, files.len);
    for (edges, files) |*out, f| {
        var to: std.ArrayList(usize) = .empty;
        for (0..f.tree.nodes.len) |n| {
            const target = importTarget(f.tree, @fromBackingInt(@intCast(n))) orelse continue;
            const path = try Io.Dir.path.resolveAlloc(arena, &.{ Io.Dir.path.dirname(f.path) orelse ".", target });
            for (files, 0..) |g, i| if (mem.eql(u8, g.path, path)) try to.append(arena, i);
        }
        out.* = to.items;
    }
    return edges;
}

/// Per file, every file its imports lead to.
fn reaches(arena: Allocator, edges: []const []const usize) ![]const std.bit_set.Dynamic {
    const reach = try arena.alloc(std.bit_set.Dynamic, edges.len);
    for (reach, 0..) |*r, from| {
        r.* = try .initEmpty(arena, edges.len);
        var stack: std.ArrayList(usize) = .empty;
        try stack.append(arena, from);
        while (stack.pop()) |at| for (edges[at]) |to| {
            if (r.isSet(to)) continue;
            r.set(to);
            try stack.append(arena, to);
        };
    }
    return reach;
}

fn collect(arena: Allocator, io: Io, root: []const u8, paths: *std.ArrayList([]const u8)) !void {
    if (mem.endsWith(u8, root, ".zig")) return paths.append(arena, root);
    var dir = try Io.Dir.cwd().openDir(io, root, .{ .iterate = true });
    defer dir.close(io);
    var it = try dir.walkSelectively(arena);
    while (try it.next(io)) |entry| switch (entry.kind) {
        .directory => if (entry.basename[0] != '.') try it.enter(io, entry),
        .file => if (mem.endsWith(u8, entry.path, ".zig")) try paths.append(arena, try Io.Dir.path.join(arena, &.{ root, entry.path })),
        else => {},
    };
}

fn load(arena: Allocator, io: Io, path: []const u8) Io.Dir.ReadFileAllocError!Ast {
    const source = try Io.Dir.cwd().readFileAllocOptions(io, path, arena, .limited(1 << 24), .of(u8), 0);
    return Ast.parse(arena, source, .{});
}

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return mem.order(u8, a, b) == .lt;
}

fn expect(rule: Rule, want: usize, samples: []const [2][]const u8) !void {
    return expectWith(rule, want, samples, "");
}

fn expectWith(rule: Rule, want: usize, samples: []const [2][]const u8, std_source: []const u8) !void {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const files = try arena.alloc(File, samples.len);
    for (files, samples) |*f, s| f.* = try .init(arena, s[0], try Ast.parse(arena, try arena.dupeSentinel(u8, s[1], 0), .{}));
    var lib: Std = .{ .arena = arena, .io = std.testing.io, .dir = "std" };
    const std_tree = try arena.create(Ast);
    std_tree.* = try Ast.parse(arena, try arena.dupeSentinel(u8, std_source, 0), .{});
    try lib.trees.put(arena, "std/std.zig", std_tree);
    var l: Lint = .{ .arena = arena, .files = files, .enums = try ownEnums(arena, files), .lib = &lib };
    try rule.run(&l);
    if (l.problems.items.len == want) return;
    for (l.problems.items) |p| std.debug.print("{s}\n", .{p});
    std.debug.print("{d} problems, expected {d}\n", .{ l.problems.items.len, want });
    return error.TestUnexpectedResult;
}

test header {
    try expect(.{ .each = header }, 0, &.{.{ "a.zig", "//! a\nconst x = 1;\n" }});
    try expect(.{ .each = header }, 1, &.{.{ "a.zig", "/// a\nconst x = 1;\n" }});
}

test trailing {
    try expect(.{ .each = trailing }, 1, &.{.{ "a.zig", "const x = 1; // one\n" }});
    try expect(.{ .each = trailing }, 0, &.{.{ "a.zig", "// one\nconst x = 1;\nconst y = \"//\";\n" }});
    try expect(.{ .each = trailing }, 0, &.{.{ "a.zig", "test {\n    _ = 1; // fine in a test\n}\n" }});
}

test switches {
    const closed = "const E = enum { a, b, c };\n";
    try expect(.{ .each = switches }, 1, &.{.{ "a.zig", closed ++ "fn f(e: E) u8 {\n    return switch (e) {\n        .a => 1,\n        else => 2,\n    };\n}\n" }});
    try expect(.{ .each = switches }, 0, &.{.{ "a.zig", closed ++ "fn f(e: E) u8 {\n    return switch (e) {\n        .a => 1,\n        inline else => 2,\n    };\n}\n" }});
    try expect(.{ .each = switches }, 0, &.{.{ "a.zig", "const E = enum(u8) { a, b, _ };\nfn f(e: E) u8 {\n    return switch (e) {\n        .a => 1,\n        else => 2,\n    };\n}\n" }});
    try expect(.{ .each = switches }, 0, &.{.{ "a.zig", "fn f(e: anytype) u8 {\n    return switch (e) {\n        .z => 1,\n        else => 2,\n    };\n}\n" }});
}

test deprecated {
    const lib = "/// Deprecated: use b.\npub const a = 1;\npub const b = 2;\n";
    try expectWith(.{ .each = deprecated }, 1, &.{.{ "a.zig", "const std = @import(\"std\");\nconst x = std.a;\n" }}, lib);
    try expectWith(.{ .each = deprecated }, 1, &.{.{ "a.zig", "const s = @import(\"std\");\nconst x = s.a;\n" }}, lib);
    try expectWith(.{ .each = deprecated }, 0, &.{.{ "a.zig", "const std = @import(\"std\");\nconst x = std.b;\n" }}, lib);
}

test constCast {
    try expect(.{ .each = constCast }, 1, &.{.{ "a.zig", "fn f(x: *const u8) *u8 {\n    return @constCast(x);\n}\n" }});
}

test anyError {
    try expect(.{ .each = anyError }, 1, &.{.{ "a.zig", "fn f() anyerror!void {}\n" }});
    try expect(.{ .each = anyError }, 0, &.{.{ "a.zig", "test {\n    const e: anyerror = error.A;\n    _ = e;\n}\n" }});
}

test banned {
    const std_import = "const std = @import(\"std\");\n";
    const seeded = std_import ++ "const M = std.StringHashMapUnmanaged(u8);\n";
    try expect(.{ .each = banned }, 1, &.{.{ "src/a.zig", seeded }});
    try expect(.{ .each = banned }, 0, &.{.{ "bench/a.zig", seeded }});
    try expect(.{ .each = banned }, 1, &.{.{ "src/a.zig", std_import ++ "test {\n    _ = std.StringHashMapUnmanaged(u8);\n}\n" }});
    const page = std_import ++ "const heap = std.heap;\nconst a = heap.page_allocator;\n";
    try expect(.{ .each = banned }, 1, &.{.{ "src/a.zig", page }});
    try expect(.{ .each = banned }, 0, &.{.{ "src/slab.zig", page }});
    try expect(.{ .each = banned }, 0, &.{.{ "src/a.zig", std_import ++ "test {\n    _ = std.heap.page_allocator;\n}\n" }});
    const os = std_import ++ "const posix = std.posix;\n";
    try expect(.{ .each = banned }, 1, &.{.{ "src/a.zig", os }});
    try expect(.{ .each = banned }, 0, &.{.{ "src/edge.zig", os }});
}

test owned {
    const reads = "fn f(c: anytype) void {\n    _ = c.settlement;\n}\n";
    try expect(.{ .each = owned }, 1, &.{.{ "src/walk.zig", reads }});
    try expect(.{ .each = owned }, 0, &.{.{ "src/graph.zig", reads }});
}

test shape {
    try expect(.{ .each = shape }, 1, &.{.{ "a.zig", "fn f(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8, g: u8, h: u8) void {}\n" }});
    const deep = "fn f(x: bool) void {\n    if (x) if (x) if (x) if (x) if (x) {};\n}\n";
    try expect(.{ .each = shape }, 1, &.{.{ "a.zig", deep }});
    const chained = "fn f(x: u8) void {\n    if (x == 1) {} else if (x == 2) {} else if (x == 3) {} else if (x == 4) {} else if (x == 5) {}\n}\n";
    try expect(.{ .each = shape }, 0, &.{.{ "a.zig", chained }});
    var long: std.ArrayList(u8) = .empty;
    defer long.deinit(std.testing.allocator);
    try long.appendSlice(std.testing.allocator, "fn f() void {\n");
    for (0..101) |_| try long.appendSlice(std.testing.allocator, "    _ = 1;\n\n");
    try long.appendSlice(std.testing.allocator, "}\n");
    try expect(.{ .each = shape }, 1, &.{.{ "a.zig", long.items }});
}

test unused {
    try expect(.{ .each = unused }, 1, &.{.{ "a.zig", "fn f() void {}\n" }});
    try expect(.{ .each = unused }, 1, &.{.{ "a.zig", "const std = @import(\"std\");\n" }});
    try expect(.{ .each = unused }, 1, &.{.{ "a.zig", "pub const S = struct {\n    fn g() void {}\n};\n" }});
    try expect(.{ .each = unused }, 0, &.{.{ "a.zig", "pub fn f() void {\n    const x = 1;\n    _ = x;\n    g();\n}\nfn g() void {}\n" }});
}

test needlessPub {
    try expect(.{ .across = needlessPub }, 1, &.{ .{ "a.zig", "pub fn f() void {}\n" }, .{ "b.zig", "const x = 1;\n" } });
    try expect(.{ .across = needlessPub }, 0, &.{ .{ "a.zig", "pub fn f() void {}\npub fn main() void {}\n" }, .{ "b.zig", "const x = a.f;\n" } });
}

test shellImports {
    const edge = "const edge = @import(\"edge.zig\");\n";
    try expect(.{ .each = shellImports }, 1, &.{.{ "src/a.zig", edge }});
    try expect(.{ .each = shellImports }, 0, &.{.{ "src/serve.zig", edge }});
    try expect(.{ .each = shellImports }, 0, &.{.{ "src/a.zig", "test {\n    _ = @import(\"edge.zig\");\n}\n" }});
}

test cycles {
    try expect(.{ .across = cycles }, 1, &.{ .{ "src/a.zig", "const b = @import(\"b.zig\");\n" }, .{ "src/b.zig", "const a = @import(\"a.zig\");\n" } });
    try expect(.{ .across = cycles }, 0, &.{ .{ "src/walk.zig", "const t = @import(\"trust.zig\");\n" }, .{ "src/trust.zig", "const w = @import(\"walk.zig\");\n" } });
}

test listed {
    try expect(.{ .across = listed }, 1, &.{ .{ "src/root.zig", "test {\n    _ = @import(\"a.zig\");\n}\n" }, .{ "src/a.zig", "" }, .{ "src/b.zig", "" } });
}

test named {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var all: std.ArrayList([2][]const u8) = .empty;
    for (shell) |path| try all.append(arena, .{ path, "" });
    for (knots) |knot| for (knot) |path| if (!holds(&shell, path)) try all.append(arena, .{ path, "" });
    try expect(.{ .across = named }, 0, all.items);
    try expect(.{ .across = named }, 1, all.items[1..]);
}
