//! Linux syscall wrappers with error unions. Reach them through
//! sys.zig; import this file directly only for what has no meaning
//! off Linux (signalfd).
const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;

pub fn socket(af: u32, sock_type: u32, protocol: u32) !posix.fd_t {
    const rc = linux.socket(af, sock_type, protocol);
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .ACCES => error.PermissionDenied,
        .AFNOSUPPORT => error.AddressFamilyNotSupported,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOBUFS, .NOMEM => error.SystemResources,
        else => |e| posix.unexpectedErrno(e),
    };
}

pub fn bind(fd: posix.fd_t, addr: *const posix.sockaddr, len: posix.socklen_t) !void {
    return switch (linux.errno(linux.bind(fd, addr, len))) {
        .SUCCESS => {},
        .ACCES => error.AccessDenied,
        .ADDRINUSE => error.AddressInUse,
        .BADF => unreachable,
        .INVAL => error.AlreadyBound,
        .NOTSOCK => unreachable,
        .ADDRNOTAVAIL => error.AddressNotAvailable,
        .NOMEM => error.SystemResources,
        else => |e| posix.unexpectedErrno(e),
    };
}

pub fn connect(fd: posix.fd_t, addr: *const posix.sockaddr, len: posix.socklen_t) !void {
    return switch (linux.errno(linux.connect(fd, addr, len))) {
        .SUCCESS => {},
        .ACCES => error.PermissionDenied,
        .ADDRINUSE => error.AddressInUse,
        .ADDRNOTAVAIL => error.AddressNotAvailable,
        .AFNOSUPPORT => error.AddressFamilyNotSupported,
        .ALREADY => error.AlreadyConnecting,
        .CONNREFUSED => error.ConnectionRefused,
        .INPROGRESS => error.WouldBlock,
        .INTR => error.Interrupted,
        .ISCONN => error.AlreadyConnected,
        .NETUNREACH => error.NetworkUnreachable,
        .HOSTUNREACH => error.HostUnreachable,
        .NOENT => error.FileNotFound,
        .TIMEDOUT => error.ConnectionTimedOut,
        else => |e| posix.unexpectedErrno(e),
    };
}

pub fn getsockname(fd: posix.fd_t, addr: *posix.sockaddr, len: *posix.socklen_t) !void {
    return switch (linux.errno(linux.getsockname(fd, addr, len))) {
        .SUCCESS => {},
        .NOBUFS => error.SystemResources,
        else => |e| posix.unexpectedErrno(e),
    };
}

/// Disconnects a datagram socket. Linux also frees the port it chose for
/// the socket, so the next connect gets a new one.
pub fn detach(fd: posix.fd_t) !void {
    const nobody: posix.sockaddr = .{ .family = posix.AF.UNSPEC, .data = @splat(0) };
    return switch (linux.errno(linux.connect(fd, &nobody, @sizeOf(posix.sockaddr)))) {
        .SUCCESS => {},
        else => |e| posix.unexpectedErrno(e),
    };
}

/// BOOTTIME never steps with NTP, and keeps counting through suspend.
pub fn uptime() posix.timespec {
    return clock(.BOOTTIME);
}

pub fn wallclock() posix.timespec {
    return clock(.REALTIME_COARSE);
}

fn clock(id: linux.clockid_t) posix.timespec {
    var ts: posix.timespec = undefined;
    if (linux.errno(linux.clock_gettime(id, &ts)) != .SUCCESS) @panic("clock_gettime failed");
    return ts;
}

pub fn entropy(buf: []u8) void {
    if (linux.getrandom(buf.ptr, buf.len, 0) != buf.len) @panic("getrandom failed");
}

pub fn close(fd: posix.fd_t) void {
    _ = linux.close(fd);
}

pub fn listen(fd: posix.fd_t, backlog: u31) !void {
    return switch (linux.errno(linux.listen(fd, backlog))) {
        .SUCCESS => {},
        .ADDRINUSE => error.AddressInUse,
        .BADF, .NOTSOCK => unreachable,
        .OPNOTSUPP => error.OperationNotSupported,
        else => |e| posix.unexpectedErrno(e),
    };
}

pub fn sendto(fd: posix.fd_t, buf: []const u8, flags: u32, addr: ?*const posix.sockaddr, len: posix.socklen_t) !usize {
    while (true) {
        const rc = linux.sendto(fd, buf.ptr, buf.len, flags, addr, len);
        return switch (linux.errno(rc)) {
            .SUCCESS => rc,
            .AGAIN => error.WouldBlock,
            .BADF, .NOTSOCK => unreachable,
            .CONNRESET => error.ConnectionResetByPeer,
            .INTR => continue,
            .MSGSIZE => error.MessageTooBig,
            .PIPE => error.BrokenPipe,
            .NOBUFS, .NOMEM => error.SystemResources,
            else => |e| posix.unexpectedErrno(e),
        };
    }
}

pub fn write(fd: posix.fd_t, buf: []const u8) !usize {
    while (true) {
        const rc = linux.write(fd, buf.ptr, buf.len);
        return switch (linux.errno(rc)) {
            .SUCCESS => rc,
            .AGAIN => error.WouldBlock,
            .BADF => unreachable,
            .INTR => continue,
            .IO => error.InputOutput,
            .NOSPC => error.NoSpaceLeft,
            .PIPE => error.BrokenPipe,
            .NOMEM => error.SystemResources,
            else => |e| posix.unexpectedErrno(e),
        };
    }
}

pub const Sink = enum { socket, pipe, other };

pub fn sinkOf(fd: posix.fd_t) Sink {
    var st = std.mem.zeroes(linux.Statx);
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st)) != .SUCCESS) return .other;
    if (linux.S.ISSOCK(st.mode)) return .socket;
    if (linux.S.ISFIFO(st.mode)) return .pipe;
    return .other;
}

pub fn sendNoWait(fd: posix.fd_t, buf: []const u8) !usize {
    return sendto(fd, buf, linux.MSG.DONTWAIT, null, 0);
}

/// O_NONBLOCK set on `fd` itself would reach everyone who shares its open file.
pub fn reopenNoWait(fd: posix.fd_t) !posix.fd_t {
    var buf: [32]u8 = undefined;
    const path = std.mem.printSentinel(&buf, "/proc/self/fd/{d}", .{fd}, 0) catch unreachable;
    const rc = linux.open(path, .{ .ACCMODE = .WRONLY, .NONBLOCK = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.Unavailable;
    return @intCast(rc);
}

/// Takes the kernel's `linux.sigset_t`, not `posix.sigset_t`: linking libc
/// widens the posix one to glibc's 128 bytes, which is not the kernel ABI.
pub fn signalfd(fd: posix.fd_t, mask: *const linux.sigset_t, flags: u32) !posix.fd_t {
    const rc = linux.signalfd(fd, mask, flags);
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .BADF, .INVAL => unreachable,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NODEV, .NOMEM => error.SystemResources,
        else => |e| posix.unexpectedErrno(e),
    };
}
