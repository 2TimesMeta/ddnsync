const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const posix = std.posix;

/// Wraps a `std.Io` instance on Linux + libc so file/directory stat, length,
/// recursive directory creation, and permission helpers use libc `fstat`/`fstatat`/
/// `mkdirat`/`fchmodat` instead of Zig 0.17 `std.Io.Threaded`'s unconditional
/// `statx()` syscall (Linux 4.11+).
///
/// musl's `fstat`/`fstatat` automatically falls back from `statx` to `fstatat64`/
/// `newfstatat`/`fstat64` on `ENOSYS`, keeping full compatibility with older
/// router kernels such as Linux 4.1 (HND AX/AC) and Linux 4.4 (QCA AX89X).
pub const CompatIo = struct {
    base: Io,
    vtable: Io.VTable,

    pub fn init(base: Io) CompatIo {
        var vtable = base.vtable.*;
        if (builtin.os.tag == .linux and builtin.link_libc) {
            vtable.dirCreateDirPath = dirCreateDirPath;
            vtable.dirCreateDirPathOpen = dirCreateDirPathOpen;
            vtable.dirStat = dirStat;
            vtable.dirStatFile = dirStatFile;
            vtable.dirSetFilePermissions = dirSetFilePermissions;
            vtable.fileStat = fileStat;
            vtable.fileLength = fileLength;
        }
        return .{
            .base = base,
            .vtable = vtable,
        };
    }

    pub fn io(self: *const CompatIo) Io {
        if (builtin.os.tag == .linux and builtin.link_libc) {
            return .{
                .userdata = self.base.userdata,
                .vtable = &self.vtable,
            };
        }
        return self.base;
    }
};

const CStat = extern struct {
    ino: u64,
    nlink: u64,
    size: u64,
    blksize: u64,
    mode: u32,
    atime_sec: i64,
    atime_nsec: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
};

extern "c" fn ddnsync_fstat(fd: c_int, out: *CStat) c_int;
extern "c" fn ddnsync_fstatat(dirfd: c_int, path: [*:0]const u8, follow_symlinks: c_int, out: *CStat) c_int;

const openat_sym = if (posix.lfs64_abi) posix.system.openat64 else posix.system.openat;

fn pathToPosix(path: []const u8, buf: *[posix.PATH_MAX]u8) error{ BadPathName, NameTooLong }![:0]const u8 {
    if (path.len >= buf.len) return error.NameTooLong;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.BadPathName;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return buf[0..path.len :0];
}

fn timestampFromParts(sec: i64, nsec: i64) Io.Timestamp {
    const total: i96 = @as(i96, sec) * std.time.ns_per_s + @as(i96, nsec);
    return .{ .nanoseconds = total };
}

fn kindFromMode(mode: u32) File.Kind {
    const m: posix.mode_t = @intCast(mode);
    return switch (m & posix.S.IFMT) {
        posix.S.IFBLK => .block_device,
        posix.S.IFCHR => .character_device,
        posix.S.IFDIR => .directory,
        posix.S.IFIFO => .named_pipe,
        posix.S.IFLNK => .sym_link,
        posix.S.IFREG => .file,
        posix.S.IFSOCK => .unix_domain_socket,
        else => .unknown,
    };
}

fn statToIo(st: *const CStat) File.Stat {
    return .{
        .inode = @intCast(st.ino),
        .nlink = @intCast(st.nlink),
        .size = st.size,
        .permissions = .fromMode(@intCast(st.mode)),
        .kind = kindFromMode(st.mode),
        .atime = timestampFromParts(st.atime_sec, st.atime_nsec),
        .mtime = timestampFromParts(st.mtime_sec, st.mtime_nsec),
        .ctime = timestampFromParts(st.ctime_sec, st.ctime_nsec),
        .block_size = @intCast(st.blksize),
    };
}

fn errnoFromNeg(rc: c_int) posix.E {
    return @enumFromInt(@as(u16, @intCast(-rc)));
}

fn cFstat(fd: posix.fd_t) File.StatError!CStat {
    var st = std.mem.zeroes(CStat);
    const rc = ddnsync_fstat(fd, &st);
    if (rc == 0) return st;
    return switch (errnoFromNeg(rc)) {
        .NOMEM => error.SystemResources,
        .ACCES => error.AccessDenied,
        else => |err| posix.unexpectedErrno(err),
    };
}

fn cFstatat(dir_fd: posix.fd_t, sub_path: [:0]const u8, follow_symlinks: bool) Dir.StatFileError!CStat {
    var st = std.mem.zeroes(CStat);
    const rc = ddnsync_fstatat(dir_fd, sub_path, if (follow_symlinks) 1 else 0, &st);
    if (rc == 0) return st;
    return switch (errnoFromNeg(rc)) {
        .NOMEM => error.SystemResources,
        .ACCES => error.AccessDenied,
        .PERM => error.PermissionDenied,
        .NAMETOOLONG => error.NameTooLong,
        .LOOP => error.SymLinkLoop,
        .NOENT => error.FileNotFound,
        .NOTDIR => error.FileNotFound,
        .ILSEQ => error.BadPathName,
        else => |err| posix.unexpectedErrno(err),
    };
}

fn dirStat(_: ?*anyopaque, dir: Dir) Dir.StatError!Dir.Stat {
    const st = try cFstat(dir.handle);
    return statToIo(&st);
}

fn dirStatFile(
    _: ?*anyopaque,
    dir: Dir,
    sub_path: []const u8,
    options: Dir.StatFileOptions,
) Dir.StatFileError!File.Stat {
    var path_buf: [posix.PATH_MAX]u8 = undefined;
    const path_z = try pathToPosix(sub_path, &path_buf);
    const st = try cFstatat(dir.handle, path_z, options.follow_symlinks);
    return statToIo(&st);
}

fn fileStat(_: ?*anyopaque, file: File) File.StatError!File.Stat {
    const st = try cFstat(file.handle);
    return statToIo(&st);
}

fn fileLength(_: ?*anyopaque, file: File) File.LengthError!u64 {
    const st = cFstat(file.handle) catch |err| switch (err) {
        error.AccessDenied => return error.Unexpected,
        else => |e| return e,
    };
    return st.size;
}

fn mkdirOne(dir_fd: posix.fd_t, sub_path: []const u8, mode: posix.mode_t) Dir.CreateDirPathError!void {
    var path_buf: [posix.PATH_MAX]u8 = undefined;
    const path_z = try pathToPosix(sub_path, &path_buf);
    while (true) {
        switch (posix.errno(std.c.mkdirat(dir_fd, path_z, mode))) {
            .SUCCESS => return,
            .INTR => continue,
            .ACCES => return error.AccessDenied,
            .PERM => return error.PermissionDenied,
            .DQUOT => return error.DiskQuota,
            .EXIST => return error.PathAlreadyExists,
            .LOOP => return error.SymLinkLoop,
            .MLINK => return error.LinkQuotaExceeded,
            .NAMETOOLONG => return error.NameTooLong,
            .NOENT => return error.FileNotFound,
            .NOMEM => return error.SystemResources,
            .NOSPC => return error.NoSpaceLeft,
            .NOTDIR => return error.NotDir,
            .ROFS => return error.ReadOnlyFileSystem,
            .ILSEQ => return error.BadPathName,
            else => |err| return posix.unexpectedErrno(err),
        }
    }
}

fn pathIsDir(dir_fd: posix.fd_t, sub_path: []const u8) Dir.CreateDirPathError!bool {
    var path_buf: [posix.PATH_MAX]u8 = undefined;
    const path_z = try pathToPosix(sub_path, &path_buf);
    const st = cFstatat(dir_fd, path_z, false) catch |err| switch (err) {
        error.SystemResources => return error.SystemResources,
        error.AccessDenied => return error.AccessDenied,
        error.PermissionDenied => return error.PermissionDenied,
        error.NameTooLong => return error.NameTooLong,
        error.SymLinkLoop => return error.SymLinkLoop,
        error.FileNotFound => return error.FileNotFound,
        error.BadPathName => return error.BadPathName,
        else => return error.Unexpected,
    };
    return posix.S.ISDIR(@intCast(st.mode));
}

fn dirCreateDirPath(
    _: ?*anyopaque,
    dir: Dir,
    sub_path: []const u8,
    permissions: Dir.Permissions,
) Dir.CreateDirPathError!Dir.CreatePathStatus {
    const mode: posix.mode_t = permissions.toMode();
    var it = Dir.path.componentIterator(sub_path);
    var status: Dir.CreatePathStatus = .existed;
    var component = it.last() orelse return error.BadPathName;
    while (true) {
        if (mkdirOne(dir.handle, component.path, mode)) |_| {
            status = .created;
        } else |err| switch (err) {
            error.PathAlreadyExists => {
                if (!(try pathIsDir(dir.handle, component.path))) return error.NotDir;
            },
            error.FileNotFound => |e| {
                component = it.previous() orelse return e;
                continue;
            },
            else => |e| return e,
        }
        component = it.next() orelse return status;
    }
}

fn openDirOne(dir: Dir, sub_path: []const u8, options: Dir.OpenOptions) Dir.CreateDirPathOpenError!Dir {
    var path_buf: [posix.PATH_MAX]u8 = undefined;
    const path_z = try pathToPosix(sub_path, &path_buf);
    const flags: posix.O = .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = !options.follow_symlinks,
        .DIRECTORY = true,
        .CLOEXEC = true,
    };
    while (true) {
        const rc = openat_sym(dir.handle, path_z, flags, @as(posix.mode_t, 0));
        switch (posix.errno(rc)) {
            .SUCCESS => return .{ .handle = @intCast(rc) },
            .INTR => continue,
            .ACCES => return error.AccessDenied,
            .PERM => return error.PermissionDenied,
            .LOOP => return error.SymLinkLoop,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NAMETOOLONG => return error.NameTooLong,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NOENT => return error.FileNotFound,
            .NOMEM => return error.SystemResources,
            .NOTDIR => return error.NotDir,
            .ILSEQ => return error.BadPathName,
            else => |err| return posix.unexpectedErrno(err),
        }
    }
}

fn dirCreateDirPathOpen(
    userdata: ?*anyopaque,
    dir: Dir,
    sub_path: []const u8,
    permissions: Dir.Permissions,
    options: Dir.OpenOptions,
) Dir.CreateDirPathOpenError!Dir {
    return openDirOne(dir, sub_path, options) catch |err| switch (err) {
        error.FileNotFound => {
            _ = try dirCreateDirPath(userdata, dir, sub_path, permissions);
            return openDirOne(dir, sub_path, options);
        },
        else => |e| return e,
    };
}

fn dirSetFilePermissions(
    _: ?*anyopaque,
    dir: Dir,
    sub_path: []const u8,
    permissions: File.Permissions,
    options: Dir.SetFilePermissionsOptions,
) Dir.SetFilePermissionsError!void {
    if (@sizeOf(File.Permissions) == 0) return;
    var path_buf: [posix.PATH_MAX]u8 = undefined;
    const path_z = try pathToPosix(sub_path, &path_buf);

    if (!options.follow_symlinks) {
        const st = cFstatat(dir.handle, path_z, false) catch |err| switch (err) {
            error.AccessDenied => return error.AccessDenied,
            error.PermissionDenied => return error.PermissionDenied,
            error.SymLinkLoop => return error.SymLinkLoop,
            error.FileNotFound => return error.FileNotFound,
            error.NameTooLong => return error.NameTooLong,
            error.BadPathName => return error.BadPathName,
            error.SystemResources => return error.SystemResources,
            else => return error.Unexpected,
        };
        if (posix.S.ISLNK(@intCast(st.mode))) return error.OperationUnsupported;
    }

    const mode: posix.mode_t = permissions.toMode();
    while (true) {
        switch (posix.errno(std.c.fchmodat(dir.handle, path_z, mode, 0))) {
            .SUCCESS => return,
            .INTR => continue,
            .ACCES => return error.AccessDenied,
            .IO => return error.InputOutput,
            .LOOP => return error.SymLinkLoop,
            .NOENT => return error.FileNotFound,
            .NOMEM => return error.SystemResources,
            .NOTDIR => return error.FileNotFound,
            .OPNOTSUPP => return error.OperationUnsupported,
            .PERM => return error.PermissionDenied,
            .ROFS => return error.ReadOnlyFileSystem,
            .NAMETOOLONG => return error.NameTooLong,
            .ILSEQ => return error.BadPathName,
            else => |err| return posix.unexpectedErrno(err),
        }
    }
}

test "compat io supports recursive createDirPath, stat, length, and permissions" {
    var compat = CompatIo.init(std.testing.io);
    const io = compat.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "a/b/c");
    try tmp.dir.createDirPath(io, "a/b/c");

    var opened = try tmp.dir.createDirPathOpen(io, "d/e", .{});
    opened.close(io);

    var f = try tmp.dir.createFile(io, "a/b/c/test.txt", .{});
    try f.writeStreamingAll(io, "hello");
    try std.testing.expectEqual(@as(u64, 5), try f.length(io));
    const st = try f.stat(io);
    try std.testing.expectEqual(@as(u64, 5), st.size);
    try std.testing.expectEqual(File.Kind.file, st.kind);
    f.close(io);

    const fst = try tmp.dir.statFile(io, "a/b/c/test.txt", .{});
    try std.testing.expectEqual(@as(u64, 5), fst.size);
    try tmp.dir.setFilePermissions(io, "a/b/c/test.txt", .fromMode(0o600), .{});
    const fst2 = try tmp.dir.statFile(io, "a/b/c/test.txt", .{});
    try std.testing.expectEqual(@as(posix.mode_t, 0o600), fst2.permissions.toMode() & 0o777);
}
