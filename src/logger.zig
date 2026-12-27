const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const util = @import("util.zig");

pub const Level = enum(u8) {
    info = 0,
    warn = 1,
    err = 2,
};

pub const default_level_name = "info";
pub const default_max_kb: u32 = 512;
pub const default_keep: u32 = 2;
pub const max_kb_limit: u32 = 4096;
pub const max_keep_limit: u32 = 9;

pub fn parseLevel(text: []const u8) ?Level {
    if (std.ascii.eqlIgnoreCase(text, "info")) return .info;
    if (std.ascii.eqlIgnoreCase(text, "warn")) return .warn;
    if (std.ascii.eqlIgnoreCase(text, "error")) return .err;
    return null;
}

fn openPath(io: Io, path: []const u8) ?Io.File {
    if (path.len == 0) return null;
    util.ensureParentDir(io, path) catch {};
    return Io.Dir.cwd().createFile(io, path, .{
        .truncate = false,
        .permissions = util.log_mode,
    }) catch null;
}

pub const Logger = struct {
    io: Io,
    gpa: Allocator,
    file: ?Io.File,
    path: []const u8,
    level: Level,
    max_kb: u32,
    keep: u32,
    mutex: Io.Mutex = .init,

    pub fn init(io: Io, gpa: Allocator, path: []const u8) Logger {
        return .{
            .io = io,
            .gpa = gpa,
            .file = openPath(io, path),
            .path = path,
            .level = .info,
            .max_kb = default_max_kb,
            .keep = default_keep,
        };
    }

    pub fn deinit(self: *Logger) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.file) |file| file.close(self.io);
        self.file = null;
    }

    pub fn configure(self: *Logger, level_name: []const u8, max_kb: u32, keep: u32) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.level = parseLevel(level_name) orelse .info;
        self.max_kb = @min(max_kb, max_kb_limit);
        self.keep = @min(keep, max_keep_limit);
    }

    pub fn info(self: *Logger, comptime fmt: []const u8, args: anytype) void {
        self.log(.info, fmt, args);
    }

    pub fn warn(self: *Logger, comptime fmt: []const u8, args: anytype) void {
        self.log(.warn, fmt, args);
    }

    pub fn err(self: *Logger, comptime fmt: []const u8, args: anytype) void {
        self.log(.err, fmt, args);
    }

    fn log(self: *Logger, severity: Level, comptime fmt: []const u8, args: anytype) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (@backingInt(severity) < @backingInt(self.level)) return;

        var ts_buf: [32]u8 = undefined;
        const ts = util.formatUtc(util.nowSecs(self.io), &ts_buf);

        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        const label = switch (severity) {
            .info => "INFO",
            .warn => "WARN",
            .err => "ERROR",
        };
        out.writer.print("{s} [{s}] ", .{ ts, label }) catch return;
        out.writer.print(fmt, args) catch return;
        out.writer.writeAll("\n") catch return;

        self.writeLine(out.written());
    }

    fn writeLine(self: *Logger, line: []const u8) void {
        const file = self.file orelse {
            util.writeStderr(self.io, line) catch {};
            return;
        };
        const end = file.length(self.io) catch {
            util.writeStderr(self.io, line) catch {};
            return;
        };

        if (self.max_kb > 0) {
            const limit: u64 = @as(u64, self.max_kb) * 1024;
            if (end > 0 and end + @as(u64, line.len) > limit) {
                self.rotate() catch {};
                const current = self.file orelse {
                    util.writeStderr(self.io, line) catch {};
                    return;
                };
                const start = current.length(self.io) catch 0;
                current.writePositionalAll(self.io, line, start) catch {
                    util.writeStderr(self.io, line) catch {};
                };
                return;
            }
        }

        file.writePositionalAll(self.io, line, end) catch {
            util.writeStderr(self.io, line) catch {};
        };
    }

    fn rotate(self: *Logger) !void {
        if (self.path.len == 0) return;
        if (self.file) |file| file.close(self.io);
        self.file = null;
        defer self.reopen();

        const cwd = Io.Dir.cwd();
        if (self.keep == 0) {
            cwd.deleteFile(self.io, self.path) catch |e| switch (e) {
                error.FileNotFound => {},
                else => return e,
            };
            return;
        }

        var old_buf: [Io.Dir.max_path_bytes]u8 = undefined;
        var new_buf: [Io.Dir.max_path_bytes]u8 = undefined;

        // Remove stale backups when the keep count was reduced.
        var stale_index: u32 = self.keep + 1;
        while (stale_index <= max_keep_limit) : (stale_index += 1) {
            const stale = std.fmt.bufPrint(&old_buf, "{s}.{d}", .{ self.path, stale_index }) catch break;
            cwd.deleteFile(self.io, stale) catch {};
        }

        const oldest = try std.fmt.bufPrint(&old_buf, "{s}.{d}", .{ self.path, self.keep });
        cwd.deleteFile(self.io, oldest) catch {};

        var index: u32 = self.keep;
        while (index > 1) : (index -= 1) {
            const source = try std.fmt.bufPrint(&old_buf, "{s}.{d}", .{ self.path, index - 1 });
            const dest = try std.fmt.bufPrint(&new_buf, "{s}.{d}", .{ self.path, index });
            cwd.rename(source, cwd, dest, self.io) catch |e| switch (e) {
                error.FileNotFound => {},
                else => return e,
            };
        }

        const first = try std.fmt.bufPrint(&new_buf, "{s}.1", .{self.path});
        cwd.rename(self.path, cwd, first, self.io) catch |e| switch (e) {
            error.FileNotFound => {},
            else => return e,
        };
    }

    fn reopen(self: *Logger) void {
        self.file = openPath(self.io, self.path);
    }
};

const testing = std.testing;

fn testLogPath(alloc: Allocator, tmp: *testing.TmpDir) ![]u8 {
    return std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/test.log", .{tmp.sub_path[0..]});
}

test "logger filters messages below configured level" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const path = try testLogPath(testing.allocator, &tmp);
    defer testing.allocator.free(path);

    var logger = Logger.init(io, testing.allocator, path);
    defer logger.deinit();
    logger.configure("warn", 512, 2);

    logger.info("filtered message", .{});
    logger.warn("kept warning", .{});
    logger.err("kept error", .{});

    const content = try Io.Dir.cwd().readFileAlloc(io, path, testing.allocator, Io.Limit.limited(1 << 20));
    defer testing.allocator.free(content);
    try testing.expect(std.mem.indexOf(u8, content, "filtered message") == null);
    try testing.expect(std.mem.indexOf(u8, content, "kept warning") != null);
    try testing.expect(std.mem.indexOf(u8, content, "kept error") != null);
}

test "logger rotates files and keeps configured backups" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const path = try testLogPath(testing.allocator, &tmp);
    defer testing.allocator.free(path);

    var logger = Logger.init(io, testing.allocator, path);
    defer logger.deinit();
    logger.configure("info", 1, 2);

    var line_a: [600]u8 = undefined;
    line_a[0] = 'A';
    @memset(line_a[1..], ' ');
    var line_b: [600]u8 = undefined;
    line_b[0] = 'B';
    @memset(line_b[1..], ' ');
    var line_c: [600]u8 = undefined;
    line_c[0] = 'C';
    @memset(line_c[1..], ' ');
    var line_d: [600]u8 = undefined;
    line_d[0] = 'D';
    @memset(line_d[1..], ' ');

    logger.info("{s}", .{line_a});
    logger.info("{s}", .{line_b});
    const p3 = try std.fmt.allocPrint(testing.allocator, "{s}.3", .{path});
    defer testing.allocator.free(p3);
    try testing.expectError(error.FileNotFound, Io.Dir.cwd().openFile(io, p3, .{}));

    logger.info("{s}", .{line_c});
    logger.info("{s}", .{line_d});

    const current = try Io.Dir.cwd().readFileAlloc(io, path, testing.allocator, Io.Limit.limited(1 << 20));
    defer testing.allocator.free(current);
    const backup1_path = try std.fmt.allocPrint(testing.allocator, "{s}.1", .{path});
    defer testing.allocator.free(backup1_path);
    const backup1 = try Io.Dir.cwd().readFileAlloc(io, backup1_path, testing.allocator, Io.Limit.limited(1 << 20));
    defer testing.allocator.free(backup1);
    const backup2_path = try std.fmt.allocPrint(testing.allocator, "{s}.2", .{path});
    defer testing.allocator.free(backup2_path);
    const backup2 = try Io.Dir.cwd().readFileAlloc(io, backup2_path, testing.allocator, Io.Limit.limited(1 << 20));
    defer testing.allocator.free(backup2);

    try testing.expect(std.mem.indexOfScalar(u8, current, 'D') != null);
    try testing.expect(std.mem.indexOfScalar(u8, current, 'C') == null);
    try testing.expect(std.mem.indexOfScalar(u8, backup1, 'C') != null);
    try testing.expect(std.mem.indexOfScalar(u8, backup1, 'B') == null);
    try testing.expect(std.mem.indexOfScalar(u8, backup2, 'B') != null);
    try testing.expect(std.mem.indexOfScalar(u8, backup2, 'A') == null);
    try testing.expectError(error.FileNotFound, Io.Dir.cwd().openFile(io, p3, .{}));
}
