const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const util = @import("util.zig");

pub const Logger = struct {
    io: Io,
    gpa: Allocator,
    file: ?Io.File,

    pub fn init(io: Io, gpa: Allocator, path: []const u8) Logger {
        var file: ?Io.File = null;
        if (path.len > 0) {
            util.ensureParentDir(io, path) catch {};
            if (Io.Dir.cwd().createFile(io, path, .{
                .truncate = false,
                .permissions = util.log_mode,
            })) |opened| {
                file = opened;
            } else |_| {}
        }
        return .{ .io = io, .gpa = gpa, .file = file };
    }

    pub fn deinit(self: *Logger) void {
        if (self.file) |file| file.close(self.io);
        self.file = null;
    }

    pub fn info(self: *Logger, comptime fmt: []const u8, args: anytype) void {
        self.log("INFO", fmt, args);
    }

    pub fn warn(self: *Logger, comptime fmt: []const u8, args: anytype) void {
        self.log("WARN", fmt, args);
    }

    pub fn err(self: *Logger, comptime fmt: []const u8, args: anytype) void {
        self.log("ERROR", fmt, args);
    }

    fn log(self: *Logger, level: []const u8, comptime fmt: []const u8, args: anytype) void {
        var ts_buf: [32]u8 = undefined;
        const ts = util.formatUtc(util.nowSecs(self.io), &ts_buf);

        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        out.writer.print("{s} [{s}] ", .{ ts, level }) catch return;
        out.writer.print(fmt, args) catch return;
        out.writer.writeAll("\n") catch return;

        const line = out.written();
        if (self.file) |file| {
            const end = file.length(self.io) catch {
                util.writeStderr(self.io, line) catch {};
                return;
            };
            file.writePositionalAll(self.io, line, end) catch {
                util.writeStderr(self.io, line) catch {};
                return;
            };
        } else {
            util.writeStderr(self.io, line) catch {};
        }
    }
};
