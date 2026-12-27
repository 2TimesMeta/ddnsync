const std = @import("std");
const Io = std.Io;

pub const config_mode: Io.File.Permissions = .fromMode(0o600);
pub const log_mode: Io.File.Permissions = .fromMode(0o600);

pub fn ensureParentDir(io: Io, path: []const u8) !void {
    const dir = std.fs.path.dirname(path) orelse return;
    if (dir.len == 0 or std.mem.eql(u8, dir, ".")) return;
    try Io.Dir.cwd().createDirPath(io, dir);
}

pub fn readFile(io: Io, alloc: std.mem.Allocator, path: []const u8, max: usize) ![]u8 {
    return Io.Dir.cwd().readFileAlloc(io, path, alloc, Io.Limit.limited(max));
}

pub fn deleteIfExists(io: Io, path: []const u8) void {
    Io.Dir.cwd().deleteFile(io, path) catch {};
}

/// Write a file atomically via a sibling temporary file and rename.
pub fn writeFileAtomic(io: Io, path: []const u8, data: []const u8, mode: Io.File.Permissions) !void {
    try ensureParentDir(io, path);
    var tmp_buf: [4096]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{path});
    deleteIfExists(io, tmp);
    {
        var file = try Io.Dir.cwd().createFile(io, tmp, .{
            .truncate = true,
            .permissions = mode,
        });
        defer file.close(io);
        try file.writeStreamingAll(io, data);
        try file.sync(io);
    }
    const cwd = Io.Dir.cwd();
    if (std.fs.path.isAbsolute(tmp) and std.fs.path.isAbsolute(path)) {
        try Io.Dir.renameAbsolute(tmp, path, io);
    } else {
        try cwd.rename(tmp, cwd, path, io);
    }
}

pub fn nowSecs(io: Io) i64 {
    return Io.Timestamp.now(io, .real).toSeconds();
}

pub fn formatUtc(unix_secs: i64, buf: []u8) []const u8 {
    const secs: u64 = if (unix_secs > 0) @intCast(unix_secs) else 0;
    const es: std.time.epoch.EpochSeconds = .{ .secs = secs };
    const day = es.getEpochDay();
    const yd = day.calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        yd.year,
        @backingInt(md.month),
        md.day_index + 1,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    }) catch "????-??-??T??:??:??Z";
}

pub fn writeStdout(io: Io, bytes: []const u8) !void {
    try Io.File.stdout().writeStreamingAll(io, bytes);
}

pub fn writeStderr(io: Io, bytes: []const u8) !void {
    try Io.File.stderr().writeStreamingAll(io, bytes);
}

pub fn writeStdoutJson(io: Io, alloc: std.mem.Allocator, value: anytype) !void {
    const text = try std.json.Stringify.valueAlloc(alloc, value, .{});
    try writeStdout(io, text);
    try writeStdout(io, "\n");
}

pub fn writeStderrJson(io: Io, alloc: std.mem.Allocator, value: anytype) !void {
    const text = try std.json.Stringify.valueAlloc(alloc, value, .{});
    try writeStderr(io, text);
    try writeStderr(io, "\n");
}
