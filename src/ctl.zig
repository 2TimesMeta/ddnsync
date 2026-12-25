const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Shared = struct {
    update_requested: std.atomic.Value(bool) = .init(false),
    reload_requested: std.atomic.Value(bool) = .init(false),
};

pub fn statePath(alloc: Allocator, runtime_dir: []const u8) ![]u8 {
    return std.fmt.allocPrint(alloc, "{s}/state.json", .{runtime_dir});
}

fn socketPath(alloc: Allocator, runtime_dir: []const u8) ![]u8 {
    return std.fmt.allocPrint(alloc, "{s}/control.sock", .{runtime_dir});
}

fn buildStatus(io: Io, alloc: Allocator, path: []const u8, running: bool) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);

    try out.appendSlice(alloc, if (running)
        "{\"ok\":true,\"running\":true,\"state\":"
    else
        "{\"ok\":true,\"running\":false,\"state\":");

    if (Io.Dir.cwd().readFileAlloc(io, path, alloc, Io.Limit.limited(1 << 20))) |state_raw| {
        try out.appendSlice(alloc, state_raw);
    } else |_| {
        try out.appendSlice(alloc, "null");
    }
    try out.append(alloc, '}');
    return try out.toOwnedSlice(alloc);
}

pub const Server = struct {
    io: Io,
    gpa: Allocator,
    socket_path: []const u8,
    state_path: []const u8,
    shared: *Shared,
    listener: Io.net.Server,

    pub fn init(
        io: Io,
        gpa: Allocator,
        runtime_dir: []const u8,
        state_path: []const u8,
        shared: *Shared,
    ) !Server {
        try Io.Dir.cwd().createDirPath(io, runtime_dir);
        Io.Dir.cwd().setFilePermissions(io, runtime_dir, Io.File.Permissions.fromMode(0o700), .{}) catch {};
        const sp = try socketPath(gpa, runtime_dir);
        Io.Dir.cwd().deleteFile(io, sp) catch {};
        const address = try Io.net.UnixAddress.init(sp);
        const listener = try address.listen(io, .{});
        Io.Dir.cwd().setFilePermissions(io, sp, Io.File.Permissions.fromMode(0o600), .{}) catch {};

        return .{
            .io = io,
            .gpa = gpa,
            .socket_path = sp,
            .state_path = state_path,
            .shared = shared,
            .listener = listener,
        };
    }

    pub fn start(self: *Server) !std.Thread {
        return std.Thread.spawn(.{}, serve, .{self});
    }

    fn serve(self: *Server) void {
        while (true) {
            var stream = self.listener.accept(self.io) catch continue;
            defer stream.close(self.io);
            self.handle(stream) catch {};
        }
    }

    fn handle(self: *Server, stream: Io.net.Stream) !void {
        var read_buffer: [512]u8 = undefined;
        var reader = stream.reader(self.io, &read_buffer);
        const line = try reader.interface.takeDelimiterInclusive('\n');
        const command = std.mem.trim(u8, line, " \t\r\n");

        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const alloc = arena.allocator();

        const response: []const u8 = if (std.mem.eql(u8, command, "status"))
            try buildStatus(self.io, alloc, self.state_path, true)
        else if (std.mem.eql(u8, command, "reload")) blk: {
            self.shared.reload_requested.store(true, .seq_cst);
            break :blk "{\"ok\":true,\"accepted\":true}";
        } else if (std.mem.eql(u8, command, "update")) blk: {
            self.shared.update_requested.store(true, .seq_cst);
            break :blk "{\"ok\":true,\"accepted\":true}";
        } else if (std.mem.eql(u8, command, "ping"))
            "{\"ok\":true}"
        else
            "{\"ok\":false,\"code\":\"UnknownCommand\",\"error\":\"未知命令\"}";

        var write_buffer: [4096]u8 = undefined;
        var writer = stream.writer(self.io, &write_buffer);
        try writer.interface.writeAll(response);
        try writer.interface.writeAll("\n");
        try writer.interface.flush();
    }
};

fn sendCommand(
    io: Io,
    alloc: Allocator,
    runtime_dir: []const u8,
    command: []const u8,
) ![]u8 {
    const sp = try socketPath(alloc, runtime_dir);
    const address = try Io.net.UnixAddress.init(sp);
    var stream = try address.connect(io);
    defer stream.close(io);

    var write_buffer: [128]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    try writer.interface.writeAll(command);
    try writer.interface.writeAll("\n");
    try writer.interface.flush();

    var read_buffer: [64 * 1024]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    const line = try reader.interface.takeDelimiterInclusive('\n');
    return try alloc.dupe(u8, std.mem.trimEnd(u8, line, "\r\n"));
}

pub fn trigger(io: Io, alloc: Allocator, runtime_dir: []const u8, command: []const u8) ![]u8 {
    return sendCommand(io, alloc, runtime_dir, command) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.DaemonUnavailable,
    };
}

pub fn notifyReload(io: Io, alloc: Allocator, runtime_dir: []const u8) bool {
    _ = sendCommand(io, alloc, runtime_dir, "reload") catch return false;
    return true;
}

pub fn status(io: Io, alloc: Allocator, runtime_dir: []const u8) ![]u8 {
    if (sendCommand(io, alloc, runtime_dir, "status")) |response| {
        return response;
    } else |err| {
        if (err == error.OutOfMemory) return err;
    }
    const path = try statePath(alloc, runtime_dir);
    return buildStatus(io, alloc, path, false);
}
