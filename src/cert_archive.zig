const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const config = @import("config.zig");
const cert_manager = @import("cert_manager.zig");
const util = @import("util.zig");

const max_archive_file_size = 4 << 20;

pub const Archive = struct {
    filename: []u8,
    bytes: []u8,
};

const ArchiveFile = struct {
    name: []const u8,
    mode: u32,
    required: bool,
};

const archive_files = [_]ArchiveFile{
    .{ .name = "fullchain.pem", .mode = 0o644, .required = true },
    .{ .name = "privkey.pem", .mode = 0o600, .required = true },
    .{ .name = "cert.pem", .mode = 0o644, .required = false },
    .{ .name = "chain.pem", .mode = 0o644, .required = false },
    .{ .name = "meta.json", .mode = 0o644, .required = false },
};

pub fn archiveFilename(
    allocator: Allocator,
    primary_domain: []const u8,
    task_id: []const u8,
) ![]u8 {
    const domain_dir = try cert_manager.certificateDomainDirName(allocator, primary_domain);
    return std.fmt.allocPrint(allocator, "{s}_{s}.tar.gz", .{ domain_dir, task_id });
}

/// Build a tar.gz containing the certificate files of one task. The archive is
/// generated in memory for the short-lived CLI download command; no files or
/// pointers are retained by the daemon.
pub fn buildTaskArchive(
    allocator: Allocator,
    io: Io,
    config_path: []const u8,
    task: *const config.CertificateTask,
) !Archive {
    const primary_domain = try cert_manager.primaryCertificateDomain(task);
    try cert_manager.migrateLegacyCertificateDir(io, allocator, config_path, primary_domain, task.id);
    const dir = try cert_manager.certificateDir(allocator, config_path, primary_domain, task.id);
    const filename = try archiveFilename(allocator, primary_domain, task.id);

    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var output: Io.Writer.Allocating = try .initCapacity(allocator, 64 * 1024);
    defer output.deinit();
    var gzip = try std.compress.flate.Compress.init(&output.writer, &window, .gzip, .default);
    var tar: std.tar.Writer = .{ .underlying_writer = &gzip.writer };

    for (archive_files) |file| {
        const path = try std.fs.path.join(allocator, &.{ dir, file.name });
        const content = util.readFile(io, allocator, path, max_archive_file_size) catch |err| switch (err) {
            error.FileNotFound => {
                if (file.required) return error.CertificateArchiveUnavailable;
                continue;
            },
            else => return err,
        };
        try tar.writeFileBytes(file.name, content, .{ .mode = file.mode, .mtime = 0 });
    }
    try tar.finishPedantically();
    try gzip.finish();

    return .{
        .filename = filename,
        .bytes = try allocator.dupe(u8, output.written()),
    };
}

test "certificate archive names and contents" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const config_path = try std.fmt.allocPrint(
        allocator,
        ".zig-cache/tmp/{s}/config.json",
        .{tmp.sub_path[0..]},
    );
    const domains = [_][]const u8{ "Example.COM", "*.example.com" };
    const task = config.CertificateTask{
        .id = "55a082f511232add",
        .domains = &domains,
    };
    try std.testing.expectEqualStrings(
        "example_com_55a082f511232add.tar.gz",
        try archiveFilename(allocator, "Example.COM", task.id),
    );
    try std.testing.expectError(
        error.CertificateArchiveUnavailable,
        buildTaskArchive(allocator, io, config_path, &task),
    );

    try util.writeFileAtomic(
        io,
        try cert_manager.fullchainPath(allocator, config_path, "Example.COM", task.id),
        "FULLCHAIN",
        Io.File.Permissions.fromMode(0o644),
    );
    try util.writeFileAtomic(
        io,
        try cert_manager.privkeyPath(allocator, config_path, "Example.COM", task.id),
        "PRIVATE-KEY",
        Io.File.Permissions.fromMode(0o600),
    );
    const archive = try buildTaskArchive(allocator, io, config_path, &task);
    try std.testing.expectEqualStrings("example_com_55a082f511232add.tar.gz", archive.filename);
    try std.testing.expect(archive.bytes.len > 10);
    // gzip magic.
    try std.testing.expectEqual(@as(u8, 0x1f), archive.bytes[0]);
    try std.testing.expectEqual(@as(u8, 0x8b), archive.bytes[1]);
}
