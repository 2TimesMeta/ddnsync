const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const config = @import("config.zig");
const cert_ca = @import("cert_ca.zig");
const cert_manager = @import("cert_manager.zig");
const http = @import("http.zig");
const util = @import("util.zig");
const Logger = @import("logger.zig").Logger;

pub const auto_check_interval_secs: i64 = 3600;
pub const initial_check_delay_secs: i64 = 30;
const poll_interval_secs: u64 = 2;
const request_dir_name = "cert_requests";
const max_config_size = 1 << 20;
const private_mode = Io.File.Permissions.fromMode(0o600);
const private_dir_mode = Io.File.Permissions.fromMode(0o700);

fn isSafeTaskId(id: []const u8) bool {
    if (id.len == 0 or id.len > 64) return false;
    for (id) |ch| {
        if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_')) return false;
    }
    return true;
}

fn requestDir(allocator: Allocator, runtime_dir: []const u8) ![]u8 {
    return std.fs.path.join(allocator, &.{ runtime_dir, request_dir_name });
}

fn requestPath(allocator: Allocator, runtime_dir: []const u8, task_id: []const u8) ![]u8 {
    const dir = try requestDir(allocator, runtime_dir);
    return std.fs.path.join(allocator, &.{ dir, task_id });
}

fn ensureRequestDir(io: Io, runtime_dir: []const u8, allocator: Allocator) ![]u8 {
    const dir = try requestDir(allocator, runtime_dir);
    try Io.Dir.cwd().createDirPath(io, dir);
    Io.Dir.cwd().setFilePermissions(io, dir, private_dir_mode, .{}) catch {};
    return dir;
}

/// Queue a manual certificate issue/renewal for the daemon worker. The worker
/// polls the request directory and performs the issue asynchronously.
pub fn requestIssue(
    io: Io,
    allocator: Allocator,
    runtime_dir: []const u8,
    task_id: []const u8,
) !void {
    if (!isSafeTaskId(task_id)) return error.InvalidCertificateId;
    _ = try ensureRequestDir(io, runtime_dir, allocator);
    const path = try requestPath(allocator, runtime_dir, task_id);
    try util.writeFileAtomic(io, path, "request\n", private_mode);
}

fn listRequestFiles(
    io: Io,
    allocator: Allocator,
    runtime_dir: []const u8,
) ![][]const u8 {
    const dir_path = try requestDir(allocator, runtime_dir);
    var dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return &.{},
        else => return err,
    };
    defer dir.close(io);

    var names: std.ArrayList([]const u8) = .empty;
    var iterator = dir.iterate();
    while (try iterator.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (entry.name.len == 0 or entry.name[0] == '.') continue;
        if (!isSafeTaskId(entry.name)) continue;
        try names.append(allocator, try allocator.dupe(u8, entry.name));
    }
    return try names.toOwnedSlice(allocator);
}

fn loadConfig(io: Io, allocator: Allocator, path: []const u8) !config.Config {
    const raw = try util.readFile(io, allocator, path, max_config_size);
    return config.parseConfig(allocator, raw);
}

fn findTask(cfg: *const config.Config, id: []const u8) ?*const config.CertificateTask {
    for (cfg.certificates) |*task| {
        if (std.mem.eql(u8, task.id, id)) return task;
    }
    return null;
}

fn findDnsEntry(cfg: *const config.Config, id: []const u8) ?*const config.DnsEntry {
    for (cfg.dns) |*entry| {
        if (std.mem.eql(u8, entry.id, id)) return entry;
    }
    return null;
}

fn fingerprintHex(allocator: Allocator, digest: [32]u8) ![]u8 {
    const hex = std.fmt.bytesToHex(digest, .lower);
    return allocator.dupe(u8, &hex);
}

fn sameDomainList(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| {
        if (!std.mem.eql(u8, left, right)) return false;
    }
    return true;
}

fn statusEquivalent(a: *const cert_manager.TaskStatus, b: *const cert_manager.TaskStatus) bool {
    return std.mem.eql(u8, a.id, b.id) and
        std.mem.eql(u8, a.state, b.state) and
        std.mem.eql(u8, a.message, b.message) and
        std.mem.eql(u8, a.error_code, b.error_code) and
        a.last_attempt_at == b.last_attempt_at and
        a.last_success_at == b.last_success_at and
        a.not_before == b.not_before and
        a.not_after == b.not_after and
        std.mem.eql(u8, a.fingerprint_sha256, b.fingerprint_sha256) and
        sameDomainList(a.domains, b.domains) and
        std.mem.eql(u8, a.directory_url, b.directory_url) and
        std.mem.eql(u8, a.output_dir, b.output_dir) and
        std.mem.eql(u8, a.fullchain_path, b.fullchain_path) and
        std.mem.eql(u8, a.privkey_path, b.privkey_path) and
        std.mem.eql(u8, a.cert_path, b.cert_path) and
        std.mem.eql(u8, a.chain_path, b.chain_path);
}

fn buildStatus(
    allocator: Allocator,
    config_path: []const u8,
    task: *const config.CertificateTask,
    previous: ?cert_manager.TaskStatus,
    inspection: cert_manager.Inspection,
    now: i64,
) !cert_manager.TaskStatus {
    var status = cert_manager.TaskStatus{};
    status.id = task.id;
    status.domains = task.domains;
    if (cert_ca.find(task.ca)) |preset| {
        const directory_url = cert_ca.resolveDirectoryUrl(preset, task.staging, task.directory_url);
        if (directory_url.len > 0) status.directory_url = directory_url;
    }
    if (inspection.meta) |meta| {
        status.not_before = meta.not_before;
        status.not_after = meta.not_after;
        status.fingerprint_sha256 = meta.fingerprint_sha256;
        status.last_success_at = meta.issued_at;
        if (meta.domains.len > 0) status.domains = meta.domains;
        if (status.directory_url.len == 0) status.directory_url = meta.directory_url;
    } else if (inspection.info) |info| {
        status.not_before = @intCast(info.not_before);
        status.not_after = @intCast(info.not_after);
        status.fingerprint_sha256 = try fingerprintHex(allocator, info.fingerprint_sha256);
    }
    if (previous) |prev| {
        status.last_attempt_at = prev.last_attempt_at;
        if (status.last_success_at == 0) status.last_success_at = prev.last_success_at;
        status.error_code = prev.error_code;
        status.message = prev.message;
    }
    status.last_checked_at = now;
    const primary_domain = try cert_manager.primaryCertificateDomain(task);
    try cert_manager.setStatusPaths(allocator, config_path, primary_domain, &status);
    return status;
}

fn writeStatusIfChanged(
    io: Io,
    gpa: Allocator,
    config_path: []const u8,
    previous: ?cert_manager.TaskStatus,
    status: *const cert_manager.TaskStatus,
    logger: *Logger,
) void {
    if (previous) |prev| {
        if (statusEquivalent(&prev, status)) return;
    }
    cert_manager.upsertTaskStatus(io, gpa, config_path, status.*, status.updated_at) catch |err| {
        logger.warn("更新证书任务状态失败（{s}）：{s}", .{ status.id, @errorName(err) });
    };
}

fn processAttempt(
    io: Io,
    gpa: Allocator,
    client: *std.http.Client,
    config_path: []const u8,
    task: *const config.CertificateTask,
    dns_entry: *const config.DnsEntry,
    previous: ?cert_manager.TaskStatus,
    inspection: cert_manager.Inspection,
    started_at: i64,
    logger: *Logger,
) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();

    logger.info("开始申请证书：{s}", .{task.id});
    var issuing = try buildStatus(allocator, config_path, task, previous, inspection, started_at);
    issuing.state = "issuing";
    issuing.message = "正在申请证书…";
    issuing.error_code = "";
    issuing.last_attempt_at = started_at;
    issuing.updated_at = started_at;
    cert_manager.upsertTaskStatus(io, gpa, config_path, issuing, started_at) catch |err| {
        logger.warn("写入证书申请状态失败（{s}）：{s}", .{ task.id, @errorName(err) });
    };

    const outcome = cert_manager.executeTask(
        io,
        allocator,
        client,
        config_path,
        task,
        dns_entry,
        .{},
        logger,
    ) catch |err| {
        logger.err("证书任务 {s} 执行异常：{s}", .{ task.id, @errorName(err) });
        var failed = try buildStatus(allocator, config_path, task, previous, inspection, started_at);
        failed.state = "error";
        failed.error_code = @errorName(err);
        failed.message = @errorName(err);
        failed.last_attempt_at = started_at;
        failed.updated_at = util.nowSecs(io);
        cert_manager.upsertTaskStatus(io, gpa, config_path, failed, failed.updated_at) catch |status_err| {
            logger.warn("写入证书失败状态失败（{s}）：{s}", .{ task.id, @errorName(status_err) });
        };
        return;
    };

    const done_at = util.nowSecs(io);
    var status = try buildStatus(allocator, config_path, task, previous, inspection, started_at);
    status.last_attempt_at = started_at;
    status.last_checked_at = done_at;
    status.updated_at = done_at;
    if (outcome.success) {
        status.state = "valid";
        status.error_code = "";
        status.message = outcome.message;
        status.last_success_at = done_at;
        if (outcome.info) |info| {
            status.not_before = @intCast(info.not_before);
            status.not_after = @intCast(info.not_after);
            status.fingerprint_sha256 = try fingerprintHex(allocator, info.fingerprint_sha256);
        }
        status.domains = task.domains;
    } else {
        status.state = "error";
        status.error_code = outcome.error_code;
        status.message = if (outcome.message.len > 0)
            outcome.message
        else if (outcome.error_code.len > 0)
            outcome.error_code
        else
            "未知错误";
    }
    cert_manager.upsertTaskStatus(io, gpa, config_path, status, done_at) catch |err| {
        logger.warn("写入证书结果状态失败（{s}）：{s}", .{ task.id, @errorName(err) });
    };
}

fn processManualTask(
    io: Io,
    gpa: Allocator,
    client: *std.http.Client,
    config_path: []const u8,
    task: *const config.CertificateTask,
    dns_entry: *const config.DnsEntry,
    logger: *Logger,
) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();
    const now = util.nowSecs(io);
    var status = cert_manager.loadStatus(io, allocator, config_path) catch |err| blk: {
        logger.warn("读取证书状态失败，将按首次申请处理：{s}", .{@errorName(err)});
        break :blk cert_manager.StatusFile{};
    };
    const previous: ?cert_manager.TaskStatus = if (status.find(task.id)) |entry| entry.* else null;
    const inspection = cert_manager.inspectTask(io, allocator, config_path, task, now) catch |err| {
        logger.err("检查证书任务 {s} 失败：{s}", .{ task.id, @errorName(err) });
        return;
    };
    try processAttempt(io, gpa, client, config_path, task, dns_entry, previous, inspection, now, logger);
}

fn processRequests(
    io: Io,
    gpa: Allocator,
    client: *std.http.Client,
    config_path: []const u8,
    runtime_dir: []const u8,
    logger: *Logger,
) !void {
    var pass_arena = std.heap.ArenaAllocator.init(gpa);
    defer pass_arena.deinit();
    const allocator = pass_arena.allocator();

    const names = try listRequestFiles(io, allocator, runtime_dir);
    if (names.len == 0) return;

    const cfg = loadConfig(io, allocator, config_path) catch |err| {
        logger.warn("无法读取配置，证书请求将保留等待重试：{s}", .{@errorName(err)});
        return;
    };
    http.configure(cfg.http_timeout_secs, cfg.http_retries);

    const dir = try requestDir(allocator, runtime_dir);
    for (names) |name| {
        const path = try std.fs.path.join(allocator, &.{ dir, name });
        Io.Dir.cwd().deleteFile(io, path) catch {};
        const task = findTask(&cfg, name) orelse {
            logger.warn("证书请求对应的任务不存在：{s}", .{name});
            continue;
        };
        if (!task.enabled) {
            logger.warn("证书请求对应的任务已停用：{s}", .{task.id});
            continue;
        }
        const dns_entry = findDnsEntry(&cfg, task.dns_entry_id) orelse {
            logger.warn("证书任务 {s} 引用的 DNS 条目不存在", .{task.id});
            continue;
        };
        logger.info("收到证书手动申请请求：{s}", .{task.id});
        processManualTask(io, gpa, client, config_path, task, dns_entry, logger) catch |err| {
            logger.err("证书任务 {s} 手动申请异常：{s}", .{ task.id, @errorName(err) });
        };
    }
}

fn runDueCheck(
    io: Io,
    gpa: Allocator,
    client: *std.http.Client,
    config_path: []const u8,
    logger: *Logger,
) !void {
    var pass_arena = std.heap.ArenaAllocator.init(gpa);
    defer pass_arena.deinit();
    const allocator = pass_arena.allocator();

    const cfg = loadConfig(io, allocator, config_path) catch |err| {
        logger.warn("无法读取证书配置：{s}", .{@errorName(err)});
        return;
    };
    http.configure(cfg.http_timeout_secs, cfg.http_retries);
    var status = cert_manager.loadStatus(io, allocator, config_path) catch |err| {
        logger.warn("读取证书状态失败：{s}", .{@errorName(err)});
        return;
    };

    for (cfg.certificates) |*task| {
        const dns_entry = findDnsEntry(&cfg, task.dns_entry_id) orelse {
            logger.warn("证书任务 {s} 引用的 DNS 条目不存在", .{task.id});
            continue;
        };
        const previous: ?cert_manager.TaskStatus = if (status.find(task.id)) |entry| entry.* else null;
        const now = util.nowSecs(io);
        const inspection = cert_manager.inspectTask(io, allocator, config_path, task, now) catch |err| {
            logger.warn("检查证书任务 {s} 失败：{s}", .{ task.id, @errorName(err) });
            continue;
        };

        if (!task.enabled) {
            var disabled = try buildStatus(allocator, config_path, task, previous, inspection, now);
            disabled.state = "disabled";
            disabled.error_code = "";
            disabled.message = "任务已停用";
            disabled.updated_at = now;
            writeStatusIfChanged(io, gpa, config_path, previous, &disabled, logger);
            continue;
        }

        if (!inspection.needs_issue) {
            var valid = try buildStatus(allocator, config_path, task, previous, inspection, now);
            valid.state = "valid";
            valid.error_code = "";
            valid.message = if (previous) |prev|
                if (std.mem.eql(u8, prev.state, "valid")) prev.message else ""
            else
                "";
            valid.updated_at = now;
            writeStatusIfChanged(io, gpa, config_path, previous, &valid, logger);
            continue;
        }

        if (!task.auto_renew) {
            if (previous) |prev| {
                if (std.mem.eql(u8, prev.state, "error")) {
                    var retained = try buildStatus(allocator, config_path, task, previous, inspection, now);
                    retained.state = "error";
                    retained.updated_at = now;
                    writeStatusIfChanged(io, gpa, config_path, previous, &retained, logger);
                    continue;
                }
            }
            var idle = try buildStatus(allocator, config_path, task, previous, inspection, now);
            idle.state = "idle";
            idle.error_code = "";
            idle.message = try std.fmt.allocPrint(allocator, "{s}；已关闭自动续期", .{inspection.reason});
            idle.updated_at = now;
            writeStatusIfChanged(io, gpa, config_path, previous, &idle, logger);
            continue;
        }

        if (previous) |prev| {
            if (std.mem.eql(u8, prev.state, "error") and
                now - prev.last_attempt_at < cert_manager.failure_retry_secs)
            {
                continue;
            }
        }
        try processAttempt(io, gpa, client, config_path, task, dns_entry, previous, inspection, now, logger);
    }
}

/// Background worker entry point. It runs in its own thread, uses its own HTTP
/// client, and only communicates through certificate/status files and the
/// trigger directory. The atomic flag is raised by the daemon after a
/// successful configuration reload so newly saved tasks are checked promptly.
pub fn run(
    io: Io,
    gpa: Allocator,
    config_path: []const u8,
    runtime_dir: []const u8,
    logger: *Logger,
    recheck: *std.atomic.Value(bool),
) void {
    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();

    logger.info("证书自动续期检查已启动", .{});
    var next_auto_check = util.nowSecs(io) + initial_check_delay_secs;
    while (true) {
        processRequests(io, gpa, &client, config_path, runtime_dir, logger) catch |err| {
            logger.warn("处理证书手动请求失败：{s}", .{@errorName(err)});
        };
        if (recheck.swap(false, .seq_cst)) {
            next_auto_check = 0;
        }
        const now = util.nowSecs(io);
        if (now >= next_auto_check) {
            runDueCheck(io, gpa, &client, config_path, logger) catch |err| {
                logger.warn("证书自动续期检查失败：{s}", .{@errorName(err)});
            };
            next_auto_check = util.nowSecs(io) + auto_check_interval_secs;
        }
        Io.sleep(io, Io.Duration.fromSeconds(@intCast(poll_interval_secs)), .awake) catch {};
    }
}

test "manual request files are queued with a safe task id" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const runtime_dir = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path[0..]});

    try requestIssue(io, allocator, runtime_dir, "abc123");
    const names = try listRequestFiles(io, allocator, runtime_dir);
    try std.testing.expectEqual(@as(usize, 1), names.len);
    try std.testing.expectEqualStrings("abc123", names[0]);

    try std.testing.expectError(
        error.InvalidCertificateId,
        requestIssue(io, allocator, runtime_dir, "../escape"),
    );
}
