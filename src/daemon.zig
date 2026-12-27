const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const state = @import("state.zig");
const ctl = @import("ctl.zig");
const util = @import("util.zig");
const Logger = @import("logger.zig").Logger;
const detect = @import("detect.zig");
const http = @import("http.zig");
const providers = @import("providers.zig");
const webhook = @import("webhook.zig");
const cert_worker = @import("cert_worker.zig");
const version = @import("version.zig").version;

const Result = enum { unknown, success, unchanged, failed };

/// Longest textual address returned by detection: IPv4 literals are at most
/// 15 bytes, and the longest IPv4-embedded IPv6 form is 45 bytes.
const max_ip_text_len = 45;

const FamilyRuntime = struct {
    last_ip_buf: [max_ip_text_len]u8 = @splat(0),
    last_ip_len: usize = 0,
    checks_since_verify: u32 = 0,
    detect_failures: u32 = 0,
    result: Result = .unknown,
    message: []const u8 = "",
    updated_at: i64 = 0,
    checked_at: i64 = 0,

    fn lastIp(self: *const FamilyRuntime) []const u8 {
        return self.last_ip_buf[0..self.last_ip_len];
    }

    /// Store the address in runtime-owned storage. On an overlong input the
    /// previous value is kept and false is returned.
    fn rememberIp(self: *FamilyRuntime, ip: []const u8) bool {
        if (ip.len > self.last_ip_buf.len) return false;
        @memcpy(self.last_ip_buf[0..ip.len], ip);
        self.last_ip_len = ip.len;
        return true;
    }
};

const EntryRuntime = struct {
    v4: FamilyRuntime = .{},
    v6: FamilyRuntime = .{},
    webhook: webhook.Runtime = .{},
};

const FamilyOutcome = struct {
    ip: []const u8 = "",
    status: webhook.Status = .nothing,
};

pub fn run(
    init: std.process.Init,
    config_path: []const u8,
    runtime_dir: []const u8,
    log_path: []const u8,
) !void {
    const io = init.io;
    const gpa = init.gpa;
    const forever_alloc = init.arena.allocator();

    var logger = Logger.init(io, gpa, log_path);
    defer logger.deinit();

    try Io.Dir.cwd().createDirPath(io, runtime_dir);
    const state_path = try ctl.statePath(forever_alloc, runtime_dir);
    const started_at = util.nowSecs(io);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();

    var current_cfg = loadConfig(io, arena.allocator(), config_path) catch |err| {
        logger.err("Failed to load config {s}: {s}", .{ config_path, @errorName(err) });
        return err;
    };
    logger.configure(current_cfg.log_level, current_cfg.log_max_kb, current_cfg.log_keep);
    http.configure(current_cfg.http_timeout_secs, current_cfg.http_retries);
    var rt = try initRuntime(arena.allocator(), current_cfg.dns.len);

    var shared = ctl.Shared{};
    var control = try ctl.Server.init(io, gpa, runtime_dir, state_path, &shared);
    const control_thread = try control.start();
    control_thread.detach();

    var cert_recheck = std.atomic.Value(bool).init(false);
    const cert_thread = std.Thread.spawn(.{}, cert_worker.run, .{
        io,
        gpa,
        config_path,
        runtime_dir,
        &logger,
        &cert_recheck,
    }) catch |err| blk: {
        logger.warn("Failed to start certificate worker: {s}", .{@errorName(err)});
        break :blk null;
    };
    if (cert_thread) |thread| thread.detach();

    var client: std.http.Client = .{ .allocator = gpa, .io = io };

    logger.info("DDNSync v{s} started (config {s})", .{ version, config_path });
    writeState(io, gpa, state_path, started_at, current_cfg, rt) catch |err| {
        logger.warn("Failed to write initial state: {s}", .{@errorName(err)});
    };

    var countdown: u32 = 0;
    while (true) {
        if (shared.reload_requested.swap(false, .seq_cst)) {
            var new_arena = std.heap.ArenaAllocator.init(gpa);
            if (loadConfig(io, new_arena.allocator(), config_path)) |new_cfg| {
                if (initRuntime(new_arena.allocator(), new_cfg.dns.len)) |new_rt| {
                    arena.deinit();
                    arena = new_arena;
                    current_cfg = new_cfg;
                    rt = new_rt;
                    countdown = 0;
                    logger.configure(current_cfg.log_level, current_cfg.log_max_kb, current_cfg.log_keep);
                    http.configure(current_cfg.http_timeout_secs, current_cfg.http_retries);
                    logger.info("Configuration reloaded", .{});
                    writeState(io, gpa, state_path, started_at, current_cfg, rt) catch |err| {
                        logger.warn("Failed to write state after reload: {s}", .{@errorName(err)});
                    };
                    cert_recheck.store(true, .seq_cst);
                } else |err| {
                    logger.err("Failed to initialize runtime after reload: {s}", .{@errorName(err)});
                    new_arena.deinit();
                }
            } else |err| {
                logger.err("Configuration reload failed, keeping old config: {s}", .{@errorName(err)});
                new_arena.deinit();
            }
        }

        const manual_update = shared.update_requested.swap(false, .seq_cst);
        if (manual_update) {
            countdown = 0;
            logger.info("Immediate update requested", .{});
        }

        if (countdown == 0) {
            runCycle(io, gpa, &client, &current_cfg, rt, &logger) catch |err| {
                logger.err("Check cycle failed: {s}", .{@errorName(err)});
            };
            writeState(io, gpa, state_path, started_at, current_cfg, rt) catch |err| {
                logger.warn("Failed to write state: {s}", .{@errorName(err)});
            };
            if (manual_update) {
                logger.info("Immediate update cycle finished", .{});
            }
            countdown = current_cfg.interval_secs;
        }

        Io.sleep(io, Io.Duration.fromMilliseconds(1000), .awake) catch |err| {
            logger.warn("Sleep failed: {s}", .{@errorName(err)});
        };
        if (countdown > 0) countdown -= 1;
    }
}

fn loadConfig(io: Io, alloc: Allocator, path: []const u8) !config.Config {
    const raw = try util.readFile(io, alloc, path, 1 << 20);
    return config.parseConfig(alloc, raw);
}

fn initRuntime(alloc: Allocator, count: usize) ![]EntryRuntime {
    const rt = try alloc.alloc(EntryRuntime, count);
    for (rt) |*entry| entry.* = .{};
    return rt;
}

fn runCycle(
    io: Io,
    gpa: Allocator,
    client: *std.http.Client,
    cfg: *const config.Config,
    rt: []EntryRuntime,
    logger: *Logger,
) !void {
    var cycle_arena = std.heap.ArenaAllocator.init(gpa);
    defer cycle_arena.deinit();
    const cycle_alloc = cycle_arena.allocator();

    for (cfg.dns, 0..) |entry, index| {
        if (!entry.enabled) continue;

        var data = webhook.EntryData{
            .ipv4_domains = entry.ipv4.domains,
            .ipv6_domains = entry.ipv6.domains,
        };

        const v4 = try processFamily(
            io,
            cycle_alloc,
            client,
            &entry,
            &entry.ipv4,
            &rt[index].v4,
            .ipv4,
            "A",
            cfg.cache_times,
            logger,
        );
        data.ipv4_addr = v4.ip;
        data.ipv4_status = v4.status;

        const v6 = try processFamily(
            io,
            cycle_alloc,
            client,
            &entry,
            &entry.ipv6,
            &rt[index].v6,
            .ipv6,
            "AAAA",
            cfg.cache_times,
            logger,
        );
        data.ipv6_addr = v6.ip;
        data.ipv6_status = v6.status;

        webhook.maybeSend(
            io,
            client,
            cycle_alloc,
            &cfg.webhook,
            data,
            &rt[index].webhook,
            logger,
        ) catch |err| {
            logger.warn("Webhook failed: {s}", .{@errorName(err)});
        };
    }
}

fn processFamily(
    io: Io,
    cycle_alloc: Allocator,
    client: *std.http.Client,
    entry: *const config.DnsEntry,
    family_cfg: *const config.IpConfig,
    fam_rt: *FamilyRuntime,
    family: detect.Family,
    record_type: []const u8,
    cache_times: u32,
    logger: *Logger,
) !FamilyOutcome {
    if (!family_cfg.enable or family_cfg.domains.len == 0) return .{};

    const now = util.nowSecs(io);
    const detected = detect.detect(io, client, cycle_alloc, family_cfg, family, logger) catch |err| {
        fam_rt.detect_failures += 1;
        fam_rt.result = .failed;
        fam_rt.message = @errorName(err);
        fam_rt.updated_at = now;
        fam_rt.checked_at = now;
        logger.warn("IP detection failed for {s} ({s}): {s}", .{
            entryLabel(entry),
            record_type,
            @errorName(err),
        });
        return .{ .ip = fam_rt.lastIp(), .status = .failed };
    };
    fam_rt.checked_at = now;

    const had_detection_failure = fam_rt.detect_failures > 0;
    fam_rt.detect_failures = 0;

    const ip_changed = fam_rt.lastIp().len == 0 or !std.mem.eql(u8, fam_rt.lastIp(), detected);
    const verify_due = fam_rt.checks_since_verify + 1 >= cache_times;
    if (!ip_changed and !verify_due) {
        fam_rt.checks_since_verify += 1;
        if (had_detection_failure and fam_rt.result == .failed) {
            fam_rt.result = .unknown;
            fam_rt.message = "";
        }
        return .{ .ip = detected, .status = .nothing };
    }

    const outcome = providers.updateFamily(
        entry,
        client,
        cycle_alloc,
        family_cfg.*,
        record_type,
        detected,
        io,
        now,
        logger,
    ) catch |err| {
        fam_rt.result = .failed;
        fam_rt.message = @errorName(err);
        fam_rt.updated_at = now;
        logger.warn("Provider {s} failed for {s}: {s}", .{
            entry.provider,
            entryLabel(entry),
            @errorName(err),
        });
        return .{ .ip = detected, .status = .failed };
    };

    switch (outcome.kind) {
        .success, .unchanged => {
            if (!std.mem.eql(u8, fam_rt.lastIp(), detected)) {
                if (!fam_rt.rememberIp(detected)) {
                    fam_rt.result = .failed;
                    fam_rt.message = "IpTextTooLong";
                    fam_rt.updated_at = now;
                    logger.warn("Detected IP text too long for {s} ({s}): {d} bytes", .{
                        entryLabel(entry),
                        record_type,
                        detected.len,
                    });
                    return .{ .ip = detected, .status = .failed };
                }
            }
            fam_rt.checks_since_verify = 0;
            fam_rt.result = if (outcome.kind == .success) .success else .unchanged;
            fam_rt.message = outcome.message;
            fam_rt.updated_at = now;
            if (outcome.kind == .success) {
                logger.info("{s} updated for {s}: {s} ({d} record(s))", .{
                    record_type,
                    entryLabel(entry),
                    detected,
                    outcome.changed,
                });
                return .{ .ip = detected, .status = .success };
            }
            return .{ .ip = detected, .status = .nothing };
        },
        .failed => {
            fam_rt.result = .failed;
            fam_rt.message = if (outcome.message.len > 0) outcome.message else "provider failed";
            fam_rt.updated_at = now;
            return .{ .ip = detected, .status = .failed };
        },
    }
}

fn entryLabel(entry: *const config.DnsEntry) []const u8 {
    if (entry.name.len > 0) return entry.name;
    return entry.id;
}

fn resultText(result: Result) []const u8 {
    return switch (result) {
        .unknown => "unknown",
        .success => "success",
        .unchanged => "unchanged",
        .failed => "failed",
    };
}

fn familyState(rt: *const FamilyRuntime) state.FamilyState {
    return .{
        .ip = rt.lastIp(),
        .result = resultText(rt.result),
        .message = rt.message,
        .updated_at = rt.updated_at,
        .checked_at = rt.checked_at,
    };
}

fn writeState(
    io: Io,
    gpa: Allocator,
    path: []const u8,
    started_at: i64,
    cfg: config.Config,
    rt: []const EntryRuntime,
) !void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const alloc = arena.allocator();

    var entries: std.ArrayList(state.EntryState) = .empty;
    defer entries.deinit(alloc);
    for (cfg.dns, 0..) |entry, index| {
        try entries.append(alloc, .{
            .id = entry.id,
            .enabled = entry.enabled,
            .name = entry.name,
            .provider = entry.provider,
            .ipv4 = familyState(&rt[index].v4),
            .ipv6 = familyState(&rt[index].v6),
        });
    }

    const snapshot = state.State{
        .version = version,
        .pid = @intCast(std.c.getpid()),
        .started_at = started_at,
        .updated_at = util.nowSecs(io),
        .interval_secs = cfg.interval_secs,
        .entries = entries.items,
    };

    const bytes = try std.json.Stringify.valueAlloc(alloc, snapshot, .{});
    try util.writeFileAtomic(io, path, bytes, util.config_mode);
}

test "family runtime stores last ip inline and guards overlong input" {
    var runtime: FamilyRuntime = .{};
    try std.testing.expectEqualStrings("", runtime.lastIp());
    try std.testing.expect(runtime.rememberIp("203.0.113.7"));
    try std.testing.expectEqualStrings("203.0.113.7", runtime.lastIp());

    const longest_ipv6 = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
    try std.testing.expectEqual(max_ip_text_len, longest_ipv6.len);
    try std.testing.expect(runtime.rememberIp(longest_ipv6));
    try std.testing.expectEqualStrings(longest_ipv6, runtime.lastIp());

    const overlong = longest_ipv6 ++ "0";
    try std.testing.expect(!runtime.rememberIp(overlong));
    try std.testing.expectEqualStrings(longest_ipv6, runtime.lastIp());

    const snapshot = familyState(&runtime);
    try std.testing.expectEqualStrings(longest_ipv6, snapshot.ip);
}
