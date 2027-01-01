const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const util = @import("util.zig");
const compat_io = @import("compat_io.zig");
const version = @import("version.zig").version;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const netif = @import("netif.zig");
const http = @import("http.zig");
const ctl = @import("ctl.zig");
const daemon = @import("daemon.zig");
const webhook = @import("webhook.zig");
const error_text = @import("error_text.zig");
const cert_ca = @import("cert_ca.zig");
const cert_manager = @import("cert_manager.zig");
const cert_worker = @import("cert_worker.zig");
const cert_archive = @import("cert_archive.zig");
const dns_txt_providers = @import("dns_txt_providers.zig");
const Logger = @import("logger.zig").Logger;

pub const default_config_path = "/koolshare/configs/ddnsync/config.json";
pub const default_runtime_dir = "/tmp/ddnsync";
const max_config_size = 1 << 20;

const ErrorResponse = struct {
    ok: bool = false,
    code: []const u8,
    @"error": []const u8,
};

pub fn main(init: std.process.Init) !void {
    const compat = compat_io.CompatIo.init(init.io);
    var compat_init = init;
    compat_init.io = compat.io();
    const io = compat_init.io;
    const alloc = compat_init.arena.allocator();
    const args = try compat_init.minimal.args.toSlice(alloc);
    if (args.len < 2) {
        try printUsage(io);
        return;
    }

    const cmd = args[1];
    if (std.mem.eql(u8, cmd, "-v") or
        std.mem.eql(u8, cmd, "version") or
        std.mem.eql(u8, cmd, "--version"))
    {
        try printVersion(io);
        return;
    }

    dispatch(compat_init, alloc, args) catch |err| {
        if (std.mem.eql(u8, cmd, "run")) {
            reportErrorToStderr(io, alloc, err);
        } else {
            reportError(io, alloc, err);
        }
        std.process.exit(1);
    };
}

fn dispatch(init: std.process.Init, alloc: Allocator, args: []const [:0]const u8) !void {
    const io = init.io;
    const cmd = args[1];

    if (std.mem.eql(u8, cmd, "providers")) {
        try cmdProviders(io, alloc);
    } else if (std.mem.eql(u8, cmd, "config")) {
        try cmdConfig(io, alloc, args);
    } else if (std.mem.eql(u8, cmd, "interfaces")) {
        try cmdInterfaces(io, alloc);
    } else if (std.mem.eql(u8, cmd, "webhook")) {
        try cmdWebhook(io, alloc, args);
    } else if (std.mem.eql(u8, cmd, "run")) {
        const config_path = getOpt(args, &.{ "--config", "-c" }) orelse default_config_path;
        const runtime_dir = getOpt(args, &.{"--runtime-dir"}) orelse default_runtime_dir;
        const log_path = getOpt(args, &.{"--log"}) orelse "";
        try daemon.run(init, config_path, runtime_dir, log_path);
    } else if (std.mem.eql(u8, cmd, "ctl")) {
        try cmdCtl(io, alloc, args);
    } else if (std.mem.eql(u8, cmd, "cert")) {
        try cmdCert(io, alloc, args);
    } else {
        return error.UnknownCommand;
    }
}

fn printUsage(io: Io) !void {
    try util.writeStdout(io,
        \\usage: ddnsync <command>
        \\  run --config PATH [--runtime-dir PATH] [--log PATH]
        \\  ctl status|update|reload [--runtime-dir PATH]
        \\  cert status|request|issue|download [--config PATH] [--id ID] [--runtime-dir PATH]
        \\  config init|validate|get|set [--config PATH] [--file PATH]
        \\  webhook test --file PATH
        \\  providers
        \\  interfaces
        \\  version | -v
        \\
    );
}

fn printVersion(io: Io) !void {
    var buf: [64]u8 = undefined;
    const line = try std.fmt.bufPrint(&buf, "v{s}\n", .{version});
    try util.writeStdout(io, line);
}

fn cmdProviders(io: Io, alloc: Allocator) !void {
    const txt_provider_names = try alloc.alloc([]const u8, dns_txt_providers.all.len);
    for (dns_txt_providers.all, 0..) |ops, index| {
        txt_provider_names[index] = ops.provider;
    }
    const Response = struct {
        ok: bool = true,
        providers: []const provider_meta.ProviderMeta = provider_meta.all[0..],
        ca_presets: []const cert_ca.Preset = cert_ca.all[0..],
        txt_providers: []const []const u8,
        ip_get_types: []const []const u8 = &.{ "interface", "url", "command" },
    };
    try util.writeStdoutJson(io, alloc, Response{ .txt_providers = txt_provider_names });
}

fn cmdInterfaces(io: Io, alloc: Allocator) !void {
    const addresses = try netif.listAddresses(io, alloc);
    const Response = struct {
        ok: bool = true,
        addresses: []const netif.AddressEntry,
    };
    try util.writeStdoutJson(io, alloc, Response{ .addresses = addresses });
}

fn cmdWebhook(io: Io, alloc: Allocator, args: []const [:0]const u8) !void {
    if (args.len < 3) return error.InvalidArguments;
    if (!std.mem.eql(u8, args[2], "test")) return error.UnknownCommand;
    const file_path = getOpt(args, &.{"--file"}) orelse return error.MissingFileOption;
    const raw = try util.readFile(io, alloc, file_path, max_config_size);
    const hook = try config.parseWebhook(alloc, raw);
    if (hook.url.len == 0) return error.MissingWebhookUrl;

    const TestOptions = struct {
        timeout_secs: ?u32 = null,
    };
    const options = std.json.parseFromSliceLeaky(TestOptions, alloc, raw, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch return error.InvalidHttpTimeout;
    if (options.timeout_secs) |timeout_secs| {
        if (timeout_secs < 1 or timeout_secs > http.max_timeout_secs) return error.InvalidHttpTimeout;
        http.configure(timeout_secs, 0);
    } else {
        http.configure(http.default_timeout_secs, 0);
    }

    var client: std.http.Client = .{ .allocator = alloc, .io = io };
    defer client.deinit();
    const result = try webhook.sendTest(io, &client, alloc, &hook);

    const Response = struct {
        ok: bool = true,
        delivered: bool,
        status: u16,
        method: []const u8,
        duration_ms: u64,
    };
    try util.writeStdoutJson(io, alloc, Response{
        .delivered = result.status >= 200 and result.status < 300,
        .status = result.status,
        .method = result.method,
        .duration_ms = result.duration_ms,
    });
}

fn cmdCtl(io: Io, alloc: Allocator, args: []const [:0]const u8) !void {
    if (args.len < 3) return error.InvalidArguments;
    const sub = args[2];
    const runtime_dir = getOpt(args, &.{"--runtime-dir"}) orelse default_runtime_dir;

    if (std.mem.eql(u8, sub, "status")) {
        const response = try ctl.status(io, alloc, runtime_dir);
        try util.writeStdout(io, response);
        try util.writeStdout(io, "\n");
    } else if (std.mem.eql(u8, sub, "update") or std.mem.eql(u8, sub, "reload")) {
        const response = try ctl.trigger(io, alloc, runtime_dir, sub);
        try util.writeStdout(io, response);
        try util.writeStdout(io, "\n");
    } else {
        return error.UnknownCommand;
    }
}

fn findCertificateTask(cfg: *const config.Config, id: []const u8) ?*const config.CertificateTask {
    for (cfg.certificates) |*task| {
        if (std.mem.eql(u8, task.id, id)) return task;
    }
    return null;
}

fn findCertificateDnsEntry(cfg: *const config.Config, id: []const u8) ?*const config.DnsEntry {
    for (cfg.dns) |*entry| {
        if (std.mem.eql(u8, entry.id, id)) return entry;
    }
    return null;
}

fn cmdCert(io: Io, alloc: Allocator, args: []const [:0]const u8) !void {
    if (args.len < 3) return error.InvalidArguments;
    const sub = args[2];
    if (std.mem.eql(u8, sub, "status")) {
        try cmdCertStatus(io, alloc, args);
    } else if (std.mem.eql(u8, sub, "request")) {
        try cmdCertRequest(io, alloc, args);
    } else if (std.mem.eql(u8, sub, "issue")) {
        try cmdCertIssue(io, alloc, args);
    } else if (std.mem.eql(u8, sub, "download")) {
        try cmdCertDownload(io, alloc, args);
    } else {
        return error.UnknownCommand;
    }
}

fn cmdCertStatus(io: Io, alloc: Allocator, args: []const [:0]const u8) !void {
    const config_path = getOpt(args, &.{ "--config", "-c" }) orelse default_config_path;
    const status = try cert_manager.loadStatus(io, alloc, config_path);
    const Response = struct {
        ok: bool = true,
        now: i64,
        status: cert_manager.StatusFile,
    };
    try util.writeStdoutJson(io, alloc, Response{
        .now = util.nowSecs(io),
        .status = status,
    });
}

fn cmdCertRequest(io: Io, alloc: Allocator, args: []const [:0]const u8) !void {
    const config_path = getOpt(args, &.{ "--config", "-c" }) orelse default_config_path;
    const task_id = getOpt(args, &.{"--id"}) orelse return error.MissingCertificateId;
    const runtime_dir = getOpt(args, &.{"--runtime-dir"}) orelse default_runtime_dir;
    const raw = try util.readFile(io, alloc, config_path, max_config_size);
    const cfg = try config.parseConfig(alloc, raw);
    const task = findCertificateTask(&cfg, task_id) orelse return error.CertificateTaskNotFound;
    if (!task.enabled) return error.CertificateTaskDisabled;
    if (!task.terms_of_service_agreed) return error.TermsOfServiceNotAgreed;
    try cert_worker.requestIssue(io, alloc, runtime_dir, task.id);
    const Response = struct {
        ok: bool = true,
        accepted: bool = true,
    };
    try util.writeStdoutJson(io, alloc, Response{});
}

fn cmdCertIssue(io: Io, alloc: Allocator, args: []const [:0]const u8) !void {
    const config_path = getOpt(args, &.{ "--config", "-c" }) orelse default_config_path;
    const task_id = getOpt(args, &.{"--id"}) orelse return error.MissingCertificateId;
    const log_path = getOpt(args, &.{"--log"}) orelse "";
    const raw = try util.readFile(io, alloc, config_path, max_config_size);
    const cfg = try config.parseConfig(alloc, raw);
    const task = findCertificateTask(&cfg, task_id) orelse return error.CertificateTaskNotFound;
    const dns_entry = findCertificateDnsEntry(&cfg, task.dns_entry_id) orelse
        return error.CertificateDnsEntryMissing;

    http.configure(cfg.http_timeout_secs, cfg.http_retries);
    var logger = Logger.init(io, alloc, log_path);
    defer logger.deinit();
    var client: std.http.Client = .{ .allocator = alloc, .io = io };
    defer client.deinit();
    const outcome = try cert_manager.executeTask(
        io,
        alloc,
        &client,
        config_path,
        task,
        dns_entry,
        .{},
        &logger,
    );

    const Response = struct {
        ok: bool,
        success: bool,
        code: []const u8,
        message: []const u8,
        not_before: i64,
        not_after: i64,
        account_url: []const u8,
    };
    try util.writeStdoutJson(io, alloc, Response{
        .ok = outcome.success,
        .success = outcome.success,
        .code = outcome.error_code,
        .message = outcome.message,
        .not_before = if (outcome.info) |info| @intCast(info.not_before) else 0,
        .not_after = if (outcome.info) |info| @intCast(info.not_after) else 0,
        .account_url = outcome.account_url,
    });
    if (!outcome.success) std.process.exit(1);
}

fn cmdCertDownload(io: Io, alloc: Allocator, args: []const [:0]const u8) !void {
    const config_path = getOpt(args, &.{ "--config", "-c" }) orelse default_config_path;
    const task_id = getOpt(args, &.{"--id"}) orelse return error.MissingCertificateId;
    const raw = try util.readFile(io, alloc, config_path, max_config_size);
    const cfg = try config.parseConfig(alloc, raw);
    const task = findCertificateTask(&cfg, task_id) orelse return error.CertificateTaskNotFound;
    const archive = try cert_archive.buildTaskArchive(alloc, io, config_path, task);
    const encoded_len = std.base64.standard.Encoder.calcSize(archive.bytes.len);
    const archive_b64 = try alloc.alloc(u8, encoded_len);
    _ = std.base64.standard.Encoder.encode(archive_b64, archive.bytes);

    const Response = struct {
        ok: bool = true,
        filename: []const u8,
        archive_b64: []const u8,
    };
    try util.writeStdoutJson(io, alloc, Response{
        .filename = archive.filename,
        .archive_b64 = archive_b64,
    });
}

fn cmdConfig(io: Io, alloc: Allocator, args: []const [:0]const u8) !void {
    if (args.len < 3) return error.InvalidArguments;
    const sub = args[2];
    const path = getOpt(args, &.{ "--config", "-c" }) orelse default_config_path;

    if (std.mem.eql(u8, sub, "init")) {
        try cmdConfigInit(io, alloc, path);
    } else if (std.mem.eql(u8, sub, "validate")) {
        const raw = try util.readFile(io, alloc, path, max_config_size);
        _ = try config.parseConfig(alloc, raw);
        try util.writeStdout(io, "{\"ok\":true}\n");
    } else if (std.mem.eql(u8, sub, "get")) {
        try cmdConfigGet(io, alloc, path);
    } else if (std.mem.eql(u8, sub, "set")) {
        try cmdConfigSet(io, alloc, path, args);
    } else {
        return error.UnknownCommand;
    }
}

fn cmdConfigInit(io: Io, alloc: Allocator, path: []const u8) !void {
    const existed = blk: {
        _ = util.readFile(io, alloc, path, max_config_size) catch |err| switch (err) {
            error.FileNotFound => break :blk false,
            else => return err,
        };
        break :blk true;
    };
    if (!existed) {
        try util.writeFileAtomic(io, path, config.default_json, util.config_mode);
    }
    const Response = struct {
        ok: bool = true,
        path: []const u8,
        created: bool,
    };
    try util.writeStdoutJson(io, alloc, Response{
        .path = path,
        .created = !existed,
    });
}

fn cmdConfigGet(io: Io, alloc: Allocator, path: []const u8) !void {
    var exists = true;
    const raw = util.readFile(io, alloc, path, max_config_size) catch |err| switch (err) {
        error.FileNotFound => blk: {
            exists = false;
            break :blk config.default_json;
        },
        else => return err,
    };
    const masked = try config.maskConfig(alloc, raw);
    const prefix = if (exists)
        "{\"ok\":true,\"exists\":true,\"config\":"
    else
        "{\"ok\":true,\"exists\":false,\"config\":";
    const out = try std.fmt.allocPrint(alloc, "{s}{s}}}\n", .{ prefix, masked });
    try util.writeStdout(io, out);
}

fn cmdConfigSet(io: Io, alloc: Allocator, path: []const u8, args: []const [:0]const u8) !void {
    const file_path = getOpt(args, &.{"--file"}) orelse return error.MissingFileOption;
    const incoming = try util.readFile(io, alloc, file_path, max_config_size);
    const existing: ?[]const u8 = util.readFile(io, alloc, path, max_config_size) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };

    const now_ms = Io.Timestamp.now(io, .real).toMilliseconds();
    const merged = try config.prepareConfigForSave(alloc, incoming, existing, now_ms, 0);
    _ = try config.parseConfig(alloc, merged);
    try util.writeFileAtomic(io, path, merged, util.config_mode);

    const runtime_dir = getOpt(args, &.{"--runtime-dir"}) orelse default_runtime_dir;
    const reloaded = ctl.notifyReload(io, alloc, runtime_dir);

    const Response = struct {
        ok: bool = true,
        reloaded: bool = false,
    };
    try util.writeStdoutJson(io, alloc, Response{ .reloaded = reloaded });
}

fn getOpt(args: []const [:0]const u8, names: []const []const u8) ?[]const u8 {
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        for (names) |name| {
            if (std.mem.eql(u8, args[i], name) and i + 1 < args.len) {
                return args[i + 1];
            }
        }
    }
    return null;
}

fn reportError(io: Io, alloc: Allocator, err: anyerror) void {
    const response = ErrorResponse{
        .code = @errorName(err),
        .@"error" = describeError(err),
    };
    util.writeStdoutJson(io, alloc, response) catch {};
}

fn reportErrorToStderr(io: Io, alloc: Allocator, err: anyerror) void {
    const response = ErrorResponse{
        .code = @errorName(err),
        .@"error" = describeError(err),
    };
    util.writeStderrJson(io, alloc, response) catch {};
}

fn describeError(err: anyerror) []const u8 {
    return error_text.describe(err);
}

test {
    _ = @import("config.zig");
    _ = @import("util.zig");
    _ = @import("netif.zig");
    _ = @import("ctl.zig");
    _ = @import("daemon.zig");
    _ = @import("cloudflare.zig");
    _ = @import("provider_common.zig");
    _ = @import("providers.zig");
    _ = @import("tencentcloud.zig");
    _ = @import("dnspod.zig");
    _ = @import("aliyun.zig");
    _ = @import("huaweicloud.zig");
    _ = @import("baiducloud.zig");
    _ = @import("desec.zig");
    _ = @import("porkbun.zig");
    _ = @import("namesilo.zig");
    _ = @import("godaddy.zig");
    _ = @import("ns1.zig");
    _ = @import("dynadot.zig");
    _ = @import("rainyun.zig");
    _ = @import("eranet.zig");
    _ = @import("namecheap.zig");
    _ = @import("dnsla.zig");
    _ = @import("gcore.zig");
    _ = @import("edgeone.zig");
    _ = @import("shidai.zig");
    _ = @import("aliesa.zig");
    _ = @import("tnethk.zig");
    _ = @import("callback.zig");
    _ = @import("webhook.zig");
    _ = @import("detect.zig");
    _ = @import("logger.zig");
    _ = @import("state.zig");
    _ = @import("provider_meta.zig");
    _ = @import("http.zig");
    _ = @import("acme.zig");
    _ = @import("acme_http.zig");
    _ = @import("cert_ca.zig");
    _ = @import("cert_manager.zig");
    _ = @import("cert_worker.zig");
    _ = @import("cert_archive.zig");
    _ = @import("dns_txt.zig");
    _ = @import("dns_txt_providers.zig");
    _ = @import("error_text.zig");
    _ = @import("compat_io.zig");
}
