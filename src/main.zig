const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const util = @import("util.zig");
const version = @import("version.zig").version;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const netif = @import("netif.zig");
const ctl = @import("ctl.zig");
const daemon = @import("daemon.zig");

pub const default_config_path = "/koolshare/configs/ddnsync/config.json";
pub const default_runtime_dir = "/tmp/ddnsync";
const max_config_size = 1 << 20;

const ErrorResponse = struct {
    ok: bool = false,
    code: []const u8,
    @"error": []const u8,
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();
    const args = try init.minimal.args.toSlice(alloc);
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

    dispatch(init, alloc, args) catch |err| {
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
    } else if (std.mem.eql(u8, cmd, "run")) {
        const config_path = getOpt(args, &.{ "--config", "-c" }) orelse default_config_path;
        const runtime_dir = getOpt(args, &.{"--runtime-dir"}) orelse default_runtime_dir;
        const log_path = getOpt(args, &.{"--log"}) orelse "";
        try daemon.run(init, config_path, runtime_dir, log_path);
    } else if (std.mem.eql(u8, cmd, "ctl")) {
        try cmdCtl(io, alloc, args);
    } else {
        return error.UnknownCommand;
    }
}

fn printUsage(io: Io) !void {
    try util.writeStdout(io,
        \\usage: ddnsync <command>
        \\  run --config PATH [--runtime-dir PATH] [--log PATH]
        \\  ctl status|update|reload [--runtime-dir PATH]
        \\  config init|validate|get|set [--config PATH] [--file PATH]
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
    const Response = struct {
        ok: bool = true,
        providers: []const provider_meta.ProviderMeta = provider_meta.all[0..],
        ip_get_types: []const []const u8 = &.{ "interface", "url", "command" },
    };
    try util.writeStdoutJson(io, alloc, Response{});
}

fn cmdInterfaces(io: Io, alloc: Allocator) !void {
    const addresses = try netif.listAddresses(alloc);
    const Response = struct {
        ok: bool = true,
        addresses: []const netif.AddressEntry,
    };
    try util.writeStdoutJson(io, alloc, Response{ .addresses = addresses });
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
    return switch (err) {
        error.UnsupportedConfigVersion => "不支持的配置版本",
        error.InvalidInterval => "检测间隔需在 1-36000 秒之间",
        error.InvalidCacheTimes => "服务商核对间隔需在 1-10000 次之间",
        error.UnsupportedProvider => "不支持的 DNS 服务商",
        error.MissingEntryId => "配置项缺少 ID",
        error.DuplicateEntryId => "配置项 ID 重复",
        error.InvalidCredentials => "凭据格式不正确",
        error.CloudflareCredentialsRequired => "请填写 Cloudflare API Token，或邮箱 + Global API Key",
        error.AliyunCredentialsRequired => "请填写阿里云 AccessKey ID 和 AccessKey Secret",
        error.TencentCloudCredentialsRequired => "请填写腾讯云 SecretId 和 SecretKey",
        error.DNSPodCredentialsRequired => "请填写 DNSPod Token ID 和 Token",
        error.HuaweiCloudCredentialsRequired => "请填写华为云 Access Key ID 和 Secret Access Key",
        error.BaiduCloudCredentialsRequired => "请填写百度智能云 Access Key ID 和 Secret Access Key",
        error.InvalidTtl => "TTL 超出所选服务商允许范围（0 表示服务商默认）",
        error.MissingInterface => "请选择网卡",
        error.MissingUrl => "请填写取 IP 的 URL",
        error.InvalidIpUrl => "取 IP 的 URL 格式不正确",
        error.MissingCommand => "请填写取 IP 的命令",
        error.InvalidIpGetType => "不支持的取 IP 方式",
        error.MissingDomains => "请填写域名",
        error.InvalidDomain => "域名格式不正确",
        error.NoIpFamilyEnabled => "至少启用 IPv4 或 IPv6 之一",
        error.InvalidWebhookUrl => "Webhook URL 格式不正确",
        error.InvalidWebhookHeaders => "Webhook 请求头格式不正确",
        error.InvalidConfig => "配置格式不正确",
        error.SyntaxError => "JSON 语法错误",
        error.UnexpectedEndOfInput => "JSON 内容不完整",
        error.MissingField => "配置缺少必要字段",
        error.FileNotFound => "文件不存在",
        error.AccessDenied => "权限不足",
        error.MissingFileOption => "缺少 --file 参数",
        error.InvalidArguments => "参数错误",
        error.UnknownCommand => "未知命令",
        error.NotImplemented => "功能尚未实现",
        error.DaemonUnavailable => "后台进程未运行",
        error.IpNotFound => "未在返回内容中找到 IP 地址",
        error.InterfaceAddressNotFound => "网卡上未找到对应地址族的可用 IP",
        error.GetIfAddrsFailed => "枚举网卡失败",
        error.IpUrlHttpError => "取 IP 的 URL 返回了非成功状态码",
        else => @errorName(err),
    };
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
    _ = @import("webhook.zig");
    _ = @import("detect.zig");
    _ = @import("logger.zig");
    _ = @import("state.zig");
    _ = @import("provider_meta.zig");
    _ = @import("http.zig");
}
