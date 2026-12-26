const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const util = @import("util.zig");
const version = @import("version.zig").version;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const netif = @import("netif.zig");
const http = @import("http.zig");
const ctl = @import("ctl.zig");
const daemon = @import("daemon.zig");
const webhook = @import("webhook.zig");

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
    } else if (std.mem.eql(u8, cmd, "webhook")) {
        try cmdWebhook(io, alloc, args);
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
    const Response = struct {
        ok: bool = true,
        providers: []const provider_meta.ProviderMeta = provider_meta.all[0..],
        ip_get_types: []const []const u8 = &.{ "interface", "url", "command" },
    };
    try util.writeStdoutJson(io, alloc, Response{});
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
        error.InvalidHttpTimeout => "HTTP 超时需在 1-120 秒之间",
        error.InvalidHttpRetries => "HTTP 重试次数需在 0-5 次之间",
        error.InvalidLogLevel => "日志级别只能是 info、warn 或 error",
        error.InvalidLogMaxKb => "日志单文件上限需在 0-4096 KB 之间",
        error.InvalidLogKeep => "日志保留份数需在 0-9 份之间",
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
        error.DeSECCredentialsRequired => "请填写 deSEC API Token",
        error.PorkbunCredentialsRequired => "请填写 Porkbun API Key 和 Secret API Key",
        error.NameSiloCredentialsRequired => "请填写 NameSilo API Key",
        error.GoDaddyCredentialsRequired => "请填写 GoDaddy API Key 和 API Secret，或 Personal Access Token",
        error.GoDaddyApiError => "GoDaddy API 返回错误，请检查凭据、域名或记录",
        error.GoDaddyHttpError => "GoDaddy API 请求失败",
        error.GoDaddyZoneNotFound => "未在 GoDaddy 账号中找到该域名所属主域名",
        error.GoDaddyZoneMismatch => "域名不在指定的 GoDaddy 主域名下",
        error.GoDaddyDomainNotActive => "GoDaddy 域名状态不是 ACTIVE",
        error.GoDaddyNameserverNotManaged => "该 GoDaddy 域名未使用 GoDaddy 自身 DNS 服务",
        error.NS1CredentialsRequired => "请填写 NS1 API Key",
        error.NS1ApiError => "NS1 API 返回错误，请检查凭据、Zone 或记录",
        error.NS1HttpError => "NS1 API 请求失败",
        error.NS1ZoneNotFound => "未在 NS1 账号中找到该域名所属 Zone",
        error.NS1ZoneMismatch => "域名不在指定的 NS1 Zone 下",
        error.DynadotCredentialsRequired => "请填写 Dynadot 动态 DNS 密码",
        error.DynadotZoneRequired => "请填写 Dynadot 根域名",
        error.DynadotZoneMismatch => "域名不在配置的 Dynadot 根域名下",
        error.DynadotApiError => "Dynadot API 返回错误，请检查动态 DNS 密码、域名和 TTL",
        error.DynadotHttpError => "Dynadot API 请求失败",
        error.DynadotUnexpectedResponse => "Dynadot 返回了无法识别的响应",
        error.RainyunCredentialsRequired => "请填写雨云 API Key",
        error.RainyunApiError => "雨云 API 返回错误，请检查 API Key 权限和域名",
        error.RainyunHttpError => "雨云 API 请求失败",
        error.RainyunUnexpectedResponse => "雨云返回了无法识别的响应",
        error.RainyunZoneNotFound => "未在雨云账号中找到该域名所属主域名",
        error.RainyunNameserverNotDefault => "该雨云域名未使用雨云默认 DNS 服务器",
        error.RainyunPausedRecord => "匹配的雨云解析记录处于暂停状态，请先在控制台启用",
        error.EranetCredentialsRequired => "请填写 Eranet AccessInstanceID 和 AccessKeySecret",
        error.EranetZoneRequired => "请填写 Eranet 根域名",
        error.EranetZoneMismatch => "域名不在配置的 Eranet 根域名下",
        error.EranetApiError => "Eranet API 返回错误，请检查凭据、域名或记录",
        error.EranetHttpError => "Eranet API 请求失败",
        error.EranetUnexpectedResponse => "Eranet 返回了无法识别的响应",
        error.EranetMultipleRecords => "Eranet 存在多条匹配记录，请指定 record_id",
        error.EranetRecordIdNotFound => "指定的 Eranet 记录 ID 未匹配到目标记录",
        error.NamecheapCredentialsRequired => "请填写 Namecheap Dynamic DNS 密码",
        error.NamecheapZoneRequired => "请填写 Namecheap 根域名",
        error.NamecheapZoneMismatch => "域名不在配置的 Namecheap 根域名下",
        error.NamecheapIpv6Unsupported => "Namecheap 动态 DNS 仅支持 IPv4 A 记录",
        error.NamecheapApiError => "Namecheap 动态 DNS 更新失败，请检查密码与记录设置",
        error.NamecheapHttpError => "Namecheap 动态 DNS 请求失败",
        error.NamecheapUnexpectedResponse => "Namecheap 返回了无法识别的响应",
        error.DnslaCredentialsRequired => "请填写 DNSLA APIID 和 API 密钥",
        error.DnslaApiError => "DNSLA API 返回错误，请检查凭据、域名或记录",
        error.DnslaHttpError => "DNSLA API 请求失败",
        error.DnslaUnexpectedResponse => "DNSLA 返回了无法识别的响应",
        error.DnslaZoneNotFound => "未在 DNSLA 账号中找到该域名所属主域名",
        error.DnslaDomainNotActive => "DNSLA 域名状态异常或未激活",
        error.DnslaReferencedDomain => "该 DNSLA 域名引用其他域名的解析记录，不能直接更新",
        error.DnslaMultipleRecords => "DNSLA 存在多条匹配记录，请指定 record_id",
        error.DnslaRecordDisabled => "匹配的 DNSLA 解析记录已暂停，请先在控制台启用",
        error.DnslaRecordIdNotFound => "指定的 DNSLA 记录 ID 未匹配到目标记录",
        error.GcoreCredentialsRequired => "请填写 Gcore API Token",
        error.GcoreApiError => "Gcore DNS API 返回错误，请检查 Token 权限和记录",
        error.GcoreHttpError => "Gcore DNS API 请求失败",
        error.GcoreZoneNotFound => "未在 Gcore 账号中找到该域名所属 Zone",
        error.GcoreZoneMismatch => "域名不在指定的 Gcore Zone 下",
        error.GcoreZoneDisabled => "指定的 Gcore Zone 已禁用",
        error.GcoreAdvancedRrsetUnsupported => "Gcore RRset 含高级配置（pickers/meta/filter_set_id），已拒绝覆盖",
        error.GcoreRecordDisabled => "Gcore RRset 中存在禁用记录，请先在控制台启用",
        error.GcoreConflict => "Gcore 创建 RRset 时发生冲突，请稍后重试",
        error.EdgeOneCredentialsRequired => "请填写腾讯云 SecretId 和 SecretKey",
        error.EdgeOneApiError => "EdgeOne API 返回错误，请检查凭据、站点或记录",
        error.EdgeOneHttpError => "EdgeOne API 请求失败",
        error.EdgeOneUnexpectedResponse => "EdgeOne 返回了无法识别的响应",
        error.EdgeOneZoneNotFound => "未在 EdgeOne 账号中找到该域名所属站点",
        error.EdgeOneZoneMismatch => "域名不在指定的 EdgeOne 站点下",
        error.EdgeOneZoneNotFull => "EdgeOne 站点不是 full（NS 接入）类型，不能管理 DNS 记录",
        error.EdgeOneZoneInactive => "EdgeOne 站点状态不是 active",
        error.EdgeOneRecordDisabled => "匹配的 EdgeOne 记录已禁用，请先在控制台启用",
        error.EdgeOneMultipleRecords => "EdgeOne 存在多条匹配记录，请指定 record_id",
        error.EdgeOneRecordIdNotFound => "指定的 EdgeOne RecordId 未匹配到目标记录",
        error.ShidaiCredentialsRequired => "请填写时代互联 AccessInstanceID 和 AccessKeySecret",
        error.ShidaiZoneRequired => "请填写时代互联根域名",
        error.ShidaiZoneMismatch => "域名不在配置的时代互联根域名下",
        error.ShidaiApiError => "时代互联 API 返回错误，请检查凭据、域名或记录",
        error.ShidaiHttpError => "时代互联 API 请求失败",
        error.ShidaiUnexpectedResponse => "时代互联返回了无法识别的响应",
        error.ShidaiMultipleRecords => "时代互联存在多条匹配记录，请指定 record_id",
        error.ShidaiRecordIdNotFound => "指定的时代互联记录 ID 未匹配到目标记录",
        error.AliesaCredentialsRequired => "请填写阿里云 ESA AccessKey ID 和 AccessKey Secret",
        error.AliesaApiError => "阿里云 ESA API 返回错误，请检查权限、站点或记录",
        error.AliesaHttpError => "阿里云 ESA API 请求失败",
        error.AliesaUnexpectedResponse => "阿里云 ESA 返回了无法识别的响应",
        error.AliesaSiteNotFound => "未在阿里云 ESA 账号中找到该域名所属站点",
        error.AliesaSiteMismatch => "域名不在指定的阿里云 ESA 站点下",
        error.AliesaSiteInactive => "阿里云 ESA 站点状态不是 active",
        error.AliesaCnameSiteUnsupported => "该阿里云 ESA 站点为 CNAME 接入，不能作为普通权威 DNS 使用",
        error.AliesaMultipleRecords => "阿里云 ESA 存在多条 A/AAAA 记录，无法自动选择",
        error.AliesaInvalidTtl => "阿里云 ESA 的 TTL 仅支持 1（自动）或 30–86400 秒",
        error.UnsupportedRecordType => "不支持的记录类型",
        error.TnethkCredentialsRequired => "请填写 Tnet.hk AccessInstanceID 和 AccessKeySecret",
        error.TnethkZoneRequired => "请填写 Tnet.hk 根域名",
        error.TnethkZoneMismatch => "域名不在配置的 Tnet.hk 根域名下",
        error.TnethkApiError => "Tnet.hk API 返回错误，请检查凭据、域名或记录",
        error.TnethkHttpError => "Tnet.hk API 请求失败",
        error.TnethkUnexpectedResponse => "Tnet.hk 返回了无法识别的响应",
        error.TnethkMultipleRecords => "Tnet.hk 存在多条匹配记录，请指定 record_id",
        error.TnethkRecordIdNotFound => "指定的 Tnet.hk 记录 ID 未匹配到目标记录",
        error.CallbackCredentialsRequired => "请填写 Callback URL",
        error.CallbackInvalidUrl => "Callback URL 格式不正确",
        error.CallbackInvalidMethod => "Callback HTTP 方法只能是 GET 或 POST",
        error.CallbackInvalidHeaders => "Callback 请求头必须是 JSON 字符串对象",
        error.CallbackHttpError => "Callback 接口返回非成功状态码",
        error.InvalidTtl => "TTL 超出所选服务商允许范围（0 表示服务商默认）",
        error.ProviderIpv6Unsupported => "所选服务商不支持 IPv6",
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
        error.InvalidWebhookMethod => "Webhook 方法只能是 auto、GET 或 POST",
        error.InvalidWebhookBodyForGet => "Webhook 方法为 GET 时正文必须为空",
        error.InvalidWebhookFailureThreshold => "Webhook 失败通知阈值需在 1-100 次之间",
        error.InvalidWebhookRetryCount => "Webhook 重试次数需在 0-5 次之间",
        error.InvalidWebhookRetryDelay => "Webhook 重试间隔需在 0-60 秒之间",
        error.InvalidConfig => "配置格式不正确",
        error.SyntaxError => "JSON 语法错误",
        error.UnexpectedEndOfInput => "JSON 内容不完整",
        error.MissingField => "配置缺少必要字段",
        error.FileNotFound => "文件不存在",
        error.AccessDenied => "权限不足",
        error.MissingFileOption => "缺少 --file 参数",
        error.InvalidArguments => "参数错误",
        error.UnknownCommand => "未知命令",
        error.MissingWebhookUrl => "请填写 Webhook URL",
        error.UnknownHostName, error.NameServerFailure, error.NoAddressReturned => "无法解析 Webhook 域名",
        error.ConnectionRefused => "Webhook 服务器拒绝连接",
        error.ConnectionResetByPeer => "Webhook 连接被服务器重置",
        error.HostUnreachable, error.NetworkUnreachable, error.NetworkDown => "无法访问 Webhook 服务器",
        error.Timeout => "Webhook 请求超时",
        error.TlsInitializationFailed, error.CertificateBundleLoadFailure => "Webhook HTTPS 连接初始化失败",
        error.InvalidHostName, error.UriMissingHost, error.UnsupportedUriScheme => "Webhook URL 无效",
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
}
