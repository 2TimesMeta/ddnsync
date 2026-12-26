const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://www.dynadot.com/set_ddns";
const ttl_choices = [_]u32{ 300, 600, 1800, 3600, 7200, 14400, 28800 };

const ErrorContent = struct {
    status: []const u8 = "",
    error_code: ?i64 = null,
    message: []const u8 = "",
    content: []const []const u8 = &.{},
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    password: []const u8,
    logger: ?*Logger,

    fn init(
        entry: *const config.DnsEntry,
        client: *std.http.Client,
        alloc: Allocator,
        logger: ?*Logger,
    ) !Api {
        const creds: *const std.json.ObjectMap = switch (entry.credentials) {
            .object => |*obj| obj,
            else => return error.InvalidCredentials,
        };
        const password = provider_meta.credentialString(creds, "ddns_password") orelse
            return error.DynadotCredentialsRequired;
        const base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse default_base,
            "/",
        );
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .password = password,
            .logger = logger,
        };
    }

    fn setRecord(
        self: *Api,
        zone: []const u8,
        host: []const u8,
        record_type: []const u8,
        ip: []const u8,
        ttl: u32,
    ) !void {
        const apex = std.mem.eql(u8, host, "@");
        var params: std.ArrayList(common.Param) = .empty;
        try params.append(self.alloc, .{
            .key = "containRoot",
            .value = if (apex) "true" else "false",
        });
        try params.append(self.alloc, .{ .key = "domain", .value = zone });
        if (!apex) try params.append(self.alloc, .{ .key = "subDomain", .value = host });
        try params.append(self.alloc, .{ .key = "type", .value = record_type });
        try params.append(self.alloc, .{ .key = "ip", .value = ip });
        const ttl_text = try std.fmt.allocPrint(self.alloc, "{d}", .{ttl});
        try params.append(self.alloc, .{ .key = "ttl", .value = ttl_text });
        try params.append(self.alloc, .{ .key = "pwd", .value = self.password });
        const query = try common.formEncode(self.alloc, params.items);
        const separator = if (std.mem.indexOfScalar(u8, self.base, '?') != null) "&" else "?";
        const url = try std.fmt.allocPrint(self.alloc, "{s}{s}{s}", .{
            self.base, separator, query,
        });
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        const response = try http.request(
            self.client,
            self.alloc,
            .GET,
            url,
            &.{
                .{ .name = "Accept", .value = "application/json, text/plain, */*" },
                .{ .name = "User-Agent", .value = user_agent },
            },
            null,
        );
        try self.checkResponse(response, record_type, host);
    }

    fn checkResponse(self: *Api, response: http.Response, record_type: []const u8, host: []const u8) !void {
        if (response.status < 200 or response.status >= 300) {
            if (self.logger) |log| {
                log.err("Dynadot HTTP {d} while setting {s} {s}: {s}", .{
                    response.status, record_type, host, trimForLog(response.body),
                });
            }
            return error.DynadotHttpError;
        }
        const body = std.mem.trim(u8, response.body, " \t\r\n");
        if (body.len == 0) return;
        if (body[0] == '<') {
            if (self.logger) |log| {
                log.err("Dynadot returned an unexpected HTML response while setting {s} {s}", .{
                    record_type, host,
                });
            }
            return error.DynadotUnexpectedResponse;
        }
        if (body[0] == '{' or body[0] == '[') {
            if (parseJson(ErrorContent, self.alloc, body)) |parsed| {
                if (std.ascii.eqlIgnoreCase(parsed.status, "error") or parsed.error_code != null) {
                    self.logError(parsed, record_type, host);
                    return error.DynadotApiError;
                }
                if (parsed.status.len > 0 and !std.ascii.eqlIgnoreCase(parsed.status, "success")) {
                    self.logError(parsed, record_type, host);
                    return error.DynadotApiError;
                }
                return;
            } else |_| {}
        }
        const lower = try std.ascii.allocLowerString(self.alloc, body);
        if (std.mem.indexOf(u8, lower, "\"status\":\"error\"") != null or
            std.mem.indexOf(u8, lower, "error") != null and
                std.mem.indexOf(u8, lower, "success") == null and
                std.mem.indexOf(u8, lower, "ok") == null)
        {
            if (self.logger) |log| {
                log.err("Dynadot error while setting {s} {s}: {s}", .{
                    record_type, host, trimForLog(body),
                });
            }
            return error.DynadotApiError;
        }
    }

    fn logError(self: *Api, parsed: ErrorContent, record_type: []const u8, host: []const u8) void {
        if (self.logger) |log| {
            if (parsed.content.len > 0) {
                log.err("Dynadot error while setting {s} {s}: {s} {s}", .{
                    record_type, host, parsed.message, parsed.content[0],
                });
            } else {
                log.err("Dynadot error while setting {s} {s}: code={?d} {s}", .{
                    record_type, host, parsed.error_code, parsed.message,
                });
            }
        }
    }
};

fn trimForLog(body: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, body, " \t\r\n");
    if (trimmed.len <= 200) return trimmed;
    return trimmed[0..200];
}

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn selectTtl(requested: u32) u32 {
    if (requested == 0) return ttl_choices[0];
    var selected = ttl_choices[0];
    for (ttl_choices) |value| {
        if (value <= requested) selected = value;
    }
    return selected;
}

pub fn updateFamily(
    entry: *const config.DnsEntry,
    client: *std.http.Client,
    alloc: Allocator,
    family: config.IpConfig,
    record_type: []const u8,
    ip: []const u8,
    io: std.Io,
    now: i64,
    logger: ?*Logger,
) !common.Outcome {
    _ = io;
    _ = now;
    if (family.domains.len == 0) return .{ .kind = .unchanged };
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone") orelse
        return error.DynadotZoneRequired;
    const zone = try common.normalizeName(alloc, configured_zone);
    const ttl = selectTtl(entry.ttl);
    if (entry.ttl != 0 and ttl != entry.ttl) {
        if (logger) |log| {
            log.warn("Dynadot: TTL {d} adjusted to supported value {d}", .{ entry.ttl, ttl });
        }
    }
    var api = try Api.init(entry, client, alloc, logger);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        if (!common.zoneMatches(domain, zone)) {
            outcome.failed += 1;
            outcome.message = @errorName(error.DynadotZoneMismatch);
            if (logger) |log| {
                log.err("Dynadot: {s} is not under configured zone {s}", .{ domain, zone });
            }
            continue;
        }
        const host = try common.relativeHost(alloc, domain, zone);
        api.setRecord(zone, host, record_type, ip, ttl) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Dynadot: failed to set {s} {s}: {s}", .{
                    record_type, domain, @errorName(err),
                });
            }
            continue;
        };
        outcome.changed += 1;
        if (logger) |log| {
            log.info("Dynadot: set {s} {s} -> {s}", .{ record_type, domain, ip });
        }
    }

    common.finalize(&outcome);
    return outcome;
}

test "Dynadot TTL snapping" {
    try std.testing.expectEqual(@as(u32, 300), selectTtl(0));
    try std.testing.expectEqual(@as(u32, 300), selectTtl(500));
    try std.testing.expectEqual(@as(u32, 600), selectTtl(1000));
    try std.testing.expectEqual(@as(u32, 1800), selectTtl(1800));
    try std.testing.expectEqual(@as(u32, 3600), selectTtl(3600));
    try std.testing.expectEqual(@as(u32, 7200), selectTtl(8000));
    try std.testing.expectEqual(@as(u32, 14400), selectTtl(20000));
    try std.testing.expectEqual(@as(u32, 28800), selectTtl(100000));
}
