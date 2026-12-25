const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

pub const Kind = enum { success, unchanged, failed };

pub const Outcome = struct {
    kind: Kind = .unchanged,
    changed: usize = 0,
    unchanged: usize = 0,
    failed: usize = 0,
    message: []const u8 = "",
};

const ApiError = struct {
    code: i64 = 0,
    message: []const u8 = "",
};

const ApiStatus = struct {
    success: bool = false,
    errors: []const ApiError = &.{},
};

const Zone = struct {
    id: []const u8 = "",
    name: []const u8 = "",
};

const ZoneList = struct {
    success: bool = false,
    errors: []const ApiError = &.{},
    result: []const Zone = &.{},
};

const Record = struct {
    id: []const u8 = "",
    content: []const u8 = "",
    ttl: u32 = 1,
    proxied: bool = false,
};

const RecordList = struct {
    success: bool = false,
    errors: []const ApiError = &.{},
    result: []const Record = &.{},
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    zone_id: ?[]const u8,
    headers: [6]std.http.Header,
    header_count: usize,
    logger: ?*Logger,

    fn init(
        entry: *const config.DnsEntry,
        client: *std.http.Client,
        alloc: Allocator,
        logger: ?*Logger,
    ) !Api {
        var creds_value = entry.credentials;
        const creds: *const std.json.ObjectMap = switch (creds_value) {
            .object => |*obj| obj,
            else => return error.InvalidCredentials,
        };

        var headers: [6]std.http.Header = undefined;
        var count: usize = 0;

        const user_agent = try std.fmt.allocPrint(alloc, "ddnsync/{s}", .{version});
        headers[count] = .{ .name = "User-Agent", .value = user_agent };
        count += 1;
        headers[count] = .{ .name = "Accept", .value = "application/json" };
        count += 1;
        headers[count] = .{ .name = "Content-Type", .value = "application/json" };
        count += 1;

        const token = provider_meta.credentialString(creds, "api_token");
        if (token) |tok| {
            const value = try std.fmt.allocPrint(alloc, "Bearer {s}", .{tok});
            headers[count] = .{ .name = "Authorization", .value = value };
            count += 1;
        } else {
            const email = provider_meta.credentialString(creds, "email") orelse
                return error.CloudflareCredentialsRequired;
            const api_key = provider_meta.credentialString(creds, "api_key") orelse
                return error.CloudflareCredentialsRequired;
            headers[count] = .{ .name = "X-Auth-Email", .value = email };
            count += 1;
            headers[count] = .{ .name = "X-Auth-Key", .value = api_key };
            count += 1;
        }

        return .{
            .alloc = alloc,
            .client = client,
            .base = std.mem.trimEnd(u8, provider_meta.apiBase(creds), "/"),
            .zone_id = provider_meta.credentialString(creds, "zone_id"),
            .headers = headers,
            .header_count = count,
            .logger = logger,
        };
    }

    fn get(self: *Api, path: []const u8, alloc: Allocator) !http.Response {
        const url = try std.fmt.allocPrint(alloc, "{s}{s}", .{ self.base, path });
        return http.request(self.client, alloc, .GET, url, self.headers[0..self.header_count], null);
    }

    fn send(self: *Api, method: std.http.Method, path: []const u8, body: []const u8, alloc: Allocator) !http.Response {
        const url = try std.fmt.allocPrint(alloc, "{s}{s}", .{ self.base, path });
        return http.request(self.client, alloc, method, url, self.headers[0..self.header_count], body);
    }

    fn checkHttp(self: *Api, status: u16, what: []const u8) !void {
        if (status >= 200 and status < 300) return;
        if (self.logger) |log| {
            log.err("Cloudflare HTTP {d} while {s}", .{ status, what });
        }
        return error.CloudflareHttpError;
    }

    fn checkSuccess(self: *Api, success: bool, errors: []const ApiError, what: []const u8) !void {
        if (success) return;
        var message: []const u8 = "unknown error";
        for (errors) |err| {
            if (err.message.len > 0) {
                message = err.message;
                break;
            }
        }
        if (self.logger) |log| {
            log.err("Cloudflare API error while {s}: {s}", .{ what, message });
        }
        return error.CloudflareApiError;
    }
};

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn findZone(api: *Api, alloc: Allocator, domain: []const u8) ![]const u8 {
    if (api.zone_id) |zone_id| {
        if (zone_id.len > 0) return zone_id;
    }

    var candidate = domain;
    while (true) {
        const path = try std.fmt.allocPrint(
            alloc,
            "/zones?name={s}&status=active&per_page=50",
            .{candidate},
        );
        const response = try api.get(path, alloc);
        try api.checkHttp(response.status, "query zones");
        const data = try parseJson(ZoneList, alloc, response.body);
        try api.checkSuccess(data.success, data.errors, "query zones");

        for (data.result) |zone| {
            if (std.mem.eql(u8, zone.name, candidate)) return zone.id;
        }

        const dot = std.mem.indexOfScalar(u8, candidate, '.') orelse break;
        candidate = candidate[dot + 1 ..];
        if (std.mem.indexOfScalar(u8, candidate, '.') == null) break;
    }

    if (api.logger) |log| {
        log.err("Cloudflare zone not found for domain {s}", .{domain});
    }
    return error.CloudflareZoneNotFound;
}

fn updateRecord(
    api: *Api,
    alloc: Allocator,
    record_type: []const u8,
    domain: []const u8,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !bool {
    const zone_id = try findZone(api, alloc, domain);
    const list_path = try std.fmt.allocPrint(
        alloc,
        "/zones/{s}/dns_records?type={s}&name={s}&per_page=50",
        .{ zone_id, record_type, domain },
    );
    const list_response = try api.get(list_path, alloc);
    try api.checkHttp(list_response.status, "list DNS records");
    const list = try parseJson(RecordList, alloc, list_response.body);
    try api.checkSuccess(list.success, list.errors, "list DNS records");

    const ttl_effective: u32 = if (ttl == 0) 1 else ttl;

    if (list.result.len == 0) {
        const body = try std.fmt.allocPrint(
            alloc,
            "{{\"type\":\"{s}\",\"name\":\"{s}\",\"content\":\"{s}\",\"ttl\":{d},\"proxied\":false}}",
            .{ record_type, domain, ip, ttl_effective },
        );
        const create_path = try std.fmt.allocPrint(alloc, "/zones/{s}/dns_records", .{zone_id});
        const create_response = try api.send(.POST, create_path, body, alloc);
        try api.checkHttp(create_response.status, "create DNS record");
        const status = try parseJson(ApiStatus, alloc, create_response.body);
        try api.checkSuccess(status.success, status.errors, "create DNS record");
        if (logger) |log| {
            log.info("Cloudflare: created {s} {s} -> {s}", .{ record_type, domain, ip });
        }
        return true;
    }

    var changed = false;
    for (list.result) |record| {
        const content_same = std.mem.eql(u8, record.content, ip);
        const ttl_same = record.ttl == ttl_effective;
        if (content_same and ttl_same) continue;

        const patch_path = try std.fmt.allocPrint(
            alloc,
            "/zones/{s}/dns_records/{s}",
            .{ zone_id, record.id },
        );
        const body = try std.fmt.allocPrint(
            alloc,
            "{{\"type\":\"{s}\",\"name\":\"{s}\",\"content\":\"{s}\",\"ttl\":{d}}}",
            .{ record_type, domain, ip, ttl_effective },
        );
        const response = try api.send(.PATCH, patch_path, body, alloc);
        try api.checkHttp(response.status, "update DNS record");
        const status = try parseJson(ApiStatus, alloc, response.body);
        try api.checkSuccess(status.success, status.errors, "update DNS record");
        changed = true;
        if (logger) |log| {
            log.info("Cloudflare: updated {s} {s} -> {s}", .{ record_type, domain, ip });
        }
    }

    return changed;
}

pub fn updateFamily(
    entry: *const config.DnsEntry,
    client: *std.http.Client,
    alloc: Allocator,
    family: config.IpConfig,
    record_type: []const u8,
    ip: []const u8,
    logger: ?*Logger,
) !Outcome {
    if (family.domains.len == 0) return .{ .kind = .unchanged };

    var api = try Api.init(entry, client, alloc, logger);
    var outcome = Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try lowerAscii(alloc, raw_domain);
        const changed = updateRecord(&api, alloc, record_type, domain, ip, entry.ttl, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Cloudflare: failed to update {s} {s}: {s}", .{
                    record_type, domain, @errorName(err),
                });
            }
            continue;
        };
        if (changed) {
            outcome.changed += 1;
        } else {
            outcome.unchanged += 1;
        }
    }

    if (outcome.failed > 0) {
        outcome.kind = .failed;
    } else if (outcome.changed > 0) {
        outcome.kind = .success;
    } else {
        outcome.kind = .unchanged;
    }
    return outcome;
}

fn lowerAscii(alloc: Allocator, text: []const u8) ![]u8 {
    const out = try alloc.dupe(u8, text);
    for (out) |*ch| ch.* = std.ascii.toLower(ch.*);
    return out;
}

test "lowercase domain helper" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings(
        "example.com",
        try lowerAscii(arena.allocator(), "Example.COM"),
    );
    _ = updateFamily;
}
