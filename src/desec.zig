const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://desec.io/api/v1";
const default_ttl: u32 = 3600;

const Domain = struct {
    name: []const u8 = "",
    minimum_ttl: u32 = 0,
};

const Rrset = struct {
    subname: []const u8 = "",
    type: []const u8 = "",
    ttl: u32 = 0,
    records: []const []const u8 = &.{},
};

const ErrorDetail = struct {
    detail: []const u8 = "",
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    token: []const u8,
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
        const token = provider_meta.credentialString(creds, "token") orelse
            return error.DeSECCredentialsRequired;
        const base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse default_base,
            "/",
        );
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .token = token,
            .logger = logger,
        };
    }

    fn send(
        self: *Api,
        method: std.http.Method,
        path: []const u8,
        body: ?[]const u8,
    ) !http.Response {
        const authorization = try std.fmt.allocPrint(self.alloc, "Token {s}", .{self.token});
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        var headers_buf: [5]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "Authorization", .value = authorization };
        count += 1;
        headers_buf[count] = .{ .name = "Accept", .value = "application/json" };
        count += 1;
        if (body != null) {
            headers_buf[count] = .{ .name = "Content-Type", .value = "application/json" };
            count += 1;
        }
        headers_buf[count] = .{ .name = "User-Agent", .value = user_agent };
        count += 1;
        const url = try std.fmt.allocPrint(self.alloc, "{s}{s}", .{ self.base, path });
        return http.request(
            self.client,
            self.alloc,
            method,
            url,
            headers_buf[0..count],
            body,
        );
    }

    fn fail(self: *Api, response: http.Response, action: []const u8) !void {
        if (response.status >= 200 and response.status < 300) return;
        if (response.body.len > 0) {
            if (parseJson(ErrorDetail, self.alloc, response.body)) |detail| {
                if (detail.detail.len > 0) {
                    if (self.logger) |log| {
                        log.err("deSEC error while {s}: {s}", .{ action, detail.detail });
                    }
                    return error.DeSECApiError;
                }
            } else |_| {}
        }
        if (self.logger) |log| {
            log.err("deSEC HTTP {d} while {s}", .{ response.status, action });
        }
        return error.DeSECHttpError;
    }
};

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn ipEqual(expected: []const u8, actual: []const u8) bool {
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        return std.ascii.eqlIgnoreCase(expected, actual);
    }
    return std.mem.eql(u8, expected, actual);
}

fn domainForFqdn(
    api: *Api,
    alloc: Allocator,
    fqdn: []const u8,
    configured_zone: ?[]const u8,
) !Domain {
    if (configured_zone) |zone_name| {
        const zone = try common.normalizeName(alloc, zone_name);
        if (!common.zoneMatches(fqdn, zone)) return error.DeSECZoneMismatch;
        const encoded = try common.percentEncode(alloc, zone, false);
        const path = try std.fmt.allocPrint(alloc, "/domains/{s}/", .{encoded});
        const response = try api.send(.GET, path, null);
        try api.fail(response, "get domain");
        const domain = try parseJson(Domain, alloc, response.body);
        if (!std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, domain.name, "."), zone)) {
            return error.DeSECZoneMismatch;
        }
        return domain;
    }

    const encoded = try common.percentEncode(alloc, fqdn, false);
    const path = try std.fmt.allocPrint(alloc, "/domains/?owns_qname={s}", .{encoded});
    const response = try api.send(.GET, path, null);
    try api.fail(response, "find domain");
    const domains = try parseJson([]const Domain, alloc, response.body);
    if (domains.len == 0) {
        if (api.logger) |log| {
            log.err("deSEC: domain not found for {s}", .{fqdn});
        }
        return error.DeSECZoneNotFound;
    }
    for (domains) |domain| {
        const normalized = try common.normalizeName(alloc, domain.name);
        if (common.zoneMatches(fqdn, normalized)) return domain;
    }
    return error.DeSECZoneNotFound;
}

fn effectiveTtl(requested: u32, current: u32, minimum: u32) u32 {
    if (requested > 0) {
        const floor = if (minimum > 0) minimum else 1;
        return if (requested < floor) floor else requested;
    }
    if (current > 0) return current;
    if (minimum > 0 and minimum > default_ttl) return minimum;
    return default_ttl;
}

fn createRrset(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    minimum_ttl: u32,
    logger: ?*Logger,
) !void {
    const subname = if (std.mem.eql(u8, host, "@")) "" else host;
    const target_ttl = effectiveTtl(ttl, 0, minimum_ttl);
    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"subname\":\"{s}\",\"type\":\"{s}\",\"ttl\":{d},\"records\":[\"{s}\"]}}",
        .{ subname, record_type, target_ttl, ip },
    );
    const encoded_zone = try common.percentEncode(alloc, zone, false);
    const path = try std.fmt.allocPrint(alloc, "/domains/{s}/rrsets/", .{encoded_zone});
    const response = try api.send(.POST, path, body);
    try api.fail(response, "create RRset");
    if (logger) |log| {
        log.info("deSEC: created {s} {s} -> {s}", .{ record_type, host, ip });
    }
}

fn updateRrset(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    minimum_ttl: u32,
    logger: ?*Logger,
) !bool {
    const encoded_zone = try common.percentEncode(alloc, zone, false);
    const encoded_host = try common.percentEncode(alloc, host, false);
    const path_host = if (std.mem.eql(u8, host, "@")) "@" else encoded_host;
    const path = try std.fmt.allocPrint(
        alloc,
        "/domains/{s}/rrsets/{s}/{s}/",
        .{ encoded_zone, path_host, record_type },
    );
    const response = try api.send(.GET, path, null);

    var current: ?Rrset = null;
    if (response.status == 404) {
        current = null;
    } else {
        try api.fail(response, "get RRset");
        current = try parseJson(Rrset, alloc, response.body);
    }

    if (current == null) {
        try createRrset(
            api,
            alloc,
            zone,
            host,
            record_type,
            ip,
            ttl,
            minimum_ttl,
            logger,
        );
        return true;
    }

    const rrset = current.?;
    const target_ttl = effectiveTtl(ttl, rrset.ttl, minimum_ttl);
    const single_same = rrset.records.len == 1 and ipEqual(rrset.records[0], ip);
    if (single_same and (ttl == 0 or rrset.ttl == target_ttl)) return false;

    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"ttl\":{d},\"records\":[\"{s}\"]}}",
        .{ target_ttl, ip },
    );
    const patch_response = try api.send(.PATCH, path, body);
    try api.fail(patch_response, "update RRset");
    if (logger) |log| {
        if (rrset.records.len > 1) {
            log.warn("deSEC: replaced {d} values for {s} {s} with the current IP", .{
                rrset.records.len, record_type, host,
            });
        }
        log.info("deSEC: updated {s} {s} -> {s}", .{ record_type, host, ip });
    }
    return true;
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
    const configured_zone = provider_meta.credentialString(creds, "zone");
    var api = try Api.init(entry, client, alloc, logger);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone_domain = domainForFqdn(&api, alloc, domain, configured_zone) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("deSEC: failed to find domain for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const zone = try common.normalizeName(alloc, zone_domain.name);
        const host = try common.relativeHost(alloc, domain, zone);
        const changed = updateRrset(
            &api,
            alloc,
            zone,
            host,
            record_type,
            ip,
            entry.ttl,
            zone_domain.minimum_ttl,
            logger,
        ) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("deSEC: failed to update {s} {s}: {s}", .{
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

    common.finalize(&outcome);
    return outcome;
}

test "deSEC TTL floor and default" {
    try std.testing.expectEqual(@as(u32, 3600), effectiveTtl(0, 0, 900));
    try std.testing.expectEqual(@as(u32, 7200), effectiveTtl(0, 0, 7200));
    try std.testing.expectEqual(@as(u32, 7200), effectiveTtl(60, 0, 7200));
    try std.testing.expectEqual(@as(u32, 600), effectiveTtl(0, 600, 7200));
    try std.testing.expectEqual(@as(u32, 3600), effectiveTtl(3600, 0, 0));
}
