const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://api.godaddy.com/v1";
const domain_page_size: u64 = 1000;
const record_page_size: u64 = 100;
const min_ttl: u32 = 600;
const max_ttl: u32 = 86400;
const default_ttl: u32 = 600;

const Domain = struct {
    domain: []const u8 = "",
    status: []const u8 = "",
    nameServers: []const []const u8 = &.{},
};

const Record = struct {
    name: []const u8 = "",
    type: []const u8 = "",
    data: []const u8 = "",
    ttl: u32 = 0,
};

const ErrorField = struct {
    path: []const u8 = "",
    code: []const u8 = "",
    message: []const u8 = "",
};

const ErrorBody = struct {
    code: []const u8 = "",
    message: []const u8 = "",
    fields: []const ErrorField = &.{},
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    authorization: []const u8,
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
        const authorization = if (provider_meta.credentialString(creds, "personal_access_token")) |token|
            try std.fmt.allocPrint(alloc, "Bearer {s}", .{token})
        else blk: {
            const key = provider_meta.credentialString(creds, "api_key") orelse
                return error.GoDaddyCredentialsRequired;
            const secret = provider_meta.credentialString(creds, "api_secret") orelse
                return error.GoDaddyCredentialsRequired;
            break :blk try std.fmt.allocPrint(alloc, "sso-key {s}:{s}", .{ key, secret });
        };
        const base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse default_base,
            "/",
        );
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .authorization = authorization,
            .logger = logger,
        };
    }

    fn send(
        self: *Api,
        method: std.http.Method,
        path: []const u8,
        body: ?[]const u8,
    ) !http.Response {
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        var headers_buf: [5]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "Authorization", .value = self.authorization };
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
            if (parseJson(ErrorBody, self.alloc, response.body)) |error_body| {
                if (error_body.code.len > 0 or error_body.message.len > 0) {
                    if (self.logger) |log| {
                        log.err("GoDaddy error while {s}: {s} {s}", .{
                            action, error_body.code, error_body.message,
                        });
                    }
                    if (error_body.fields.len > 0) {
                        if (self.logger) |log| {
                            const field = error_body.fields[0];
                            log.err("GoDaddy field error while {s}: {s} {s} {s}", .{
                                action, field.path, field.code, field.message,
                            });
                        }
                    }
                    return error.GoDaddyApiError;
                }
            } else |_| {}
        }
        if (self.logger) |log| {
            log.err("GoDaddy HTTP {d} while {s}", .{ response.status, action });
        }
        return error.GoDaddyHttpError;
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

fn nameserverIsGoDaddy(server: []const u8) bool {
    const trimmed = std.mem.trimEnd(u8, server, ".");
    return std.ascii.endsWithIgnoreCase(trimmed, ".domaincontrol.com") or
        std.ascii.endsWithIgnoreCase(trimmed, ".secureserver.net") or
        std.ascii.endsWithIgnoreCase(trimmed, ".godaddy.com");
}

fn loadDomains(api: *Api, alloc: Allocator) ![]const Domain {
    var domains: std.ArrayList(Domain) = .empty;
    var marker: ?[]const u8 = null;
    var pages: usize = 0;
    while (pages < 1000) : (pages += 1) {
        var params: std.ArrayList(common.Param) = .empty;
        const limit_text = try std.fmt.allocPrint(alloc, "{d}", .{domain_page_size});
        try params.append(alloc, .{ .key = "limit", .value = limit_text });
        try params.append(alloc, .{ .key = "includes", .value = "nameServers" });
        if (marker) |value| {
            try params.append(alloc, .{ .key = "marker", .value = value });
        }
        const query = try common.formEncode(alloc, params.items);
        const path = try std.fmt.allocPrint(alloc, "/domains?{s}", .{query});
        const response = try api.send(.GET, path, null);
        try api.fail(response, "list domains");
        const page = try parseJson([]const Domain, alloc, response.body);
        for (page) |domain| {
            try domains.append(alloc, domain);
        }
        if (page.len == 0) break;
        if (page.len < domain_page_size) break;
        const next_marker = page[page.len - 1].domain;
        if (marker) |previous| {
            if (std.mem.eql(u8, previous, next_marker)) break;
        }
        marker = next_marker;
        if (marker.?.len == 0) break;
    }
    return domains.toOwnedSlice(alloc);
}

fn selectZone(
    alloc: Allocator,
    fqdn: []const u8,
    configured_zone: ?[]const u8,
    domains: []const Domain,
    logger: ?*Logger,
) ![]const u8 {
    if (configured_zone) |zone_name| {
        const zone = try common.normalizeName(alloc, zone_name);
        if (!common.zoneMatches(fqdn, zone)) return error.GoDaddyZoneMismatch;
        return zone;
    }
    var best_zone: ?[]const u8 = null;
    var best_domain: ?Domain = null;
    for (domains) |domain| {
        const zone = try common.normalizeName(alloc, domain.domain);
        if (!common.zoneMatches(fqdn, zone)) continue;
        if (best_zone == null or zone.len > best_zone.?.len) {
            best_zone = zone;
            best_domain = domain;
        }
    }
    if (best_domain) |domain| {
        if (domain.status.len > 0 and !std.ascii.eqlIgnoreCase(domain.status, "ACTIVE")) {
            if (logger) |log| {
                log.err("GoDaddy domain {s} is not ACTIVE ({s})", .{ domain.domain, domain.status });
            }
            return error.GoDaddyDomainNotActive;
        }
        if (domain.nameServers.len > 0) {
            var managed = false;
            for (domain.nameServers) |server| {
                if (nameserverIsGoDaddy(server)) {
                    managed = true;
                    break;
                }
            }
            if (!managed) {
                if (logger) |log| {
                    log.err("GoDaddy nameservers are not used for {s}", .{domain.domain});
                }
                return error.GoDaddyNameserverNotManaged;
            }
        }
        return best_zone.?;
    }
    if (logger) |log| {
        log.err("GoDaddy zone not found for {s}", .{fqdn});
    }
    return error.GoDaddyZoneNotFound;
}

fn listRecords(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    record_type: []const u8,
    host: []const u8,
) !std.ArrayList(Record) {
    const encoded_zone = try common.percentEncode(alloc, zone, false);
    const encoded_host = try common.percentEncode(alloc, host, false);
    const base_path = try std.fmt.allocPrint(
        alloc,
        "/domains/{s}/records/{s}/{s}",
        .{ encoded_zone, record_type, encoded_host },
    );
    var records: std.ArrayList(Record) = .empty;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (pages < 1000) : (pages += 1) {
        const offset_text = try std.fmt.allocPrint(alloc, "{d}", .{offset});
        const limit_text = try std.fmt.allocPrint(alloc, "{d}", .{record_page_size});
        const query = try common.formEncode(alloc, &.{
            .{ .key = "limit", .value = limit_text },
            .{ .key = "offset", .value = offset_text },
        });
        const path = try std.fmt.allocPrint(alloc, "{s}?{s}", .{ base_path, query });
        const response = try api.send(.GET, path, null);
        try api.fail(response, "get DNS records");
        const page = try parseJson([]const Record, alloc, response.body);
        for (page) |record| {
            try records.append(alloc, record);
        }
        if (page.len == 0 or page.len < record_page_size) break;
        offset += page.len;
    }
    return records;
}

fn putRecords(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    record_type: []const u8,
    host: []const u8,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !void {
    const encoded_zone = try common.percentEncode(alloc, zone, false);
    const encoded_host = try common.percentEncode(alloc, host, false);
    const path = try std.fmt.allocPrint(
        alloc,
        "/domains/{s}/records/{s}/{s}",
        .{ encoded_zone, record_type, encoded_host },
    );
    const body = try std.fmt.allocPrint(
        alloc,
        "[{{\"data\":\"{s}\",\"ttl\":{d}}}]",
        .{ ip, ttl },
    );
    const response = try api.send(.PUT, path, body);
    try api.fail(response, "replace DNS records");
    if (logger) |log| {
        log.info("GoDaddy: set {s} {s} -> {s}", .{ record_type, host, ip });
    }
}

fn updateRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !bool {
    const records = try listRecords(api, alloc, zone, record_type, host);
    var target_ttl: u32 = if (ttl > 0) ttl else default_ttl;
    if (ttl == 0 and records.items.len > 0) {
        const existing_ttl = records.items[0].ttl;
        if (existing_ttl >= min_ttl and existing_ttl <= max_ttl) {
            target_ttl = existing_ttl;
        }
    }
    if (target_ttl < min_ttl) target_ttl = min_ttl;
    if (target_ttl > max_ttl) target_ttl = max_ttl;

    if (records.items.len == 1 and
        ipEqual(records.items[0].data, ip) and
        records.items[0].ttl == target_ttl)
    {
        return false;
    }
    try putRecords(api, alloc, zone, record_type, host, ip, target_ttl, logger);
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
    const domains = if (configured_zone == null) try loadDomains(&api, alloc) else &.{};
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = selectZone(alloc, domain, configured_zone, domains, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("GoDaddy: failed to find zone for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const host = try common.relativeHost(alloc, domain, zone);
        const changed = updateRecord(
            &api,
            alloc,
            zone,
            host,
            record_type,
            ip,
            entry.ttl,
            logger,
        ) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("GoDaddy: failed to update {s} {s}: {s}", .{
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

test "GoDaddy nameserver and host helpers" {
    try std.testing.expect(nameserverIsGoDaddy("ns01.domaincontrol.com"));
    try std.testing.expect(nameserverIsGoDaddy("NS2.SECURESERVER.NET."));
    try std.testing.expect(!nameserverIsGoDaddy("ns1.example.net"));
    try std.testing.expect(ipEqual("2001:db8::1", "2001:DB8::1"));
}
