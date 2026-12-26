const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://api.gcore.com";
const default_ttl: u32 = 60;
const page_size: u64 = 1000;

const Zone = struct {
    name: []const u8 = "",
    enabled: ?bool = null,
};

const ZonePage = struct {
    total_amount: u64 = 0,
    zones: []const Zone = &.{},
};

const ResourceRecord = struct {
    content: []const []const u8 = &.{},
    enabled: bool = true,
    meta: ?std.json.Value = null,
};

const Rrset = struct {
    ttl: ?u32 = null,
    resource_records: []const ResourceRecord = &.{},
    pickers: ?std.json.Value = null,
    meta: ?std.json.Value = null,
    filter_set_id: ?std.json.Value = null,
};

const ErrorBody = struct {
    @"error": []const u8 = "",
    title: []const u8 = "",
    detail: []const u8 = "",
    message: []const u8 = "",
};

const ZoneRef = struct {
    name: []const u8,
};

const SetResult = enum { changed, unchanged };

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
        const token = provider_meta.credentialString(creds, "api_key") orelse
            return error.GcoreCredentialsRequired;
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
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        const authorization = try std.fmt.allocPrint(self.alloc, "APIKey {s}", .{self.token});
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
        var detail: []const u8 = "";
        if (response.body.len > 0) {
            if (parseJson(ErrorBody, self.alloc, response.body)) |body| {
                detail = body.@"error";
                if (detail.len == 0) detail = body.detail;
                if (detail.len == 0) detail = body.title;
                if (detail.len == 0) detail = body.message;
            } else |_| {}
        }
        if (self.logger) |log| {
            log.err("Gcore HTTP {d} while {s}: {s}", .{ response.status, action, detail });
        }
        return if (detail.len > 0) error.GcoreApiError else error.GcoreHttpError;
    }

    fn ensureSuccess(self: *Api, response: http.Response, action: []const u8) !void {
        if (response.status >= 200 and response.status < 300) return;
        return self.fail(response, action);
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

fn isNonEmpty(value: ?std.json.Value) bool {
    const item = value orelse return false;
    return switch (item) {
        .null => false,
        .bool => |flag| flag,
        .integer => |number| number != 0,
        .float => |number| number != 0,
        .number_string => |text| text.len > 0,
        .string => |text| text.len > 0,
        .array => |array| array.items.len > 0,
        .object => |object| object.count() > 0,
    };
}

fn listZones(api: *Api, alloc: Allocator) ![]const Zone {
    var zones: std.ArrayList(Zone) = .empty;
    var offset: u64 = 0;
    var collected: u64 = 0;
    var pages: usize = 0;
    while (pages < 10000) : (pages += 1) {
        const limit_text = try std.fmt.allocPrint(alloc, "{d}", .{page_size});
        const offset_text = try std.fmt.allocPrint(alloc, "{d}", .{offset});
        const query = try common.formEncode(alloc, &.{
            .{ .key = "limit", .value = limit_text },
            .{ .key = "offset", .value = offset_text },
        });
        const path = try std.fmt.allocPrint(alloc, "/dns/v2/zones?{s}", .{query});
        const response = try api.send(.GET, path, null);
        try api.ensureSuccess(response, "list zones");
        const page = try parseJson(ZonePage, alloc, response.body);
        for (page.zones) |zone| {
            try zones.append(alloc, zone);
        }
        collected += page.zones.len;
        if (page.zones.len == 0 or collected >= page.total_amount) break;
        offset += page.zones.len;
    }
    return zones.toOwnedSlice(alloc);
}

fn selectZone(
    alloc: Allocator,
    fqdn: []const u8,
    configured_zone: ?[]const u8,
    zones: []const Zone,
    logger: ?*Logger,
) !ZoneRef {
    if (configured_zone) |zone_name| {
        const zone = try common.normalizeName(alloc, zone_name);
        if (!common.zoneMatches(fqdn, zone)) return error.GcoreZoneMismatch;
        return .{ .name = zone };
    }
    var best: ?Zone = null;
    var best_name: []const u8 = "";
    for (zones) |zone| {
        const name = try common.normalizeName(alloc, zone.name);
        if (!common.zoneMatches(fqdn, name)) continue;
        if (best == null or name.len > best_name.len) {
            best = zone;
            best_name = name;
        }
    }
    if (best) |zone| {
        if (zone.enabled == false) {
            if (logger) |log| {
                log.err("Gcore: zone {s} is disabled", .{best_name});
            }
            return error.GcoreZoneDisabled;
        }
        return .{ .name = best_name };
    }
    return error.GcoreZoneNotFound;
}

fn encodedRecordPath(
    alloc: Allocator,
    zone: []const u8,
    fqdn: []const u8,
    record_type: []const u8,
) ![]const u8 {
    const encoded_zone = try common.percentEncode(alloc, zone, false);
    const encoded_fqdn = try common.percentEncode(alloc, fqdn, false);
    return std.fmt.allocPrint(
        alloc,
        "/dns/v2/zones/{s}/{s}/{s}",
        .{ encoded_zone, encoded_fqdn, record_type },
    );
}

fn getRrset(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    fqdn: []const u8,
    record_type: []const u8,
) !?Rrset {
    const path = try encodedRecordPath(alloc, zone, fqdn, record_type);
    const response = try api.send(.GET, path, null);
    if (response.status == 404) return null;
    try api.ensureSuccess(response, "get RRset");
    return try parseJson(Rrset, alloc, response.body);
}

fn buildBody(alloc: Allocator, ip: []const u8, ttl: u32) ![]u8 {
    return std.fmt.allocPrint(
        alloc,
        "{{\"ttl\":{d},\"resource_records\":[{{\"content\":[\"{s}\"],\"enabled\":true}}]}}",
        .{ ttl, ip },
    );
}

fn createRrset(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    fqdn: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
) !void {
    const path = try encodedRecordPath(alloc, zone, fqdn, record_type);
    const body = try buildBody(alloc, ip, ttl);
    const response = try api.send(.POST, path, body);
    if (response.status == 409) return error.GcoreConflict;
    try api.ensureSuccess(response, "create RRset");
}

fn updateRrset(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    fqdn: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
) !void {
    const path = try encodedRecordPath(alloc, zone, fqdn, record_type);
    const body = try buildBody(alloc, ip, ttl);
    const response = try api.send(.PUT, path, body);
    try api.ensureSuccess(response, "update RRset");
}

fn setRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    fqdn: []const u8,
    record_type: []const u8,
    ip: []const u8,
    entry_ttl: u32,
    logger: ?*Logger,
) !SetResult {
    if (try getRrset(api, alloc, zone, fqdn, record_type)) |existing| {
        return updateExisting(api, alloc, zone, fqdn, record_type, ip, entry_ttl, existing, logger);
    }
    const ttl = if (entry_ttl > 0) entry_ttl else default_ttl;
    createRrset(api, alloc, zone, fqdn, record_type, ip, ttl) catch |err| {
        if (err != error.GcoreConflict) return err;
        if (try getRrset(api, alloc, zone, fqdn, record_type)) |existing| {
            return updateExisting(api, alloc, zone, fqdn, record_type, ip, entry_ttl, existing, logger);
        }
        return error.GcoreConflict;
    };
    if (logger) |log| {
        log.info("Gcore: created {s} {s} -> {s}", .{ record_type, fqdn, ip });
    }
    return .changed;
}

fn updateExisting(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    fqdn: []const u8,
    record_type: []const u8,
    ip: []const u8,
    entry_ttl: u32,
    existing: Rrset,
    logger: ?*Logger,
) !SetResult {
    if (isNonEmpty(existing.pickers) or isNonEmpty(existing.meta) or
        isNonEmpty(existing.filter_set_id))
    {
        if (logger) |log| {
            log.err("Gcore: RRset {s} {s} uses pickers/meta/filter_set_id; refusing to overwrite", .{
                record_type, fqdn,
            });
        }
        return error.GcoreAdvancedRrsetUnsupported;
    }
    for (existing.resource_records) |record| {
        if (isNonEmpty(record.meta)) {
            if (logger) |log| {
                log.err("Gcore: RRset {s} {s} has record-level meta; refusing to overwrite", .{
                    record_type, fqdn,
                });
            }
            return error.GcoreAdvancedRrsetUnsupported;
        }
        if (!record.enabled) {
            if (logger) |log| {
                log.err("Gcore: RRset {s} {s} contains disabled records", .{ record_type, fqdn });
            }
            return error.GcoreRecordDisabled;
        }
    }
    const ttl = if (entry_ttl > 0) entry_ttl else (existing.ttl orelse default_ttl);
    if (existing.resource_records.len == 1) {
        const record = existing.resource_records[0];
        if (record.content.len == 1 and ipEqual(record.content[0], ip) and
            (existing.ttl orelse 0) == ttl)
        {
            return .unchanged;
        }
    } else if (existing.resource_records.len > 1) {
        if (logger) |log| {
            log.warn("Gcore: replacing {d} values for {s} {s} with {s}", .{
                existing.resource_records.len, record_type, fqdn, ip,
            });
        }
    }
    try updateRrset(api, alloc, zone, fqdn, record_type, ip, ttl);
    if (logger) |log| {
        log.info("Gcore: updated {s} {s} -> {s}", .{ record_type, fqdn, ip });
    }
    return .changed;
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
    const zones = if (configured_zone == null) try listZones(&api, alloc) else &.{};
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = selectZone(alloc, domain, configured_zone, zones, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Gcore: failed to find zone for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const result = setRecord(
            &api,
            alloc,
            zone.name,
            domain,
            record_type,
            ip,
            entry.ttl,
            logger,
        ) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Gcore: failed to update {s} {s}: {s}", .{
                    record_type, domain, @errorName(err),
                });
            }
            continue;
        };
        switch (result) {
            .changed => outcome.changed += 1,
            .unchanged => outcome.unchanged += 1,
        }
    }

    common.finalize(&outcome);
    return outcome;
}

test "Gcore value emptiness and comparison" {
    try std.testing.expect(!isNonEmpty(null));
    try std.testing.expect(!isNonEmpty(.null));
    try std.testing.expect(!isNonEmpty(.{ .string = "" }));
    try std.testing.expect(isNonEmpty(.{ .string = "x" }));
    try std.testing.expect(isNonEmpty(.{ .integer = 1 }));
    try std.testing.expect(!isNonEmpty(.{ .integer = 0 }));
    try std.testing.expect(ipEqual("2001:db8::1", "2001:DB8::1"));
}
