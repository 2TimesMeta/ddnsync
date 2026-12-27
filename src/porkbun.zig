const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const txt = @import("dns_txt.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://api.porkbun.com/api/json/v3";
const page_size = 1000;

const Domain = struct {
    domain: []const u8 = "",
    apiAccess: i64 = 1,
};

const Record = struct {
    id: []const u8 = "",
    name: []const u8 = "",
    type: []const u8 = "",
    content: []const u8 = "",
    ttl: []const u8 = "",
};

const Response = struct {
    status: []const u8 = "",
    code: []const u8 = "",
    message: []const u8 = "",
    count: u64 = 0,
    domains: []const Domain = &.{},
    records: []const Record = &.{},
    id: ?i64 = null,
    warnings: []const std.json.Value = &.{},
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    api_key: []const u8,
    secret_api_key: []const u8,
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
        const api_key = provider_meta.credentialString(creds, "api_key") orelse
            return error.PorkbunCredentialsRequired;
        const secret_api_key = provider_meta.credentialString(creds, "secret_api_key") orelse
            return error.PorkbunCredentialsRequired;
        const base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse default_base,
            "/",
        );
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .api_key = api_key,
            .secret_api_key = secret_api_key,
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
        var headers_buf: [6]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "X-API-Key", .value = self.api_key };
        count += 1;
        headers_buf[count] = .{ .name = "X-Secret-API-Key", .value = self.secret_api_key };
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

    fn parse(self: *Api, response: http.Response, action: []const u8) !Response {
        const parsed = parseJson(Response, self.alloc, response.body) catch |err| {
            if (self.logger) |log| {
                log.err("Porkbun HTTP {d} while {s}", .{ response.status, action });
            }
            return err;
        };
        if (response.status < 200 or response.status >= 300 or
            !std.ascii.eqlIgnoreCase(parsed.status, "SUCCESS"))
        {
            if (self.logger) |log| {
                if (parsed.code.len > 0 or parsed.message.len > 0) {
                    log.err("Porkbun error while {s}: {s} {s}", .{
                        action, parsed.code, parsed.message,
                    });
                } else {
                    log.err("Porkbun HTTP {d} while {s}", .{ response.status, action });
                }
            }
            return error.PorkbunApiError;
        }
        logWarnings(self, action, parsed.warnings);
        return parsed;
    }
};

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn logWarnings(api: *Api, action: []const u8, warnings: []const std.json.Value) void {
    if (warnings.len == 0) return;
    if (api.logger) |log| {
        for (warnings) |warning| {
            const text = switch (warning) {
                .string => |s| s,
                else => "",
            };
            if (text.len > 0) {
                log.warn("Porkbun warning while {s}: {s}", .{ action, text });
            }
        }
        log.warn("Porkbun: {s} returned {d} warning(s)", .{ action, warnings.len });
    }
}

fn ipEqual(expected: []const u8, actual: []const u8) bool {
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        return std.ascii.eqlIgnoreCase(expected, actual);
    }
    return std.mem.eql(u8, expected, actual);
}

fn loadDomains(api: *Api, alloc: Allocator) ![]const Domain {
    var all: std.ArrayList(Domain) = .empty;
    var start: u64 = 0;
    var pages: usize = 0;
    while (pages < 100) : (pages += 1) {
        const body = try std.fmt.allocPrint(alloc, "{{\"start\":{d}}}", .{start});
        const response = try api.send(.POST, "/domain/listAll", body);
        const parsed = try api.parse(response, "domain/listAll");
        for (parsed.domains) |domain| {
            try all.append(alloc, domain);
        }
        const count = parsed.domains.len;
        start += count;
        if (count == 0) break;
        if (count < page_size) break;
    }
    return all.toOwnedSlice(alloc);
}

fn selectZone(
    alloc: Allocator,
    domain: []const u8,
    configured_zone: ?[]const u8,
    domains: []const Domain,
    logger: ?*Logger,
) ![]const u8 {
    if (configured_zone) |zone_name| {
        const zone = try common.normalizeName(alloc, zone_name);
        if (!common.zoneMatches(domain, zone)) return error.PorkbunZoneMismatch;
        return zone;
    }
    var best: ?Domain = null;
    for (domains) |candidate| {
        const zone = try common.normalizeName(alloc, candidate.domain);
        if (!common.zoneMatches(domain, zone)) continue;
        if (best == null or zone.len > best.?.domain.len) {
            best = candidate;
            best.?.domain = zone;
        }
    }
    if (best) |zone| {
        if (zone.apiAccess == 0) {
            if (logger) |log| {
                log.err("Porkbun API access is disabled for zone {s}", .{zone.domain});
            }
            return error.PorkbunApiAccessDisabled;
        }
        return zone.domain;
    }
    if (logger) |log| {
        log.err("Porkbun zone not found for {s}", .{domain});
    }
    return error.PorkbunZoneNotFound;
}

fn parseTtl(text: []const u8) u32 {
    return std.fmt.parseInt(u32, text, 10) catch 0;
}

fn retrieveRecords(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
) ![]const Record {
    const zone_segment = try common.percentEncode(alloc, zone, false);
    const path = if (std.mem.eql(u8, host, "@"))
        try std.fmt.allocPrint(alloc, "/dns/retrieveByNameType/{s}/{s}", .{ zone_segment, record_type })
    else blk: {
        const host_segment = try common.percentEncode(alloc, host, false);
        break :blk try std.fmt.allocPrint(
            alloc,
            "/dns/retrieveByNameType/{s}/{s}/{s}",
            .{ zone_segment, record_type, host_segment },
        );
    };
    const response = try api.send(.GET, path, null);
    const parsed = try api.parse(response, "dns/retrieveByNameType");
    return parsed.records;
}

fn createRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !void {
    const name = if (std.mem.eql(u8, host, "@")) "" else host;
    const body = if (ttl > 0)
        try std.fmt.allocPrint(
            alloc,
            "{{\"name\":\"{s}\",\"type\":\"{s}\",\"content\":\"{s}\",\"ttl\":{d}}}",
            .{ name, record_type, ip, ttl },
        )
    else
        try std.fmt.allocPrint(
            alloc,
            "{{\"name\":\"{s}\",\"type\":\"{s}\",\"content\":\"{s}\"}}",
            .{ name, record_type, ip },
        );
    const zone_segment = try common.percentEncode(alloc, zone, false);
    const path = try std.fmt.allocPrint(alloc, "/dns/create/{s}", .{zone_segment});
    const response = try api.send(.POST, path, body);
    _ = try api.parse(response, "dns/create");
    if (logger) |log| {
        log.info("Porkbun: created {s} {s} -> {s}", .{ record_type, host, ip });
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
    const records = try retrieveRecords(api, alloc, zone, host, record_type);
    if (records.len == 0) {
        try createRecord(api, alloc, zone, host, record_type, ip, ttl, logger);
        return true;
    }
    if (records.len > 1) {
        if (logger) |log| {
            log.err("Porkbun: multiple {s} records found for {s}; refusing to choose one", .{
                record_type, host,
            });
        }
        return error.PorkbunMultipleRecords;
    }

    const record = records[0];
    const current_ttl = parseTtl(record.ttl);
    if (ipEqual(record.content, ip) and (ttl == 0 or current_ttl == ttl)) return false;

    const body = if (ttl > 0)
        try std.fmt.allocPrint(alloc, "{{\"content\":\"{s}\",\"ttl\":{d}}}", .{ ip, ttl })
    else
        try std.fmt.allocPrint(alloc, "{{\"content\":\"{s}\"}}", .{ip});
    const zone_segment = try common.percentEncode(alloc, zone, false);
    const id_segment = try common.percentEncode(alloc, record.id, false);
    const path = try std.fmt.allocPrint(
        alloc,
        "/dns/edit/{s}/{s}",
        .{ zone_segment, id_segment },
    );
    const response = try api.send(.POST, path, body);
    _ = try api.parse(response, "dns/edit");
    if (logger) |log| {
        log.info("Porkbun: updated {s} {s} -> {s}", .{ record_type, host, ip });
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
    const domains = if (configured_zone == null) try loadDomains(&api, alloc) else &.{};
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = selectZone(alloc, domain, configured_zone, domains, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Porkbun: failed to find zone for {s}: {s}", .{ domain, @errorName(err) });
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
                log.err("Porkbun: failed to update {s} {s}: {s}", .{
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

const txt_min_ttl: u32 = 600;
const txt_max_ttl: u32 = 86400;

fn effectiveTxtTtl(ttl: u32) u32 {
    if (ttl == 0) return 0;
    return @min(@max(ttl, txt_min_ttl), txt_max_ttl);
}

fn txtRecordName(host: []const u8) []const u8 {
    return if (std.mem.eql(u8, host, "@")) "" else host;
}

fn txtZoneFor(
    api: *Api,
    alloc: Allocator,
    entry: *const config.DnsEntry,
    fqdn: []const u8,
    logger: ?*Logger,
) ![]const u8 {
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    const domains = if (configured_zone == null) try loadDomains(api, alloc) else &.{};
    return selectZone(alloc, fqdn, configured_zone, domains, logger);
}

const CreateTxtRequest = struct {
    name: []const u8,
    type: []const u8 = "TXT",
    content: []const u8,
    ttl: u32,
};

fn createTxtRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    value: []const u8,
    ttl: u32,
) !void {
    const body = try std.json.Stringify.valueAlloc(
        alloc,
        CreateTxtRequest{
            .name = txtRecordName(host),
            .content = value,
            .ttl = ttl,
        },
        .{},
    );
    const zone_segment = try common.percentEncode(alloc, zone, false);
    const path = try std.fmt.allocPrint(alloc, "/dns/create/{s}", .{zone_segment});
    const response = try api.send(.POST, path, body);
    _ = try api.parse(response, "dns/create");
}

fn deleteTxtRecordById(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    record_id: []const u8,
) !void {
    const zone_segment = try common.percentEncode(alloc, zone, false);
    const id_segment = try common.percentEncode(alloc, record_id, false);
    const path = try std.fmt.allocPrint(
        alloc,
        "/dns/delete/{s}/{s}",
        .{ zone_segment, id_segment },
    );
    const response = try api.send(.POST, path, "{}");
    _ = try api.parse(response, "dns/delete");
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(context.entry, context.client, context.allocator, context.logger);
    const fqdn = try common.normalizeName(context.allocator, request.fqdn);
    const zone = try txtZoneFor(
        &api,
        context.allocator,
        context.entry,
        fqdn,
        context.logger,
    );
    const host = try common.relativeHost(context.allocator, fqdn, zone);
    const records = try retrieveRecords(&api, context.allocator, zone, host, "TXT");
    for (records) |record| {
        if (std.mem.eql(u8, txt.normalizeTxtContent(record.content), request.value)) {
            return .unchanged;
        }
    }

    try createTxtRecord(
        &api,
        context.allocator,
        zone,
        host,
        request.value,
        effectiveTxtTtl(request.ttl_seconds),
    );
    if (context.logger) |log| {
        log.info("Porkbun: created TXT {s}", .{fqdn});
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(context.entry, context.client, context.allocator, context.logger);
    const fqdn = try common.normalizeName(context.allocator, request.fqdn);
    const zone = try txtZoneFor(
        &api,
        context.allocator,
        context.entry,
        fqdn,
        context.logger,
    );
    const host = try common.relativeHost(context.allocator, fqdn, zone);
    const records = try retrieveRecords(&api, context.allocator, zone, host, "TXT");
    var removed = false;
    for (records) |record| {
        if (!std.mem.eql(u8, txt.normalizeTxtContent(record.content), request.value)) continue;
        try deleteTxtRecordById(&api, context.allocator, zone, record.id);
        removed = true;
        if (context.logger) |log| {
            log.info("Porkbun: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "porkbun",
    .cap = .{
        .mode = .record,
        .supports_ttl = true,
        .ttl_min = txt_min_ttl,
        .ttl_max = txt_max_ttl,
        .requires_zone = false,
        .needs_api_credentials = true,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "Porkbun TXT capabilities and TTL handling" {
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 600), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 86400), txt_ops.cap.ttl_max);
    try std.testing.expect(!txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);
    try std.testing.expectEqual(@as(u32, 0), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(10));
    try std.testing.expectEqual(@as(u32, 86400), effectiveTxtTtl(100000));
    try std.testing.expectEqualStrings("", txtRecordName("@"));
    try std.testing.expectEqualStrings("_acme-challenge", txtRecordName("_acme-challenge"));
}

test "Porkbun TTL parsing tolerates missing values" {
    try std.testing.expectEqual(@as(u32, 600), parseTtl("600"));
    try std.testing.expectEqual(@as(u32, 0), parseTtl(""));
    try std.testing.expectEqual(@as(u32, 0), parseTtl("not-a-ttl"));
}
