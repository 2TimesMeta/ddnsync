const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const txt = @import("dns_txt.zig");
const http = @import("http.zig");
const util = @import("util.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://teo.tencentcloudapi.com";
const service = "teo";
const api_version = "2022-09-01";
const content_type = "application/json; charset=utf-8";
const signed_headers = "content-type;host;x-tc-action";
const zone_page_size: u64 = 100;
const record_page_size: u64 = 1000;
const default_ttl: u32 = 300;
const txt_default_ttl: u32 = default_ttl;
const txt_ttl_min: u32 = 60;
const txt_ttl_max: u32 = 86400;

const ApiError = struct {
    Code: []const u8 = "",
    Message: []const u8 = "",
};

const Zone = struct {
    ZoneId: []const u8 = "",
    ZoneName: []const u8 = "",
    Type: []const u8 = "",
    Status: []const u8 = "",
    ActiveStatus: []const u8 = "",
};

const ZonesResponse = struct {
    Response: struct {
        RequestId: []const u8 = "",
        Error: ?ApiError = null,
        TotalCount: u64 = 0,
        Zones: []const Zone = &.{},
    } = .{},
};

const Record = struct {
    RecordId: []const u8 = "",
    Name: []const u8 = "",
    Type: []const u8 = "",
    Location: []const u8 = "Default",
    Content: []const u8 = "",
    TTL: u32 = 0,
    Status: []const u8 = "",
};

const RecordsResponse = struct {
    Response: struct {
        RequestId: []const u8 = "",
        Error: ?ApiError = null,
        TotalCount: u64 = 0,
        DnsRecords: []const Record = &.{},
    } = .{},
};

const CreateResponse = struct {
    Response: struct {
        RequestId: []const u8 = "",
        Error: ?ApiError = null,
        RecordId: []const u8 = "",
    } = .{},
};

const ModifyResponse = struct {
    Response: struct {
        RequestId: []const u8 = "",
        Error: ?ApiError = null,
    } = .{},
};

const DeleteTxtRequest = struct {
    ZoneId: []const u8,
    RecordIds: []const []const u8,
};

const ZoneRef = struct {
    id: []const u8,
    fqdn: []const u8,
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    host: []const u8,
    secret_id: []const u8,
    secret_key: []const u8,
    token: ?[]const u8,
    timestamp_text: []const u8,
    date_text: []const u8,
    logger: ?*Logger,

    fn init(
        entry: *const config.DnsEntry,
        client: *std.http.Client,
        alloc: Allocator,
        now: i64,
        logger: ?*Logger,
    ) !Api {
        const creds: *const std.json.ObjectMap = switch (entry.credentials) {
            .object => |*obj| obj,
            else => return error.InvalidCredentials,
        };
        const secret_id = provider_meta.credentialString(creds, "secret_id") orelse
            return error.EdgeOneCredentialsRequired;
        const secret_key = provider_meta.credentialString(creds, "secret_key") orelse
            return error.EdgeOneCredentialsRequired;
        const base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse default_base,
            "/",
        );
        const host = try http.hostHeader(alloc, base);
        const timestamp_text = try std.fmt.allocPrint(alloc, "{d}", .{now});
        var time_buf: [32]u8 = undefined;
        const iso = util.formatUtc(now, &time_buf);
        const date_text = try alloc.dupe(u8, iso[0..10]);
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .host = host,
            .secret_id = secret_id,
            .secret_key = secret_key,
            .token = provider_meta.credentialString(creds, "token"),
            .timestamp_text = timestamp_text,
            .date_text = date_text,
            .logger = logger,
        };
    }

    fn send(self: *Api, action: []const u8, body: []const u8) !http.Response {
        const authorization = try signV3(
            self.alloc,
            self.secret_id,
            self.secret_key,
            self.timestamp_text,
            self.date_text,
            self.host,
            service,
            action,
            body,
        );
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        var headers_buf: [8]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "Authorization", .value = authorization };
        count += 1;
        headers_buf[count] = .{ .name = "Content-Type", .value = content_type };
        count += 1;
        headers_buf[count] = .{ .name = "X-TC-Action", .value = action };
        count += 1;
        headers_buf[count] = .{ .name = "X-TC-Version", .value = api_version };
        count += 1;
        headers_buf[count] = .{ .name = "X-TC-Timestamp", .value = self.timestamp_text };
        count += 1;
        headers_buf[count] = .{ .name = "User-Agent", .value = user_agent };
        count += 1;
        if (self.token) |token| {
            headers_buf[count] = .{ .name = "X-TC-Token", .value = token };
            count += 1;
        }
        const url = try std.fmt.allocPrint(self.alloc, "{s}/", .{self.base});
        return http.request(
            self.client,
            self.alloc,
            .POST,
            url,
            headers_buf[0..count],
            body,
        );
    }

    fn call(
        self: *Api,
        alloc: Allocator,
        action: []const u8,
        body: []const u8,
        comptime T: type,
    ) !T {
        const response = try self.send(action, body);
        if (response.status < 200 or response.status >= 300) {
            if (self.logger) |log| {
                log.err("EdgeOne HTTP {d} while {s}", .{ response.status, action });
            }
            return error.EdgeOneHttpError;
        }
        const parsed = parseJson(T, alloc, response.body) catch {
            if (self.logger) |log| {
                log.err("EdgeOne returned invalid JSON while {s}", .{action});
            }
            return error.EdgeOneUnexpectedResponse;
        };
        if (parsed.Response.Error) |api_error| {
            if (self.logger) |log| {
                log.err("EdgeOne error while {s}: {s} {s}", .{
                    action, api_error.Code, api_error.Message,
                });
            }
            return error.EdgeOneApiError;
        }
        return parsed;
    }
};

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn signV3(
    alloc: Allocator,
    secret_id: []const u8,
    secret_key: []const u8,
    timestamp: []const u8,
    date: []const u8,
    host: []const u8,
    service_name: []const u8,
    action: []const u8,
    body: []const u8,
) ![]u8 {
    const payload_hash = try common.sha256Hex(alloc, body);
    const action_lower = try common.lowerAscii(alloc, action);
    const host_lower = try common.lowerAscii(alloc, host);
    const canonical_request = try std.fmt.allocPrint(
        alloc,
        "POST\n/\n\ncontent-type:{s}\nhost:{s}\nx-tc-action:{s}\n\n{s}\n{s}",
        .{ content_type, host_lower, action_lower, signed_headers, payload_hash },
    );
    const canonical_hash = try common.sha256Hex(alloc, canonical_request);
    const scope = try std.fmt.allocPrint(alloc, "{s}/{s}/tc3_request", .{ date, service_name });
    const string_to_sign = try std.fmt.allocPrint(
        alloc,
        "TC3-HMAC-SHA256\n{s}\n{s}\n{s}",
        .{ timestamp, scope, canonical_hash },
    );
    const secret_with_prefix = try std.fmt.allocPrint(alloc, "TC3{s}", .{secret_key});
    const secret_date = try common.hmacSha256(alloc, secret_with_prefix, date);
    const secret_service = try common.hmacSha256(alloc, secret_date, service_name);
    const secret_signing = try common.hmacSha256(alloc, secret_service, "tc3_request");
    const signature = try common.hmacSha256Hex(alloc, secret_signing, string_to_sign);
    return std.fmt.allocPrint(
        alloc,
        "TC3-HMAC-SHA256 Credential={s}/{s}, SignedHeaders={s}, Signature={s}",
        .{ secret_id, scope, signed_headers, signature },
    );
}

fn ipEqual(expected: []const u8, actual: []const u8) bool {
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        return std.ascii.eqlIgnoreCase(expected, actual);
    }
    return std.mem.eql(u8, expected, actual);
}

fn zoneUsable(zone: Zone, logger: ?*Logger) bool {
    if (!std.ascii.eqlIgnoreCase(zone.Type, "full")) {
        if (logger) |log| {
            log.err("EdgeOne: zone {s} type is {s}, DNS record API requires full", .{
                zone.ZoneName, zone.Type,
            });
        }
        return false;
    }
    if (zone.Status.len > 0 and !std.ascii.eqlIgnoreCase(zone.Status, "active")) {
        if (logger) |log| {
            log.err("EdgeOne: zone {s} status is {s}", .{ zone.ZoneName, zone.Status });
        }
        return false;
    }
    if (zone.ActiveStatus.len > 0 and !std.ascii.eqlIgnoreCase(zone.ActiveStatus, "active")) {
        if (logger) |log| {
            log.err("EdgeOne: zone {s} active status is {s}", .{ zone.ZoneName, zone.ActiveStatus });
        }
        return false;
    }
    return true;
}

fn listZones(api: *Api, alloc: Allocator) ![]const Zone {
    var zones: std.ArrayList(Zone) = .empty;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (pages < 1000) : (pages += 1) {
        const body = try std.fmt.allocPrint(
            alloc,
            "{{\"Offset\":{d},\"Limit\":{d}}}",
            .{ offset, zone_page_size },
        );
        const response = try api.call(alloc, "DescribeZones", body, ZonesResponse);
        const page = response.Response.Zones;
        try zones.appendSlice(alloc, page);
        offset += page.len;
        if (page.len == 0) break;
        if (response.Response.TotalCount > 0 and offset >= response.Response.TotalCount) break;
        if (page.len < zone_page_size) break;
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
        const wanted = try common.normalizeName(alloc, zone_name);
        for (zones) |zone| {
            const name = try common.normalizeName(alloc, zone.ZoneName);
            if (!std.mem.eql(u8, name, wanted)) continue;
            if (!common.zoneMatches(fqdn, name)) return error.EdgeOneZoneMismatch;
            if (!zoneUsable(zone, logger)) {
                if (!std.ascii.eqlIgnoreCase(zone.Type, "full")) return error.EdgeOneZoneNotFull;
                return error.EdgeOneZoneInactive;
            }
            if (zone.ZoneId.len == 0) return error.EdgeOneUnexpectedResponse;
            return .{ .id = zone.ZoneId, .fqdn = name };
        }
        return error.EdgeOneZoneNotFound;
    }
    var best: ?Zone = null;
    var best_fqdn: []const u8 = "";
    for (zones) |zone| {
        const name = try common.normalizeName(alloc, zone.ZoneName);
        if (!common.zoneMatches(fqdn, name)) continue;
        if (best == null or name.len > best_fqdn.len) {
            best = zone;
            best_fqdn = name;
        }
    }
    if (best) |zone| {
        if (!zoneUsable(zone, logger)) {
            if (!std.ascii.eqlIgnoreCase(zone.Type, "full")) return error.EdgeOneZoneNotFull;
            return error.EdgeOneZoneInactive;
        }
        if (zone.ZoneId.len == 0) return error.EdgeOneUnexpectedResponse;
        return .{ .id = zone.ZoneId, .fqdn = best_fqdn };
    }
    return error.EdgeOneZoneNotFound;
}

fn listRecords(
    api: *Api,
    alloc: Allocator,
    zone_id: []const u8,
    fqdn: []const u8,
    record_type: []const u8,
) ![]const Record {
    var records: std.ArrayList(Record) = .empty;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (pages < 1000) : (pages += 1) {
        const body = try std.fmt.allocPrint(
            alloc,
            "{{\"ZoneId\":\"{s}\",\"Offset\":{d},\"Limit\":{d},\"Filters\":[{{\"Name\":\"name\",\"Values\":[\"{s}\"],\"Fuzzy\":false}},{{\"Name\":\"type\",\"Values\":[\"{s}\"],\"Fuzzy\":false}}]}}",
            .{ zone_id, offset, record_page_size, fqdn, record_type },
        );
        const response = try api.call(alloc, "DescribeDnsRecords", body, RecordsResponse);
        const page = response.Response.DnsRecords;
        try records.appendSlice(alloc, page);
        offset += page.len;
        if (page.len == 0) break;
        if (response.Response.TotalCount > 0 and offset >= response.Response.TotalCount) break;
        if (page.len < record_page_size) break;
    }
    return records.toOwnedSlice(alloc);
}

fn createRecord(
    api: *Api,
    alloc: Allocator,
    zone_id: []const u8,
    fqdn: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
) !void {
    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"ZoneId\":\"{s}\",\"Name\":\"{s}\",\"Type\":\"{s}\",\"Content\":\"{s}\",\"TTL\":{d},\"Location\":\"Default\"}}",
        .{ zone_id, fqdn, record_type, ip, ttl },
    );
    _ = try api.call(alloc, "CreateDnsRecord", body, CreateResponse);
}

fn modifyRecord(
    api: *Api,
    alloc: Allocator,
    zone_id: []const u8,
    record_id: []const u8,
    ip: []const u8,
    explicit_ttl: ?u32,
) !void {
    var record_body: std.ArrayList(u8) = .empty;
    try record_body.appendSlice(alloc, try std.fmt.allocPrint(
        alloc,
        "{{\"RecordId\":\"{s}\",\"Content\":\"{s}\"",
        .{ record_id, ip },
    ));
    if (explicit_ttl) |ttl| {
        try record_body.appendSlice(alloc, try std.fmt.allocPrint(alloc, ",\"TTL\":{d}", .{ttl}));
    }
    try record_body.append(alloc, '}');
    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"ZoneId\":\"{s}\",\"DnsRecords\":[{s}]}}",
        .{ zone_id, record_body.items },
    );
    _ = try api.call(alloc, "ModifyDnsRecords", body, ModifyResponse);
}

fn deleteRecords(
    api: *Api,
    alloc: Allocator,
    zone_id: []const u8,
    record_id: []const u8,
) !void {
    const body = try std.json.Stringify.valueAlloc(alloc, DeleteTxtRequest{
        .ZoneId = zone_id,
        .RecordIds = &.{record_id},
    }, .{});
    _ = try api.call(alloc, "DeleteDnsRecords", body, ModifyResponse);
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
    if (family.domains.len == 0) return .{ .kind = .unchanged };
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    const record_id_override = provider_meta.credentialString(creds, "record_id");
    var api = try Api.init(entry, client, alloc, now, logger);
    const zones = try listZones(&api, alloc);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = selectZone(alloc, domain, configured_zone, zones, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("EdgeOne: failed to find zone for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const records = listRecords(&api, alloc, zone.id, domain, record_type) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("EdgeOne: failed to list records for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };

        var matching: std.ArrayList(Record) = .empty;
        var active: std.ArrayList(Record) = .empty;
        for (records) |record| {
            if (!std.ascii.eqlIgnoreCase(record.Type, record_type)) continue;
            if (!std.ascii.eqlIgnoreCase(record.Name, domain)) continue;
            const location = if (record.Location.len > 0) record.Location else "Default";
            if (!std.ascii.eqlIgnoreCase(location, "Default")) continue;
            try matching.append(alloc, record);
            if (record.Status.len == 0 or std.ascii.eqlIgnoreCase(record.Status, "enable")) {
                try active.append(alloc, record);
            }
        }

        var target: ?Record = null;
        if (record_id_override) |wanted_id| {
            var found: ?Record = null;
            for (matching.items) |record| {
                if (std.mem.eql(u8, record.RecordId, wanted_id)) {
                    found = record;
                    break;
                }
            }
            if (found) |record| {
                if (!(record.Status.len == 0 or std.ascii.eqlIgnoreCase(record.Status, "enable"))) {
                    outcome.failed += 1;
                    outcome.message = @errorName(error.EdgeOneRecordDisabled);
                    continue;
                }
                target = record;
            } else {
                outcome.failed += 1;
                outcome.message = @errorName(error.EdgeOneRecordIdNotFound);
                continue;
            }
        } else if (matching.items.len == 0) {
            const ttl = if (entry.ttl > 0) entry.ttl else default_ttl;
            createRecord(&api, alloc, zone.id, domain, record_type, ip, ttl) catch |err| {
                outcome.failed += 1;
                outcome.message = @errorName(err);
                if (logger) |log| {
                    log.err("EdgeOne: failed to create {s} {s}: {s}", .{
                        record_type, domain, @errorName(err),
                    });
                }
                continue;
            };
            outcome.changed += 1;
            if (logger) |log| {
                log.info("EdgeOne: created {s} {s} -> {s}", .{ record_type, domain, ip });
            }
            continue;
        } else if (active.items.len == 0) {
            outcome.failed += 1;
            outcome.message = @errorName(error.EdgeOneRecordDisabled);
            continue;
        } else if (active.items.len == 1) {
            target = active.items[0];
        } else {
            outcome.failed += 1;
            outcome.message = @errorName(error.EdgeOneMultipleRecords);
            if (logger) |log| {
                log.err("EdgeOne: multiple {s} records for {s}; set record_id to choose one", .{
                    record_type, domain,
                });
            }
            continue;
        }

        const record = target.?;
        if (ipEqual(record.Content, ip) and
            (entry.ttl == 0 or record.TTL == entry.ttl))
        {
            outcome.unchanged += 1;
            continue;
        }
        modifyRecord(
            &api,
            alloc,
            zone.id,
            record.RecordId,
            ip,
            if (entry.ttl > 0) entry.ttl else null,
        ) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("EdgeOne: failed to update {s} {s}: {s}", .{
                    record_type, domain, @errorName(err),
                });
            }
            continue;
        };
        outcome.changed += 1;
        if (logger) |log| {
            log.info("EdgeOne: updated {s} {s} -> {s}", .{ record_type, domain, ip });
        }
    }

    common.finalize(&outcome);
    return outcome;
}

fn effectiveTxtTtl(ttl: u32) u32 {
    if (ttl == 0) return txt_default_ttl;
    return @min(@max(ttl, txt_ttl_min), txt_ttl_max);
}

/// TXT values are single DNS records managed by RecordId. Only the default
/// line is considered; other lines and other TXT values at the same name must
/// never be selected for update or deletion.
fn txtRecordMatches(record: Record, fqdn: []const u8, value: []const u8) bool {
    if (!std.ascii.eqlIgnoreCase(record.Type, "TXT")) return false;
    if (!std.ascii.eqlIgnoreCase(record.Name, fqdn)) return false;
    const location = if (record.Location.len > 0) record.Location else "Default";
    if (!std.ascii.eqlIgnoreCase(location, "Default")) return false;
    return std.mem.eql(u8, txt.normalizeTxtContent(record.Content), value);
}

fn txtRecordEnabled(record: Record) bool {
    return record.Status.len == 0 or std.ascii.eqlIgnoreCase(record.Status, "enable");
}

fn resolveTxtZone(
    api: *Api,
    alloc: Allocator,
    entry: *const config.DnsEntry,
    fqdn: []const u8,
    logger: ?*Logger,
) !ZoneRef {
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    const zones = try listZones(api, alloc);
    return selectZone(alloc, fqdn, configured_zone, zones, logger);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    var api = try Api.init(
        context.entry,
        context.client,
        alloc,
        context.now,
        context.logger,
    );
    const zone = try resolveTxtZone(&api, alloc, context.entry, fqdn, context.logger);
    const records = try listRecords(&api, alloc, zone.id, fqdn, "TXT");
    for (records) |record| {
        if (!txtRecordMatches(record, fqdn, request.value)) continue;
        if (txtRecordEnabled(record)) return .unchanged;
    }

    const ttl = effectiveTxtTtl(request.ttl_seconds);
    try createRecord(&api, alloc, zone.id, fqdn, "TXT", request.value, ttl);
    if (context.logger) |log| {
        log.info("EdgeOne: created TXT {s}", .{fqdn});
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    var api = try Api.init(
        context.entry,
        context.client,
        alloc,
        context.now,
        context.logger,
    );
    const zone = try resolveTxtZone(&api, alloc, context.entry, fqdn, context.logger);
    const records = try listRecords(&api, alloc, zone.id, fqdn, "TXT");
    var removed = false;
    for (records) |record| {
        if (!txtRecordMatches(record, fqdn, request.value)) continue;
        if (record.RecordId.len == 0) return error.EdgeOneUnexpectedResponse;
        try deleteRecords(&api, alloc, zone.id, record.RecordId);
        removed = true;
        if (context.logger) |log| {
            log.info("EdgeOne: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "edgeone",
    .cap = .{
        .mode = .record,
        .supports_ttl = true,
        .ttl_min = txt_ttl_min,
        .ttl_max = txt_ttl_max,
        .requires_zone = false,
        .needs_api_credentials = true,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "EdgeOne TC3 authorization is deterministic" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const body = "{\"Offset\":0,\"Limit\":100}";
    const payload_hash = try common.sha256Hex(alloc, body);
    try std.testing.expectEqualStrings(
        "8e9f84ce12cebd98f4dea0839b216036b91d812074471e001dfd9239976ee5db",
        payload_hash,
    );
    const auth = try signV3(
        alloc,
        "AKIDEXAMPLE000000000000000000000000",
        "EXAMPLE_SECRET_KEY_TEST_ONLY_1234567890",
        "1798240000",
        "2026-12-26",
        "teo.tencentcloudapi.com",
        "teo",
        "DescribeZones",
        body,
    );
    try std.testing.expect(std.mem.startsWith(
        u8,
        auth,
        "TC3-HMAC-SHA256 Credential=AKIDEXAMPLE000000000000000000000000/2026-12-26/teo/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=",
    ));
}

test "EdgeOne TXT capabilities and TTL fallback" {
    try std.testing.expectEqualStrings("edgeone", txt_ops.provider);
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 60), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 86400), txt_ops.cap.ttl_max);
    try std.testing.expectEqual(@as(u32, 300), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 60), effectiveTxtTtl(10));
    try std.testing.expectEqual(@as(u32, 86400), effectiveTxtTtl(100000));
}

test "EdgeOne TXT matching requires exact value, type, name and default line" {
    const record = Record{
        .RecordId = "record-1",
        .Name = "_acme-challenge.example.com",
        .Type = "TXT",
        .Location = "Default",
        .Content = "\"token-a\"",
        .TTL = 300,
        .Status = "enable",
    };
    try std.testing.expect(txtRecordMatches(record, "_acme-challenge.example.com", "token-a"));
    try std.testing.expect(!txtRecordMatches(record, "_acme-challenge.example.com", "token-b"));
    try std.testing.expect(txtRecordEnabled(record));

    var other_line = record;
    other_line.Location = "CN.BJ";
    try std.testing.expect(!txtRecordMatches(other_line, "_acme-challenge.example.com", "token-a"));

    var other_type = record;
    other_type.Type = "A";
    try std.testing.expect(!txtRecordMatches(other_type, "_acme-challenge.example.com", "token-a"));

    var other_name = record;
    other_name.Name = "_acme-challenge.other.example.com";
    try std.testing.expect(!txtRecordMatches(other_name, "_acme-challenge.example.com", "token-a"));

    var disabled = record;
    disabled.Status = "disable";
    try std.testing.expect(!txtRecordEnabled(disabled));
}
