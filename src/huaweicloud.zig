const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const util = @import("util.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_region = "cn-north-4";
const content_type = "application/json";
const zone_page_size = 500;
const record_page_size = 500;

const Param = struct {
    key: []const u8,
    value: []const u8,
};

const Header = struct {
    name: []const u8,
    value: []const u8,
};

const Zone = struct {
    id: []const u8 = "",
    name: []const u8 = "",
};

const ZoneRef = struct {
    id: []const u8,
    name: []const u8,
};

const ZoneListResponse = struct {
    zones: []const Zone = &.{},
    metadata: struct {
        total_count: u64 = 0,
    } = .{},
};

const RecordSet = struct {
    id: []const u8 = "",
    name: []const u8 = "",
    type: []const u8 = "",
    ttl: u32 = 0,
    records: []const []const u8 = &.{},
    status: []const u8 = "",
};

const RecordSetListResponse = struct {
    recordsets: []const RecordSet = &.{},
    metadata: struct {
        total_count: u64 = 0,
    } = .{},
};

const ErrorBody = struct {
    code: []const u8 = "",
    message: []const u8 = "",
    error_code: []const u8 = "",
    error_msg: []const u8 = "",
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    host: []const u8,
    access_key_id: []const u8,
    secret_access_key: []const u8,
    security_token: ?[]const u8,
    sdk_date: []const u8,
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
        const access_key_id = provider_meta.credentialString(creds, "access_key_id") orelse
            return error.HuaweiCloudCredentialsRequired;
        const secret_access_key = provider_meta.credentialString(creds, "secret_access_key") orelse
            return error.HuaweiCloudCredentialsRequired;
        const base = if (provider_meta.credentialString(creds, "api_base")) |custom| blk: {
            break :blk std.mem.trimEnd(u8, custom, "/");
        } else blk: {
            const region = provider_meta.credentialString(creds, "region") orelse default_region;
            break :blk try std.fmt.allocPrint(alloc, "https://dns.{s}.myhuaweicloud.com", .{region});
        };
        const host = try http.hostHeader(alloc, base);
        var iso_buf: [32]u8 = undefined;
        const iso = util.formatUtc(now, &iso_buf);
        const compact = try alloc.alloc(u8, 16);
        var out_index: usize = 0;
        for (iso) |ch| {
            if (ch == '-' or ch == ':') continue;
            if (out_index < compact.len) {
                compact[out_index] = ch;
                out_index += 1;
            }
        }
        if (out_index != compact.len) return error.HuaweiCloudTimeError;
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .host = host,
            .access_key_id = access_key_id,
            .secret_access_key = secret_access_key,
            .security_token = provider_meta.credentialString(creds, "security_token"),
            .sdk_date = compact,
            .logger = logger,
        };
    }

    fn send(
        self: *Api,
        method: std.http.Method,
        method_text: []const u8,
        path_actual: []const u8,
        params: []const Param,
        body: ?[]const u8,
    ) !http.Response {
        const query = try canonicalQuery(self.alloc, params);
        const canonical_uri = try std.fmt.allocPrint(self.alloc, "{s}/", .{path_actual});

        var sign_headers_buf: [5]Header = undefined;
        var sign_count: usize = 0;
        sign_headers_buf[sign_count] = .{ .name = "content-type", .value = content_type };
        sign_count += 1;
        sign_headers_buf[sign_count] = .{ .name = "host", .value = self.host };
        sign_count += 1;
        sign_headers_buf[sign_count] = .{ .name = "x-sdk-date", .value = self.sdk_date };
        sign_count += 1;
        if (self.security_token) |token| {
            sign_headers_buf[sign_count] = .{ .name = "x-security-token", .value = token };
            sign_count += 1;
        }
        const authorization = try signHuawei(
            self.alloc,
            self.access_key_id,
            self.secret_access_key,
            method_text,
            canonical_uri,
            query,
            self.sdk_date,
            sign_headers_buf[0..sign_count],
            body orelse "",
        );

        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        var headers_buf: [8]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "Authorization", .value = authorization };
        count += 1;
        headers_buf[count] = .{ .name = "Content-Type", .value = content_type };
        count += 1;
        headers_buf[count] = .{ .name = "X-Sdk-Date", .value = self.sdk_date };
        count += 1;
        if (self.security_token) |token| {
            headers_buf[count] = .{ .name = "X-Security-Token", .value = token };
            count += 1;
        }
        headers_buf[count] = .{ .name = "Accept", .value = "application/json" };
        count += 1;
        headers_buf[count] = .{ .name = "User-Agent", .value = user_agent };
        count += 1;

        const url = if (query.len > 0)
            try std.fmt.allocPrint(self.alloc, "{s}{s}?{s}", .{ self.base, path_actual, query })
        else
            try std.fmt.allocPrint(self.alloc, "{s}{s}", .{ self.base, path_actual });
        return http.request(
            self.client,
            self.alloc,
            method,
            url,
            headers_buf[0..count],
            body,
        );
    }
};

fn canonicalQuery(alloc: Allocator, params: []const Param) ![]u8 {
    const Encoded = struct {
        key: []const u8,
        value: []const u8,
    };
    var encoded = try alloc.alloc(Encoded, params.len);
    for (params, 0..) |param, index| {
        encoded[index] = .{
            .key = try common.percentEncode(alloc, param.key, false),
            .value = try common.percentEncode(alloc, param.value, false),
        };
    }
    std.mem.sort(Encoded, encoded, {}, struct {
        fn less(_: void, a: Encoded, b: Encoded) bool {
            const order = std.mem.order(u8, a.key, b.key);
            if (order == .lt) return true;
            if (order == .gt) return false;
            return std.mem.lessThan(u8, a.value, b.value);
        }
    }.less);
    var out: std.ArrayList(u8) = .empty;
    for (encoded, 0..) |item, index| {
        if (index > 0) try out.append(alloc, '&');
        try out.appendSlice(alloc, item.key);
        try out.append(alloc, '=');
        try out.appendSlice(alloc, item.value);
    }
    return out.toOwnedSlice(alloc);
}

/// SDK-HMAC-SHA256 signer. `canonical_uri` must already end with '/' (the
/// Huawei canonicalization requirement). Header names must be lowercase.
fn signHuawei(
    alloc: Allocator,
    access_key_id: []const u8,
    secret_access_key: []const u8,
    method: []const u8,
    canonical_uri: []const u8,
    query: []const u8,
    sdk_date: []const u8,
    headers: []const Header,
    body: []const u8,
) ![]u8 {
    const sorted = try alloc.dupe(Header, headers);
    std.mem.sort(Header, sorted, {}, struct {
        fn less(_: void, a: Header, b: Header) bool {
            return std.mem.lessThan(u8, a.name, b.name);
        }
    }.less);

    var signed_buf: std.ArrayList(u8) = .empty;
    var canonical_headers: std.ArrayList(u8) = .empty;
    for (sorted, 0..) |header, index| {
        if (index > 0) try signed_buf.append(alloc, ';');
        try signed_buf.appendSlice(alloc, header.name);
        try canonical_headers.appendSlice(alloc, header.name);
        try canonical_headers.append(alloc, ':');
        try canonical_headers.appendSlice(alloc, std.mem.trim(u8, header.value, " \t\r\n"));
        try canonical_headers.append(alloc, '\n');
    }
    const payload_hash = try common.sha256Hex(alloc, body);
    const canonical_request = try std.fmt.allocPrint(
        alloc,
        "{s}\n{s}\n{s}\n{s}\n{s}\n{s}",
        .{
            method,
            canonical_uri,
            query,
            canonical_headers.items,
            signed_buf.items,
            payload_hash,
        },
    );
    const canonical_hash = try common.sha256Hex(alloc, canonical_request);
    const string_to_sign = try std.fmt.allocPrint(
        alloc,
        "SDK-HMAC-SHA256\n{s}\n{s}",
        .{ sdk_date, canonical_hash },
    );
    const signature = try common.hmacSha256Hex(alloc, secret_access_key, string_to_sign);
    return std.fmt.allocPrint(
        alloc,
        "SDK-HMAC-SHA256 Access={s}, SignedHeaders={s}, Signature={s}",
        .{ access_key_id, signed_buf.items, signature },
    );
}

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn failIfError(api: *Api, status: u16, body: []const u8, action: []const u8) !void {
    if (status >= 200 and status < 300) return;
    if (body.len > 0) {
        if (parseJson(ErrorBody, api.alloc, body)) |error_body| {
            const code = if (error_body.code.len > 0) error_body.code else error_body.error_code;
            const message = if (error_body.message.len > 0) error_body.message else error_body.error_msg;
            if (code.len > 0) {
                if (api.logger) |log| {
                    log.err("Huawei Cloud DNS error while {s}: {s} {s}", .{ action, code, message });
                }
                return error.HuaweiCloudApiError;
            }
        } else |_| {}
    }
    if (api.logger) |log| {
        log.err("Huawei Cloud DNS HTTP {d} while {s}", .{ status, action });
    }
    return error.HuaweiCloudHttpError;
}

fn loadZones(api: *Api, alloc: Allocator, filter: ?[]const u8) ![]ZoneRef {
    var zones: std.ArrayList(ZoneRef) = .empty;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (pages < 100) : (pages += 1) {
        const offset_text = try std.fmt.allocPrint(alloc, "{d}", .{offset});
        var params: std.ArrayList(Param) = .empty;
        try params.append(alloc, .{ .key = "type", .value = "public" });
        try params.append(alloc, .{ .key = "limit", .value = "500" });
        try params.append(alloc, .{ .key = "offset", .value = offset_text });
        if (filter) |name| {
            const fqdn_dot = try std.fmt.allocPrint(alloc, "{s}.", .{name});
            try params.append(alloc, .{ .key = "name", .value = fqdn_dot });
            try params.append(alloc, .{ .key = "search_mode", .value = "equal" });
        }
        const response = try api.send(.GET, "GET", "/v2/zones", params.items, null);
        try failIfError(api, response.status, response.body, "ListPublicZones");
        const parsed = try parseJson(ZoneListResponse, alloc, response.body);
        for (parsed.zones) |zone| {
            if (zone.id.len == 0 or zone.name.len == 0) continue;
            try zones.append(alloc, .{
                .id = zone.id,
                .name = try common.normalizeName(alloc, zone.name),
            });
        }
        const count = parsed.zones.len;
        offset += count;
        if (count == 0) break;
        if (parsed.metadata.total_count > 0) {
            if (offset >= parsed.metadata.total_count) break;
        } else if (count < zone_page_size) {
            break;
        }
    }
    return zones.toOwnedSlice(alloc);
}

fn pickZone(
    alloc: Allocator,
    domain: []const u8,
    configured_zone: ?[]const u8,
    zones: []const ZoneRef,
) !ZoneRef {
    if (configured_zone) |zone| {
        const normalized = try common.normalizeName(alloc, zone);
        if (!common.zoneMatches(domain, normalized)) return error.HuaweiCloudZoneMismatch;
        for (zones) |candidate| {
            if (std.mem.eql(u8, candidate.name, normalized)) return candidate;
        }
        return error.HuaweiCloudZoneNotFound;
    }
    var best: ?ZoneRef = null;
    for (zones) |zone| {
        if (common.zoneMatches(domain, zone.name) and
            (best == null or zone.name.len > best.?.name.len))
        {
            best = zone;
        }
    }
    if (best) |zone| return zone;
    return error.HuaweiCloudZoneNotFound;
}

fn ipEqual(expected: []const u8, actual: []const u8) bool {
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        return std.ascii.eqlIgnoreCase(expected, actual);
    }
    return std.mem.eql(u8, expected, actual);
}

fn listRecordSets(
    api: *Api,
    alloc: Allocator,
    zone_id: []const u8,
    fqdn_plain: []const u8,
    record_type: []const u8,
) !std.ArrayList(RecordSet) {
    const fqdn_dot = try std.fmt.allocPrint(alloc, "{s}.", .{fqdn_plain});
    const path = try std.fmt.allocPrint(alloc, "/v2/zones/{s}/recordsets", .{zone_id});
    var matches: std.ArrayList(RecordSet) = .empty;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (pages < 1000) : (pages += 1) {
        const offset_text = try std.fmt.allocPrint(alloc, "{d}", .{offset});
        const params = [_]Param{
            .{ .key = "name", .value = fqdn_dot },
            .{ .key = "type", .value = record_type },
            .{ .key = "search_mode", .value = "equal" },
            .{ .key = "limit", .value = "500" },
            .{ .key = "offset", .value = offset_text },
        };
        const response = try api.send(.GET, "GET", path, &params, null);
        try failIfError(api, response.status, response.body, "ListRecordSetsByZone");
        const parsed = try parseJson(RecordSetListResponse, alloc, response.body);
        for (parsed.recordsets) |recordset| {
            const normalized_name = try common.normalizeName(alloc, recordset.name);
            if (!std.mem.eql(u8, normalized_name, fqdn_plain)) continue;
            if (!std.ascii.eqlIgnoreCase(recordset.type, record_type)) continue;
            try matches.append(alloc, recordset);
        }
        const count = parsed.recordsets.len;
        offset += count;
        if (count == 0) break;
        if (parsed.metadata.total_count > 0) {
            if (offset >= parsed.metadata.total_count) break;
        } else if (count < record_page_size) {
            break;
        }
    }
    return matches;
}

fn recordSetBody(
    alloc: Allocator,
    fqdn_dot: []const u8,
    record_type: []const u8,
    ttl: u32,
    ip: []const u8,
) ![]u8 {
    const base = try std.fmt.allocPrint(
        alloc,
        "{{\"name\":\"{s}\",\"type\":\"{s}\",\"records\":[\"{s}\"]",
        .{ fqdn_dot, record_type, ip },
    );
    if (ttl == 0) {
        return std.fmt.allocPrint(alloc, "{s}}}", .{base});
    }
    return std.fmt.allocPrint(alloc, "{s},\"ttl\":{d}}}", .{ base, ttl });
}

fn updateRecord(
    api: *Api,
    alloc: Allocator,
    zone: ZoneRef,
    domain: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !bool {
    const fqdn_dot = try std.fmt.allocPrint(alloc, "{s}.", .{domain});
    const matches = try listRecordSets(api, alloc, zone.id, domain, record_type);
    if (matches.items.len > 1) {
        if (logger) |log| {
            log.err("Huawei Cloud DNS: multiple record sets for {s} {s}", .{ record_type, domain });
        }
        return error.HuaweiCloudAmbiguousRecordSet;
    }
    if (matches.items.len == 0) {
        const create_path = try std.fmt.allocPrint(alloc, "/v2/zones/{s}/recordsets", .{zone.id});
        const body = try recordSetBody(alloc, fqdn_dot, record_type, ttl, ip);
        const response = try api.send(.POST, "POST", create_path, &.{}, body);
        try failIfError(api, response.status, response.body, "CreateRecordSet");
        if (logger) |log| {
            log.info("Huawei Cloud DNS: created {s} {s} -> {s}", .{ record_type, domain, ip });
        }
        return true;
    }

    const recordset = matches.items[0];
    const target_ttl: u32 = if (ttl > 0) ttl else recordset.ttl;
    const single_same = recordset.records.len == 1 and ipEqual(recordset.records[0], ip);
    if (single_same and (ttl == 0 or recordset.ttl == ttl)) return false;

    const update_path = try std.fmt.allocPrint(
        alloc,
        "/v2/zones/{s}/recordsets/{s}",
        .{ zone.id, recordset.id },
    );
    const body = try recordSetBody(alloc, fqdn_dot, record_type, target_ttl, ip);
    const response = try api.send(.PUT, "PUT", update_path, &.{}, body);
    try failIfError(api, response.status, response.body, "UpdateRecordSet");
    if (logger) |log| {
        if (recordset.records.len > 1) {
            log.warn("Huawei Cloud DNS: replaced {d} values for {s} {s} with the current IP", .{
                recordset.records.len, record_type, domain,
            });
        }
        log.info("Huawei Cloud DNS: updated {s} {s} -> {s}", .{ record_type, domain, ip });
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
    if (family.domains.len == 0) return .{ .kind = .unchanged };
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    var api = try Api.init(entry, client, alloc, now, logger);
    const zones = try loadZones(&api, alloc, configured_zone);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = pickZone(alloc, domain, configured_zone, zones) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Huawei Cloud DNS: failed to find zone for {s}: {s}", .{
                    domain, @errorName(err),
                });
            }
            continue;
        };
        const changed = updateRecord(
            &api,
            alloc,
            zone,
            domain,
            record_type,
            ip,
            entry.ttl,
            logger,
        ) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Huawei Cloud DNS: failed to update {s} {s}: {s}", .{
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

test "SDK-HMAC-SHA256 matches the official SDK vector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const headers = [_]Header{
        .{ .name = "x-sdk-date", .value = "20060102T150405Z" },
    };
    const auth = try signHuawei(
        arena.allocator(),
        "AccessKey",
        "SecretKey",
        "GET",
        "/path/",
        "limit=1",
        "20060102T150405Z",
        &headers,
        "",
    );
    try std.testing.expectEqualStrings(
        "SDK-HMAC-SHA256 Access=AccessKey, SignedHeaders=x-sdk-date, Signature=5a2ce64c865e0e6046321c6f3d5a77ba8413eeaf355c3166c03d58d02ac79624",
        auth,
    );
}

test "Huawei query is sorted and RFC3986 encoded" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const query = try canonicalQuery(arena.allocator(), &.{
        .{ .key = "type", .value = "public" },
        .{ .key = "limit", .value = "500" },
        .{ .key = "name", .value = "w w.example.com." },
    });
    try std.testing.expectEqualStrings("limit=500&name=w%20w.example.com.&type=public", query);
    _ = Zone;
    _ = version;
}
