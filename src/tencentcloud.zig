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

const default_base = "https://dnspod.tencentcloudapi.com";
const service = "dnspod";
const api_version = "2021-03-23";
const content_type = "application/json; charset=utf-8";
const signed_headers = "content-type;host;x-tc-action";
const default_line = "默认";
const txt_default_ttl: u32 = 600;
const txt_ttl_min: u32 = 1;
const txt_ttl_max: u32 = 604800;
const txt_list_limit: u32 = 3000;

const ApiError = struct {
    Code: []const u8 = "",
    Message: []const u8 = "",
};

const Zone = struct {
    Name: []const u8 = "",
    Punycode: []const u8 = "",
    DomainId: i64 = 0,
    Status: []const u8 = "",
};

const DomainListResponse = struct {
    Response: struct {
        RequestId: []const u8 = "",
        Error: ?ApiError = null,
        DomainCountInfo: struct {
            DomainTotal: u64 = 0,
        } = .{},
        DomainList: []const Zone = &.{},
    } = .{},
};

const Record = struct {
    RecordId: i64 = 0,
    Value: []const u8 = "",
    Type: []const u8 = "",
    Name: []const u8 = "",
    Line: []const u8 = "",
    TTL: u32 = 0,
};

const RecordListResponse = struct {
    Response: struct {
        RequestId: []const u8 = "",
        Error: ?ApiError = null,
        RecordCountInfo: struct {
            TotalCount: u64 = 0,
            ListCount: u64 = 0,
        } = .{},
        RecordList: []const Record = &.{},
    } = .{},
};

const WriteResponse = struct {
    Response: struct {
        RequestId: []const u8 = "",
        Error: ?ApiError = null,
        RecordId: i64 = 0,
    } = .{},
};

const ListTxtRequest = struct {
    Domain: []const u8,
    SubDomain: []const u8,
    RecordType: []const u8 = "TXT",
    RecordLine: []const u8 = default_line,
    ErrorOnEmpty: []const u8 = "no",
    Offset: u64,
    Limit: u32 = txt_list_limit,
};

const CreateTxtRequest = struct {
    Domain: []const u8,
    SubDomain: []const u8,
    RecordType: []const u8 = "TXT",
    RecordLine: []const u8 = default_line,
    Value: []const u8,
    TTL: u32,
};

const DeleteTxtRequest = struct {
    Domain: []const u8,
    RecordId: i64,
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
            return error.TencentCloudCredentialsRequired;
        const secret_key = provider_meta.credentialString(creds, "secret_key") orelse
            return error.TencentCloudCredentialsRequired;
        const base = std.mem.trimEnd(u8, provider_meta.credentialString(creds, "api_base") orelse default_base, "/");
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

    fn check(self: *Api, status: u16, sdk_error: ?ApiError, action: []const u8) !void {
        if (status < 200 or status >= 300) {
            if (self.logger) |log| {
                log.err("Tencent Cloud DNS HTTP {d} while {s}", .{ status, action });
            }
            return error.TencentCloudHttpError;
        }
        if (sdk_error) |api_error| {
            if (self.logger) |log| {
                log.err("Tencent Cloud DNS error while {s}: {s} {s}", .{
                    action, api_error.Code, api_error.Message,
                });
            }
            return error.TencentCloudApiError;
        }
    }
};

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

/// Build the TC3-HMAC-SHA256 Authorization header for a POST JSON request
/// with an empty canonical query string and a root path. `date` must be the
/// UTC calendar date derived from `timestamp` (seconds since the Unix epoch).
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

fn findZone(api: *Api, alloc: Allocator, fqdn: []const u8, configured_zone: ?[]const u8) ![]const u8 {
    if (configured_zone) |zone| {
        const normalized = try common.normalizeName(alloc, zone);
        if (!common.zoneMatches(fqdn, normalized)) return error.TencentCloudZoneMismatch;
        return normalized;
    }

    var best: ?[]const u8 = null;
    var best_len: usize = 0;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (pages < 100) : (pages += 1) {
        const body = try std.fmt.allocPrint(
            alloc,
            "{{\"Type\":\"ALL\",\"Offset\":{d},\"Limit\":3000}}",
            .{offset},
        );
        const response = try api.send("DescribeDomainList", body);
        if (response.status < 200 or response.status >= 300) {
            try api.check(response.status, null, "DescribeDomainList");
        }
        const data = try parseJson(DomainListResponse, alloc, response.body);
        try api.check(response.status, data.Response.Error, "DescribeDomainList");

        for (data.Response.DomainList) |zone| {
            const raw_name = if (zone.Punycode.len > 0) zone.Punycode else zone.Name;
            const normalized = try common.normalizeName(alloc, raw_name);
            if (common.zoneMatches(fqdn, normalized) and (best == null or normalized.len > best_len)) {
                best = normalized;
                best_len = normalized.len;
            }
        }

        const count = data.Response.DomainList.len;
        offset += count;
        if (count == 0 or offset >= data.Response.DomainCountInfo.DomainTotal) break;
    }

    if (best) |zone| return zone;
    if (api.logger) |log| {
        log.err("Tencent Cloud DNS: zone not found for {s}", .{fqdn});
    }
    return error.TencentCloudZoneNotFound;
}

fn ipEqual(expected: []const u8, actual: []const u8) bool {
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        return std.ascii.eqlIgnoreCase(expected, actual);
    }
    return std.mem.eql(u8, expected, actual);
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
    const list_body = try std.fmt.allocPrint(
        alloc,
        "{{\"Domain\":\"{s}\",\"SubDomain\":\"{s}\",\"RecordType\":\"{s}\",\"RecordLine\":\"{s}\",\"ErrorOnEmpty\":\"no\",\"Offset\":0,\"Limit\":3000}}",
        .{ zone, host, record_type, default_line },
    );
    const list_response = try api.send("DescribeRecordList", list_body);
    if (list_response.status < 200 or list_response.status >= 300) {
        try api.check(list_response.status, null, "DescribeRecordList");
    }
    const list = try parseJson(RecordListResponse, alloc, list_response.body);
    try api.check(list_response.status, list.Response.Error, "DescribeRecordList");

    var matched: usize = 0;
    var changed = false;
    for (list.Response.RecordList) |record| {
        if (!std.ascii.eqlIgnoreCase(record.Type, record_type)) continue;
        if (!std.ascii.eqlIgnoreCase(record.Name, host)) continue;
        if (!std.mem.eql(u8, record.Line, default_line)) continue;
        matched += 1;

        const target_ttl: u32 = if (ttl > 0) ttl else record.TTL;
        if (ipEqual(record.Value, ip) and (ttl == 0 or record.TTL == ttl)) continue;

        const modify_body = if (target_ttl > 0)
            try std.fmt.allocPrint(
                alloc,
                "{{\"Domain\":\"{s}\",\"SubDomain\":\"{s}\",\"RecordId\":{d},\"RecordLine\":\"{s}\",\"Value\":\"{s}\",\"TTL\":{d}}}",
                .{ zone, host, record.RecordId, record.Line, ip, target_ttl },
            )
        else
            try std.fmt.allocPrint(
                alloc,
                "{{\"Domain\":\"{s}\",\"SubDomain\":\"{s}\",\"RecordId\":{d},\"RecordLine\":\"{s}\",\"Value\":\"{s}\"}}",
                .{ zone, host, record.RecordId, record.Line, ip },
            );
        const response = try api.send("ModifyDynamicDNS", modify_body);
        if (response.status < 200 or response.status >= 300) {
            try api.check(response.status, null, "ModifyDynamicDNS");
        }
        const write = try parseJson(WriteResponse, alloc, response.body);
        try api.check(response.status, write.Response.Error, "ModifyDynamicDNS");
        changed = true;
        if (logger) |log| {
            log.info("Tencent Cloud DNS: updated {s} {s}.{s} -> {s}", .{
                record_type, host, zone, ip,
            });
        }
    }

    if (matched > 0) return changed;

    const create_body = if (ttl > 0)
        try std.fmt.allocPrint(
            alloc,
            "{{\"Domain\":\"{s}\",\"SubDomain\":\"{s}\",\"RecordType\":\"{s}\",\"RecordLine\":\"{s}\",\"Value\":\"{s}\",\"TTL\":{d}}}",
            .{ zone, host, record_type, default_line, ip, ttl },
        )
    else
        try std.fmt.allocPrint(
            alloc,
            "{{\"Domain\":\"{s}\",\"SubDomain\":\"{s}\",\"RecordType\":\"{s}\",\"RecordLine\":\"{s}\",\"Value\":\"{s}\"}}",
            .{ zone, host, record_type, default_line, ip },
        );
    const create_response = try api.send("CreateRecord", create_body);
    if (create_response.status < 200 or create_response.status >= 300) {
        try api.check(create_response.status, null, "CreateRecord");
    }
    const created = try parseJson(WriteResponse, alloc, create_response.body);
    try api.check(create_response.status, created.Response.Error, "CreateRecord");
    if (logger) |log| {
        log.info("Tencent Cloud DNS: created {s} {s}.{s} -> {s}", .{
            record_type, host, zone, ip,
        });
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
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = findZone(&api, alloc, domain, configured_zone) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Tencent Cloud DNS: failed to find zone for {s}: {s}", .{
                    domain, @errorName(err),
                });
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
                log.err("Tencent Cloud DNS: failed to update {s} {s}: {s}", .{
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

fn effectiveTxtTtl(ttl: u32) u32 {
    if (ttl == 0) return txt_default_ttl;
    return @min(@max(ttl, txt_ttl_min), txt_ttl_max);
}

fn txtRecordMatches(record: Record, host: []const u8, value: []const u8) bool {
    if (!std.ascii.eqlIgnoreCase(record.Type, "TXT")) return false;
    if (!std.ascii.eqlIgnoreCase(record.Name, host)) return false;
    if (!std.mem.eql(u8, record.Line, default_line)) return false;
    return std.mem.eql(u8, txt.normalizeTxtContent(record.Value), value);
}

fn findTxtZone(
    api: *Api,
    alloc: Allocator,
    entry: *const config.DnsEntry,
    fqdn: []const u8,
) ![]const u8 {
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    return findZone(api, alloc, fqdn, configured_zone);
}

/// List TXT records for one host on the default line. The query is already
/// restricted to the default line, and the response is filtered once more so
/// records on other lines can never be considered for deletion.
fn listTxtRecords(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
) ![]Record {
    var records: std.ArrayList(Record) = .empty;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (pages < 100) : (pages += 1) {
        const body = try std.json.Stringify.valueAlloc(alloc, ListTxtRequest{
            .Domain = zone,
            .SubDomain = host,
            .Offset = offset,
        }, .{});
        const response = try api.send("DescribeRecordList", body);
        if (response.status < 200 or response.status >= 300) {
            try api.check(response.status, null, "DescribeRecordList");
        }
        const list = try parseJson(RecordListResponse, alloc, response.body);
        try api.check(response.status, list.Response.Error, "DescribeRecordList");
        for (list.Response.RecordList) |record| {
            if (!std.ascii.eqlIgnoreCase(record.Type, "TXT")) continue;
            if (!std.ascii.eqlIgnoreCase(record.Name, host)) continue;
            if (!std.mem.eql(u8, record.Line, default_line)) continue;
            try records.append(alloc, record);
        }
        const count = list.Response.RecordList.len;
        offset += count;
        if (count == 0) break;
        if (offset >= list.Response.RecordCountInfo.TotalCount) break;
        if (count < txt_list_limit) break;
    }
    return records.toOwnedSlice(alloc);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(
        context.entry,
        context.client,
        context.allocator,
        context.now,
        context.logger,
    );
    const fqdn = try common.normalizeName(context.allocator, request.fqdn);
    const zone = try findTxtZone(&api, context.allocator, context.entry, fqdn);
    const host = try common.relativeHost(context.allocator, fqdn, zone);
    const records = try listTxtRecords(&api, context.allocator, zone, host);
    for (records) |record| {
        if (txtRecordMatches(record, host, request.value)) return .unchanged;
    }

    const body = try std.json.Stringify.valueAlloc(context.allocator, CreateTxtRequest{
        .Domain = zone,
        .SubDomain = host,
        .Value = request.value,
        .TTL = effectiveTxtTtl(request.ttl_seconds),
    }, .{});
    const response = try api.send("CreateRecord", body);
    if (response.status < 200 or response.status >= 300) {
        try api.check(response.status, null, "CreateRecord");
    }
    const created = try parseJson(WriteResponse, context.allocator, response.body);
    try api.check(response.status, created.Response.Error, "CreateRecord");
    if (context.logger) |log| {
        log.info("Tencent Cloud DNS: created TXT {s}", .{fqdn});
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(
        context.entry,
        context.client,
        context.allocator,
        context.now,
        context.logger,
    );
    const fqdn = try common.normalizeName(context.allocator, request.fqdn);
    const zone = try findTxtZone(&api, context.allocator, context.entry, fqdn);
    const host = try common.relativeHost(context.allocator, fqdn, zone);
    const records = try listTxtRecords(&api, context.allocator, zone, host);
    var removed = false;
    for (records) |record| {
        if (!txtRecordMatches(record, host, request.value)) continue;
        const body = try std.json.Stringify.valueAlloc(context.allocator, DeleteTxtRequest{
            .Domain = zone,
            .RecordId = record.RecordId,
        }, .{});
        const response = try api.send("DeleteRecord", body);
        if (response.status < 200 or response.status >= 300) {
            try api.check(response.status, null, "DeleteRecord");
        }
        const deleted = try parseJson(WriteResponse, context.allocator, response.body);
        try api.check(response.status, deleted.Response.Error, "DeleteRecord");
        removed = true;
        if (context.logger) |log| {
            log.info("Tencent Cloud DNS: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "tencentcloud",
    .cap = .{
        .mode = .record,
        .supports_ttl = true,
        .ttl_min = txt_ttl_min,
        .ttl_max = txt_ttl_max,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "TC3 authorization is deterministic" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const body =
        "{\"Domain\":\"example.com\",\"SubDomain\":\"www\",\"RecordType\":\"A\",\"RecordLine\":\"默认\",\"ErrorOnEmpty\":\"no\",\"Offset\":0,\"Limit\":100}";
    const body_hash = try common.sha256Hex(arena.allocator(), body);
    try std.testing.expectEqualStrings(
        "3fcee3a60e33ffcc802bc22d21daf8dccc1723362177529a85a1384cac434375",
        body_hash,
    );
    const auth = try signV3(
        arena.allocator(),
        "AKIDEXAMPLE000000000000000000000000",
        "EXAMPLE_SECRET_KEY_TEST_ONLY_1234567890",
        "1551113065",
        "2019-02-25",
        "dnspod.tencentcloudapi.com",
        "dnspod",
        "DescribeRecordList",
        body,
    );
    try std.testing.expectEqualStrings(
        "TC3-HMAC-SHA256 Credential=AKIDEXAMPLE000000000000000000000000/2019-02-25/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=d8a09f7153e0fbdedc01efb451b52436bc44bc10e15a7c5a2ad7100d2c413d46",
        auth,
    );
}

test "zone selection prefers the longest suffix" {
    const names = [_][]const u8{ "example.com", "sub.example.com", "example.com.cn" };
    var best: []const u8 = "";
    for (names) |name| {
        if (common.zoneMatches("a.sub.example.com", name) and name.len > best.len) best = name;
    }
    try std.testing.expectEqualStrings("sub.example.com", best);
    try std.testing.expect(!common.zoneMatches("notexample.com", "example.com"));
    _ = Api;
    _ = findZone;
    _ = updateRecord;
    _ = updateFamily;
    _ = ipEqual;
}

test "tencentcloud TXT capabilities and TTL fallback" {
    try std.testing.expectEqualStrings("tencentcloud", txt_ops.provider);
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 1), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 604800), txt_ops.cap.ttl_max);
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(600));
    try std.testing.expectEqual(@as(u32, 1), effectiveTxtTtl(1));
    try std.testing.expectEqual(@as(u32, 604800), effectiveTxtTtl(1000000));
}

test "tencentcloud TXT parsing matches only the exact default-line value" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const body =
        \\{"Response":{"RequestId":"r","RecordCountInfo":{"TotalCount":3,"ListCount":3},"RecordList":[{"RecordId":1,"Value":"\"token-a\"","Type":"TXT","Name":"_acme-challenge","Line":"默认","TTL":600},{"RecordId":2,"Value":"token-a","Type":"TXT","Name":"_acme-challenge","Line":"电信","TTL":600},{"RecordId":3,"Value":"token-b","Type":"TXT","Name":"_acme-challenge","Line":"默认","TTL":600}]}}
    ;
    const list = try parseJson(RecordListResponse, alloc, body);
    try std.testing.expect(txtRecordMatches(list.Response.RecordList[0], "_acme-challenge", "token-a"));
    try std.testing.expect(!txtRecordMatches(list.Response.RecordList[1], "_acme-challenge", "token-a"));
    try std.testing.expect(!txtRecordMatches(list.Response.RecordList[2], "_acme-challenge", "token-a"));
    try std.testing.expect(txtRecordMatches(list.Response.RecordList[2], "_acme-challenge", "token-b"));
}

test "tencentcloud TXT create body keeps the raw value and default line" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const body = try std.json.Stringify.valueAlloc(arena.allocator(), CreateTxtRequest{
        .Domain = "example.com",
        .SubDomain = "_acme-challenge",
        .Value = "\"quoted\"",
        .TTL = 600,
    }, .{});
    try std.testing.expectEqualStrings(
        "{\"Domain\":\"example.com\",\"SubDomain\":\"_acme-challenge\",\"RecordType\":\"TXT\",\"RecordLine\":\"默认\",\"Value\":\"\\\"quoted\\\"\",\"TTL\":600}",
        body,
    );
}
