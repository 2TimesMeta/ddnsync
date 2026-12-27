const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const txt = @import("dns_txt.zig");
const util = @import("util.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://bcd.baidubce.com";
const content_type = "application/json; charset=utf-8";
const expiration_seconds: u32 = 1800;
const default_ttl: u32 = 600;
const default_view = "DEFAULT";
const txt_record_type = "TXT";
const txt_min_ttl: u32 = 60;
const txt_max_ttl: u32 = 3600;

const Param = struct {
    key: []const u8,
    value: []const u8,
};

const Header = struct {
    name: []const u8,
    value: []const u8,
};

const Record = struct {
    recordId: i64 = 0,
    domain: []const u8 = "",
    view: []const u8 = "",
    rdtype: []const u8 = "",
    ttl: u32 = 0,
    rdata: []const u8 = "",
    zoneName: []const u8 = "",
    status: []const u8 = "",
};

const RecordListResponse = struct {
    totalCount: u64 = 0,
    result: []const Record = &.{},
    code: []const u8 = "",
    message: []const u8 = "",
};

const DetailResponse = struct {
    domain: []const u8 = "",
    code: []const u8 = "",
    message: []const u8 = "",
};

const ErrorBody = struct {
    code: []const u8 = "",
    message: []const u8 = "",
    requestId: []const u8 = "",
};

const TxtListRequest = struct {
    domain: []const u8,
    pageNo: u64,
    pageSize: u32 = 100,
};

const TxtAddRequest = struct {
    domain: []const u8,
    view: []const u8 = default_view,
    rdType: []const u8 = txt_record_type,
    ttl: u32,
    rdata: []const u8,
    zoneName: []const u8,
};

const TxtEditRequest = struct {
    recordId: i64,
    domain: []const u8,
    view: []const u8 = default_view,
    rdType: []const u8 = txt_record_type,
    ttl: u32,
    rdata: []const u8,
    zoneName: []const u8,
};

const TxtDeleteRequest = struct {
    zoneName: []const u8,
    recordId: i64,
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    host: []const u8,
    access_key_id: []const u8,
    secret_access_key: []const u8,
    timestamp: []const u8,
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
            return error.BaiduCloudCredentialsRequired;
        const secret_access_key = provider_meta.credentialString(creds, "secret_access_key") orelse
            return error.BaiduCloudCredentialsRequired;
        const base = std.mem.trimEnd(u8, provider_meta.credentialString(creds, "api_base") orelse default_base, "/");
        const host = try http.hostHeader(alloc, base);
        var time_buf: [32]u8 = undefined;
        const timestamp = try alloc.dupe(u8, util.formatUtc(now, &time_buf));
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .host = host,
            .access_key_id = access_key_id,
            .secret_access_key = secret_access_key,
            .timestamp = timestamp,
            .logger = logger,
        };
    }

    fn send(
        self: *Api,
        method: std.http.Method,
        method_text: []const u8,
        path: []const u8,
        params: []const Param,
        body: ?[]const u8,
    ) !http.Response {
        const query = try canonicalQuery(self.alloc, params);
        const sign_headers = [_]Header{
            .{ .name = "host", .value = self.host },
            .{ .name = "x-bce-date", .value = self.timestamp },
        };
        const authorization = try signBce(
            self.alloc,
            self.access_key_id,
            self.secret_access_key,
            self.timestamp,
            expiration_seconds,
            method_text,
            path,
            query,
            &sign_headers,
        );

        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        var headers_buf: [6]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "Authorization", .value = authorization };
        count += 1;
        headers_buf[count] = .{ .name = "x-bce-date", .value = self.timestamp };
        count += 1;
        if (body != null) {
            headers_buf[count] = .{ .name = "Content-Type", .value = content_type };
            count += 1;
        }
        headers_buf[count] = .{ .name = "Accept", .value = "application/json" };
        count += 1;
        headers_buf[count] = .{ .name = "User-Agent", .value = user_agent };
        count += 1;

        const url = if (query.len > 0)
            try std.fmt.allocPrint(self.alloc, "{s}{s}?{s}", .{ self.base, path, query })
        else
            try std.fmt.allocPrint(self.alloc, "{s}{s}", .{ self.base, path });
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
    const Encoded = []const u8;
    var items = try alloc.alloc(Encoded, params.len);
    for (params, 0..) |param, index| {
        const key = try common.percentEncode(alloc, param.key, false);
        const value = try common.percentEncode(alloc, param.value, false);
        items[index] = try std.fmt.allocPrint(alloc, "{s}={s}", .{ key, value });
    }
    std.mem.sort(Encoded, items, {}, struct {
        fn less(_: void, a: Encoded, b: Encoded) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.less);
    var out: std.ArrayList(u8) = .empty;
    for (items, 0..) |item, index| {
        if (index > 0) try out.append(alloc, '&');
        try out.appendSlice(alloc, item);
    }
    return out.toOwnedSlice(alloc);
}

/// BCE v1 authorization. `headers` must contain lowercase names and include
/// host and x-bce-date (the BCD minimal signed-header set).
fn signBce(
    alloc: Allocator,
    access_key_id: []const u8,
    secret_access_key: []const u8,
    timestamp: []const u8,
    expiration: u32,
    method: []const u8,
    canonical_uri: []const u8,
    query: []const u8,
    headers: []const Header,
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
        if (index > 0) {
            try signed_buf.append(alloc, ';');
            try canonical_headers.append(alloc, '\n');
        }
        try signed_buf.appendSlice(alloc, header.name);
        const encoded_name = try common.percentEncode(alloc, header.name, false);
        const encoded_value = try common.percentEncode(
            alloc,
            std.mem.trim(u8, header.value, " \t\r\n"),
            false,
        );
        try canonical_headers.appendSlice(alloc, encoded_name);
        try canonical_headers.append(alloc, ':');
        try canonical_headers.appendSlice(alloc, encoded_value);
    }
    const canonical_request = try std.fmt.allocPrint(
        alloc,
        "{s}\n{s}\n{s}\n{s}",
        .{ method, canonical_uri, query, canonical_headers.items },
    );
    const auth_prefix = try std.fmt.allocPrint(
        alloc,
        "bce-auth-v1/{s}/{s}/{d}",
        .{ access_key_id, timestamp, expiration },
    );
    const signing_key = try common.hmacSha256Hex(alloc, secret_access_key, auth_prefix);
    const signature = try common.hmacSha256Hex(alloc, signing_key, canonical_request);
    return std.fmt.allocPrint(
        alloc,
        "{s}/{s}/{s}",
        .{ auth_prefix, signed_buf.items, signature },
    );
}

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn logError(api: *Api, status: u16, body: []const u8, action: []const u8) !void {
    if (body.len > 0) {
        if (parseJson(ErrorBody, api.alloc, body)) |error_body| {
            if (error_body.code.len > 0) {
                if (api.logger) |log| {
                    log.err("Baidu Cloud DNS error while {s}: {s} {s}", .{
                        action, error_body.code, error_body.message,
                    });
                }
                return error.BaiduCloudApiError;
            }
        } else |_| {}
    }
    if (api.logger) |log| {
        log.err("Baidu Cloud DNS HTTP {d} while {s}", .{ status, action });
    }
    return error.BaiduCloudHttpError;
}

fn failIfError(api: *Api, response: http.Response, action: []const u8) !void {
    if (response.status >= 200 and response.status < 300) return;
    return logError(api, response.status, response.body, action);
}

fn isFatalProbeError(status: u16, code: []const u8) bool {
    if (status >= 500 or status == 401) return true;
    return std.mem.eql(u8, code, "SignatureDoesNotMatch") or
        std.mem.eql(u8, code, "InvalidAccessKeyId") or
        std.mem.eql(u8, code, "RequestExpired") or
        std.mem.eql(u8, code, "AccessForbidden") or
        std.mem.eql(u8, code, "ServiceInternalError");
}

fn probeZone(api: *Api, alloc: Allocator, candidate: []const u8) !bool {
    const params = [_]Param{
        .{ .key = "domain", .value = candidate },
    };
    const response = try api.send(.GET, "GET", "/v1/domain/detail", &params, null);
    if (response.status >= 200 and response.status < 300) {
        const detail = parseJson(DetailResponse, alloc, response.body) catch |err| {
            if (api.logger) |log| {
                log.err("Baidu Cloud DNS HTTP {d} while domain detail", .{response.status});
            }
            return err;
        };
        if (detail.code.len > 0) {
            if (isFatalProbeError(response.status, detail.code)) {
                if (api.logger) |log| {
                    log.err("Baidu Cloud DNS error while domain detail: {s} {s}", .{
                        detail.code, detail.message,
                    });
                }
                return error.BaiduCloudApiError;
            }
            return false;
        }
        return detail.domain.len > 0 and
            std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, detail.domain, "."), candidate);
    }

    var code: []const u8 = "";
    if (response.body.len > 0) {
        if (parseJson(ErrorBody, alloc, response.body)) |error_body| {
            code = error_body.code;
        } else |_| {}
    }
    if (isFatalProbeError(response.status, code)) {
        if (api.logger) |log| {
            log.err("Baidu Cloud DNS HTTP {d} while domain detail ({s})", .{ response.status, code });
        }
        return error.BaiduCloudApiError;
    }
    return false;
}

fn findZone(api: *Api, alloc: Allocator, domain: []const u8, configured_zone: ?[]const u8) ![]const u8 {
    if (configured_zone) |zone| {
        const normalized = try common.normalizeName(alloc, zone);
        if (!common.zoneMatches(domain, normalized)) return error.BaiduCloudZoneMismatch;
        return normalized;
    }

    var candidate = domain;
    while (std.mem.indexOfScalar(u8, candidate, '.') != null) {
        if (try probeZone(api, alloc, candidate)) return candidate;
        const dot = std.mem.indexOfScalar(u8, candidate, '.').?;
        candidate = candidate[dot + 1 ..];
    }
    if (api.logger) |log| {
        log.err("Baidu Cloud DNS: zone not found for {s}", .{domain});
    }
    return error.BaiduCloudZoneNotFound;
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
    var matched: usize = 0;
    var changed = false;
    var page: u64 = 1;
    var pages: usize = 0;
    var seen = std.AutoHashMap(i64, void).init(alloc);
    while (pages < 1000) : (pages += 1) {
        const body = try std.fmt.allocPrint(
            alloc,
            "{{\"domain\":\"{s}\",\"pageNo\":{d},\"pageSize\":100}}",
            .{ zone, page },
        );
        const response = try api.send(.POST, "POST", "/v1/domain/resolve/list", &.{}, body);
        try failIfError(api, response, "resolve/list");
        const parsed = try parseJson(RecordListResponse, alloc, response.body);

        var new_count: usize = 0;
        for (parsed.result) |record| {
            const gop = try seen.getOrPut(record.recordId);
            if (!gop.found_existing) new_count += 1;
            if (!std.ascii.eqlIgnoreCase(record.domain, host)) continue;
            if (!std.ascii.eqlIgnoreCase(record.rdtype, record_type)) continue;
            if (!std.mem.eql(u8, record.view, default_view)) continue;
            if (record.zoneName.len > 0 and !std.ascii.eqlIgnoreCase(record.zoneName, zone)) continue;
            matched += 1;

            const target_ttl: u32 = if (ttl > 0) ttl else (if (record.ttl > 0) record.ttl else default_ttl);
            if (ipEqual(record.rdata, ip) and (ttl == 0 or record.ttl == ttl)) continue;

            const update_body = try std.fmt.allocPrint(
                alloc,
                "{{\"recordId\":{d},\"domain\":\"{s}\",\"view\":\"{s}\",\"rdType\":\"{s}\",\"ttl\":{d},\"rdata\":\"{s}\",\"zoneName\":\"{s}\"}}",
                .{ record.recordId, record.domain, record.view, record.rdtype, target_ttl, ip, record.zoneName },
            );
            const update_response = try api.send(.POST, "POST", "/v1/domain/resolve/edit", &.{}, update_body);
            try failIfError(api, update_response, "resolve/edit");
            changed = true;
            if (logger) |log| {
                log.info("Baidu Cloud DNS: updated {s} {s} -> {s}", .{ record_type, host, ip });
            }
        }

        const count = parsed.result.len;
        if (count == 0 or new_count == 0) break;
        if (parsed.totalCount > 0 and page * 100 >= parsed.totalCount) break;
        if (count < 100) break;
        page += 1;
    }

    if (matched > 0) return changed;

    const create_ttl: u32 = if (ttl > 0) ttl else default_ttl;
    const create_body = try std.fmt.allocPrint(
        alloc,
        "{{\"domain\":\"{s}\",\"view\":\"{s}\",\"rdType\":\"{s}\",\"ttl\":{d},\"rdata\":\"{s}\",\"zoneName\":\"{s}\"}}",
        .{ host, default_view, record_type, create_ttl, ip, zone },
    );
    const create_response = try api.send(.POST, "POST", "/v1/domain/resolve/add", &.{}, create_body);
    try failIfError(api, create_response, "resolve/add");
    if (logger) |log| {
        log.info("Baidu Cloud DNS: created {s} {s} -> {s}", .{ record_type, host, ip });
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
                log.err("Baidu Cloud DNS: failed to find zone for {s}: {s}", .{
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
                log.err("Baidu Cloud DNS: failed to update {s} {s}: {s}", .{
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

fn effectiveTxtTtl(requested: u32) u32 {
    if (requested == 0) return default_ttl;
    if (requested < txt_min_ttl) return txt_min_ttl;
    if (requested > txt_max_ttl) return txt_max_ttl;
    return requested;
}

fn isDefaultView(view: []const u8) bool {
    return view.len == 0 or std.ascii.eqlIgnoreCase(view, default_view);
}

fn txtRecordLocationMatches(record: Record, host: []const u8, zone: []const u8) bool {
    if (!std.ascii.eqlIgnoreCase(record.domain, host)) return false;
    if (!std.ascii.eqlIgnoreCase(record.rdtype, txt_record_type)) return false;
    if (!isDefaultView(record.view)) return false;
    if (record.zoneName.len > 0 and !std.ascii.eqlIgnoreCase(record.zoneName, zone)) return false;
    return true;
}

fn txtRecordValueMatches(record: Record, value: []const u8) bool {
    return std.mem.eql(u8, txt.normalizeTxtContent(record.rdata), value);
}

fn txtListBody(alloc: Allocator, zone: []const u8, page: u64) ![]u8 {
    return std.json.Stringify.valueAlloc(alloc, TxtListRequest{
        .domain = zone,
        .pageNo = page,
    }, .{});
}

fn txtAddBody(
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    value: []const u8,
    ttl: u32,
) ![]u8 {
    return std.json.Stringify.valueAlloc(alloc, TxtAddRequest{
        .domain = host,
        .ttl = ttl,
        .rdata = value,
        .zoneName = zone,
    }, .{});
}

fn txtEditBody(
    alloc: Allocator,
    zone: []const u8,
    record: Record,
    ttl: u32,
) ![]u8 {
    return std.json.Stringify.valueAlloc(alloc, TxtEditRequest{
        .recordId = record.recordId,
        .domain = record.domain,
        .view = if (record.view.len > 0) record.view else default_view,
        .ttl = ttl,
        .rdata = record.rdata,
        .zoneName = if (record.zoneName.len > 0) record.zoneName else zone,
    }, .{});
}

fn txtDeleteBody(alloc: Allocator, zone: []const u8, record_id: i64) ![]u8 {
    return std.json.Stringify.valueAlloc(alloc, TxtDeleteRequest{
        .zoneName = zone,
        .recordId = record_id,
    }, .{});
}

fn listTxtRecords(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
) ![]Record {
    var records: std.ArrayList(Record) = .empty;
    var page: u64 = 1;
    var pages: usize = 0;
    var seen = std.AutoHashMap(i64, void).init(alloc);
    while (pages < 1000) : (pages += 1) {
        const body = try txtListBody(alloc, zone, page);
        const response = try api.send(.POST, "POST", "/v1/domain/resolve/list", &.{}, body);
        try failIfError(api, response, "resolve/list");
        const parsed = try parseJson(RecordListResponse, alloc, response.body);

        var new_count: usize = 0;
        for (parsed.result) |record| {
            const gop = try seen.getOrPut(record.recordId);
            if (!gop.found_existing) new_count += 1;
            if (!txtRecordLocationMatches(record, host, zone)) continue;
            try records.append(alloc, record);
        }

        const count = parsed.result.len;
        if (count == 0 or new_count == 0) break;
        if (parsed.totalCount > 0 and page * 100 >= parsed.totalCount) break;
        if (count < 100) break;
        page += 1;
    }
    return records.toOwnedSlice(alloc);
}

fn addTxtRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    value: []const u8,
    ttl: u32,
) !void {
    const body = try txtAddBody(alloc, zone, host, value, ttl);
    const response = try api.send(.POST, "POST", "/v1/domain/resolve/add", &.{}, body);
    try failIfError(api, response, "resolve/add");
}

fn editTxtRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    record: Record,
    ttl: u32,
) !void {
    const body = try txtEditBody(alloc, zone, record, ttl);
    const response = try api.send(.POST, "POST", "/v1/domain/resolve/edit", &.{}, body);
    try failIfError(api, response, "resolve/edit");
}

fn deleteTxtRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    record_id: i64,
) !void {
    const body = try txtDeleteBody(alloc, zone, record_id);
    const response = try api.send(.POST, "POST", "/v1/domain/resolve/delete", &.{}, body);
    try failIfError(api, response, "resolve/delete");
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    var api = try Api.init(
        context.entry,
        context.client,
        alloc,
        context.now,
        context.logger,
    );
    const zone = try findZone(&api, alloc, fqdn, configured_zone);
    const host = try common.relativeHost(alloc, fqdn, zone);
    const records = try listTxtRecords(&api, alloc, zone, host);

    for (records) |record| {
        if (!txtRecordValueMatches(record, request.value)) continue;
        if (request.ttl_seconds > 0) {
            const target = effectiveTxtTtl(request.ttl_seconds);
            if (record.ttl != target) {
                try editTxtRecord(&api, alloc, zone, record, target);
                if (context.logger) |log| {
                    log.info("Baidu Cloud DNS: updated TXT TTL for {s}", .{fqdn});
                }
            }
        }
        return .unchanged;
    }

    try addTxtRecord(
        &api,
        alloc,
        zone,
        host,
        request.value,
        effectiveTxtTtl(request.ttl_seconds),
    );
    if (context.logger) |log| {
        log.info("Baidu Cloud DNS: created TXT {s}", .{fqdn});
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    var api = try Api.init(
        context.entry,
        context.client,
        alloc,
        context.now,
        context.logger,
    );
    const zone = try findZone(&api, alloc, fqdn, configured_zone);
    const host = try common.relativeHost(alloc, fqdn, zone);
    const records = try listTxtRecords(&api, alloc, zone, host);
    var removed = false;
    for (records) |record| {
        if (!txtRecordValueMatches(record, request.value)) continue;
        try deleteTxtRecord(&api, alloc, zone, record.recordId);
        removed = true;
        if (context.logger) |log| {
            log.info("Baidu Cloud DNS: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "baiducloud",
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

test "BCE v1 matches the BCD POST resolve-list vector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const headers = [_]Header{
        .{ .name = "host", .value = "bcd.baidubce.com" },
        .{ .name = "x-bce-date", .value = "2026-01-02T03:04:05Z" },
    };
    const auth = try signBce(
        arena.allocator(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "2026-01-02T03:04:05Z",
        1800,
        "POST",
        "/v1/domain/resolve/list",
        "",
        &headers,
    );
    try std.testing.expectEqualStrings(
        "bce-auth-v1/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/2026-01-02T03:04:05Z/1800/host;x-bce-date/64d7a4f2086cb90ae8960e892849772ca8208c57866bdd0d46cdc2a548a3cbbb",
        auth,
    );
}

test "BCE v1 matches the BCD GET domain-detail vector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const query = try canonicalQuery(alloc, &.{
        .{ .key = "domain", .value = "example.com" },
    });
    try std.testing.expectEqualStrings("domain=example.com", query);
    const headers = [_]Header{
        .{ .name = "host", .value = "bcd.baidubce.com" },
        .{ .name = "x-bce-date", .value = "2026-01-02T03:04:05Z" },
    };
    const auth = try signBce(
        alloc,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "2026-01-02T03:04:05Z",
        1800,
        "GET",
        "/v1/domain/detail",
        query,
        &headers,
    );
    try std.testing.expectEqualStrings(
        "bce-auth-v1/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/2026-01-02T03:04:05Z/1800/host;x-bce-date/ecabbd73d87ea7f04e996596ba34d989dfc10ab12f081b16242e225ece4a4d41",
        auth,
    );
}

test "Baidu Cloud TXT capabilities and TTL clamp" {
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expect(!txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);
    try std.testing.expectEqual(@as(u32, 60), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 3600), txt_ops.cap.ttl_max);
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 60), effectiveTxtTtl(1));
    try std.testing.expectEqual(@as(u32, 60), effectiveTxtTtl(30));
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(600));
    try std.testing.expectEqual(@as(u32, 3600), effectiveTxtTtl(10000));
}

test "Baidu Cloud TXT request bodies and record matching" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const list_body = try txtListBody(alloc, "example.com", 2);
    const ParsedList = struct {
        domain: []const u8 = "",
        pageNo: u64 = 0,
        pageSize: u32 = 0,
    };
    const parsed_list = try std.json.parseFromSliceLeaky(ParsedList, alloc, list_body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    try std.testing.expectEqualStrings("example.com", parsed_list.domain);
    try std.testing.expectEqual(@as(u64, 2), parsed_list.pageNo);
    try std.testing.expectEqual(@as(u32, 100), parsed_list.pageSize);

    const add_body = try txtAddBody(
        alloc,
        "example.com",
        "_acme-challenge",
        "token-value",
        600,
    );
    const ParsedAdd = struct {
        domain: []const u8 = "",
        view: []const u8 = "",
        rdType: []const u8 = "",
        ttl: u32 = 0,
        rdata: []const u8 = "",
        zoneName: []const u8 = "",
    };
    const parsed_add = try std.json.parseFromSliceLeaky(ParsedAdd, alloc, add_body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    try std.testing.expectEqualStrings("_acme-challenge", parsed_add.domain);
    try std.testing.expectEqualStrings("DEFAULT", parsed_add.view);
    try std.testing.expectEqualStrings("TXT", parsed_add.rdType);
    try std.testing.expectEqual(@as(u32, 600), parsed_add.ttl);
    try std.testing.expectEqualStrings("token-value", parsed_add.rdata);
    try std.testing.expectEqualStrings("example.com", parsed_add.zoneName);

    const record = Record{
        .recordId = 950,
        .domain = "_acme-challenge",
        .view = "",
        .rdtype = "TXT",
        .ttl = 300,
        .rdata = "token-value",
        .zoneName = "example.com",
    };
    const edit_source = Record{
        .recordId = 950,
        .domain = "_acme-challenge",
        .view = "",
        .rdtype = "TXT",
        .ttl = 300,
        .rdata = "token-value",
        .zoneName = "",
    };
    const edit_body = try txtEditBody(alloc, "example.com", edit_source, 600);
    const ParsedEdit = struct {
        recordId: i64 = 0,
        domain: []const u8 = "",
        view: []const u8 = "",
        rdType: []const u8 = "",
        ttl: u32 = 0,
        rdata: []const u8 = "",
        zoneName: []const u8 = "",
    };
    const parsed_edit = try std.json.parseFromSliceLeaky(ParsedEdit, alloc, edit_body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    try std.testing.expectEqual(@as(i64, 950), parsed_edit.recordId);
    try std.testing.expectEqualStrings("_acme-challenge", parsed_edit.domain);
    try std.testing.expectEqualStrings("DEFAULT", parsed_edit.view);
    try std.testing.expectEqualStrings("TXT", parsed_edit.rdType);
    try std.testing.expectEqual(@as(u32, 600), parsed_edit.ttl);
    try std.testing.expectEqualStrings("token-value", parsed_edit.rdata);
    try std.testing.expectEqualStrings("example.com", parsed_edit.zoneName);

    const delete_body = try txtDeleteBody(alloc, "example.com", 950);
    const ParsedDelete = struct {
        zoneName: []const u8 = "",
        recordId: i64 = 0,
    };
    const parsed_delete = try std.json.parseFromSliceLeaky(ParsedDelete, alloc, delete_body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    try std.testing.expectEqualStrings("example.com", parsed_delete.zoneName);
    try std.testing.expectEqual(@as(i64, 950), parsed_delete.recordId);

    try std.testing.expect(txtRecordLocationMatches(record, "_acme-challenge", "example.com"));
    try std.testing.expect(!txtRecordLocationMatches(record, "_acme-challenge", "other.com"));
    try std.testing.expect(!txtRecordLocationMatches(record, "other", "example.com"));
    try std.testing.expect(txtRecordValueMatches(record, "token-value"));
    try std.testing.expect(!txtRecordValueMatches(record, "other-token"));
    const quoted = Record{
        .domain = "_acme-challenge",
        .view = "DEFAULT",
        .rdtype = "TXT",
        .rdata = "\"token-value\"",
        .zoneName = "example.com",
    };
    try std.testing.expect(txtRecordValueMatches(quoted, "token-value"));
    const other_view = Record{
        .domain = "_acme-challenge",
        .view = "CMNET",
        .rdtype = "TXT",
        .rdata = "token-value",
        .zoneName = "example.com",
    };
    try std.testing.expect(!txtRecordLocationMatches(other_view, "_acme-challenge", "example.com"));
    const other_type = Record{
        .domain = "_acme-challenge",
        .view = "DEFAULT",
        .rdtype = "A",
        .rdata = "192.0.2.1",
        .zoneName = "example.com",
    };
    try std.testing.expect(!txtRecordLocationMatches(other_type, "_acme-challenge", "example.com"));
}
