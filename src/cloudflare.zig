const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const txt = @import("dns_txt.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const Outcome = common.Outcome;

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
    type: []const u8,
    id: []const u8 = "",
    content: []const u8 = "",
    ttl: u32 = 1,
    proxied: bool = false,
};

const RecordList = struct {
    success: bool = false,
    errors: []const ApiError = &.{},
    result: []const Record = &.{},
    result_info: ?ResultInfo = null,
};

const ResultInfo = struct {
    page: u32 = 1,
    per_page: u32 = 100,
    total_pages: u32 = 1,
    total_count: u32 = 0,
};

const CreateTxtRequest = struct {
    type: []const u8 = "TXT",
    name: []const u8,
    content: []const u8,
    ttl: u32,
    proxied: bool = false,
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
            .base = std.mem.trimEnd(
                u8,
                provider_meta.apiBaseOr(creds, "https://api.cloudflare.com/client/v4"),
                "/",
            ),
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

fn recordTypeMatches(record: Record, record_type: []const u8) bool {
    return std.ascii.eqlIgnoreCase(record.type, record_type);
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

    var changed = false;
    var matching_records: usize = 0;
    var mismatched_records: usize = 0;
    for (list.result) |record| {
        // Never PATCH a record whose type does not match the current request,
        // even if the list endpoint returned mixed record types.
        if (!recordTypeMatches(record, record_type)) {
            mismatched_records += 1;
            continue;
        }
        matching_records += 1;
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

    if (mismatched_records > 0) {
        if (logger) |log| {
            log.warn("Cloudflare: ignored {d} record(s) with mismatched type while updating {s} {s}", .{
                mismatched_records,
                record_type,
                domain,
            });
        }
    }

    if (matching_records > 0) return changed;

    // No target-type record exists (including the case where the list only
    // returned other record types): create one instead of modifying them.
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
) !Outcome {
    _ = io;
    _ = now;
    if (family.domains.len == 0) return .{ .kind = .unchanged };

    var api = try Api.init(entry, client, alloc, logger);
    var outcome = Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.lowerAscii(alloc, raw_domain);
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

    common.finalize(&outcome);
    return outcome;
}

fn effectiveTxtTtl(ttl: u32) u32 {
    if (ttl == 0) return 60;
    return @min(@max(ttl, 60), 86400);
}

fn listTxtRecords(api: *Api, alloc: Allocator, zone_id: []const u8, fqdn: []const u8) ![]Record {
    var records: std.ArrayList(Record) = .empty;
    var page: u32 = 1;
    while (true) {
        const path = try std.fmt.allocPrint(
            alloc,
            "/zones/{s}/dns_records?type=TXT&name={s}&per_page=100&page={d}",
            .{ zone_id, fqdn, page },
        );
        const response = try api.get(path, alloc);
        try api.checkHttp(response.status, "list TXT records");
        const list = try parseJson(RecordList, alloc, response.body);
        try api.checkSuccess(list.success, list.errors, "list TXT records");
        try records.appendSlice(alloc, list.result);
        const total_pages = if (list.result_info) |info| info.total_pages else 1;
        if (total_pages == 0 or page >= total_pages) break;
        page += 1;
    }
    return records.toOwnedSlice(alloc);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(context.entry, context.client, context.allocator, context.logger);
    const fqdn = try common.lowerAscii(context.allocator, request.fqdn);
    const zone_id = try findZone(&api, context.allocator, fqdn);
    const records = try listTxtRecords(&api, context.allocator, zone_id, fqdn);
    for (records) |record| {
        if (std.mem.eql(u8, txt.normalizeTxtContent(record.content), request.value)) {
            return .unchanged;
        }
    }

    const body = try std.json.Stringify.valueAlloc(
        context.allocator,
        CreateTxtRequest{
            .name = fqdn,
            .content = request.value,
            .ttl = effectiveTxtTtl(request.ttl_seconds),
        },
        .{},
    );
    const path = try std.fmt.allocPrint(context.allocator, "/zones/{s}/dns_records", .{zone_id});
    const response = try api.send(.POST, path, body, context.allocator);
    try api.checkHttp(response.status, "create TXT record");
    const status = try parseJson(ApiStatus, context.allocator, response.body);
    try api.checkSuccess(status.success, status.errors, "create TXT record");
    if (context.logger) |log| {
        log.info("Cloudflare: created TXT {s}", .{fqdn});
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(context.entry, context.client, context.allocator, context.logger);
    const fqdn = try common.lowerAscii(context.allocator, request.fqdn);
    const zone_id = try findZone(&api, context.allocator, fqdn);
    const records = try listTxtRecords(&api, context.allocator, zone_id, fqdn);
    var removed = false;
    for (records) |record| {
        if (!std.mem.eql(u8, txt.normalizeTxtContent(record.content), request.value)) continue;
        const path = try std.fmt.allocPrint(
            context.allocator,
            "/zones/{s}/dns_records/{s}",
            .{ zone_id, record.id },
        );
        const response = try api.send(.DELETE, path, "", context.allocator);
        try api.checkHttp(response.status, "delete TXT record");
        const status = try parseJson(ApiStatus, context.allocator, response.body);
        try api.checkSuccess(status.success, status.errors, "delete TXT record");
        removed = true;
        if (context.logger) |log| {
            log.info("Cloudflare: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "cloudflare",
    .cap = .{
        .mode = .record,
        .supports_ttl = true,
        .ttl_min = 60,
        .ttl_max = 86400,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "cloudflare TXT capabilities and TTL clamp" {
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expectEqual(@as(u32, 60), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 60), effectiveTxtTtl(10));
    try std.testing.expectEqual(@as(u32, 86400), effectiveTxtTtl(100000));
}

test "lowercase domain helper" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings(
        "example.com",
        try common.lowerAscii(arena.allocator(), "Example.COM"),
    );
    _ = updateFamily;
}

test "cloudflare local type check separates same-host A and AAAA records" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const payload =
        \\{"success":true,"errors":[],"result":[
        \\  {"id":"a-record","type":"A","name":"dual.example.com","content":"203.0.113.10","ttl":60},
        \\  {"id":"aaaa-record","type":"AAAA","name":"dual.example.com","content":"2001:db8::10","ttl":60},
        \\  {"id":"txt-record","type":"TXT","name":"dual.example.com","content":"unrelated","ttl":60}
        \\]}
    ;
    const list = try parseJson(RecordList, alloc, payload);

    var matched_a = false;
    var matched_aaaa = false;
    for (list.result) |record| {
        if (recordTypeMatches(record, "A")) {
            try std.testing.expectEqualStrings("a-record", record.id);
            matched_a = true;
        } else if (recordTypeMatches(record, "AAAA")) {
            try std.testing.expectEqualStrings("aaaa-record", record.id);
            matched_aaaa = true;
        }
    }
    try std.testing.expect(matched_a);
    try std.testing.expect(matched_aaaa);
    try std.testing.expect(recordTypeMatches(list.result[0], "a"));
    try std.testing.expect(!recordTypeMatches(list.result[0], "AAAA"));
    try std.testing.expect(!recordTypeMatches(list.result[1], "A"));
    try std.testing.expect(!recordTypeMatches(list.result[2], "A"));

    try std.testing.expectError(
        error.MissingField,
        parseJson(RecordList, alloc, "{\"success\":true,\"result\":[{\"id\":\"missing-type\"}]}"),
    );
}
