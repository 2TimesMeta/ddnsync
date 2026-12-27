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

const default_base = "https://api.now.cn";
const default_ttl: u32 = 600;
const max_ttl: u32 = 2147483647;

const Record = struct {
    id: []const u8,
    host: []const u8,
    record_type: []const u8,
    value: []const u8,
    ttl: u32,
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    io: std.Io,
    base: []const u8,
    instance_id: []const u8,
    secret: []const u8,
    logger: ?*Logger,

    fn init(
        entry: *const config.DnsEntry,
        client: *std.http.Client,
        alloc: Allocator,
        io: std.Io,
        logger: ?*Logger,
    ) !Api {
        const creds: *const std.json.ObjectMap = switch (entry.credentials) {
            .object => |*obj| obj,
            else => return error.InvalidCredentials,
        };
        const instance_id = provider_meta.credentialString(creds, "access_instance_id") orelse
            return error.ShidaiCredentialsRequired;
        const secret = provider_meta.credentialString(creds, "access_key_secret") orelse
            return error.ShidaiCredentialsRequired;
        const base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse default_base,
            "/",
        );
        return .{
            .alloc = alloc,
            .client = client,
            .io = io,
            .base = base,
            .instance_id = instance_id,
            .secret = secret,
            .logger = logger,
        };
    }

    fn signedUrl(
        self: *Api,
        alloc: Allocator,
        operation: []const u8,
        operation_params: []const common.Param,
        now: i64,
    ) ![]u8 {
        var params: std.ArrayList(common.Param) = .empty;
        try params.appendSlice(alloc, &.{
            .{ .key = "AccessInstanceID", .value = self.instance_id },
            .{ .key = "IDDomain", .value = self.instance_id },
            .{ .key = "SignatureMethod", .value = "HMAC-SHA1" },
        });
        var nonce_bytes: [16]u8 = undefined;
        std.Io.random(self.io, &nonce_bytes);
        const nonce_hex = std.fmt.bytesToHex(nonce_bytes, .lower);
        try params.append(alloc, .{
            .key = "SignatureNonce",
            .value = try alloc.dupe(u8, &nonce_hex),
        });
        var time_buf: [32]u8 = undefined;
        const timestamp = util.formatUtc(now, &time_buf);
        try params.append(alloc, .{
            .key = "Timestamp",
            .value = try alloc.dupe(u8, timestamp),
        });
        try params.appendSlice(alloc, operation_params);

        const canonical = try common.canonicalQuery(alloc, params.items);
        const string_to_sign_leaf = try common.percentEncode(alloc, canonical, false);
        const string_to_sign = try std.fmt.allocPrint(
            alloc,
            "GET&%2F&{s}",
            .{string_to_sign_leaf},
        );
        const key = try std.fmt.allocPrint(alloc, "{s}&", .{self.secret});
        const mac = try common.hmacSha1(alloc, key, string_to_sign);
        const signature = try common.base64Encode(alloc, mac);
        try params.append(alloc, .{ .key = "Signature", .value = signature });
        const final_query = try common.canonicalQuery(alloc, params.items);
        return std.fmt.allocPrint(
            alloc,
            "{s}/api/Dns/{s}?{s}",
            .{ self.base, operation, final_query },
        );
    }

    fn call(
        self: *Api,
        alloc: Allocator,
        operation: []const u8,
        operation_params: []const common.Param,
        now: i64,
        action: []const u8,
    ) !std.json.Value {
        const url = try self.signedUrl(alloc, operation, operation_params, now);
        const user_agent = try std.fmt.allocPrint(alloc, "ddnsync/{s}", .{version});
        const response = try http.request(
            self.client,
            alloc,
            .GET,
            url,
            &.{
                .{ .name = "Accept", .value = "application/json" },
                .{ .name = "User-Agent", .value = user_agent },
            },
            null,
        );
        if (response.status != 200) {
            if (self.logger) |log| {
                log.err("Shidai HTTP {d} while {s}: {s}", .{
                    response.status, action, trimForLog(response.body),
                });
            }
            return error.ShidaiHttpError;
        }
        if (response.body.len == 0) {
            if (self.logger) |log| {
                log.err("Shidai returned an empty response while {s}", .{action});
            }
            return error.ShidaiUnexpectedResponse;
        }
        const root = std.json.parseFromSliceLeaky(std.json.Value, alloc, response.body, .{
            .allocate = .alloc_always,
        }) catch {
            if (self.logger) |log| {
                log.err("Shidai returned invalid JSON while {s}: {s}", .{
                    action, trimForLog(response.body),
                });
            }
            return error.ShidaiUnexpectedResponse;
        };
        try self.checkTopError(&root, action);
        return root;
    }

    fn checkTopError(self: *Api, root: *const std.json.Value, action: []const u8) !void {
        switch (root.*) {
            .object => |obj| {
                if (getField(&obj, "error")) |value| {
                    if (!isNoError(value)) {
                        self.logError(action, &obj);
                        return error.ShidaiApiError;
                    }
                }
                if (getField(&obj, "success")) |value| {
                    switch (value) {
                        .bool => |ok| if (!ok) {
                            self.logError(action, &obj);
                            return error.ShidaiApiError;
                        },
                        else => {},
                    }
                }
                if (getField(&obj, "status")) |value| {
                    switch (value) {
                        .string => |text| if (std.ascii.eqlIgnoreCase(text, "error")) {
                            self.logError(action, &obj);
                            return error.ShidaiApiError;
                        },
                        else => {},
                    }
                }
            },
            else => {},
        }
    }

    fn logError(self: *Api, action: []const u8, obj: *const std.json.ObjectMap) void {
        if (self.logger) |log| {
            const message = if (getField(obj, "message")) |value|
                (valueToString(self.alloc, value) catch null)
            else
                null;
            const error_value = if (getField(obj, "error")) |value|
                (valueToString(self.alloc, value) catch null)
            else
                null;
            log.err("Shidai API error while {s}: {s} {s}", .{
                action,
                error_value orelse "",
                message orelse "",
            });
        }
    }

    fn describeRecords(
        self: *Api,
        alloc: Allocator,
        zone: []const u8,
        now: i64,
    ) ![]const Record {
        const params = [_]common.Param{
            .{ .key = "Domain", .value = zone },
        };
        const root = try self.call(alloc, "DescribeRecordIndex", &params, now, "query DNS records");
        switch (root) {
            .object => |obj| {
                const data = getField(&obj, "Data") orelse return error.ShidaiUnexpectedResponse;
                switch (data) {
                    .null => return &.{},
                    .array => |array| {
                        var records: std.ArrayList(Record) = .empty;
                        for (array.items) |item| {
                            switch (item) {
                                .object => |record_obj| {
                                    const id_value = getField(&record_obj, "id") orelse
                                        return error.ShidaiUnexpectedResponse;
                                    const id = (try valueToString(alloc, id_value)) orelse
                                        return error.ShidaiUnexpectedResponse;
                                    const host_value = getField(&record_obj, "host") orelse
                                        return error.ShidaiUnexpectedResponse;
                                    const host = (try valueToString(alloc, host_value)) orelse
                                        return error.ShidaiUnexpectedResponse;
                                    const type_value = getField(&record_obj, "type") orelse
                                        return error.ShidaiUnexpectedResponse;
                                    const record_type = (try valueToString(alloc, type_value)) orelse
                                        return error.ShidaiUnexpectedResponse;
                                    const value = getField(&record_obj, "value") orelse
                                        return error.ShidaiUnexpectedResponse;
                                    const record_value = (try valueToString(alloc, value)) orelse
                                        return error.ShidaiUnexpectedResponse;
                                    const ttl = if (getField(&record_obj, "ttl")) |ttl_value|
                                        valueToU32(ttl_value) orelse 0
                                    else
                                        0;
                                    try records.append(alloc, .{
                                        .id = id,
                                        .host = host,
                                        .record_type = record_type,
                                        .value = record_value,
                                        .ttl = ttl,
                                    });
                                },
                                else => return error.ShidaiUnexpectedResponse,
                            }
                        }
                        return records.toOwnedSlice(alloc);
                    },
                    else => return error.ShidaiUnexpectedResponse,
                }
            },
            else => return error.ShidaiUnexpectedResponse,
        }
    }

    fn addRecord(
        self: *Api,
        alloc: Allocator,
        zone: []const u8,
        host: []const u8,
        record_type: []const u8,
        ip: []const u8,
        ttl: u32,
        now: i64,
    ) !void {
        const ttl_text = try std.fmt.allocPrint(alloc, "{d}", .{ttl});
        const params = [_]common.Param{
            .{ .key = "Domain", .value = zone },
            .{ .key = "Host", .value = host },
            .{ .key = "Type", .value = record_type },
            .{ .key = "Value", .value = ip },
            .{ .key = "Ttl", .value = ttl_text },
        };
        _ = try self.call(alloc, "AddDomainRecord", &params, now, "create DNS record");
    }

    fn updateRecord(
        self: *Api,
        alloc: Allocator,
        zone: []const u8,
        id: []const u8,
        host: []const u8,
        record_type: []const u8,
        ip: []const u8,
        ttl: u32,
        now: i64,
    ) !void {
        const ttl_text = try std.fmt.allocPrint(alloc, "{d}", .{ttl});
        const params = [_]common.Param{
            .{ .key = "Domain", .value = zone },
            .{ .key = "Id", .value = id },
            .{ .key = "Host", .value = host },
            .{ .key = "Type", .value = record_type },
            .{ .key = "Value", .value = ip },
            .{ .key = "Ttl", .value = ttl_text },
        };
        _ = try self.call(alloc, "UpdateDomainRecord", &params, now, "update DNS record");
    }

    fn addTxtRecord(
        self: *Api,
        alloc: Allocator,
        zone: []const u8,
        host: []const u8,
        value: []const u8,
        ttl: u32,
        now: i64,
    ) !void {
        const ttl_text = try std.fmt.allocPrint(alloc, "{d}", .{ttl});
        const params = txtAddParams(zone, host, value, ttl_text);
        _ = try self.call(alloc, "AddDomainRecord", &params, now, "create TXT record");
    }

    fn deleteRecord(
        self: *Api,
        alloc: Allocator,
        zone: []const u8,
        id: []const u8,
        now: i64,
    ) !void {
        const params = deleteRecordParams(zone, id);
        _ = try self.call(alloc, "DeleteDomainRecord", &params, now, "delete DNS record");
    }
};

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn getField(obj: *const std.json.ObjectMap, name: []const u8) ?std.json.Value {
    var iterator = obj.iterator();
    while (iterator.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, name)) return entry.value_ptr.*;
    }
    return null;
}

fn valueToString(alloc: Allocator, value: std.json.Value) !?[]const u8 {
    return switch (value) {
        .string => |text| text,
        .integer => |number| try std.fmt.allocPrint(alloc, "{d}", .{number}),
        .number_string => |text| text,
        else => null,
    };
}

fn valueToU32(value: std.json.Value) ?u32 {
    return switch (value) {
        .integer => |number| if (number >= 0 and number <= max_ttl) @intCast(number) else null,
        .number_string => |text| std.fmt.parseInt(u32, text, 10) catch null,
        .string => |text| std.fmt.parseInt(u32, text, 10) catch null,
        else => null,
    };
}

fn isNoError(value: std.json.Value) bool {
    return switch (value) {
        .null => true,
        .string => |text| text.len == 0,
        .integer => |number| number == 0,
        .bool => |flag| !flag,
        else => false,
    };
}

fn ipEqual(expected: []const u8, actual: []const u8) bool {
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        return std.ascii.eqlIgnoreCase(expected, actual);
    }
    return std.mem.eql(u8, expected, actual);
}

fn hostMatches(record_host: []const u8, desired_host: []const u8) bool {
    const left = if (record_host.len == 0) "@" else record_host;
    return std.ascii.eqlIgnoreCase(left, desired_host);
}

fn trimForLog(body: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, body, " \t\r\n");
    if (trimmed.len <= 200) return trimmed;
    return trimmed[0..200];
}

fn signCanonical(alloc: Allocator, secret: []const u8, canonical: []const u8) ![]u8 {
    const leaf = try common.percentEncode(alloc, canonical, false);
    const string_to_sign = try std.fmt.allocPrint(alloc, "GET&%2F&{s}", .{leaf});
    const key = try std.fmt.allocPrint(alloc, "{s}&", .{secret});
    const mac = try common.hmacSha1(alloc, key, string_to_sign);
    return common.base64Encode(alloc, mac);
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
    if (family.domains.len == 0) return .{ .kind = .unchanged };
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone") orelse
        return error.ShidaiZoneRequired;
    const zone = try common.normalizeName(alloc, configured_zone);
    const record_id_override = provider_meta.credentialString(creds, "record_id");
    var api = try Api.init(entry, client, alloc, io, logger);
    const records = try api.describeRecords(alloc, zone, now);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        if (!common.zoneMatches(domain, zone)) {
            outcome.failed += 1;
            outcome.message = @errorName(error.ShidaiZoneMismatch);
            if (logger) |log| {
                log.err("Shidai: {s} is not under configured zone {s}", .{ domain, zone });
            }
            continue;
        }
        const host = try common.relativeHost(alloc, domain, zone);
        var matching: std.ArrayList(Record) = .empty;
        for (records) |record| {
            if (!std.ascii.eqlIgnoreCase(record.record_type, record_type)) continue;
            if (!hostMatches(record.host, host)) continue;
            try matching.append(alloc, record);
        }

        var target: ?Record = null;
        if (record_id_override) |id| {
            var found: ?Record = null;
            for (matching.items) |record| {
                if (std.mem.eql(u8, record.id, id)) {
                    found = record;
                    break;
                }
            }
            if (found) |record| {
                target = record;
            } else {
                outcome.failed += 1;
                outcome.message = @errorName(error.ShidaiRecordIdNotFound);
                if (logger) |log| {
                    log.err("Shidai: record_id {s} not found for {s} {s}", .{
                        id, record_type, domain,
                    });
                }
                continue;
            }
        } else if (matching.items.len == 0) {
            const ttl = if (entry.ttl > 0) entry.ttl else default_ttl;
            api.addRecord(alloc, zone, host, record_type, ip, ttl, now) catch |err| {
                outcome.failed += 1;
                outcome.message = @errorName(err);
                if (logger) |log| {
                    log.err("Shidai: failed to create {s} {s}: {s}", .{
                        record_type, domain, @errorName(err),
                    });
                }
                continue;
            };
            outcome.changed += 1;
            if (logger) |log| {
                log.info("Shidai: created {s} {s} -> {s}", .{ record_type, domain, ip });
            }
            continue;
        } else if (matching.items.len == 1) {
            target = matching.items[0];
        } else {
            outcome.failed += 1;
            outcome.message = @errorName(error.ShidaiMultipleRecords);
            if (logger) |log| {
                log.err("Shidai: multiple {s} records for {s}; set record_id to choose one", .{
                    record_type, domain,
                });
            }
            continue;
        }

        const record = target.?;
        const ttl = if (entry.ttl > 0)
            entry.ttl
        else if (record.ttl > 0)
            record.ttl
        else
            default_ttl;
        if (ipEqual(record.value, ip) and record.ttl == ttl) {
            outcome.unchanged += 1;
            continue;
        }
        api.updateRecord(alloc, zone, record.id, host, record_type, ip, ttl, now) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Shidai: failed to update {s} {s}: {s}", .{
                    record_type, domain, @errorName(err),
                });
            }
            continue;
        };
        outcome.changed += 1;
        if (logger) |log| {
            log.info("Shidai: updated {s} {s} -> {s}", .{ record_type, domain, ip });
        }
    }

    common.finalize(&outcome);
    return outcome;
}

fn effectiveTxtTtl(ttl: u32) u32 {
    if (ttl == 0) return default_ttl;
    return @min(ttl, max_ttl);
}

fn txtAddParams(
    zone: []const u8,
    host: []const u8,
    value: []const u8,
    ttl_text: []const u8,
) [5]common.Param {
    return .{
        .{ .key = "Domain", .value = zone },
        .{ .key = "Host", .value = host },
        .{ .key = "Type", .value = "TXT" },
        .{ .key = "Value", .value = value },
        .{ .key = "Ttl", .value = ttl_text },
    };
}

fn deleteRecordParams(zone: []const u8, id: []const u8) [2]common.Param {
    return .{
        .{ .key = "Domain", .value = zone },
        .{ .key = "Id", .value = id },
    };
}

fn txtRecordMatches(record: Record, host: []const u8, value: []const u8) bool {
    if (!std.ascii.eqlIgnoreCase(record.record_type, "TXT")) return false;
    if (!hostMatches(record.host, host)) return false;
    return std.mem.eql(u8, txt.normalizeTxtContent(record.value), value);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone") orelse
        return error.ShidaiZoneRequired;
    const zone = try common.normalizeName(alloc, configured_zone);
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    if (!common.zoneMatches(fqdn, zone)) return error.ShidaiZoneMismatch;
    const host = try common.relativeHost(alloc, fqdn, zone);

    var api = try Api.init(context.entry, context.client, alloc, context.io, context.logger);
    const records = try api.describeRecords(alloc, zone, context.now);
    for (records) |record| {
        if (txtRecordMatches(record, host, request.value)) return .unchanged;
    }

    try api.addTxtRecord(
        alloc,
        zone,
        host,
        request.value,
        effectiveTxtTtl(request.ttl_seconds),
        context.now,
    );
    if (context.logger) |log| {
        log.info("Shidai: created TXT {s}", .{fqdn});
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone") orelse
        return error.ShidaiZoneRequired;
    const zone = try common.normalizeName(alloc, configured_zone);
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    if (!common.zoneMatches(fqdn, zone)) return error.ShidaiZoneMismatch;
    const host = try common.relativeHost(alloc, fqdn, zone);

    var api = try Api.init(context.entry, context.client, alloc, context.io, context.logger);
    const records = try api.describeRecords(alloc, zone, context.now);
    var removed = false;
    for (records) |record| {
        if (!txtRecordMatches(record, host, request.value)) continue;
        try api.deleteRecord(alloc, zone, record.id, context.now);
        removed = true;
        if (context.logger) |log| {
            log.info("Shidai: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "shidai",
    .cap = .{
        .mode = .record,
        .supports_ttl = true,
        .ttl_min = 1,
        .ttl_max = max_ttl,
        .requires_zone = true,
        .needs_api_credentials = true,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "Shidai signature matches the v2 HMAC-SHA1 vector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const params = [_]common.Param{
        .{ .key = "AccessInstanceID", .value = "123456789" },
        .{ .key = "Domain", .value = "example.com" },
        .{ .key = "Host", .value = "@" },
        .{ .key = "Id", .value = "9919432" },
        .{ .key = "SignatureMethod", .value = "HMAC-SHA1" },
        .{ .key = "SignatureNonce", .value = "abc12345" },
        .{ .key = "Timestamp", .value = "2026-01-01T00:00:00Z" },
        .{ .key = "Ttl", .value = "600" },
        .{ .key = "Type", .value = "AAAA" },
        .{ .key = "Value", .value = "2001:db8::1" },
    };
    const canonical = try common.canonicalQuery(alloc, &params);
    try std.testing.expectEqualStrings(
        "AccessInstanceID=123456789&Domain=example.com&Host=%40&Id=9919432&SignatureMethod=HMAC-SHA1&SignatureNonce=abc12345&Timestamp=2026-01-01T00%3A00%3A00Z&Ttl=600&Type=AAAA&Value=2001%3Adb8%3A%3A1",
        canonical,
    );
    try std.testing.expectEqualStrings(
        "d/Xm4Q4hP8fTBJVW81iXwIOwxTo=",
        try signCanonical(alloc, "demo-secret", canonical),
    );
}

test "Shidai record parsing accepts mixed-case IDs and TTLs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const value = try parseJson(std.json.Value, alloc,
        \\{"Data":[{"Id":"9919432","Host":"www","Type":"AAAA","Value":"2001:db8::1","Ttl":"600"}]}
    );
    const obj = value.object;
    const data = getField(&obj, "data").?;
    const record_obj = data.array.items[0].object;
    try std.testing.expectEqualStrings("9919432", (try valueToString(alloc, getField(&record_obj, "id").?)).?);
    try std.testing.expectEqualStrings("600", (try valueToString(alloc, getField(&record_obj, "ttl").?)).?);
    try std.testing.expectEqual(@as(u32, 600), valueToU32(getField(&record_obj, "ttl").?).?);
    try std.testing.expect(hostMatches("@", "@"));
    try std.testing.expect(hostMatches("", "@"));
    _ = parseJson;
}

test "Shidai TXT capabilities, TTL clamp and request parameters" {
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expect(txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);
    try std.testing.expectEqual(@as(u32, 1), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(max_ttl, txt_ops.cap.ttl_max);
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 120), effectiveTxtTtl(120));
    try std.testing.expectEqual(max_ttl, effectiveTxtTtl(max_ttl + 1));

    const add = txtAddParams("example.com", "_acme-challenge", "token", "600");
    try std.testing.expectEqualStrings("Domain", add[0].key);
    try std.testing.expectEqualStrings("example.com", add[0].value);
    try std.testing.expectEqualStrings("Host", add[1].key);
    try std.testing.expectEqualStrings("_acme-challenge", add[1].value);
    try std.testing.expectEqualStrings("Type", add[2].key);
    try std.testing.expectEqualStrings("TXT", add[2].value);
    try std.testing.expectEqualStrings("Value", add[3].key);
    try std.testing.expectEqualStrings("token", add[3].value);
    try std.testing.expectEqualStrings("Ttl", add[4].key);
    try std.testing.expectEqualStrings("600", add[4].value);

    const del = deleteRecordParams("example.com", "19370");
    try std.testing.expectEqualStrings("Domain", del[0].key);
    try std.testing.expectEqualStrings("example.com", del[0].value);
    try std.testing.expectEqualStrings("Id", del[1].key);
    try std.testing.expectEqualStrings("19370", del[1].value);
}

test "Shidai TXT matching ignores quotes and preserves other records" {
    const records = [_]Record{
        .{
            .id = "1",
            .host = "_acme-challenge",
            .record_type = "TXT",
            .value = "other-token",
            .ttl = 600,
        },
        .{
            .id = "2",
            .host = "_ACME-challenge",
            .record_type = "txt",
            .value = "\"token\"",
            .ttl = 600,
        },
        .{
            .id = "3",
            .host = "www",
            .record_type = "TXT",
            .value = "token",
            .ttl = 600,
        },
        .{
            .id = "4",
            .host = "",
            .record_type = "TXT",
            .value = "token",
            .ttl = 600,
        },
        .{
            .id = "5",
            .host = "_acme-challenge",
            .record_type = "A",
            .value = "token",
            .ttl = 600,
        },
    };
    try std.testing.expect(!txtRecordMatches(records[0], "_acme-challenge", "token"));
    try std.testing.expect(txtRecordMatches(records[1], "_acme-challenge", "token"));
    try std.testing.expect(!txtRecordMatches(records[2], "_acme-challenge", "token"));
    try std.testing.expect(txtRecordMatches(records[3], "@", "token"));
    try std.testing.expect(!txtRecordMatches(records[4], "_acme-challenge", "token"));
}
