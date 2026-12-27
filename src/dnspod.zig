const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const txt = @import("dns_txt.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://dnsapi.cn";
const content_type = "application/x-www-form-urlencoded";
const default_line_id = "0";
const page_size = 100;
const zone_page_size = 3000;
const txt_default_ttl: u32 = 600;
const txt_ttl_min: u32 = 1;
const txt_ttl_max: u32 = 604800;

const Field = struct {
    key: []const u8,
    value: []const u8,
};

const Existing = struct {
    id: []const u8,
    value: []const u8,
    ttl: u32,
    status: []const u8,
    line_id: []const u8,
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    login_token: []const u8,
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
        const token_id = provider_meta.credentialString(creds, "token_id") orelse
            return error.DNSPodCredentialsRequired;
        const token = provider_meta.credentialString(creds, "token") orelse
            return error.DNSPodCredentialsRequired;
        const base = std.mem.trimEnd(u8, provider_meta.credentialString(creds, "api_base") orelse default_base, "/");
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .login_token = try std.fmt.allocPrint(alloc, "{s},{s}", .{ token_id, token }),
            .logger = logger,
        };
    }

    fn send(self: *Api, action: []const u8, fields: []const Field) !http.Response {
        var body: std.ArrayList(u8) = .empty;
        var first = true;
        try appendFormField(&body, self.alloc, "login_token", self.login_token, &first);
        try appendFormField(&body, self.alloc, "format", "json", &first);
        try appendFormField(&body, self.alloc, "lang", "cn", &first);
        try appendFormField(&body, self.alloc, "error_on_empty", "no", &first);
        for (fields) |field| {
            try appendFormField(&body, self.alloc, field.key, field.value, &first);
        }

        const user_agent = try std.fmt.allocPrint(
            self.alloc,
            "DDNSync/{s} (https://github.com/2TimesMeta/ddnsync)",
            .{version},
        );
        const headers = [_]std.http.Header{
            .{ .name = "Accept", .value = "application/json" },
            .{ .name = "Content-Type", .value = content_type },
            .{ .name = "User-Agent", .value = user_agent },
        };
        const url = try std.fmt.allocPrint(self.alloc, "{s}/{s}", .{ self.base, action });
        return http.request(
            self.client,
            self.alloc,
            .POST,
            url,
            &headers,
            body.items,
        );
    }
};

fn appendFormField(
    body: *std.ArrayList(u8),
    alloc: Allocator,
    key: []const u8,
    value: []const u8,
    first: *bool,
) !void {
    if (!first.*) try body.append(alloc, '&');
    first.* = false;
    const encoded_key = try common.percentEncode(alloc, key, false);
    const encoded_value = try common.percentEncode(alloc, value, false);
    try body.appendSlice(alloc, encoded_key);
    try body.append(alloc, '=');
    try body.appendSlice(alloc, encoded_value);
}

fn parseJson(alloc: Allocator, body: []const u8) !std.json.Value {
    return std.json.parseFromSliceLeaky(std.json.Value, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn getObject(obj: *const std.json.ObjectMap, key: []const u8) ?std.json.ObjectMap {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .object => |map| map,
        else => null,
    };
}

fn getArray(obj: *const std.json.ObjectMap, key: []const u8) ?[]const std.json.Value {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .array => |arr| arr.items,
        else => null,
    };
}

fn getString(obj: *const std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .string => |s| s,
        else => null,
    };
}

fn scalarText(alloc: Allocator, value: std.json.Value) !?[]const u8 {
    return switch (value) {
        .string => |s| s,
        .integer => |i| try std.fmt.allocPrint(alloc, "{d}", .{i}),
        .number_string => |s| s,
        .bool => |b| if (b) "true" else "false",
        else => null,
    };
}

fn getScalar(alloc: Allocator, obj: *const std.json.ObjectMap, key: []const u8) !?[]const u8 {
    const value = obj.get(key) orelse return null;
    return scalarText(alloc, value);
}

fn getUint(alloc: Allocator, obj: *const std.json.ObjectMap, key: []const u8) !?u64 {
    const text = (try getScalar(alloc, obj, key)) orelse return null;
    return std.fmt.parseInt(u64, text, 10) catch null;
}

fn checkStatus(
    alloc: Allocator,
    root: *const std.json.ObjectMap,
    action: []const u8,
    logger: ?*Logger,
    allow_no_data: bool,
) !bool {
    const status_map = getObject(root, "status") orelse return error.DNSPodBadResponse;
    const code = (try getScalar(alloc, &status_map, "code")) orelse return error.DNSPodBadResponse;
    if (std.mem.eql(u8, code, "1")) return true;
    if (allow_no_data and (std.mem.eql(u8, code, "9") or std.mem.eql(u8, code, "10"))) {
        return false;
    }
    const message = (try getScalar(alloc, &status_map, "message")) orelse "unknown error";
    if (logger) |log| {
        log.err("DNSPod API error while {s}: {s} {s}", .{ action, code, message });
    }
    return error.DNSPodApiError;
}

fn loadZones(api: *Api, alloc: Allocator) ![][]const u8 {
    var zones: std.ArrayList([]const u8) = .empty;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (pages < 100) : (pages += 1) {
        const offset_text = try std.fmt.allocPrint(alloc, "{d}", .{offset});
        const length_text = try std.fmt.allocPrint(alloc, "{d}", .{zone_page_size});
        const fields = [_]Field{
            .{ .key = "type", .value = "all" },
            .{ .key = "offset", .value = offset_text },
            .{ .key = "length", .value = length_text },
        };
        const response = try api.send("Domain.List", &fields);
        if (response.status < 200 or response.status >= 300) {
            if (api.logger) |log| {
                log.err("DNSPod HTTP {d} while Domain.List", .{response.status});
            }
            return error.DNSPodHttpError;
        }
        const parsed = try parseJson(alloc, response.body);
        const root = switch (parsed) {
            .object => |map| map,
            else => return error.DNSPodBadResponse,
        };
        if (!try checkStatus(alloc, &root, "Domain.List", api.logger, true)) break;
        const domains = getArray(&root, "domains") orelse break;
        for (domains) |domain_value| {
            const domain = switch (domain_value) {
                .object => |map| map,
                else => continue,
            };
            const punycode = getString(&domain, "punycode") orelse "";
            const name = if (punycode.len > 0) punycode else (getString(&domain, "name") orelse "");
            if (name.len == 0) continue;
            try zones.append(alloc, try common.normalizeName(alloc, name));
        }

        var total: ?u64 = null;
        if (getObject(&root, "info")) |info| {
            total = try getUint(alloc, &info, "domain_total");
        }
        const count = domains.len;
        offset += count;
        if (count == 0) break;
        if (total) |t| {
            if (offset >= t) break;
        }
        if (count < zone_page_size) break;
    }
    return zones.toOwnedSlice(alloc);
}

fn pickZone(
    alloc: Allocator,
    domain: []const u8,
    configured_zone: ?[]const u8,
    zones: []const []const u8,
) ![]const u8 {
    if (configured_zone) |zone| {
        const normalized = try common.normalizeName(alloc, zone);
        if (!common.zoneMatches(domain, normalized)) return error.DNSPodZoneMismatch;
        return normalized;
    }
    var best: ?[]const u8 = null;
    for (zones) |zone| {
        if (common.zoneMatches(domain, zone) and (best == null or zone.len > best.?.len)) {
            best = zone;
        }
    }
    if (best) |zone| return zone;
    if (zones.len > 0) return error.DNSPodZoneNotFound;
    return error.DNSPodZoneNotFound;
}

fn ipEqual(expected: []const u8, actual: []const u8) bool {
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        return std.ascii.eqlIgnoreCase(expected, actual);
    }
    return std.mem.eql(u8, expected, actual);
}

fn listDefaultRecords(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
) !std.ArrayList(Existing) {
    var matches: std.ArrayList(Existing) = .empty;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (pages < 1000) : (pages += 1) {
        const offset_text = try std.fmt.allocPrint(alloc, "{d}", .{offset});
        const length_text = try std.fmt.allocPrint(alloc, "{d}", .{page_size});
        const fields = [_]Field{
            .{ .key = "domain", .value = zone },
            .{ .key = "sub_domain", .value = host },
            .{ .key = "record_type", .value = record_type },
            .{ .key = "record_line_id", .value = default_line_id },
            .{ .key = "offset", .value = offset_text },
            .{ .key = "length", .value = length_text },
        };
        const response = try api.send("Record.List", &fields);
        if (response.status < 200 or response.status >= 300) {
            if (api.logger) |log| {
                log.err("DNSPod HTTP {d} while Record.List", .{response.status});
            }
            return error.DNSPodHttpError;
        }
        const parsed = try parseJson(alloc, response.body);
        const root = switch (parsed) {
            .object => |map| map,
            else => return error.DNSPodBadResponse,
        };
        if (!try checkStatus(alloc, &root, "Record.List", api.logger, true)) break;
        const records = getArray(&root, "records") orelse break;
        for (records) |record_value| {
            const record = switch (record_value) {
                .object => |map| map,
                else => continue,
            };
            const name = getString(&record, "name") orelse "";
            const type_text = getString(&record, "type") orelse "";
            if (!std.ascii.eqlIgnoreCase(name, host)) continue;
            if (!std.ascii.eqlIgnoreCase(type_text, record_type)) continue;

            const line_id = (try getScalar(alloc, &record, "line_id")) orelse "";
            if (line_id.len > 0 and !std.mem.eql(u8, line_id, default_line_id)) continue;
            if (line_id.len == 0) {
                const line_name = getString(&record, "line") orelse "";
                if (!std.mem.eql(u8, line_name, "默认")) continue;
            }

            const id = (try getScalar(alloc, &record, "id")) orelse "";
            if (id.len == 0) return error.DNSPodBadResponse;
            const value = getString(&record, "value") orelse "";
            var status_text = getString(&record, "status") orelse "";
            if (status_text.len == 0) {
                const enabled = try getUint(alloc, &record, "enabled");
                status_text = if (enabled == null or enabled.? != 0) "enable" else "disable";
            }
            try matches.append(alloc, .{
                .id = id,
                .value = value,
                .ttl = @intCast((try getUint(alloc, &record, "ttl")) orelse 0),
                .status = status_text,
                .line_id = if (line_id.len > 0) line_id else default_line_id,
            });
        }

        var total: ?u64 = null;
        if (getObject(&root, "info")) |info| {
            total = try getUint(alloc, &info, "record_total");
        }
        const count = records.len;
        offset += count;
        if (count == 0) break;
        if (total) |t| {
            if (offset >= t) break;
        }
        if (count < page_size and total == null) break;
    }
    return matches;
}

fn modifyRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
    record: Existing,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !void {
    const target_ttl: u32 = if (ttl > 0) ttl else record.ttl;
    var fields: std.ArrayList(Field) = .empty;
    try fields.append(alloc, .{ .key = "domain", .value = zone });
    try fields.append(alloc, .{ .key = "record_id", .value = record.id });
    try fields.append(alloc, .{ .key = "sub_domain", .value = host });
    try fields.append(alloc, .{ .key = "record_type", .value = record_type });
    try fields.append(alloc, .{ .key = "record_line_id", .value = record.line_id });
    try fields.append(alloc, .{ .key = "value", .value = ip });
    if (record.status.len > 0) {
        try fields.append(alloc, .{ .key = "status", .value = record.status });
    }
    if (target_ttl > 0) {
        try fields.append(alloc, .{
            .key = "ttl",
            .value = try std.fmt.allocPrint(alloc, "{d}", .{target_ttl}),
        });
    }
    const response = try api.send("Record.Modify", fields.items);
    if (response.status < 200 or response.status >= 300) {
        if (api.logger) |log| {
            log.err("DNSPod HTTP {d} while Record.Modify", .{response.status});
        }
        return error.DNSPodHttpError;
    }
    const parsed = try parseJson(alloc, response.body);
    const root = switch (parsed) {
        .object => |map| map,
        else => return error.DNSPodBadResponse,
    };
    _ = try checkStatus(alloc, &root, "Record.Modify", logger, false);
    if (logger) |log| {
        log.info("DNSPod: updated {s} {s}.{s} -> {s}", .{ record_type, host, zone, ip });
    }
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
    var fields: std.ArrayList(Field) = .empty;
    try fields.append(alloc, .{ .key = "domain", .value = zone });
    try fields.append(alloc, .{ .key = "sub_domain", .value = host });
    try fields.append(alloc, .{ .key = "record_type", .value = record_type });
    try fields.append(alloc, .{ .key = "record_line_id", .value = default_line_id });
    try fields.append(alloc, .{ .key = "value", .value = ip });
    if (ttl > 0) {
        try fields.append(alloc, .{
            .key = "ttl",
            .value = try std.fmt.allocPrint(alloc, "{d}", .{ttl}),
        });
    }
    const response = try api.send("Record.Create", fields.items);
    if (response.status < 200 or response.status >= 300) {
        if (api.logger) |log| {
            log.err("DNSPod HTTP {d} while Record.Create", .{response.status});
        }
        return error.DNSPodHttpError;
    }
    const parsed = try parseJson(alloc, response.body);
    const root = switch (parsed) {
        .object => |map| map,
        else => return error.DNSPodBadResponse,
    };
    _ = try checkStatus(alloc, &root, "Record.Create", logger, false);
    if (logger) |log| {
        log.info("DNSPod: created {s} {s}.{s} -> {s}", .{ record_type, host, zone, ip });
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
    var matches = try listDefaultRecords(api, alloc, zone, host, record_type);
    if (matches.items.len == 0) {
        createRecord(api, alloc, zone, host, record_type, ip, ttl, logger) catch |err| {
            if (err == error.DNSPodApiError) {
                // A concurrent creator may have added the record. Refresh once
                // and update it instead of creating a duplicate.
                matches = try listDefaultRecords(api, alloc, zone, host, record_type);
                if (matches.items.len == 0) return err;
            } else {
                return err;
            }
        };
        if (matches.items.len == 0) return true;
    }

    var changed = false;
    for (matches.items) |record| {
        if (ipEqual(record.value, ip) and (ttl == 0 or record.ttl == ttl)) continue;
        try modifyRecord(api, alloc, zone, host, record_type, record, ip, ttl, logger);
        changed = true;
    }
    return changed;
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
    var zones: []const []const u8 = &.{};
    if (configured_zone == null) {
        zones = try loadZones(&api, alloc);
    }
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = pickZone(alloc, domain, configured_zone, zones) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("DNSPod: failed to find zone for {s}: {s}", .{ domain, @errorName(err) });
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
                log.err("DNSPod: failed to update {s} {s}: {s}", .{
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

fn txtRecordsContain(records: []const Existing, value: []const u8) bool {
    for (records) |record| {
        if (std.mem.eql(u8, txt.normalizeTxtContent(record.value), value)) return true;
    }
    return false;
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
    var zones: []const []const u8 = &.{};
    if (configured_zone == null) {
        zones = try loadZones(api, alloc);
    }
    return pickZone(alloc, fqdn, configured_zone, zones);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(
        context.entry,
        context.client,
        context.allocator,
        context.logger,
    );
    const fqdn = try common.normalizeName(context.allocator, request.fqdn);
    const zone = try findTxtZone(&api, context.allocator, context.entry, fqdn);
    const host = try common.relativeHost(context.allocator, fqdn, zone);
    const records = try listDefaultRecords(&api, context.allocator, zone, host, "TXT");
    if (txtRecordsContain(records.items, request.value)) return .unchanged;

    try createRecord(
        &api,
        context.allocator,
        zone,
        host,
        "TXT",
        request.value,
        effectiveTxtTtl(request.ttl_seconds),
        context.logger,
    );
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(
        context.entry,
        context.client,
        context.allocator,
        context.logger,
    );
    const fqdn = try common.normalizeName(context.allocator, request.fqdn);
    const zone = try findTxtZone(&api, context.allocator, context.entry, fqdn);
    const host = try common.relativeHost(context.allocator, fqdn, zone);
    const records = try listDefaultRecords(&api, context.allocator, zone, host, "TXT");
    var removed = false;
    for (records.items) |record| {
        if (!std.mem.eql(u8, txt.normalizeTxtContent(record.value), request.value)) continue;
        const fields = [_]Field{
            .{ .key = "domain", .value = zone },
            .{ .key = "record_id", .value = record.id },
        };
        const response = try api.send("Record.Remove", &fields);
        if (response.status < 200 or response.status >= 300) {
            if (context.logger) |log| {
                log.err("DNSPod HTTP {d} while Record.Remove", .{response.status});
            }
            return error.DNSPodHttpError;
        }
        const parsed = try parseJson(context.allocator, response.body);
        const root = switch (parsed) {
            .object => |map| map,
            else => return error.DNSPodBadResponse,
        };
        _ = try checkStatus(context.allocator, &root, "Record.Remove", context.logger, false);
        removed = true;
        if (context.logger) |log| {
            log.info("DNSPod: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "dnspod",
    .cap = .{
        .mode = .record,
        .supports_ttl = true,
        .ttl_min = txt_ttl_min,
        .ttl_max = txt_ttl_max,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "form encoding handles login token and line id" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var body: std.ArrayList(u8) = .empty;
    var first = true;
    try appendFormField(&body, alloc, "login_token", "12345,secret", &first);
    try appendFormField(&body, alloc, "record_line_id", "default", &first);
    try std.testing.expectEqualStrings(
        "login_token=12345%2Csecret&record_line_id=default",
        body.items,
    );

    try std.testing.expect(std.mem.eql(u8, "1", "1"));
    _ = Api;
    _ = Existing;
    _ = loadZones;
    _ = updateFamily;
}

test "dnspod TXT capabilities and TTL fallback" {
    try std.testing.expectEqualStrings("dnspod", txt_ops.provider);
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 1), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 604800), txt_ops.cap.ttl_max);
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(600));
    try std.testing.expectEqual(@as(u32, 1), effectiveTxtTtl(1));
    try std.testing.expectEqual(@as(u32, 604800), effectiveTxtTtl(1000000));
}

test "dnspod TXT matching ignores wrapping quotes and rejects other values" {
    const records = [_]Existing{
        .{
            .id = "1",
            .value = "\"token-a\"",
            .ttl = 600,
            .status = "enable",
            .line_id = default_line_id,
        },
        .{
            .id = "2",
            .value = "token-b",
            .ttl = 600,
            .status = "enable",
            .line_id = default_line_id,
        },
    };
    try std.testing.expect(txtRecordsContain(&records, "token-a"));
    try std.testing.expect(txtRecordsContain(&records, "token-b"));
    try std.testing.expect(!txtRecordsContain(&records, "token"));
    try std.testing.expect(!txtRecordsContain(&records, "token-c"));
}

test "dnspod Record.List parsing exposes TXT id, value, line and TTL" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const body =
        \\{"status":{"code":"1","message":"ok"},"records":[{"id":"11","name":"_acme-challenge","type":"TXT","value":"\"token-a\"","line":"默认","line_id":"0","ttl":"600","status":"enable"},{"id":"12","name":"_acme-challenge","type":"TXT","value":"token-b","line":"电信","line_id":"10=1","ttl":"600","status":"enable"}],"info":{"record_total":"2"}}
    ;
    const parsed = try parseJson(alloc, body);
    const root = switch (parsed) {
        .object => |map| map,
        else => return error.DNSPodBadResponse,
    };
    try std.testing.expect(try checkStatus(alloc, &root, "Record.List", null, true));
    const records = getArray(&root, "records") orelse return error.DNSPodBadResponse;
    const first = switch (records[0]) {
        .object => |map| map,
        else => return error.DNSPodBadResponse,
    };
    try std.testing.expectEqualStrings("11", (try getScalar(alloc, &first, "id")).?);
    try std.testing.expectEqualStrings("_acme-challenge", getString(&first, "name").?);
    try std.testing.expectEqualStrings("TXT", getString(&first, "type").?);
    try std.testing.expectEqualStrings("\"token-a\"", getString(&first, "value").?);
    try std.testing.expectEqualStrings("默认", getString(&first, "line").?);
    try std.testing.expectEqual(@as(?u64, 600), try getUint(alloc, &first, "ttl"));
    try std.testing.expectEqual(true, try checkStatus(alloc, &root, "Record.List", null, false));
}
