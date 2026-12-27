const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const txt = @import("dns_txt.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://www.namesilo.com/apibatch";
const default_ttl: u32 = 3600;
const domain_page_size: u64 = 100;

const Reply = struct {
    code: std.json.Value = .null,
    detail: std.json.Value = .null,
    domains: std.json.Value = .null,
    pager: std.json.Value = .null,
    resource_record: std.json.Value = .null,
    record_id: std.json.Value = .null,
};

const Envelope = struct {
    reply: Reply = .{},
};

const Record = struct {
    id: []const u8 = "",
    host: []const u8 = "",
    record_type: []const u8 = "",
    value: []const u8 = "",
    ttl: u32 = default_ttl,
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    api_key: []const u8,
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
            return error.NameSiloCredentialsRequired;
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
            .logger = logger,
        };
    }

    fn query(self: *Api, operation: []const u8, params: []const common.Param) !Reply {
        var all: std.ArrayList(common.Param) = .empty;
        try all.append(self.alloc, .{ .key = "version", .value = "1" });
        try all.append(self.alloc, .{ .key = "type", .value = "json" });
        try all.append(self.alloc, .{ .key = "key", .value = self.api_key });
        try all.appendSlice(self.alloc, params);
        const query_string = try common.formEncode(self.alloc, all.items);
        const url = try std.fmt.allocPrint(
            self.alloc,
            "{s}/{s}?{s}",
            .{ self.base, operation, query_string },
        );
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        const headers = [_]std.http.Header{
            .{ .name = "Accept", .value = "application/json" },
            .{ .name = "User-Agent", .value = user_agent },
        };
        const response = try http.request(
            self.client,
            self.alloc,
            .GET,
            url,
            &headers,
            null,
        );
        return parseEnvelope(self, response, operation);
    }
};

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn valueText(alloc: Allocator, value: std.json.Value) !?[]const u8 {
    return switch (value) {
        .string => |s| s,
        .integer => |i| try std.fmt.allocPrint(alloc, "{d}", .{i}),
        .number_string => |s| s,
        else => null,
    };
}

fn valueInt(alloc: Allocator, value: std.json.Value) !?i64 {
    const text = (try valueText(alloc, value)) orelse return null;
    return std.fmt.parseInt(i64, text, 10) catch null;
}

fn parseEnvelope(api: *Api, response: http.Response, action: []const u8) !Reply {
    const parsed = parseJson(Envelope, api.alloc, response.body) catch |err| {
        if (api.logger) |log| {
            log.err("NameSilo HTTP {d} while {s}", .{ response.status, action });
        }
        return err;
    };
    const code = (try valueInt(api.alloc, parsed.reply.code)) orelse 0;
    const detail = (try valueText(api.alloc, parsed.reply.detail)) orelse "";
    if (code != 300) {
        if (api.logger) |log| {
            if (code != 0 or detail.len > 0) {
                log.err("NameSilo error while {s}: {d} {s}", .{ action, code, detail });
            } else {
                log.err("NameSilo HTTP {d} while {s}", .{ response.status, action });
            }
        }
        return error.NameSiloApiError;
    }
    if (response.status < 200 or response.status >= 300) {
        if (api.logger) |log| {
            log.err("NameSilo HTTP {d} while {s}", .{ response.status, action });
        }
        return error.NameSiloHttpError;
    }
    return parsed.reply;
}

fn ipEqual(expected: []const u8, actual: []const u8) bool {
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        return std.ascii.eqlIgnoreCase(expected, actual);
    }
    return std.mem.eql(u8, expected, actual);
}

fn hostMatches(listed: []const u8, desired: []const u8) bool {
    const normalized = if (std.mem.eql(u8, listed, "@") or listed.len == 0) "" else listed;
    return std.ascii.eqlIgnoreCase(normalized, desired);
}

fn loadZones(api: *Api, alloc: Allocator) ![][]const u8 {
    var zones: std.ArrayList([]const u8) = .empty;
    var seen = std.StringHashMap(void).init(alloc);
    var page: u64 = 1;
    var pages: usize = 0;
    while (pages < 1000) : (pages += 1) {
        const page_text = try std.fmt.allocPrint(alloc, "{d}", .{page});
        const size_text = try std.fmt.allocPrint(alloc, "{d}", .{domain_page_size});
        const params = [_]common.Param{
            .{ .key = "page", .value = page_text },
            .{ .key = "pageSize", .value = size_text },
        };
        const reply = try api.query("listDomains", &params);

        var page_count: usize = 0;
        var new_count: usize = 0;
        switch (reply.domains) {
            .array => |domains| {
                page_count = domains.items.len;
                for (domains.items) |domain_value| {
                    const domain = switch (domain_value) {
                        .object => |obj| obj,
                        else => continue,
                    };
                    const name_value = domain.get("domain") orelse continue;
                    const name = (try valueText(alloc, name_value)) orelse continue;
                    if (name.len == 0) continue;
                    const normalized = try common.normalizeName(alloc, name);
                    const gop = try seen.getOrPut(normalized);
                    if (!gop.found_existing) {
                        try zones.append(alloc, normalized);
                        new_count += 1;
                    }
                }
            },
            .null => {},
            else => {},
        }
        if (page_count == 0 or new_count == 0) break;

        var total: ?i64 = null;
        switch (reply.pager) {
            .object => |pager| {
                total = try valueInt(alloc, pager.get("total") orelse .null);
            },
            else => {},
        }
        if (total) |count| {
            if (count > 0 and @as(i64, @intCast(zones.items.len)) >= count) break;
        } else if (page_count < domain_page_size) {
            break;
        }
        page += 1;
    }
    return zones.toOwnedSlice(alloc);
}

fn selectZone(
    alloc: Allocator,
    fqdn: []const u8,
    configured_zone: ?[]const u8,
    zones: []const []const u8,
) ![]const u8 {
    if (configured_zone) |zone_name| {
        const zone = try common.normalizeName(alloc, zone_name);
        if (!common.zoneMatches(fqdn, zone)) return error.NameSiloZoneMismatch;
        return zone;
    }
    var best: ?[]const u8 = null;
    for (zones) |zone| {
        if (common.zoneMatches(fqdn, zone) and (best == null or zone.len > best.?.len)) {
            best = zone;
        }
    }
    if (best) |zone| return zone;
    return error.NameSiloZoneNotFound;
}

fn collectRecords(
    alloc: Allocator,
    records: *std.ArrayList(Record),
    item: std.json.Value,
    desired_host: []const u8,
    record_type: []const u8,
) !void {
    const obj = switch (item) {
        .object => |map| map,
        else => return,
    };
    const host_text = (try valueText(alloc, obj.get("host") orelse .null)) orelse "";
    if (!hostMatches(host_text, desired_host)) return;
    const type_text = (try valueText(alloc, obj.get("type") orelse .null)) orelse "";
    if (!std.ascii.eqlIgnoreCase(type_text, record_type)) return;
    const record_id = (try valueText(alloc, obj.get("record_id") orelse .null)) orelse "";
    if (record_id.len == 0) return;
    const value = (try valueText(alloc, obj.get("value") orelse .null)) orelse "";
    const ttl_value = (try valueInt(alloc, obj.get("ttl") orelse .null)) orelse default_ttl;
    const ttl: u32 = if (ttl_value > 0) @intCast(ttl_value) else default_ttl;
    try records.append(alloc, .{
        .id = record_id,
        .host = desired_host,
        .record_type = record_type,
        .value = value,
        .ttl = ttl,
    });
}

fn listRecords(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    desired_host: []const u8,
    record_type: []const u8,
) !std.ArrayList(Record) {
    const params = [_]common.Param{
        .{ .key = "domain", .value = zone },
    };
    const reply = try api.query("dnsListRecords", &params);
    var records: std.ArrayList(Record) = .empty;
    switch (reply.resource_record) {
        .array => |items| {
            for (items.items) |item| {
                try collectRecords(alloc, &records, item, desired_host, record_type);
            }
        },
        .object => try collectRecords(alloc, &records, reply.resource_record, desired_host, record_type),
        .null => {},
        else => {},
    }
    return records;
}

fn addRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !void {
    const ttl_text = try std.fmt.allocPrint(alloc, "{d}", .{ttl});
    const params = [_]common.Param{
        .{ .key = "domain", .value = zone },
        .{ .key = "rrtype", .value = record_type },
        .{ .key = "rrhost", .value = host },
        .{ .key = "rrvalue", .value = ip },
        .{ .key = "rrttl", .value = ttl_text },
    };
    _ = try api.query("dnsAddRecord", &params);
    if (logger) |log| {
        log.info("NameSilo: created {s} {s} -> {s}", .{ record_type, host, ip });
    }
}

fn modifyRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record: Record,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !void {
    const ttl_text = try std.fmt.allocPrint(alloc, "{d}", .{ttl});
    const params = [_]common.Param{
        .{ .key = "domain", .value = zone },
        .{ .key = "rrid", .value = record.id },
        .{ .key = "rrhost", .value = host },
        .{ .key = "rrvalue", .value = ip },
        .{ .key = "rrttl", .value = ttl_text },
    };
    _ = try api.query("dnsUpdateRecord", &params);
    if (logger) |log| {
        log.info("NameSilo: updated {s} {s} -> {s}", .{ record.record_type, host, ip });
    }
}

fn updateRecord(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    desired_host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !bool {
    const records = try listRecords(api, alloc, zone, desired_host, record_type);
    const target_ttl = if (ttl > 0) ttl else default_ttl;

    if (records.items.len == 0) {
        try addRecord(api, alloc, zone, desired_host, record_type, ip, target_ttl, logger);
        return true;
    }

    var changed = false;
    for (records.items) |record| {
        if (ipEqual(record.value, ip) and record.ttl == target_ttl) continue;
        try modifyRecord(
            api,
            alloc,
            zone,
            desired_host,
            record,
            ip,
            target_ttl,
            logger,
        );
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
    const zones = if (configured_zone == null) try loadZones(&api, alloc) else &.{};
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = selectZone(alloc, domain, configured_zone, zones) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("NameSilo: failed to find zone for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const host = try common.relativeHost(alloc, domain, zone);
        const desired_host = if (std.mem.eql(u8, host, "@")) "" else host;
        const changed = updateRecord(
            &api,
            alloc,
            zone,
            desired_host,
            record_type,
            ip,
            entry.ttl,
            logger,
        ) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("NameSilo: failed to update {s} {s}: {s}", .{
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

const txt_min_ttl: u32 = 3600;
const txt_max_ttl: u32 = 2592000;

fn effectiveTxtTtl(ttl: u32) u32 {
    if (ttl == 0) return default_ttl;
    return @min(@max(ttl, txt_min_ttl), txt_max_ttl);
}

fn txtHostMatches(listed: []const u8, fqdn: []const u8, host: []const u8) bool {
    const trimmed = std.mem.trimEnd(u8, listed, ".");
    if (std.ascii.eqlIgnoreCase(trimmed, fqdn)) return true;
    if (host.len == 0) {
        return trimmed.len == 0 or std.mem.eql(u8, trimmed, "@");
    }
    return std.ascii.eqlIgnoreCase(trimmed, host);
}

fn txtZoneFor(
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
    const zones = if (configured_zone == null) try loadZones(api, alloc) else &.{};
    return selectZone(alloc, fqdn, configured_zone, zones);
}

fn collectTxtRecord(
    alloc: Allocator,
    records: *std.ArrayList(Record),
    item: std.json.Value,
    fqdn: []const u8,
    desired_host: []const u8,
) !void {
    const obj = switch (item) {
        .object => |map| map,
        else => return,
    };
    const type_text = (try valueText(alloc, obj.get("type") orelse .null)) orelse "";
    if (!std.ascii.eqlIgnoreCase(type_text, "TXT")) return;
    const host_text = (try valueText(alloc, obj.get("host") orelse .null)) orelse "";
    if (!txtHostMatches(host_text, fqdn, desired_host)) return;
    const record_id = (try valueText(alloc, obj.get("record_id") orelse .null)) orelse "";
    if (record_id.len == 0) return;
    const value = (try valueText(alloc, obj.get("value") orelse .null)) orelse "";
    const ttl_value = (try valueInt(alloc, obj.get("ttl") orelse .null)) orelse default_ttl;
    const ttl: u32 = if (ttl_value > 0 and ttl_value <= std.math.maxInt(u32))
        @intCast(ttl_value)
    else
        default_ttl;
    try records.append(alloc, .{
        .id = record_id,
        .host = desired_host,
        .record_type = "TXT",
        .value = value,
        .ttl = ttl,
    });
}

fn listTxtRecords(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    fqdn: []const u8,
    desired_host: []const u8,
) !std.ArrayList(Record) {
    const params = [_]common.Param{
        .{ .key = "domain", .value = zone },
    };
    const reply = try api.query("dnsListRecords", &params);
    var records: std.ArrayList(Record) = .empty;
    switch (reply.resource_record) {
        .array => |items| {
            for (items.items) |item| {
                try collectTxtRecord(alloc, &records, item, fqdn, desired_host);
            }
        },
        .object => try collectTxtRecord(alloc, &records, reply.resource_record, fqdn, desired_host),
        .null => {},
        else => {},
    }
    return records;
}

fn deleteTxtRecord(
    api: *Api,
    zone: []const u8,
    record_id: []const u8,
) !void {
    const params = [_]common.Param{
        .{ .key = "domain", .value = zone },
        .{ .key = "rrid", .value = record_id },
    };
    _ = try api.query("dnsDeleteRecord", &params);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(context.entry, context.client, context.allocator, context.logger);
    const fqdn = try common.normalizeName(context.allocator, request.fqdn);
    const zone = try txtZoneFor(&api, context.allocator, context.entry, fqdn);
    const host = try common.relativeHost(context.allocator, fqdn, zone);
    const desired_host = if (std.mem.eql(u8, host, "@")) "" else host;
    const records = try listTxtRecords(
        &api,
        context.allocator,
        zone,
        fqdn,
        desired_host,
    );
    for (records.items) |record| {
        if (std.mem.eql(u8, txt.normalizeTxtContent(record.value), request.value)) {
            return .unchanged;
        }
    }

    try addRecord(
        &api,
        context.allocator,
        zone,
        desired_host,
        "TXT",
        request.value,
        effectiveTxtTtl(request.ttl_seconds),
        context.logger,
    );
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(context.entry, context.client, context.allocator, context.logger);
    const fqdn = try common.normalizeName(context.allocator, request.fqdn);
    const zone = try txtZoneFor(&api, context.allocator, context.entry, fqdn);
    const host = try common.relativeHost(context.allocator, fqdn, zone);
    const desired_host = if (std.mem.eql(u8, host, "@")) "" else host;
    const records = try listTxtRecords(
        &api,
        context.allocator,
        zone,
        fqdn,
        desired_host,
    );
    var removed = false;
    for (records.items) |record| {
        if (!std.mem.eql(u8, txt.normalizeTxtContent(record.value), request.value)) continue;
        try deleteTxtRecord(&api, zone, record.id);
        removed = true;
        if (context.logger) |log| {
            log.info("NameSilo: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "namesilo",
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

test "NameSilo TXT capabilities and TTL clamp" {
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 3600), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 2592000), txt_ops.cap.ttl_max);
    try std.testing.expect(!txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);
    try std.testing.expectEqual(@as(u32, 3600), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 3600), effectiveTxtTtl(60));
    try std.testing.expectEqual(@as(u32, 7200), effectiveTxtTtl(7200));
    try std.testing.expectEqual(@as(u32, 2592000), effectiveTxtTtl(99999999));
}

test "NameSilo TXT host matching accepts fqdn, relative and apex forms" {
    try std.testing.expect(txtHostMatches(
        "_acme-challenge.example.com.",
        "_acme-challenge.example.com",
        "_acme-challenge",
    ));
    try std.testing.expect(txtHostMatches(
        "_acme-challenge",
        "_acme-challenge.example.com",
        "_acme-challenge",
    ));
    try std.testing.expect(txtHostMatches(
        "_ACME-CHALLENGE.example.com",
        "_acme-challenge.example.com",
        "_acme-challenge",
    ));
    try std.testing.expect(txtHostMatches("example.com", "example.com", ""));
    try std.testing.expect(txtHostMatches("@", "example.com", ""));
    try std.testing.expect(txtHostMatches("", "example.com", ""));
    try std.testing.expect(!txtHostMatches(
        "www.example.com",
        "_acme-challenge.example.com",
        "_acme-challenge",
    ));
}

test "NameSilo relative-host matching" {
    try std.testing.expect(hostMatches("@", ""));
    try std.testing.expect(hostMatches("", ""));
    try std.testing.expect(hostMatches("www", "www"));
    try std.testing.expect(!hostMatches("www.example.com", "www"));
    try std.testing.expect(!hostMatches("www", "www.example.com"));
    _ = Record;
    _ = ipEqual;
}
