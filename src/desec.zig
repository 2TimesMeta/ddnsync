const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const txt = @import("dns_txt.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://desec.io/api/v1";
const default_ttl: u32 = 3600;
const txt_record_type = "TXT";
const txt_max_ttl: u32 = 86400;

const Domain = struct {
    name: []const u8 = "",
    minimum_ttl: u32 = 0,
};

const Rrset = struct {
    subname: []const u8 = "",
    type: []const u8 = "",
    ttl: u32 = 0,
    records: []const []const u8 = &.{},
};

const ErrorDetail = struct {
    detail: []const u8 = "",
};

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
        const token = provider_meta.credentialString(creds, "token") orelse
            return error.DeSECCredentialsRequired;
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
        const authorization = try std.fmt.allocPrint(self.alloc, "Token {s}", .{self.token});
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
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
        if (response.status >= 200 and response.status < 300) return;
        if (response.body.len > 0) {
            if (parseJson(ErrorDetail, self.alloc, response.body)) |detail| {
                if (detail.detail.len > 0) {
                    if (self.logger) |log| {
                        log.err("deSEC error while {s}: {s}", .{ action, detail.detail });
                    }
                    return error.DeSECApiError;
                }
            } else |_| {}
        }
        if (self.logger) |log| {
            log.err("deSEC HTTP {d} while {s}", .{ response.status, action });
        }
        return error.DeSECHttpError;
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

fn domainForFqdn(
    api: *Api,
    alloc: Allocator,
    fqdn: []const u8,
    configured_zone: ?[]const u8,
) !Domain {
    if (configured_zone) |zone_name| {
        const zone = try common.normalizeName(alloc, zone_name);
        if (!common.zoneMatches(fqdn, zone)) return error.DeSECZoneMismatch;
        const encoded = try common.percentEncode(alloc, zone, false);
        const path = try std.fmt.allocPrint(alloc, "/domains/{s}/", .{encoded});
        const response = try api.send(.GET, path, null);
        try api.fail(response, "get domain");
        const domain = try parseJson(Domain, alloc, response.body);
        if (!std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, domain.name, "."), zone)) {
            return error.DeSECZoneMismatch;
        }
        return domain;
    }

    const encoded = try common.percentEncode(alloc, fqdn, false);
    const path = try std.fmt.allocPrint(alloc, "/domains/?owns_qname={s}", .{encoded});
    const response = try api.send(.GET, path, null);
    try api.fail(response, "find domain");
    const domains = try parseJson([]const Domain, alloc, response.body);
    if (domains.len == 0) {
        if (api.logger) |log| {
            log.err("deSEC: domain not found for {s}", .{fqdn});
        }
        return error.DeSECZoneNotFound;
    }
    for (domains) |domain| {
        const normalized = try common.normalizeName(alloc, domain.name);
        if (common.zoneMatches(fqdn, normalized)) return domain;
    }
    return error.DeSECZoneNotFound;
}

fn effectiveTtl(requested: u32, current: u32, minimum: u32) u32 {
    if (requested > 0) {
        const floor = if (minimum > 0) minimum else 1;
        return if (requested < floor) floor else requested;
    }
    if (current > 0) return current;
    if (minimum > 0 and minimum > default_ttl) return minimum;
    return default_ttl;
}

fn createRrset(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    minimum_ttl: u32,
    logger: ?*Logger,
) !void {
    const subname = if (std.mem.eql(u8, host, "@")) "" else host;
    const target_ttl = effectiveTtl(ttl, 0, minimum_ttl);
    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"subname\":\"{s}\",\"type\":\"{s}\",\"ttl\":{d},\"records\":[\"{s}\"]}}",
        .{ subname, record_type, target_ttl, ip },
    );
    const encoded_zone = try common.percentEncode(alloc, zone, false);
    const path = try std.fmt.allocPrint(alloc, "/domains/{s}/rrsets/", .{encoded_zone});
    const response = try api.send(.POST, path, body);
    try api.fail(response, "create RRset");
    if (logger) |log| {
        log.info("deSEC: created {s} {s} -> {s}", .{ record_type, host, ip });
    }
}

fn updateRrset(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    minimum_ttl: u32,
    logger: ?*Logger,
) !bool {
    const encoded_zone = try common.percentEncode(alloc, zone, false);
    const encoded_host = try common.percentEncode(alloc, host, false);
    const path_host = if (std.mem.eql(u8, host, "@")) "@" else encoded_host;
    const path = try std.fmt.allocPrint(
        alloc,
        "/domains/{s}/rrsets/{s}/{s}/",
        .{ encoded_zone, path_host, record_type },
    );
    const response = try api.send(.GET, path, null);

    var current: ?Rrset = null;
    if (response.status == 404) {
        current = null;
    } else {
        try api.fail(response, "get RRset");
        current = try parseJson(Rrset, alloc, response.body);
    }

    if (current == null) {
        try createRrset(
            api,
            alloc,
            zone,
            host,
            record_type,
            ip,
            ttl,
            minimum_ttl,
            logger,
        );
        return true;
    }

    const rrset = current.?;
    const target_ttl = effectiveTtl(ttl, rrset.ttl, minimum_ttl);
    const single_same = rrset.records.len == 1 and ipEqual(rrset.records[0], ip);
    if (single_same and (ttl == 0 or rrset.ttl == target_ttl)) return false;

    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"ttl\":{d},\"records\":[\"{s}\"]}}",
        .{ target_ttl, ip },
    );
    const patch_response = try api.send(.PATCH, path, body);
    try api.fail(patch_response, "update RRset");
    if (logger) |log| {
        if (rrset.records.len > 1) {
            log.warn("deSEC: replaced {d} values for {s} {s} with the current IP", .{
                rrset.records.len, record_type, host,
            });
        }
        log.info("deSEC: updated {s} {s} -> {s}", .{ record_type, host, ip });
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
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone_domain = domainForFqdn(&api, alloc, domain, configured_zone) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("deSEC: failed to find domain for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const zone = try common.normalizeName(alloc, zone_domain.name);
        const host = try common.relativeHost(alloc, domain, zone);
        const changed = updateRrset(
            &api,
            alloc,
            zone,
            host,
            record_type,
            ip,
            entry.ttl,
            zone_domain.minimum_ttl,
            logger,
        ) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("deSEC: failed to update {s} {s}: {s}", .{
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

fn txtTargetTtl(requested: u32, current: u32, minimum: u32) u32 {
    const floor = if (minimum > 0) minimum else 1;
    var target = if (current > 0) current else effectiveTtl(requested, 0, minimum);
    if (target < floor) target = floor;
    if (target > txt_max_ttl and floor <= txt_max_ttl) target = txt_max_ttl;
    return target;
}

/// Encode an ACME value in TXT presentation format. Quotes and backslashes are
/// escaped, and non-printable bytes use the decimal \DDD form accepted by deSEC.
fn desecTxtWire(alloc: Allocator, value: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.append(alloc, '"');
    for (value) |ch| {
        switch (ch) {
            '"' => {
                try out.appendSlice(alloc, "\\\"");
            },
            '\\' => {
                try out.appendSlice(alloc, "\\\\");
            },
            0x20...0x21, 0x23...0x5b, 0x5d...0x7e => {
                try out.append(alloc, ch);
            },
            else => {
                const hundreds: u8 = '0' + (ch / 100);
                const tens: u8 = '0' + ((ch / 10) % 10);
                const ones: u8 = '0' + (ch % 10);
                try out.append(alloc, '\\');
                try out.append(alloc, hundreds);
                try out.append(alloc, tens);
                try out.append(alloc, ones);
            },
        }
    }
    try out.append(alloc, '"');
    return out.toOwnedSlice(alloc);
}

fn isTxtSpace(ch: u8) bool {
    return ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n';
}

/// Decode a TXT presentation value into the raw bytes used for comparison.
/// Multiple quoted strings are concatenated and backslash escapes are applied.
fn decodeTxtWire(alloc: Allocator, raw: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return alloc.dupe(u8, "");
    if (trimmed[0] != '"') return alloc.dupe(u8, trimmed);

    var out: std.ArrayList(u8) = .empty;
    var index: usize = 0;
    while (index < trimmed.len) {
        while (index < trimmed.len and isTxtSpace(trimmed[index])) index += 1;
        if (index >= trimmed.len) break;
        if (trimmed[index] != '"') return error.InvalidTxtWireFormat;
        index += 1;

        var closed = false;
        while (index < trimmed.len) {
            const ch = trimmed[index];
            if (ch == '"') {
                index += 1;
                closed = true;
                break;
            }
            if (ch == '\\') {
                index += 1;
                if (index >= trimmed.len) return error.InvalidTxtWireFormat;
                if (trimmed[index] >= '0' and trimmed[index] <= '9') {
                    var octet: u16 = 0;
                    var digits: usize = 0;
                    while (digits < 3 and index < trimmed.len and
                        trimmed[index] >= '0' and trimmed[index] <= '9')
                    {
                        octet = octet * 10 + (trimmed[index] - '0');
                        index += 1;
                        digits += 1;
                    }
                    if (octet > 255) return error.InvalidTxtWireFormat;
                    try out.append(alloc, @intCast(octet));
                } else {
                    try out.append(alloc, trimmed[index]);
                    index += 1;
                }
            } else {
                try out.append(alloc, ch);
                index += 1;
            }
        }
        if (!closed) return error.InvalidTxtWireFormat;
        if (index < trimmed.len and !isTxtSpace(trimmed[index])) {
            return error.InvalidTxtWireFormat;
        }
    }
    return out.toOwnedSlice(alloc);
}

fn desecTxtMatches(alloc: Allocator, record_value: []const u8, value: []const u8) bool {
    const decoded = decodeTxtWire(alloc, record_value) catch {
        return std.mem.eql(u8, txt.normalizeTxtContent(record_value), value);
    };
    return std.mem.eql(u8, decoded, value);
}

const TxtPlan = struct {
    changed: bool,
    records: []const []const u8,
};

fn planTxtAdd(
    alloc: Allocator,
    records: []const []const u8,
    value: []const u8,
) !TxtPlan {
    for (records) |record| {
        if (desecTxtMatches(alloc, record, value)) {
            return .{ .changed = false, .records = records };
        }
    }
    const wire = try desecTxtWire(alloc, value);
    const out = try alloc.alloc([]const u8, records.len + 1);
    @memcpy(out[0..records.len], records);
    out[records.len] = wire;
    return .{ .changed = true, .records = out };
}

fn planTxtRemove(
    alloc: Allocator,
    records: []const []const u8,
    value: []const u8,
) !TxtPlan {
    var out: std.ArrayList([]const u8) = .empty;
    var changed = false;
    for (records) |record| {
        if (desecTxtMatches(alloc, record, value)) {
            changed = true;
            continue;
        }
        try out.append(alloc, record);
    }
    if (!changed) return .{ .changed = false, .records = records };
    return .{ .changed = true, .records = try out.toOwnedSlice(alloc) };
}

const CreateTxtRrset = struct {
    subname: []const u8,
    type: []const u8 = txt_record_type,
    ttl: u32,
    records: []const []const u8,
};

const PatchTxtRrset = struct {
    ttl: u32,
    records: []const []const u8,
};

fn rrsetCollectionPath(alloc: Allocator, zone: []const u8) ![]u8 {
    const encoded_zone = try common.percentEncode(alloc, zone, false);
    return std.fmt.allocPrint(alloc, "/domains/{s}/rrsets/", .{encoded_zone});
}

fn txtRrsetPath(alloc: Allocator, zone: []const u8, host: []const u8) ![]u8 {
    const encoded_zone = try common.percentEncode(alloc, zone, false);
    const encoded_host = try common.percentEncode(alloc, host, false);
    const path_host = if (std.mem.eql(u8, host, "@")) "@" else encoded_host;
    return std.fmt.allocPrint(
        alloc,
        "/domains/{s}/rrsets/{s}/{s}/",
        .{ encoded_zone, path_host, txt_record_type },
    );
}

fn getTxtRrset(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
) !?Rrset {
    const path = try txtRrsetPath(alloc, zone, host);
    const response = try api.send(.GET, path, null);
    if (response.status == 404) return null;
    try api.fail(response, "get TXT RRset");
    return try parseJson(Rrset, alloc, response.body);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    var api = try Api.init(context.entry, context.client, alloc, context.logger);
    const domain = try domainForFqdn(&api, alloc, fqdn, configured_zone);
    const zone = try common.normalizeName(alloc, domain.name);
    const host = try common.relativeHost(alloc, fqdn, zone);
    const current = try getTxtRrset(&api, alloc, zone, host);

    if (current) |rrset| {
        const plan = try planTxtAdd(alloc, rrset.records, request.value);
        if (!plan.changed) return .unchanged;
        const body = try std.json.Stringify.valueAlloc(alloc, PatchTxtRrset{
            .ttl = txtTargetTtl(request.ttl_seconds, rrset.ttl, domain.minimum_ttl),
            .records = plan.records,
        }, .{});
        const path = try txtRrsetPath(alloc, zone, host);
        const response = try api.send(.PATCH, path, body);
        try api.fail(response, "update TXT RRset");
        if (context.logger) |log| {
            log.info("deSEC: added TXT value for {s}", .{fqdn});
        }
        return .created;
    }

    const wire = try desecTxtWire(alloc, request.value);
    const records = [_][]const u8{wire};
    const body = try std.json.Stringify.valueAlloc(alloc, CreateTxtRrset{
        .subname = if (std.mem.eql(u8, host, "@")) "" else host,
        .ttl = txtTargetTtl(request.ttl_seconds, 0, domain.minimum_ttl),
        .records = records[0..],
    }, .{});
    const path = try rrsetCollectionPath(alloc, zone);
    const response = try api.send(.POST, path, body);
    try api.fail(response, "create TXT RRset");
    if (context.logger) |log| {
        log.info("deSEC: created TXT {s}", .{fqdn});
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
    var api = try Api.init(context.entry, context.client, alloc, context.logger);
    const domain = try domainForFqdn(&api, alloc, fqdn, configured_zone);
    const zone = try common.normalizeName(alloc, domain.name);
    const host = try common.relativeHost(alloc, fqdn, zone);
    const current = try getTxtRrset(&api, alloc, zone, host) orelse return .missing;

    const plan = try planTxtRemove(alloc, current.records, request.value);
    if (!plan.changed) return .missing;

    const path = try txtRrsetPath(alloc, zone, host);
    if (plan.records.len == 0) {
        const response = try api.send(.DELETE, path, null);
        try api.fail(response, "delete TXT RRset");
        if (context.logger) |log| {
            log.info("deSEC: deleted TXT {s}", .{fqdn});
        }
        return .deleted;
    }

    const body = try std.json.Stringify.valueAlloc(alloc, PatchTxtRrset{
        .ttl = txtTargetTtl(request.ttl_seconds, current.ttl, domain.minimum_ttl),
        .records = plan.records,
    }, .{});
    const response = try api.send(.PATCH, path, body);
    try api.fail(response, "update TXT RRset");
    if (context.logger) |log| {
        log.info("deSEC: removed TXT value for {s}", .{fqdn});
    }
    return .deleted;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "desec",
    .cap = .{
        .mode = .rrset,
        .supports_ttl = true,
        .ttl_min = 1,
        .ttl_max = txt_max_ttl,
        .requires_zone = false,
        .needs_api_credentials = true,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "deSEC TTL floor and default" {
    try std.testing.expectEqual(@as(u32, 3600), effectiveTtl(0, 0, 900));
    try std.testing.expectEqual(@as(u32, 7200), effectiveTtl(0, 0, 7200));
    try std.testing.expectEqual(@as(u32, 7200), effectiveTtl(60, 0, 7200));
    try std.testing.expectEqual(@as(u32, 600), effectiveTtl(0, 600, 7200));
    try std.testing.expectEqual(@as(u32, 3600), effectiveTtl(3600, 0, 0));
}

test "deSEC TXT capabilities, TTL floor and wire quoting" {
    try std.testing.expectEqual(txt.TxtMode.rrset, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expect(!txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);
    try std.testing.expectEqual(@as(u32, 1), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 86400), txt_ops.cap.ttl_max);

    try std.testing.expectEqual(@as(u32, 3600), txtTargetTtl(0, 0, 900));
    try std.testing.expectEqual(@as(u32, 7200), txtTargetTtl(0, 0, 7200));
    try std.testing.expectEqual(@as(u32, 900), txtTargetTtl(60, 0, 900));
    try std.testing.expectEqual(@as(u32, 86400), txtTargetTtl(100000, 0, 0));
    try std.testing.expectEqual(@as(u32, 1800), txtTargetTtl(60, 1800, 300));
    try std.testing.expectEqual(@as(u32, 300), txtTargetTtl(0, 120, 300));

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const wire = try desecTxtWire(alloc, "a\"b\\c");
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\"", wire);
    try std.testing.expectEqualStrings("a\"b\\c", try decodeTxtWire(alloc, wire));
    try std.testing.expectEqualStrings("abc", try decodeTxtWire(alloc, "\"abc\""));
    try std.testing.expectEqualStrings(
        "abcdef",
        try decodeTxtWire(alloc, "\"abc\" \"def\""),
    );
    try std.testing.expectEqualStrings(
        "A\x01B",
        try decodeTxtWire(alloc, "\"A\\001B\""),
    );
    try std.testing.expect(desecTxtMatches(alloc, "\"abc\"", "abc"));
    try std.testing.expect(!desecTxtMatches(alloc, "\"abc\"", "abcd"));
}

test "deSEC TXT plan preserves other values and RRset fields" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const existing = [_][]const u8{ "\"keep-me\"", "\"other\"" };
    const duplicate = try planTxtAdd(alloc, existing[0..], "keep-me");
    try std.testing.expect(!duplicate.changed);
    try std.testing.expectEqual(@as(usize, 2), duplicate.records.len);

    const added = try planTxtAdd(alloc, existing[0..], "new-token");
    try std.testing.expect(added.changed);
    try std.testing.expectEqual(@as(usize, 3), added.records.len);
    try std.testing.expectEqualStrings("\"keep-me\"", added.records[0]);
    try std.testing.expectEqualStrings("\"other\"", added.records[1]);
    try std.testing.expectEqualStrings("\"new-token\"", added.records[2]);

    const removed = try planTxtRemove(alloc, added.records, "new-token");
    try std.testing.expect(removed.changed);
    try std.testing.expectEqual(@as(usize, 2), removed.records.len);
    try std.testing.expectEqualStrings("\"keep-me\"", removed.records[0]);
    try std.testing.expectEqualStrings("\"other\"", removed.records[1]);

    const missing = try planTxtRemove(alloc, removed.records, "new-token");
    try std.testing.expect(!missing.changed);
    try std.testing.expectEqual(@as(usize, 2), missing.records.len);

    const only = [_][]const u8{added.records[2]};
    const emptied = try planTxtRemove(alloc, only[0..], "new-token");
    try std.testing.expect(emptied.changed);
    try std.testing.expectEqual(@as(usize, 0), emptied.records.len);

    const create = try std.json.Stringify.valueAlloc(alloc, CreateTxtRrset{
        .subname = "",
        .ttl = 7200,
        .records = removed.records,
    }, .{});
    const ParsedCreate = struct {
        subname: []const u8 = "unset",
        type: []const u8 = "",
        ttl: u32 = 0,
        records: []const []const u8 = &.{},
    };
    const parsed_create = try std.json.parseFromSliceLeaky(ParsedCreate, alloc, create, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    try std.testing.expectEqualStrings("", parsed_create.subname);
    try std.testing.expectEqualStrings("TXT", parsed_create.type);
    try std.testing.expectEqual(@as(u32, 7200), parsed_create.ttl);
    try std.testing.expectEqual(@as(usize, 2), parsed_create.records.len);

    const patch = try std.json.Stringify.valueAlloc(alloc, PatchTxtRrset{
        .ttl = 3600,
        .records = removed.records,
    }, .{});
    const ParsedPatch = struct {
        ttl: u32 = 0,
        records: []const []const u8 = &.{},
    };
    const parsed_patch = try std.json.parseFromSliceLeaky(ParsedPatch, alloc, patch, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    try std.testing.expectEqual(@as(u32, 3600), parsed_patch.ttl);
    try std.testing.expectEqual(@as(usize, 2), parsed_patch.records.len);
    try std.testing.expect(std.mem.indexOf(u8, patch, "\"subname\"") == null);
}
