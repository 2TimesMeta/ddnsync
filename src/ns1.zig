const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const txt = @import("dns_txt.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://api.nsone.net/v1";
const default_ttl: u32 = 3600;
const max_ttl: u32 = 86400;
const txt_default_ttl: u32 = default_ttl;
const txt_ttl_min: u32 = 1;
const txt_ttl_max: u32 = max_ttl;

const Zone = struct {
    name: []const u8 = "",
    zone: []const u8 = "",
};

const ZoneRef = struct {
    handle: []const u8,
    fqdn: []const u8,
};

const Answer = struct {
    answer: []const []const u8 = &.{},
    meta: ?std.json.Value = null,
    region: ?[]const u8 = null,
    feeds: ?std.json.Value = null,
    id: ?[]const u8 = null,
};

const Record = struct {
    zone: []const u8 = "",
    domain: []const u8 = "",
    type: []const u8 = "",
    ttl: u32 = 0,
    answers: []const Answer = &.{},
};

const ErrorBody = struct {
    message: []const u8 = "",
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
            return error.NS1CredentialsRequired;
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

    fn sendUrl(
        self: *Api,
        method: std.http.Method,
        url: []const u8,
        body: ?[]const u8,
    ) !http.Response {
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        var headers_buf: [4]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "X-NSONE-Key", .value = self.api_key };
        count += 1;
        headers_buf[count] = .{ .name = "Accept", .value = "application/json" };
        count += 1;
        if (body != null) {
            headers_buf[count] = .{ .name = "Content-Type", .value = "application/json" };
            count += 1;
        }
        headers_buf[count] = .{ .name = "User-Agent", .value = user_agent };
        count += 1;
        return http.request(
            self.client,
            self.alloc,
            method,
            url,
            headers_buf[0..count],
            body,
        );
    }

    fn sendPath(
        self: *Api,
        method: std.http.Method,
        path: []const u8,
        body: ?[]const u8,
    ) !http.Response {
        const url = try std.fmt.allocPrint(self.alloc, "{s}{s}", .{ self.base, path });
        return self.sendUrl(method, url, body);
    }

    fn fail(self: *Api, response: http.Response, action: []const u8) !void {
        if (response.status >= 200 and response.status < 300) return;
        if (response.body.len > 0) {
            if (parseJson(ErrorBody, self.alloc, response.body)) |error_body| {
                if (error_body.message.len > 0) {
                    if (self.logger) |log| {
                        log.err("NS1 error while {s}: {s}", .{ action, error_body.message });
                    }
                    return error.NS1ApiError;
                }
            } else |_| {}
        }
        if (self.logger) |log| {
            log.err("NS1 HTTP {d} while {s}", .{ response.status, action });
        }
        return error.NS1HttpError;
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

fn hasRelNext(params: []const u8) bool {
    var iterator = std.mem.splitScalar(u8, params, ';');
    while (iterator.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        if (trimmed.len < 4 or !std.ascii.eqlIgnoreCase(trimmed[0..3], "rel")) continue;
        var rest = std.mem.trimStart(u8, trimmed[3..], " \t");
        if (rest.len == 0 or rest[0] != '=') continue;
        rest = std.mem.trimStart(u8, rest[1..], " \t");
        rest = std.mem.trim(u8, rest, " \t,");
        if (rest.len >= 2 and rest[0] == '"' and rest[rest.len - 1] == '"') {
            rest = rest[1 .. rest.len - 1];
        }
        if (std.ascii.eqlIgnoreCase(rest, "next")) return true;
    }
    return false;
}

fn resolveReference(alloc: Allocator, base: []const u8, target: []const u8) ![]const u8 {
    if (std.mem.startsWith(u8, target, "http://") or
        std.mem.startsWith(u8, target, "https://"))
    {
        return alloc.dupe(u8, target);
    }
    if (target.len > 0 and target[0] == '/') {
        const scheme_end = std.mem.indexOf(u8, base, "://") orelse return error.InvalidApiBase;
        const host_start = scheme_end + 3;
        const path_start = std.mem.indexOfScalarPos(u8, base, host_start, '/') orelse base.len;
        return std.fmt.allocPrint(alloc, "{s}{s}", .{ base[0..path_start], target });
    }
    return std.fmt.allocPrint(
        alloc,
        "{s}/{s}",
        .{ std.mem.trimEnd(u8, base, "/"), target },
    );
}

fn nextLinkUrl(alloc: Allocator, base: []const u8, link: []const u8) !?[]const u8 {
    var index: usize = 0;
    while (index < link.len) {
        const left = std.mem.indexOfScalarPos(u8, link, index, '<') orelse break;
        const right = std.mem.indexOfScalarPos(u8, link, left + 1, '>') orelse break;
        const next_left = std.mem.indexOfScalarPos(u8, link, right + 1, '<') orelse link.len;
        if (hasRelNext(link[right + 1 .. next_left])) {
            const target = link[left + 1 .. right];
            return try resolveReference(alloc, base, target);
        }
        index = next_left;
    }
    return null;
}

fn listZones(api: *Api, alloc: Allocator) ![]const Zone {
    var zones: std.ArrayList(Zone) = .empty;
    var url: []const u8 = try std.fmt.allocPrint(alloc, "{s}/zones", .{api.base});
    var visited: std.StringHashMap(void) = .init(alloc);
    var pages: usize = 0;
    while (pages < 1000) : (pages += 1) {
        try visited.put(url, {});
        const response = try api.sendUrl(.GET, url, null);
        try api.fail(response, "list zones");
        const page = try parseJson([]const Zone, alloc, response.body);
        try zones.appendSlice(alloc, page);
        const link = http.headerValue(response.headers, "link") orelse break;
        const next = (try nextLinkUrl(alloc, api.base, link)) orelse break;
        if (visited.contains(next)) break;
        url = next;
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
        const zone = try common.normalizeName(alloc, zone_name);
        if (!common.zoneMatches(fqdn, zone)) return error.NS1ZoneMismatch;
        return .{ .handle = zone, .fqdn = zone };
    }
    var best: ?ZoneRef = null;
    for (zones) |zone_item| {
        const zone = try common.normalizeName(alloc, zone_item.zone);
        if (!common.zoneMatches(fqdn, zone)) continue;
        if (best == null or zone.len > best.?.fqdn.len) {
            best = .{
                .handle = if (zone_item.name.len > 0) zone_item.name else zone,
                .fqdn = zone,
            };
        }
    }
    if (best) |zone| return zone;
    if (logger) |log| {
        log.err("NS1 zone not found for {s}", .{fqdn});
    }
    return error.NS1ZoneNotFound;
}

fn getRecord(
    api: *Api,
    alloc: Allocator,
    zone_handle: []const u8,
    domain: []const u8,
    record_type: []const u8,
) !?Record {
    const encoded_zone = try common.percentEncode(alloc, zone_handle, false);
    const encoded_domain = try common.percentEncode(alloc, domain, false);
    const path = try std.fmt.allocPrint(
        alloc,
        "/zones/{s}/{s}/{s}",
        .{ encoded_zone, encoded_domain, record_type },
    );
    const response = try api.sendPath(.GET, path, null);
    if (response.status == 404) {
        if (response.body.len > 0) {
            if (parseJson(ErrorBody, alloc, response.body)) |error_body| {
                if (std.ascii.eqlIgnoreCase(error_body.message, "record not found")) {
                    return null;
                }
            } else |_| {}
        }
    }
    try api.fail(response, "get DNS record");
    return try parseJson(Record, alloc, response.body);
}

fn writeRecord(
    api: *Api,
    alloc: Allocator,
    method: std.http.Method,
    zone_handle: []const u8,
    zone_fqdn: []const u8,
    domain: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
    logger: ?*Logger,
) !void {
    const encoded_zone = try common.percentEncode(alloc, zone_handle, false);
    const encoded_domain = try common.percentEncode(alloc, domain, false);
    const path = try std.fmt.allocPrint(
        alloc,
        "/zones/{s}/{s}/{s}",
        .{ encoded_zone, encoded_domain, record_type },
    );
    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"zone\":\"{s}\",\"domain\":\"{s}\",\"type\":\"{s}\",\"ttl\":{d},\"answers\":[{{\"answer\":[\"{s}\"]}}]}}",
        .{ zone_fqdn, domain, record_type, ttl, ip },
    );
    const response = try api.sendPath(method, path, body);
    try api.fail(response, if (method == .PUT) "create DNS record" else "update DNS record");
    if (logger) |log| {
        log.info(
            "NS1: {s} {s} {s} -> {s}",
            .{ if (method == .PUT) "created" else "updated", record_type, domain, ip },
        );
    }
}

fn targetTtl(entry_ttl: u32, existing: ?Record) u32 {
    var ttl: u32 = entry_ttl;
    if (ttl == 0) {
        ttl = if (existing) |record| record.ttl else 0;
        if (ttl == 0) ttl = default_ttl;
    }
    if (ttl > max_ttl) ttl = max_ttl;
    return ttl;
}

fn answersMatchSingle(record: Record, ip: []const u8) struct { count: usize, matches: bool } {
    var count: usize = 0;
    var matches = true;
    for (record.answers) |entry| {
        for (entry.answer) |value| {
            count += 1;
            if (!ipEqual(value, ip)) matches = false;
        }
    }
    return .{ .count = count, .matches = matches };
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
    const zones = if (configured_zone == null) try listZones(&api, alloc) else &.{};
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = selectZone(alloc, domain, configured_zone, zones, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("NS1: failed to find zone for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const existing = getRecord(&api, alloc, zone.handle, domain, record_type) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("NS1: failed to read {s} {s}: {s}", .{ record_type, domain, @errorName(err) });
            }
            continue;
        };
        const ttl = targetTtl(entry.ttl, existing);
        if (existing) |record| {
            const result = answersMatchSingle(record, ip);
            if (result.count > 1) {
                if (logger) |log| {
                    log.warn("NS1: replacing {d} answers for {s} {s} with {s}", .{
                        result.count, record_type, domain, ip,
                    });
                }
            }
            if (result.count == 1 and result.matches and record.ttl == ttl) {
                outcome.unchanged += 1;
                continue;
            }
            writeRecord(&api, alloc, .POST, zone.handle, zone.fqdn, domain, record_type, ip, ttl, logger) catch |err| {
                outcome.failed += 1;
                outcome.message = @errorName(err);
                if (logger) |log| {
                    log.err("NS1: failed to update {s} {s}: {s}", .{
                        record_type, domain, @errorName(err),
                    });
                }
                continue;
            };
            outcome.changed += 1;
        } else {
            writeRecord(&api, alloc, .PUT, zone.handle, zone.fqdn, domain, record_type, ip, ttl, logger) catch |err| {
                outcome.failed += 1;
                outcome.message = @errorName(err);
                if (logger) |log| {
                    log.err("NS1: failed to create {s} {s}: {s}", .{
                        record_type, domain, @errorName(err),
                    });
                }
                continue;
            };
            outcome.changed += 1;
        }
    }

    common.finalize(&outcome);
    return outcome;
}

const TxtWriteBody = struct {
    zone: []const u8,
    domain: []const u8,
    type: []const u8 = "TXT",
    ttl: u32,
    answers: []const Answer,
};

const TxtRemoval = struct {
    answers: []Answer,
    removed: usize,
};

fn effectiveTxtTtl(ttl: u32) u32 {
    if (ttl == 0) return txt_default_ttl;
    return @min(@max(ttl, txt_ttl_min), txt_ttl_max);
}

/// An existing RRset keeps its TTL when a TXT value is added or removed, so
/// other values in the same RRset are not affected.
fn txtRrsetTtl(request_ttl: u32, existing: ?Record) u32 {
    if (existing) |record| {
        if (record.ttl > 0) return record.ttl;
    }
    return effectiveTxtTtl(request_ttl);
}

/// TXT rdata may be wrapped in quotes or split into multiple character
/// strings. Concatenate the normalized parts and require the whole value to
/// match, so unrelated strings in the same answer are never treated as ours.
fn txtRdataMatches(rdata: []const []const u8, value: []const u8) bool {
    if (rdata.len == 0) return false;
    var offset: usize = 0;
    for (rdata) |raw| {
        const part = txt.normalizeTxtContent(raw);
        if (part.len > value.len - offset) return false;
        if (!std.mem.eql(u8, part, value[offset .. offset + part.len])) return false;
        offset += part.len;
    }
    return offset == value.len;
}

fn txtAnswerMatches(answer: Answer, value: []const u8) bool {
    return txtRdataMatches(answer.answer, value);
}

fn recordHasTxtValue(record: Record, value: []const u8) bool {
    for (record.answers) |answer| {
        if (txtAnswerMatches(answer, value)) return true;
    }
    return false;
}

fn newTxtAnswer(alloc: Allocator, value: []const u8) !Answer {
    const rdata = try alloc.dupe([]const u8, &.{value});
    return .{ .answer = rdata };
}

fn appendTxtAnswer(alloc: Allocator, existing: []const Answer, value: []const u8) ![]Answer {
    var answers: std.ArrayList(Answer) = .empty;
    try answers.appendSlice(alloc, existing);
    try answers.append(alloc, try newTxtAnswer(alloc, value));
    return answers.toOwnedSlice(alloc);
}

fn removeTxtAnswers(alloc: Allocator, existing: []const Answer, value: []const u8) !TxtRemoval {
    var answers: std.ArrayList(Answer) = .empty;
    var removed: usize = 0;
    for (existing) |answer| {
        if (txtAnswerMatches(answer, value)) {
            removed += 1;
            continue;
        }
        try answers.append(alloc, answer);
    }
    return .{
        .answers = try answers.toOwnedSlice(alloc),
        .removed = removed,
    };
}

fn buildTxtBody(
    alloc: Allocator,
    zone_fqdn: []const u8,
    domain: []const u8,
    ttl: u32,
    answers: []const Answer,
) ![]u8 {
    return std.json.Stringify.valueAlloc(alloc, TxtWriteBody{
        .zone = zone_fqdn,
        .domain = domain,
        .ttl = ttl,
        .answers = answers,
    }, .{ .emit_null_optional_fields = false });
}

fn writeTxtRecord(
    api: *Api,
    alloc: Allocator,
    method: std.http.Method,
    zone_handle: []const u8,
    zone_fqdn: []const u8,
    domain: []const u8,
    ttl: u32,
    answers: []const Answer,
    logger: ?*Logger,
) !void {
    const encoded_zone = try common.percentEncode(alloc, zone_handle, false);
    const encoded_domain = try common.percentEncode(alloc, domain, false);
    const path = try std.fmt.allocPrint(
        alloc,
        "/zones/{s}/{s}/TXT",
        .{ encoded_zone, encoded_domain },
    );
    const body = try buildTxtBody(alloc, zone_fqdn, domain, ttl, answers);
    const response = try api.sendPath(method, path, body);
    try api.fail(response, if (method == .PUT) "create TXT record" else "update TXT record");
    if (logger) |log| {
        log.info("NS1: {s} TXT {s}", .{
            if (method == .PUT) "created" else "updated", domain,
        });
    }
}

fn deleteTxtRecord(
    api: *Api,
    alloc: Allocator,
    zone_handle: []const u8,
    domain: []const u8,
) !void {
    const encoded_zone = try common.percentEncode(alloc, zone_handle, false);
    const encoded_domain = try common.percentEncode(alloc, domain, false);
    const path = try std.fmt.allocPrint(
        alloc,
        "/zones/{s}/{s}/TXT",
        .{ encoded_zone, encoded_domain },
    );
    const response = try api.sendPath(.DELETE, path, null);
    try api.fail(response, "delete TXT record");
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
    const zones = if (configured_zone == null) try listZones(api, alloc) else &.{};
    return selectZone(alloc, fqdn, configured_zone, zones, logger);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    var api = try Api.init(context.entry, context.client, alloc, context.logger);
    const zone = try resolveTxtZone(&api, alloc, context.entry, fqdn, context.logger);
    const existing = try getRecord(&api, alloc, zone.handle, fqdn, "TXT");

    if (existing) |record| {
        if (recordHasTxtValue(record, request.value)) return .unchanged;
    }

    const answers = try appendTxtAnswer(
        alloc,
        if (existing) |record| record.answers else &.{},
        request.value,
    );
    const ttl = txtRrsetTtl(request.ttl_seconds, existing);
    try writeTxtRecord(
        &api,
        alloc,
        if (existing == null) .PUT else .POST,
        zone.handle,
        zone.fqdn,
        fqdn,
        ttl,
        answers,
        context.logger,
    );
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    var api = try Api.init(context.entry, context.client, alloc, context.logger);
    const zone = try resolveTxtZone(&api, alloc, context.entry, fqdn, context.logger);
    const existing = try getRecord(&api, alloc, zone.handle, fqdn, "TXT");
    const record = existing orelse return .missing;

    const removal = try removeTxtAnswers(alloc, record.answers, request.value);
    if (removal.removed == 0) return .missing;

    if (removal.answers.len == 0) {
        try deleteTxtRecord(&api, alloc, zone.handle, fqdn);
        if (context.logger) |log| {
            log.info("NS1: deleted TXT {s}", .{fqdn});
        }
    } else {
        try writeTxtRecord(
            &api,
            alloc,
            .POST,
            zone.handle,
            zone.fqdn,
            fqdn,
            txtRrsetTtl(request.ttl_seconds, existing),
            removal.answers,
            context.logger,
        );
    }
    return .deleted;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "ns1",
    .cap = .{
        .mode = .rrset,
        .supports_ttl = true,
        .ttl_min = txt_ttl_min,
        .ttl_max = txt_ttl_max,
        .requires_zone = false,
        .needs_api_credentials = true,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "NS1 Link header parsing" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const base = "https://api.nsone.net/v1";

    try std.testing.expect(hasRelNext("; rel=\"next\""));
    try std.testing.expect(hasRelNext("; rel=next"));
    try std.testing.expect(!hasRelNext("; rel=\"prev\""));

    const link = "</v1/zones?after=abc>; rel=\"next\", </v1/zones?after=xyz>; rel=\"prev\"";
    const next = (try nextLinkUrl(alloc, base, link)).?;
    try std.testing.expectEqualStrings("https://api.nsone.net/v1/zones?after=abc", next);

    const absolute = "<https://api.nsone.net/v1/zones?after=def>; rel=\"next\"";
    try std.testing.expectEqualStrings(
        "https://api.nsone.net/v1/zones?after=def",
        (try nextLinkUrl(alloc, base, absolute)).?,
    );
    try std.testing.expect((try nextLinkUrl(alloc, base, "<https://api.nsone.net/v1/zones>; rel=\"prev\"")) == null);
}

test "NS1 TTL and answer comparisons" {
    try std.testing.expectEqual(@as(u32, 3600), targetTtl(0, null));
    try std.testing.expectEqual(@as(u32, 7200), targetTtl(0, .{ .ttl = 7200 }));
    try std.testing.expectEqual(@as(u32, 86400), targetTtl(100000, null));
    const record = Record{
        .ttl = 3600,
        .answers = &.{
            .{ .answer = &.{"203.0.113.7"} },
            .{ .answer = &.{"203.0.113.8"} },
        },
    };
    const result = answersMatchSingle(record, "203.0.113.7");
    try std.testing.expectEqual(@as(usize, 2), result.count);
    try std.testing.expect(!result.matches);
    try std.testing.expect(ipEqual("2001:db8::1", "2001:DB8::1"));
}

test "NS1 TXT capabilities and TTL fallback" {
    try std.testing.expectEqualStrings("ns1", txt_ops.provider);
    try std.testing.expectEqual(txt.TxtMode.rrset, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 1), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 86400), txt_ops.cap.ttl_max);
    try std.testing.expectEqual(@as(u32, 3600), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 1), effectiveTxtTtl(1));
    try std.testing.expectEqual(@as(u32, 86400), effectiveTxtTtl(100000));
    const existing = Record{ .ttl = 7200 };
    try std.testing.expectEqual(@as(u32, 7200), txtRrsetTtl(600, existing));
    try std.testing.expectEqual(@as(u32, 600), txtRrsetTtl(600, null));
}

test "NS1 TXT matching handles quotes and split rdata" {
    try std.testing.expect(txtRdataMatches(&.{"token-a"}, "token-a"));
    try std.testing.expect(txtRdataMatches(&.{"\"token-a\""}, "token-a"));
    try std.testing.expect(txtRdataMatches(&.{ "part-", "a" }, "part-a"));
    try std.testing.expect(!txtRdataMatches(&.{ "token-a", "token-b" }, "token-a"));
    try std.testing.expect(!txtRdataMatches(&.{}, "token-a"));
    try std.testing.expect(!txtRdataMatches(&.{"token-a"}, "token-b"));
}

test "NS1 TXT merge preserves other answers and metadata" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const meta = try std.json.parseFromSliceLeaky(std.json.Value, alloc, "{\"weight\":10}", .{});
    const existing = [_]Answer{
        .{ .answer = &.{"keep-token"}, .meta = meta, .region = "us-east" },
        .{ .answer = &.{"other-token"} },
    };
    const record = Record{ .ttl = 3600, .answers = &existing };
    try std.testing.expect(recordHasTxtValue(record, "keep-token"));
    try std.testing.expect(!recordHasTxtValue(record, "new-token"));

    const merged = try appendTxtAnswer(alloc, &existing, "new-token");
    try std.testing.expectEqual(@as(usize, 3), merged.len);
    try std.testing.expect(merged[0].meta != null);
    try std.testing.expectEqualStrings("us-east", merged[0].region.?);
    try std.testing.expectEqualStrings("other-token", merged[1].answer[0]);
    try std.testing.expectEqualStrings("new-token", merged[2].answer[0]);

    const removal = try removeTxtAnswers(alloc, merged, "new-token");
    try std.testing.expectEqual(@as(usize, 1), removal.removed);
    try std.testing.expectEqual(@as(usize, 2), removal.answers.len);
    try std.testing.expect(removal.answers[0].meta != null);
    try std.testing.expectEqualStrings("other-token", removal.answers[1].answer[0]);

    const quoted = [_]Answer{.{ .answer = &.{"\"keep-token\""}, .meta = meta }};
    const removal2 = try removeTxtAnswers(alloc, &quoted, "keep-token");
    try std.testing.expectEqual(@as(usize, 1), removal2.removed);
    try std.testing.expectEqual(@as(usize, 0), removal2.answers.len);

    const body = try buildTxtBody(alloc, "example.com", "_acme-challenge.example.com", 3600, merged);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"weight\":10") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"meta\":null") == null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"type\":\"TXT\"") != null);
}
