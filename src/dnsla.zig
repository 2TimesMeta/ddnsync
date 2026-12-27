const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;
const txt = @import("dns_txt.zig");

const default_base = "https://api.dns.la";
const default_ttl: u32 = 600;
const page_size: u64 = 100;
const type_txt: u32 = 16;

const Domain = struct {
    id: std.json.Value = .null,
    domain: []const u8 = "",
    state: i64 = 1,
    nsState: i64 = 1,
    quoteDomainId: std.json.Value = .null,
};

const DomainPage = struct {
    total: u64 = 0,
    results: []const Domain = &.{},
};

const DomainResponse = struct {
    code: i64 = 0,
    msg: []const u8 = "",
    data: ?DomainPage = null,
};

const Record = struct {
    id: std.json.Value = .null,
    host: []const u8 = "",
    type: u32 = 0,
    data: []const u8 = "",
    ttl: u32 = 0,
    lineId: ?[]const u8 = null,
    groupId: ?[]const u8 = null,
    weight: ?u32 = null,
    disable: bool = false,
    system: bool = false,
};

const RecordPage = struct {
    total: u64 = 0,
    results: []const Record = &.{},
};

const RecordResponse = struct {
    code: i64 = 0,
    msg: []const u8 = "",
    data: ?RecordPage = null,
};

const Envelope = struct {
    code: i64 = 0,
    msg: []const u8 = "",
};

const MeasuresData = struct {
    minTTL: u32 = 0,
};

const MeasuresResponse = struct {
    code: i64 = 0,
    msg: []const u8 = "",
    data: ?MeasuresData = null,
};

const TxtCreateRequest = struct {
    domainId: []const u8,
    type: u32,
    host: []const u8,
    data: []const u8,
    ttl: u32,
    groupId: []const u8,
    lineId: []const u8,
};

const ZoneRef = struct {
    id: []const u8,
    fqdn: []const u8,
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    authorization: []const u8,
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
        const api_id = provider_meta.credentialString(creds, "api_id") orelse
            return error.DnslaCredentialsRequired;
        const api_secret = provider_meta.credentialString(creds, "api_secret") orelse
            return error.DnslaCredentialsRequired;
        const credentials = try std.fmt.allocPrint(alloc, "{s}:{s}", .{ api_id, api_secret });
        const encoded = try common.base64Encode(alloc, credentials);
        const base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse default_base,
            "/",
        );
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .authorization = try std.fmt.allocPrint(alloc, "Basic {s}", .{encoded}),
            .logger = logger,
        };
    }

    fn send(
        self: *Api,
        method: std.http.Method,
        path: []const u8,
        body: ?[]const u8,
    ) !http.Response {
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        var headers_buf: [5]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "Authorization", .value = self.authorization };
        count += 1;
        headers_buf[count] = .{ .name = "Accept", .value = "application/json" };
        count += 1;
        if (body != null) {
            headers_buf[count] = .{
                .name = "Content-Type",
                .value = "application/json; charset=utf-8",
            };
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

    fn check(self: *Api, response: http.Response, action: []const u8) !void {
        if (response.status != 200) {
            var message: []const u8 = "";
            if (parseJson(Envelope, self.alloc, response.body)) |envelope| {
                message = envelope.msg;
            } else |_| {}
            if (self.logger) |log| {
                log.err("DNSLA HTTP {d} while {s}: {s} {s}", .{
                    response.status, action, message, trimForLog(response.body),
                });
            }
            return error.DnslaHttpError;
        }
        if (response.body.len == 0) {
            if (self.logger) |log| {
                log.err("DNSLA returned an empty response while {s}", .{action});
            }
            return error.DnslaUnexpectedResponse;
        }
        const envelope = parseJson(Envelope, self.alloc, response.body) catch {
            if (self.logger) |log| {
                log.err("DNSLA returned invalid JSON while {s}: {s}", .{
                    action, trimForLog(response.body),
                });
            }
            return error.DnslaUnexpectedResponse;
        };
        if (envelope.code != 200) {
            if (self.logger) |log| {
                log.err("DNSLA API error while {s}: code={d} {s}", .{
                    action, envelope.code, envelope.msg,
                });
            }
            return error.DnslaApiError;
        }
    }

    fn sendChecked(
        self: *Api,
        method: std.http.Method,
        path: []const u8,
        body: ?[]const u8,
        action: []const u8,
    ) !http.Response {
        const response = try self.send(method, path, body);
        try self.check(response, action);
        return response;
    }
};

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn trimForLog(body: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, body, " \t\r\n");
    if (trimmed.len <= 200) return trimmed;
    return trimmed[0..200];
}

fn valueToString(alloc: Allocator, value: std.json.Value) !?[]const u8 {
    return switch (value) {
        .string => |text| text,
        .integer => |number| try std.fmt.allocPrint(alloc, "{d}", .{number}),
        .number_string => |text| text,
        else => null,
    };
}

fn valueIsEmptyId(value: std.json.Value) bool {
    return switch (value) {
        .null => true,
        .string => |text| text.len == 0,
        .integer => |number| number == 0,
        .number_string => |text| text.len == 0,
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

fn typeNumber(record_type: []const u8) ?u32 {
    if (std.mem.eql(u8, record_type, "A")) return 1;
    if (std.mem.eql(u8, record_type, "AAAA")) return 28;
    if (std.mem.eql(u8, record_type, "TXT")) return type_txt;
    return null;
}

fn domainUsable(domain: Domain, logger: ?*Logger) bool {
    if (!valueIsEmptyId(domain.quoteDomainId)) {
        if (logger) |log| {
            log.err("DNSLA: domain {s} is a referenced domain", .{domain.domain});
        }
        return false;
    }
    if (domain.state != 1) {
        if (logger) |log| {
            log.err("DNSLA: domain {s} state is {d}, not active", .{ domain.domain, domain.state });
        }
        return false;
    }
    if (domain.nsState != 1) {
        if (logger) |log| {
            log.warn("DNSLA: domain {s} NS state is {d}; updates may not be authoritative", .{
                domain.domain, domain.nsState,
            });
        }
    }
    return true;
}

fn listDomains(api: *Api, alloc: Allocator) ![]const Domain {
    var domains: std.ArrayList(Domain) = .empty;
    var page: u64 = 1;
    var collected: u64 = 0;
    while (page <= 1000) : (page += 1) {
        const path = try std.fmt.allocPrint(
            alloc,
            "/api/domainList?pageIndex={d}&pageSize={d}",
            .{ page, page_size },
        );
        const response = try api.sendChecked(.GET, path, null, "list domains");
        const parsed = try parseJson(DomainResponse, alloc, response.body);
        const data = parsed.data orelse return error.DnslaUnexpectedResponse;
        for (data.results) |domain| {
            try domains.append(alloc, domain);
        }
        collected += data.results.len;
        if (data.results.len == 0 or collected >= data.total) break;
    }
    return domains.toOwnedSlice(alloc);
}

fn selectZone(
    alloc: Allocator,
    fqdn: []const u8,
    configured_zone: ?[]const u8,
    domains: []const Domain,
    logger: ?*Logger,
) !ZoneRef {
    if (configured_zone) |zone_name| {
        const wanted = try common.normalizeName(alloc, zone_name);
        for (domains) |domain| {
            const name = try common.normalizeName(alloc, domain.domain);
            if (!std.mem.eql(u8, name, wanted)) continue;
            if (!domainUsable(domain, logger)) {
                if (!valueIsEmptyId(domain.quoteDomainId)) return error.DnslaReferencedDomain;
                return error.DnslaDomainNotActive;
            }
            const id = (try valueToString(alloc, domain.id)) orelse
                return error.DnslaUnexpectedResponse;
            return .{ .id = id, .fqdn = name };
        }
        return error.DnslaZoneNotFound;
    }
    var best: ?Domain = null;
    var best_fqdn: []const u8 = "";
    for (domains) |domain| {
        const name = try common.normalizeName(alloc, domain.domain);
        if (!common.zoneMatches(fqdn, name)) continue;
        if (best == null or name.len > best_fqdn.len) {
            best = domain;
            best_fqdn = name;
        }
    }
    if (best) |domain| {
        if (!domainUsable(domain, logger)) {
            if (!valueIsEmptyId(domain.quoteDomainId)) return error.DnslaReferencedDomain;
            return error.DnslaDomainNotActive;
        }
        const id = (try valueToString(alloc, domain.id)) orelse
            return error.DnslaUnexpectedResponse;
        return .{ .id = id, .fqdn = best_fqdn };
    }
    return error.DnslaZoneNotFound;
}

fn listRecords(
    api: *Api,
    alloc: Allocator,
    domain_id: []const u8,
    record_type_number: u32,
) ![]const Record {
    var records: std.ArrayList(Record) = .empty;
    var page: u64 = 1;
    var collected: u64 = 0;
    while (page <= 1000) : (page += 1) {
        const path = try std.fmt.allocPrint(
            alloc,
            "/api/recordList?pageIndex={d}&pageSize={d}&domainId={s}&type={d}",
            .{ page, page_size, domain_id, record_type_number },
        );
        const response = try api.sendChecked(.GET, path, null, "list DNS records");
        const parsed = try parseJson(RecordResponse, alloc, response.body);
        const data = parsed.data orelse return error.DnslaUnexpectedResponse;
        for (data.results) |record| {
            try records.append(alloc, record);
        }
        collected += data.results.len;
        if (data.results.len == 0 or collected >= data.total) break;
    }
    return records.toOwnedSlice(alloc);
}

fn createRecord(
    api: *Api,
    alloc: Allocator,
    domain_id: []const u8,
    type_number: u32,
    host: []const u8,
    ip: []const u8,
    ttl: u32,
) !void {
    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"domainId\":\"{s}\",\"type\":{d},\"host\":\"{s}\",\"data\":\"{s}\",\"ttl\":{d}}}",
        .{ domain_id, type_number, host, ip, ttl },
    );
    _ = try api.sendChecked(.POST, "/api/record", body, "create DNS record");
}

fn updateRecord(
    api: *Api,
    alloc: Allocator,
    record: Record,
    record_id: []const u8,
    host: []const u8,
    type_number: u32,
    ip: []const u8,
    ttl: u32,
) !void {
    var body: std.ArrayList(u8) = .empty;
    try body.appendSlice(alloc, try std.fmt.allocPrint(
        alloc,
        "{{\"id\":\"{s}\",\"type\":{d},\"host\":\"{s}\",\"data\":\"{s}\",\"ttl\":{d}",
        .{ record_id, type_number, host, ip, ttl },
    ));
    if (record.lineId) |value| {
        try body.appendSlice(alloc, try std.fmt.allocPrint(alloc, ",\"lineId\":\"{s}\"", .{value}));
    }
    if (record.groupId) |value| {
        try body.appendSlice(alloc, try std.fmt.allocPrint(alloc, ",\"groupId\":\"{s}\"", .{value}));
    }
    if (record.weight) |value| {
        try body.appendSlice(alloc, try std.fmt.allocPrint(alloc, ",\"weight\":{d}", .{value}));
    }
    try body.append(alloc, '}');
    _ = try api.sendChecked(.PUT, "/api/record", body.items, "update DNS record");
}

fn effectiveTxtTtl(requested: u32, min_ttl: u32) u32 {
    const base = if (requested == 0) default_ttl else requested;
    return @max(base, min_ttl);
}

fn isTxtMatch(record: Record, host: []const u8, value: []const u8) bool {
    if (record.type != type_txt) return false;
    if (record.system) return false;
    if (!hostMatches(record.host, host)) return false;
    const on_default_line = record.lineId == null or record.lineId.?.len == 0;
    if (!on_default_line) return false;
    return std.mem.eql(u8, txt.normalizeTxtContent(record.data), value);
}

fn fetchMinTtl(api: *Api, alloc: Allocator, domain_id: []const u8) !u32 {
    const path = try std.fmt.allocPrint(alloc, "/api/dnsMeasures?id={s}", .{domain_id});
    const response = try api.sendChecked(.GET, path, null, "read domain limits");
    const parsed = try parseJson(MeasuresResponse, alloc, response.body);
    const data = parsed.data orelse return error.DnslaUnexpectedResponse;
    return data.minTTL;
}

fn createTxtRecord(
    api: *Api,
    alloc: Allocator,
    domain_id: []const u8,
    host: []const u8,
    value: []const u8,
    ttl: u32,
) !void {
    const body = try std.json.Stringify.valueAlloc(
        alloc,
        TxtCreateRequest{
            .domainId = domain_id,
            .type = type_txt,
            .host = host,
            .data = value,
            .ttl = ttl,
            .groupId = "",
            .lineId = "",
        },
        .{},
    );
    _ = try api.sendChecked(.POST, "/api/record", body, "create TXT record");
}

fn deleteTxtRecord(api: *Api, alloc: Allocator, id: []const u8) !void {
    const path = try std.fmt.allocPrint(alloc, "/api/record?id={s}", .{id});
    _ = try api.sendChecked(.DELETE, path, null, "delete TXT record");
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
    const type_number = typeNumber(record_type) orelse return error.UnsupportedRecordType;
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    const record_id_override = provider_meta.credentialString(creds, "record_id");
    var api = try Api.init(entry, client, alloc, logger);
    const domains = try listDomains(&api, alloc);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = selectZone(alloc, domain, configured_zone, domains, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("DNSLA: failed to find zone for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const host = try common.relativeHost(alloc, domain, zone.fqdn);
        const records = listRecords(&api, alloc, zone.id, type_number) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("DNSLA: failed to list records for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };

        var matching: std.ArrayList(Record) = .empty;
        var active: std.ArrayList(Record) = .empty;
        for (records) |record| {
            if (record.type != type_number) continue;
            if (!hostMatches(record.host, host)) continue;
            if (record.lineId != null and record.lineId.?.len > 0) continue;
            if (record.system) continue;
            try matching.append(alloc, record);
            if (!record.disable) try active.append(alloc, record);
        }

        var target: ?Record = null;
        if (record_id_override) |wanted_id| {
            var found: ?Record = null;
            for (matching.items) |record| {
                const id = (try valueToString(alloc, record.id)) orelse
                    return error.DnslaUnexpectedResponse;
                if (std.mem.eql(u8, id, wanted_id)) {
                    found = record;
                    break;
                }
            }
            if (found) |record| {
                if (record.disable) {
                    outcome.failed += 1;
                    outcome.message = @errorName(error.DnslaRecordDisabled);
                    continue;
                }
                target = record;
            } else {
                outcome.failed += 1;
                outcome.message = @errorName(error.DnslaRecordIdNotFound);
                continue;
            }
        } else if (active.items.len == 0) {
            if (matching.items.len > 0) {
                outcome.failed += 1;
                outcome.message = @errorName(error.DnslaRecordDisabled);
                continue;
            }
            const ttl = if (entry.ttl > 0) entry.ttl else default_ttl;
            createRecord(&api, alloc, zone.id, type_number, host, ip, ttl) catch |err| {
                outcome.failed += 1;
                outcome.message = @errorName(err);
                if (logger) |log| {
                    log.err("DNSLA: failed to create {s} {s}: {s}", .{
                        record_type, domain, @errorName(err),
                    });
                }
                continue;
            };
            outcome.changed += 1;
            if (logger) |log| {
                log.info("DNSLA: created {s} {s} -> {s}", .{ record_type, domain, ip });
            }
            continue;
        } else if (active.items.len == 1) {
            target = active.items[0];
        } else {
            outcome.failed += 1;
            outcome.message = @errorName(error.DnslaMultipleRecords);
            if (logger) |log| {
                log.err("DNSLA: multiple {s} records for {s}; set record_id to choose one", .{
                    record_type, domain,
                });
            }
            continue;
        }

        const record = target.?;
        const record_id = (try valueToString(alloc, record.id)) orelse
            return error.DnslaUnexpectedResponse;
        const ttl = if (entry.ttl > 0)
            entry.ttl
        else if (record.ttl > 0)
            record.ttl
        else
            default_ttl;
        if (ipEqual(record.data, ip) and record.ttl == ttl) {
            outcome.unchanged += 1;
            continue;
        }
        updateRecord(&api, alloc, record, record_id, host, type_number, ip, ttl) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("DNSLA: failed to update {s} {s}: {s}", .{
                    record_type, domain, @errorName(err),
                });
            }
            continue;
        };
        outcome.changed += 1;
        if (logger) |log| {
            log.info("DNSLA: updated {s} {s} -> {s}", .{ record_type, domain, ip });
        }
    }

    common.finalize(&outcome);
    return outcome;
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    var api = try Api.init(context.entry, context.client, alloc, context.logger);
    const domains = try listDomains(&api, alloc);
    const zone = try selectZone(alloc, fqdn, configured_zone, domains, context.logger);
    const host = try common.relativeHost(alloc, fqdn, zone.fqdn);
    const records = try listRecords(&api, alloc, zone.id, type_txt);

    var disabled_match = false;
    for (records) |record| {
        if (!isTxtMatch(record, host, request.value)) continue;
        if (record.disable) {
            disabled_match = true;
            continue;
        }
        return .unchanged;
    }
    if (disabled_match) {
        if (context.logger) |log| {
            log.err("DNSLA: matching TXT record for {s} is disabled", .{fqdn});
        }
        return error.DnslaRecordDisabled;
    }

    const min_ttl = fetchMinTtl(&api, alloc, zone.id) catch |err| blk: {
        if (context.logger) |log| {
            log.warn("DNSLA: failed to read domain min TTL, using safe default: {s}", .{
                @errorName(err),
            });
        }
        break :blk default_ttl;
    };
    const ttl = effectiveTxtTtl(request.ttl_seconds, min_ttl);
    try createTxtRecord(&api, alloc, zone.id, host, request.value, ttl);
    if (context.logger) |log| {
        log.info("DNSLA: created TXT {s} (ttl {d})", .{ fqdn, ttl });
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const fqdn = try common.normalizeName(alloc, request.fqdn);
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    var api = try Api.init(context.entry, context.client, alloc, context.logger);
    const domains = try listDomains(&api, alloc);
    const zone = try selectZone(alloc, fqdn, configured_zone, domains, context.logger);
    const host = try common.relativeHost(alloc, fqdn, zone.fqdn);
    const records = try listRecords(&api, alloc, zone.id, type_txt);

    var removed = false;
    for (records) |record| {
        if (!isTxtMatch(record, host, request.value)) continue;
        const record_id = (try valueToString(alloc, record.id)) orelse
            return error.DnslaUnexpectedResponse;
        try deleteTxtRecord(&api, alloc, record_id);
        removed = true;
        if (context.logger) |log| {
            log.info("DNSLA: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "dnsla",
    .cap = .{
        .mode = .record,
        .supports_ttl = true,
        .ttl_min = 1,
        .ttl_max = 4294967295,
        .requires_zone = false,
        .needs_api_credentials = true,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "DNSLA type, host and ID helpers" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    try std.testing.expectEqual(@as(?u32, 1), typeNumber("A"));
    try std.testing.expectEqual(@as(?u32, 28), typeNumber("AAAA"));
    try std.testing.expectEqual(@as(?u32, 16), typeNumber("TXT"));
    try std.testing.expectEqual(@as(?u32, null), typeNumber("CNAME"));
    try std.testing.expect(hostMatches("", "@"));
    try std.testing.expect(hostMatches("@", "@"));
    try std.testing.expect(hostMatches("WWW", "www"));
    try std.testing.expectEqualStrings(
        "85371689655342080",
        (try valueToString(alloc, .{ .integer = 85371689655342080 })).?,
    );
    try std.testing.expect(valueIsEmptyId(.{ .string = "" }));
    try std.testing.expect(!valueIsEmptyId(.{ .string = "x" }));
    try std.testing.expect(ipEqual("2001:db8::1", "2001:DB8::1"));
}

test "DNSLA TXT capability, TTL floor and record matching" {
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 1), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 4294967295), txt_ops.cap.ttl_max);
    try std.testing.expect(!txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(0, 0));
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(0, 300));
    try std.testing.expectEqual(@as(u32, 900), effectiveTxtTtl(0, 900));
    try std.testing.expectEqual(@as(u32, 300), effectiveTxtTtl(60, 300));
    try std.testing.expectEqual(@as(u32, 1000), effectiveTxtTtl(1000, 300));
    try std.testing.expectEqual(@as(u32, 4294967295), effectiveTxtTtl(4294967295, 300));

    const record = Record{
        .id = .{ .string = "85394988049110016" },
        .host = "_acme-challenge",
        .type = 16,
        .data = "\"token\"",
        .lineId = "",
    };
    try std.testing.expect(isTxtMatch(record, "_acme-challenge", "token"));
    try std.testing.expect(!isTxtMatch(record, "_acme-challenge", "other"));
    var other_line = record;
    other_line.lineId = "line-1";
    try std.testing.expect(!isTxtMatch(other_line, "_acme-challenge", "token"));
    var system = record;
    system.system = true;
    try std.testing.expect(!isTxtMatch(system, "_acme-challenge", "token"));
    var other_type = record;
    other_type.type = 1;
    try std.testing.expect(!isTxtMatch(other_type, "_acme-challenge", "token"));
    var apex = record;
    apex.host = "";
    try std.testing.expect(isTxtMatch(apex, "@", "token"));
}
