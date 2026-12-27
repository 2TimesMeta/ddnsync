const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;
const txt = @import("dns_txt.zig");

const default_base = "https://api.v2.rainyun.com";
const default_ttl: u32 = 300;
const txt_min_ttl: u32 = 60;
const txt_max_ttl: u32 = 28800;
const domain_page_size: u64 = 100;
const record_page_size: u64 = 100;

const Domain = struct {
    id: u64 = 0,
    domain: []const u8 = "",
    status: []const u8 = "",
    is_default_nameservers: ?bool = null,
};

const DomainPage = struct {
    TotalRecords: u64 = 0,
    Records: []const Domain = &.{},
};

const Record = struct {
    record_id: u64 = 0,
    host: []const u8 = "",
    value: []const u8 = "",
    type: []const u8 = "",
    ttl: u32 = 0,
    line: []const u8 = "DEFAULT",
    is_pause: bool = false,
    level: i64 = 10,
};

const RecordPage = struct {
    TotalRecords: u64 = 0,
    Records: []const Record = &.{},
};

const Envelope = struct {
    code: i64 = 0,
    message: []const u8 = "",
};

const DomainResponse = struct {
    code: i64 = 0,
    message: []const u8 = "",
    data: ?DomainPage = null,
};

const RecordResponse = struct {
    code: i64 = 0,
    message: []const u8 = "",
    data: ?RecordPage = null,
};

const WriteResponse = struct {
    code: i64 = 0,
    message: []const u8 = "",
};

const ZoneRef = struct {
    id: u64,
    fqdn: []const u8,
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    auth_name: []const u8,
    auth_value: []const u8,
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
            return error.RainyunCredentialsRequired;
        const is_pat = std.mem.startsWith(u8, api_key, "rainyun_pat_");
        const auth_value = if (is_pat)
            try std.fmt.allocPrint(alloc, "Bearer {s}", .{api_key})
        else
            api_key;
        const base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse default_base,
            "/",
        );
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .auth_name = if (is_pat) "Authorization" else "X-Api-Key",
            .auth_value = auth_value,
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
        headers_buf[count] = .{ .name = self.auth_name, .value = self.auth_value };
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

    fn check(self: *Api, response: http.Response, action: []const u8) !void {
        var code: ?i64 = null;
        var message: []const u8 = "";
        if (response.body.len > 0) {
            if (parseJson(Envelope, self.alloc, response.body)) |envelope| {
                code = envelope.code;
                message = envelope.message;
            } else |_| {}
        }
        if (response.status < 200 or response.status >= 300) {
            if (self.logger) |log| {
                log.err("Rainyun HTTP {d} while {s}: code={?d} {s}", .{
                    response.status, action, code, message,
                });
            }
            return error.RainyunHttpError;
        }
        if (code) |business_code| {
            if (business_code != 200) {
                if (self.logger) |log| {
                    log.err("Rainyun API error while {s}: code={d} {s}", .{
                        action, business_code, message,
                    });
                }
                return error.RainyunApiError;
            }
        } else {
            if (self.logger) |log| {
                log.err("Rainyun returned an unexpected response while {s}", .{action});
            }
            return error.RainyunUnexpectedResponse;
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

fn effectiveTtl(entry_ttl: u32, current_ttl: u32) u32 {
    if (entry_ttl > 0) return entry_ttl;
    if (current_ttl > 0) return current_ttl;
    return default_ttl;
}

fn listDomains(api: *Api, alloc: Allocator) ![]const Domain {
    var domains: std.ArrayList(Domain) = .empty;
    var page: u64 = 1;
    var collected: u64 = 0;
    while (page <= 1000) : (page += 1) {
        const options_json = try std.fmt.allocPrint(
            alloc,
            "{{\"page\":{d},\"perPage\":{d}}}",
            .{ page, domain_page_size },
        );
        const options = try common.percentEncode(alloc, options_json, false);
        const path = try std.fmt.allocPrint(alloc, "/product/domain/?options={s}", .{options});
        const response = try api.sendChecked(.GET, path, null, "list domains");
        const parsed = try parseJson(DomainResponse, alloc, response.body);
        const data = parsed.data orelse return error.RainyunUnexpectedResponse;
        for (data.Records) |domain| {
            try domains.append(alloc, domain);
        }
        collected += data.Records.len;
        if (data.Records.len == 0 or collected >= data.TotalRecords) break;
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
            if (domain.is_default_nameservers == false) {
                if (logger) |log| {
                    log.err("Rainyun: {s} does not use default nameservers", .{name});
                }
                return error.RainyunNameserverNotDefault;
            }
            return .{ .id = domain.id, .fqdn = name };
        }
        return error.RainyunZoneNotFound;
    }
    var best: ?ZoneRef = null;
    var best_default_nameservers = true;
    for (domains) |domain| {
        const name = try common.normalizeName(alloc, domain.domain);
        if (!common.zoneMatches(fqdn, name)) continue;
        if (best == null or name.len > best.?.fqdn.len) {
            best = .{ .id = domain.id, .fqdn = name };
            best_default_nameservers = domain.is_default_nameservers != false;
        }
    }
    if (best) |zone| {
        if (!best_default_nameservers) {
            if (logger) |log| {
                log.err("Rainyun: {s} does not use default nameservers", .{zone.fqdn});
            }
            return error.RainyunNameserverNotDefault;
        }
        return zone;
    }
    return error.RainyunZoneNotFound;
}

fn listRecords(
    api: *Api,
    alloc: Allocator,
    domain_id: u64,
    logger: ?*Logger,
) ![]const Record {
    var records: std.ArrayList(Record) = .empty;
    var page: u64 = 1;
    var collected: u64 = 0;
    while (page <= 1000) : (page += 1) {
        const path = try std.fmt.allocPrint(
            alloc,
            "/product/domain/{d}/dns?page_no={d}&limit={d}",
            .{ domain_id, page, record_page_size },
        );
        const response = api.sendChecked(.GET, path, null, "list DNS records") catch |err| {
            if (logger) |log| {
                log.err("Rainyun: failed to list records for domain {d}: {s}", .{ domain_id, @errorName(err) });
            }
            return err;
        };
        const parsed = try parseJson(RecordResponse, alloc, response.body);
        const data = parsed.data orelse return error.RainyunUnexpectedResponse;
        for (data.Records) |record| {
            try records.append(alloc, record);
        }
        collected += data.Records.len;
        if (data.Records.len == 0 or collected >= data.TotalRecords) break;
    }
    return records.toOwnedSlice(alloc);
}

fn createRecord(
    api: *Api,
    alloc: Allocator,
    domain_id: u64,
    host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
) !void {
    const path = try std.fmt.allocPrint(alloc, "/product/domain/{d}/dns", .{domain_id});
    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"host\":\"{s}\",\"type\":\"{s}\",\"value\":\"{s}\",\"line\":\"DEFAULT\",\"ttl\":{d},\"level\":10}}",
        .{ host, record_type, ip, ttl },
    );
    _ = try api.sendChecked(.POST, path, body, "create DNS record");
}

fn updateRecord(
    api: *Api,
    alloc: Allocator,
    domain_id: u64,
    record: Record,
    host: []const u8,
    record_type: []const u8,
    ip: []const u8,
    ttl: u32,
) !void {
    const path = try std.fmt.allocPrint(alloc, "/product/domain/{d}/dns", .{domain_id});
    const level = if (record.level >= 1 and record.level <= 100) record.level else 10;
    const line = if (record.line.len > 0) record.line else "DEFAULT";
    const body = try std.fmt.allocPrint(
        alloc,
        "{{\"record_id\":{d},\"host\":\"{s}\",\"type\":\"{s}\",\"value\":\"{s}\",\"line\":\"{s}\",\"ttl\":{d},\"level\":{d}}}",
        .{ record.record_id, host, record_type, ip, line, ttl, level },
    );
    _ = try api.sendChecked(.PATCH, path, body, "update DNS record");
}

fn deleteRecord(
    api: *Api,
    alloc: Allocator,
    domain_id: u64,
    record_id: u64,
) !void {
    if (record_id == 0) return error.RainyunUnexpectedResponse;
    const path = try std.fmt.allocPrint(alloc, "/product/domain/{d}/dns/", .{domain_id});
    const body = try std.fmt.allocPrint(alloc, "{{\"record_id\":{d}}}", .{record_id});
    _ = try api.sendChecked(.DELETE, path, body, "delete DNS record");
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
    const domains = try listDomains(&api, alloc);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = selectZone(alloc, domain, configured_zone, domains, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Rainyun: failed to find zone for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const host = try common.relativeHost(alloc, domain, zone.fqdn);
        const records = listRecords(&api, alloc, zone.id, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            continue;
        };

        var active: std.ArrayList(Record) = .empty;
        var paused = false;
        for (records) |record| {
            if (!std.ascii.eqlIgnoreCase(record.type, record_type)) continue;
            if (!std.ascii.eqlIgnoreCase(record.line, "DEFAULT")) continue;
            if (!hostMatches(record.host, host)) continue;
            if (record.is_pause) {
                paused = true;
            } else {
                try active.append(alloc, record);
            }
        }

        if (active.items.len == 0) {
            if (paused) {
                outcome.failed += 1;
                outcome.message = @errorName(error.RainyunPausedRecord);
                if (logger) |log| {
                    log.err("Rainyun: matching record for {s} {s} is paused", .{ record_type, domain });
                }
                continue;
            }
            const ttl = if (entry.ttl > 0) entry.ttl else default_ttl;
            createRecord(&api, alloc, zone.id, host, record_type, ip, ttl) catch |err| {
                outcome.failed += 1;
                outcome.message = @errorName(err);
                if (logger) |log| {
                    log.err("Rainyun: failed to create {s} {s}: {s}", .{
                        record_type, domain, @errorName(err),
                    });
                }
                continue;
            };
            outcome.changed += 1;
            if (logger) |log| {
                log.info("Rainyun: created {s} {s} -> {s}", .{ record_type, domain, ip });
            }
            continue;
        }

        if (active.items.len > 1) {
            if (logger) |log| {
                log.warn("Rainyun: updating {d} DEFAULT records for {s} {s}", .{
                    active.items.len, record_type, domain,
                });
            }
        }
        var changed = false;
        var failed = false;
        for (active.items) |record| {
            const ttl = effectiveTtl(entry.ttl, record.ttl);
            if (ipEqual(record.value, ip) and (entry.ttl == 0 or record.ttl == ttl)) continue;
            updateRecord(&api, alloc, zone.id, record, host, record_type, ip, ttl) catch |err| {
                failed = true;
                outcome.message = @errorName(err);
                if (logger) |log| {
                    log.err("Rainyun: failed to update {s} {s}: {s}", .{
                        record_type, domain, @errorName(err),
                    });
                }
                break;
            };
            changed = true;
            if (logger) |log| {
                log.info("Rainyun: updated {s} {s} -> {s}", .{ record_type, domain, ip });
            }
        }
        if (failed) {
            outcome.failed += 1;
        } else if (changed) {
            outcome.changed += 1;
        } else {
            outcome.unchanged += 1;
        }
    }

    common.finalize(&outcome);
    return outcome;
}

fn effectiveTxtTtl(ttl: u32) u32 {
    if (ttl == 0) return default_ttl;
    return @min(@max(ttl, txt_min_ttl), txt_max_ttl);
}

fn isTxtMatch(record: Record, host: []const u8, value: []const u8) bool {
    if (!std.ascii.eqlIgnoreCase(record.type, "TXT")) return false;
    if (!std.ascii.eqlIgnoreCase(record.line, "DEFAULT")) return false;
    if (!hostMatches(record.host, host)) return false;
    return std.mem.eql(u8, txt.normalizeTxtContent(record.value), value);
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
    const records = try listRecords(&api, alloc, zone.id, context.logger);

    var paused_match = false;
    for (records) |record| {
        if (!isTxtMatch(record, host, request.value)) continue;
        if (record.is_pause) {
            paused_match = true;
            continue;
        }
        return .unchanged;
    }
    if (paused_match) {
        if (context.logger) |log| {
            log.err("Rainyun: matching TXT record for {s} is paused", .{fqdn});
        }
        return error.RainyunPausedRecord;
    }

    const ttl = effectiveTxtTtl(request.ttl_seconds);
    try createRecord(&api, alloc, zone.id, host, "TXT", request.value, ttl);
    if (context.logger) |log| {
        log.info("Rainyun: created TXT {s}", .{fqdn});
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
    const records = try listRecords(&api, alloc, zone.id, context.logger);

    var removed = false;
    for (records) |record| {
        if (!isTxtMatch(record, host, request.value)) continue;
        try deleteRecord(&api, alloc, zone.id, record.record_id);
        removed = true;
        if (context.logger) |log| {
            log.info("Rainyun: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "rainyun",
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

test "Rainyun host, IP and TTL helpers" {
    try std.testing.expect(hostMatches("", "@"));
    try std.testing.expect(hostMatches("@", "@"));
    try std.testing.expect(hostMatches("WWW", "www"));
    try std.testing.expect(!hostMatches("www.example.com", "www"));
    try std.testing.expect(ipEqual("2001:db8::1", "2001:DB8::1"));
    try std.testing.expectEqual(@as(u32, 300), effectiveTtl(0, 0));
    try std.testing.expectEqual(@as(u32, 600), effectiveTtl(0, 600));
    try std.testing.expectEqual(@as(u32, 3600), effectiveTtl(3600, 600));
}

test "Rainyun TXT capability, TTL clamp and record matching" {
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 60), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 28800), txt_ops.cap.ttl_max);
    try std.testing.expect(!txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);
    try std.testing.expectEqual(@as(u32, 300), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 60), effectiveTxtTtl(10));
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(600));
    try std.testing.expectEqual(@as(u32, 28800), effectiveTxtTtl(100000));

    const record = Record{
        .record_id = 42,
        .host = "_acme-challenge",
        .value = "\"token-1\"",
        .type = "TXT",
        .line = "DEFAULT",
    };
    try std.testing.expect(isTxtMatch(record, "_acme-challenge", "token-1"));
    try std.testing.expect(!isTxtMatch(record, "_acme-challenge", "token-2"));
    var other_line = record;
    other_line.line = "LTEL";
    try std.testing.expect(!isTxtMatch(other_line, "_acme-challenge", "token-1"));
    var other_type = record;
    other_type.type = "A";
    try std.testing.expect(!isTxtMatch(other_type, "_acme-challenge", "token-1"));
    try std.testing.expect(!isTxtMatch(record, "_acme-challenge.www", "token-1"));
}

test "Rainyun PAT and API key authentication modes stay compatible" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    defer client.deinit();

    const pat_entry = config.DnsEntry{
        .credentials = try parseJson(
            std.json.Value,
            alloc,
            "{\"api_key\":\"rainyun_pat_example\"}",
        ),
    };
    const pat = try Api.init(&pat_entry, &client, alloc, null);
    try std.testing.expectEqualStrings("Authorization", pat.auth_name);
    try std.testing.expectEqualStrings("Bearer rainyun_pat_example", pat.auth_value);

    const key_entry = config.DnsEntry{
        .credentials = try parseJson(
            std.json.Value,
            alloc,
            "{\"api_key\":\"legacy-api-key\"}",
        ),
    };
    const key = try Api.init(&key_entry, &client, alloc, null);
    try std.testing.expectEqualStrings("X-Api-Key", key.auth_name);
    try std.testing.expectEqualStrings("legacy-api-key", key.auth_value);
}
