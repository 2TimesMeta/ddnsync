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

const default_base = "https://alidns.aliyuncs.com";
const api_version = "2015-01-09";
const default_line = "default";
const txt_default_ttl: u32 = 600;
const txt_ttl_min: u32 = 1;
const txt_ttl_max: u32 = 86400;
const txt_value_max_len: usize = 512;

const Param = struct {
    key: []const u8,
    value: []const u8,
};

const Header = struct {
    name: []const u8,
    value: []const u8,
};

const Domain = struct {
    DomainName: []const u8 = "",
    PunyCode: []const u8 = "",
};

const DomainListResponse = struct {
    RequestId: []const u8 = "",
    Code: []const u8 = "",
    Message: []const u8 = "",
    TotalCount: u64 = 0,
    PageNumber: u64 = 0,
    PageSize: u64 = 0,
    Domains: struct {
        Domain: []const Domain = &.{},
    } = .{},
};

const Record = struct {
    RecordId: []const u8 = "",
    RR: []const u8 = "",
    Type: []const u8 = "",
    Value: []const u8 = "",
    TTL: u32 = 0,
    Line: []const u8 = "",
    Status: []const u8 = "",
    Locked: bool = false,
};

const RecordListResponse = struct {
    RequestId: []const u8 = "",
    Code: []const u8 = "",
    Message: []const u8 = "",
    TotalCount: u64 = 0,
    PageNumber: u64 = 0,
    PageSize: u64 = 0,
    DomainRecords: struct {
        Record: []const Record = &.{},
    } = .{},
};

const WriteResponse = struct {
    RequestId: []const u8 = "",
    Code: []const u8 = "",
    Message: []const u8 = "",
    RecordId: []const u8 = "",
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    io: std.Io,
    base: []const u8,
    host: []const u8,
    access_key_id: []const u8,
    access_key_secret: []const u8,
    security_token: ?[]const u8,
    date_text: []const u8,
    logger: ?*Logger,

    fn init(
        entry: *const config.DnsEntry,
        client: *std.http.Client,
        alloc: Allocator,
        io: std.Io,
        now: i64,
        logger: ?*Logger,
    ) !Api {
        const creds: *const std.json.ObjectMap = switch (entry.credentials) {
            .object => |*obj| obj,
            else => return error.InvalidCredentials,
        };
        const access_key_id = provider_meta.credentialString(creds, "access_key_id") orelse
            return error.AliyunCredentialsRequired;
        const access_key_secret = provider_meta.credentialString(creds, "access_key_secret") orelse
            return error.AliyunCredentialsRequired;
        const base = std.mem.trimEnd(u8, provider_meta.credentialString(creds, "api_base") orelse default_base, "/");
        const host = try http.hostHeader(alloc, base);
        var time_buf: [32]u8 = undefined;
        const date_text = try alloc.dupe(u8, util.formatUtc(now, &time_buf));
        return .{
            .alloc = alloc,
            .client = client,
            .io = io,
            .base = base,
            .host = host,
            .access_key_id = access_key_id,
            .access_key_secret = access_key_secret,
            .security_token = provider_meta.credentialString(creds, "security_token"),
            .date_text = date_text,
            .logger = logger,
        };
    }

    fn send(self: *Api, action: []const u8, params: []const Param) !http.Response {
        const query = try canonicalQuery(self.alloc, params);
        var nonce_bytes: [16]u8 = undefined;
        self.io.random(&nonce_bytes);
        const nonce_hex = std.fmt.bytesToHex(nonce_bytes, .lower);
        const nonce = try self.alloc.dupe(u8, &nonce_hex);
        const empty_hash = try common.sha256Hex(self.alloc, "");

        var sign_headers_buf: [7]Header = undefined;
        var sign_count: usize = 0;
        sign_headers_buf[sign_count] = .{ .name = "host", .value = self.host };
        sign_count += 1;
        sign_headers_buf[sign_count] = .{ .name = "x-acs-action", .value = action };
        sign_count += 1;
        sign_headers_buf[sign_count] = .{ .name = "x-acs-content-sha256", .value = empty_hash };
        sign_count += 1;
        sign_headers_buf[sign_count] = .{ .name = "x-acs-date", .value = self.date_text };
        sign_count += 1;
        sign_headers_buf[sign_count] = .{ .name = "x-acs-signature-nonce", .value = nonce };
        sign_count += 1;
        sign_headers_buf[sign_count] = .{ .name = "x-acs-version", .value = api_version };
        sign_count += 1;
        if (self.security_token) |token| {
            sign_headers_buf[sign_count] = .{ .name = "x-acs-security-token", .value = token };
            sign_count += 1;
        }

        const authorization = try signV3(
            self.alloc,
            self.access_key_id,
            self.access_key_secret,
            "POST",
            "/",
            query,
            sign_headers_buf[0..sign_count],
            "",
        );

        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        var headers_buf: [10]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "Authorization", .value = authorization };
        count += 1;
        headers_buf[count] = .{ .name = "x-acs-action", .value = action };
        count += 1;
        headers_buf[count] = .{ .name = "x-acs-content-sha256", .value = empty_hash };
        count += 1;
        headers_buf[count] = .{ .name = "x-acs-date", .value = self.date_text };
        count += 1;
        headers_buf[count] = .{ .name = "x-acs-signature-nonce", .value = nonce };
        count += 1;
        headers_buf[count] = .{ .name = "x-acs-version", .value = api_version };
        count += 1;
        if (self.security_token) |token| {
            headers_buf[count] = .{ .name = "x-acs-security-token", .value = token };
            count += 1;
        }
        headers_buf[count] = .{ .name = "Accept", .value = "application/json" };
        count += 1;
        headers_buf[count] = .{ .name = "User-Agent", .value = user_agent };
        count += 1;

        const url = if (query.len > 0)
            try std.fmt.allocPrint(self.alloc, "{s}/?{s}", .{ self.base, query })
        else
            try std.fmt.allocPrint(self.alloc, "{s}/", .{self.base});
        return http.request(
            self.client,
            self.alloc,
            .POST,
            url,
            headers_buf[0..count],
            null,
        );
    }
};

fn canonicalQuery(alloc: Allocator, params: []const Param) ![]u8 {
    const Encoded = struct {
        key: []const u8,
        value: []const u8,
    };
    var encoded = try alloc.alloc(Encoded, params.len);
    for (params, 0..) |param, index| {
        encoded[index] = .{
            .key = try common.percentEncode(alloc, param.key, false),
            .value = try common.percentEncode(alloc, param.value, false),
        };
    }
    std.mem.sort(Encoded, encoded, {}, struct {
        fn less(_: void, a: Encoded, b: Encoded) bool {
            const order = std.mem.order(u8, a.key, b.key);
            if (order == .lt) return true;
            if (order == .gt) return false;
            return std.mem.lessThan(u8, a.value, b.value);
        }
    }.less);

    var out: std.ArrayList(u8) = .empty;
    for (encoded, 0..) |item, index| {
        if (index > 0) try out.append(alloc, '&');
        try out.appendSlice(alloc, item.key);
        try out.append(alloc, '=');
        try out.appendSlice(alloc, item.value);
    }
    return out.toOwnedSlice(alloc);
}

/// Compute the ACS3-HMAC-SHA256 Authorization header. Header names must be
/// lowercase; this function sorts a copy so callers may pass them in any order.
fn signV3(
    alloc: Allocator,
    access_key_id: []const u8,
    access_key_secret: []const u8,
    method: []const u8,
    canonical_uri: []const u8,
    query: []const u8,
    headers: []const Header,
    payload: []const u8,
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
        if (index > 0) try signed_buf.append(alloc, ';');
        try signed_buf.appendSlice(alloc, header.name);
        try canonical_headers.appendSlice(alloc, header.name);
        try canonical_headers.append(alloc, ':');
        try canonical_headers.appendSlice(alloc, std.mem.trim(u8, header.value, " \t\r\n"));
        try canonical_headers.append(alloc, '\n');
    }
    const payload_hash = try common.sha256Hex(alloc, payload);
    const canonical_request = try std.fmt.allocPrint(
        alloc,
        "{s}\n{s}\n{s}\n{s}\n{s}\n{s}",
        .{ method, canonical_uri, query, canonical_headers.items, signed_buf.items, payload_hash },
    );
    const canonical_hash = try common.sha256Hex(alloc, canonical_request);
    const string_to_sign = try std.fmt.allocPrint(
        alloc,
        "ACS3-HMAC-SHA256\n{s}",
        .{canonical_hash},
    );
    const signature = try common.hmacSha256Hex(alloc, access_key_secret, string_to_sign);
    return std.fmt.allocPrint(
        alloc,
        "ACS3-HMAC-SHA256 Credential={s},SignedHeaders={s},Signature={s}",
        .{ access_key_id, signed_buf.items, signature },
    );
}

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn checkParsed(
    api: *Api,
    status: u16,
    action: []const u8,
    parsed: anytype,
) !void {
    if (status < 200 or status >= 300) {
        if (api.logger) |log| {
            if (parsed.Code.len > 0) {
                log.err("Alibaba Cloud DNS error while {s}: {s} {s}", .{
                    action, parsed.Code, parsed.Message,
                });
            } else {
                log.err("Alibaba Cloud DNS HTTP {d} while {s}", .{ status, action });
            }
        }
        return error.AliyunHttpError;
    }
    if (parsed.Code.len > 0) {
        if (api.logger) |log| {
            log.err("Alibaba Cloud DNS error while {s}: {s} {s}", .{
                action, parsed.Code, parsed.Message,
            });
        }
        return error.AliyunApiError;
    }
}

fn loadDomains(api: *Api, alloc: Allocator) ![]const []const u8 {
    var zones: std.ArrayList([]const u8) = .empty;
    var page: u64 = 1;
    var pages: usize = 0;
    while (pages < 100) : (pages += 1) {
        const page_text = try std.fmt.allocPrint(alloc, "{d}", .{page});
        const params = [_]Param{
            .{ .key = "PageNumber", .value = page_text },
            .{ .key = "PageSize", .value = "100" },
        };
        const response = try api.send("DescribeDomains", &params);
        const parsed = parseJson(DomainListResponse, alloc, response.body) catch |err| {
            if (api.logger) |log| {
                log.err("Alibaba Cloud DNS HTTP {d} while DescribeDomains", .{response.status});
            }
            return err;
        };
        try checkParsed(api, response.status, "DescribeDomains", parsed);
        for (parsed.Domains.Domain) |domain| {
            const name = if (domain.PunyCode.len > 0) domain.PunyCode else domain.DomainName;
            if (name.len == 0) continue;
            try zones.append(alloc, try common.normalizeName(alloc, name));
        }
        const count = parsed.Domains.Domain.len;
        if (count == 0) break;
        if (parsed.TotalCount > 0 and page * 100 >= parsed.TotalCount) break;
        if (count < 100) break;
        page += 1;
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
        if (!common.zoneMatches(domain, normalized)) return error.AliyunZoneMismatch;
        return normalized;
    }
    var best: ?[]const u8 = null;
    for (zones) |zone| {
        if (common.zoneMatches(domain, zone) and (best == null or zone.len > best.?.len)) {
            best = zone;
        }
    }
    if (best) |zone| return zone;
    return error.AliyunZoneNotFound;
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
    while (pages < 1000) : (pages += 1) {
        const page_text = try std.fmt.allocPrint(alloc, "{d}", .{page});
        const params = [_]Param{
            .{ .key = "DomainName", .value = zone },
            .{ .key = "RRKeyWord", .value = host },
            .{ .key = "TypeKeyWord", .value = record_type },
            .{ .key = "Line", .value = default_line },
            .{ .key = "PageNumber", .value = page_text },
            .{ .key = "PageSize", .value = "500" },
        };
        const response = try api.send("DescribeDomainRecords", &params);
        const parsed = parseJson(RecordListResponse, alloc, response.body) catch |err| {
            if (api.logger) |log| {
                log.err("Alibaba Cloud DNS HTTP {d} while DescribeDomainRecords", .{response.status});
            }
            return err;
        };
        try checkParsed(api, response.status, "DescribeDomainRecords", parsed);

        for (parsed.DomainRecords.Record) |record| {
            if (!std.ascii.eqlIgnoreCase(record.RR, host)) continue;
            if (!std.ascii.eqlIgnoreCase(record.Type, record_type)) continue;
            if (!std.mem.eql(u8, record.Line, default_line)) continue;
            matched += 1;

            const target_ttl: u32 = if (ttl > 0) ttl else record.TTL;
            if (ipEqual(record.Value, ip) and (ttl == 0 or record.TTL == ttl)) continue;
            const ttl_text = try std.fmt.allocPrint(alloc, "{d}", .{target_ttl});
            var fields: std.ArrayList(Param) = .empty;
            try fields.append(alloc, .{ .key = "RecordId", .value = record.RecordId });
            try fields.append(alloc, .{ .key = "RR", .value = record.RR });
            try fields.append(alloc, .{ .key = "Type", .value = record.Type });
            try fields.append(alloc, .{ .key = "Value", .value = ip });
            if (target_ttl > 0) {
                try fields.append(alloc, .{ .key = "TTL", .value = ttl_text });
            }
            try fields.append(alloc, .{ .key = "Line", .value = record.Line });
            const update_response = try api.send("UpdateDomainRecord", fields.items);
            const updated = parseJson(WriteResponse, alloc, update_response.body) catch |err| {
                if (api.logger) |log| {
                    log.err("Alibaba Cloud DNS HTTP {d} while UpdateDomainRecord", .{update_response.status});
                }
                return err;
            };
            try checkParsed(api, update_response.status, "UpdateDomainRecord", updated);
            changed = true;
            if (logger) |log| {
                log.info("Alibaba Cloud DNS: updated {s} {s} -> {s}", .{
                    record_type, host, ip,
                });
            }
        }

        const count = parsed.DomainRecords.Record.len;
        if (count == 0) break;
        if (parsed.TotalCount > 0 and page * 500 >= parsed.TotalCount) break;
        if (count < 500) break;
        page += 1;
    }

    if (matched > 0) return changed;

    var fields: std.ArrayList(Param) = .empty;
    try fields.append(alloc, .{ .key = "DomainName", .value = zone });
    try fields.append(alloc, .{ .key = "RR", .value = host });
    try fields.append(alloc, .{ .key = "Type", .value = record_type });
    try fields.append(alloc, .{ .key = "Value", .value = ip });
    try fields.append(alloc, .{ .key = "Line", .value = default_line });
    if (ttl > 0) {
        try fields.append(alloc, .{
            .key = "TTL",
            .value = try std.fmt.allocPrint(alloc, "{d}", .{ttl}),
        });
    }
    const create_response = try api.send("AddDomainRecord", fields.items);
    const created = parseJson(WriteResponse, alloc, create_response.body) catch |err| {
        if (api.logger) |log| {
            log.err("Alibaba Cloud DNS HTTP {d} while AddDomainRecord", .{create_response.status});
        }
        return err;
    };
    try checkParsed(api, create_response.status, "AddDomainRecord", created);
    if (logger) |log| {
        log.info("Alibaba Cloud DNS: created {s} {s} -> {s}", .{ record_type, host, ip });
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
    if (family.domains.len == 0) return .{ .kind = .unchanged };
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    var api = try Api.init(entry, client, alloc, io, now, logger);
    var zones: []const []const u8 = &.{};
    if (configured_zone == null) {
        zones = try loadDomains(&api, alloc);
    }
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const zone = pickZone(alloc, domain, configured_zone, zones) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Alibaba Cloud DNS: failed to find zone for {s}: {s}", .{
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
                log.err("Alibaba Cloud DNS: failed to update {s} {s}: {s}", .{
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
    if (!std.ascii.eqlIgnoreCase(record.RR, host)) return false;
    if (!std.ascii.eqlIgnoreCase(record.Type, "TXT")) return false;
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
    var zones: []const []const u8 = &.{};
    if (configured_zone == null) {
        zones = try loadDomains(api, alloc);
    }
    return pickZone(alloc, fqdn, configured_zone, zones);
}

/// List TXT records for one host on the default line. Records on other lines
/// are excluded both by the query and by the client-side filter, so a cleanup
/// can never delete them.
fn listTxtRecords(
    api: *Api,
    alloc: Allocator,
    zone: []const u8,
    host: []const u8,
) ![]Record {
    var records: std.ArrayList(Record) = .empty;
    var page: u64 = 1;
    var pages: usize = 0;
    while (pages < 1000) : (pages += 1) {
        const page_text = try std.fmt.allocPrint(alloc, "{d}", .{page});
        const params = [_]Param{
            .{ .key = "DomainName", .value = zone },
            .{ .key = "RRKeyWord", .value = host },
            .{ .key = "TypeKeyWord", .value = "TXT" },
            .{ .key = "Line", .value = default_line },
            .{ .key = "PageNumber", .value = page_text },
            .{ .key = "PageSize", .value = "500" },
        };
        const response = try api.send("DescribeDomainRecords", &params);
        const parsed = parseJson(RecordListResponse, alloc, response.body) catch |err| {
            if (api.logger) |log| {
                log.err("Alibaba Cloud DNS HTTP {d} while DescribeDomainRecords", .{response.status});
            }
            return err;
        };
        try checkParsed(api, response.status, "DescribeDomainRecords", parsed);
        for (parsed.DomainRecords.Record) |record| {
            if (!std.ascii.eqlIgnoreCase(record.RR, host)) continue;
            if (!std.ascii.eqlIgnoreCase(record.Type, "TXT")) continue;
            if (!std.mem.eql(u8, record.Line, default_line)) continue;
            try records.append(alloc, record);
        }
        const count = parsed.DomainRecords.Record.len;
        if (count == 0) break;
        if (parsed.TotalCount > 0 and page * 500 >= parsed.TotalCount) break;
        if (count < 500) break;
        page += 1;
    }
    return records.toOwnedSlice(alloc);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    if (request.value.len > txt_value_max_len) return error.AliyunTxtValueTooLong;
    var api = try Api.init(
        context.entry,
        context.client,
        context.allocator,
        context.io,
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

    var fields: std.ArrayList(Param) = .empty;
    try fields.append(context.allocator, .{ .key = "DomainName", .value = zone });
    try fields.append(context.allocator, .{ .key = "RR", .value = host });
    try fields.append(context.allocator, .{ .key = "Type", .value = "TXT" });
    try fields.append(context.allocator, .{ .key = "Value", .value = request.value });
    try fields.append(context.allocator, .{ .key = "Line", .value = default_line });
    try fields.append(context.allocator, .{
        .key = "TTL",
        .value = try std.fmt.allocPrint(
            context.allocator,
            "{d}",
            .{effectiveTxtTtl(request.ttl_seconds)},
        ),
    });
    const response = try api.send("AddDomainRecord", fields.items);
    const created = parseJson(WriteResponse, context.allocator, response.body) catch |err| {
        if (context.logger) |log| {
            log.err("Alibaba Cloud DNS HTTP {d} while AddDomainRecord", .{response.status});
        }
        return err;
    };
    try checkParsed(&api, response.status, "AddDomainRecord", created);
    if (context.logger) |log| {
        log.info("Alibaba Cloud DNS: created TXT {s}", .{fqdn});
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    var api = try Api.init(
        context.entry,
        context.client,
        context.allocator,
        context.io,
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
        const params = [_]Param{
            .{ .key = "RecordId", .value = record.RecordId },
        };
        const response = try api.send("DeleteDomainRecord", &params);
        const deleted = parseJson(WriteResponse, context.allocator, response.body) catch |err| {
            if (context.logger) |log| {
                log.err("Alibaba Cloud DNS HTTP {d} while DeleteDomainRecord", .{response.status});
            }
            return err;
        };
        try checkParsed(&api, response.status, "DeleteDomainRecord", deleted);
        removed = true;
        if (context.logger) |log| {
            log.info("Alibaba Cloud DNS: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "aliyun",
    .cap = .{
        .mode = .record,
        .supports_ttl = true,
        .ttl_min = txt_ttl_min,
        .ttl_max = txt_ttl_max,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "ACS3 matches the official generic vector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const headers = [_]Header{
        .{ .name = "host", .value = "ecs.cn-shanghai.aliyuncs.com" },
        .{ .name = "x-acs-action", .value = "RunInstances" },
        .{ .name = "x-acs-content-sha256", .value = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        .{ .name = "x-acs-date", .value = "2023-10-26T10:22:32Z" },
        .{ .name = "x-acs-signature-nonce", .value = "3156853299f313e23d1673dc12e1703d" },
        .{ .name = "x-acs-version", .value = "2014-05-26" },
    };
    const auth = try signV3(
        arena.allocator(),
        "YourAccessKeyId",
        "YourAccessKeySecret",
        "POST",
        "/",
        "ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd&RegionId=cn-shanghai",
        &headers,
        "",
    );
    try std.testing.expectEqualStrings(
        "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0",
        auth,
    );
}

test "Alidns query-only ACS3 vector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const query = try canonicalQuery(alloc, &.{
        .{ .key = "DomainName", .value = "example.com" },
        .{ .key = "PageSize", .value = "500" },
        .{ .key = "RRKeyWord", .value = "www" },
        .{ .key = "TypeKeyWord", .value = "A" },
    });
    try std.testing.expectEqualStrings(
        "DomainName=example.com&PageSize=500&RRKeyWord=www&TypeKeyWord=A",
        query,
    );
    const headers = [_]Header{
        .{ .name = "host", .value = "alidns.aliyuncs.com" },
        .{ .name = "x-acs-action", .value = "DescribeDomainRecords" },
        .{ .name = "x-acs-content-sha256", .value = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        .{ .name = "x-acs-date", .value = "2026-12-26T00:00:00Z" },
        .{ .name = "x-acs-signature-nonce", .value = "00000000-0000-4000-8000-000000000001" },
        .{ .name = "x-acs-version", .value = "2015-01-09" },
    };
    const auth = try signV3(
        alloc,
        "testid",
        "testsecret",
        "POST",
        "/",
        query,
        &headers,
        "",
    );
    try std.testing.expectEqualStrings(
        "ACS3-HMAC-SHA256 Credential=testid,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=1dadf44b2ab9e44efaf6a14720d6bf8f99ee92d8e516bde26493c666ad5ae803",
        auth,
    );
}

test "aliyun TXT capabilities and TTL fallback" {
    try std.testing.expectEqualStrings("aliyun", txt_ops.provider);
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 1), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 86400), txt_ops.cap.ttl_max);
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(600));
    try std.testing.expectEqual(@as(u32, 1), effectiveTxtTtl(1));
    try std.testing.expectEqual(@as(u32, 86400), effectiveTxtTtl(200000));
}

test "aliyun TXT parsing matches only the exact default-line value" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const body =
        \\{"TotalCount":3,"DomainRecords":{"Record":[{"RecordId":"1","RR":"_acme-challenge","Type":"TXT","Value":"\"token-a\"","TTL":600,"Line":"default"},{"RecordId":"2","RR":"_acme-challenge","Type":"TXT","Value":"token-a","TTL":600,"Line":"telecom"},{"RecordId":"3","RR":"_acme-challenge","Type":"TXT","Value":"token-b","TTL":600,"Line":"default"}]}}
    ;
    const list = try parseJson(RecordListResponse, alloc, body);
    try std.testing.expect(txtRecordMatches(list.DomainRecords.Record[0], "_acme-challenge", "token-a"));
    try std.testing.expect(!txtRecordMatches(list.DomainRecords.Record[1], "_acme-challenge", "token-a"));
    try std.testing.expect(!txtRecordMatches(list.DomainRecords.Record[2], "_acme-challenge", "token-a"));
    try std.testing.expect(txtRecordMatches(list.DomainRecords.Record[2], "_acme-challenge", "token-b"));
}
