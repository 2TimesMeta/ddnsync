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

const default_base = "https://esa.cn-hangzhou.aliyuncs.com";
const api_version = "2024-09-10";
const default_ttl: u32 = 600;
const api_record_type = "A/AAAA";
const txt_record_type = "TXT";
const txt_max_ttl: u32 = 86400;
const page_size: u64 = 500;

const Header = struct {
    name: []const u8,
    value: []const u8,
};

const Site = struct {
    SiteId: i64 = 0,
    SiteName: []const u8 = "",
    AccessType: []const u8 = "",
    Status: []const u8 = "",
};

const SitesResponse = struct {
    RequestId: []const u8 = "",
    Code: []const u8 = "",
    Message: []const u8 = "",
    TotalCount: u64 = 0,
    PageNumber: u64 = 0,
    PageSize: u64 = 0,
    Sites: []const Site = &.{},
};

const RecordData = struct {
    Value: []const u8 = "",
};

const Record = struct {
    RecordId: i64 = 0,
    RecordName: []const u8 = "",
    RecordType: []const u8 = "",
    Ttl: u32 = 0,
    Proxied: bool = false,
    Data: RecordData = .{},
};

const RecordsResponse = struct {
    RequestId: []const u8 = "",
    Code: []const u8 = "",
    Message: []const u8 = "",
    TotalCount: u64 = 0,
    PageNumber: u64 = 0,
    PageSize: u64 = 0,
    Records: []const Record = &.{},
};

const CreateResponse = struct {
    RequestId: []const u8 = "",
    Code: []const u8 = "",
    Message: []const u8 = "",
    RecordId: i64 = 0,
};

const UpdateResponse = struct {
    RequestId: []const u8 = "",
    Code: []const u8 = "",
    Message: []const u8 = "",
};

const SiteRef = struct {
    id: i64,
    fqdn: []const u8,
};

const Merge = struct {
    value: []const u8,
    target_count: usize,
    target_matches: bool,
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
            return error.AliesaCredentialsRequired;
        const access_key_secret = provider_meta.credentialString(creds, "access_key_secret") orelse
            return error.AliesaCredentialsRequired;
        var base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse
                (if (provider_meta.credentialString(creds, "endpoint")) |endpoint|
                    try resolveEndpoint(alloc, endpoint)
                else
                    default_base),
            "/",
        );
        if (base.len == 0) base = default_base;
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

    fn send(
        self: *Api,
        action: []const u8,
        params: []const common.Param,
        method: std.http.Method,
    ) !http.Response {
        const query = try common.canonicalQuery(self.alloc, params);
        var nonce_bytes: [16]u8 = undefined;
        std.Io.random(self.io, &nonce_bytes);
        const nonce_hex = std.fmt.bytesToHex(nonce_bytes, .lower);
        const nonce = try self.alloc.dupe(u8, &nonce_hex);
        const empty_hash = try common.sha256Hex(self.alloc, "");

        var sign_buf: [7]Header = undefined;
        var sign_count: usize = 0;
        sign_buf[sign_count] = .{ .name = "host", .value = self.host };
        sign_count += 1;
        sign_buf[sign_count] = .{ .name = "x-acs-action", .value = action };
        sign_count += 1;
        sign_buf[sign_count] = .{ .name = "x-acs-content-sha256", .value = empty_hash };
        sign_count += 1;
        sign_buf[sign_count] = .{ .name = "x-acs-date", .value = self.date_text };
        sign_count += 1;
        sign_buf[sign_count] = .{ .name = "x-acs-signature-nonce", .value = nonce };
        sign_count += 1;
        sign_buf[sign_count] = .{ .name = "x-acs-version", .value = api_version };
        sign_count += 1;
        if (self.security_token) |token| {
            sign_buf[sign_count] = .{ .name = "x-acs-security-token", .value = token };
            sign_count += 1;
        }

        const authorization = try signV3(
            self.alloc,
            self.access_key_id,
            self.access_key_secret,
            @tagName(method),
            "/",
            query,
            sign_buf[0..sign_count],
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
            method,
            url,
            headers_buf[0..count],
            null,
        );
    }

    fn call(
        self: *Api,
        alloc: Allocator,
        action: []const u8,
        params: []const common.Param,
        method: std.http.Method,
        comptime T: type,
    ) !T {
        const response = try self.send(action, params, method);
        const parsed = parseJson(T, alloc, response.body) catch {
            if (self.logger) |log| {
                log.err("ESA HTTP {d} while {s}: {s}", .{
                    response.status, action, trimForLog(response.body),
                });
            }
            if (response.status < 200 or response.status >= 300) return error.AliesaHttpError;
            return error.AliesaUnexpectedResponse;
        };
        if (response.status < 200 or response.status >= 300) {
            if (self.logger) |log| {
                log.err("ESA HTTP {d} while {s}: {s} {s}", .{
                    response.status, action, parsed.Code, parsed.Message,
                });
            }
            return error.AliesaHttpError;
        }
        if (parsed.Code.len > 0) {
            if (self.logger) |log| {
                log.err("ESA API error while {s}: {s} {s}", .{
                    action, parsed.Code, parsed.Message,
                });
            }
            return error.AliesaApiError;
        }
        return parsed;
    }
};

fn resolveEndpoint(alloc: Allocator, endpoint: []const u8) ![]const u8 {
    if (std.mem.eql(u8, endpoint, "cn-hangzhou")) {
        return "https://esa.cn-hangzhou.aliyuncs.com";
    }
    if (std.mem.eql(u8, endpoint, "ap-southeast-1")) {
        return "https://esa.ap-southeast-1.aliyuncs.com";
    }
    if (std.mem.startsWith(u8, endpoint, "http://") or
        std.mem.startsWith(u8, endpoint, "https://"))
    {
        return endpoint;
    }
    return std.fmt.allocPrint(alloc, "https://{s}", .{endpoint});
}

fn trimForLog(body: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, body, " \t\r\n");
    if (trimmed.len <= 200) return trimmed;
    return trimmed[0..200];
}

fn parseJson(comptime T: type, alloc: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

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
    const string_to_sign = try std.fmt.allocPrint(alloc, "ACS3-HMAC-SHA256\n{s}", .{canonical_hash});
    const signature = try common.hmacSha256Hex(alloc, access_key_secret, string_to_sign);
    return std.fmt.allocPrint(
        alloc,
        "ACS3-HMAC-SHA256 Credential={s},SignedHeaders={s},Signature={s}",
        .{ access_key_id, signed_buf.items, signature },
    );
}

fn ipEqual(expected: []const u8, actual: []const u8) bool {
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        return std.ascii.eqlIgnoreCase(expected, actual);
    }
    return std.mem.eql(u8, expected, actual);
}

fn mergeData(
    alloc: Allocator,
    existing: []const u8,
    target_ipv6: bool,
    ip: []const u8,
) !Merge {
    var kept: std.ArrayList(u8) = .empty;
    var count: usize = 0;
    var matches = true;
    var iterator = std.mem.splitScalar(u8, existing, ',');
    while (iterator.next()) |raw| {
        const token = std.mem.trim(u8, raw, " \t\r\n");
        if (token.len == 0) continue;
        const is_ipv6 = std.mem.indexOfScalar(u8, token, ':') != null;
        if (is_ipv6 == target_ipv6) {
            count += 1;
            if (!ipEqual(token, ip)) matches = false;
            continue;
        }
        if (kept.items.len > 0) try kept.append(alloc, ',');
        try kept.appendSlice(alloc, token);
    }
    if (kept.items.len > 0) try kept.append(alloc, ',');
    try kept.appendSlice(alloc, ip);
    return .{
        .value = try kept.toOwnedSlice(alloc),
        .target_count = count,
        .target_matches = matches,
    };
}

fn selectSite(
    alloc: Allocator,
    fqdn: []const u8,
    configured_zone: ?[]const u8,
    sites: []const Site,
    logger: ?*Logger,
) !SiteRef {
    var selected: ?Site = null;
    var selected_name: []const u8 = "";
    if (configured_zone) |zone_name| {
        const wanted = try common.normalizeName(alloc, zone_name);
        for (sites) |site| {
            const name = try common.normalizeName(alloc, site.SiteName);
            if (!std.mem.eql(u8, name, wanted)) continue;
            if (!common.zoneMatches(fqdn, name)) return error.AliesaSiteMismatch;
            selected = site;
            selected_name = name;
            break;
        }
        if (selected == null) return error.AliesaSiteNotFound;
    } else {
        for (sites) |site| {
            const name = try common.normalizeName(alloc, site.SiteName);
            if (!common.zoneMatches(fqdn, name)) continue;
            if (selected == null or name.len > selected_name.len) {
                selected = site;
                selected_name = name;
            }
        }
        if (selected == null) return error.AliesaSiteNotFound;
    }
    const site = selected.?;
    if (!std.ascii.eqlIgnoreCase(site.AccessType, "NS")) {
        if (logger) |log| {
            log.err("ESA: site {s} access type is {s}, not NS", .{ selected_name, site.AccessType });
        }
        return error.AliesaCnameSiteUnsupported;
    }
    if (site.Status.len > 0 and !std.ascii.eqlIgnoreCase(site.Status, "active")) {
        if (logger) |log| {
            log.err("ESA: site {s} status is {s}, not active", .{ selected_name, site.Status });
        }
        return error.AliesaSiteInactive;
    }
    if (site.SiteId == 0) return error.AliesaUnexpectedResponse;
    return .{ .id = site.SiteId, .fqdn = selected_name };
}

fn listSites(api: *Api, alloc: Allocator) ![]const Site {
    var sites: std.ArrayList(Site) = .empty;
    var page: u64 = 1;
    var collected: u64 = 0;
    while (page <= 1000) : (page += 1) {
        const page_text = try std.fmt.allocPrint(alloc, "{d}", .{page});
        const size_text = try std.fmt.allocPrint(alloc, "{d}", .{page_size});
        const params = [_]common.Param{
            .{ .key = "PageNumber", .value = page_text },
            .{ .key = "PageSize", .value = size_text },
        };
        const response = try api.call(alloc, "ListSites", &params, .GET, SitesResponse);
        try sites.appendSlice(alloc, response.Sites);
        collected += response.Sites.len;
        if (response.Sites.len == 0) break;
        if (response.TotalCount > 0 and collected >= response.TotalCount) break;
        if (response.Sites.len < page_size) break;
    }
    return sites.toOwnedSlice(alloc);
}

fn listRecords(
    api: *Api,
    alloc: Allocator,
    site_id: i64,
    fqdn: []const u8,
) ![]const Record {
    var records: std.ArrayList(Record) = .empty;
    var page: u64 = 1;
    var collected: u64 = 0;
    while (page <= 1000) : (page += 1) {
        const site_text = try std.fmt.allocPrint(alloc, "{d}", .{site_id});
        const page_text = try std.fmt.allocPrint(alloc, "{d}", .{page});
        const size_text = try std.fmt.allocPrint(alloc, "{d}", .{page_size});
        const params = [_]common.Param{
            .{ .key = "SiteId", .value = site_text },
            .{ .key = "RecordName", .value = fqdn },
            .{ .key = "RecordMatchType", .value = "exact" },
            .{ .key = "Type", .value = api_record_type },
            .{ .key = "PageNumber", .value = page_text },
            .{ .key = "PageSize", .value = size_text },
        };
        const response = try api.call(alloc, "ListRecords", &params, .GET, RecordsResponse);
        for (response.Records) |record| {
            if (!std.ascii.eqlIgnoreCase(record.RecordName, fqdn)) continue;
            if (!std.ascii.eqlIgnoreCase(record.RecordType, api_record_type)) continue;
            try records.append(alloc, record);
        }
        const count = response.Records.len;
        collected += count;
        if (count == 0) break;
        if (response.TotalCount > 0 and collected >= response.TotalCount) break;
        if (count < page_size) break;
    }
    return records.toOwnedSlice(alloc);
}

fn dataJson(alloc: Allocator, value: []const u8) ![]u8 {
    return std.fmt.allocPrint(alloc, "{{\"Value\":\"{s}\"}}", .{value});
}

fn createRecord(
    api: *Api,
    alloc: Allocator,
    site_id: i64,
    fqdn: []const u8,
    ip: []const u8,
    ttl: u32,
) !void {
    const site_text = try std.fmt.allocPrint(alloc, "{d}", .{site_id});
    const ttl_text = try std.fmt.allocPrint(alloc, "{d}", .{ttl});
    const data = try dataJson(alloc, ip);
    const params = [_]common.Param{
        .{ .key = "SiteId", .value = site_text },
        .{ .key = "RecordName", .value = fqdn },
        .{ .key = "Type", .value = api_record_type },
        .{ .key = "Ttl", .value = ttl_text },
        .{ .key = "Proxied", .value = "false" },
        .{ .key = "Data", .value = data },
    };
    _ = try api.call(alloc, "CreateRecord", &params, .POST, CreateResponse);
}

fn updateRecord(
    api: *Api,
    alloc: Allocator,
    record: Record,
    ip: []const u8,
    ttl: u32,
    proxied: bool,
) !void {
    const id_text = try std.fmt.allocPrint(alloc, "{d}", .{record.RecordId});
    const ttl_text = try std.fmt.allocPrint(alloc, "{d}", .{ttl});
    const data = try dataJson(alloc, ip);
    const params = [_]common.Param{
        .{ .key = "RecordId", .value = id_text },
        .{ .key = "Type", .value = api_record_type },
        .{ .key = "Ttl", .value = ttl_text },
        .{ .key = "Proxied", .value = if (proxied) "true" else "false" },
        .{ .key = "Data", .value = data },
    };
    _ = try api.call(alloc, "UpdateRecord", &params, .POST, UpdateResponse);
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
    const target_ipv6 = if (std.mem.eql(u8, record_type, "A"))
        false
    else if (std.mem.eql(u8, record_type, "AAAA"))
        true
    else
        return error.UnsupportedRecordType;
    if (entry.ttl >= 2 and entry.ttl < 30) return error.AliesaInvalidTtl;
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    var api = try Api.init(entry, client, alloc, io, now, logger);
    const sites = try listSites(&api, alloc);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        const site = selectSite(alloc, domain, configured_zone, sites, logger) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("ESA: failed to find site for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        const records = listRecords(&api, alloc, site.id, domain) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("ESA: failed to list records for {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        if (records.len > 1) {
            outcome.failed += 1;
            outcome.message = @errorName(error.AliesaMultipleRecords);
            if (logger) |log| {
                log.err("ESA: multiple A/AAAA records for {s}", .{domain});
            }
            continue;
        }
        if (records.len == 0) {
            const ttl = if (entry.ttl > 0) entry.ttl else default_ttl;
            createRecord(&api, alloc, site.id, domain, ip, ttl) catch |err| {
                outcome.failed += 1;
                outcome.message = @errorName(err);
                if (logger) |log| {
                    log.err("ESA: failed to create {s} {s}: {s}", .{
                        record_type, domain, @errorName(err),
                    });
                }
                continue;
            };
            outcome.changed += 1;
            if (logger) |log| {
                log.info("ESA: created A/AAAA {s} -> {s}", .{ domain, ip });
            }
            continue;
        }

        const record = records[0];
        const merge = try mergeData(alloc, record.Data.Value, target_ipv6, ip);
        var ttl = if (entry.ttl > 0) entry.ttl else if (record.Ttl > 0) record.Ttl else default_ttl;
        if (record.Proxied) {
            if (entry.ttl > 0) {
                if (logger) |log| {
                    log.warn("ESA: record {s} is proxied; configured TTL is ignored", .{domain});
                }
            }
            ttl = if (record.Ttl > 0) record.Ttl else ttl;
        }
        if (merge.target_count == 1 and merge.target_matches and
            (record.Proxied or record.Ttl == ttl))
        {
            outcome.unchanged += 1;
            continue;
        }
        updateRecord(&api, alloc, record, merge.value, ttl, record.Proxied) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("ESA: failed to update {s} {s}: {s}", .{
                    record_type, domain, @errorName(err),
                });
            }
            continue;
        };
        outcome.changed += 1;
        if (logger) |log| {
            log.info("ESA: updated A/AAAA {s} -> {s}", .{ domain, merge.value });
        }
    }

    common.finalize(&outcome);
    return outcome;
}

fn effectiveTxtTtl(ttl: u32) u32 {
    if (ttl == 0) return default_ttl;
    if (ttl == 1) return 1;
    if (ttl < 30) return 30;
    return @min(ttl, txt_max_ttl);
}

fn txtCreateParams(
    site_id_text: []const u8,
    fqdn: []const u8,
    data: []const u8,
    ttl_text: []const u8,
) [6]common.Param {
    return .{
        .{ .key = "SiteId", .value = site_id_text },
        .{ .key = "RecordName", .value = fqdn },
        .{ .key = "Type", .value = txt_record_type },
        .{ .key = "Ttl", .value = ttl_text },
        .{ .key = "Proxied", .value = "false" },
        .{ .key = "Data", .value = data },
    };
}

fn deleteRecordParams(record_id_text: []const u8) [1]common.Param {
    return .{
        .{ .key = "RecordId", .value = record_id_text },
    };
}

const TxtData = struct {
    Value: []const u8,
};

fn txtDataJson(alloc: Allocator, value: []const u8) ![]u8 {
    return std.json.Stringify.valueAlloc(alloc, TxtData{ .Value = value }, .{});
}

fn txtRecordMatches(record: Record, fqdn: []const u8, value: []const u8) bool {
    if (!std.ascii.eqlIgnoreCase(record.RecordType, txt_record_type)) return false;
    if (!std.ascii.eqlIgnoreCase(record.RecordName, fqdn)) return false;
    return std.mem.eql(u8, txt.normalizeTxtContent(record.Data.Value), value);
}

fn requireTxtSite(site: Site, logger: ?*Logger) !void {
    if (!std.ascii.eqlIgnoreCase(site.AccessType, "NS")) {
        if (logger) |log| {
            log.err("ESA: site {s} access type is {s}, not NS", .{ site.SiteName, site.AccessType });
        }
        return error.AliesaCnameSiteUnsupported;
    }
    if (!std.ascii.eqlIgnoreCase(site.Status, "active")) {
        if (logger) |log| {
            log.err("ESA: site {s} status is {s}, not active", .{ site.SiteName, site.Status });
        }
        return error.AliesaSiteInactive;
    }
    if (site.SiteId == 0) return error.AliesaUnexpectedResponse;
}

fn selectTxtSite(
    alloc: Allocator,
    fqdn: []const u8,
    configured_zone: ?[]const u8,
    sites: []const Site,
    logger: ?*Logger,
) !SiteRef {
    const selected = try selectSite(alloc, fqdn, configured_zone, sites, logger);
    for (sites) |site| {
        if (site.SiteId != selected.id) continue;
        try requireTxtSite(site, logger);
        return selected;
    }
    return error.AliesaSiteNotFound;
}

fn listTxtRecords(
    api: *Api,
    alloc: Allocator,
    site_id: i64,
    fqdn: []const u8,
) ![]const Record {
    var records: std.ArrayList(Record) = .empty;
    var page: u64 = 1;
    var collected: u64 = 0;
    while (page <= 1000) : (page += 1) {
        const site_text = try std.fmt.allocPrint(alloc, "{d}", .{site_id});
        const page_text = try std.fmt.allocPrint(alloc, "{d}", .{page});
        const size_text = try std.fmt.allocPrint(alloc, "{d}", .{page_size});
        const params = [_]common.Param{
            .{ .key = "SiteId", .value = site_text },
            .{ .key = "RecordName", .value = fqdn },
            .{ .key = "RecordMatchType", .value = "exact" },
            .{ .key = "Type", .value = txt_record_type },
            .{ .key = "PageNumber", .value = page_text },
            .{ .key = "PageSize", .value = size_text },
        };
        const response = try api.call(alloc, "ListRecords", &params, .GET, RecordsResponse);
        for (response.Records) |record| {
            if (!std.ascii.eqlIgnoreCase(record.RecordName, fqdn)) continue;
            if (!std.ascii.eqlIgnoreCase(record.RecordType, txt_record_type)) continue;
            try records.append(alloc, record);
        }
        const count = response.Records.len;
        collected += count;
        if (count == 0) break;
        if (response.TotalCount > 0 and collected >= response.TotalCount) break;
        if (count < page_size) break;
    }
    return records.toOwnedSlice(alloc);
}

fn createTxtRecord(
    api: *Api,
    alloc: Allocator,
    site_id: i64,
    fqdn: []const u8,
    value: []const u8,
    ttl: u32,
) !void {
    const site_text = try std.fmt.allocPrint(alloc, "{d}", .{site_id});
    const ttl_text = try std.fmt.allocPrint(alloc, "{d}", .{ttl});
    const data = try txtDataJson(alloc, value);
    const params = txtCreateParams(site_text, fqdn, data, ttl_text);
    _ = try api.call(alloc, "CreateRecord", &params, .POST, CreateResponse);
}

fn deleteTxtRecord(api: *Api, alloc: Allocator, record_id: i64) !void {
    const id_text = try std.fmt.allocPrint(alloc, "{d}", .{record_id});
    const params = deleteRecordParams(id_text);
    _ = try api.call(alloc, "DeleteRecord", &params, .POST, UpdateResponse);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const alloc = context.allocator;
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const configured_zone = provider_meta.credentialString(creds, "zone");
    const fqdn = try common.normalizeName(alloc, request.fqdn);

    var api = try Api.init(context.entry, context.client, alloc, context.io, context.now, context.logger);
    const sites = try listSites(&api, alloc);
    const site = try selectTxtSite(alloc, fqdn, configured_zone, sites, context.logger);
    const records = try listTxtRecords(&api, alloc, site.id, fqdn);
    for (records) |record| {
        if (txtRecordMatches(record, fqdn, request.value)) return .unchanged;
    }

    try createTxtRecord(
        &api,
        alloc,
        site.id,
        fqdn,
        request.value,
        effectiveTxtTtl(request.ttl_seconds),
    );
    if (context.logger) |log| {
        log.info("ESA: created TXT {s}", .{fqdn});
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

    var api = try Api.init(context.entry, context.client, alloc, context.io, context.now, context.logger);
    const sites = try listSites(&api, alloc);
    const site = try selectTxtSite(alloc, fqdn, configured_zone, sites, context.logger);
    const records = try listTxtRecords(&api, alloc, site.id, fqdn);
    var removed = false;
    for (records) |record| {
        if (!txtRecordMatches(record, fqdn, request.value)) continue;
        try deleteTxtRecord(&api, alloc, record.RecordId);
        removed = true;
        if (context.logger) |log| {
            log.info("ESA: deleted TXT {s}", .{fqdn});
        }
    }
    return if (removed) .deleted else .missing;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "aliesa",
    .cap = .{
        .mode = .record,
        .supports_ttl = true,
        .ttl_min = 1,
        .ttl_max = txt_max_ttl,
        .requires_zone = false,
        .needs_api_credentials = true,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "ESA merge preserves the other address family" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const first = try mergeData(alloc, "198.51.100.1,2001:db8::1", false, "203.0.113.7");
    try std.testing.expectEqualStrings("2001:db8::1,203.0.113.7", first.value);
    try std.testing.expectEqual(@as(usize, 1), first.target_count);
    try std.testing.expect(!first.target_matches);
    const second = try mergeData(alloc, "198.51.100.1,2001:db8::1", true, "2001:db8::7");
    try std.testing.expectEqualStrings("198.51.100.1,2001:db8::7", second.value);
    try std.testing.expectEqual(@as(usize, 1), second.target_count);
    try std.testing.expect(!second.target_matches);
    const noop = try mergeData(alloc, "198.51.100.1,2001:db8::7", true, "2001:db8::7");
    try std.testing.expectEqual(@as(usize, 1), noop.target_count);
    try std.testing.expect(noop.target_matches);
}

test "ESA endpoint resolution" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    try std.testing.expectEqualStrings(
        "https://esa.ap-southeast-1.aliyuncs.com",
        try resolveEndpoint(alloc, "ap-southeast-1"),
    );
    try std.testing.expectEqualStrings(
        "https://esa.example.com",
        try resolveEndpoint(alloc, "esa.example.com"),
    );
    try std.testing.expectEqualStrings(
        "http://127.0.0.1:9000",
        try resolveEndpoint(alloc, "http://127.0.0.1:9000"),
    );
}

test "ESA TXT capabilities, TTL clamp and record matching" {
    try std.testing.expectEqual(txt.TxtMode.record, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expect(!txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);
    try std.testing.expectEqual(@as(u32, 1), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 86400), txt_ops.cap.ttl_max);
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(0));
    try std.testing.expectEqual(@as(u32, 1), effectiveTxtTtl(1));
    try std.testing.expectEqual(@as(u32, 30), effectiveTxtTtl(2));
    try std.testing.expectEqual(@as(u32, 30), effectiveTxtTtl(30));
    try std.testing.expectEqual(@as(u32, 600), effectiveTxtTtl(600));
    try std.testing.expectEqual(@as(u32, 86400), effectiveTxtTtl(86400));
    try std.testing.expectEqual(@as(u32, 86400), effectiveTxtTtl(100000));

    const records = [_]Record{
        .{
            .RecordId = 1,
            .RecordName = "_acme-challenge.example.com",
            .RecordType = "TXT",
            .Data = .{ .Value = "other-token" },
        },
        .{
            .RecordId = 2,
            .RecordName = "_ACME-challenge.example.com",
            .RecordType = "txt",
            .Data = .{ .Value = "\"token\"" },
        },
        .{
            .RecordId = 3,
            .RecordName = "www.example.com",
            .RecordType = "TXT",
            .Data = .{ .Value = "token" },
        },
        .{
            .RecordId = 4,
            .RecordName = "_acme-challenge.example.com",
            .RecordType = "A/AAAA",
            .Data = .{ .Value = "token" },
        },
    };
    try std.testing.expect(!txtRecordMatches(
        records[0],
        "_acme-challenge.example.com",
        "token",
    ));
    try std.testing.expect(txtRecordMatches(
        records[1],
        "_acme-challenge.example.com",
        "token",
    ));
    try std.testing.expect(!txtRecordMatches(
        records[2],
        "_acme-challenge.example.com",
        "token",
    ));
    try std.testing.expect(!txtRecordMatches(
        records[3],
        "_acme-challenge.example.com",
        "token",
    ));
}

test "ESA TXT request parameter construction" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const data = try txtDataJson(alloc, "token\"with\\escapes");
    try std.testing.expectEqualStrings(
        "{\"Value\":\"token\\\"with\\\\escapes\"}",
        data,
    );

    const create = txtCreateParams(
        "1234567890123",
        "_acme-challenge.example.com",
        data,
        "600",
    );
    try std.testing.expectEqualStrings("SiteId", create[0].key);
    try std.testing.expectEqualStrings("1234567890123", create[0].value);
    try std.testing.expectEqualStrings("RecordName", create[1].key);
    try std.testing.expectEqualStrings("_acme-challenge.example.com", create[1].value);
    try std.testing.expectEqualStrings("Type", create[2].key);
    try std.testing.expectEqualStrings("TXT", create[2].value);
    try std.testing.expectEqualStrings("Ttl", create[3].key);
    try std.testing.expectEqualStrings("600", create[3].value);
    try std.testing.expectEqualStrings("Proxied", create[4].key);
    try std.testing.expectEqualStrings("false", create[4].value);
    try std.testing.expectEqualStrings("Data", create[5].key);
    try std.testing.expectEqualStrings(data, create[5].value);

    const del = deleteRecordParams("1234567890123");
    try std.testing.expectEqualStrings("RecordId", del[0].key);
    try std.testing.expectEqualStrings("1234567890123", del[0].value);
}

test "ESA TXT sites must be active NS sites" {
    try std.testing.expectError(
        error.AliesaCnameSiteUnsupported,
        requireTxtSite(.{
            .SiteId = 1,
            .SiteName = "example.com",
            .AccessType = "CNAME",
            .Status = "active",
        }, null),
    );
    try std.testing.expectError(
        error.AliesaSiteInactive,
        requireTxtSite(.{
            .SiteId = 1,
            .SiteName = "example.com",
            .AccessType = "NS",
            .Status = "",
        }, null),
    );
    try std.testing.expectError(
        error.AliesaSiteInactive,
        requireTxtSite(.{
            .SiteId = 1,
            .SiteName = "example.com",
            .AccessType = "NS",
            .Status = "pending",
        }, null),
    );
    try std.testing.expectError(
        error.AliesaUnexpectedResponse,
        requireTxtSite(.{
            .SiteId = 0,
            .SiteName = "example.com",
            .AccessType = "NS",
            .Status = "active",
        }, null),
    );
    try requireTxtSite(.{
        .SiteId = 1,
        .SiteName = "example.com",
        .AccessType = "NS",
        .Status = "active",
    }, null);
}
