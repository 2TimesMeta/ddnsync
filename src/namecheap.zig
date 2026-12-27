const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const txt = @import("dns_txt.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://dynamicdns.park-your-domain.com/update";

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    password: []const u8,
    zone: []const u8,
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
        const password = provider_meta.credentialString(creds, "ddns_password") orelse
            return error.NamecheapCredentialsRequired;
        const raw_zone = provider_meta.credentialString(creds, "zone") orelse
            return error.NamecheapZoneRequired;
        const base = std.mem.trimEnd(
            u8,
            provider_meta.credentialString(creds, "api_base") orelse default_base,
            "/",
        );
        return .{
            .alloc = alloc,
            .client = client,
            .base = base,
            .password = password,
            .zone = std.mem.trimEnd(u8, raw_zone, "."),
            .logger = logger,
        };
    }

    fn update(self: *Api, host: []const u8, ip: []const u8) !void {
        const query = try common.formEncode(self.alloc, &.{
            .{ .key = "host", .value = host },
            .{ .key = "domain", .value = self.zone },
            .{ .key = "password", .value = self.password },
            .{ .key = "ip", .value = ip },
        });
        const separator = if (std.mem.indexOfScalar(u8, self.base, '?') != null) "&" else "?";
        const url = try std.fmt.allocPrint(self.alloc, "{s}{s}{s}", .{
            self.base, separator, query,
        });
        const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
        const response = try http.request(
            self.client,
            self.alloc,
            .GET,
            url,
            &.{
                .{ .name = "Accept", .value = "text/xml, application/xml, */*" },
                .{ .name = "User-Agent", .value = user_agent },
            },
            null,
        );
        try self.checkResponse(response);
    }

    fn checkResponse(self: *Api, response: http.Response) !void {
        if (response.status < 200 or response.status >= 300) {
            if (self.logger) |log| {
                log.err("Namecheap HTTP {d}: {s}", .{
                    response.status, trimForLog(response.body),
                });
            }
            return error.NamecheapHttpError;
        }
        const err_count_text = (try extractTagValue(self.alloc, response.body, "errcount")) orelse {
            if (self.logger) |log| {
                log.err("Namecheap response did not contain ErrCount: {s}", .{
                    trimForLog(response.body),
                });
            }
            return error.NamecheapUnexpectedResponse;
        };
        const err_count = std.fmt.parseInt(
            u32,
            std.mem.trim(u8, err_count_text, " \t\r\n"),
            10,
        ) catch {
            if (self.logger) |log| {
                log.err("Namecheap returned an invalid ErrCount", .{});
            }
            return error.NamecheapUnexpectedResponse;
        };
        if (err_count > 0) {
            const detail = (try extractTagValue(self.alloc, response.body, "err1")) orelse
                "未知错误";
            if (self.logger) |log| {
                log.err("Namecheap DDNS error: {s}", .{detail});
            }
            return error.NamecheapApiError;
        }
        if (try extractTagValue(self.alloc, response.body, "done")) |done| {
            const trimmed = std.mem.trim(u8, done, " \t\r\n");
            if (std.ascii.eqlIgnoreCase(trimmed, "false")) {
                if (self.logger) |log| {
                    log.err("Namecheap DDNS response reported Done=false", .{});
                }
                return error.NamecheapApiError;
            }
        }
    }
};

fn trimForLog(body: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, body, " \t\r\n");
    if (trimmed.len <= 200) return trimmed;
    return trimmed[0..200];
}

fn extractTagValue(alloc: Allocator, xml: []const u8, tag_lower: []const u8) !?[]const u8 {
    const lower_xml = try std.ascii.allocLowerString(alloc, xml);
    const open_marker = try std.fmt.allocPrint(alloc, "<{s}", .{tag_lower});
    const close_marker = try std.fmt.allocPrint(alloc, "</{s}", .{tag_lower});
    var offset: usize = 0;
    while (true) {
        const open_pos = std.mem.indexOfPos(u8, lower_xml, offset, open_marker) orelse return null;
        const after_tag = open_pos + open_marker.len;
        if (after_tag >= lower_xml.len) return null;
        const ch = lower_xml[after_tag];
        if (!(ch == '>' or ch == ' ' or ch == '\t' or ch == '\n' or ch == '\r' or ch == '/')) {
            offset = after_tag;
            continue;
        }
        const gt = std.mem.indexOfScalarPos(u8, lower_xml, after_tag, '>') orelse return null;
        if (gt > open_pos and lower_xml[gt - 1] == '/') return "";
        const close_pos = std.mem.indexOfPos(u8, lower_xml, gt + 1, close_marker) orelse return null;
        return std.mem.trim(u8, xml[gt + 1 .. close_pos], " \t\r\n");
    }
}

fn hostForRequest(
    alloc: Allocator,
    raw_domain: []const u8,
    raw_zone: []const u8,
    normalized_domain: []const u8,
    normalized_zone: []const u8,
) ![]const u8 {
    if (std.mem.eql(u8, normalized_domain, normalized_zone)) return "@";
    const domain_trimmed = std.mem.trimEnd(u8, raw_domain, ".");
    const zone_trimmed = std.mem.trimEnd(u8, raw_zone, ".");
    if (domain_trimmed.len > zone_trimmed.len + 1 and
        domain_trimmed[domain_trimmed.len - zone_trimmed.len - 1] == '.' and
        std.ascii.eqlIgnoreCase(
            domain_trimmed[domain_trimmed.len - zone_trimmed.len ..],
            zone_trimmed,
        ))
    {
        return alloc.dupe(u8, domain_trimmed[0 .. domain_trimmed.len - zone_trimmed.len - 1]);
    }
    return common.relativeHost(alloc, normalized_domain, normalized_zone);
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
    if (!std.mem.eql(u8, record_type, "A")) return error.NamecheapIpv6Unsupported;
    const creds: *const std.json.ObjectMap = switch (entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const raw_zone = provider_meta.credentialString(creds, "zone") orelse
        return error.NamecheapZoneRequired;
    const normalized_zone = try common.normalizeName(alloc, raw_zone);
    var api = try Api.init(entry, client, alloc, logger);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        if (!common.zoneMatches(domain, normalized_zone)) {
            outcome.failed += 1;
            outcome.message = @errorName(error.NamecheapZoneMismatch);
            if (logger) |log| {
                log.err("Namecheap: {s} is not under configured zone {s}", .{ domain, normalized_zone });
            }
            continue;
        }
        const host = try hostForRequest(alloc, raw_domain, raw_zone, domain, normalized_zone);
        if (host.len == 0) {
            outcome.failed += 1;
            outcome.message = @errorName(error.NamecheapZoneMismatch);
            continue;
        }
        api.update(host, ip) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Namecheap: failed to update {s}: {s}", .{ domain, @errorName(err) });
            }
            continue;
        };
        outcome.changed += 1;
        if (logger) |log| {
            log.info("Namecheap: set A {s} -> {s}", .{ domain, ip });
        }
    }

    common.finalize(&outcome);
    return outcome;
}

// ---------------------------------------------------------------------------
// TXT records through the XML API (getHosts / setHosts)
// ---------------------------------------------------------------------------

const txt_api_endpoint = "https://api.namecheap.com/xml.response";
const txt_ttl_min: u32 = 60;
const txt_ttl_max: u32 = 60000;
const txt_default_ttl: u32 = 60;

const TxtCredentials = struct {
    api_user: []const u8,
    api_key: []const u8,
    user_name: []const u8,
    client_ip: []const u8,
};

const TxtZone = struct {
    sld: []const u8,
    tld: []const u8,
    root: []const u8,
    derived_split: bool = false,
    multi_level_risk: bool = false,
};

const TxtHost = struct {
    name: []const u8,
    record_type: []const u8,
    address: []const u8,
    mx_pref: ?[]const u8 = null,
    ttl: ?[]const u8 = null,
};

const TxtHosts = struct {
    domain: []const u8 = "",
    email_type: ?[]const u8 = null,
    hosts: []const TxtHost = &.{},
};

const TxtPrepared = struct {
    credentials: TxtCredentials,
    zone: TxtZone,
    host: []const u8,
    fqdn: []const u8,
};

const XmlElement = struct {
    attrs: []const u8,
    content: []const u8,
    next_pos: usize,
};

fn xmlIsSpace(ch: u8) bool {
    return ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n';
}

fn xmlIsNameChar(ch: u8) bool {
    return (ch >= 'A' and ch <= 'Z') or
        (ch >= 'a' and ch <= 'z') or
        (ch >= '0' and ch <= '9') or
        ch == '_' or ch == '-' or ch == ':' or ch == '.';
}

/// Minimal XML element scanner for the flat responses returned by Namecheap.
/// It matches tag names case-insensitively and only needs attribute values and
/// the raw text content between the opening and closing tag.
fn xmlFindElement(xml: []const u8, from: usize, tag: []const u8) ?XmlElement {
    var i = from;
    while (i < xml.len) {
        const lt = std.mem.indexOfScalarPos(u8, xml, i, '<') orelse return null;
        i = lt + 1;
        if (i >= xml.len) return null;
        const marker = xml[i];
        if (marker == '/' or marker == '!' or marker == '?') continue;
        var name_end = i;
        while (name_end < xml.len and xmlIsNameChar(xml[name_end])) : (name_end += 1) {}
        if (!std.ascii.eqlIgnoreCase(xml[i..name_end], tag)) continue;

        var j = name_end;
        var quote: u8 = 0;
        while (j < xml.len) : (j += 1) {
            const ch = xml[j];
            if (quote != 0) {
                if (ch == quote) quote = 0;
            } else if (ch == '"' or ch == '\'') {
                quote = ch;
            } else if (ch == '>') {
                break;
            }
        }
        if (j >= xml.len) return null;
        const gt = j;
        var attrs_end = gt;
        var self_closing = false;
        var scan = gt;
        while (scan > name_end) {
            scan -= 1;
            if (xmlIsSpace(xml[scan])) continue;
            if (xml[scan] == '/') {
                self_closing = true;
                attrs_end = scan;
            }
            break;
        }
        const attrs = xml[name_end..attrs_end];
        if (self_closing) return .{ .attrs = attrs, .content = "", .next_pos = gt + 1 };

        var cursor = gt + 1;
        while (cursor < xml.len) {
            const close_lt = std.mem.indexOfScalarPos(u8, xml, cursor, '<') orelse break;
            cursor = close_lt + 1;
            if (cursor >= xml.len) break;
            if (xml[cursor] != '/') continue;
            cursor += 1;
            var close_name_end = cursor;
            while (close_name_end < xml.len and xmlIsNameChar(xml[close_name_end])) : (close_name_end += 1) {}
            if (!std.ascii.eqlIgnoreCase(xml[cursor..close_name_end], tag)) continue;
            const close_gt = std.mem.indexOfScalarPos(u8, xml, close_name_end, '>') orelse return null;
            return .{
                .attrs = attrs,
                .content = xml[gt + 1 .. close_lt],
                .next_pos = close_gt + 1,
            };
        }
        return null;
    }
    return null;
}

fn xmlAttr(alloc: Allocator, attrs: []const u8, name: []const u8) !?[]const u8 {
    var i: usize = 0;
    while (i < attrs.len) {
        while (i < attrs.len and xmlIsSpace(attrs[i])) : (i += 1) {}
        if (i >= attrs.len) break;
        const name_start = i;
        while (i < attrs.len and !xmlIsSpace(attrs[i]) and attrs[i] != '=' and attrs[i] != '/') : (i += 1) {}
        const attr_name = attrs[name_start..i];
        while (i < attrs.len and xmlIsSpace(attrs[i])) : (i += 1) {}
        var raw_value: []const u8 = "";
        if (i < attrs.len and attrs[i] == '=') {
            i += 1;
            while (i < attrs.len and xmlIsSpace(attrs[i])) : (i += 1) {}
            if (i < attrs.len and (attrs[i] == '"' or attrs[i] == '\'')) {
                const quote = attrs[i];
                i += 1;
                const value_start = i;
                while (i < attrs.len and attrs[i] != quote) : (i += 1) {}
                raw_value = attrs[value_start..i];
                if (i < attrs.len) i += 1;
            } else {
                const value_start = i;
                while (i < attrs.len and !xmlIsSpace(attrs[i])) : (i += 1) {}
                raw_value = attrs[value_start..i];
            }
        }
        if (std.ascii.eqlIgnoreCase(attr_name, name)) {
            return try xmlDecodeEntities(alloc, raw_value);
        }
        if (i == name_start) i += 1;
    }
    return null;
}

fn xmlAppendCodepoint(alloc: Allocator, out: *std.ArrayList(u8), codepoint: u21) !void {
    if (codepoint <= 0x7F) {
        try out.append(alloc, @intCast(codepoint));
    } else if (codepoint <= 0x7FF) {
        try out.append(alloc, @intCast(0xC0 | (codepoint >> 6)));
        try out.append(alloc, @intCast(0x80 | (codepoint & 0x3F)));
    } else if (codepoint <= 0xFFFF) {
        try out.append(alloc, @intCast(0xE0 | (codepoint >> 12)));
        try out.append(alloc, @intCast(0x80 | ((codepoint >> 6) & 0x3F)));
        try out.append(alloc, @intCast(0x80 | (codepoint & 0x3F)));
    } else {
        try out.append(alloc, @intCast(0xF0 | (codepoint >> 18)));
        try out.append(alloc, @intCast(0x80 | ((codepoint >> 12) & 0x3F)));
        try out.append(alloc, @intCast(0x80 | ((codepoint >> 6) & 0x3F)));
        try out.append(alloc, @intCast(0x80 | (codepoint & 0x3F)));
    }
}

fn xmlDecodeEntities(alloc: Allocator, input: []const u8) ![]u8 {
    if (std.mem.indexOfScalar(u8, input, '&') == null) return alloc.dupe(u8, input);
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < input.len) {
        if (input[i] != '&') {
            try out.append(alloc, input[i]);
            i += 1;
            continue;
        }
        const semi = std.mem.indexOfScalarPos(u8, input, i + 1, ';');
        if (semi == null or semi.? - i > 12) {
            try out.append(alloc, input[i]);
            i += 1;
            continue;
        }
        const entity = input[i + 1 .. semi.?];
        var decoded = true;
        if (std.mem.eql(u8, entity, "amp")) {
            try out.append(alloc, '&');
        } else if (std.mem.eql(u8, entity, "lt")) {
            try out.append(alloc, '<');
        } else if (std.mem.eql(u8, entity, "gt")) {
            try out.append(alloc, '>');
        } else if (std.mem.eql(u8, entity, "quot")) {
            try out.append(alloc, '"');
        } else if (std.mem.eql(u8, entity, "apos")) {
            try out.append(alloc, '\'');
        } else if (entity.len >= 2 and entity[0] == '#') {
            const hex = entity[1] == 'x' or entity[1] == 'X';
            const digits = if (hex) entity[2..] else entity[1..];
            const parsed: ?u21 = if (digits.len == 0)
                null
            else if (hex)
                (std.fmt.parseInt(u21, digits, 16) catch null)
            else
                (std.fmt.parseInt(u21, digits, 10) catch null);
            if (parsed == null or parsed.? > 0x10FFFF or (parsed.? >= 0xD800 and parsed.? <= 0xDFFF)) {
                decoded = false;
            } else {
                try xmlAppendCodepoint(alloc, &out, parsed.?);
            }
        } else {
            decoded = false;
        }
        if (!decoded) {
            try out.append(alloc, input[i]);
            i += 1;
            continue;
        }
        i = semi.? + 1;
    }
    return out.toOwnedSlice(alloc);
}

fn xmlElementText(alloc: Allocator, xml: []const u8, tag: []const u8) !?[]const u8 {
    const element = xmlFindElement(xml, 0, tag) orelse return null;
    return try xmlDecodeEntities(alloc, element.content);
}

fn xmlUnwrapCdata(content: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, content, " \t\r\n");
    if (std.mem.startsWith(u8, trimmed, "<![CDATA[") and std.mem.endsWith(u8, trimmed, "]]>")) {
        return trimmed[9 .. trimmed.len - 3];
    }
    return content;
}

fn txtContainsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn txtIsDecimal(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    return true;
}

fn txtClassifyApiError(number: ?[]const u8, message: []const u8) anyerror {
    if (number) |num| {
        const trimmed = std.mem.trim(u8, num, " \t\r\n");
        if (std.mem.eql(u8, trimmed, "3013288") or std.mem.eql(u8, trimmed, "4013288")) {
            return error.NamecheapRecordLimit;
        }
    }
    if (txtContainsIgnoreCase(message, "whitelist") or
        txtContainsIgnoreCase(message, "white list") or
        txtContainsIgnoreCase(message, "client ip") or
        txtContainsIgnoreCase(message, "invalid request ip") or
        txtContainsIgnoreCase(message, "invalid ip") or
        txtContainsIgnoreCase(message, "ip not allowed") or
        txtContainsIgnoreCase(message, "ip address is not"))
    {
        return error.NamecheapIpNotWhitelisted;
    }
    if (txtContainsIgnoreCase(message, "too many records") or
        txtContainsIgnoreCase(message, "record limit") or
        txtContainsIgnoreCase(message, "maximum number of records"))
    {
        return error.NamecheapRecordLimit;
    }
    if (txtContainsIgnoreCase(message, "api key") or
        txtContainsIgnoreCase(message, "apikey") or
        txtContainsIgnoreCase(message, "api user") or
        txtContainsIgnoreCase(message, "apiuser") or
        txtContainsIgnoreCase(message, "user name") or
        txtContainsIgnoreCase(message, "username") or
        txtContainsIgnoreCase(message, "invalid key") or
        txtContainsIgnoreCase(message, "access has not been enabled") or
        txtContainsIgnoreCase(message, "authentication") or
        txtContainsIgnoreCase(message, "invalid credentials"))
    {
        return error.NamecheapCredentialsRejected;
    }
    if (txtContainsIgnoreCase(message, "domain not found") or
        txtContainsIgnoreCase(message, "not associated with your account") or
        txtContainsIgnoreCase(message, "edit permission") or
        txtContainsIgnoreCase(message, "not using proper dns") or
        txtContainsIgnoreCase(message, "not using our dns") or
        txtContainsIgnoreCase(message, "cannot complete this command") or
        txtContainsIgnoreCase(message, "not supported") or
        txtContainsIgnoreCase(message, "not eligible"))
    {
        return error.NamecheapDomainNotEligible;
    }
    if (txtContainsIgnoreCase(message, "rate limit") or
        txtContainsIgnoreCase(message, "too many requests") or
        txtContainsIgnoreCase(message, "throttl") or
        txtContainsIgnoreCase(message, "quota"))
    {
        return error.NamecheapRateLimited;
    }
    return error.NamecheapApiError;
}

fn txtCleanCredential(creds: *const std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = provider_meta.credentialString(creds, key) orelse return null;
    const trimmed = std.mem.trim(u8, value, " \t\r\n");
    if (trimmed.len == 0) return null;
    return trimmed;
}

fn txtRequireCredentials(creds: *const std.json.ObjectMap) !TxtCredentials {
    const api_user = txtCleanCredential(creds, "api_user") orelse
        return error.NamecheapApiCredentialsRequired;
    const api_key = txtCleanCredential(creds, "api_key") orelse
        return error.NamecheapApiCredentialsRequired;
    const user_name = txtCleanCredential(creds, "user_name") orelse
        return error.NamecheapApiCredentialsRequired;
    const client_ip = txtCleanCredential(creds, "client_ip") orelse
        return error.NamecheapApiCredentialsRequired;
    return .{
        .api_user = api_user,
        .api_key = api_key,
        .user_name = user_name,
        .client_ip = client_ip,
    };
}

fn txtCleanLabel(value: ?[]const u8) ?[]const u8 {
    const raw = value orelse return null;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n.");
    if (trimmed.len == 0) return null;
    return trimmed;
}

fn txtNormalizeDomain(alloc: Allocator, raw: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n.");
    return common.lowerAscii(alloc, trimmed);
}

fn txtDomainEq(a: []const u8, b: []const u8) bool {
    const left = std.mem.trim(u8, a, " \t\r\n.");
    const right = std.mem.trim(u8, b, " \t\r\n.");
    return left.len > 0 and std.ascii.eqlIgnoreCase(left, right);
}

fn txtZoneEndsWithLabel(zone: []const u8, label: []const u8) bool {
    if (label.len == 0 or zone.len <= label.len + 1) return false;
    if (zone[zone.len - label.len - 1] != '.') return false;
    return std.ascii.eqlIgnoreCase(zone[zone.len - label.len ..], label);
}

fn txtZoneStartsWithLabel(zone: []const u8, label: []const u8) bool {
    if (label.len == 0 or zone.len <= label.len + 1) return false;
    if (zone[label.len] != '.') return false;
    return std.ascii.eqlIgnoreCase(zone[0..label.len], label);
}

/// Resolves SLD/TLD: explicit fields win and missing fields come from `zone`.
/// A multi-label explicit TLD is stripped from the zone as a whole; otherwise
/// the last dot is used for the split. When the derived SLD still contains a
/// dot the caller is warned because multi-label public suffixes (for example
/// co.uk) cannot be inferred safely.
fn txtResolveZoneFrom(
    alloc: Allocator,
    explicit_sld: ?[]const u8,
    explicit_tld: ?[]const u8,
    configured_zone: ?[]const u8,
) !TxtZone {
    var sld = txtCleanLabel(explicit_sld);
    var tld = txtCleanLabel(explicit_tld);
    var derived_split = false;
    var multi_level_risk = false;

    if (sld == null or tld == null) {
        const raw_zone = configured_zone orelse return error.NamecheapZoneRequired;
        const zone = std.mem.trim(u8, raw_zone, " \t\r\n.");
        if (zone.len == 0) return error.NamecheapZoneRequired;
        var dot: ?usize = null;
        var cursor: usize = zone.len;
        while (cursor > 0) {
            cursor -= 1;
            if (zone[cursor] == '.') {
                dot = cursor;
                break;
            }
        }
        const dot_index = dot orelse return error.NamecheapInvalidZone;
        const zone_sld = zone[0..dot_index];
        const zone_tld = zone[dot_index + 1 ..];
        if (zone_sld.len == 0 or zone_tld.len == 0) return error.NamecheapInvalidZone;
        if (sld == null and tld == null) {
            sld = zone_sld;
            tld = zone_tld;
            derived_split = true;
        } else if (sld == null) {
            // An explicit multi-label TLD (for example co.uk) can be stripped
            // from the configured zone as a whole instead of splitting at the
            // last dot.
            const provided_tld = tld.?;
            if (txtZoneEndsWithLabel(zone, provided_tld)) {
                sld = zone[0 .. zone.len - provided_tld.len - 1];
            } else {
                sld = zone_sld;
            }
            derived_split = true;
        } else {
            const provided_sld = sld.?;
            if (txtZoneStartsWithLabel(zone, provided_sld)) {
                tld = zone[provided_sld.len + 1 ..];
            } else {
                tld = zone_tld;
            }
            derived_split = true;
        }
        if (derived_split and std.mem.indexOfScalar(u8, sld.?, '.') != null) {
            multi_level_risk = true;
        }
    }

    const sld_value = sld orelse return error.NamecheapZoneRequired;
    const tld_value = tld orelse return error.NamecheapZoneRequired;
    const root_raw = try std.fmt.allocPrint(alloc, "{s}.{s}", .{ sld_value, tld_value });
    const root = try txtNormalizeDomain(alloc, root_raw);
    return .{
        .sld = sld_value,
        .tld = tld_value,
        .root = root,
        .derived_split = derived_split,
        .multi_level_risk = multi_level_risk,
    };
}

fn txtResolveZone(alloc: Allocator, creds: *const std.json.ObjectMap, logger: ?*Logger) !TxtZone {
    const configured_zone = txtCleanCredential(creds, "zone");
    const zone = try txtResolveZoneFrom(
        alloc,
        txtCleanCredential(creds, "sld"),
        txtCleanCredential(creds, "tld"),
        configured_zone,
    );
    if (zone.multi_level_risk) {
        if (logger) |log| {
            log.warn("Namecheap: derived SLD/TLD from zone {s}; multi-label suffixes such as " ++
                "co.uk must be set explicitly with sld/tld", .{zone.root});
        }
    }
    if (configured_zone) |configured| {
        if (!txtDomainEq(configured, zone.root)) {
            if (logger) |log| {
                log.warn("Namecheap: using explicit SLD/TLD root {s} instead of configured zone {s}", .{
                    zone.root, configured,
                });
            }
        }
    }
    return zone;
}

fn txtEffectiveTtl(requested: u32) u32 {
    if (requested == 0) return txt_default_ttl;
    return @min(@max(requested, txt_ttl_min), txt_ttl_max);
}

fn txtParseTtlInRange(text: ?[]const u8) ?u32 {
    const raw = text orelse return null;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (!txtIsDecimal(trimmed)) return null;
    const value = std.fmt.parseInt(u32, trimmed, 10) catch return null;
    if (value < txt_ttl_min or value > txt_ttl_max) return null;
    return value;
}

fn txtNormHost(name: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, name, " \t\r\n");
    const without_dot = std.mem.trimEnd(u8, trimmed, ".");
    if (without_dot.len == 0) return "@";
    return without_dot;
}

fn txtHostMatches(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(txtNormHost(a), txtNormHost(b));
}

fn txtIsRecordFor(record: TxtHost, host: []const u8, value: []const u8) bool {
    const record_type = std.mem.trim(u8, record.record_type, " \t\r\n");
    if (!std.ascii.eqlIgnoreCase(record_type, "TXT")) return false;
    if (!txtHostMatches(record.name, host)) return false;
    return std.mem.eql(u8, txt.normalizeTxtContent(record.address), value);
}

fn txtRecordExists(hosts: []const TxtHost, host: []const u8, value: []const u8) bool {
    for (hosts) |record| {
        if (txtIsRecordFor(record, host, value)) return true;
    }
    return false;
}

const TxtRemoval = struct {
    kept: []TxtHost,
    removed: bool,
};

fn txtRemoveRecords(
    alloc: Allocator,
    hosts: []const TxtHost,
    host: []const u8,
    value: []const u8,
) !TxtRemoval {
    var kept: std.ArrayList(TxtHost) = .empty;
    var removed = false;
    for (hosts) |record| {
        if (txtIsRecordFor(record, host, value)) {
            removed = true;
            continue;
        }
        try kept.append(alloc, record);
    }
    return .{ .kept = try kept.toOwnedSlice(alloc), .removed = removed };
}

fn txtAppendRecord(
    alloc: Allocator,
    hosts: []const TxtHost,
    host: []const u8,
    value: []const u8,
    ttl_text: []const u8,
) ![]TxtHost {
    var merged: std.ArrayList(TxtHost) = .empty;
    try merged.appendSlice(alloc, hosts);
    try merged.append(alloc, .{
        .name = host,
        .record_type = "TXT",
        .address = value,
        .ttl = ttl_text,
    });
    return merged.toOwnedSlice(alloc);
}

fn txtBuildGetHostsParams(alloc: Allocator, credentials: TxtCredentials, zone: TxtZone) ![]common.Param {
    const base = [_]common.Param{
        .{ .key = "ApiUser", .value = credentials.api_user },
        .{ .key = "ApiKey", .value = credentials.api_key },
        .{ .key = "UserName", .value = credentials.user_name },
        .{ .key = "Command", .value = "namecheap.domains.dns.getHosts" },
        .{ .key = "ClientIp", .value = credentials.client_ip },
        .{ .key = "SLD", .value = zone.sld },
        .{ .key = "TLD", .value = zone.tld },
    };
    const params = try alloc.dupe(common.Param, &base);
    return params;
}

fn txtBuildSetHostsParams(
    alloc: Allocator,
    credentials: TxtCredentials,
    zone: TxtZone,
    email_type: ?[]const u8,
    hosts: []const TxtHost,
) ![]common.Param {
    if (hosts.len == 0) return error.NamecheapEmptyZoneUnsupported;
    var params: std.ArrayList(common.Param) = .empty;
    const base = [_]common.Param{
        .{ .key = "ApiUser", .value = credentials.api_user },
        .{ .key = "ApiKey", .value = credentials.api_key },
        .{ .key = "UserName", .value = credentials.user_name },
        .{ .key = "Command", .value = "namecheap.domains.dns.setHosts" },
        .{ .key = "ClientIp", .value = credentials.client_ip },
        .{ .key = "SLD", .value = zone.sld },
        .{ .key = "TLD", .value = zone.tld },
    };
    try params.appendSlice(alloc, &base);
    if (email_type) |raw_email_type| {
        const email = std.mem.trim(u8, raw_email_type, " \t\r\n");
        if (email.len > 0) try params.append(alloc, .{ .key = "EmailType", .value = email });
    }

    for (hosts, 0..) |record, idx| {
        const index = idx + 1;
        const record_type = std.mem.trim(u8, record.record_type, " \t\r\n");
        if (record_type.len == 0) return error.NamecheapUnexpectedResponse;
        const raw_name = std.mem.trim(u8, record.name, " \t\r\n");
        const name = if (raw_name.len == 0) "@" else raw_name;

        try params.append(alloc, .{
            .key = try std.fmt.allocPrint(alloc, "HostName{d}", .{index}),
            .value = name,
        });
        try params.append(alloc, .{
            .key = try std.fmt.allocPrint(alloc, "RecordType{d}", .{index}),
            .value = record_type,
        });
        try params.append(alloc, .{
            .key = try std.fmt.allocPrint(alloc, "Address{d}", .{index}),
            .value = record.address,
        });
        if (txtParseTtlInRange(record.ttl)) |ttl| {
            try params.append(alloc, .{
                .key = try std.fmt.allocPrint(alloc, "TTL{d}", .{index}),
                .value = try std.fmt.allocPrint(alloc, "{d}", .{ttl}),
            });
        }
        if (std.ascii.eqlIgnoreCase(record_type, "MX")) {
            const mx = std.mem.trim(u8, record.mx_pref orelse
                return error.NamecheapMxPreferenceMissing, " \t\r\n");
            if (!txtIsDecimal(mx)) return error.NamecheapMxPreferenceMissing;
            try params.append(alloc, .{
                .key = try std.fmt.allocPrint(alloc, "MXPref{d}", .{index}),
                .value = mx,
            });
        }
    }
    return params.toOwnedSlice(alloc);
}

fn txtCheckEnvelope(
    alloc: Allocator,
    xml: []const u8,
    logger: ?*Logger,
    what: []const u8,
) !XmlElement {
    const api = xmlFindElement(xml, 0, "ApiResponse") orelse {
        if (logger) |log| {
            log.err("Namecheap unexpected response while {s}: {s}", .{ what, trimForLog(xml) });
        }
        return error.NamecheapUnexpectedResponse;
    };

    var first_number: ?[]const u8 = null;
    var first_message: ?[]const u8 = null;
    if (xmlFindElement(api.content, 0, "Errors")) |errors| {
        var pos: usize = 0;
        while (xmlFindElement(errors.content, pos, "Error")) |error_element| {
            pos = error_element.next_pos;
            const number = try xmlAttr(alloc, error_element.attrs, "Number");
            const message_raw = try xmlDecodeEntities(alloc, xmlUnwrapCdata(error_element.content));
            const message = std.mem.trim(u8, message_raw, " \t\r\n");
            first_number = number;
            first_message = message;
            break;
        }
    }

    if (first_message) |message| {
        if (logger) |log| {
            log.err("Namecheap API error while {s}: {s} (number {s})", .{
                what, message, first_number orelse "-",
            });
        }
        return txtClassifyApiError(first_number, message);
    }

    if (try xmlAttr(alloc, api.attrs, "Status")) |status_raw| {
        const status = std.mem.trim(u8, status_raw, " \t\r\n");
        if (!std.ascii.eqlIgnoreCase(status, "OK")) {
            if (logger) |log| {
                log.err("Namecheap API returned status {s} while {s}", .{ status, what });
            }
            return error.NamecheapApiError;
        }
    }
    return api;
}

fn txtParseGetHostsResponse(
    alloc: Allocator,
    xml: []const u8,
    expected_root: []const u8,
    logger: ?*Logger,
) !TxtHosts {
    const api = try txtCheckEnvelope(alloc, xml, logger, "getHosts");
    const result = xmlFindElement(api.content, 0, "DomainDNSGetHostsResult") orelse {
        if (logger) |log| {
            log.err("Namecheap getHosts response did not contain host records: {s}", .{trimForLog(xml)});
        }
        return error.NamecheapUnexpectedResponse;
    };

    const domain = (try xmlAttr(alloc, result.attrs, "Domain")) orelse "";
    if (domain.len > 0 and !txtDomainEq(domain, expected_root)) {
        if (logger) |log| {
            log.err("Namecheap getHosts returned domain {s}, expected {s}", .{ domain, expected_root });
        }
        return error.NamecheapZoneMismatch;
    }
    if (try xmlAttr(alloc, result.attrs, "IsUsingOurDNS")) |using_own_raw| {
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, using_own_raw, " \t\r\n"), "false")) {
            if (logger) |log| {
                log.err("Namecheap domain {s} is not using Namecheap DNS", .{expected_root});
            }
            return error.NamecheapDnsNotManaged;
        }
    }

    var email_type: ?[]const u8 = null;
    if (try xmlAttr(alloc, result.attrs, "EmailType")) |raw_email_type| {
        const trimmed = std.mem.trim(u8, raw_email_type, " \t\r\n");
        if (trimmed.len > 0) email_type = trimmed;
    }

    var hosts: std.ArrayList(TxtHost) = .empty;
    var pos: usize = 0;
    while (xmlFindElement(result.content, pos, "host")) |element| {
        pos = element.next_pos;
        const name_attr = try xmlAttr(alloc, element.attrs, "Name");
        const type_attr = try xmlAttr(alloc, element.attrs, "Type");
        const address_attr = try xmlAttr(alloc, element.attrs, "Address");
        if (name_attr == null or type_attr == null or address_attr == null) {
            if (logger) |log| {
                log.err("Namecheap getHosts returned a host record without Name/Type/Address", .{});
            }
            return error.NamecheapUnexpectedResponse;
        }
        const record_type = std.mem.trim(u8, type_attr.?, " \t\r\n");
        if (record_type.len == 0) {
            if (logger) |log| {
                log.err("Namecheap getHosts returned a host record without a record type", .{});
            }
            return error.NamecheapUnexpectedResponse;
        }
        const raw_name = std.mem.trim(u8, name_attr.?, " \t\r\n");
        const name = if (raw_name.len == 0) "@" else raw_name;
        var mx_pref: ?[]const u8 = null;
        if (try xmlAttr(alloc, element.attrs, "MXPref")) |raw_mx| {
            const trimmed = std.mem.trim(u8, raw_mx, " \t\r\n");
            if (trimmed.len > 0) mx_pref = trimmed;
        }
        var ttl: ?[]const u8 = null;
        if (try xmlAttr(alloc, element.attrs, "TTL")) |raw_ttl| {
            const trimmed = std.mem.trim(u8, raw_ttl, " \t\r\n");
            if (trimmed.len > 0) ttl = trimmed;
        }
        try hosts.append(alloc, .{
            .name = name,
            .record_type = record_type,
            .address = address_attr.?,
            .mx_pref = mx_pref,
            .ttl = ttl,
        });
    }

    return .{
        .domain = domain,
        .email_type = email_type,
        .hosts = try hosts.toOwnedSlice(alloc),
    };
}

fn txtCheckSetHostsResponse(
    alloc: Allocator,
    xml: []const u8,
    expected_root: []const u8,
    logger: ?*Logger,
) !void {
    const api = try txtCheckEnvelope(alloc, xml, logger, "setHosts");
    const result = xmlFindElement(api.content, 0, "DomainDNSSetHostsResult") orelse {
        if (logger) |log| {
            log.err("Namecheap setHosts response did not confirm the update: {s}", .{trimForLog(xml)});
        }
        return error.NamecheapUnexpectedResponse;
    };
    const is_success = if (try xmlAttr(alloc, result.attrs, "IsSuccess")) |raw|
        std.ascii.eqlIgnoreCase(std.mem.trim(u8, raw, " \t\r\n"), "true")
    else
        false;
    if (!is_success) {
        if (logger) |log| {
            log.err("Namecheap setHosts reported failure for {s}: {s}", .{
                expected_root, trimForLog(xml),
            });
        }
        return error.NamecheapSetHostsFailed;
    }
    if (try xmlAttr(alloc, result.attrs, "Domain")) |domain| {
        if (domain.len > 0 and !txtDomainEq(domain, expected_root)) {
            if (logger) |log| {
                log.err("Namecheap setHosts updated domain {s}, expected {s}", .{ domain, expected_root });
            }
            return error.NamecheapZoneMismatch;
        }
    }
}

fn txtPrepare(context: txt.TxtContext, request: txt.TxtRequest) !TxtPrepared {
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const credentials = try txtRequireCredentials(creds);
    const zone = try txtResolveZone(context.allocator, creds, context.logger);
    const fqdn = try common.normalizeName(context.allocator, request.fqdn);
    if (!common.zoneMatches(fqdn, zone.root)) {
        if (context.logger) |log| {
            log.err("Namecheap: {s} is not under configured root {s}", .{ fqdn, zone.root });
        }
        return error.NamecheapZoneMismatch;
    }
    const host = try common.relativeHost(context.allocator, fqdn, zone.root);
    return .{
        .credentials = credentials,
        .zone = zone,
        .host = host,
        .fqdn = fqdn,
    };
}

fn txtPostForm(context: txt.TxtContext, params: []const common.Param, what: []const u8) !http.Response {
    const body = try common.formEncode(context.allocator, params);
    const user_agent = try std.fmt.allocPrint(context.allocator, "ddnsync/{s}", .{version});
    const response = http.request(
        context.client,
        context.allocator,
        .POST,
        txt_api_endpoint,
        &.{
            .{ .name = "Accept", .value = "text/xml, application/xml, */*" },
            .{ .name = "Content-Type", .value = "application/x-www-form-urlencoded" },
            .{ .name = "User-Agent", .value = user_agent },
        },
        body,
    ) catch |err| {
        if (context.logger) |log| {
            log.err("Namecheap network error while {s}: {s}", .{ what, @errorName(err) });
        }
        return err;
    };
    if (response.status < 200 or response.status >= 300) {
        if (context.logger) |log| {
            log.err("Namecheap HTTP {d} while {s}: {s}", .{
                response.status, what, trimForLog(response.body),
            });
        }
        // Some gateway errors still carry the XML error envelope, which can
        // identify an IP whitelist or credential problem more precisely than
        // the HTTP status alone.
        if (xmlFindElement(response.body, 0, "ApiResponse") != null) {
            if (txtCheckEnvelope(context.allocator, response.body, context.logger, what)) |_| {} else |err| {
                return err;
            }
        }
        if (response.status == 401 or response.status == 403) return error.NamecheapAccessDenied;
        if (response.status == 404 or response.status == 410) return error.NamecheapApiUnavailable;
        if (response.status == 429) return error.NamecheapRateLimited;
        return error.NamecheapHttpError;
    }
    return response;
}

fn txtFetchHosts(context: txt.TxtContext, prepared: TxtPrepared) !TxtHosts {
    const params = try txtBuildGetHostsParams(context.allocator, prepared.credentials, prepared.zone);
    const response = try txtPostForm(context, params, "getHosts");
    return txtParseGetHostsResponse(context.allocator, response.body, prepared.zone.root, context.logger);
}

fn txtSubmitHosts(
    context: txt.TxtContext,
    prepared: TxtPrepared,
    email_type: ?[]const u8,
    hosts: []const TxtHost,
) !void {
    const params = try txtBuildSetHostsParams(
        context.allocator,
        prepared.credentials,
        prepared.zone,
        email_type,
        hosts,
    );
    const response = try txtPostForm(context, params, "setHosts");
    try txtCheckSetHostsResponse(context.allocator, response.body, prepared.zone.root, context.logger);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const prepared = try txtPrepare(context, request);
    const current = try txtFetchHosts(context, prepared);
    if (txtRecordExists(current.hosts, prepared.host, request.value)) return .unchanged;

    const ttl_text = try std.fmt.allocPrint(context.allocator, "{d}", .{
        txtEffectiveTtl(request.ttl_seconds),
    });
    const merged = try txtAppendRecord(
        context.allocator,
        current.hosts,
        prepared.host,
        request.value,
        ttl_text,
    );
    try txtSubmitHosts(context, prepared, current.email_type, merged);
    if (context.logger) |log| {
        log.info("Namecheap: created TXT {s}", .{prepared.fqdn});
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const prepared = try txtPrepare(context, request);
    const current = try txtFetchHosts(context, prepared);
    const removal = try txtRemoveRecords(
        context.allocator,
        current.hosts,
        prepared.host,
        request.value,
    );
    if (!removal.removed) return .missing;
    if (removal.kept.len == 0) {
        if (context.logger) |log| {
            log.err("Namecheap: refusing to submit an empty DNS host list for {s}; " ++
                "the matching TXT record was left in place", .{prepared.fqdn});
        }
        return error.NamecheapEmptyZoneUnsupported;
    }
    try txtSubmitHosts(context, prepared, current.email_type, removal.kept);
    if (context.logger) |log| {
        log.info("Namecheap: deleted TXT {s}", .{prepared.fqdn});
    }
    return .deleted;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "namecheap",
    .cap = .{
        .mode = .whole_zone,
        .supports_ttl = true,
        .ttl_min = txt_ttl_min,
        .ttl_max = txt_ttl_max,
        .requires_zone = true,
        .needs_api_credentials = true,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "Namecheap XML ErrCount extraction" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    try std.testing.expectEqualStrings(
        "0",
        (try extractTagValue(alloc, "<interface-response><ErrCount>0</ErrCount></interface-response>", "errcount")).?,
    );
    try std.testing.expectEqualStrings(
        "1",
        (try extractTagValue(alloc, "<ErrCount>1</ErrCount>", "errcount")).?,
    );
    try std.testing.expectEqualStrings(
        "error text",
        (try extractTagValue(alloc, "<errors><Err1>error text</Err1></errors>", "err1")).?,
    );
    try std.testing.expect((try extractTagValue(alloc, "<ErrCount/>", "errcount")) != null);
}

test "Namecheap request host preserves case" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    try std.testing.expectEqualStrings(
        "Home",
        try hostForRequest(alloc, "Home.Example.COM", "Example.COM", "home.example.com", "example.com"),
    );
    try std.testing.expectEqualStrings(
        "@",
        try hostForRequest(alloc, "example.com", "Example.COM", "example.com", "example.com"),
    );
    try std.testing.expectEqualStrings(
        "a.b",
        try hostForRequest(alloc, "a.b.example.com", "example.com", "a.b.example.com", "example.com"),
    );
}

fn txtTestParam(params: []const common.Param, key: []const u8) ?[]const u8 {
    for (params) |param| {
        if (std.mem.eql(u8, param.key, key)) return param.value;
    }
    return null;
}

test "Namecheap TXT capability and TTL clamp" {
    try std.testing.expectEqual(txt.TxtMode.whole_zone, txt_ops.cap.mode);
    try std.testing.expect(txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 60), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 60000), txt_ops.cap.ttl_max);
    try std.testing.expect(txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);

    try std.testing.expectEqual(@as(u32, 60), txtEffectiveTtl(0));
    try std.testing.expectEqual(@as(u32, 60), txtEffectiveTtl(1));
    try std.testing.expectEqual(@as(u32, 300), txtEffectiveTtl(300));
    try std.testing.expectEqual(@as(u32, 60000), txtEffectiveTtl(60001));
    try std.testing.expect(txtParseTtlInRange("1800") != null);
    try std.testing.expect(txtParseTtlInRange("59") == null);
    try std.testing.expect(txtParseTtlInRange("60001") == null);
    try std.testing.expect(txtParseTtlInRange("60000") != null);
}

test "Namecheap SLD/TLD resolution prefers explicit values" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const explicit = try txtResolveZoneFrom(alloc, "example", "co.uk", "ignored.com");
    try std.testing.expectEqualStrings("example", explicit.sld);
    try std.testing.expectEqualStrings("co.uk", explicit.tld);
    try std.testing.expectEqualStrings("example.co.uk", explicit.root);
    try std.testing.expect(!explicit.derived_split);
    try std.testing.expect(!explicit.multi_level_risk);

    const derived = try txtResolveZoneFrom(alloc, null, null, "Example.COM.");
    try std.testing.expectEqualStrings("Example", derived.sld);
    try std.testing.expectEqualStrings("COM", derived.tld);
    try std.testing.expectEqualStrings("example.com", derived.root);
    try std.testing.expect(derived.derived_split);
    try std.testing.expect(!derived.multi_level_risk);

    const risky = try txtResolveZoneFrom(alloc, null, null, "example.co.uk");
    try std.testing.expectEqualStrings("example.co", risky.sld);
    try std.testing.expectEqualStrings("uk", risky.tld);
    try std.testing.expectEqualStrings("example.co.uk", risky.root);
    try std.testing.expect(risky.multi_level_risk);

    const explicit_tld = try txtResolveZoneFrom(alloc, null, "co.uk", "example.co.uk");
    try std.testing.expectEqualStrings("example", explicit_tld.sld);
    try std.testing.expectEqualStrings("co.uk", explicit_tld.tld);
    try std.testing.expectEqualStrings("example.co.uk", explicit_tld.root);
    try std.testing.expect(!explicit_tld.multi_level_risk);

    try std.testing.expectError(error.NamecheapZoneRequired, txtResolveZoneFrom(alloc, null, null, null));
    try std.testing.expectError(error.NamecheapInvalidZone, txtResolveZoneFrom(alloc, null, null, "localhost"));
}

const txt_sample_get_hosts =
    \\<ApiResponse xmlns="https://api.namecheap.com/xml.response" Status="OK">
    \\<Errors />
    \\<CommandResponse Type="namecheap.domains.dns.getHosts">
    \\<DomainDNSGetHostsResult Domain="example.com" EmailType="MX" IsUsingOurDNS="true">
    \\<host HostId="1" Name="@" Type="A" Address="1.2.3.4" MXPref="10" TTL="1800" />
    \\<host HostId="2" Name="www" Type="CNAME" Address="target.example.net." TTL="300" />
    \\<host HostId="3" Name="@" Type="MX" Address="mail.example.com" MXPref="20" TTL="3600" />
    \\<host HostId="4" Name="@" Type="MXE" Address="mail.example.com" TTL="3600" />
    \\<host HostId="5" Name="_acme-challenge" Type="TXT" Address="&quot;abc123&quot;" TTL="120" />
    \\<host HostId="6" Name="_acme-challenge" Type="TXT" Address="a&amp;b&lt;c" TTL="60" />
    \\<host HostId="7" Name="@" Type="CAA" Address="0 issue &quot;ca.example&quot;" TTL="1800" />
    \\<host HostId="8" Name="sub" Type="AAAA" Address="2001:db8::1" TTL="1800" />
    \\</DomainDNSGetHostsResult>
    \\</CommandResponse>
    \\</ApiResponse>
;

test "Namecheap getHosts parsing preserves every record type" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const zone = try txtParseGetHostsResponse(alloc, txt_sample_get_hosts, "example.com", null);
    try std.testing.expectEqualStrings("example.com", zone.domain);
    try std.testing.expectEqualStrings("MX", zone.email_type.?);
    try std.testing.expectEqual(@as(usize, 8), zone.hosts.len);

    try std.testing.expectEqualStrings("@", zone.hosts[0].name);
    try std.testing.expectEqualStrings("A", zone.hosts[0].record_type);
    try std.testing.expectEqualStrings("10", zone.hosts[0].mx_pref.?);
    try std.testing.expectEqualStrings("1800", zone.hosts[0].ttl.?);
    try std.testing.expectEqualStrings("target.example.net.", zone.hosts[1].address);
    try std.testing.expectEqualStrings("MX", zone.hosts[2].record_type);
    try std.testing.expectEqualStrings("20", zone.hosts[2].mx_pref.?);
    try std.testing.expectEqualStrings("MXE", zone.hosts[3].record_type);
    try std.testing.expectEqualStrings("abc123", txt.normalizeTxtContent(zone.hosts[4].address));
    try std.testing.expect(txtRecordExists(zone.hosts, "_acme-challenge", "abc123"));
    try std.testing.expect(txtRecordExists(zone.hosts, "_acme-challenge", "a&b<c"));
    try std.testing.expect(!txtRecordExists(zone.hosts, "_acme-challenge", "missing"));
    try std.testing.expectEqualStrings("0 issue \"ca.example\"", zone.hosts[6].address);
    try std.testing.expectEqualStrings("2001:db8::1", zone.hosts[7].address);
}

test "Namecheap TXT merge and removal only touch matching records" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const zone = try txtParseGetHostsResponse(alloc, txt_sample_get_hosts, "example.com", null);
    const merged = try txtAppendRecord(alloc, zone.hosts, "_acme-challenge", "new-challenge", "60");
    try std.testing.expectEqual(@as(usize, 9), merged.len);
    try std.testing.expectEqualStrings("_acme-challenge", merged[8].name);
    try std.testing.expectEqualStrings("TXT", merged[8].record_type);
    try std.testing.expectEqualStrings("new-challenge", merged[8].address);
    try std.testing.expectEqualStrings("60", merged[8].ttl.?);
    try std.testing.expectEqualStrings("1.2.3.4", merged[0].address);

    const removal = try txtRemoveRecords(alloc, zone.hosts, "_acme-challenge", "abc123");
    try std.testing.expect(removal.removed);
    try std.testing.expectEqual(@as(usize, 7), removal.kept.len);
    try std.testing.expect(!txtRecordExists(removal.kept, "_acme-challenge", "abc123"));
    try std.testing.expect(txtRecordExists(removal.kept, "_acme-challenge", "a&b<c"));
    var saw_mx = false;
    for (removal.kept) |record| {
        if (std.ascii.eqlIgnoreCase(record.record_type, "MX")) {
            saw_mx = true;
            try std.testing.expectEqualStrings("20", record.mx_pref.?);
            try std.testing.expectEqualStrings("3600", record.ttl.?);
        }
    }
    try std.testing.expect(saw_mx);

    const untouched = try txtRemoveRecords(alloc, zone.hosts, "_acme-challenge", "not-present");
    try std.testing.expect(!untouched.removed);
    try std.testing.expectEqual(@as(usize, 8), untouched.kept.len);

    const only = [_]TxtHost{.{
        .name = "_acme-challenge",
        .record_type = "TXT",
        .address = "abc123",
        .ttl = "60",
    }};
    const empty = try txtRemoveRecords(alloc, &only, "_acme-challenge", "abc123");
    try std.testing.expect(empty.removed);
    try std.testing.expectEqual(@as(usize, 0), empty.kept.len);
    try std.testing.expectError(
        error.NamecheapEmptyZoneUnsupported,
        txtBuildSetHostsParams(
            alloc,
            .{ .api_user = "user", .api_key = "key", .user_name = "owner", .client_ip = "203.0.113.7" },
            .{ .sld = "example", .tld = "com", .root = "example.com" },
            null,
            empty.kept,
        ),
    );
}

test "Namecheap setHosts parameters preserve EmailType MX priority and TTL" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const zone = try txtParseGetHostsResponse(alloc, txt_sample_get_hosts, "example.com", null);
    const merged = try txtAppendRecord(alloc, zone.hosts, "_acme-challenge", "new-challenge", "60");
    const credentials = TxtCredentials{
        .api_user = "user",
        .api_key = "key",
        .user_name = "owner",
        .client_ip = "203.0.113.7",
    };
    const params = try txtBuildSetHostsParams(
        alloc,
        credentials,
        .{ .sld = "example", .tld = "com", .root = "example.com" },
        zone.email_type,
        merged,
    );

    try std.testing.expectEqualStrings("user", txtTestParam(params, "ApiUser").?);
    try std.testing.expectEqualStrings("key", txtTestParam(params, "ApiKey").?);
    try std.testing.expectEqualStrings("owner", txtTestParam(params, "UserName").?);
    try std.testing.expectEqualStrings("namecheap.domains.dns.setHosts", txtTestParam(params, "Command").?);
    try std.testing.expectEqualStrings("203.0.113.7", txtTestParam(params, "ClientIp").?);
    try std.testing.expectEqualStrings("example", txtTestParam(params, "SLD").?);
    try std.testing.expectEqualStrings("com", txtTestParam(params, "TLD").?);
    try std.testing.expectEqualStrings("MX", txtTestParam(params, "EmailType").?);

    try std.testing.expectEqualStrings("@", txtTestParam(params, "HostName1").?);
    try std.testing.expectEqualStrings("A", txtTestParam(params, "RecordType1").?);
    try std.testing.expectEqualStrings("1.2.3.4", txtTestParam(params, "Address1").?);
    try std.testing.expectEqualStrings("1800", txtTestParam(params, "TTL1").?);
    try std.testing.expect(txtTestParam(params, "MXPref1") == null);

    try std.testing.expectEqualStrings("MX", txtTestParam(params, "RecordType3").?);
    try std.testing.expectEqualStrings("mail.example.com", txtTestParam(params, "Address3").?);
    try std.testing.expectEqualStrings("20", txtTestParam(params, "MXPref3").?);
    try std.testing.expectEqualStrings("3600", txtTestParam(params, "TTL3").?);

    try std.testing.expectEqualStrings("MXE", txtTestParam(params, "RecordType4").?);
    try std.testing.expect(txtTestParam(params, "MXPref4") == null);
    try std.testing.expectEqualStrings("\"abc123\"", txtTestParam(params, "Address5").?);
    try std.testing.expectEqualStrings("0 issue \"ca.example\"", txtTestParam(params, "Address7").?);
    try std.testing.expectEqualStrings("2001:db8::1", txtTestParam(params, "Address8").?);
    try std.testing.expectEqualStrings("_acme-challenge", txtTestParam(params, "HostName9").?);
    try std.testing.expectEqualStrings("TXT", txtTestParam(params, "RecordType9").?);
    try std.testing.expectEqualStrings("new-challenge", txtTestParam(params, "Address9").?);
    try std.testing.expectEqualStrings("60", txtTestParam(params, "TTL9").?);

    const invalid_ttl = [_]TxtHost{.{
        .name = "old",
        .record_type = "TXT",
        .address = "value",
        .ttl = "10",
    }};
    const invalid_params = try txtBuildSetHostsParams(
        alloc,
        credentials,
        .{ .sld = "example", .tld = "com", .root = "example.com" },
        null,
        &invalid_ttl,
    );
    try std.testing.expect(txtTestParam(invalid_params, "TTL1") == null);
    try std.testing.expect(txtTestParam(invalid_params, "EmailType") == null);

    const missing_mx_pref = [_]TxtHost{.{
        .name = "@",
        .record_type = "MX",
        .address = "mail.example.com",
    }};
    try std.testing.expectError(
        error.NamecheapMxPreferenceMissing,
        txtBuildSetHostsParams(
            alloc,
            credentials,
            .{ .sld = "example", .tld = "com", .root = "example.com" },
            null,
            &missing_mx_pref,
        ),
    );
}

test "Namecheap errors are distinguishable" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const whitelist_error =
        \\<ApiResponse Status="ERROR"><Errors><Error Number="1011102">Invalid Client IP: 203.0.113.7</Error></Errors></ApiResponse>
    ;
    try std.testing.expectError(
        error.NamecheapIpNotWhitelisted,
        txtCheckEnvelope(alloc, whitelist_error, null, "test"),
    );

    const auth_error =
        \\<ApiResponse Status="ERROR"><Errors><Error Number="1011102">API Key is invalid or API access has not been enabled</Error></Errors></ApiResponse>
    ;
    try std.testing.expectError(
        error.NamecheapCredentialsRejected,
        txtCheckEnvelope(alloc, auth_error, null, "test"),
    );

    const limit_error =
        \\<ApiResponse Status="ERROR"><Errors><Error Number="3013288">Too many records</Error></Errors></ApiResponse>
    ;
    try std.testing.expectError(
        error.NamecheapRecordLimit,
        txtCheckEnvelope(alloc, limit_error, null, "test"),
    );

    const eligibility_error =
        \\<ApiResponse Status="ERROR"><Errors><Error Number="2019166">Domain not found</Error></Errors></ApiResponse>
    ;
    try std.testing.expectError(
        error.NamecheapDomainNotEligible,
        txtCheckEnvelope(alloc, eligibility_error, null, "test"),
    );

    const not_managed =
        \\<ApiResponse Status="OK"><Errors /><DomainDNSGetHostsResult Domain="example.com" IsUsingOurDNS="false"></DomainDNSGetHostsResult></ApiResponse>
    ;
    try std.testing.expectError(
        error.NamecheapDnsNotManaged,
        txtParseGetHostsResponse(alloc, not_managed, "example.com", null),
    );

    const set_failed =
        \\<ApiResponse Status="OK"><Errors /><CommandResponse><DomainDNSSetHostsResult Domain="example.com" IsSuccess="false" /></CommandResponse></ApiResponse>
    ;
    try std.testing.expectError(
        error.NamecheapSetHostsFailed,
        txtCheckSetHostsResponse(alloc, set_failed, "example.com", null),
    );
    const set_ok =
        \\<ApiResponse Status="OK"><Errors /><CommandResponse><DomainDNSSetHostsResult Domain="example.com" IsSuccess="true" /></CommandResponse></ApiResponse>
    ;
    try txtCheckSetHostsResponse(alloc, set_ok, "example.com", null);

    const missing_address =
        \\<ApiResponse Status="OK"><Errors /><DomainDNSGetHostsResult Domain="example.com" IsUsingOurDNS="true"><host HostId="1" Name="www" Type="A" /></DomainDNSGetHostsResult></ApiResponse>
    ;
    try std.testing.expectError(
        error.NamecheapUnexpectedResponse,
        txtParseGetHostsResponse(alloc, missing_address, "example.com", null),
    );
    try std.testing.expectError(
        error.NamecheapUnexpectedResponse,
        txtParseGetHostsResponse(alloc, "not xml", "example.com", null),
    );
}
