const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const txt = @import("dns_txt.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const default_base = "https://www.dynadot.com/set_ddns";
const ttl_choices = [_]u32{ 300, 600, 1800, 3600, 7200, 14400, 28800 };

const ErrorContent = struct {
    status: []const u8 = "",
    error_code: ?i64 = null,
    message: []const u8 = "",
    content: []const []const u8 = &.{},
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    base: []const u8,
    password: []const u8,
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
            return error.DynadotCredentialsRequired;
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
            .logger = logger,
        };
    }

    fn setRecord(
        self: *Api,
        zone: []const u8,
        host: []const u8,
        record_type: []const u8,
        ip: []const u8,
        ttl: u32,
    ) !void {
        const apex = std.mem.eql(u8, host, "@");
        var params: std.ArrayList(common.Param) = .empty;
        try params.append(self.alloc, .{
            .key = "containRoot",
            .value = if (apex) "true" else "false",
        });
        try params.append(self.alloc, .{ .key = "domain", .value = zone });
        if (!apex) try params.append(self.alloc, .{ .key = "subDomain", .value = host });
        try params.append(self.alloc, .{ .key = "type", .value = record_type });
        try params.append(self.alloc, .{ .key = "ip", .value = ip });
        const ttl_text = try std.fmt.allocPrint(self.alloc, "{d}", .{ttl});
        try params.append(self.alloc, .{ .key = "ttl", .value = ttl_text });
        try params.append(self.alloc, .{ .key = "pwd", .value = self.password });
        const query = try common.formEncode(self.alloc, params.items);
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
                .{ .name = "Accept", .value = "application/json, text/plain, */*" },
                .{ .name = "User-Agent", .value = user_agent },
            },
            null,
        );
        try self.checkResponse(response, record_type, host);
    }

    fn checkResponse(self: *Api, response: http.Response, record_type: []const u8, host: []const u8) !void {
        if (response.status < 200 or response.status >= 300) {
            if (self.logger) |log| {
                log.err("Dynadot HTTP {d} while setting {s} {s}: {s}", .{
                    response.status, record_type, host, trimForLog(response.body),
                });
            }
            return error.DynadotHttpError;
        }
        const body = std.mem.trim(u8, response.body, " \t\r\n");
        if (body.len == 0) return;
        if (body[0] == '<') {
            if (self.logger) |log| {
                log.err("Dynadot returned an unexpected HTML response while setting {s} {s}", .{
                    record_type, host,
                });
            }
            return error.DynadotUnexpectedResponse;
        }
        if (body[0] == '{' or body[0] == '[') {
            if (parseJson(ErrorContent, self.alloc, body)) |parsed| {
                if (std.ascii.eqlIgnoreCase(parsed.status, "error") or parsed.error_code != null) {
                    self.logError(parsed, record_type, host);
                    return error.DynadotApiError;
                }
                if (parsed.status.len > 0 and !std.ascii.eqlIgnoreCase(parsed.status, "success")) {
                    self.logError(parsed, record_type, host);
                    return error.DynadotApiError;
                }
                return;
            } else |_| {}
        }
        const lower = try std.ascii.allocLowerString(self.alloc, body);
        if (std.mem.indexOf(u8, lower, "\"status\":\"error\"") != null or
            std.mem.indexOf(u8, lower, "error") != null and
                std.mem.indexOf(u8, lower, "success") == null and
                std.mem.indexOf(u8, lower, "ok") == null)
        {
            if (self.logger) |log| {
                log.err("Dynadot error while setting {s} {s}: {s}", .{
                    record_type, host, trimForLog(body),
                });
            }
            return error.DynadotApiError;
        }
    }

    fn logError(self: *Api, parsed: ErrorContent, record_type: []const u8, host: []const u8) void {
        if (self.logger) |log| {
            if (parsed.content.len > 0) {
                log.err("Dynadot error while setting {s} {s}: {s} {s}", .{
                    record_type, host, parsed.message, parsed.content[0],
                });
            } else {
                log.err("Dynadot error while setting {s} {s}: code={?d} {s}", .{
                    record_type, host, parsed.error_code, parsed.message,
                });
            }
        }
    }
};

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

fn selectTtl(requested: u32) u32 {
    if (requested == 0) return ttl_choices[0];
    var selected = ttl_choices[0];
    for (ttl_choices) |value| {
        if (value <= requested) selected = value;
    }
    return selected;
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
    const configured_zone = provider_meta.credentialString(creds, "zone") orelse
        return error.DynadotZoneRequired;
    const zone = try common.normalizeName(alloc, configured_zone);
    const ttl = selectTtl(entry.ttl);
    if (entry.ttl != 0 and ttl != entry.ttl) {
        if (logger) |log| {
            log.warn("Dynadot: TTL {d} adjusted to supported value {d}", .{ entry.ttl, ttl });
        }
    }
    var api = try Api.init(entry, client, alloc, logger);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        if (!common.zoneMatches(domain, zone)) {
            outcome.failed += 1;
            outcome.message = @errorName(error.DynadotZoneMismatch);
            if (logger) |log| {
                log.err("Dynadot: {s} is not under configured zone {s}", .{ domain, zone });
            }
            continue;
        }
        const host = try common.relativeHost(alloc, domain, zone);
        api.setRecord(zone, host, record_type, ip, ttl) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Dynadot: failed to set {s} {s}: {s}", .{
                    record_type, domain, @errorName(err),
                });
            }
            continue;
        };
        outcome.changed += 1;
        if (logger) |log| {
            log.info("Dynadot: set {s} {s} -> {s}", .{ record_type, domain, ip });
        }
    }

    common.finalize(&outcome);
    return outcome;
}

// ---------------------------------------------------------------------------
// TXT records through the legacy Domain API (get_dns / set_dns2)
//
// The legacy DNS TTL is a domain-level setting, so every write sends back the
// TTL read from get_dns instead of applying the per-request TXT TTL. The
// legacy API is scheduled for retirement; writes use a single HTTP attempt so
// a retried add cannot create duplicate records.
// ---------------------------------------------------------------------------

const dns_api_endpoint = "https://api.dynadot.com/api3.xml";
const max_main_dns_records: usize = 20;
const max_sub_dns_records: usize = 100;

const DnsRecord = struct {
    is_main: bool,
    subhost: []const u8 = "",
    record_type: []const u8,
    value: []const u8,
    value2: ?[]const u8 = null,
};

const DnsZone = struct {
    settings_type: ?[]const u8 = null,
    ttl_text: ?[]const u8 = null,
    records: []const DnsRecord = &.{},
};

const TxtTarget = struct {
    is_main: bool,
    subhost: []const u8 = "",
};

const DynadotPrepared = struct {
    api_key: []const u8,
    zone: []const u8,
    target: TxtTarget,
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

/// Minimal scanner for the flat XML responses of the legacy Domain API. Tag
/// names are matched case-insensitively and we only need element text and the
/// handful of attributes that matter for status checks.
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

fn xmlUnwrapCdata(content: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, content, " \t\r\n");
    if (std.mem.startsWith(u8, trimmed, "<![CDATA[") and std.mem.endsWith(u8, trimmed, "]]>")) {
        return trimmed[9 .. trimmed.len - 3];
    }
    return content;
}

fn dynadotElementTextTrimmed(alloc: Allocator, xml: []const u8, tag: []const u8) !?[]const u8 {
    const element = xmlFindElement(xml, 0, tag) orelse return null;
    const decoded = try xmlDecodeEntities(alloc, xmlUnwrapCdata(element.content));
    return std.mem.trim(u8, decoded, " \t\r\n");
}

fn dynadotContainsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn dynadotIsPositiveDecimal(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    const value = std.fmt.parseInt(u32, text, 10) catch return false;
    return value > 0;
}

fn dynadotClassifyError(message: []const u8) anyerror {
    if (dynadotContainsIgnoreCase(message, "api has been retired") or
        dynadotContainsIgnoreCase(message, "legacy api") or
        dynadotContainsIgnoreCase(message, "deprecated") or
        dynadotContainsIgnoreCase(message, "retired") or
        dynadotContainsIgnoreCase(message, "no longer available") or
        dynadotContainsIgnoreCase(message, "no longer supported"))
    {
        return error.DynadotApiUnavailable;
    }
    if (dynadotContainsIgnoreCase(message, "invalid key") or
        dynadotContainsIgnoreCase(message, "api key") or
        dynadotContainsIgnoreCase(message, "unauthorized") or
        dynadotContainsIgnoreCase(message, "authentication") or
        dynadotContainsIgnoreCase(message, "access denied"))
    {
        return error.DynadotApiKeyRejected;
    }
    if (dynadotContainsIgnoreCase(message, "rate limit") or
        dynadotContainsIgnoreCase(message, "too many requests") or
        dynadotContainsIgnoreCase(message, "throttl"))
    {
        return error.DynadotRateLimited;
    }
    if (dynadotContainsIgnoreCase(message, "domain not found") or
        dynadotContainsIgnoreCase(message, "not in your account") or
        dynadotContainsIgnoreCase(message, "invalid domain") or
        dynadotContainsIgnoreCase(message, "domain is not"))
    {
        return error.DynadotDomainUnavailable;
    }
    return error.DynadotApiError;
}

/// Validates the header shared by every legacy API response. Errors are turned
/// into specific error names so callers can distinguish authentication, rate
/// limits, retired-API responses and domain eligibility problems.
fn dynadotParseStatus(
    alloc: Allocator,
    xml: []const u8,
    header_tag: []const u8,
    logger: ?*Logger,
    what: []const u8,
) !void {
    var content: []const u8 = xml;
    if (xmlFindElement(xml, 0, header_tag)) |header| {
        content = header.content;
    } else if (xmlFindElement(xml, 0, "Response")) |response| {
        content = response.content;
    }

    var code: ?[]const u8 = null;
    if (try dynadotElementTextTrimmed(alloc, content, "SuccessCode")) |value| code = value;
    if (code == null) {
        if (try dynadotElementTextTrimmed(alloc, content, "ResponseCode")) |value| code = value;
    }
    const status_text = try dynadotElementTextTrimmed(alloc, content, "Status");
    const error_text = try dynadotElementTextTrimmed(alloc, content, "Error");

    if (error_text) |message| {
        if (status_text == null or !std.ascii.eqlIgnoreCase(status_text.?, "success")) {
            if (logger) |log| {
                log.err("Dynadot API error while {s}: {s}", .{ what, message });
            }
            return dynadotClassifyError(message);
        }
    }
    if (code) |value| {
        if (!std.mem.eql(u8, value, "0")) {
            const message = error_text orelse status_text orelse "unknown error";
            if (logger) |log| {
                log.err("Dynadot API error while {s}: {s} (code {s})", .{ what, message, value });
            }
            return dynadotClassifyError(message);
        }
        return;
    }
    if (status_text) |value| {
        if (std.ascii.eqlIgnoreCase(value, "success")) return;
        if (logger) |log| {
            log.err("Dynadot API error while {s}: {s}", .{ what, value });
        }
        return dynadotClassifyError(error_text orelse value);
    }
    if (logger) |log| {
        log.err("Dynadot response did not include a status while {s}: {s}", .{ what, trimForLog(xml) });
    }
    return error.DynadotUnexpectedResponse;
}

fn dynadotParseRecords(
    alloc: Allocator,
    xml: []const u8,
    record_tag: []const u8,
    is_main: bool,
    records: *std.ArrayList(DnsRecord),
    logger: ?*Logger,
) !void {
    var pos: usize = 0;
    while (xmlFindElement(xml, pos, record_tag)) |element| {
        pos = element.next_pos;
        const record_type = (try dynadotElementTextTrimmed(alloc, element.content, "RecordType")) orelse {
            if (logger) |log| {
                log.err("Dynadot get_dns returned a {s} without RecordType", .{record_tag});
            }
            return error.DynadotUnexpectedResponse;
        };
        if (record_type.len == 0) {
            if (logger) |log| {
                log.err("Dynadot get_dns returned a {s} with an empty RecordType", .{record_tag});
            }
            return error.DynadotUnexpectedResponse;
        }
        const value_element = xmlFindElement(element.content, 0, "Value") orelse {
            if (logger) |log| {
                log.err("Dynadot get_dns returned a {s} without Value", .{record_tag});
            }
            return error.DynadotUnexpectedResponse;
        };
        const value = try xmlDecodeEntities(alloc, xmlUnwrapCdata(value_element.content));
        var value2: ?[]const u8 = null;
        if (xmlFindElement(element.content, 0, "Value2")) |value2_element| {
            const decoded = try xmlDecodeEntities(alloc, xmlUnwrapCdata(value2_element.content));
            const trimmed = std.mem.trim(u8, decoded, " \t\r\n");
            if (trimmed.len > 0) value2 = trimmed;
        }
        var subhost: []const u8 = "";
        if (!is_main) {
            const raw_subhost = (try dynadotElementTextTrimmed(alloc, element.content, "Subhost")) orelse {
                if (logger) |log| {
                    log.err("Dynadot get_dns returned a {s} without Subhost", .{record_tag});
                }
                return error.DynadotUnexpectedResponse;
            };
            if (raw_subhost.len == 0) {
                if (logger) |log| {
                    log.err("Dynadot get_dns returned a {s} with an empty Subhost", .{record_tag});
                }
                return error.DynadotUnexpectedResponse;
            }
            subhost = raw_subhost;
        }
        try records.append(alloc, .{
            .is_main = is_main,
            .subhost = subhost,
            .record_type = record_type,
            .value = value,
            .value2 = value2,
        });
    }
}

fn dynadotParseGetDns(alloc: Allocator, xml: []const u8, logger: ?*Logger) !DnsZone {
    try dynadotParseStatus(alloc, xml, "GetDnsHeader", logger, "get_dns");
    const settings = xmlFindElement(xml, 0, "NameServerSettings") orelse {
        if (logger) |log| {
            log.err("Dynadot get_dns response did not contain NameServerSettings: {s}", .{
                trimForLog(xml),
            });
        }
        return error.DynadotUnexpectedResponse;
    };
    const settings_content = settings.content;

    const settings_type = try dynadotElementTextTrimmed(alloc, settings_content, "Type");
    if (settings_type) |value| {
        if (value.len > 0 and !dynadotContainsIgnoreCase(value, "dynadot dns")) {
            if (logger) |log| {
                log.err("Dynadot DNS type is {s}, expected Dynadot DNS", .{value});
            }
            return error.DynadotNotUsingOwnDns;
        }
    }

    var ttl_text: ?[]const u8 = null;
    if (try dynadotElementTextTrimmed(alloc, settings_content, "TTL")) |raw_ttl| {
        if (dynadotIsPositiveDecimal(raw_ttl)) ttl_text = raw_ttl;
    }

    var records: std.ArrayList(DnsRecord) = .empty;
    if (xmlFindElement(settings_content, 0, "MainDomains")) |main_domains| {
        try dynadotParseRecords(alloc, main_domains.content, "MainDomainRecord", true, &records, logger);
    }
    if (xmlFindElement(settings_content, 0, "SubDomains")) |sub_domains| {
        try dynadotParseRecords(alloc, sub_domains.content, "SubDomainRecord", false, &records, logger);
    }

    return .{
        .settings_type = settings_type,
        .ttl_text = ttl_text,
        .records = try records.toOwnedSlice(alloc),
    };
}

fn dynadotResolveTarget(alloc: Allocator, fqdn: []const u8, zone: []const u8) !TxtTarget {
    if (std.mem.eql(u8, fqdn, zone)) return .{ .is_main = true, .subhost = "" };
    if (!common.zoneMatches(fqdn, zone)) return error.DynadotZoneMismatch;
    const host = try common.relativeHost(alloc, fqdn, zone);
    if (host.len == 0 or std.mem.eql(u8, host, "@")) return .{ .is_main = true, .subhost = "" };
    return .{ .is_main = false, .subhost = host };
}

fn dynadotRecordMatchesTxt(record: DnsRecord, target: TxtTarget, value: []const u8) bool {
    const record_type = std.mem.trim(u8, record.record_type, " \t\r\n");
    if (!std.ascii.eqlIgnoreCase(record_type, "TXT")) return false;
    if (record.is_main != target.is_main) return false;
    if (!target.is_main) {
        const subhost = std.mem.trim(u8, record.subhost, " \t\r\n");
        if (!std.ascii.eqlIgnoreCase(subhost, target.subhost)) return false;
    }
    return std.mem.eql(u8, txt.normalizeTxtContent(record.value), value);
}

fn dynadotTxtExists(records: []const DnsRecord, target: TxtTarget, value: []const u8) bool {
    for (records) |record| {
        if (dynadotRecordMatchesTxt(record, target, value)) return true;
    }
    return false;
}

const DnsRemoval = struct {
    kept: []DnsRecord,
    removed: bool,
};

fn dynadotRemoveTxtRecords(
    alloc: Allocator,
    records: []const DnsRecord,
    target: TxtTarget,
    value: []const u8,
) !DnsRemoval {
    var kept: std.ArrayList(DnsRecord) = .empty;
    var removed = false;
    for (records) |record| {
        if (dynadotRecordMatchesTxt(record, target, value)) {
            removed = true;
            continue;
        }
        try kept.append(alloc, record);
    }
    return .{ .kept = try kept.toOwnedSlice(alloc), .removed = removed };
}

const DnsCounts = struct {
    main: usize = 0,
    sub: usize = 0,
};

fn dynadotCountRecords(records: []const DnsRecord) DnsCounts {
    var counts = DnsCounts{};
    for (records) |record| {
        if (record.is_main) {
            counts.main += 1;
        } else {
            counts.sub += 1;
        }
    }
    return counts;
}

fn dynadotEnsureAddCapacity(records: []const DnsRecord, is_main: bool) !void {
    const counts = dynadotCountRecords(records);
    if (is_main and counts.main >= max_main_dns_records) return error.DynadotRecordLimit;
    if (!is_main and counts.sub >= max_sub_dns_records) return error.DynadotRecordLimit;
}

fn dynadotValidateReplace(records: []const DnsRecord) !void {
    const counts = dynadotCountRecords(records);
    if (counts.main + counts.sub == 0) return error.DynadotEmptyZoneUnsupported;
    if (counts.main > max_main_dns_records or counts.sub > max_sub_dns_records) {
        return error.DynadotRecordLimit;
    }
}

fn dynadotRequireTtl(zone: DnsZone) ![]const u8 {
    const ttl = zone.ttl_text orelse return error.DynadotTtlUnavailable;
    if (!dynadotIsPositiveDecimal(ttl)) return error.DynadotTtlUnavailable;
    return ttl;
}

fn dynadotLowerTrimmed(alloc: Allocator, text: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    const out = try alloc.dupe(u8, trimmed);
    for (out) |*ch| ch.* = std.ascii.toLower(ch.*);
    return out;
}

fn dynadotBuildGetDnsParams(alloc: Allocator, api_key: []const u8, zone: []const u8) ![]common.Param {
    const base = [_]common.Param{
        .{ .key = "key", .value = api_key },
        .{ .key = "command", .value = "get_dns" },
        .{ .key = "domain", .value = zone },
    };
    return alloc.dupe(common.Param, &base);
}

fn dynadotBuildSetDnsParams(
    alloc: Allocator,
    api_key: []const u8,
    zone: []const u8,
    ttl_text: []const u8,
    records: []const DnsRecord,
    add_to_current: bool,
) ![]common.Param {
    if (records.len == 0) return error.DynadotEmptyZoneUnsupported;
    if (!dynadotIsPositiveDecimal(ttl_text)) return error.DynadotTtlUnavailable;

    var params: std.ArrayList(common.Param) = .empty;
    const base = [_]common.Param{
        .{ .key = "key", .value = api_key },
        .{ .key = "command", .value = "set_dns2" },
        .{ .key = "domain", .value = zone },
        .{ .key = "ttl", .value = ttl_text },
    };
    try params.appendSlice(alloc, &base);
    if (add_to_current) {
        try params.append(alloc, .{ .key = "add_dns_to_current_setting", .value = "1" });
    }

    var main_index: usize = 0;
    var sub_index: usize = 0;
    for (records) |record| {
        const record_type = try dynadotLowerTrimmed(alloc, record.record_type);
        if (record_type.len == 0) return error.DynadotUnexpectedResponse;
        if (record.is_main) {
            if (main_index >= max_main_dns_records) return error.DynadotRecordLimit;
            try params.append(alloc, .{
                .key = try std.fmt.allocPrint(alloc, "main_record_type{d}", .{main_index}),
                .value = record_type,
            });
            try params.append(alloc, .{
                .key = try std.fmt.allocPrint(alloc, "main_record{d}", .{main_index}),
                .value = record.value,
            });
            if (record.value2) |extra| {
                if (extra.len > 0) {
                    try params.append(alloc, .{
                        .key = try std.fmt.allocPrint(alloc, "main_recordx{d}", .{main_index}),
                        .value = extra,
                    });
                }
            }
            main_index += 1;
        } else {
            if (sub_index >= max_sub_dns_records) return error.DynadotRecordLimit;
            const subhost = std.mem.trim(u8, record.subhost, " \t\r\n");
            if (subhost.len == 0) return error.DynadotUnexpectedResponse;
            try params.append(alloc, .{
                .key = try std.fmt.allocPrint(alloc, "subdomain{d}", .{sub_index}),
                .value = subhost,
            });
            try params.append(alloc, .{
                .key = try std.fmt.allocPrint(alloc, "sub_record_type{d}", .{sub_index}),
                .value = record_type,
            });
            try params.append(alloc, .{
                .key = try std.fmt.allocPrint(alloc, "sub_record{d}", .{sub_index}),
                .value = record.value,
            });
            if (record.value2) |extra| {
                if (extra.len > 0) {
                    try params.append(alloc, .{
                        .key = try std.fmt.allocPrint(alloc, "sub_recordx{d}", .{sub_index}),
                        .value = extra,
                    });
                }
            }
            sub_index += 1;
        }
    }
    return params.toOwnedSlice(alloc);
}

fn dynadotRequest(
    context: txt.TxtContext,
    params: []const common.Param,
    what: []const u8,
    allow_retry: bool,
) !http.Response {
    const query = try common.formEncode(context.allocator, params);
    const url = try std.fmt.allocPrint(context.allocator, "{s}?{s}", .{ dns_api_endpoint, query });
    const user_agent = try std.fmt.allocPrint(context.allocator, "ddnsync/{s}", .{version});
    const headers = [_]std.http.Header{
        .{ .name = "Accept", .value = "application/xml, text/xml, */*" },
        .{ .name = "User-Agent", .value = user_agent },
    };
    // The legacy API only documents GET. Writes must not be retried because a
    // timed-out add may already have been applied; reads may use the normal
    // retry policy.
    const result = if (allow_retry)
        http.request(context.client, context.allocator, .GET, url, &headers, null)
    else
        http.requestOnce(context.client, context.allocator, .GET, url, &headers, null);
    const response = result catch |err| {
        if (context.logger) |log| {
            log.err("Dynadot network error while {s}: {s}", .{ what, @errorName(err) });
        }
        return err;
    };
    if (response.status < 200 or response.status >= 300) {
        if (context.logger) |log| {
            log.err("Dynadot HTTP {d} while {s}: {s}", .{
                response.status, what, trimForLog(response.body),
            });
        }
        // Prefer an error carried in the legacy XML envelope over the generic
        // HTTP status so that API key and eligibility problems stay visible.
        const has_api_error = xmlFindElement(response.body, 0, "SetDnsHeader") != null or
            xmlFindElement(response.body, 0, "GetDnsHeader") != null or
            xmlFindElement(response.body, 0, "SuccessCode") != null or
            xmlFindElement(response.body, 0, "ResponseCode") != null;
        if (has_api_error) {
            if (dynadotParseStatus(context.allocator, response.body, "SetDnsHeader", context.logger, what)) |_| {} else |err| {
                return err;
            }
        }
        if (response.status == 401 or response.status == 403) return error.DynadotAccessDenied;
        if (response.status == 404 or response.status == 410) return error.DynadotApiUnavailable;
        if (response.status == 429) return error.DynadotRateLimited;
        return error.DynadotHttpError;
    }
    const trimmed = std.mem.trim(u8, response.body, " \t\r\n");
    if (trimmed.len == 0 or trimmed[0] != '<') {
        if (context.logger) |log| {
            log.err("Dynadot returned a non-XML response while {s}: {s}", .{
                what, trimForLog(response.body),
            });
        }
        return error.DynadotUnexpectedResponse;
    }
    return response;
}

fn dynadotPrepare(context: txt.TxtContext, request: txt.TxtRequest) !DynadotPrepared {
    const creds: *const std.json.ObjectMap = switch (context.entry.credentials) {
        .object => |*obj| obj,
        else => return error.InvalidCredentials,
    };
    const raw_key = provider_meta.credentialString(creds, "api_key") orelse
        return error.DynadotApiKeyRequired;
    const api_key = std.mem.trim(u8, raw_key, " \t\r\n");
    if (api_key.len == 0) return error.DynadotApiKeyRequired;

    const raw_zone = provider_meta.credentialString(creds, "zone") orelse
        return error.DynadotZoneRequired;
    const zone_trimmed = std.mem.trim(u8, raw_zone, " \t\r\n");
    const zone = try common.normalizeName(context.allocator, zone_trimmed);
    if (zone.len == 0) return error.DynadotZoneRequired;

    const fqdn_trimmed = std.mem.trim(u8, request.fqdn, " \t\r\n");
    const fqdn = try common.normalizeName(context.allocator, fqdn_trimmed);
    if (!common.zoneMatches(fqdn, zone)) {
        if (context.logger) |log| {
            log.err("Dynadot: {s} is not under configured zone {s}", .{ fqdn, zone });
        }
        return error.DynadotZoneMismatch;
    }
    const target = try dynadotResolveTarget(context.allocator, fqdn, zone);
    return .{
        .api_key = api_key,
        .zone = zone,
        .target = target,
        .fqdn = fqdn,
    };
}

fn dynadotFetchZone(context: txt.TxtContext, prepared: DynadotPrepared) !DnsZone {
    const params = try dynadotBuildGetDnsParams(context.allocator, prepared.api_key, prepared.zone);
    const response = try dynadotRequest(context, params, "get_dns", true);
    return dynadotParseGetDns(context.allocator, response.body, context.logger);
}

fn dynadotSubmit(
    context: txt.TxtContext,
    prepared: DynadotPrepared,
    ttl_text: []const u8,
    records: []const DnsRecord,
    add_to_current: bool,
    what: []const u8,
) !void {
    const params = try dynadotBuildSetDnsParams(
        context.allocator,
        prepared.api_key,
        prepared.zone,
        ttl_text,
        records,
        add_to_current,
    );
    const response = try dynadotRequest(context, params, what, false);
    try dynadotParseStatus(context.allocator, response.body, "SetDnsHeader", context.logger, what);
}

pub fn txtPresent(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const prepared = try dynadotPrepare(context, request);
    const zone = try dynadotFetchZone(context, prepared);
    if (dynadotTxtExists(zone.records, prepared.target, request.value)) return .unchanged;
    try dynadotEnsureAddCapacity(zone.records, prepared.target.is_main);
    const ttl_text = try dynadotRequireTtl(zone);

    const new_records = [_]DnsRecord{.{
        .is_main = prepared.target.is_main,
        .subhost = prepared.target.subhost,
        .record_type = "TXT",
        .value = request.value,
    }};
    try dynadotSubmit(context, prepared, ttl_text, &new_records, true, "set_dns2 (add)");
    if (context.logger) |log| {
        log.info("Dynadot: created TXT {s}", .{prepared.fqdn});
    }
    return .created;
}

pub fn txtCleanup(context: txt.TxtContext, request: txt.TxtRequest) anyerror!txt.TxtResult {
    const prepared = try dynadotPrepare(context, request);
    const zone = try dynadotFetchZone(context, prepared);
    const removal = try dynadotRemoveTxtRecords(
        context.allocator,
        zone.records,
        prepared.target,
        request.value,
    );
    if (!removal.removed) return .missing;
    if (removal.kept.len == 0) {
        if (context.logger) |log| {
            log.err("Dynadot: refusing to replace {s} with an empty DNS setting; " ++
                "the matching TXT record was left in place", .{prepared.zone});
        }
        return error.DynadotEmptyZoneUnsupported;
    }
    const ttl_text = try dynadotRequireTtl(zone);
    try dynadotValidateReplace(removal.kept);
    try dynadotSubmit(context, prepared, ttl_text, removal.kept, false, "set_dns2 (replace)");
    if (context.logger) |log| {
        log.info("Dynadot: deleted TXT {s}", .{prepared.fqdn});
    }
    return .deleted;
}

pub const txt_ops: txt.TxtOps = .{
    .provider = "dynadot",
    .cap = .{
        .mode = .whole_zone,
        .supports_ttl = false,
        .ttl_min = 0,
        .ttl_max = 0,
        .requires_zone = true,
        .needs_api_credentials = true,
    },
    .present = txtPresent,
    .cleanup = txtCleanup,
};

test "Dynadot TTL snapping" {
    try std.testing.expectEqual(@as(u32, 300), selectTtl(0));
    try std.testing.expectEqual(@as(u32, 300), selectTtl(500));
    try std.testing.expectEqual(@as(u32, 600), selectTtl(1000));
    try std.testing.expectEqual(@as(u32, 1800), selectTtl(1800));
    try std.testing.expectEqual(@as(u32, 3600), selectTtl(3600));
    try std.testing.expectEqual(@as(u32, 7200), selectTtl(8000));
    try std.testing.expectEqual(@as(u32, 14400), selectTtl(20000));
    try std.testing.expectEqual(@as(u32, 28800), selectTtl(100000));
}

fn dynadotTestParam(params: []const common.Param, key: []const u8) ?[]const u8 {
    for (params) |param| {
        if (std.mem.eql(u8, param.key, key)) return param.value;
    }
    return null;
}

const dynadot_sample_get_dns =
    \\<GetDnsResponse>
    \\<GetDnsHeader><ResponseCode>0</ResponseCode><Status>success</Status></GetDnsHeader>
    \\<GetDnsContent>
    \\<NameServerSettings>
    \\<Type>Dynadot DNS</Type>
    \\<MainDomains>
    \\<MainDomainRecord><RecordType>A</RecordType><Value>1.2.3.4</Value></MainDomainRecord>
    \\<MainDomainRecord><RecordType>MX</RecordType><Value>mail.example.com</Value><Value2>10</Value2></MainDomainRecord>
    \\</MainDomains>
    \\<SubDomains>
    \\<SubDomainRecord><Subhost>_acme-challenge</Subhost><RecordType>TXT</RecordType><Value>token&amp;value</Value></SubDomainRecord>
    \\<SubDomainRecord><Subhost>_acme-challenge</Subhost><RecordType>TXT</RecordType><Value>other-value</Value></SubDomainRecord>
    \\<SubDomainRecord><Subhost>www</Subhost><RecordType>CNAME</RecordType><Value>target.example.net</Value></SubDomainRecord>
    \\</SubDomains>
    \\<TTL>300</TTL>
    \\</NameServerSettings>
    \\</GetDnsContent>
    \\</GetDnsResponse>
;

test "Dynadot TXT capability preserves domain TTL" {
    try std.testing.expectEqual(txt.TxtMode.whole_zone, txt_ops.cap.mode);
    try std.testing.expect(!txt_ops.cap.supports_ttl);
    try std.testing.expectEqual(@as(u32, 0), txt_ops.cap.ttl_min);
    try std.testing.expectEqual(@as(u32, 0), txt_ops.cap.ttl_max);
    try std.testing.expect(txt_ops.cap.requires_zone);
    try std.testing.expect(txt_ops.cap.needs_api_credentials);
}

test "Dynadot get_dns parsing keeps main, sub and TTL" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const zone = try dynadotParseGetDns(alloc, dynadot_sample_get_dns, null);
    try std.testing.expectEqualStrings("Dynadot DNS", zone.settings_type.?);
    try std.testing.expectEqualStrings("300", zone.ttl_text.?);
    try std.testing.expectEqualStrings("300", try dynadotRequireTtl(zone));
    try std.testing.expectEqual(@as(usize, 5), zone.records.len);

    try std.testing.expect(zone.records[0].is_main);
    try std.testing.expectEqualStrings("A", zone.records[0].record_type);
    try std.testing.expectEqualStrings("1.2.3.4", zone.records[0].value);
    try std.testing.expect(zone.records[0].value2 == null);

    try std.testing.expect(zone.records[1].is_main);
    try std.testing.expectEqualStrings("MX", zone.records[1].record_type);
    try std.testing.expectEqualStrings("mail.example.com", zone.records[1].value);
    try std.testing.expectEqualStrings("10", zone.records[1].value2.?);

    try std.testing.expect(!zone.records[2].is_main);
    try std.testing.expectEqualStrings("_acme-challenge", zone.records[2].subhost);
    try std.testing.expectEqualStrings("TXT", zone.records[2].record_type);
    try std.testing.expectEqualStrings("token&value", zone.records[2].value);
    try std.testing.expectEqualStrings("other-value", zone.records[3].value);
    try std.testing.expectEqualStrings("www", zone.records[4].subhost);
    try std.testing.expectEqualStrings("CNAME", zone.records[4].record_type);
    try std.testing.expectEqualStrings("target.example.net", zone.records[4].value);

    const target = try dynadotResolveTarget(alloc, "_acme-challenge.example.com", "example.com");
    try std.testing.expect(!target.is_main);
    try std.testing.expectEqualStrings("_acme-challenge", target.subhost);
    try std.testing.expect(dynadotTxtExists(zone.records, target, "token&value"));
    try std.testing.expect(dynadotTxtExists(zone.records, target, "other-value"));
    try std.testing.expect(!dynadotTxtExists(zone.records, target, "missing"));

    const apex = try dynadotResolveTarget(alloc, "example.com", "example.com");
    try std.testing.expect(apex.is_main);
    try std.testing.expectEqualStrings("", apex.subhost);
    const nested = try dynadotResolveTarget(alloc, "_acme-challenge.www.example.com", "example.com");
    try std.testing.expect(!nested.is_main);
    try std.testing.expectEqualStrings("_acme-challenge.www", nested.subhost);
    try std.testing.expectError(
        error.DynadotZoneMismatch,
        dynadotResolveTarget(alloc, "example.net", "example.com"),
    );
}

test "Dynadot removal only touches matching TXT records" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const zone = try dynadotParseGetDns(alloc, dynadot_sample_get_dns, null);
    const target = try dynadotResolveTarget(alloc, "_acme-challenge.example.com", "example.com");
    const removal = try dynadotRemoveTxtRecords(alloc, zone.records, target, "token&value");
    try std.testing.expect(removal.removed);
    try std.testing.expectEqual(@as(usize, 4), removal.kept.len);
    try std.testing.expect(!dynadotTxtExists(removal.kept, target, "token&value"));
    try std.testing.expect(dynadotTxtExists(removal.kept, target, "other-value"));
    const counts = dynadotCountRecords(removal.kept);
    try std.testing.expectEqual(@as(usize, 2), counts.main);
    try std.testing.expectEqual(@as(usize, 2), counts.sub);
    try std.testing.expectEqualStrings("10", removal.kept[1].value2.?);

    const untouched = try dynadotRemoveTxtRecords(alloc, zone.records, target, "missing");
    try std.testing.expect(!untouched.removed);
    try std.testing.expectEqual(@as(usize, 5), untouched.kept.len);

    const only = [_]DnsRecord{.{
        .is_main = false,
        .subhost = "_acme-challenge",
        .record_type = "TXT",
        .value = "token&value",
    }};
    const empty = try dynadotRemoveTxtRecords(alloc, &only, target, "token&value");
    try std.testing.expect(empty.removed);
    try std.testing.expectEqual(@as(usize, 0), empty.kept.len);
    try std.testing.expectError(error.DynadotEmptyZoneUnsupported, dynadotValidateReplace(empty.kept));
    try std.testing.expectError(
        error.DynadotEmptyZoneUnsupported,
        dynadotBuildSetDnsParams(alloc, "secret-key", "example.com", "300", empty.kept, false),
    );
}

test "Dynadot set_dns2 parameters rewrite the whole setting or append one record" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const zone = try dynadotParseGetDns(alloc, dynadot_sample_get_dns, null);
    const params = try dynadotBuildSetDnsParams(
        alloc,
        "secret-key",
        "example.com",
        "300",
        zone.records,
        false,
    );
    try std.testing.expectEqualStrings("secret-key", dynadotTestParam(params, "key").?);
    try std.testing.expectEqualStrings("set_dns2", dynadotTestParam(params, "command").?);
    try std.testing.expectEqualStrings("example.com", dynadotTestParam(params, "domain").?);
    try std.testing.expectEqualStrings("300", dynadotTestParam(params, "ttl").?);
    try std.testing.expect(dynadotTestParam(params, "add_dns_to_current_setting") == null);

    try std.testing.expectEqualStrings("a", dynadotTestParam(params, "main_record_type0").?);
    try std.testing.expectEqualStrings("1.2.3.4", dynadotTestParam(params, "main_record0").?);
    try std.testing.expect(dynadotTestParam(params, "main_recordx0") == null);
    try std.testing.expectEqualStrings("mx", dynadotTestParam(params, "main_record_type1").?);
    try std.testing.expectEqualStrings("mail.example.com", dynadotTestParam(params, "main_record1").?);
    try std.testing.expectEqualStrings("10", dynadotTestParam(params, "main_recordx1").?);

    try std.testing.expectEqualStrings("_acme-challenge", dynadotTestParam(params, "subdomain0").?);
    try std.testing.expectEqualStrings("txt", dynadotTestParam(params, "sub_record_type0").?);
    try std.testing.expectEqualStrings("token&value", dynadotTestParam(params, "sub_record0").?);
    try std.testing.expectEqualStrings("_acme-challenge", dynadotTestParam(params, "subdomain1").?);
    try std.testing.expectEqualStrings("other-value", dynadotTestParam(params, "sub_record1").?);
    try std.testing.expectEqualStrings("www", dynadotTestParam(params, "subdomain2").?);
    try std.testing.expectEqualStrings("cname", dynadotTestParam(params, "sub_record_type2").?);
    try std.testing.expectEqualStrings("target.example.net", dynadotTestParam(params, "sub_record2").?);
    try std.testing.expect(dynadotTestParam(params, "sub_recordx2") == null);

    const new_records = [_]DnsRecord{.{
        .is_main = true,
        .record_type = "TXT",
        .value = "apex-token",
    }};
    const add_params = try dynadotBuildSetDnsParams(
        alloc,
        "secret-key",
        "example.com",
        "300",
        &new_records,
        true,
    );
    try std.testing.expectEqualStrings("1", dynadotTestParam(add_params, "add_dns_to_current_setting").?);
    try std.testing.expectEqualStrings("txt", dynadotTestParam(add_params, "main_record_type0").?);
    try std.testing.expectEqualStrings("apex-token", dynadotTestParam(add_params, "main_record0").?);
    try std.testing.expect(dynadotTestParam(add_params, "subdomain0") == null);
}

test "Dynadot record limits are enforced before submitting" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var main_records: std.ArrayList(DnsRecord) = .empty;
    for (0..max_main_dns_records) |_| {
        try main_records.append(alloc, .{
            .is_main = true,
            .record_type = "A",
            .value = "1.2.3.4",
        });
    }
    try dynadotEnsureAddCapacity(main_records.items, false);
    try std.testing.expectError(
        error.DynadotRecordLimit,
        dynadotEnsureAddCapacity(main_records.items, true),
    );
    try dynadotValidateReplace(main_records.items);
    try main_records.append(alloc, .{
        .is_main = true,
        .record_type = "A",
        .value = "1.2.3.5",
    });
    try std.testing.expectError(error.DynadotRecordLimit, dynadotValidateReplace(main_records.items));
    try std.testing.expectError(
        error.DynadotRecordLimit,
        dynadotBuildSetDnsParams(alloc, "key", "example.com", "300", main_records.items, false),
    );

    var sub_records: std.ArrayList(DnsRecord) = .empty;
    for (0..max_sub_dns_records) |_| {
        try sub_records.append(alloc, .{
            .is_main = false,
            .subhost = "_acme-challenge",
            .record_type = "TXT",
            .value = "value",
        });
    }
    try dynadotEnsureAddCapacity(sub_records.items, true);
    try std.testing.expectError(
        error.DynadotRecordLimit,
        dynadotEnsureAddCapacity(sub_records.items, false),
    );
    try dynadotValidateReplace(sub_records.items);
    try sub_records.append(alloc, .{
        .is_main = false,
        .subhost = "_acme-challenge",
        .record_type = "TXT",
        .value = "overflow",
    });
    try std.testing.expectError(error.DynadotRecordLimit, dynadotValidateReplace(sub_records.items));
    try std.testing.expectError(
        error.DynadotRecordLimit,
        dynadotBuildSetDnsParams(alloc, "key", "example.com", "300", sub_records.items, false),
    );
}

test "Dynadot requires a preserved TTL and reports API errors" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const no_ttl =
        \\<GetDnsResponse><GetDnsHeader><ResponseCode>0</ResponseCode><Status>success</Status></GetDnsHeader>
        \\<GetDnsContent><NameServerSettings><Type>Dynadot DNS</Type><MainDomains></MainDomains><SubDomains></SubDomains></NameServerSettings></GetDnsContent></GetDnsResponse>
    ;
    const zone = try dynadotParseGetDns(alloc, no_ttl, null);
    try std.testing.expect(zone.ttl_text == null);
    try std.testing.expectError(error.DynadotTtlUnavailable, dynadotRequireTtl(zone));
    const one_record = [_]DnsRecord{.{
        .is_main = false,
        .subhost = "_acme-challenge",
        .record_type = "TXT",
        .value = "value",
    }};
    try std.testing.expectError(
        error.DynadotTtlUnavailable,
        dynadotBuildSetDnsParams(alloc, "key", "example.com", "0", &one_record, false),
    );

    const invalid_key =
        \\<GetDnsResponse><GetDnsHeader><SuccessCode>-1</SuccessCode><Status>error</Status><Error>invalid key</Error></GetDnsHeader></GetDnsResponse>
    ;
    try std.testing.expectError(error.DynadotApiKeyRejected, dynadotParseGetDns(alloc, invalid_key, null));
    const set_invalid_key =
        \\<SetDnsResponse><SetDnsHeader><SuccessCode>-1</SuccessCode><Status>error</Status><Error>invalid key</Error></SetDnsHeader></SetDnsResponse>
    ;
    try std.testing.expectError(
        error.DynadotApiKeyRejected,
        dynadotParseStatus(alloc, set_invalid_key, "SetDnsHeader", null, "test"),
    );
    const domain_error =
        \\<GetDnsResponse><GetDnsHeader><ResponseCode>-1</ResponseCode><Status>error</Status><Error>Domain not found</Error></GetDnsHeader></GetDnsResponse>
    ;
    try std.testing.expectError(error.DynadotDomainUnavailable, dynadotParseGetDns(alloc, domain_error, null));
    const retired =
        \\<SetDnsResponse><SetDnsHeader><SuccessCode>-1</SuccessCode><Status>error</Status><Error>Legacy API is deprecated</Error></SetDnsHeader></SetDnsResponse>
    ;
    try std.testing.expectError(
        error.DynadotApiUnavailable,
        dynadotParseStatus(alloc, retired, "SetDnsHeader", null, "test"),
    );
    const set_ok =
        \\<SetDnsResponse><SetDnsHeader><SuccessCode>0</SuccessCode><Status>success</Status></SetDnsHeader></SetDnsResponse>
    ;
    try dynadotParseStatus(alloc, set_ok, "SetDnsHeader", null, "test");
    const root_error =
        \\<Response><ResponseCode>-1</ResponseCode><Error>invalid key</Error></Response>
    ;
    try std.testing.expectError(
        error.DynadotApiKeyRejected,
        dynadotParseStatus(alloc, root_error, "SetDnsHeader", null, "test"),
    );

    const not_own =
        \\<GetDnsResponse><GetDnsHeader><ResponseCode>0</ResponseCode><Status>success</Status></GetDnsHeader>
        \\<GetDnsContent><NameServerSettings><Type>Name Servers</Type><TTL>300</TTL></NameServerSettings></GetDnsContent></GetDnsResponse>
    ;
    try std.testing.expectError(error.DynadotNotUsingOwnDns, dynadotParseGetDns(alloc, not_own, null));

    const missing_value =
        \\<GetDnsResponse><GetDnsHeader><ResponseCode>0</ResponseCode><Status>success</Status></GetDnsHeader>
        \\<GetDnsContent><NameServerSettings><Type>Dynadot DNS</Type><TTL>300</TTL><SubDomains>
        \\<SubDomainRecord><Subhost>_acme-challenge</Subhost><RecordType>TXT</RecordType></SubDomainRecord>
        \\</SubDomains></NameServerSettings></GetDnsContent></GetDnsResponse>
    ;
    try std.testing.expectError(error.DynadotUnexpectedResponse, dynadotParseGetDns(alloc, missing_value, null));
    try std.testing.expectError(
        error.DynadotUnexpectedResponse,
        dynadotParseStatus(alloc, "not xml", "SetDnsHeader", null, "test"),
    );
}
