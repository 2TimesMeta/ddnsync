const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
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
