const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const netif = @import("netif.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

pub const Family = enum { ipv4, ipv6 };

fn isHexDigit(ch: u8) bool {
    return (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f') or (ch >= 'A' and ch <= 'F');
}

fn extractIp4(alloc: Allocator, text: []const u8) ![]u8 {
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        if (!std.ascii.isDigit(text[i])) continue;

        var j = i;
        while (j < text.len and (std.ascii.isDigit(text[j]) or text[j] == '.') and j - i < 15) : (j += 1) {}
        if (j == i) continue;

        var end = j;
        while (end > i + 1) : (end -= 1) {
            const candidate = text[i..end];
            if (std.Io.net.Ip4Address.parse(candidate, 0)) |_| {
                return try alloc.dupe(u8, candidate);
            } else |_| {}
        }
    }
    return error.IpNotFound;
}

fn extractIp6(alloc: Allocator, text: []const u8) ![]u8 {
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        if (text[i] != ':' and !isHexDigit(text[i])) continue;

        var j = i;
        while (j < text.len and (text[j] == ':' or text[j] == '.' or isHexDigit(text[j])) and j - i < 45) : (j += 1) {}
        if (j == i) continue;

        var end = j;
        while (end > i + 1) : (end -= 1) {
            const candidate = text[i..end];
            var colon_count: usize = 0;
            for (candidate) |ch| {
                if (ch == ':') colon_count += 1;
            }
            if (colon_count < 2) continue;
            if (std.Io.net.Ip6Address.parse(candidate, 0)) |_| {
                return try alloc.dupe(u8, candidate);
            } else |_| {}
        }
    }
    return error.IpNotFound;
}

pub fn extractIp(alloc: Allocator, text: []const u8, family: Family) ![]u8 {
    return switch (family) {
        .ipv4 => extractIp4(alloc, text),
        .ipv6 => extractIp6(alloc, text),
    };
}

pub fn detect(
    io: Io,
    client: *std.http.Client,
    alloc: Allocator,
    cfg: *const config.IpConfig,
    family: Family,
    logger: ?*Logger,
) ![]u8 {
    if (std.mem.eql(u8, cfg.get, "interface")) {
        return netif.detect(
            io,
            alloc,
            cfg.interface,
            if (family == .ipv4) .ipv4 else .ipv6,
        );
    }

    if (std.mem.eql(u8, cfg.get, "url")) {
        const user_agent = try std.fmt.allocPrint(alloc, "ddnsync/{s}", .{version});
        const headers = [_]std.http.Header{
            .{ .name = "User-Agent", .value = user_agent },
        };
        const response = try http.request(client, alloc, .GET, cfg.url, &headers, null);
        if (response.status < 200 or response.status >= 300) {
            if (logger) |log| {
                log.warn("IP URL returned HTTP {d}", .{response.status});
            }
            return error.IpUrlHttpError;
        }
        return extractIp(alloc, response.body, family);
    }

    if (std.mem.eql(u8, cfg.get, "command")) {
        const result = std.process.run(alloc, io, .{
            .argv = &.{ "/bin/sh", "-c", cfg.command },
            .stdout_limit = Io.Limit.limited(16 * 1024),
            .stderr_limit = Io.Limit.limited(4 * 1024),
            .timeout = .{ .duration = .{ .raw = Io.Duration.fromSeconds(10), .clock = .awake } },
        }) catch |err| {
            if (logger) |log| {
                log.warn("IP command failed to run: {s}", .{@errorName(err)});
            }
            return err;
        };
        if (!result.term.success()) {
            if (logger) |log| {
                log.warn("IP command exited with failure", .{});
            }
        }
        return extractIp(alloc, result.stdout, family);
    }

    return error.InvalidIpGetType;
}

test "extract ipv4 from plain and json text" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    try std.testing.expectEqualStrings(
        "1.2.3.4",
        try extractIp(alloc, "IP: 1.2.3.4\n", .ipv4),
    );
    try std.testing.expectEqualStrings(
        "203.0.113.10",
        try extractIp(alloc, "{\"ip\":\"203.0.113.10\",\"city\":\"Hangzhou\"}", .ipv4),
    );
    try std.testing.expectError(error.IpNotFound, extractIp(alloc, "no address here", .ipv4));
}

test "extract ipv6 from text" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    try std.testing.expectEqualStrings(
        "240e:1c:200::1",
        try extractIp(alloc, "IPv6: 240e:1c:200::1, ok", .ipv6),
    );
    try std.testing.expectEqualStrings(
        "2001:db8::dead:beef",
        try extractIp(alloc, "{\"ip\":\"2001:db8::dead:beef\"}", .ipv6),
    );
    try std.testing.expectError(error.IpNotFound, extractIp(alloc, "no address here", .ipv6));
}
