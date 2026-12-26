const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Kind = enum { success, unchanged, failed };

pub const Outcome = struct {
    kind: Kind = .unchanged,
    changed: usize = 0,
    unchanged: usize = 0,
    failed: usize = 0,
    message: []const u8 = "",
};

pub const Param = struct {
    key: []const u8,
    value: []const u8,
};

pub fn finalize(outcome: *Outcome) void {
    if (outcome.failed > 0) {
        outcome.kind = .failed;
    } else if (outcome.changed > 0) {
        outcome.kind = .success;
    } else {
        outcome.kind = .unchanged;
    }
}

pub fn lowerAscii(alloc: Allocator, text: []const u8) ![]u8 {
    const out = try alloc.dupe(u8, text);
    for (out) |*ch| ch.* = std.ascii.toLower(ch.*);
    return out;
}

/// Normalize a DNS name for suffix comparisons: ASCII lowercase and no final dot.
pub fn normalizeName(alloc: Allocator, name: []const u8) ![]u8 {
    const trimmed = std.mem.trimEnd(u8, name, ".");
    return lowerAscii(alloc, trimmed);
}

/// True when `zone` is the FQDN itself or a label-boundary suffix of it.
/// Both arguments are expected to be normalized with `normalizeName`.
pub fn zoneMatches(fqdn: []const u8, zone: []const u8) bool {
    if (zone.len == 0 or zone.len > fqdn.len) return false;
    if (std.mem.eql(u8, fqdn, zone)) return true;
    if (fqdn.len <= zone.len) return false;
    return fqdn[fqdn.len - zone.len - 1] == '.' and
        std.mem.eql(u8, fqdn[fqdn.len - zone.len ..], zone);
}

/// Host record relative to a zone: "@" for the apex, otherwise all labels
/// before the zone suffix.
pub fn relativeHost(alloc: Allocator, fqdn: []const u8, zone: []const u8) ![]u8 {
    if (std.mem.eql(u8, fqdn, zone)) return alloc.dupe(u8, "@");
    if (!zoneMatches(fqdn, zone)) return error.ZoneMismatch;
    return alloc.dupe(u8, fqdn[0 .. fqdn.len - zone.len - 1]);
}

pub fn sha256Hex(alloc: Allocator, data: []const u8) ![]u8 {
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    return alloc.dupe(u8, &hex);
}

pub fn hmacSha256(alloc: Allocator, key: []const u8, message: []const u8) ![]u8 {
    var mac: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, message, key);
    return alloc.dupe(u8, &mac);
}

pub fn hmacSha256Hex(alloc: Allocator, key: []const u8, message: []const u8) ![]u8 {
    var mac: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, message, key);
    const hex = std.fmt.bytesToHex(mac, .lower);
    return alloc.dupe(u8, &hex);
}

pub fn hmacSha1Hex(alloc: Allocator, key: []const u8, message: []const u8) ![]u8 {
    var mac: [std.crypto.auth.hmac.HmacSha1.mac_length]u8 = undefined;
    std.crypto.auth.hmac.HmacSha1.create(&mac, message, key);
    const hex = std.fmt.bytesToHex(mac, .lower);
    return alloc.dupe(u8, &hex);
}

pub fn hmacSha1(alloc: Allocator, key: []const u8, message: []const u8) ![]u8 {
    var mac: [std.crypto.auth.hmac.HmacSha1.mac_length]u8 = undefined;
    std.crypto.auth.hmac.HmacSha1.create(&mac, message, key);
    return alloc.dupe(u8, &mac);
}

pub fn base64Encode(alloc: Allocator, input: []const u8) ![]u8 {
    const length = std.base64.standard.Encoder.calcSize(input.len);
    const out = try alloc.alloc(u8, length);
    _ = std.base64.standard.Encoder.encode(out, input);
    return out;
}

/// RFC 3986 percent-encoding used by the cloud provider canonical requests.
/// Unreserved characters are left untouched; all other bytes are encoded.
/// When `keep_slash` is set, '/' is also left untouched (URL paths).
pub fn percentEncode(alloc: Allocator, input: []const u8, keep_slash: bool) ![]u8 {
    const hex = "0123456789ABCDEF";
    var out = std.ArrayList(u8).empty;
    try out.ensureTotalCapacity(alloc, input.len);
    for (input) |ch| {
        const unreserved = (ch >= 'A' and ch <= 'Z') or
            (ch >= 'a' and ch <= 'z') or
            (ch >= '0' and ch <= '9') or
            ch == '-' or ch == '_' or ch == '.' or ch == '~';
        if (unreserved or (keep_slash and ch == '/')) {
            try out.append(alloc, ch);
        } else {
            try out.append(alloc, '%');
            try out.append(alloc, hex[ch >> 4]);
            try out.append(alloc, hex[ch & 0x0f]);
        }
    }
    return out.toOwnedSlice(alloc);
}

/// Canonical query string: RFC 3986 encoded, sorted by encoded key then value.
pub fn canonicalQuery(alloc: Allocator, params: []const Param) ![]u8 {
    const Encoded = struct {
        key: []const u8,
        value: []const u8,
    };
    const encoded = try alloc.alloc(Encoded, params.len);
    for (params, 0..) |param, index| {
        encoded[index] = .{
            .key = try percentEncode(alloc, param.key, false),
            .value = try percentEncode(alloc, param.value, false),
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

/// Form-style query/body encoding preserving the caller's order.
pub fn formEncode(alloc: Allocator, params: []const Param) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (params, 0..) |param, index| {
        if (index > 0) try out.append(alloc, '&');
        try out.appendSlice(alloc, try percentEncode(alloc, param.key, false));
        try out.append(alloc, '=');
        try out.appendSlice(alloc, try percentEncode(alloc, param.value, false));
    }
    return out.toOwnedSlice(alloc);
}

test "canonical query sorts encoded names and form encode preserves order" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const params = [_]Param{
        .{ .key = "z", .value = "a b" },
        .{ .key = "a", .value = "x" },
        .{ .key = "a", .value = "b" },
    };
    try std.testing.expectEqualStrings("a=b&a=x&z=a%20b", try canonicalQuery(alloc, &params));
    try std.testing.expectEqualStrings("z=a%20b&a=x&a=b", try formEncode(alloc, &params));
}

test "percent encode follows RFC 3986" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    try std.testing.expectEqualStrings("a%20b%2A~-_.", try percentEncode(alloc, "a b*~-_.", false));
    try std.testing.expectEqualStrings("/dns/v2/zones", try percentEncode(alloc, "/dns/v2/zones", true));
    try std.testing.expectEqualStrings("%2F", try percentEncode(alloc, "/", false));
}

test "zone matching honors label boundaries" {
    try std.testing.expect(zoneMatches("www.example.com", "example.com"));
    try std.testing.expect(zoneMatches("example.com", "example.com"));
    try std.testing.expect(zoneMatches("a.sub.example.com", "sub.example.com"));
    try std.testing.expect(!zoneMatches("notexample.com", "example.com"));
    try std.testing.expect(!zoneMatches("example.com", "www.example.com"));
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings("@", try relativeHost(arena.allocator(), "example.com", "example.com"));
    try std.testing.expectEqualStrings("a.b", try relativeHost(arena.allocator(), "a.b.example.com", "example.com"));
    try std.testing.expectEqualStrings("example.com", try normalizeName(arena.allocator(), "EXAMPLE.COM."));
}

test "hmac sha1 matches RFC 2202 vector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings(
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        try hmacSha1Hex(arena.allocator(), "Jefe", "what do ya want for nothing?"),
    );
}

test "base64 encoding matches standard" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings("Zm9vYmFy", try base64Encode(arena.allocator(), "foobar"));
}

test "hmac sha256 matches RFC 4231 vector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings(
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        try hmacSha256Hex(arena.allocator(), "Jefe", "what do ya want for nothing?"),
    );
}

test "sha256 hex matches known vector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        try sha256Hex(arena.allocator(), "abc"),
    );
}
