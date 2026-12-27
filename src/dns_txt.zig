const std = @import("std");
const config = @import("config.zig");
const Logger = @import("logger.zig").Logger;

pub const TxtMode = enum {
    record,
    rrset,
    whole_zone,
};

pub const TxtResult = enum {
    created,
    unchanged,
    deleted,
    missing,
};

pub const TxtCap = struct {
    mode: TxtMode,
    supports_ttl: bool = false,
    ttl_min: u32 = 0,
    ttl_max: u32 = 0,
    requires_zone: bool = false,
    needs_api_credentials: bool = false,
};

pub const TxtContext = struct {
    entry: *const config.DnsEntry,
    client: *std.http.Client,
    allocator: std.mem.Allocator,
    io: std.Io,
    now: i64,
    logger: ?*Logger,
};

pub const TxtRequest = struct {
    fqdn: []const u8,
    value: []const u8,
    ttl_seconds: u32 = 0,
};

pub const TxtOps = struct {
    provider: []const u8,
    cap: TxtCap,
    present: *const fn (context: TxtContext, request: TxtRequest) anyerror!TxtResult,
    cleanup: *const fn (context: TxtContext, request: TxtRequest) anyerror!TxtResult,
};

/// Most providers return TXT content as the raw ACME value. Some APIs wrap it
/// in one pair of double quotes; comparisons must ignore that presentation.
pub fn normalizeTxtContent(raw: []const u8) []const u8 {
    if (raw.len >= 2 and raw[0] == '"' and raw[raw.len - 1] == '"') {
        return raw[1 .. raw.len - 1];
    }
    return raw;
}

test "normalize TXT content strips one quote pair" {
    try std.testing.expectEqualStrings("abc123", normalizeTxtContent("\"abc123\""));
    try std.testing.expectEqualStrings("abc123", normalizeTxtContent("abc123"));
    try std.testing.expectEqualStrings("\"abc\"", normalizeTxtContent("\"\"abc\"\""));
}
