const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const common = @import("provider_common.zig");
const Logger = @import("logger.zig").Logger;
const cloudflare = @import("cloudflare.zig");
const tencentcloud = @import("tencentcloud.zig");
const dnspod = @import("dnspod.zig");
const aliyun = @import("aliyun.zig");
const huaweicloud = @import("huaweicloud.zig");
const baiducloud = @import("baiducloud.zig");

pub const Outcome = common.Outcome;

/// Dispatch a DNS record update to the configured provider. Provider modules
/// own transport and signing details; the daemon only handles scheduling,
/// IP detection, retries and webhook state.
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
) !Outcome {
    if (std.mem.eql(u8, entry.provider, "cloudflare")) {
        return cloudflare.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "tencentcloud")) {
        return tencentcloud.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "dnspod")) {
        return dnspod.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "aliyun")) {
        return aliyun.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "huaweicloud")) {
        return huaweicloud.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "baiducloud")) {
        return baiducloud.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    return error.UnsupportedProvider;
}

test "provider dispatch rejects unknown provider" {
    var entry = config.DnsEntry{
        .provider = "unknown",
        .ipv4 = .{ .enable = true, .domains = &.{"a.example.com"} },
        .ipv6 = .{},
        .credentials = .null,
    };
    // Avoid touching the network: the provider check happens before any
    // client work, so a null client is never dereferenced.
    var dummy_client: std.http.Client = undefined;
    try std.testing.expectError(
        error.UnsupportedProvider,
        updateFamily(&entry, &dummy_client, undefined, entry.ipv4, "A", "192.0.2.1", undefined, 0, null),
    );
}
