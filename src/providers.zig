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
const desec = @import("desec.zig");
const porkbun = @import("porkbun.zig");
const namesilo = @import("namesilo.zig");
const godaddy = @import("godaddy.zig");
const ns1 = @import("ns1.zig");
const dynadot = @import("dynadot.zig");
const rainyun = @import("rainyun.zig");
const eranet = @import("eranet.zig");
const namecheap = @import("namecheap.zig");
const dnsla = @import("dnsla.zig");
const gcore = @import("gcore.zig");
const edgeone = @import("edgeone.zig");
const shidai = @import("shidai.zig");
const aliesa = @import("aliesa.zig");
const tnethk = @import("tnethk.zig");
const callback = @import("callback.zig");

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
    if (std.mem.eql(u8, entry.provider, "desec")) {
        return desec.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "porkbun")) {
        return porkbun.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "namesilo")) {
        return namesilo.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "godaddy")) {
        return godaddy.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "ns1")) {
        return ns1.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "dynadot")) {
        return dynadot.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "rainyun")) {
        return rainyun.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "eranet")) {
        return eranet.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "namecheap")) {
        return namecheap.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "dnsla")) {
        return dnsla.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "gcore")) {
        return gcore.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "edgeone")) {
        return edgeone.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "shidai")) {
        return shidai.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "aliesa")) {
        return aliesa.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "tnethk")) {
        return tnethk.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
    }
    if (std.mem.eql(u8, entry.provider, "callback")) {
        return callback.updateFamily(entry, client, alloc, family, record_type, ip, io, now, logger);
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
