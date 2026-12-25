const std = @import("std");
const Allocator = std.mem.Allocator;

const IfAddrs = extern struct {
    next: ?*IfAddrs,
    name: [*:0]u8,
    flags: c_uint,
    addr: ?*std.c.sockaddr,
    netmask: ?*std.c.sockaddr,
    ifu: extern union {
        broadaddr: ?*std.c.sockaddr,
        dstaddr: ?*std.c.sockaddr,
    },
    data: ?*anyopaque,
};

extern "c" fn getifaddrs(ifap: *?*IfAddrs) c_int;
extern "c" fn freeifaddrs(ifa: ?*IfAddrs) void;

pub const Family = enum { ipv4, ipv6 };

pub const AddressEntry = struct {
    name: []const u8,
    family: []const u8,
    address: []const u8,
};

const ifa_secondary: c_uint = 0x01;
const ifa_deprecated: c_uint = 0x20;
const ifa_tentative: c_uint = 0x40;

fn bytesOf(addr: *const std.c.sockaddr) [*]const u8 {
    return @ptrCast(addr);
}

fn isUsableIp4(bytes: [4]u8) bool {
    if (bytes[0] == 0 or bytes[0] == 127) return false;
    if (bytes[0] == 169 and bytes[1] == 254) return false;
    if (bytes[0] == 255 and bytes[1] == 255 and bytes[2] == 255 and bytes[3] == 255) return false;
    return true;
}

fn isUsableIp6(bytes: [16]u8) bool {
    var all_zero = true;
    for (bytes) |b| {
        if (b != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return false;

    // ::1
    var loopback: [16]u8 = @splat(0);
    loopback[15] = 1;
    if (std.mem.eql(u8, &bytes, &loopback)) return false;

    // multicast
    if (bytes[0] == 0xff) return false;

    // link-local fe80::/10
    if (bytes[0] == 0xfe and (bytes[1] & 0xc0) == 0x80) return false;

    // IPv4-mapped ::ffff:0:0/96
    const mapped_prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (std.mem.eql(u8, bytes[0..12], &mapped_prefix)) return false;

    return true;
}

fn formatIp4Alloc(alloc: Allocator, bytes: [4]u8) ![]u8 {
    return std.fmt.allocPrint(alloc, "{d}.{d}.{d}.{d}", .{
        bytes[0], bytes[1], bytes[2], bytes[3],
    });
}

fn formatIp6Alloc(alloc: Allocator, bytes: [16]u8) ![]u8 {
    const unresolved: std.Io.net.Ip6Address.Unresolved = .{
        .bytes = bytes,
        .interface_name = null,
    };
    var buffer: [64]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try unresolved.format(&writer);
    const text = std.Io.Writer.buffered(&writer);
    return std.fmt.allocPrint(alloc, "{s}", .{text});
}

/// Detect the first usable address of the given interface and address family.
pub fn detect(alloc: Allocator, interface_name: []const u8, family: Family) ![]u8 {
    var ifap: ?*IfAddrs = null;
    if (getifaddrs(&ifap) != 0) return error.GetIfAddrsFailed;
    defer freeifaddrs(ifap);

    var it = ifap;
    while (it) |ifa| : (it = ifa.next) {
        const addr = ifa.addr orelse continue;
        const family_matches = switch (family) {
            .ipv4 => addr.family == std.c.AF.INET,
            .ipv6 => addr.family == std.c.AF.INET6,
        };
        if (!family_matches) continue;

        const name = std.mem.span(ifa.name);
        if (!std.mem.eql(u8, name, interface_name)) continue;

        const raw = bytesOf(addr);
        if (family == .ipv4) {
            var bytes: [4]u8 = undefined;
            @memcpy(&bytes, raw[4..8]);
            if (!isUsableIp4(bytes)) continue;
            return formatIp4Alloc(alloc, bytes);
        } else {
            if ((ifa.flags & (ifa_secondary | ifa_deprecated | ifa_tentative)) != 0) continue;
            var bytes: [16]u8 = undefined;
            @memcpy(&bytes, raw[8..24]);
            if (!isUsableIp6(bytes)) continue;
            return formatIp6Alloc(alloc, bytes);
        }
    }

    return error.InterfaceAddressNotFound;
}

/// List non-loopback interfaces with usable IPv4/IPv6 addresses.
pub fn listAddresses(alloc: Allocator) ![]AddressEntry {
    var list: std.ArrayList(AddressEntry) = .empty;
    errdefer list.deinit(alloc);

    var ifap: ?*IfAddrs = null;
    if (getifaddrs(&ifap) != 0) return error.GetIfAddrsFailed;
    defer freeifaddrs(ifap);

    var it = ifap;
    while (it) |ifa| : (it = ifa.next) {
        const addr = ifa.addr orelse continue;
        const raw = bytesOf(addr);

        if (addr.family == std.c.AF.INET) {
            var bytes: [4]u8 = undefined;
            @memcpy(&bytes, raw[4..8]);
            if (!isUsableIp4(bytes)) continue;
            const name = std.mem.span(ifa.name);
            if (std.mem.eql(u8, name, "lo")) continue;
            try list.append(alloc, .{
                .name = try alloc.dupe(u8, name),
                .family = "ipv4",
                .address = try formatIp4Alloc(alloc, bytes),
            });
        } else if (addr.family == std.c.AF.INET6) {
            if ((ifa.flags & (ifa_secondary | ifa_deprecated | ifa_tentative)) != 0) continue;
            var bytes: [16]u8 = undefined;
            @memcpy(&bytes, raw[8..24]);
            if (!isUsableIp6(bytes)) continue;
            const name = std.mem.span(ifa.name);
            if (std.mem.eql(u8, name, "lo")) continue;
            try list.append(alloc, .{
                .name = try alloc.dupe(u8, name),
                .family = "ipv6",
                .address = try formatIp6Alloc(alloc, bytes),
            });
        }
    }

    return try list.toOwnedSlice(alloc);
}

test "format ipv4 and ipv6" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    try std.testing.expectEqualStrings(
        "1.2.3.4",
        try formatIp4Alloc(alloc, .{ 1, 2, 3, 4 }),
    );
    try std.testing.expectEqualStrings(
        "240e:1c:200::1",
        try formatIp6Alloc(alloc, .{
            0x24, 0x0e, 0x00, 0x1c, 0x02, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        }),
    );
}
