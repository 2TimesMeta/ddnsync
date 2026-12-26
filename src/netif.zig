const std = @import("std");
const Io = std.Io;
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

const proc_if_inet6_path = "/proc/net/if_inet6";
const proc_if_inet6_limit = 128 * 1024;

// Linux IFA_F_* 地址标志（来自 /proc/net/if_inet6 的 flags 字段）。
// 注意 getifaddrs 的 ifa_flags 是 IFF_* 接口标志，不能当作这里的地址标志使用。
const ifa_f_secondary: u32 = 0x01;
const ifa_f_optimistic: u32 = 0x04;
const ifa_f_dadfailed: u32 = 0x08;
const ifa_f_deprecated: u32 = 0x20;
const ifa_f_tentative: u32 = 0x40;
const unusable_ipv6_flags = ifa_f_secondary | ifa_f_optimistic | ifa_f_dadfailed |
    ifa_f_deprecated | ifa_f_tentative;

const ProcIpv6Entry = struct {
    name: []const u8,
    bytes: [16]u8,
    flags: u32,
};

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

fn parseHexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

fn parseProcIpv6Line(line: []const u8) ?ProcIpv6Entry {
    var tokens = std.mem.tokenizeAny(u8, line, " \t\r\n");
    const address_text = tokens.next() orelse return null;
    _ = tokens.next() orelse return null;
    _ = tokens.next() orelse return null;
    _ = tokens.next() orelse return null;
    const flags_text = tokens.next() orelse return null;
    const name = tokens.next() orelse return null;
    if (tokens.next() != null) return null;
    if (address_text.len != 32) return null;

    var bytes: [16]u8 = undefined;
    for (0..16) |i| {
        const hi = parseHexNibble(address_text[i * 2]) orelse return null;
        const lo = parseHexNibble(address_text[i * 2 + 1]) orelse return null;
        bytes[i] = (hi << 4) | lo;
    }
    const flags = std.fmt.parseInt(u32, flags_text, 16) catch return null;
    return .{ .name = name, .bytes = bytes, .flags = flags };
}

fn ipv6ProcEntryUsable(entry: ProcIpv6Entry) bool {
    if ((entry.flags & unusable_ipv6_flags) != 0) return false;
    if (std.mem.eql(u8, entry.name, "lo")) return false;
    return isUsableIp6(entry.bytes);
}

fn findProcIpv6(alloc: Allocator, text: []const u8, interface_name: []const u8) !?[]u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const entry = parseProcIpv6Line(line) orelse continue;
        if (!std.mem.eql(u8, entry.name, interface_name)) continue;
        if (!ipv6ProcEntryUsable(entry)) continue;
        return try formatIp6Alloc(alloc, entry.bytes);
    }
    return null;
}

fn appendProcIpv6(
    alloc: Allocator,
    text: []const u8,
    list: *std.ArrayList(AddressEntry),
) !void {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const entry = parseProcIpv6Line(line) orelse continue;
        if (!ipv6ProcEntryUsable(entry)) continue;
        try list.append(alloc, .{
            .name = try alloc.dupe(u8, entry.name),
            .family = "ipv6",
            .address = try formatIp6Alloc(alloc, entry.bytes),
        });
    }
}

fn ipv6SortRank(address: []const u8) u8 {
    // 2000::/3 是全球单播地址，优先于 ULA（fc00::/7）供网卡下拉框默认选择。
    if (address.len > 0 and (address[0] == '2' or address[0] == '3')) return 0;
    return 1;
}

fn sortIpv6Addresses(entries: []AddressEntry) void {
    std.mem.sort(AddressEntry, entries, {}, struct {
        fn lessThan(_: void, lhs: AddressEntry, rhs: AddressEntry) bool {
            return ipv6SortRank(lhs.address) < ipv6SortRank(rhs.address);
        }
    }.lessThan);
}

fn readSmallFile(io: Io, alloc: Allocator, path: []const u8, limit: usize) ![]u8 {
    // /proc 文件常报告 size=0，不能使用依赖文件大小的 readFileAlloc。
    var file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);

    var result: std.ArrayList(u8) = .empty;
    errdefer result.deinit(alloc);
    var buffer: [4096]u8 = undefined;
    while (true) {
        var iovec = [1][]u8{buffer[0..]};
        const count = file.readStreaming(io, iovec[0..]) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (count == 0) break;
        if (result.items.len + count > limit) return error.StreamTooLong;
        try result.appendSlice(alloc, buffer[0..count]);
    }
    return try result.toOwnedSlice(alloc);
}

fn readProcIpv6(io: Io, alloc: Allocator) ?[]u8 {
    return readSmallFile(io, alloc, proc_if_inet6_path, proc_if_inet6_limit) catch null;
}

/// Detect the first usable address of the given interface and address family.
pub fn detect(io: Io, alloc: Allocator, interface_name: []const u8, family: Family) ![]u8 {
    if (family == .ipv6) {
        const proc_text = readProcIpv6(io, alloc);
        if (proc_text) |text| {
            if (try findProcIpv6(alloc, text, interface_name)) |address| return address;
            return error.InterfaceAddressNotFound;
        }
    }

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
            var bytes: [16]u8 = undefined;
            @memcpy(&bytes, raw[8..24]);
            if (!isUsableIp6(bytes)) continue;
            return formatIp6Alloc(alloc, bytes);
        }
    }

    return error.InterfaceAddressNotFound;
}

/// List non-loopback interfaces with usable IPv4/IPv6 addresses.
pub fn listAddresses(io: Io, alloc: Allocator) ![]AddressEntry {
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
        }
    }

    const ipv6_start = list.items.len;
    const proc_text = readProcIpv6(io, alloc);
    if (proc_text) |text| {
        try appendProcIpv6(alloc, text, &list);
    } else {
        // 没有 /proc/net/if_inet6 时退回 getifaddrs。ifa_flags 是 IFF_* 接口标志，
        // 这里无法获得 IFA_F_* 地址状态，只能按地址类型筛选。
        var fallback = ifap;
        while (fallback) |ifa| : (fallback = ifa.next) {
            const addr = ifa.addr orelse continue;
            if (addr.family != std.c.AF.INET6) continue;
            const raw = bytesOf(addr);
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

    sortIpv6Addresses(list.items[ipv6_start..]);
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

test "parse proc ipv6 line and apply address flags" {
    const parsed = parseProcIpv6Line(
        "240e03910e94f80220e5fa3e3763ceda   44  40  00  00    ppp0",
    );
    try std.testing.expect(parsed != null);
    const entry = parsed.?;
    try std.testing.expectEqualStrings("ppp0", entry.name);
    try std.testing.expectEqual(@as(u32, 0), entry.flags);
    try std.testing.expectEqualSlices(u8, &.{
        0x24, 0x0e, 0x03, 0x91, 0x0e, 0x94, 0xf8, 0x02,
        0x20, 0xe5, 0xfa, 0x3e, 0x37, 0x63, 0xce, 0xda,
    }, &entry.bytes);
    try std.testing.expect(parseProcIpv6Line("") == null);
    try std.testing.expect(parseProcIpv6Line("garbage") == null);
}

test "find ipv6 from proc skips tentative, deprecated, and link-local addresses" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const fixture =
        "fe800000000000000000000000000001 01 40 20 80 lo\n" ++
        "20010db8000000000000000000000001 44 40 00 40 ppp0\n" ++
        "20010db8000000000000000000000003 44 40 00 20 ppp0\n" ++
        "20010db8000000000000000000000002 44 40 00 00 ppp0\n" ++
        "fd7a115ca1e000000000000000000001 46 80 00 80 tailscale0\n";

    const found = try findProcIpv6(alloc, fixture, "ppp0");
    try std.testing.expect(found != null);
    try std.testing.expectEqualStrings("2001:db8::2", found.?);
    try std.testing.expect((try findProcIpv6(alloc, fixture, "br0")) == null);
    try std.testing.expect((try findProcIpv6(alloc, fixture, "lo")) == null);
}

test "sort ipv6 addresses keeps global unicast before unique local addresses" {
    var entries = [_]AddressEntry{
        .{ .name = "tailscale0", .family = "ipv6", .address = "fd7a:115c:a1e0::1" },
        .{ .name = "br0", .family = "ipv6", .address = "2001:db8:391:e44::1" },
        .{ .name = "ppp0", .family = "ipv6", .address = "2001:db8::2" },
        .{ .name = "tailscale1", .family = "ipv6", .address = "fc00::1" },
    };
    sortIpv6Addresses(entries[0..]);
    try std.testing.expectEqualStrings("br0", entries[0].name);
    try std.testing.expectEqualStrings("ppp0", entries[1].name);
    try std.testing.expectEqualStrings("tailscale0", entries[2].name);
    try std.testing.expectEqualStrings("tailscale1", entries[3].name);
}
