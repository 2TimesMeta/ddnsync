const std = @import("std");
const Allocator = std.mem.Allocator;
const der = @import("der.zig");

pub const CertificateInfo = struct {
    not_before: u64,
    not_after: u64,
    fingerprint_sha256: [32]u8,
};

pub fn leafInfoFromPem(allocator: Allocator, pem: []const u8) !CertificateInfo {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const der_bytes = try der.pemDecode(scratch, pem, "CERTIFICATE");
    const parsed = try std.crypto.Certificate.parse(.{
        .buffer = der_bytes,
        .index = 0,
    });
    var fingerprint: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(der_bytes, &fingerprint, .{});
    return .{
        .not_before = parsed.validity.not_before,
        .not_after = parsed.validity.not_after,
        .fingerprint_sha256 = fingerprint,
    };
}

test "parse leaf certificate validity and fingerprint" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const info = try leafInfoFromPem(arena.allocator(), @embedFile("testdata/leaf.pem"));
    try std.testing.expect(info.not_after > info.not_before);
    const expected = [_]u8{
        0x76, 0x4b, 0x36, 0x12, 0xb6, 0x4c, 0x44, 0x64,
        0x09, 0xc0, 0x51, 0x25, 0x7a, 0x6c, 0x4c, 0x79,
        0xa1, 0x64, 0xb3, 0xd4, 0x2f, 0x72, 0x95, 0x53,
        0x05, 0x56, 0x0b, 0x81, 0x04, 0xec, 0x86, 0x03,
    };
    try std.testing.expectEqualSlices(u8, &expected, &info.fingerprint_sha256);
}
