const std = @import("std");
const version = @import("version.zig").version;

pub const FamilyState = struct {
    ip: []const u8 = "",
    result: []const u8 = "unknown",
    message: []const u8 = "",
    updated_at: i64 = 0,
    checked_at: i64 = 0,
};

pub const EntryState = struct {
    id: []const u8,
    enabled: bool = true,
    name: []const u8 = "",
    provider: []const u8 = "",
    ipv4: FamilyState = .{},
    ipv6: FamilyState = .{},
};

pub const State = struct {
    version: []const u8 = version,
    pid: u32 = 0,
    started_at: i64 = 0,
    updated_at: i64 = 0,
    interval_secs: u32 = 300,
    entries: []const EntryState = &.{},
};
