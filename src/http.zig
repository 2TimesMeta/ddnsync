const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Response = struct {
    status: u16,
    body: []u8,
};

/// Perform an HTTP(S) request using a caller-owned client. The returned body is
/// allocated from `alloc`; the client must outlive the request.
pub fn request(
    client: *std.http.Client,
    alloc: Allocator,
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header,
    payload: ?[]const u8,
) !Response {
    var body: Io.Writer.Allocating = .init(alloc);
    defer body.deinit();

    const result = try client.fetch(.{
        .location = .{ .url = url },
        .method = method,
        .payload = payload,
        .extra_headers = headers,
        .response_writer = &body.writer,
    });

    const text = try alloc.dupe(u8, body.written());
    return .{
        .status = @intCast(@intFromEnum(result.status)),
        .body = text,
    };
}
