const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Response = struct {
    status: u16,
    body: []u8,
};

/// Reconstruct the Host header value that `std.http` will send for `url`.
/// Signers must use exactly this value (including a non-default port) for the
/// host header they canonicalize.
pub fn hostHeader(alloc: Allocator, url: []const u8) ![]u8 {
    const uri = try std.Uri.parse(url);
    const host = uri.host orelse return error.UriMissingHost;
    const raw = try host.toRawMaybeAlloc(alloc);
    if (uri.port) |port| {
        return std.fmt.allocPrint(alloc, "{s}:{d}", .{ raw, port });
    }
    return alloc.dupe(u8, raw);
}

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
    // std.http always emits a default User-Agent. Passing our own value in
    // extra_headers would produce two User-Agent fields, so move it into the
    // overridable standard header instead.
    var filtered_headers: std.ArrayList(std.http.Header) = .empty;
    var user_agent: ?[]const u8 = null;
    for (headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "user-agent")) {
            if (user_agent == null) user_agent = header.value;
            continue;
        }
        try filtered_headers.append(alloc, header);
    }
    var standard_headers: std.http.Client.Request.Headers = .{};
    if (user_agent) |value| {
        standard_headers.user_agent = .{ .override = value };
    }

    var body: Io.Writer.Allocating = .init(alloc);
    defer body.deinit();

    const result = try client.fetch(.{
        .location = .{ .url = url },
        .method = method,
        .payload = payload,
        .headers = standard_headers,
        .extra_headers = filtered_headers.items,
        .response_writer = &body.writer,
    });

    const text = try alloc.dupe(u8, body.written());
    return .{
        .status = @intCast(@backingInt(result.status)),
        .body = text,
    };
}
