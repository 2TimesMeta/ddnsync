const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Response = struct {
    status: u16,
    body: []u8,
    headers: []const u8 = "",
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

    const uri = try std.Uri.parse(url);
    var req = try client.request(method, uri, .{
        .redirect_behavior = .unhandled,
        .headers = standard_headers,
        .extra_headers = filtered_headers.items,
    });
    defer req.deinit();

    if (payload) |value| {
        req.transfer_encoding = .{ .content_length = value.len };
        var body_writer = try req.sendBodyUnflushed(&.{});
        try body_writer.writer.writeAll(value);
        try body_writer.end();
        try req.connection.?.flush();
    } else {
        try req.sendBodiless();
    }

    var redirect_buffer: [0]u8 = .{};
    var response = try req.receiveHead(&redirect_buffer);
    const header_bytes = try alloc.dupe(u8, response.head.bytes);

    const decompress_buffer: []u8 = switch (response.head.content_encoding) {
        .identity => &.{},
        .zstd => try client.allocator.alloc(u8, std.compress.zstd.default_window_len),
        .deflate, .gzip => try client.allocator.alloc(u8, std.compress.flate.max_window_len),
        .compress => return error.UnsupportedCompressionMethod,
    };
    defer if (response.head.content_encoding != .identity) client.allocator.free(decompress_buffer);

    var transfer_buffer: [64]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const reader = response.readerDecompressing(&transfer_buffer, &decompress, decompress_buffer);

    var body: Io.Writer.Allocating = .init(alloc);
    defer body.deinit();
    _ = reader.streamRemaining(&body.writer) catch |err| switch (err) {
        error.ReadFailed => return response.bodyErr().?,
        else => |e| return e,
    };

    const text = try alloc.dupe(u8, body.written());
    return .{
        .status = @intCast(@backingInt(response.head.status)),
        .body = text,
        .headers = header_bytes,
    };
}

/// Return the first value of an HTTP header from the raw response head.
/// `headers` must be the bytes captured in `Response.headers`.
pub fn headerValue(headers: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}
