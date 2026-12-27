const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const default_timeout_secs: u32 = 20;
pub const max_timeout_secs: u32 = 120;
pub const default_retry_count: u32 = 1;
pub const max_retry_count: u32 = 5;
const retry_delay_ms: u64 = 1000;

const RuntimeOptions = struct {
    timeout_secs: u32 = default_timeout_secs,
    retry_count: u32 = default_retry_count,
};

threadlocal var runtime_options: RuntimeOptions = .{};

/// Configure request defaults for the current thread. The daemon calls this
/// after loading and reloading configuration.
pub fn configure(timeout_secs: u32, retry_count: u32) void {
    runtime_options = .{
        .timeout_secs = @min(@max(timeout_secs, 1), max_timeout_secs),
        .retry_count = @min(retry_count, max_retry_count),
    };
}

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
/// allocated from `alloc`; the client must outlive the request. Every request
/// uses the configured timeout; GET and HEAD additionally use the retry policy.
pub fn request(
    client: *std.http.Client,
    alloc: Allocator,
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header,
    payload: ?[]const u8,
) !Response {
    return requestInternal(client, alloc, method, url, headers, payload, true);
}

/// Like `request`, but makes a single attempt. Used for webhook and callback
/// delivery, where repeating a request could duplicate side effects.
pub fn requestOnce(
    client: *std.http.Client,
    alloc: Allocator,
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header,
    payload: ?[]const u8,
) !Response {
    return requestInternal(client, alloc, method, url, headers, payload, false);
}

fn requestInternal(
    client: *std.http.Client,
    alloc: Allocator,
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header,
    payload: ?[]const u8,
    allow_retry: bool,
) !Response {
    const options = runtime_options;
    const max_attempts: u32 = if (allow_retry and shouldRetryMethod(method))
        options.retry_count + 1
    else
        1;
    var attempt: u32 = 0;
    while (true) {
        const result = requestWithTimeout(client, alloc, method, url, headers, payload, options.timeout_secs);
        attempt += 1;
        const response = result catch |err| {
            if (attempt >= max_attempts or !isRetryableError(err)) return err;
            try retryDelay(client.io);
            continue;
        };
        if (attempt < max_attempts and isRetryableStatus(response.status)) {
            alloc.free(response.body);
            alloc.free(response.headers);
            try retryDelay(client.io);
            continue;
        }
        return response;
    }
}

fn shouldRetryMethod(method: std.http.Method) bool {
    return method == .GET or method == .HEAD;
}

pub fn isRetryableStatus(status: u16) bool {
    return status == 408 or status == 425 or status == 429 or (status >= 500 and status <= 599);
}

pub fn isRetryableError(err: anyerror) bool {
    return switch (err) {
        error.OutOfMemory,
        error.Canceled,
        error.UnexpectedCharacter,
        error.InvalidFormat,
        error.InvalidPort,
        error.InvalidHostName,
        error.UriMissingHost,
        error.UnsupportedUriScheme,
        error.TlsInitializationFailed,
        error.CertificateBundleLoadFailure,
        error.UnsupportedCompressionMethod,
        => false,
        else => true,
    };
}

fn retryDelay(io: Io) !void {
    try Io.sleep(io, Io.Duration.fromMilliseconds(@intCast(retry_delay_ms)), .awake);
}

const AttemptOutcome = struct {
    response: ?Response = null,
    err: ?anyerror = null,
};

const RequestRace = union(enum) {
    request: AttemptOutcome,
    timeout: void,
};

fn requestTask(
    client: *std.http.Client,
    alloc: Allocator,
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header,
    payload: ?[]const u8,
) AttemptOutcome {
    const response = requestRaw(client, alloc, method, url, headers, payload) catch |err| {
        return .{ .err = err };
    };
    return .{ .response = response };
}

fn timeoutTask(io: Io, timeout_secs: i64) void {
    Io.sleep(io, Io.Duration.fromSeconds(timeout_secs), .awake) catch {};
}

fn freeRaceOutcome(alloc: Allocator, outcome: RequestRace) void {
    switch (outcome) {
        .request => |attempt| {
            if (attempt.response) |response| {
                alloc.free(response.body);
                alloc.free(response.headers);
            }
        },
        .timeout => {},
    }
}

fn drainCanceled(selected: anytype, alloc: Allocator) void {
    var queued = selected.cancel();
    while (queued) |outcome| : (queued = selected.cancel()) {
        freeRaceOutcome(alloc, outcome);
    }
}

fn requestWithTimeout(
    client: *std.http.Client,
    alloc: Allocator,
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header,
    payload: ?[]const u8,
    timeout_secs: u32,
) !Response {
    if (timeout_secs == 0) {
        return requestRaw(client, alloc, method, url, headers, payload);
    }

    const io = client.io;
    var storage: [2]RequestRace = undefined;
    var selected = Io.Select(RequestRace).init(io, &storage);
    selected.concurrent(.timeout, timeoutTask, .{ io, @as(i64, @intCast(timeout_secs)) }) catch {
        return requestRaw(client, alloc, method, url, headers, payload);
    };
    selected.concurrent(.request, requestTask, .{ client, alloc, method, url, headers, payload }) catch {
        selected.cancelDiscard();
        return requestRaw(client, alloc, method, url, headers, payload);
    };

    const result = selected.await() catch |err| {
        drainCanceled(&selected, alloc);
        return err;
    };
    if (result == .timeout) {
        // Wait for the HTTP task to unwind before the client can be reused,
        // and release any response that completed while timing out.
        drainCanceled(&selected, alloc);
        return error.Timeout;
    }
    selected.cancelDiscard();
    switch (result) {
        .request => |outcome| {
            if (outcome.response) |response| return response;
            return outcome.err orelse error.Unexpected;
        },
        .timeout => unreachable,
    }
}

/// Raw single HTTP attempt with no timeout wrapper or retry behavior.
fn requestRaw(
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
    defer filtered_headers.deinit(alloc);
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
    errdefer alloc.free(header_bytes);

    const bodyless = method == .HEAD or
        response.head.status.class() == .informational or
        response.head.status == .no_content or
        response.head.status == .not_modified;
    if (bodyless and method != .HEAD) {
        // std.http only skips body draining for HEAD responses. Empty
        // responses to other methods must close the connection so that
        // Request.deinit does not wait for a body that will never arrive.
        if (req.connection) |connection| connection.closing = true;
    }

    var body: Io.Writer.Allocating = .init(alloc);
    defer body.deinit();
    if (!bodyless) {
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
        _ = reader.streamRemaining(&body.writer) catch |err| switch (err) {
            error.ReadFailed => return response.bodyErr() orelse error.ReadFailed,
            else => |e| return e,
        };
    }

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

test "http retry policy only retries idempotent transient failures" {
    try std.testing.expect(shouldRetryMethod(.GET));
    try std.testing.expect(shouldRetryMethod(.HEAD));
    try std.testing.expect(!shouldRetryMethod(.POST));
    try std.testing.expect(!shouldRetryMethod(.PUT));
    try std.testing.expect(isRetryableStatus(408));
    try std.testing.expect(isRetryableStatus(425));
    try std.testing.expect(isRetryableStatus(429));
    try std.testing.expect(isRetryableStatus(500));
    try std.testing.expect(isRetryableStatus(599));
    try std.testing.expect(!isRetryableStatus(404));
    try std.testing.expect(!isRetryableStatus(400));
    try std.testing.expect(isRetryableError(error.Timeout));
    try std.testing.expect(isRetryableError(error.ConnectionRefused));
    try std.testing.expect(!isRetryableError(error.InvalidHostName));
    try std.testing.expect(!isRetryableError(error.OutOfMemory));
    try std.testing.expect(!isRetryableError(error.Canceled));
}
