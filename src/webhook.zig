const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const http = @import("http.zig");
const Logger = @import("logger.zig").Logger;

pub const Status = enum {
    nothing,
    failed,
    success,
    unchanged,
};

pub const Runtime = struct {
    fail_count: u32 = 0,
};

pub const EntryData = struct {
    ipv4_addr: []const u8 = "",
    ipv4_domains: []const []const u8 = &.{},
    ipv4_status: Status = .nothing,
    ipv6_addr: []const u8 = "",
    ipv6_domains: []const []const u8 = &.{},
    ipv6_status: Status = .nothing,
};

pub const TestResult = struct {
    status: u16,
    method: []const u8,
    duration_ms: u64,
};

const test_entry_data = EntryData{
    .ipv4_addr = "203.0.113.10",
    .ipv4_domains = &.{"test.example.com"},
    .ipv4_status = .success,
    .ipv6_addr = "2001:db8::10",
    .ipv6_domains = &.{"test.example.com"},
    .ipv6_status = .success,
};

const Vars = struct {
    ipv4_addr: []const u8,
    ipv4_result: []const u8,
    ipv4_domains: []const u8,
    ipv6_addr: []const u8,
    ipv6_result: []const u8,
    ipv6_domains: []const u8,
    timestamp: []const u8,
};

fn statusText(status: Status) []const u8 {
    return switch (status) {
        .success => "成功",
        .failed => "失败",
        .unchanged, .nothing => "未改变",
    };
}

fn joinDomains(alloc: Allocator, domains: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    for (domains, 0..) |domain, index| {
        if (index > 0) try out.append(alloc, ',');
        try out.appendSlice(alloc, domain);
    }
    return try out.toOwnedSlice(alloc);
}

fn lookupPlaceholder(key: []const u8, vars: Vars) ?[]const u8 {
    if (std.mem.eql(u8, key, "ipv4Addr")) return vars.ipv4_addr;
    if (std.mem.eql(u8, key, "ipv4Result")) return vars.ipv4_result;
    if (std.mem.eql(u8, key, "ipv4Domains")) return vars.ipv4_domains;
    if (std.mem.eql(u8, key, "ipv6Addr")) return vars.ipv6_addr;
    if (std.mem.eql(u8, key, "ipv6Result")) return vars.ipv6_result;
    if (std.mem.eql(u8, key, "ipv6Domains")) return vars.ipv6_domains;
    if (std.mem.eql(u8, key, "timestamp")) return vars.timestamp;
    return null;
}

fn replacePlaceholders(alloc: Allocator, template: []const u8, vars: Vars) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);

    var i: usize = 0;
    while (i < template.len) {
        if (template[i] == '#' and i + 1 < template.len and template[i + 1] == '{') {
            if (std.mem.indexOfPos(u8, template, i + 2, "}")) |end| {
                const key = template[i + 2 .. end];
                if (lookupPlaceholder(key, vars)) |value| {
                    try out.appendSlice(alloc, value);
                    i = end + 1;
                    continue;
                }
            }
        }
        try out.append(alloc, template[i]);
        i += 1;
    }

    return try out.toOwnedSlice(alloc);
}

fn hasContentType(headers: std.json.ObjectMap) bool {
    var it = headers.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "content-type")) return true;
    }
    return false;
}

fn isValidJson(alloc: Allocator, text: []const u8) bool {
    if (std.json.parseFromSliceLeaky(std.json.Value, alloc, text, .{})) |_| {
        return true;
    } else |_| {
        return false;
    }
}

const PreparedRequest = struct {
    method: std.http.Method,
    url: []const u8,
    body: []const u8,
    headers: std.ArrayList(std.http.Header),

    fn deinit(self: *PreparedRequest, alloc: Allocator) void {
        self.headers.deinit(alloc);
    }
};

fn prepareRequest(
    alloc: Allocator,
    webhook: *const config.Webhook,
    data: EntryData,
    timestamp: []const u8,
) !PreparedRequest {
    const ipv4_domains = try joinDomains(alloc, data.ipv4_domains);
    const ipv6_domains = try joinDomains(alloc, data.ipv6_domains);
    const vars = Vars{
        .ipv4_addr = data.ipv4_addr,
        .ipv4_result = statusText(data.ipv4_status),
        .ipv4_domains = ipv4_domains,
        .ipv6_addr = data.ipv6_addr,
        .ipv6_result = statusText(data.ipv6_status),
        .ipv6_domains = ipv6_domains,
        .timestamp = timestamp,
    };

    const url = try replacePlaceholders(alloc, webhook.url, vars);
    const body = try replacePlaceholders(alloc, webhook.body, vars);

    var headers: std.ArrayList(std.http.Header) = .empty;
    errdefer headers.deinit(alloc);

    var configured_headers: ?std.json.ObjectMap = null;
    switch (webhook.headers) {
        .object => |map| {
            configured_headers = map;
            var it = map.iterator();
            while (it.next()) |entry| {
                const value = switch (entry.value_ptr.*) {
                    .string => |s| s,
                    else => continue,
                };
                try headers.append(alloc, .{
                    .name = entry.key_ptr.*,
                    .value = value,
                });
            }
        },
        else => {},
    }

    const is_post = body.len > 0;
    if (is_post) {
        const has_ct = if (configured_headers) |map| hasContentType(map) else false;
        if (!has_ct) {
            const content_type = if (isValidJson(alloc, body))
                "application/json"
            else
                "application/x-www-form-urlencoded";
            try headers.append(alloc, .{ .name = "Content-Type", .value = content_type });
        }
    }

    return .{
        .method = if (is_post) .POST else .GET,
        .url = url,
        .body = body,
        .headers = headers,
    };
}

pub fn maybeSend(
    io: Io,
    client: *std.http.Client,
    alloc: Allocator,
    webhook: *const config.Webhook,
    data: EntryData,
    runtime: *Runtime,
    logger: ?*Logger,
) !void {
    if (webhook.url.len == 0) return;
    if (data.ipv4_status == .nothing and data.ipv6_status == .nothing) return;

    const any_failed = data.ipv4_status == .failed or data.ipv6_status == .failed;
    if (any_failed) {
        runtime.fail_count += 1;
        if (runtime.fail_count != 3) {
            if (logger) |log| {
                log.info("Webhook delayed until failure count reaches 3 (current {d})", .{runtime.fail_count});
            }
            return;
        }
    } else {
        runtime.fail_count = 0;
    }

    const timestamp = try std.fmt.allocPrint(alloc, "{d}", .{Io.Timestamp.now(io, .real).toSeconds()});
    var request = try prepareRequest(alloc, webhook, data, timestamp);
    defer request.deinit(alloc);

    var response = http.request(
        client,
        alloc,
        request.method,
        request.url,
        request.headers.items,
        if (request.body.len > 0) request.body else null,
    ) catch |err| {
        if (logger) |log| log.err("Webhook request failed: {s}", .{@errorName(err)});
        return;
    };

    if (response.status >= 200 and response.status < 300) {
        if (logger) |log| log.info("Webhook sent (HTTP {d})", .{response.status});
    } else {
        if (logger) |log| log.warn("Webhook returned HTTP {d}", .{response.status});
    }
    _ = &response;
}

/// Send a single webhook request with deterministic sample values. This does not
/// touch daemon runtime state, and HTTP error status codes are returned instead
/// of being logged and hidden.
pub fn sendTest(
    io: Io,
    client: *std.http.Client,
    alloc: Allocator,
    webhook: *const config.Webhook,
) !TestResult {
    const timestamp = try std.fmt.allocPrint(alloc, "{d}", .{Io.Timestamp.now(io, .real).toSeconds()});
    var request = try prepareRequest(alloc, webhook, test_entry_data, timestamp);
    defer request.deinit(alloc);

    const started = Io.Timestamp.now(io, .real).toMilliseconds();
    const response = try http.request(
        client,
        alloc,
        request.method,
        request.url,
        request.headers.items,
        if (request.body.len > 0) request.body else null,
    );
    const elapsed = Io.Timestamp.now(io, .real).toMilliseconds() - started;
    return .{
        .status = response.status,
        .method = if (request.method == .POST) "POST" else "GET",
        .duration_ms = if (elapsed > 0) @intCast(elapsed) else 0,
    };
}

test "webhook placeholder replacement" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const vars = Vars{
        .ipv4_addr = "1.2.3.4",
        .ipv4_result = "成功",
        .ipv4_domains = "a.example.com,b.example.com",
        .ipv6_addr = "",
        .ipv6_result = "未改变",
        .ipv6_domains = "",
        .timestamp = "123",
    };

    const out = try replacePlaceholders(alloc, "#{ipv4Addr}|#{ipv4Result}|#{ipv4Domains}|#{ipv6Addr}|#{timestamp}", vars);
    try std.testing.expectEqualStrings("1.2.3.4|成功|a.example.com,b.example.com||123", out);

    const domains = try joinDomains(alloc, &.{ "a.example.com", "b.example.com" });
    try std.testing.expectEqualStrings("a.example.com,b.example.com", domains);
}

test "webhook test request resolves sample values and JSON content type" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const webhook = config.Webhook{
        .url = "https://example.com/hook/#{ipv4Addr}/#{ipv6Addr}",
        .body = "{\"v4\":\"#{ipv4Addr}\",\"v6\":\"#{ipv6Addr}\",\"result\":\"#{ipv4Result}\",\"domains\":\"#{ipv4Domains}\",\"ts\":\"#{timestamp}\"}",
        .headers = .null,
    };
    var request = try prepareRequest(alloc, &webhook, test_entry_data, "1700000000");
    defer request.deinit(alloc);

    try std.testing.expectEqualStrings(
        "https://example.com/hook/203.0.113.10/2001:db8::10",
        request.url,
    );
    try std.testing.expectEqualStrings(
        "{\"v4\":\"203.0.113.10\",\"v6\":\"2001:db8::10\",\"result\":\"成功\",\"domains\":\"test.example.com\",\"ts\":\"1700000000\"}",
        request.body,
    );
    try std.testing.expectEqual(std.http.Method.POST, request.method);

    var content_type: ?[]const u8 = null;
    for (request.headers.items) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "content-type")) {
            try std.testing.expect(content_type == null);
            content_type = header.value;
        }
    }
    try std.testing.expectEqualStrings("application/json", content_type.?);
}

test "webhook test request without body uses GET and keeps configured headers" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const webhook = try config.parseWebhook(
        alloc,
        "{\"url\":\"https://example.com/hook\",\"body\":\"\",\"headers\":{\"X-Test\":\"1\",\"Content-Type\":\"text/plain\"}}",
    );
    var request = try prepareRequest(alloc, &webhook, test_entry_data, "1700000000");
    defer request.deinit(alloc);

    try std.testing.expectEqual(std.http.Method.GET, request.method);
    try std.testing.expectEqualStrings("", request.body);
    try std.testing.expectEqual(@as(usize, 2), request.headers.items.len);

    var x_test: ?[]const u8 = null;
    var content_type: ?[]const u8 = null;
    for (request.headers.items) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "x-test")) x_test = header.value;
        if (std.ascii.eqlIgnoreCase(header.name, "content-type")) content_type = header.value;
    }
    try std.testing.expectEqualStrings("1", x_test.?);
    try std.testing.expectEqualStrings("text/plain", content_type.?);
}

test "webhook trigger guard" {
    try std.testing.expectEqualStrings("未改变", statusText(.unchanged));
    try std.testing.expectEqualStrings("成功", statusText(.success));
}
