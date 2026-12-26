const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const http = @import("http.zig");
const common = @import("provider_common.zig");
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

fn replacePlaceholders(alloc: Allocator, template: []const u8, vars: Vars, encode_values: bool) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);

    var i: usize = 0;
    while (i < template.len) {
        if (template[i] == '#' and i + 1 < template.len and template[i + 1] == '{') {
            if (std.mem.indexOfPos(u8, template, i + 2, "}")) |end| {
                const key = template[i + 2 .. end];
                if (lookupPlaceholder(key, vars)) |value| {
                    if (encode_values) {
                        try out.appendSlice(alloc, try common.percentEncode(alloc, value, false));
                    } else {
                        try out.appendSlice(alloc, value);
                    }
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

fn resolveMethod(webhook: *const config.Webhook) std.http.Method {
    if (std.ascii.eqlIgnoreCase(webhook.method, "get")) return .GET;
    if (std.ascii.eqlIgnoreCase(webhook.method, "post")) return .POST;
    return if (webhook.body.len > 0) .POST else .GET;
}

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

    const url = try replacePlaceholders(alloc, webhook.url, vars, true);
    const body = try replacePlaceholders(alloc, webhook.body, vars, false);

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

    const method = resolveMethod(webhook);
    const is_post = method == .POST;
    if (is_post and body.len > 0) {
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
        .method = method,
        .url = url,
        .body = body,
        .headers = headers,
    };
}

const TriggerDecision = enum { skip, send };

fn evaluateTrigger(
    webhook: *const config.Webhook,
    data: EntryData,
    runtime: *Runtime,
    logger: ?*Logger,
) TriggerDecision {
    if (webhook.url.len == 0) return .skip;
    if (data.ipv4_status == .nothing and data.ipv6_status == .nothing) return .skip;

    const any_failed = data.ipv4_status == .failed or data.ipv6_status == .failed;
    if (any_failed) {
        runtime.fail_count += 1;
        if (runtime.fail_count != webhook.failure_threshold) {
            if (logger) |log| {
                if (webhook.notify_on_failure) {
                    log.info("Webhook delayed until failure count reaches {d} (current {d})", .{
                        webhook.failure_threshold,
                        runtime.fail_count,
                    });
                }
            }
            return .skip;
        }
        if (!webhook.notify_on_failure) {
            if (logger) |log| log.info("Webhook failure notifications disabled", .{});
            return .skip;
        }
        return .send;
    }

    runtime.fail_count = 0;
    if (!webhook.notify_on_success) {
        if (logger) |log| log.info("Webhook success notifications disabled", .{});
        return .skip;
    }
    return .send;
}

fn sleepRetry(io: Io, seconds: u32) bool {
    if (seconds == 0) return true;
    Io.sleep(io, Io.Duration.fromSeconds(@as(i64, @intCast(seconds))), .awake) catch return false;
    return true;
}

fn sendWithRetry(
    io: Io,
    client: *std.http.Client,
    alloc: Allocator,
    webhook: *const config.Webhook,
    request: *const PreparedRequest,
    logger: ?*Logger,
) void {
    const attempts = webhook.retry_count + 1;
    var attempt: u32 = 0;
    while (attempt < attempts) {
        attempt += 1;
        const payload: ?[]const u8 = if (request.method == .POST) request.body else null;
        const response = http.requestOnce(
            client,
            alloc,
            request.method,
            request.url,
            request.headers.items,
            payload,
        ) catch |err| {
            if (attempt < attempts and http.isRetryableError(err)) {
                if (logger) |log| {
                    log.warn("Webhook attempt {d}/{d} failed: {s}", .{ attempt, attempts, @errorName(err) });
                }
                if (!sleepRetry(io, webhook.retry_delay_secs)) return;
                continue;
            }
            if (logger) |log| log.err("Webhook request failed: {s}", .{@errorName(err)});
            return;
        };

        const status = response.status;
        alloc.free(response.body);
        alloc.free(response.headers);
        if (status >= 200 and status < 300) {
            if (logger) |log| log.info("Webhook sent (HTTP {d})", .{status});
            return;
        }
        if (attempt < attempts and http.isRetryableStatus(status)) {
            if (logger) |log| {
                log.warn("Webhook attempt {d}/{d} returned HTTP {d}", .{ attempt, attempts, status });
            }
            if (!sleepRetry(io, webhook.retry_delay_secs)) return;
            continue;
        }
        if (logger) |log| log.warn("Webhook returned HTTP {d}", .{status});
        return;
    }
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
    if (evaluateTrigger(webhook, data, runtime, logger) == .skip) return;

    const timestamp = try std.fmt.allocPrint(alloc, "{d}", .{Io.Timestamp.now(io, .real).toSeconds()});
    var request = try prepareRequest(alloc, webhook, data, timestamp);
    defer request.deinit(alloc);

    sendWithRetry(io, client, alloc, webhook, &request, logger);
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
    const response = try http.requestOnce(
        client,
        alloc,
        request.method,
        request.url,
        request.headers.items,
        if (request.method == .POST) request.body else null,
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

    const out = try replacePlaceholders(alloc, "#{ipv4Addr}|#{ipv4Result}|#{ipv4Domains}|#{ipv6Addr}|#{timestamp}", vars, false);
    try std.testing.expectEqualStrings("1.2.3.4|成功|a.example.com,b.example.com||123", out);

    const domains = try joinDomains(alloc, &.{ "a.example.com", "b.example.com" });
    try std.testing.expectEqualStrings("a.example.com,b.example.com", domains);
}

test "webhook URL placeholder values are percent-encoded" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const webhook = config.Webhook{
        .url = "https://example.com/hook?result=#{ipv4Result}&domains=#{ipv4Domains}&ip=#{ipv4Addr}",
        .body = "result=#{ipv4Result}",
        .headers = .null,
    };
    var request = try prepareRequest(alloc, &webhook, test_entry_data, "1700000000");
    defer request.deinit(alloc);

    try std.testing.expectEqualStrings(
        "https://example.com/hook?result=%E6%88%90%E5%8A%9F&domains=test.example.com&ip=203.0.113.10",
        request.url,
    );
    try std.testing.expectEqualStrings("result=成功", request.body);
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
        "https://example.com/hook/203.0.113.10/2001%3Adb8%3A%3A10",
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

test "webhook explicit method overrides body-based selection" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const post = try config.parseWebhook(
        alloc,
        "{\"url\":\"https://example.com/hook\",\"method\":\"post\",\"body\":\"\",\"headers\":{}}",
    );
    var post_request = try prepareRequest(alloc, &post, test_entry_data, "1700000000");
    defer post_request.deinit(alloc);
    try std.testing.expectEqual(std.http.Method.POST, post_request.method);
    try std.testing.expectEqualStrings("", post_request.body);
    try std.testing.expectEqual(@as(usize, 0), post_request.headers.items.len);

    const get = try config.parseWebhook(
        alloc,
        "{\"url\":\"https://example.com/hook\",\"method\":\"get\",\"body\":\"\",\"headers\":{}}",
    );
    var get_request = try prepareRequest(alloc, &get, test_entry_data, "1700000000");
    defer get_request.deinit(alloc);
    try std.testing.expectEqual(std.http.Method.GET, get_request.method);

    const auto = try config.parseWebhook(
        alloc,
        "{\"url\":\"https://example.com/hook\",\"body\":\"plain\",\"headers\":{}}",
    );
    var auto_request = try prepareRequest(alloc, &auto, test_entry_data, "1700000000");
    defer auto_request.deinit(alloc);
    try std.testing.expectEqual(std.http.Method.POST, auto_request.method);
    try std.testing.expectEqualStrings("application/x-www-form-urlencoded", auto_request.headers.items[0].value);
}

test "webhook trigger uses configured threshold and event switches" {
    const webhook = config.Webhook{
        .url = "https://example.com/hook",
        .failure_threshold = 3,
    };
    const failed = EntryData{ .ipv4_status = .failed };
    const succeeded = EntryData{ .ipv4_status = .success };
    const unchanged = EntryData{};
    var runtime = Runtime{};

    try std.testing.expectEqual(TriggerDecision.skip, evaluateTrigger(&webhook, unchanged, &runtime, null));
    try std.testing.expectEqual(@as(u32, 0), runtime.fail_count);
    try std.testing.expectEqual(TriggerDecision.skip, evaluateTrigger(&webhook, failed, &runtime, null));
    try std.testing.expectEqual(TriggerDecision.skip, evaluateTrigger(&webhook, failed, &runtime, null));
    try std.testing.expectEqual(TriggerDecision.send, evaluateTrigger(&webhook, failed, &runtime, null));
    try std.testing.expectEqual(TriggerDecision.skip, evaluateTrigger(&webhook, failed, &runtime, null));
    try std.testing.expectEqual(TriggerDecision.send, evaluateTrigger(&webhook, succeeded, &runtime, null));
    try std.testing.expectEqual(@as(u32, 0), runtime.fail_count);

    var no_success = webhook;
    no_success.notify_on_success = false;
    try std.testing.expectEqual(TriggerDecision.skip, evaluateTrigger(&no_success, succeeded, &runtime, null));

    var no_failure = webhook;
    no_failure.notify_on_failure = false;
    runtime.fail_count = 0;
    try std.testing.expectEqual(TriggerDecision.skip, evaluateTrigger(&no_failure, failed, &runtime, null));
    try std.testing.expectEqual(TriggerDecision.skip, evaluateTrigger(&no_failure, failed, &runtime, null));
    try std.testing.expectEqual(TriggerDecision.skip, evaluateTrigger(&no_failure, failed, &runtime, null));
    try std.testing.expectEqual(@as(u32, 3), runtime.fail_count);
    try std.testing.expectEqual(TriggerDecision.send, evaluateTrigger(&no_failure, succeeded, &runtime, null));
    try std.testing.expectEqual(@as(u32, 0), runtime.fail_count);
}
