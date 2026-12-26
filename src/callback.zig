const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const provider_meta = @import("provider_meta.zig");
const common = @import("provider_common.zig");
const http = @import("http.zig");
const version = @import("version.zig").version;
const Logger = @import("logger.zig").Logger;

const ConfiguredHeader = struct {
    name: []const u8,
    value: []const u8,
};

const Vars = struct {
    ip: []const u8,
    domain: []const u8,
    record_type: []const u8,
    ttl: []const u8,
    family: []const u8,
    timestamp: []const u8,
};

const Api = struct {
    alloc: Allocator,
    client: *std.http.Client,
    url_template: []const u8,
    method: std.http.Method,
    body_template: []const u8,
    headers: []const ConfiguredHeader,
    logger: ?*Logger,

    fn init(
        entry: *const config.DnsEntry,
        client: *std.http.Client,
        alloc: Allocator,
        logger: ?*Logger,
    ) !Api {
        const creds: *const std.json.ObjectMap = switch (entry.credentials) {
            .object => |*obj| obj,
            else => return error.InvalidCredentials,
        };
        const url_template = provider_meta.credentialString(creds, "url") orelse
            return error.CallbackCredentialsRequired;
        if (!std.mem.startsWith(u8, url_template, "http://") and
            !std.mem.startsWith(u8, url_template, "https://"))
        {
            return error.CallbackInvalidUrl;
        }
        const body_template = provider_meta.credentialString(creds, "body") orelse "";
        const method_text = provider_meta.credentialString(creds, "method");
        const method = try selectMethod(method_text, body_template.len);

        var headers: std.ArrayList(ConfiguredHeader) = .empty;
        if (provider_meta.credentialString(creds, "headers")) |headers_text| {
            const parsed = std.json.parseFromSliceLeaky(std.json.Value, alloc, headers_text, .{
                .allocate = .alloc_always,
            }) catch return error.CallbackInvalidHeaders;
            switch (parsed) {
                .object => |obj| {
                    var iterator = obj.iterator();
                    while (iterator.next()) |item| {
                        const value = switch (item.value_ptr.*) {
                            .string => |text| text,
                            else => return error.CallbackInvalidHeaders,
                        };
                        try headers.append(alloc, .{ .name = item.key_ptr.*, .value = value });
                    }
                },
                .null => {},
                else => return error.CallbackInvalidHeaders,
            }
        }
        return .{
            .alloc = alloc,
            .client = client,
            .url_template = url_template,
            .method = method,
            .body_template = body_template,
            .headers = try headers.toOwnedSlice(alloc),
            .logger = logger,
        };
    }

    fn send(
        self: *Api,
        domain: []const u8,
        record_type: []const u8,
        ip: []const u8,
        ttl: u32,
        now: i64,
    ) !void {
        const ttl_text = try std.fmt.allocPrint(self.alloc, "{d}", .{ttl});
        const timestamp = try std.fmt.allocPrint(self.alloc, "{d}", .{now});
        const family = if (std.mem.eql(u8, record_type, "A")) "ipv4" else "ipv6";
        const vars = Vars{
            .ip = ip,
            .domain = domain,
            .record_type = record_type,
            .ttl = ttl_text,
            .family = family,
            .timestamp = timestamp,
        };
        const url = try replacePlaceholders(self.alloc, self.url_template, vars, true);

        var headers: std.ArrayList(std.http.Header) = .empty;
        var has_content_type = false;
        var has_user_agent = false;
        for (self.headers) |header| {
            const value = try replacePlaceholders(self.alloc, header.value, vars, false);
            if (std.ascii.eqlIgnoreCase(header.name, "content-type")) has_content_type = true;
            if (std.ascii.eqlIgnoreCase(header.name, "user-agent")) has_user_agent = true;
            try headers.append(self.alloc, .{ .name = header.name, .value = value });
        }
        const body = if (self.method == .POST)
            try replacePlaceholders(self.alloc, self.body_template, vars, false)
        else
            "";
        if (self.method == .POST and body.len > 0 and !has_content_type) {
            const content_type = if (isValidJson(self.alloc, body))
                "application/json"
            else
                "application/x-www-form-urlencoded";
            try headers.append(self.alloc, .{ .name = "Content-Type", .value = content_type });
        }
        if (!has_user_agent) {
            const user_agent = try std.fmt.allocPrint(self.alloc, "ddnsync/{s}", .{version});
            try headers.append(self.alloc, .{ .name = "User-Agent", .value = user_agent });
        }

        const payload: ?[]const u8 = if (self.method == .POST) body else null;
        const response = try http.requestOnce(
            self.client,
            self.alloc,
            self.method,
            url,
            headers.items,
            payload,
        );
        if (response.status < 200 or response.status >= 300) {
            if (self.logger) |log| {
                log.err("Callback HTTP {d} for {s}: {s}", .{
                    response.status, domain, trimForLog(response.body),
                });
            }
            return error.CallbackHttpError;
        }
        if (self.logger) |log| {
            log.info("Callback: {s} {s} -> HTTP {d}", .{ record_type, domain, response.status });
        }
    }
};

fn trimForLog(body: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, body, " \t\r\n");
    if (trimmed.len <= 200) return trimmed;
    return trimmed[0..200];
}

fn selectMethod(method_text: ?[]const u8, body_len: usize) !std.http.Method {
    if (method_text) |text| {
        if (std.ascii.eqlIgnoreCase(text, "GET")) return .GET;
        if (std.ascii.eqlIgnoreCase(text, "POST")) return .POST;
        return error.CallbackInvalidMethod;
    }
    return if (body_len > 0) .POST else .GET;
}

fn isValidJson(alloc: Allocator, text: []const u8) bool {
    if (std.json.parseFromSliceLeaky(std.json.Value, alloc, text, .{})) |_| {
        return true;
    } else |_| {
        return false;
    }
}

fn lookupPlaceholder(key: []const u8, vars: Vars) ?[]const u8 {
    if (std.mem.eql(u8, key, "ip")) return vars.ip;
    if (std.mem.eql(u8, key, "domain")) return vars.domain;
    if (std.mem.eql(u8, key, "type")) return vars.record_type;
    if (std.mem.eql(u8, key, "ttl")) return vars.ttl;
    if (std.mem.eql(u8, key, "family")) return vars.family;
    if (std.mem.eql(u8, key, "timestamp")) return vars.timestamp;
    return null;
}

fn replacePlaceholders(
    alloc: Allocator,
    template: []const u8,
    vars: Vars,
    encode_values: bool,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var index: usize = 0;
    while (index < template.len) {
        if (template[index] == '#' and index + 1 < template.len and template[index + 1] == '{') {
            if (std.mem.indexOfPos(u8, template, index + 2, "}")) |end| {
                const key = template[index + 2 .. end];
                if (lookupPlaceholder(key, vars)) |value| {
                    if (encode_values) {
                        try out.appendSlice(alloc, try common.percentEncode(alloc, value, false));
                    } else {
                        try out.appendSlice(alloc, value);
                    }
                    index = end + 1;
                    continue;
                }
            }
        }
        try out.append(alloc, template[index]);
        index += 1;
    }
    return out.toOwnedSlice(alloc);
}

pub fn updateFamily(
    entry: *const config.DnsEntry,
    client: *std.http.Client,
    alloc: Allocator,
    family: config.IpConfig,
    record_type: []const u8,
    ip: []const u8,
    io: std.Io,
    now: i64,
    logger: ?*Logger,
) !common.Outcome {
    _ = io;
    if (family.domains.len == 0) return .{ .kind = .unchanged };
    if (!std.mem.eql(u8, record_type, "A") and !std.mem.eql(u8, record_type, "AAAA")) {
        return error.UnsupportedRecordType;
    }
    var api = try Api.init(entry, client, alloc, logger);
    var outcome = common.Outcome{};

    for (family.domains) |raw_domain| {
        const domain = try common.normalizeName(alloc, raw_domain);
        api.send(domain, record_type, ip, entry.ttl, now) catch |err| {
            outcome.failed += 1;
            outcome.message = @errorName(err);
            if (logger) |log| {
                log.err("Callback: failed for {s} {s}: {s}", .{
                    record_type, domain, @errorName(err),
                });
            }
            continue;
        };
        outcome.changed += 1;
    }

    common.finalize(&outcome);
    return outcome;
}

test "Callback placeholder encoding" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const vars = Vars{
        .ip = "2001:db8::7",
        .domain = "home.example.com",
        .record_type = "AAAA",
        .ttl = "3600",
        .family = "ipv6",
        .timestamp = "100",
    };
    const url = try replacePlaceholders(
        alloc,
        "https://callback.example/update?ip=#{ip}&domain=#{domain}&type=#{type}&ttl=#{ttl}&unknown=#{nope}",
        vars,
        true,
    );
    try std.testing.expectEqualStrings(
        "https://callback.example/update?ip=2001%3Adb8%3A%3A7&domain=home.example.com&type=AAAA&ttl=3600&unknown=#{nope}",
        url,
    );
    const body = try replacePlaceholders(
        alloc,
        "{\"ip\":\"#{ip}\",\"family\":\"#{family}\",\"timestamp\":\"#{timestamp}\"}",
        vars,
        false,
    );
    try std.testing.expectEqualStrings(
        "{\"ip\":\"2001:db8::7\",\"family\":\"ipv6\",\"timestamp\":\"100\"}",
        body,
    );
    try std.testing.expectEqual(std.http.Method.POST, try selectMethod(null, 3));
    try std.testing.expectEqual(std.http.Method.GET, try selectMethod(null, 0));
    try std.testing.expectEqual(std.http.Method.GET, try selectMethod("get", 0));
    try std.testing.expectEqual(std.http.Method.POST, try selectMethod("post", 0));
    try std.testing.expectError(error.CallbackInvalidMethod, selectMethod("PUT", 0));
}
