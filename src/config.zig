const std = @import("std");
const Allocator = std.mem.Allocator;
const provider_meta = @import("provider_meta.zig");
const util = @import("util.zig");

pub const sentinel_secret = provider_meta.secret_mask;

pub const default_json =
    "{\"version\":1,\"interval_secs\":300,\"cache_times\":5,\"dns\":[]," ++
    "\"webhook\":{\"url\":\"\",\"body\":\"\",\"headers\":{}}}";

pub const Config = struct {
    version: u32 = 1,
    interval_secs: u32 = 300,
    cache_times: u32 = 5,
    dns: []DnsEntry = &.{},
    webhook: Webhook = .{},
};

pub const DnsEntry = struct {
    id: []const u8 = "",
    name: []const u8 = "",
    provider: []const u8 = "",
    credentials: std.json.Value = .null,
    ipv4: IpConfig = .{},
    ipv6: IpConfig = .{},
    ttl: u32 = 0,
};

pub const IpConfig = struct {
    enable: bool = false,
    get: []const u8 = "interface",
    interface: []const u8 = "",
    url: []const u8 = "",
    command: []const u8 = "",
    domains: []const []const u8 = &.{},
};

pub const Webhook = struct {
    url: []const u8 = "",
    body: []const u8 = "",
    headers: std.json.Value = .null,
};

pub fn parseConfig(alloc: Allocator, raw: []const u8) !Config {
    const cfg = try std.json.parseFromSliceLeaky(Config, alloc, raw, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    try validate(&cfg);
    return cfg;
}

pub fn parseWebhook(alloc: Allocator, raw: []const u8) !Webhook {
    const webhook = try std.json.parseFromSliceLeaky(Webhook, alloc, raw, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    try validateWebhook(&webhook);
    return webhook;
}

pub fn validate(cfg: *const Config) !void {
    if (cfg.version != 1) return error.UnsupportedConfigVersion;
    if (cfg.interval_secs < 1 or cfg.interval_secs > 36000) return error.InvalidInterval;
    if (cfg.cache_times < 1 or cfg.cache_times > 10000) return error.InvalidCacheTimes;

    for (cfg.dns, 0..) |entry, index| {
        const meta = provider_meta.find(entry.provider) orelse return error.UnsupportedProvider;
        if (entry.id.len == 0) return error.MissingEntryId;
        for (cfg.dns[0..index]) |prev| {
            if (std.mem.eql(u8, prev.id, entry.id)) return error.DuplicateEntryId;
        }

        switch (entry.credentials) {
            .object => |creds| try provider_meta.validateCredentials(entry.provider, creds),
            else => return error.InvalidCredentials,
        }

        if (entry.ttl != 0 and
            (!meta.supports_ttl or entry.ttl < meta.ttl_min or entry.ttl > meta.ttl_max))
        {
            return error.InvalidTtl;
        }
        if (entry.ipv6.enable and !meta.supports_ipv6) {
            return error.ProviderIpv6Unsupported;
        }
        try validateIpConfig(entry.ipv4);
        try validateIpConfig(entry.ipv6);
        if (!entry.ipv4.enable and !entry.ipv6.enable) {
            return error.NoIpFamilyEnabled;
        }
    }

    try validateWebhook(&cfg.webhook);
}

fn validateIpConfig(cfg: IpConfig) !void {
    if (!cfg.enable) return;

    if (std.mem.eql(u8, cfg.get, "interface")) {
        if (cfg.interface.len == 0) return error.MissingInterface;
    } else if (std.mem.eql(u8, cfg.get, "url")) {
        if (cfg.url.len == 0) return error.MissingUrl;
        if (!isHttpUrl(cfg.url)) return error.InvalidIpUrl;
    } else if (std.mem.eql(u8, cfg.get, "command")) {
        if (cfg.command.len == 0) return error.MissingCommand;
    } else {
        return error.InvalidIpGetType;
    }

    if (cfg.domains.len == 0) return error.MissingDomains;
    for (cfg.domains) |domain| try validateDomain(domain);
}

fn validateDomain(domain: []const u8) !void {
    if (domain.len == 0 or domain.len > 253) return error.InvalidDomain;
    if (domain[0] == '.' or domain[domain.len - 1] == '.') return error.InvalidDomain;

    var label_len: usize = 0;
    var saw_dot = false;
    for (domain) |ch| {
        if (ch == '.') {
            if (label_len == 0) return error.InvalidDomain;
            label_len = 0;
            saw_dot = true;
        } else {
            if (label_len >= 63) return error.InvalidDomain;
            if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_')) {
                return error.InvalidDomain;
            }
            label_len += 1;
        }
    }
    if (!saw_dot or label_len == 0) return error.InvalidDomain;
}

pub fn validateWebhook(webhook: *const Webhook) !void {
    if (webhook.url.len > 0 and !isHttpUrl(webhook.url)) return error.InvalidWebhookUrl;

    switch (webhook.headers) {
        .null => {},
        .object => |headers| {
            var it = headers.iterator();
            while (it.next()) |entry| {
                switch (entry.value_ptr.*) {
                    .string => {},
                    else => return error.InvalidWebhookHeaders,
                }
            }
        },
        else => return error.InvalidWebhookHeaders,
    }
}

fn isHttpUrl(url: []const u8) bool {
    if (!std.mem.startsWith(u8, url, "http://") and
        !std.mem.startsWith(u8, url, "https://"))
    {
        return false;
    }
    const rest = if (std.mem.startsWith(u8, url, "https://")) url[8..] else url[7..];
    return rest.len > 0 and rest[0] != '/';
}

fn asObject(value: *std.json.Value) ?*std.json.ObjectMap {
    return switch (value.*) {
        .object => |*obj| obj,
        else => null,
    };
}

fn asArray(value: *std.json.Value) ?*std.json.Array {
    return switch (value.*) {
        .array => |*arr| arr,
        else => null,
    };
}

fn objectGetString(obj: *const std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .string => |s| s,
        else => null,
    };
}

/// Return the config as JSON with all provider credential secrets masked.
pub fn maskConfig(alloc: Allocator, raw: []const u8) ![]u8 {
    const root = try std.json.parseFromSliceLeaky(std.json.Value, alloc, raw, .{
        .allocate = .alloc_always,
    });
    var root_value = root;
    const root_obj = asObject(&root_value) orelse return error.InvalidConfig;

    if (root_obj.getPtr("dns")) |dns_value| {
        if (asArray(dns_value)) |dns| {
            for (dns.items) |*entry_value| {
                const entry = asObject(entry_value) orelse continue;
                const provider = objectGetString(entry, "provider") orelse continue;
                const meta = provider_meta.find(provider) orelse continue;
                const credentials_value = entry.getPtr("credentials") orelse continue;
                const creds = asObject(credentials_value) orelse continue;

                for (meta.credential_fields) |field| {
                    if (!field.secret) continue;
                    if (creds.getPtr(field.key)) |secret_value| {
                        switch (secret_value.*) {
                            .string => |s| {
                                if (s.len > 0) secret_value.* = .{ .string = sentinel_secret };
                            },
                            else => {},
                        }
                    }
                }
            }
        }
    }

    return std.json.Stringify.valueAlloc(alloc, root_value, .{});
}

fn idExists(dns: *const std.json.Array, id: []const u8) bool {
    for (dns.items) |entry_value| {
        var value = entry_value;
        const obj = asObject(&value) orelse continue;
        const existing = objectGetString(obj, "id") orelse continue;
        if (std.mem.eql(u8, existing, id)) return true;
    }
    return false;
}

fn makeId(alloc: Allocator, now: i64, pid: u32, salt: u32) ![]u8 {
    const seed = try std.fmt.allocPrint(alloc, "{d}:{d}:{d}", .{ now, pid, salt });
    const hash = std.hash.Wyhash.hash(0, seed);
    return std.fmt.allocPrint(alloc, "{x:0>16}", .{hash});
}

fn generateId(alloc: Allocator, dns: *const std.json.Array, now: i64, pid: u32, start: u32) ![]u8 {
    var salt = start;
    while (true) : (salt +%= 1) {
        const id = try makeId(alloc, now, pid, salt);
        if (!idExists(dns, id)) return id;
    }
}

fn findEntryById(dns: *std.json.Array, id: []const u8) ?*std.json.Value {
    for (dns.items) |*entry_value| {
        const obj = asObject(entry_value) orelse continue;
        const existing = objectGetString(obj, "id") orelse continue;
        if (std.mem.eql(u8, existing, id)) return entry_value;
    }
    return null;
}

fn mergeSecretFields(
    alloc: Allocator,
    incoming_creds: *std.json.ObjectMap,
    existing_creds: std.json.ObjectMap,
    provider_name: []const u8,
) !void {
    const meta = provider_meta.find(provider_name) orelse return;

    for (meta.credential_fields) |field| {
        if (!field.secret) continue;
        const existing_secret = existing_creds.get(field.key);

        if (incoming_creds.getPtr(field.key)) |incoming_value| {
            const keep_existing = switch (incoming_value.*) {
                .string => |s| std.mem.eql(u8, s, sentinel_secret),
                else => false,
            };
            if (keep_existing) {
                if (existing_secret) |old| {
                    try incoming_creds.put(alloc, field.key, old);
                } else {
                    incoming_value.* = .{ .string = "" };
                }
            }
        } else if (existing_secret) |old| {
            // The UI omits an untouched secret field: preserve it.
            try incoming_creds.put(alloc, field.key, old);
        }
    }
}

/// Merge masked secrets from the current config into an incoming config and
/// assign IDs to new DNS entries. Returns normalized JSON bytes.
pub fn prepareConfigForSave(
    alloc: Allocator,
    incoming_raw: []const u8,
    existing_raw: ?[]const u8,
    now: i64,
    pid: u32,
) ![]u8 {
    var incoming_root = try std.json.parseFromSliceLeaky(std.json.Value, alloc, incoming_raw, .{
        .allocate = .alloc_always,
    });
    const incoming_obj = asObject(&incoming_root) orelse return error.InvalidConfig;

    var existing_root: ?std.json.Value = null;
    if (existing_raw) |raw| {
        existing_root = std.json.parseFromSliceLeaky(std.json.Value, alloc, raw, .{
            .allocate = .alloc_always,
        }) catch null;
    }

    const incoming_dns_value = incoming_obj.getPtr("dns") orelse {
        return std.json.Stringify.valueAlloc(alloc, incoming_root, .{});
    };
    const incoming_dns = asArray(incoming_dns_value) orelse {
        return std.json.Stringify.valueAlloc(alloc, incoming_root, .{});
    };

    var existing_dns: ?*std.json.Array = null;
    if (existing_root) |*root_value| {
        if (asObject(root_value)) |existing_obj| {
            if (existing_obj.getPtr("dns")) |dns_value| {
                existing_dns = asArray(dns_value);
            }
        }
    }

    for (incoming_dns.items, 0..) |*entry_value, index| {
        const entry_obj = asObject(entry_value) orelse continue;

        var entry_id = objectGetString(entry_obj, "id") orelse "";
        if (entry_id.len == 0) {
            entry_id = try generateId(alloc, incoming_dns, now, pid, @intCast(index));
            try entry_obj.put(alloc, "id", .{ .string = entry_id });
        }

        if (existing_dns) |old_dns| {
            if (findEntryById(old_dns, entry_id)) |old_entry_value| {
                const old_entry = asObject(old_entry_value) orelse continue;
                const old_provider = objectGetString(old_entry, "provider") orelse "";
                const new_provider = objectGetString(entry_obj, "provider") orelse "";
                if (!std.mem.eql(u8, old_provider, new_provider)) continue;

                if (entry_obj.getPtr("credentials")) |incoming_creds_value| {
                    if (asObject(incoming_creds_value)) |incoming_creds| {
                        if (old_entry.get("credentials")) |old_creds_value| {
                            switch (old_creds_value) {
                                .object => |old_creds| {
                                    try mergeSecretFields(alloc, incoming_creds, old_creds, new_provider);
                                },
                                else => {},
                            }
                        }
                    }
                } else if (old_entry.get("credentials")) |old_creds_value| {
                    try entry_obj.put(alloc, "credentials", old_creds_value);
                }
            }
        }
    }

    // New entries without an existing match must not store the mask sentinel.
    for (incoming_dns.items) |*entry_value| {
        const entry_obj = asObject(entry_value) orelse continue;
        const provider_name = objectGetString(entry_obj, "provider") orelse continue;
        const creds_value = entry_obj.getPtr("credentials") orelse continue;
        const creds = asObject(creds_value) orelse continue;
        const id = objectGetString(entry_obj, "id") orelse "";
        if (existing_dns) |old_dns| {
            if (findEntryById(old_dns, id) != null) continue;
        }

        const meta = provider_meta.find(provider_name) orelse continue;
        for (meta.credential_fields) |field| {
            if (!field.secret) continue;
            if (creds.getPtr(field.key)) |secret_value| {
                switch (secret_value.*) {
                    .string => |s| {
                        if (std.mem.eql(u8, s, sentinel_secret)) {
                            secret_value.* = .{ .string = "" };
                        }
                    },
                    else => {},
                }
            }
        }
    }

    return std.json.Stringify.valueAlloc(alloc, incoming_root, .{});
}

test "default config parses" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cfg = try parseConfig(arena.allocator(), default_json);
    try std.testing.expectEqual(@as(u32, 300), cfg.interval_secs);
    try std.testing.expectEqual(@as(usize, 0), cfg.dns.len);
}

test "cloudflare config validates and masks" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const raw =
        \\{"version":1,"interval_secs":60,"cache_times":5,
        \\ "dns":[{"id":"abc","name":"test","provider":"cloudflare",
        \\   "credentials":{"api_token":"secret-token","email":"","api_key":"","zone_id":""},
        \\   "ipv4":{"enable":true,"get":"interface","interface":"ppp0","url":"","command":"","domains":["a.example.com"]},
        \\   "ipv6":{"enable":false,"get":"interface","interface":"","url":"","command":"","domains":[]},
        \\   "ttl":0}],
        \\ "webhook":{"url":"","body":"","headers":{}}}
    ;
    const cfg = try parseConfig(alloc, raw);
    try std.testing.expectEqual(@as(usize, 1), cfg.dns.len);

    const masked = try maskConfig(alloc, raw);
    try std.testing.expect(std.mem.indexOf(u8, masked, "secret-token") == null);
    try std.testing.expect(std.mem.indexOf(u8, masked, sentinel_secret) != null);

    const merged = try prepareConfigForSave(
        alloc,
        "{\"version\":1,\"interval_secs\":60,\"cache_times\":5,\"dns\":[{\"id\":\"abc\",\"provider\":\"cloudflare\",\"credentials\":{\"api_token\":\"********\",\"email\":\"\",\"api_key\":\"\",\"zone_id\":\"\"},\"ipv4\":{\"enable\":true,\"get\":\"interface\",\"interface\":\"ppp0\",\"domains\":[\"a.example.com\"]},\"ipv6\":{\"enable\":false},\"ttl\":0}],\"webhook\":{\"url\":\"\",\"body\":\"\",\"headers\":{}}}",
        raw,
        0,
        1,
    );
    try std.testing.expect(std.mem.indexOf(u8, merged, "secret-token") != null);
}

test "webhook test payload parses and validates" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const webhook = try parseWebhook(
        alloc,
        "{\"url\":\"https://example.com/hook\",\"body\":\"#{ipv4Addr}\",\"headers\":{\"X-Test\":\"1\"}}",
    );
    try std.testing.expectEqualStrings("https://example.com/hook", webhook.url);
    try std.testing.expectEqualStrings("#{ipv4Addr}", webhook.body);
    switch (webhook.headers) {
        .object => |headers| try std.testing.expect(headers.get("X-Test") != null),
        else => return error.TestExpectedObject,
    }

    try std.testing.expectError(
        error.InvalidWebhookUrl,
        parseWebhook(alloc, "{\"url\":\"ftp://example.com\",\"headers\":{}}"),
    );
    try std.testing.expectError(
        error.InvalidWebhookHeaders,
        parseWebhook(alloc, "{\"url\":\"https://example.com\",\"headers\":{\"X-Test\":1}}"),
    );
}
