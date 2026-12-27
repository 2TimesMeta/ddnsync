const std = @import("std");
const Allocator = std.mem.Allocator;
const http = @import("http.zig");
const logger = @import("logger.zig");
const provider_meta = @import("provider_meta.zig");
const cert_ca = @import("cert_ca.zig");
const util = @import("util.zig");

pub const sentinel_secret = provider_meta.secret_mask;

pub const default_json =
    "{\"version\":1,\"interval_secs\":300,\"cache_times\":5,\"dns\":[],\"certificates\":[]," ++
    "\"http_timeout_secs\":20,\"http_retries\":1," ++
    "\"log_level\":\"info\",\"log_max_kb\":512,\"log_keep\":2," ++
    "\"webhook\":{\"url\":\"\",\"body\":\"\",\"headers\":{},\"method\":\"auto\"," ++
    "\"failure_threshold\":3,\"retry_count\":0,\"retry_delay_secs\":2," ++
    "\"notify_on_success\":true,\"notify_on_failure\":true}}";

pub const Config = struct {
    version: u32 = 1,
    interval_secs: u32 = 300,
    cache_times: u32 = 5,
    http_timeout_secs: u32 = http.default_timeout_secs,
    http_retries: u32 = http.default_retry_count,
    log_level: []const u8 = logger.default_level_name,
    log_max_kb: u32 = logger.default_max_kb,
    log_keep: u32 = logger.default_keep,
    dns: []DnsEntry = &.{},
    certificates: []CertificateTask = &.{},
    webhook: Webhook = .{},
};

pub const CertificateTask = struct {
    id: []const u8 = "",
    name: []const u8 = "",
    enabled: bool = true,
    auto_renew: bool = true,
    ca: []const u8 = "letsencrypt",
    staging: bool = false,
    directory_url: []const u8 = "",
    email: []const u8 = "",
    eab_kid: []const u8 = "",
    eab_hmac_key: []const u8 = "",
    terms_of_service_agreed: bool = false,
    profile: []const u8 = "",
    dns_entry_id: []const u8 = "",
    domains: []const []const u8 = &.{},
};

pub const DnsEntry = struct {
    id: []const u8 = "",
    enabled: bool = true,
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
    method: []const u8 = "auto",
    failure_threshold: u32 = 3,
    retry_count: u32 = 0,
    retry_delay_secs: u32 = 2,
    notify_on_success: bool = true,
    notify_on_failure: bool = true,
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
    if (cfg.http_timeout_secs < 1 or cfg.http_timeout_secs > http.max_timeout_secs) return error.InvalidHttpTimeout;
    if (cfg.http_retries > http.max_retry_count) return error.InvalidHttpRetries;
    if (logger.parseLevel(cfg.log_level) == null) return error.InvalidLogLevel;
    if (cfg.log_max_kb > logger.max_kb_limit) return error.InvalidLogMaxKb;
    if (cfg.log_keep > logger.max_keep_limit) return error.InvalidLogKeep;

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
        if (entry.enabled and (entry.ipv4.enable or entry.ipv6.enable)) {
            switch (entry.credentials) {
                .object => |creds| try provider_meta.validateDdnsCredentials(entry.provider, creds),
                else => return error.InvalidCredentials,
            }
        }
    }

    for (cfg.certificates, 0..) |cert, index| {
        if (cert.id.len == 0) return error.MissingCertificateId;
        if (!isSafeCertificateId(cert.id)) return error.InvalidCertificateId;
        for (cfg.certificates[0..index]) |previous| {
            if (std.mem.eql(u8, previous.id, cert.id)) return error.DuplicateCertificateId;
        }

        const preset = cert_ca.find(cert.ca) orelse return error.InvalidCertificateCa;
        if (cert.staging and preset.staging_url.len == 0 and preset.production_url.len > 0) {
            return error.CertificateStagingUnsupported;
        }
        const directory_url = cert_ca.resolveDirectoryUrl(preset, cert.staging, cert.directory_url);
        if (!isHttpsUrl(directory_url)) return error.InvalidAcmeDirectory;

        var referenced_entry: ?*const DnsEntry = null;
        for (cfg.dns) |*entry| {
            if (std.mem.eql(u8, entry.id, cert.dns_entry_id)) {
                referenced_entry = entry;
                break;
            }
        }
        const dns_entry = referenced_entry orelse return error.MissingDnsEntry;
        if (std.mem.eql(u8, dns_entry.provider, "callback")) return error.CertificateProviderUnsupported;
        switch (dns_entry.credentials) {
            .object => |creds| try provider_meta.validateTxtCredentials(dns_entry.provider, creds),
            else => return error.InvalidCredentials,
        }

        if (cert.domains.len == 0) return error.MissingCertificateDomains;
        if (preset.max_domains > 0 and cert.domains.len > preset.max_domains) {
            return error.CertificateDomainLimitExceeded;
        }
        for (cert.domains, 0..) |domain, domain_index| {
            validateCertificateDomain(domain) catch return error.InvalidCertificateDomain;
            for (cert.domains[0..domain_index]) |previous| {
                if (std.ascii.eqlIgnoreCase(previous, domain)) return error.DuplicateCertificateDomain;
            }
        }
        if ((cert.eab_kid.len == 0) != (cert.eab_hmac_key.len == 0)) {
            return error.InvalidCertificateEab;
        }
        if (cert.email.len > 0) {
            if (std.mem.indexOfScalar(u8, cert.email, '@') == null) return error.InvalidCertificateEmail;
            for (cert.email) |ch| {
                if (std.ascii.isWhitespace(ch)) return error.InvalidCertificateEmail;
            }
        }
    }

    try validateWebhook(&cfg.webhook);
}

fn validateCertificateDomain(domain: []const u8) !void {
    if (domain.len == 0 or domain.len > 253) return error.InvalidCertificateDomain;
    var base = domain;
    if (std.mem.startsWith(u8, base, "*.")) {
        base = base[2..];
    }
    if (std.mem.indexOfScalar(u8, base, '*') != null) return error.InvalidCertificateDomain;
    validateDomain(base) catch return error.InvalidCertificateDomain;
}

fn isSafeCertificateId(id: []const u8) bool {
    if (id.len == 0 or id.len > 64) return false;
    for (id) |ch| {
        if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_')) return false;
    }
    return true;
}

fn isHttpsUrl(url: []const u8) bool {
    if (!std.mem.startsWith(u8, url, "https://")) return false;
    const rest = url[8..];
    return rest.len > 0 and rest[0] != '/';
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
    if (!isWebhookMethod(webhook.method)) return error.InvalidWebhookMethod;
    if (std.ascii.eqlIgnoreCase(webhook.method, "get") and webhook.body.len > 0) {
        return error.InvalidWebhookBodyForGet;
    }
    if (webhook.failure_threshold < 1 or webhook.failure_threshold > 100) {
        return error.InvalidWebhookFailureThreshold;
    }
    if (webhook.retry_count > 5) return error.InvalidWebhookRetryCount;
    if (webhook.retry_delay_secs > 60) return error.InvalidWebhookRetryDelay;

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

fn isWebhookMethod(method: []const u8) bool {
    return std.ascii.eqlIgnoreCase(method, "auto") or
        std.ascii.eqlIgnoreCase(method, "get") or
        std.ascii.eqlIgnoreCase(method, "post");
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

    if (root_obj.getPtr("certificates")) |certificates_value| {
        if (asArray(certificates_value)) |certificates| {
            for (certificates.items) |*certificate_value| {
                const certificate = asObject(certificate_value) orelse continue;
                if (certificate.getPtr("eab_hmac_key")) |secret_value| {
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

    var old_root_obj: ?*std.json.ObjectMap = null;
    if (existing_root) |*root_value| {
        if (asObject(root_value)) |obj| old_root_obj = obj;
    }
    try prepareCertificatesForSave(alloc, incoming_obj, old_root_obj, now, pid);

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

fn prepareCertificatesForSave(
    alloc: Allocator,
    incoming_obj: *std.json.ObjectMap,
    existing_obj: ?*std.json.ObjectMap,
    now: i64,
    pid: u32,
) !void {
    if (incoming_obj.getPtr("certificates") == null) {
        // Older pages may not know about certificate tasks yet. Preserve them
        // instead of silently deleting every task on save.
        if (existing_obj) |old_obj| {
            if (old_obj.get("certificates")) |old_certificates| {
                try incoming_obj.put(alloc, "certificates", old_certificates);
            }
        }
        return;
    }

    const certificates_value = incoming_obj.getPtr("certificates") orelse return;
    const incoming_certificates = asArray(certificates_value) orelse return;
    var existing_certificates: ?*std.json.Array = null;
    if (existing_obj) |old_obj| {
        if (old_obj.getPtr("certificates")) |old_value| {
            existing_certificates = asArray(old_value);
        }
    }

    for (incoming_certificates.items, 0..) |*task_value, index| {
        const task = asObject(task_value) orelse continue;
        var task_id = objectGetString(task, "id") orelse "";
        if (task_id.len == 0) {
            task_id = try generateId(alloc, incoming_certificates, now, pid, @intCast(index));
            try task.put(alloc, "id", .{ .string = task_id });
        }

        var existing_secret: ?std.json.Value = null;
        var has_existing = false;
        if (existing_certificates) |old_certificates| {
            if (findEntryById(old_certificates, task_id)) |old_value| {
                has_existing = true;
                var copy = old_value.*;
                if (asObject(&copy)) |old_task| {
                    if (old_task.get("eab_hmac_key")) |secret| existing_secret = secret;
                }
            }
        }

        if (task.getPtr("eab_hmac_key")) |incoming_value| {
            const keep_existing = switch (incoming_value.*) {
                .string => |s| std.mem.eql(u8, s, sentinel_secret),
                else => false,
            };
            if (keep_existing) {
                if (existing_secret) |old| {
                    incoming_value.* = old;
                } else {
                    incoming_value.* = .{ .string = "" };
                }
            }
        } else if (existing_secret) |old| {
            try task.put(alloc, "eab_hmac_key", old);
        }

        if (!has_existing) {
            if (task.getPtr("eab_hmac_key")) |incoming_value| {
                switch (incoming_value.*) {
                    .string => |s| {
                        if (std.mem.eql(u8, s, sentinel_secret)) {
                            incoming_value.* = .{ .string = "" };
                        }
                    },
                    else => {},
                }
            }
        }
    }
}

test "default config parses" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cfg = try parseConfig(arena.allocator(), default_json);
    try std.testing.expectEqual(@as(u32, 300), cfg.interval_secs);
    try std.testing.expectEqual(@as(u32, 20), cfg.http_timeout_secs);
    try std.testing.expectEqual(@as(u32, 1), cfg.http_retries);
    try std.testing.expectEqualStrings("info", cfg.log_level);
    try std.testing.expectEqual(@as(u32, 512), cfg.log_max_kb);
    try std.testing.expectEqual(@as(u32, 2), cfg.log_keep);
    try std.testing.expectEqual(@as(usize, 0), cfg.dns.len);
    try std.testing.expectEqual(@as(usize, 0), cfg.certificates.len);
    try std.testing.expectEqualStrings("auto", cfg.webhook.method);
    try std.testing.expectEqual(@as(u32, 3), cfg.webhook.failure_threshold);
    try std.testing.expectEqual(@as(u32, 0), cfg.webhook.retry_count);
    try std.testing.expectEqual(@as(u32, 2), cfg.webhook.retry_delay_secs);
    try std.testing.expect(cfg.webhook.notify_on_success);
    try std.testing.expect(cfg.webhook.notify_on_failure);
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
    try std.testing.expect(cfg.dns[0].enabled);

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

test "legacy and paused entries use enabled default" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const paused = try parseConfig(
        alloc,
        "{\"version\":1,\"interval_secs\":300,\"cache_times\":5,\"dns\":[{\"id\":\"abc\",\"enabled\":false,\"provider\":\"cloudflare\",\"credentials\":{\"api_token\":\"t\"},\"ipv4\":{\"enable\":false},\"ipv6\":{\"enable\":false},\"ttl\":0}],\"webhook\":{\"url\":\"\",\"body\":\"\",\"headers\":{}}}",
    );
    try std.testing.expect(!paused.dns[0].enabled);

    const no_family = try parseConfig(
        alloc,
        "{\"version\":1,\"interval_secs\":300,\"cache_times\":5,\"dns\":[{\"id\":\"abc\",\"enabled\":true,\"provider\":\"cloudflare\",\"credentials\":{\"api_token\":\"t\"},\"ipv4\":{\"enable\":false},\"ipv6\":{\"enable\":false},\"ttl\":0}],\"webhook\":{\"url\":\"\",\"body\":\"\",\"headers\":{}}}",
    );
    try std.testing.expect(no_family.dns[0].enabled);
}

test "reliability settings validate ranges" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    try std.testing.expectError(
        error.InvalidHttpTimeout,
        parseConfig(alloc, "{\"version\":1,\"http_timeout_secs\":0,\"webhook\":{}}"),
    );
    try std.testing.expectError(
        error.InvalidHttpTimeout,
        parseConfig(alloc, "{\"version\":1,\"http_timeout_secs\":121,\"webhook\":{}}"),
    );
    try std.testing.expectError(
        error.InvalidHttpRetries,
        parseConfig(alloc, "{\"version\":1,\"http_retries\":6,\"webhook\":{}}"),
    );
    try std.testing.expectError(
        error.InvalidLogLevel,
        parseConfig(alloc, "{\"version\":1,\"log_level\":\"debug\",\"webhook\":{}}"),
    );
    try std.testing.expectError(
        error.InvalidLogMaxKb,
        parseConfig(alloc, "{\"version\":1,\"log_max_kb\":4097,\"webhook\":{}}"),
    );
    try std.testing.expectError(
        error.InvalidLogKeep,
        parseConfig(alloc, "{\"version\":1,\"log_keep\":10,\"webhook\":{}}"),
    );
    try std.testing.expectError(
        error.InvalidWebhookMethod,
        parseWebhook(alloc, "{\"url\":\"https://example.com/hook\",\"method\":\"put\"}"),
    );
    try std.testing.expectError(
        error.InvalidWebhookBodyForGet,
        parseWebhook(alloc, "{\"url\":\"https://example.com/hook\",\"method\":\"get\",\"body\":\"x\"}"),
    );
    try std.testing.expectError(
        error.InvalidWebhookFailureThreshold,
        parseWebhook(alloc, "{\"url\":\"https://example.com/hook\",\"failure_threshold\":0}"),
    );
    try std.testing.expectError(
        error.InvalidWebhookFailureThreshold,
        parseWebhook(alloc, "{\"url\":\"https://example.com/hook\",\"failure_threshold\":101}"),
    );
    try std.testing.expectError(
        error.InvalidWebhookRetryCount,
        parseWebhook(alloc, "{\"url\":\"https://example.com/hook\",\"retry_count\":6}"),
    );
    try std.testing.expectError(
        error.InvalidWebhookRetryDelay,
        parseWebhook(alloc, "{\"url\":\"https://example.com/hook\",\"retry_delay_secs\":61}"),
    );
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

test "certificate config validates wildcard domains, masks EAB and preserves it on save" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const raw =
        \\{"version":1,"interval_secs":300,"cache_times":5,
        \\ "dns":[{"id":"dns1","enabled":true,"provider":"cloudflare",
        \\  "credentials":{"api_token":"provider-secret","email":"","api_key":"","zone_id":""},
        \\  "ipv4":{"enable":false},"ipv6":{"enable":false},"ttl":0}],
        \\ "certificates":[{"id":"cert1","name":"wild","enabled":true,"auto_renew":true,
        \\  "ca":"google-trust-services","staging":false,"directory_url":"","email":"ops@example.com",
        \\  "eab_kid":"kid1","eab_hmac_key":"eab-secret","terms_of_service_agreed":true,
        \\  "profile":"","dns_entry_id":"dns1","domains":["example.com","*.example.com"]}]}
    ;

    const cfg = try parseConfig(alloc, raw);
    try std.testing.expectEqual(@as(usize, 1), cfg.certificates.len);
    try std.testing.expectEqual(@as(usize, 2), cfg.certificates[0].domains.len);
    try std.testing.expectEqualStrings("google-trust-services", cfg.certificates[0].ca);

    const masked = try maskConfig(alloc, raw);
    try std.testing.expect(std.mem.indexOf(u8, masked, "eab-secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, masked, "provider-secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, masked, sentinel_secret) != null);

    const merged = try prepareConfigForSave(alloc, masked, raw, 1234, 1);
    const reparsed = try parseConfig(alloc, merged);
    try std.testing.expectEqualStrings("eab-secret", reparsed.certificates[0].eab_hmac_key);
    try std.testing.expectEqualStrings("provider-secret", reparsed.dns[0].credentials.object.get("api_token").?.string);
}

test "certificate credentials validate provider-specific TXT modes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const cert_fragment =
        \\"certificates":[{"id":"c1","ca":"letsencrypt","terms_of_service_agreed":true,
        \\ "dns_entry_id":"dns1","domains":["example.com"]}]
    ;

    const namecheap_api_only = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"dns":[{{"id":"dns1","provider":"namecheap",
        \\ "credentials":{{"api_user":"u","api_key":"k","user_name":"n","client_ip":"203.0.113.7","zone":"example.com"}},
        \\ "ipv4":{{"enable":false}},"ipv6":{{"enable":false}}}}],{s}}}
    , .{cert_fragment});
    const api_cfg = try parseConfig(alloc, namecheap_api_only);
    try std.testing.expectEqual(@as(usize, 1), api_cfg.certificates.len);

    const namecheap_ddns_only = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"dns":[{{"id":"dns1","provider":"namecheap",
        \\ "credentials":{{"ddns_password":"p","zone":"example.com"}},
        \\ "ipv4":{{"enable":true,"get":"interface","interface":"ppp0","domains":["example.com"]}},
        \\ "ipv6":{{"enable":false}}}}],{s}}}
    , .{cert_fragment});
    try std.testing.expectError(
        error.NamecheapApiCredentialsRequired,
        parseConfig(alloc, namecheap_ddns_only),
    );

    const namecheap_ddns_missing = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"dns":[{{"id":"dns1","provider":"namecheap",
        \\ "credentials":{{"api_user":"u","api_key":"k","user_name":"n","client_ip":"203.0.113.7","zone":"example.com"}},
        \\ "ipv4":{{"enable":true,"get":"interface","interface":"ppp0","domains":["example.com"]}},
        \\ "ipv6":{{"enable":false}}}}]}}
    , .{});
    try std.testing.expectError(error.NamecheapCredentialsRequired, parseConfig(alloc, namecheap_ddns_missing));

    const dynadot_api_only = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"dns":[{{"id":"dns1","provider":"dynadot",
        \\ "credentials":{{"api_key":"k","zone":"example.com"}},
        \\ "ipv4":{{"enable":false}},"ipv6":{{"enable":false}}}}],{s}}}
    , .{cert_fragment});
    _ = try parseConfig(alloc, dynadot_api_only);

    const dynadot_ddns_only = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"dns":[{{"id":"dns1","provider":"dynadot",
        \\ "credentials":{{"ddns_password":"p","zone":"example.com"}},
        \\ "ipv4":{{"enable":false}},"ipv6":{{"enable":false}}}}],{s}}}
    , .{cert_fragment});
    try std.testing.expectError(error.DynadotApiKeyRequired, parseConfig(alloc, dynadot_ddns_only));

    const callback_cert = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"dns":[{{"id":"dns1","provider":"callback",
        \\ "credentials":{{"url":"https://example.com/hook"}},
        \\ "ipv4":{{"enable":false}},"ipv6":{{"enable":false}}}}],{s}}}
    , .{cert_fragment});
    try std.testing.expectError(
        error.CertificateProviderUnsupported,
        parseConfig(alloc, callback_cert),
    );
}

test "certificate config rejects unknown CA and missing DNS references" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const base =
        \\{"version":1,"dns":[{"id":"dns1","provider":"cloudflare",
        \\ "credentials":{"api_token":"t"},"ipv4":{"enable":false},"ipv6":{"enable":false}}],
        \\ "certificates":[{"id":"c1","ca":
    ;
    const missing_reference = try std.fmt.allocPrint(alloc,
        \\{s}"letsencrypt","terms_of_service_agreed":true,"dns_entry_id":"missing",
        \\ "domains":["example.com"]}}]}}
    , .{base});
    try std.testing.expectError(error.MissingDnsEntry, parseConfig(alloc, missing_reference));

    const unknown_ca = try std.fmt.allocPrint(alloc,
        \\{s}"not-a-ca","terms_of_service_agreed":true,"dns_entry_id":"dns1",
        \\ "domains":["example.com"]}}]}}
    , .{base});
    try std.testing.expectError(error.InvalidCertificateCa, parseConfig(alloc, unknown_ca));
}

test "LiteSSL certificate task enforces the 25 domain limit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const base =
        \\{"version":1,"dns":[{"id":"dns1","provider":"cloudflare",
        \\ "credentials":{"api_token":"t"},"ipv4":{"enable":false},"ipv6":{"enable":false}}],
        \\ "certificates":[{"id":"c1","ca":"litessl","terms_of_service_agreed":true,
        \\ "dns_entry_id":"dns1","domains":[
    ;
    var domains: std.ArrayList(u8) = .empty;
    for (0..25) |index| {
        if (index > 0) try domains.append(alloc, ',');
        try domains.print(alloc, "\"d{}.example.com\"", .{index});
    }
    const exactly_limit = try std.fmt.allocPrint(alloc, "{s}{s}]}}]}}", .{ base, domains.items });
    _ = try parseConfig(alloc, exactly_limit);

    try domains.append(alloc, ',');
    try domains.print(alloc, "\"d25.example.com\"", .{});
    const over_limit = try std.fmt.allocPrint(alloc, "{s}{s}]}}]}}", .{ base, domains.items });
    try std.testing.expectError(
        error.CertificateDomainLimitExceeded,
        parseConfig(alloc, over_limit),
    );
}

test "old clients keep certificate tasks and new masked EAB secrets are cleared" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const existing =
        \\{"version":1,"interval_secs":300,"cache_times":5,
        \\ "dns":[{"id":"dns1","provider":"cloudflare","credentials":{"api_token":"tok"},
        \\  "ipv4":{"enable":false},"ipv6":{"enable":false}}],
        \\ "certificates":[{"id":"cert1","name":"old","ca":"letsencrypt",
        \\  "terms_of_service_agreed":true,"dns_entry_id":"dns1","domains":["example.com"],
        \\  "eab_kid":"kid1","eab_hmac_key":"old-secret"}]}
    ;
    const incoming_without_certificates =
        \\{"version":1,"interval_secs":300,"cache_times":5,
        \\ "dns":[{"id":"dns1","provider":"cloudflare","credentials":{"api_token":"********"},
        \\  "ipv4":{"enable":false},"ipv6":{"enable":false}}]}
    ;

    const merged = try prepareConfigForSave(alloc, incoming_without_certificates, existing, 0, 1);
    const preserved = try parseConfig(alloc, merged);
    try std.testing.expectEqual(@as(usize, 1), preserved.certificates.len);
    try std.testing.expectEqualStrings("old-secret", preserved.certificates[0].eab_hmac_key);

    const incoming_with_new_task =
        \\{"version":1,"interval_secs":300,"cache_times":5,
        \\ "dns":[{"id":"dns1","provider":"cloudflare","credentials":{"api_token":"********"},
        \\  "ipv4":{"enable":false},"ipv6":{"enable":false}}],
        \\ "certificates":[
        \\  {"id":"cert1","name":"old","ca":"letsencrypt","terms_of_service_agreed":true,
        \\   "dns_entry_id":"dns1","domains":["example.com"],
        \\   "eab_kid":"kid1","eab_hmac_key":"********"},
        \\  {"name":"new","ca":"letsencrypt","terms_of_service_agreed":true,
        \\   "dns_entry_id":"dns1","domains":["new.example.com"],
        \\   "eab_kid":"","eab_hmac_key":"********"}
        \\ ]}
    ;
    const merged_new = try prepareConfigForSave(alloc, incoming_with_new_task, existing, 0, 1);
    const cfg_new = try parseConfig(alloc, merged_new);
    try std.testing.expectEqual(@as(usize, 2), cfg_new.certificates.len);

    var kept_existing = false;
    var cleared_new = false;
    for (cfg_new.certificates) |cert| {
        if (std.mem.eql(u8, cert.id, "cert1")) {
            try std.testing.expectEqualStrings("old-secret", cert.eab_hmac_key);
            kept_existing = true;
        } else {
            try std.testing.expect(cert.id.len > 0);
            try std.testing.expectEqualStrings("", cert.eab_hmac_key);
            cleared_new = true;
        }
    }
    try std.testing.expect(kept_existing);
    try std.testing.expect(cleared_new);
}
