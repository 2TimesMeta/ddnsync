const std = @import("std");

pub const secret_mask = "********";

pub const CredentialField = struct {
    key: []const u8,
    label: []const u8,
    secret: bool = false,
    required: bool = false,
    help: []const u8 = "",
};

pub const ProviderMeta = struct {
    name: []const u8,
    title: []const u8,
    help: []const u8 = "",
    credential_fields: []const CredentialField,
    supports_ttl: bool = true,
};

const cloudflare = ProviderMeta{
    .name = "cloudflare",
    .title = "Cloudflare",
    .help = "API Token 与 Global API Key（邮箱 + Key）二选一",
    .credential_fields = &.{
        .{
            .key = "api_token",
            .label = "API Token",
            .secret = true,
            .help = "Token 权限至少需要 Zone.DNS:Edit，建议同时有 Zone:Read",
        },
        .{
            .key = "email",
            .label = "账户邮箱",
            .help = "仅使用 Global API Key 时填写",
        },
        .{
            .key = "api_key",
            .label = "Global API Key",
            .secret = true,
            .help = "仅使用 Global API Key 模式时填写",
        },
        .{
            .key = "zone_id",
            .label = "Zone ID（可选）",
            .help = "留空自动查询；Token 没有 Zone 读取权限时填写",
        },
    },
};

pub const all = [_]ProviderMeta{cloudflare};

pub fn find(name: []const u8) ?*const ProviderMeta {
    for (all, 0..) |meta, index| {
        if (std.mem.eql(u8, name, meta.name)) return &all[index];
    }
    return null;
}

pub fn isSecret(provider_name: []const u8, key: []const u8) bool {
    const meta = find(provider_name) orelse return false;
    for (meta.credential_fields) |field| {
        if (std.mem.eql(u8, field.key, key)) return field.secret;
    }
    return false;
}

pub fn credentialString(creds: *const std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = creds.get(key) orelse return null;
    return switch (value) {
        .string => |s| if (s.len > 0) s else null,
        else => null,
    };
}

pub fn validateCredentials(provider_name: []const u8, creds: std.json.ObjectMap) !void {
    const meta = find(provider_name) orelse return error.UnsupportedProvider;

    for (meta.credential_fields) |field| {
        if (creds.get(field.key)) |value| {
            switch (value) {
                .string, .null => {},
                else => return error.InvalidCredentials,
            }
        }
    }
    if (creds.get("api_base")) |value| {
        switch (value) {
            .string, .null => {},
            else => return error.InvalidCredentials,
        }
    }

    if (std.mem.eql(u8, provider_name, "cloudflare")) {
        const api_base = credentialString(&creds, "api_base");
        if (api_base) |base| {
            if (!std.mem.startsWith(u8, base, "http://") and
                !std.mem.startsWith(u8, base, "https://"))
            {
                return error.InvalidCredentials;
            }
        }
        const token = credentialString(&creds, "api_token");
        const email = credentialString(&creds, "email");
        const api_key = credentialString(&creds, "api_key");
        if (token == null and (email == null or api_key == null)) {
            return error.CloudflareCredentialsRequired;
        }
    }
}

pub fn apiBase(creds: *const std.json.ObjectMap) []const u8 {
    return credentialString(creds, "api_base") orelse "https://api.cloudflare.com/client/v4";
}
