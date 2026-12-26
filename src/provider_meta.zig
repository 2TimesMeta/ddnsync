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
    ttl_min: u32 = 60,
    ttl_max: u32 = 86400,
    ttl_help: []const u8 = "",
};

const cloudflare = ProviderMeta{
    .name = "cloudflare",
    .title = "Cloudflare",
    .help = "API Token 与 Global API Key（邮箱 + Key）二选一",
    .ttl_help = "0 表示自动；或 60–86400 秒。",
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

const aliyun = ProviderMeta{
    .name = "aliyun",
    .title = "阿里云 DNS",
    .help = "使用阿里云 AccessKey 调用云解析 DNS（推荐 RAM 子账号）；自动探测所属域名。",
    .ttl_min = 1,
    .ttl_max = 86400,
    .ttl_help = "0 表示服务商默认；或 1–86400 秒（免费版最低 600）。",
    .credential_fields = &.{
        .{
            .key = "access_key_id",
            .label = "AccessKey ID",
            .required = true,
            .help = "RAM 用户的 AccessKey ID",
        },
        .{
            .key = "access_key_secret",
            .label = "AccessKey Secret",
            .secret = true,
            .required = true,
        },
        .{
            .key = "security_token",
            .label = "STS Security Token（可选）",
            .secret = true,
            .help = "仅使用临时凭据（STS）时填写",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动探测，填写后可减少 API 调用",
        },
    },
};

const tencentcloud = ProviderMeta{
    .name = "tencentcloud",
    .title = "腾讯云 DNSPod",
    .help = "使用腾讯云 API 3.0 的 SecretId / SecretKey 调用 DNSPod；不是旧版 DNSPod Token。",
    .ttl_min = 1,
    .ttl_max = 604800,
    .ttl_help = "0 表示保留记录当前 TTL（新建使用服务商默认）；或 1–604800 秒（免费版最低 600）。",
    .credential_fields = &.{
        .{
            .key = "secret_id",
            .label = "SecretId",
            .required = true,
            .help = "腾讯云访问管理中的云 API 密钥 SecretId",
        },
        .{
            .key = "secret_key",
            .label = "SecretKey",
            .secret = true,
            .required = true,
        },
        .{
            .key = "token",
            .label = "STS Token（可选）",
            .secret = true,
            .help = "仅使用临时安全凭证时填写",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查找，填写后可减少 API 调用",
        },
    },
};

const dnspod = ProviderMeta{
    .name = "dnspod",
    .title = "DNSPod Token",
    .help = "使用 DNSPod 传统 API 与 Login Token；仅主账号可用，官方建议新接入使用腾讯云 API 3.0。",
    .ttl_min = 1,
    .ttl_max = 604800,
    .ttl_help = "0 表示保留记录当前 TTL（新建使用服务商默认）；或 1–604800 秒（免费版最低 600）。",
    .credential_fields = &.{
        .{
            .key = "token_id",
            .label = "Token ID",
            .required = true,
            .help = "在 DNSPod 密钥管理创建的 Token ID，不是账号用户 ID",
        },
        .{
            .key = "token",
            .label = "Token",
            .secret = true,
            .required = true,
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查找，填写后可减少 API 调用",
        },
    },
};

const huaweicloud = ProviderMeta{
    .name = "huaweicloud",
    .title = "华为云 DNS",
    .help = "使用 AK/SK 调用云解析服务 DNS v2；公网域名为全局资源。",
    .ttl_min = 1,
    .ttl_max = 2147483647,
    .ttl_help = "0 表示保留记录当前 TTL；或 1–2147483647 秒。",
    .credential_fields = &.{
        .{
            .key = "access_key_id",
            .label = "Access Key ID",
            .required = true,
        },
        .{
            .key = "secret_access_key",
            .label = "Secret Access Key",
            .secret = true,
            .required = true,
        },
        .{
            .key = "region",
            .label = "区域（可选）",
            .help = "用于选择 DNS 接入点，默认 cn-north-4；国际站可用 ap-southeast-3",
        },
        .{
            .key = "security_token",
            .label = "临时 AK/SK Token（可选）",
            .secret = true,
            .help = "仅使用临时 AK/SK 时填写",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查找，填写后可减少 API 调用",
        },
    },
};

const baiducloud = ProviderMeta{
    .name = "baiducloud",
    .title = "百度智能云 BCD",
    .help = "通过百度智能云域名服务 BCD 管理当前账号下域名的解析记录。",
    .ttl_min = 60,
    .ttl_max = 3600,
    .ttl_help = "0 表示保留记录当前 TTL（新建默认 600）；或 60–3600 秒。",
    .credential_fields = &.{
        .{
            .key = "access_key_id",
            .label = "Access Key ID",
            .required = true,
        },
        .{
            .key = "secret_access_key",
            .label = "Secret Access Key",
            .secret = true,
            .required = true,
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动探测，填写后可减少 API 调用",
        },
    },
};

pub const all = [_]ProviderMeta{ cloudflare, aliyun, tencentcloud, dnspod, huaweicloud, baiducloud };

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
        if (credentialString(&creds, "api_base")) |base| {
            if (!std.mem.startsWith(u8, base, "http://") and
                !std.mem.startsWith(u8, base, "https://"))
            {
                return error.InvalidCredentials;
            }
        }
    }

    if (std.mem.eql(u8, provider_name, "cloudflare")) {
        const token = credentialString(&creds, "api_token");
        const email = credentialString(&creds, "email");
        const api_key = credentialString(&creds, "api_key");
        if (token == null and (email == null or api_key == null)) {
            return error.CloudflareCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "aliyun")) {
        if (credentialString(&creds, "access_key_id") == null or
            credentialString(&creds, "access_key_secret") == null)
        {
            return error.AliyunCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "tencentcloud")) {
        if (credentialString(&creds, "secret_id") == null or
            credentialString(&creds, "secret_key") == null)
        {
            return error.TencentCloudCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "dnspod")) {
        if (credentialString(&creds, "token_id") == null or
            credentialString(&creds, "token") == null)
        {
            return error.DNSPodCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "huaweicloud")) {
        if (credentialString(&creds, "access_key_id") == null or
            credentialString(&creds, "secret_access_key") == null)
        {
            return error.HuaweiCloudCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "baiducloud")) {
        if (credentialString(&creds, "access_key_id") == null or
            credentialString(&creds, "secret_access_key") == null)
        {
            return error.BaiduCloudCredentialsRequired;
        }
    }
}

pub fn apiBaseOr(creds: *const std.json.ObjectMap, default: []const u8) []const u8 {
    return credentialString(creds, "api_base") orelse default;
}
