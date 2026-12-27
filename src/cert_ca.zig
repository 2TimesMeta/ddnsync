const std = @import("std");

/// Built-in ACME directory presets. Protocol behavior stays generic in the
/// ACME client; presets only provide public directory metadata for the UI and
/// the certificate manager.
pub const Preset = struct {
    id: []const u8,
    title: []const u8,
    production_url: []const u8 = "",
    staging_url: []const u8 = "",
    requires_eab: bool = false,
    max_domains: u16 = 0,
    warning: []const u8 = "",
};

pub const all = [_]Preset{
    .{
        .id = "letsencrypt",
        .title = "Let's Encrypt",
        .production_url = "https://acme-v02.api.letsencrypt.org/directory",
        .staging_url = "https://acme-staging-v02.api.letsencrypt.org/directory",
    },
    .{
        .id = "google-trust-services",
        .title = "Google Trust Services",
        .production_url = "https://dv.acme-v02.api.pki.goog/directory",
        .staging_url = "https://dv.acme-v02.test-api.pki.goog/directory",
        .requires_eab = true,
    },
    .{
        .id = "litessl",
        .title = "LiteSSL",
        .production_url = "https://acme.litessl.com/acme/v2/directory",
        .requires_eab = true,
        .max_domains = 25,
        .warning = "LiteSSL 由亚数 TrustAsia 提供，免费支持通配符证书；单张证书最多 25 个域名（通配符按一个计），ACME 接入必须使用 EAB。免费证书有效期可能调整，以实际签发结果为准；非生产目录请在控制台查看后改用自定义 ACME 目录。",
    },
    .{
        .id = "custom",
        .title = "自定义 ACME 目录",
    },
};

pub fn find(id: []const u8) ?*const Preset {
    for (&all) |*preset| {
        if (std.mem.eql(u8, preset.id, id)) return preset;
    }
    return null;
}

pub fn resolveDirectoryUrl(
    preset: *const Preset,
    staging: bool,
    override: []const u8,
) []const u8 {
    if (override.len > 0) return override;
    if (staging and preset.staging_url.len > 0) return preset.staging_url;
    return preset.production_url;
}

test "CA presets resolve default and staging directories" {
    const letsencrypt = find("letsencrypt") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(
        "https://acme-v02.api.letsencrypt.org/directory",
        resolveDirectoryUrl(letsencrypt, false, ""),
    );
    try std.testing.expectEqualStrings(
        "https://acme-staging-v02.api.letsencrypt.org/directory",
        resolveDirectoryUrl(letsencrypt, true, ""),
    );
    try std.testing.expect(find("google-trust-services").?.requires_eab);
    const litessl = find("litessl") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(
        "https://acme.litessl.com/acme/v2/directory",
        litessl.production_url,
    );
    try std.testing.expectEqualStrings("", litessl.staging_url);
    try std.testing.expect(litessl.requires_eab);
    try std.testing.expectEqual(@as(u16, 25), litessl.max_domains);
    try std.testing.expect(litessl.warning.len > 0);
    try std.testing.expectEqualStrings("", resolveDirectoryUrl(find("custom").?, false, ""));
    try std.testing.expectEqualStrings(
        "https://example.test/directory",
        resolveDirectoryUrl(find("custom").?, false, "https://example.test/directory"),
    );
}
