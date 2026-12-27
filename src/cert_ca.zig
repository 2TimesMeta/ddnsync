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
        .id = "zerossl",
        .title = "ZeroSSL（兼容）",
        .production_url = "https://acme.zerossl.com/v2/DV90",
        .requires_eab = true,
        .warning = "ZeroSSL 免费计划自 2027-01-01 起将不再包含通配符证书，ACME 配额调整预计在 2027 年第一季度末执行；仅建议在现有免费账户仍可使用期间作为兼容选项。",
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
    try std.testing.expect(find("zerossl").?.warning.len > 0);
    try std.testing.expectEqualStrings("", resolveDirectoryUrl(find("custom").?, false, ""));
    try std.testing.expectEqualStrings(
        "https://example.test/directory",
        resolveDirectoryUrl(find("custom").?, false, "https://example.test/directory"),
    );
}
