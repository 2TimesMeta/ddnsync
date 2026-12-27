const std = @import("std");
const dns_txt = @import("dns_txt.zig");
const provider_meta = @import("provider_meta.zig");
const cloudflare = @import("cloudflare.zig");
const aliyun = @import("aliyun.zig");
const tencentcloud = @import("tencentcloud.zig");
const dnspod = @import("dnspod.zig");
const huaweicloud = @import("huaweicloud.zig");
const baiducloud = @import("baiducloud.zig");
const desec = @import("desec.zig");
const porkbun = @import("porkbun.zig");
const namesilo = @import("namesilo.zig");
const godaddy = @import("godaddy.zig");
const ns1 = @import("ns1.zig");
const gcore = @import("gcore.zig");
const edgeone = @import("edgeone.zig");
const rainyun = @import("rainyun.zig");
const eranet = @import("eranet.zig");
const dnsla = @import("dnsla.zig");
const shidai = @import("shidai.zig");
const aliesa = @import("aliesa.zig");
const tnethk = @import("tnethk.zig");
const namecheap = @import("namecheap.zig");
const dynadot = @import("dynadot.zig");

/// TXT-capable providers. Callback is intentionally absent: it is not an
/// authoritative DNS provider and cannot answer DNS-01 challenges.
pub const all = [_]dns_txt.TxtOps{
    cloudflare.txt_ops,
    aliyun.txt_ops,
    tencentcloud.txt_ops,
    dnspod.txt_ops,
    huaweicloud.txt_ops,
    baiducloud.txt_ops,
    desec.txt_ops,
    porkbun.txt_ops,
    namesilo.txt_ops,
    godaddy.txt_ops,
    ns1.txt_ops,
    gcore.txt_ops,
    edgeone.txt_ops,
    rainyun.txt_ops,
    eranet.txt_ops,
    dnsla.txt_ops,
    shidai.txt_ops,
    aliesa.txt_ops,
    tnethk.txt_ops,
    namecheap.txt_ops,
    dynadot.txt_ops,
};

pub fn find(provider: []const u8) ?*const dns_txt.TxtOps {
    for (&all) |*ops| {
        if (std.mem.eql(u8, ops.provider, provider)) return ops;
    }
    return null;
}

test "cloudflare is registered for TXT challenges" {
    try std.testing.expect(find("cloudflare") != null);
    try std.testing.expect(find("callback") == null);
}

test "every DNS provider except callback has TXT support" {
    for (provider_meta.all) |meta| {
        if (std.mem.eql(u8, meta.name, "callback")) {
            try std.testing.expect(find(meta.name) == null);
        } else {
            try std.testing.expect(find(meta.name) != null);
        }
    }
}
