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
    supports_ipv6: bool = true,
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

const desec = ProviderMeta{
    .name = "desec",
    .title = "deSEC",
    .help = "使用 deSEC API Token；域名需托管在 deSEC，建议为 Token 设置最小域名权限。",
    .ttl_min = 1,
    .ttl_max = 86400,
    .ttl_help = "0 表示保留现有 TTL（新建默认 3600）；或 1–86400 秒。低于域名 minimum_ttl 时后端会自动提高。",
    .credential_fields = &.{
        .{
            .key = "token",
            .label = "API Token",
            .secret = true,
            .required = true,
            .help = "在 deSEC 账户的 Token 管理中创建，建议仅授予目标域名的读取/写入权限",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动探测，填写后可减少 API 调用",
        },
    },
};

const porkbun = ProviderMeta{
    .name = "porkbun",
    .title = "Porkbun",
    .help = "使用 Porkbun API Key 与 Secret API Key；密钥需要 read+dns 权限，并在目标域名上开启 API Access。",
    .ttl_min = 600,
    .ttl_max = 86400,
    .ttl_help = "0 表示创建时使用账户默认、编辑时保留当前 TTL；或 600–86400 秒（最低 600，最大值官方未公开，此处按 86400 校验）。",
    .credential_fields = &.{
        .{
            .key = "api_key",
            .label = "API Key",
            .required = true,
            .help = "在 Porkbun 账号的 API 设置中创建，并授予 read + dns 权限",
        },
        .{
            .key = "secret_api_key",
            .label = "Secret API Key",
            .secret = true,
            .required = true,
            .help = "只在创建时显示，请妥善保存",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动探测，填写后可减少 API 调用",
        },
    },
};

const namesilo = ProviderMeta{
    .name = "namesilo",
    .title = "NameSilo",
    .help = "使用 NameSilo API Key；自动化调用默认走官方的 /apibatch 端点。",
    .ttl_min = 3600,
    .ttl_max = 2592000,
    .ttl_help = "0 表示使用推荐的 3600 秒；或 3600–2592000 秒（NameSilo 默认 7207 秒会在两周后自动延长，建议显式设置）。",
    .credential_fields = &.{
        .{
            .key = "api_key",
            .label = "API Key",
            .secret = true,
            .required = true,
            .help = "在 NameSilo API Manager 中生成；只支持主账号，注意账号的 IP 白名单",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查询账号域名，填写后可减少 API 调用",
        },
    },
};

const godaddy = ProviderMeta{
    .name = "godaddy",
    .title = "GoDaddy",
    .help = "使用经典 API Key + Secret（sso-key），或 Personal Access Token（Bearer）。GoDaddy v1 的 sso-key 已被标记为计划弃用，长期请优先使用 PAT。",
    .ttl_min = 600,
    .ttl_max = 86400,
    .ttl_help = "0 表示新建时使用 600 秒、更新时沿用现有 TTL；或 600–86400 秒。",
    .credential_fields = &.{
        .{
            .key = "api_key",
            .label = "API Key（经典 sso-key）",
            .help = "与 API Secret 配对使用；使用 PAT 时可留空",
        },
        .{
            .key = "api_secret",
            .label = "API Secret（经典 sso-key）",
            .secret = true,
            .help = "GoDaddy 开发者页面中的 API Secret；使用 PAT 时可留空",
        },
        .{
            .key = "personal_access_token",
            .label = "Personal Access Token（PAT）",
            .secret = true,
            .help = "填写后优先于经典 Key/Secret，以 Bearer 方式调用 GoDaddy API",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查询账号域名，填写后可减少 API 调用",
        },
    },
};

const ns1 = ProviderMeta{
    .name = "ns1",
    .title = "IBM NS1 Connect",
    .help = "使用 NS1 API Key（X-NSONE-Key）；建议只为密钥授予目标 Zone 的读取和写入权限。",
    .ttl_min = 1,
    .ttl_max = 86400,
    .ttl_help = "0 表示新建时使用 3600 秒、更新时沿用现有 TTL；或 1–86400 秒。NS1 默认 3600，值超过 86400 会被服务端调整。",
    .credential_fields = &.{
        .{
            .key = "api_key",
            .label = "API Key",
            .secret = true,
            .required = true,
            .help = "在 NS1 Connect 门户中创建，注意密钥的 IP 白名单和 Zone 权限",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com（Zone 的 name/handle）；留空自动查询账号 Zone，填写后可减少 API 调用",
        },
    },
};

const dynadot = ProviderMeta{
    .name = "dynadot",
    .title = "Dynadot",
    .help = "动态 DNS 密码用于更新 A/AAAA 记录；DNS-01 TXT 自动验证使用 Dynadot 旧版 Domain API 的 API Key。两种模式使用不同凭据，可只填其中一种；旧 API 已标记为计划退役。",
    .ttl_min = 300,
    .ttl_max = 28800,
    .ttl_help = "0 表示 300 秒；支持 300/600/1800/3600/7200/14400/28800，其他值会向下取最近档位。",
    .credential_fields = &.{
        .{
            .key = "ddns_password",
            .label = "DDNS 密码",
            .secret = true,
            .help = "Dynadot DNS 页面 Dynamic DNS 区域生成的密码，不是账号密码或 API Key；仅申请证书时可以留空",
        },
        .{
            .key = "api_key",
            .label = "API Key（旧 Domain API）",
            .secret = true,
            .help = "Dynadot 账号 API 页面生成的 API Key；与动态 DNS 密码不同。仅申请证书时可只填此字段和根域名",
        },
        .{
            .key = "zone",
            .label = "根域名",
            .required = true,
            .help = "例如 example.com；动态 DNS 模式需要，TXT 自动验证也用它来定位 DNS 设置",
        },
    },
};

const rainyun = ProviderMeta{
    .name = "rainyun",
    .title = "雨云",
    .help = "使用雨云 API Key；新版 Personal Access Token（rainyun_pat_ 开头）自动使用 Bearer 认证，需勾选 domain:read、domain:dns:read、domain:dns:write。",
    .ttl_min = 60,
    .ttl_max = 28800,
    .ttl_help = "0 表示新建用 300 秒、更新沿用现有 TTL；或 60–28800 秒（控制台常用档位 60/300/600/900/1800/3600/7200/14400/28800）。",
    .credential_fields = &.{
        .{
            .key = "api_key",
            .label = "API Key",
            .secret = true,
            .required = true,
            .help = "新版 PAT 以 rainyun_pat_ 开头；同时需要 domain:read、domain:dns:read、domain:dns:write 权限",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查询账号域名，填写后可精确指定",
        },
    },
};

const eranet = ProviderMeta{
    .name = "eranet",
    .title = "Eranet",
    .help = "使用 Eranet DNS API 的 AccessInstanceID 与 AccessKeySecret；需先联系客服开通域名管理接口。Eranet 没有域名枚举接口，必须填写根域名。",
    .ttl_min = 1,
    .ttl_max = 2147483647,
    .ttl_help = "0 表示新建用 600、更新沿用现有 TTL；或 1–2147483647 秒。旧版文档最低 600，实际下限按套餐（1/10/60/600 秒）。",
    .credential_fields = &.{
        .{
            .key = "access_instance_id",
            .label = "AccessInstanceID",
            .required = true,
            .help = "Eranet 后台域名管理 → API 设置中的 AccessInstanceID（不是 AccessKeyID）",
        },
        .{
            .key = "access_key_secret",
            .label = "AccessKeySecret",
            .secret = true,
            .required = true,
            .help = "与 AccessInstanceID 配对使用",
        },
        .{
            .key = "zone",
            .label = "根域名",
            .required = true,
            .help = "例如 example.com；每个配置项仅支持一个根域，Eranet 无域名列表接口",
        },
        .{
            .key = "record_id",
            .label = "记录 ID（可选）",
            .help = "同名同类型存在多条记录时，指定要更新的记录 id",
        },
    },
};

const namecheap = ProviderMeta{
    .name = "namecheap",
    .title = "Namecheap",
    .help = "Dynamic DNS 密码用于更新 IPv4 A 记录；Namecheap API 用于 DNS-01 TXT 自动验证。API 模式需启用 API 访问、把当前公网 IPv4 加入白名单，且域名使用 Namecheap BasicDNS。可同时填写两种模式；仅申请证书时可只填 API 凭据。",
    .supports_ttl = false,
    .supports_ipv6 = false,
    .ttl_min = 0,
    .ttl_max = 0,
    .ttl_help = "Namecheap 动态 DNS 接口不支持 TTL 设置，请保持 0。",
    .credential_fields = &.{
        .{
            .key = "ddns_password",
            .label = "DDNS 密码",
            .secret = true,
            .help = "Advanced DNS 页 Dynamic DNS 区域生成的密码，不是账号密码或 API Key；仅申请证书时可以留空",
        },
        .{
            .key = "zone",
            .label = "根域名",
            .help = "例如 example.com；Dynamic DNS 模式需要。API 模式用于拆分 SLD/TLD，也可改用 sld 和 tld",
        },
        .{
            .key = "api_user",
            .label = "API 用户名",
            .help = "Namecheap API 的 ApiUser，通常与账号用户名相同",
        },
        .{
            .key = "api_key",
            .label = "API Key",
            .secret = true,
            .help = "Profile > Tools > API Access 生成的 API Key；不是 DDNS 密码或登录密码",
        },
        .{
            .key = "user_name",
            .label = "API 账号用户名",
            .help = "Namecheap 账号登录用户名，即 API 参数 UserName",
        },
        .{
            .key = "client_ip",
            .label = "白名单 IPv4",
            .help = "已在 Namecheap API Access 白名单中的当前公网 IPv4，例如 203.0.113.7",
        },
        .{
            .key = "sld",
            .label = "SLD（可选）",
            .help = "域名二级名，例如 example.co.uk 的 example；与 tld 一起指定可避免多级后缀拆分错误",
        },
        .{
            .key = "tld",
            .label = "TLD（可选）",
            .help = "域名后缀，例如 com 或 co.uk；与 sld 一起指定可避免多级后缀拆分错误",
        },
    },
};

const dnsla = ProviderMeta{
    .name = "dnsla",
    .title = "DNSLA",
    .help = "使用 DNSLA 控制台的 APIID 与 API 密钥（Basic Auth）；需先开通 API 权限，建议设置 IP 白名单。",
    .ttl_min = 1,
    .ttl_max = 4294967295,
    .ttl_help = "0 表示新建用 600、更新沿用现有 TTL；或 1–4294967295 秒。实际最低受套餐 minTTL 限制（免费 300，专业 60，企业 10，旗舰 1）。",
    .credential_fields = &.{
        .{
            .key = "api_id",
            .label = "APIID",
            .required = true,
            .help = "在 DNSLA 控制台 API 密钥页获取",
        },
        .{
            .key = "api_secret",
            .label = "API 密钥",
            .secret = true,
            .required = true,
            .help = "与 APIID 配对使用；重新生成后旧密钥立即失效",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查询账号域名，填写后可精确指定",
        },
        .{
            .key = "record_id",
            .label = "记录 ID（可选）",
            .help = "同名同类型存在多条默认线路记录时，指定要更新的记录 id",
        },
    },
};

const gcore = ProviderMeta{
    .name = "gcore",
    .title = "Gcore DNS",
    .help = "使用 Gcore API Token（Authorization: APIKey），Token 需要 Managed DNS 写入权限；带 pickers/meta/filter_set_id 或禁用记录的高级 RRset 会拒绝更新。",
    .ttl_min = 1,
    .ttl_max = 4294967295,
    .ttl_help = "0 表示新建用 60、更新沿用现有 TTL；或 1–4294967295 秒。官方未公开 Gcore DNS 的 TTL 默认/范围，建议使用 60 等较小值。",
    .credential_fields = &.{
        .{
            .key = "api_key",
            .label = "API Token",
            .secret = true,
            .required = true,
            .help = "Gcore API Token，需具备 Managed DNS 写权限",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查询账号 Zone，填写后可减少 API 调用",
        },
    },
};

const edgeone = ProviderMeta{
    .name = "edgeone",
    .title = "腾讯云 EdgeOne",
    .help = "使用腾讯云 SecretId/SecretKey 调用 EdgeOne（TEO）API；仅 Type=full（NS 接入）的站点支持 DNS 记录。",
    .ttl_min = 60,
    .ttl_max = 86400,
    .ttl_help = "0 表示新建用 300、更新沿用现有 TTL；或 60–86400 秒（EdgeOne 默认 300）。",
    .credential_fields = &.{
        .{
            .key = "secret_id",
            .label = "SecretId",
            .required = true,
            .help = "腾讯云 API 密钥 SecretId，建议使用最小权限子账号",
        },
        .{
            .key = "secret_key",
            .label = "SecretKey",
            .secret = true,
            .required = true,
            .help = "与 SecretId 配对使用",
        },
        .{
            .key = "token",
            .label = "临时 Token（可选）",
            .secret = true,
            .help = "使用 STS 临时凭证时填写 x-tc-token",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查询站点列表，填写后可精确指定",
        },
        .{
            .key = "record_id",
            .label = "记录 ID（可选）",
            .help = "同名同类型存在多条默认线路记录时，指定要更新的 RecordId",
        },
    },
};

const shidai = ProviderMeta{
    .name = "shidai",
    .title = "时代互联（Now.cn）",
    .help = "使用域名级 API Key 的 AccessInstanceID 与 AccessKeySecret；API Key 按域名开启，必须填写根域名，且没有域名列表接口。",
    .ttl_min = 1,
    .ttl_max = 2147483647,
    .ttl_help = "0 表示新建用 600、更新沿用现有 TTL；或 1–2147483647 秒。旧版文档最低 600，实际下限按套餐（1/10/60/600 秒）。",
    .credential_fields = &.{
        .{
            .key = "access_instance_id",
            .label = "AccessInstanceID",
            .required = true,
            .help = "在时代互联域名管理 → API Key 中获取（不是 AccessKeyID）",
        },
        .{
            .key = "access_key_secret",
            .label = "AccessKeySecret",
            .secret = true,
            .required = true,
            .help = "与 AccessInstanceID 配对使用",
        },
        .{
            .key = "zone",
            .label = "根域名",
            .required = true,
            .help = "例如 example.com.cn；每个配置项仅支持一个根域",
        },
        .{
            .key = "record_id",
            .label = "记录 ID（可选）",
            .help = "同名同类型存在多条记录时，指定要更新的记录 ID",
        },
    },
};

const aliesa = ProviderMeta{
    .name = "aliesa",
    .title = "阿里云 ESA（边缘安全加速）",
    .help = "使用阿里云 AccessKey 调用 ESA API（产品 ESA、版本 2024-09-10）；需要 esa:ListSites/ListRecords/CreateRecord/UpdateRecord 权限。A 与 AAAA 合并存储为 A/AAAA，后端会保留另一地址族。",
    .ttl_min = 1,
    .ttl_max = 86400,
    .ttl_help = "0 表示新建用 600、更新沿用现有 TTL；或 1（自动）或 30–86400 秒。Proxied 记录不支持调整 TTL。",
    .credential_fields = &.{
        .{
            .key = "access_key_id",
            .label = "AccessKey ID",
            .required = true,
            .help = "建议使用仅授予 ESA DNS 权限的 RAM 子账号",
        },
        .{
            .key = "access_key_secret",
            .label = "AccessKey Secret",
            .secret = true,
            .required = true,
            .help = "与 AccessKey ID 配对使用",
        },
        .{
            .key = "security_token",
            .label = "STS Token（可选）",
            .secret = true,
            .help = "使用 STS 临时凭证时填写",
        },
        .{
            .key = "endpoint",
            .label = "接入点（可选）",
            .help = "留空默认 esa.cn-hangzhou.aliyuncs.com；可填 cn-hangzhou、ap-southeast-1 或完整 endpoint",
        },
        .{
            .key = "zone",
            .label = "主域名（可选）",
            .help = "例如 example.com；留空自动查询账号站点，填写后可精确指定",
        },
    },
};

const tnethk = ProviderMeta{
    .name = "tnethk",
    .title = "Tnet.hk",
    .help = "使用域名级 API Key 的 AccessInstanceID 与 AccessKeySecret；Tnet.hk 没有域名列表接口，必须填写根域名，每个配置项仅支持一个根域。",
    .ttl_min = 1,
    .ttl_max = 2147483647,
    .ttl_help = "0 表示新建用 600、更新沿用现有 TTL；或 1–2147483647 秒（官方未公开范围，建议使用 600 等常规值）。",
    .credential_fields = &.{
        .{
            .key = "access_instance_id",
            .label = "AccessInstanceID",
            .required = true,
            .help = "在目标域名的 API Key 设置中获取（不是 AccessKeyID）",
        },
        .{
            .key = "access_key_secret",
            .label = "AccessKeySecret",
            .secret = true,
            .required = true,
            .help = "与 AccessInstanceID 配对使用",
        },
        .{
            .key = "zone",
            .label = "根域名",
            .required = true,
            .help = "例如 example.com；每个配置项仅支持一个根域",
        },
        .{
            .key = "record_id",
            .label = "记录 ID（可选）",
            .help = "同名同类型存在多条记录时，指定要更新的记录 ID",
        },
    },
};

const callback = ProviderMeta{
    .name = "callback",
    .title = "自定义 Callback",
    .help = "按 IP 变化向自定义 HTTP 接口发送更新请求，每个域名发送一次；HTTP 2xx 视为成功。与全局 Webhook 不同：Callback 是更新流程本身，Webhook 只在更新后发送通知。",
    .ttl_min = 1,
    .ttl_max = 86400,
    .ttl_help = "作为 #{ttl} 变量传给回调；0 表示未设置。范围 1–86400 秒。",
    .credential_fields = &.{
        .{
            .key = "url",
            .label = "回调 URL",
            .required = true,
            .help = "支持占位符：#{ip} #{domain} #{type} #{ttl} #{family} #{timestamp}；URL 中的占位符会自动 URL 编码",
        },
        .{
            .key = "method",
            .label = "HTTP 方法（可选）",
            .help = "GET 或 POST；留空时根据 body 是否为空自动选择",
        },
        .{
            .key = "body",
            .label = "请求体（可选）",
            .help = "POST 请求体，支持同样的占位符；支持 JSON 或表单文本",
        },
        .{
            .key = "headers",
            .label = "请求头 JSON（可选）",
            .help = "JSON 对象，例如 {\"Authorization\":\"Bearer token\"}；值支持占位符",
        },
    },
};

pub const all = [_]ProviderMeta{ cloudflare, aliyun, tencentcloud, dnspod, huaweicloud, baiducloud, desec, porkbun, namesilo, godaddy, ns1, dynadot, rainyun, eranet, namecheap, dnsla, gcore, edgeone, shidai, aliesa, tnethk, callback };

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
    } else if (std.mem.eql(u8, provider_name, "desec")) {
        if (credentialString(&creds, "token") == null) {
            return error.DeSECCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "porkbun")) {
        if (credentialString(&creds, "api_key") == null or
            credentialString(&creds, "secret_api_key") == null)
        {
            return error.PorkbunCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "namesilo")) {
        if (credentialString(&creds, "api_key") == null) {
            return error.NameSiloCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "godaddy")) {
        const pat = credentialString(&creds, "personal_access_token");
        if (pat == null and (credentialString(&creds, "api_key") == null or
            credentialString(&creds, "api_secret") == null))
        {
            return error.GoDaddyCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "ns1")) {
        if (credentialString(&creds, "api_key") == null) {
            return error.NS1CredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "dynadot")) {
        if (credentialString(&creds, "ddns_password") == null and
            credentialString(&creds, "api_key") == null)
        {
            return error.DynadotCredentialsRequired;
        }
        if (credentialString(&creds, "zone") == null) {
            return error.DynadotZoneRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "rainyun")) {
        if (credentialString(&creds, "api_key") == null) {
            return error.RainyunCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "eranet")) {
        if (credentialString(&creds, "access_instance_id") == null or
            credentialString(&creds, "access_key_secret") == null)
        {
            return error.EranetCredentialsRequired;
        }
        if (credentialString(&creds, "zone") == null) {
            return error.EranetZoneRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "namecheap")) {
        const ddns_password = credentialString(&creds, "ddns_password");
        const zone = credentialString(&creds, "zone");
        const sld = credentialString(&creds, "sld");
        const tld = credentialString(&creds, "tld");
        const api_fields_present = credentialString(&creds, "api_user") != null or
            credentialString(&creds, "api_key") != null or
            credentialString(&creds, "user_name") != null or
            credentialString(&creds, "client_ip") != null;
        const api_complete = credentialString(&creds, "api_user") != null and
            credentialString(&creds, "api_key") != null and
            credentialString(&creds, "user_name") != null and
            credentialString(&creds, "client_ip") != null;
        if (api_fields_present) {
            if (!api_complete) return error.NamecheapApiCredentialsRequired;
            if (zone == null and (sld == null or tld == null)) return error.NamecheapZoneRequired;
        } else if (ddns_password == null) {
            return error.NamecheapCredentialsRequired;
        } else if (zone == null) {
            return error.NamecheapZoneRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "dnsla")) {
        if (credentialString(&creds, "api_id") == null or
            credentialString(&creds, "api_secret") == null)
        {
            return error.DnslaCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "gcore")) {
        if (credentialString(&creds, "api_key") == null) {
            return error.GcoreCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "edgeone")) {
        if (credentialString(&creds, "secret_id") == null or
            credentialString(&creds, "secret_key") == null)
        {
            return error.EdgeOneCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "shidai")) {
        if (credentialString(&creds, "access_instance_id") == null or
            credentialString(&creds, "access_key_secret") == null)
        {
            return error.ShidaiCredentialsRequired;
        }
        if (credentialString(&creds, "zone") == null) {
            return error.ShidaiZoneRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "aliesa")) {
        if (credentialString(&creds, "access_key_id") == null or
            credentialString(&creds, "access_key_secret") == null)
        {
            return error.AliesaCredentialsRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "tnethk")) {
        if (credentialString(&creds, "access_instance_id") == null or
            credentialString(&creds, "access_key_secret") == null)
        {
            return error.TnethkCredentialsRequired;
        }
        if (credentialString(&creds, "zone") == null) {
            return error.TnethkZoneRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "callback")) {
        const url = credentialString(&creds, "url") orelse return error.CallbackCredentialsRequired;
        if (!std.mem.startsWith(u8, url, "http://") and
            !std.mem.startsWith(u8, url, "https://"))
        {
            return error.CallbackInvalidUrl;
        }
        if (credentialString(&creds, "method")) |method| {
            if (!std.ascii.eqlIgnoreCase(method, "GET") and
                !std.ascii.eqlIgnoreCase(method, "POST"))
            {
                return error.CallbackInvalidMethod;
            }
        }
    }
}

/// Validate the additional credential requirements of certificate tasks. Most
/// providers reuse their normal DDNS credentials for TXT records; Namecheap
/// and Dynadot have a separate API credential mode.
pub fn validateTxtCredentials(provider_name: []const u8, creds: std.json.ObjectMap) !void {
    if (std.mem.eql(u8, provider_name, "namecheap")) {
        if (credentialString(&creds, "api_user") == null or
            credentialString(&creds, "api_key") == null or
            credentialString(&creds, "user_name") == null or
            credentialString(&creds, "client_ip") == null)
        {
            return error.NamecheapApiCredentialsRequired;
        }
        if (credentialString(&creds, "zone") == null and
            (credentialString(&creds, "sld") == null or credentialString(&creds, "tld") == null))
        {
            return error.NamecheapZoneRequired;
        }
    } else if (std.mem.eql(u8, provider_name, "dynadot")) {
        if (credentialString(&creds, "api_key") == null) {
            return error.DynadotApiKeyRequired;
        }
        if (credentialString(&creds, "zone") == null) {
            return error.DynadotZoneRequired;
        }
    }
}

/// Additional credential requirements for traditional DDNS updates. Providers
/// that also support certificate TXT management may use a different mode for
/// ACME, so the normal credentials must still be present when an entry has an
/// enabled IP family.
pub fn validateDdnsCredentials(provider_name: []const u8, creds: std.json.ObjectMap) !void {
    if (std.mem.eql(u8, provider_name, "namecheap")) {
        if (credentialString(&creds, "ddns_password") == null) return error.NamecheapCredentialsRequired;
        if (credentialString(&creds, "zone") == null) return error.NamecheapZoneRequired;
    } else if (std.mem.eql(u8, provider_name, "dynadot")) {
        if (credentialString(&creds, "ddns_password") == null) return error.DynadotCredentialsRequired;
        if (credentialString(&creds, "zone") == null) return error.DynadotZoneRequired;
    }
}

pub fn apiBaseOr(creds: *const std.json.ObjectMap, default: []const u8) []const u8 {
    return credentialString(creds, "api_base") orelse default;
}
