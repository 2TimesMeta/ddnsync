# DDNSync

DDNSync 是一个面向 Linux 路由器的轻量级动态域名解析内核，使用 Zig 实现并静态链接。它负责获取公网 IP、调用 DNS 服务商接口更新解析记录、发送 Webhook，并可通过 DNS-01 自动申请与续期证书；不内置 Web 服务。管理界面由独立的 KoolCenter 插件提供，配置与运行时状态均为 JSON。

- 当前版本：`0.4.1`
- 当前已接入的服务商（共 22 家）：Cloudflare、阿里云 DNS、腾讯云 DNSPod、DNSPod Token（传统 API）、华为云 DNS、百度智能云 BCD、deSEC、Porkbun、NameSilo、GoDaddy、IBM NS1 Connect、Dynadot、雨云、Eranet、Namecheap、DNSLA、Gcore DNS、腾讯云 EdgeOne、时代互联（Now.cn）、阿里云 ESA、Tnet.hk、自定义 Callback
- 许可证：MIT
- 插件仓库：[koolcenter_ddnsync](https://github.com/2TimesMeta/koolcenter_ddnsync)

## 功能

- **IPv4 / IPv6**：支持网卡、HTTP(S) URL、命令输出三种方式获取地址。网卡 IPv6 读取 `/proc/net/if_inet6` 的地址状态，跳过未就绪、已弃用与链路本地地址；网卡列表优先显示全局单播地址。
- **多服务商**：支持上述 22 家服务商；多数支持自动探测所属域名，也可用可选字段 `zone` 指定主域名。不同服务商的认证方式、TTL 范围、IPv6 支持与记录限制由 `providers` 元数据描述，配置校验会强制执行这些限制。
- **Cloudflare**：支持 API Token 或 Global API Key（邮箱 + Key）认证；自动探测 Zone，也可手动填写 `zone_id`。
- **特殊接入**：自定义 Callback 可按 IP 变化调用任意 HTTP 接口；Namecheap 与 Dynadot 使用官方动态 DNS 密码接口；Eranet／时代互联／Tnet.hk 使用域名级 API Key。
- **DNS-01 证书**：内置 Zig 原生 ACME 客户端，通过除 Callback 外的 21 家 DNS 服务商 TXT API 自动申请与续期免费通配符证书；内置 Let's Encrypt、Google Trust Services（EAB）、LiteSSL（EAB）预设及自定义 ACME 目录。只输出证书文件，不修改路由器管理 HTTPS。
- **调度**：按 `interval_secs` 检测 IP；IP 变化时立即更新，IP 未变化时每 `cache_times` 次检测向服务商核对一次。
- **DNS 条目开关**：每个条目可独立启用或暂停；暂停后保留配置，但跳过检测、同步与通知。
- **HTTP 请求控制**：可配置单次请求超时（1–120 秒）与读取请求重试次数（0–5 次）；仅 GET / HEAD 请求自动重试，Webhook 使用独立的重试策略。
- **Webhook**：支持占位符、GET / POST、自定义请求头、独立失败阈值、成功/失败事件开关与发送重试；`webhook test` 可用指定配置发送一次测试请求。
- **日志控制**：内核日志支持 `info` / `warn` / `error` 级别过滤、单文件大小上限与轮转保留份数。
- **热重载**：保存配置时通过控制面通知守护进程重新加载，无需重启进程。
- **控制面**：Unix domain socket，控制命令与状态均为 JSON；不监听任何 TCP / UDP 端口。
- **安全写入**：配置文件 `0600`、运行时目录 `0700`、控制 socket `0600`；`config get` 会把凭据中的密钥字段（包括证书任务的 EAB HMAC 密钥）替换为 `********`，`config set` 遇到该掩码时保留旧值。ACME 账户私钥与证书私钥单独保存为 `0600` 文件，不写入 `config.json`。
- **静态交叉编译**：发布 `aarch64-linux-musl` 与 `arm-linux-musleabihf` 两个目标。

## 构建

需要 [Zig](https://ziglang.org/) 0.17.1。代码使用 Zig 0.17 的 `std.Io` / `std.http` 接口；较旧的 Zig 版本不能直接编译。

```sh
# 原生单元测试
zig build test

# 原生 ReleaseSmall 构建
zig build -Doptimize=ReleaseSmall

# 交叉编译（安装脚本使用 bin64 / bin32 两个目录）
zig build -Dtarget=aarch64-linux-musl -Doptimize=ReleaseSmall -p dist/aarch64-linux-musl
zig build -Dtarget=arm-linux-musleabihf -Doptimize=ReleaseSmall -p dist/arm-linux-musleabihf
```

仓库内提供了方便脚本：

```sh
ZIG=/path/to/zig scripts/build.sh            # 默认输出到 dist/
ZIG=/path/to/zig scripts/build.sh /tmp/out   # 指定输出目录
```

`scripts/build.sh` 会依次运行单元测试、本机构建和两个交叉构建。

## 命令

所有非 `run` 命令都把结果以 JSON 写到标准输出；失败时 `ok` 为 `false`，并带有 `code` 和中文 `error`。`run` 模式下的启动错误写到标准错误。

```text
ddnsync -v | version | --version
ddnsync providers
ddnsync interfaces
ddnsync config init|validate|get|set [--config PATH] [--file PATH]
ddnsync webhook test --file PATH
ddnsync cert status|request|issue|download [--config PATH] [--id ID] [--runtime-dir PATH] [--log PATH]
ddnsync run --config PATH [--runtime-dir PATH] [--log PATH]
ddnsync ctl status|update|reload [--runtime-dir PATH]
```

| 命令 | 说明 |
| --- | --- |
| `config init` | 指定路径不存在时创建默认配置。 |
| `config validate` | 读取并校验配置文件。 |
| `config get` | 返回配置，凭据密钥字段与证书任务 EAB HMAC 密钥会被掩码。 |
| `config set --file PATH` | 校验并保存配置；自动补充新 DNS 条目和证书任务的 `id`，合并掩码密钥，并在守护进程运行时通知热重载。 |
| `providers` | 返回服务商元数据（`credential_fields`、`supports_ttl`、`ttl_min`、`ttl_max`、`ttl_help` 等）、CA 预设（`ca_presets`）、支持 TXT 的服务商列表（`txt_providers`）和 IP 获取方式，供界面动态渲染表单。 |
| `interfaces` | 返回当前可用网卡地址（IPv4 / IPv6）。 |
| `webhook test --file PATH` | 读取与 Webhook 配置相同结构的 JSON（可附加 `timeout_secs`）并发送一次测试请求；不修改配置或运行状态，返回 `delivered`、HTTP 状态、方法与耗时。 |
| `cert status` | 读取 `<config-dir>/acme/status.json`，返回各证书任务的最近状态、证书有效期与文件路径。 |
| `cert request --id ID` | 在运行中的守护进程里排队一次证书申请或续期；要求任务已启用且已同意 CA 服务条款。请求写入 `<runtime-dir>/cert_requests/`，由后台证书 worker 异步处理。 |
| `cert issue --id ID` | 同步执行一次证书签发，输出包含 `ok`、`success`、`code`、`message`、`not_before`、`not_after` 与 `account_url` 的 JSON；失败时退出码为 1。仅用于诊断或离线操作，运行中的 worker 可能同时处理同一任务。 |
| `cert download --id ID` | 为已有证书任务按需生成 tar.gz 证书包，返回 `{"ok":true,"filename":"<域名目录>_<任务ID>.tar.gz","archive_b64":"..."}`。包内包含 `fullchain.pem`、`privkey.pem` 及存在的 `cert.pem`、`chain.pem`、`meta.json`；私钥权限为 `0600`。不修改配置或证书状态。 |
| `run` | 前台运行守护进程；启动时立即执行一轮检测。 |
| `ctl status` | 返回 `{ok, running, state}`；守护进程未运行时读取上次的状态文件。 |
| `ctl update` | 请求守护进程立即执行一轮检测与同步；请求和本轮完成会写入 INFO 日志。 |
| `ctl reload` | 请求守护进程重新读取配置（保存配置时由后端自动触发）。 |

默认配置路径为 `/koolshare/configs/ddnsync/config.json`，默认运行时目录为 `/tmp/ddnsync`。KoolCenter 插件会显式传入 `--config`、`--runtime-dir` 和 `--log`，并使用 `/tmp/ddnsync_rt` 作为运行时目录，避免与插件安装临时目录混淆。

示例：

```sh
ddnsync config init --config /tmp/ddnsync.json
ddnsync config validate --config /tmp/ddnsync.json
ddnsync run --config /tmp/ddnsync.json --runtime-dir /tmp/ddnsync-rt --log /tmp/ddnsync.log
ddnsync ctl status --runtime-dir /tmp/ddnsync-rt
ddnsync ctl update --runtime-dir /tmp/ddnsync-rt
```

## 配置

配置只接受 JSON。`version` 必须为 `1`。以下示例以 Cloudflare 条目为例：

```json
{
  "version": 1,
  "interval_secs": 300,
  "cache_times": 5,
  "http_timeout_secs": 20,
  "http_retries": 1,
  "log_level": "info",
  "log_max_kb": 512,
  "log_keep": 2,
  "dns": [
    {
      "id": "0123456789abcdef",
      "enabled": true,
      "name": "家庭宽带",
      "provider": "cloudflare",
      "credentials": {
        "api_token": "your-api-token",
        "email": "",
        "api_key": "",
        "zone_id": ""
      },
      "ipv4": {
        "enable": true,
        "get": "interface",
        "interface": "ppp0",
        "url": "",
        "command": "",
        "domains": ["home.example.com"]
      },
      "ipv6": {
        "enable": false,
        "get": "interface",
        "interface": "",
        "url": "",
        "command": "",
        "domains": []
      },
      "ttl": 0
    }
  ],
  "certificates": [
    {
      "id": "fedcba9876543210",
      "name": "网站通配符证书",
      "enabled": true,
      "auto_renew": true,
      "ca": "letsencrypt",
      "staging": false,
      "directory_url": "",
      "email": "admin@example.com",
      "eab_kid": "",
      "eab_hmac_key": "",
      "terms_of_service_agreed": true,
      "profile": "",
      "dns_entry_id": "0123456789abcdef",
      "domains": ["example.com", "*.example.com"]
    }
  ],
  "webhook": {
    "url": "",
    "body": "",
    "headers": {},
    "method": "auto",
    "failure_threshold": 3,
    "retry_count": 0,
    "retry_delay_secs": 2,
    "notify_on_success": true,
    "notify_on_failure": true
  }
}
```

新增的 HTTP、日志、Webhook 与 `certificates` 字段均可省略，省略时使用默认值（`certificates` 为空数组）；现有版本 `1` 配置无需迁移。

### 字段规则

| 字段 | 规则 |
| --- | --- |
| `interval_secs` | 检测间隔，1–36000 秒。守护进程每秒检查一次计数，到 0 时执行一轮。 |
| `cache_times` | 1–10000 次。IP 未变化时，每检测这么多次向服务商核对一次；IP 变化或首次检测会立即调用服务商。 |
| `http_timeout_secs` | 单次 HTTP 请求的总超时，默认 20 秒，范围 1–120 秒。覆盖 URL 检测、服务商 API、Callback 与 Webhook 请求；Webhook 测试可用测试输入中的 `timeout_secs` 覆盖本次超时。 |
| `http_retries` | 通用 GET / HEAD 自动重试次数，默认 1，范围 0–5。每次重试等待 1 秒；POST / PUT / PATCH 等不会自动重试，详见下文。 |
| `log_level` | `info`、`warn` 或 `error`，默认 `info`。低于所选级别的内核日志会被丢弃；插件脚本操作日志不受影响。 |
| `log_max_kb` | 单文件大小上限，默认 512，范围 0–4096 KB；`0` 表示不轮转。 |
| `log_keep` | 轮转旧日志保留份数，默认 2，范围 0–9；`0` 表示不保留旧日志。 |
| `dns[].id` | 手写配置时必须提供且唯一；通过界面或 `config set --file` 保存的新条目会自动生成。 |
| `dns[].enabled` | 是否执行该条目，默认 `true`。设为 `false` 时保留配置但跳过检测、同步和通知；停用条目仍会校验服务商、凭据与已启用协议族的配置。 |
| `dns[].provider` | 服务商标识，支持的 22 家服务商见下文“服务商凭据”与各服务商小节。 |
| `dns[].ttl` | `0` 或服务商允许的秒数。`0` 表示自动/沿用当前记录（各服务商语义见下表）。 |
| `ipv4.enable` / `ipv6.enable` | 启用的条目至少启用一个协议族才会执行 DDNS 更新；两个协议族都关闭时允许保存，条目可用于证书 TXT 验证或仅保存凭据。 |
| `ipv4.get` / `ipv6.get` | `interface`、`url` 或 `command`。 |
| `interface` | `get=interface` 时必填，例如 `ppp0`、`br0`。 |
| `url` | `get=url` 时必填，必须是 `http://` 或 `https://` 地址；响应文本中提取第一个合法 IP。 |
| `command` | `get=command` 时必填；通过 `/bin/sh -c` 执行，最长 10 秒，stdout 最多读取 16 KiB，并从中提取 IP。 |
| `domains` | 每个已启用协议族至少一个域名。域名最长 253 个字符，每个标签最长 63 个字符，只允许 ASCII 字母、数字、`-`、`_`、`.`，且不能以点开头或结尾，至少要有一个点。 |
| `webhook.url` | 可留空；非空时必须是 `http://` 或 `https://` 地址。可以在 URL 和正文中使用占位符。 |
| `webhook.headers` | 值为字符串的对象。保存前请确认请求头名称合法、没有重复。 |
| `webhook.method` | `auto`（默认）、`get` 或 `post`。`auto` 根据正文是否为空选择 GET / POST；显式 `get` 时正文必须为空。 |
| `webhook.failure_threshold` | 连续失败达到该次数时发送一次失败通知，默认 3，范围 1–100。 |
| `webhook.retry_count` | Webhook 发送失败后的额外重试次数，默认 0，范围 0–5。 |
| `webhook.retry_delay_secs` | 每次 Webhook 重试前的等待时间，默认 2 秒，范围 0–60 秒。 |
| `webhook.notify_on_success` | 成功更新时是否发送通知，默认 `true`。 |
| `webhook.notify_on_failure` | 连续失败达到阈值时是否发送通知，默认 `true`。 |
| 密钥字段 | 服务商元数据中标记为敏感（`secret=true`）的凭据字段，例如 `api_token`、`api_key`、`secret_api_key`、`access_key_secret`、`security_token`、`secret_key`、`token`、`secret_access_key`、`personal_access_token`、`ddns_password` 等。`config get` 把这些字段替换为 `********`；保存时这个掩码代表“保持原值”，空字符串代表清除。 |
| `api_base`（高级） | 可选，覆盖服务商 API 基址。用于专用接入点或本地 mock 测试；生产环境应使用 HTTPS 且只指向可信地址。 |

### 证书任务（`certificates`）

证书功能只使用 ACME DNS-01 验证，用于其它域名和服务，不会部署到路由器管理 HTTPS，也不会修改系统已有的 Let's Encrypt 证书。ACME 协议与 JWS/CSR/账户处理全部由 Zig 实现，不依赖外部 ACME 客户端运行时。

支持的 CA 预置：

| `ca` | 说明 | EAB | 测试环境 |
| --- | --- | --- | --- |
| `letsencrypt` | Let's Encrypt，默认推荐 | 否 | 支持 `staging=true` |
| `google-trust-services` | Google Trust Services；首次注册账户需在 Google Cloud 启用 Public CA API 并创建 EAB 凭据 | 是 | 支持 `staging=true` |
| `litessl` | LiteSSL（亚数 TrustAsia）；免费支持通配符与多域名，生产目录为 `https://acme.litessl.com/acme/v2/directory`，首次注册账户需在 LiteSSL 控制台生成 EAB | 是 | 不支持；控制台提供的非生产目录请改用 `custom` |
| `custom` | 自定义 ACME 目录；`directory_url` 必填且必须以 `https://` 开头 | 视目录而定 | 不适用 |

0.4.1 起不再内置 ZeroSSL 预设。ZeroSSL 官方 2027 定价页确认免费计划自 2027-01-01 起包含 3 张证书、0 张通配符；网页端与 REST API 当日执行，ACME 限制计划在 2027 年 Q1 晚些时候开始执行。

每个任务的主要字段：

- `ca`、`staging`、`directory_url`、`email`、`profile`：选择 CA 与账户参数。`directory_url` 留空时使用预置 CA 的官方目录；填写后覆盖默认目录。`profile` 原样透传给支持 ACME profile 的 CA。`staging=true` 仅对提供测试目录的预置 CA 有效。
- `eab_kid`、`eab_hmac_key`：EAB 凭据，两项必须同时填写。`eab_hmac_key` 在 `config get` 中显示为 `********`，保存时保持该掩码可沿用原值。同一 ACME 目录的任务共享一个账户；EAB 只在首次创建该账户时使用，后续任务可以留空。
- `dns_entry_id`：引用 `dns` 数组中的一个条目，用于写入和清理 `_acme-challenge` TXT 记录。除 Callback 外的 21 家 DNS 服务商均支持；Callback 不是 DNS 服务商，配置校验会拒绝引用它的证书任务。
- `domains`：支持的证书域名，必须由所引用的 DNS 凭据管理。通配符只允许最左侧的一级形式（如 `*.example.com`），且不包含根域本身；需要同时覆盖根域和通配符时应分别填写。任务的第一个域名还决定证书外层目录名，见下文“本地文件与状态”。
- `litessl` 预设单张证书最多 25 个域名（通配符按一个计），保存配置时会直接拒绝超过上限的任务；预设不支持 `staging=true`。LiteSSL 控制台如提供非生产或专属目录，请改用 `custom` 并填写控制台显示的 `directory_url`。其 EAB 的 HMAC 仅展示一次，控制台的用户级 IP 白名单启用时需放行路由器出口 IP。
- `enabled`、`auto_renew`：任务启用后在守护进程运行时自动处理。`auto_renew=true` 时，缺少证书的任务会自动首次申请，已有证书在到期前约三分之一有效期（最多 30 天）进入续期窗口。`enabled=false` 不自动运行；`auto_renew=false` 只保留手动“立即申请/续期”。首次自动检查在守护进程启动后约 30 秒进行，之后每小时一次；失败后 6 小时内不会自动重试。
- `terms_of_service_agreed`：必须为 `true` 才会调用 CA；页面默认不勾选，需要用户主动确认。

Namecheap 和 Dynadot 的 TXT 管理与 DDNS 更新使用不同凭据模式：

- Namecheap DNS 条目需额外填写 `api_user`、`api_key`、`user_name`、`client_ip`，并提供 `zone` 或显式的 `sld` + `tld`。Namecheap API 要求启用 API 访问、把当前公网 IPv4 加入白名单，且域名使用 BasicDNS；固定 IP 白名单与动态地址的冲突需要在账号侧解决。
- Dynadot DNS 条目需额外填写旧版 Domain API 的 `api_key`，并保留 `zone`。旧 API 已标记为计划退役，TXT 路径通过 `get_dns` / `set_dns2` 全量写回域名 DNS 设置。

本地文件与状态：

- ACME 账户密钥与账户地址保存在 `<config-dir>/acme/accounts/`，按目录 URL 的 SHA-256 命名；密钥文件权限为 `0600`，目录为 `0700`。账户私钥不会写入 `config.json`。
- 证书输出到 `<config-dir>/certificates/<primary-domain-dir>/<task-id>/`：
  - 外层目录由任务 `domains` 的第一个域名决定：去掉开头的通配符 `*.`、转为小写，并把 `.` 替换为 `_`。例如 `example.com` 与 `*.Example.com` 都归入 `example_com`。多域名任务以第一个域名为准；修改第一个域名后，新证书会按新的域名目录保存。
  - 子目录 `<task-id>` 是后端生成的 16 位十六进制任务 ID。同一主域名可以有多个证书任务，它们会自然落在不同的子目录中。
  - 旧版本的扁平目录 `<config-dir>/certificates/<task-id>/` 会在检查证书、写入证书或下载时自动迁移到新的域名目录布局；如果新位置已有同名目录，则不会覆盖。
  - `fullchain.pem`：CA 返回的完整证书链；
  - `privkey.pem`：对应的 P-256 私钥，权限 `0600`；
  - `cert.pem`：叶证书；
  - `chain.pem`：中间证书链；
  - `meta.json`：任务域名、CA、目录、有效期、指纹与签发时间，供续期检查使用。
  输出目录权限为 `0755`，证书文件为 `0644`。需要读取私钥的其它服务应以具备权限的用户运行或自行复制并调整权限。
- `cert download` 与插件页面的“下载 tar.gz”按任务生成一次性证书包；包内文件为扁平结构，归档在短生命周期命令进程内生成，不写入证书目录，也不会在守护进程中保留常驻缓冲。
- 证书状态保存在 `<config-dir>/acme/status.json`；后台证书 worker 只在任务或证书状态变化时写入。
- 后台 worker 通过 `<runtime-dir>/cert_requests/` 接收手动请求，轮询后会删除请求文件。
- 签发时在内核中固定等待 60 秒再触发 ACME 验证；验证记录删除失败会记录警告并重试，但不会阻止已成功签发的证书写入。

### HTTP 超时与重试

- `http_timeout_secs` 是单次 HTTP 请求（DNS 解析、连接、TLS、发送请求、读取响应头与正文）的总时限，默认 20 秒，范围 1–120 秒。
- `http_retries` 是通用自动重试次数，默认 1，范围 0–5。仅 GET 与 HEAD 请求按该策略重试；POST、PUT、PATCH 等方法不会自动重试，每次重试等待 1 秒。
- 自动重试发生在可重试的传输错误（如连接失败、超时、响应读取中断）以及 HTTP `408`、`425`、`429`、`5xx` 响应之后。URL / 主机名无效、TLS 初始化失败、内存不足与任务取消等错误不会重试。
- 重试沿用相同的 `http_timeout_secs`，因此最坏耗时为 `(http_retries + 1) × http_timeout_secs + http_retries` 秒。
- URL 检测与服务商 HTTP 请求使用通用策略。部分服务商的更新接口本身使用 GET，因此也会自动重试；这些更新会把记录设置为当前 IP，属于幂等操作。Callback 与 Webhook 明确不参与通用自动重试：Callback 只发送一次并应用超时，Webhook 使用自己的重试配置。

### 日志级别与轮转

- `log_level` 控制内核 `INFO` / `WARN` / `ERROR` 日志的最低输出级别，默认 `info`。被过滤的日志不会写入文件或显示在日志弹窗中；KoolCenter 脚本自己写入的启停记录不受影响。
- `log_max_kb` 默认 512，范围 0–4096；`0` 表示不轮转。守护进程每次写入前检查当前文件长度：当前文件非空、且加入新行后会超过上限时先轮转。
- `log_keep` 默认 2，范围 0–9。轮转文件依次为 `<日志路径>.1`、`.2`……；超过保留份数的旧文件会被删除。`log_keep=0` 时超过上限会删除当前日志并重建。
- 日志文件由 `--log` 指定（插件为 `/tmp/upload/ddnsync_log.txt`）。`/tmp` 通常是内存文件系统，长期运行建议保留适量份数并开启上限。日志设置保存后会随配置热重载立即生效。

### 服务商凭据

不同服务商使用不同的凭据字段；`ddnsync providers` 会返回字段名、标签、是否必填、是否敏感以及帮助信息，KoolCenter 页面据此动态生成表单。

通用约定：

- `zone`（可选）：主域名，例如 `example.com`。留空时自动探测；填写后可减少 API 调用，也能在账号同时管理父/子域名时明确目标。
- `api_base`（高级）：覆盖服务商 API 基址，主要用于专用接入点或本地 mock 测试；生产环境应使用 HTTPS 且只指向可信地址。
- Cloudflare 可使用 `zone_id` 或域名；多数服务商按域名名称查找所属 Zone，Eranet、时代互联、Tnet.hk 与 Dynadot 必须显式填写 `zone`；Namecheap 可使用 `zone`，或显式的 `sld` + `tld`；Callback 没有 Zone 概念。
- A 与 AAAA 记录分开处理；同一主机 + 类型存在多条默认线路记录时会逐条更新。
- 服务商元数据包含 `supports_ttl` 与 `supports_ipv6`。Namecheap 的 DDNS 模式仅支持 IPv4 A 记录且不支持 TTL，配置校验会拒绝 IPv6 和非零 TTL；页面会禁用对应控件。
- 除 Callback 外的所有 DNS 服务商同时支持证书 TXT 管理，默认复用上述 DDNS 凭据；Namecheap 与 Dynadot 的 TXT 模式需要额外 API 凭据，详见各自小节。

TTL 规则：

| 服务商 | `ttl=0` 的语义 | 允许填写的秒数 | 备注 |
| --- | --- | --- | --- |
| Cloudflare | 自动 TTL（API 收到 1） | 60–86400 | 由 Cloudflare 决定实际缓存时间 |
| 阿里云 DNS | 创建用服务端默认；更新沿用记录当前 TTL | 1–86400 | 免费/个人版最低 600，企业版最低 1 |
| 腾讯云 DNSPod | 创建用服务端默认；更新沿用记录当前 TTL | 1–604800 | 免费版最低 600 |
| DNSPod Token | 创建用服务端默认；更新沿用记录当前 TTL | 1–604800 | 免费版最低 600 |
| 华为云 DNS | 创建用服务端默认；更新沿用记录当前 TTL | 1–2147483647 | 套餐可能有额外限制 |
| 百度智能云 BCD | 更新沿用记录当前 TTL；创建使用 600 | 60–3600 | BCD 限制 |
| deSEC | 保留记录当前 TTL；新建默认 3600 | 1–86400 | 低于域名 `minimum_ttl` 时自动提高 |
| Porkbun | 创建时使用账户默认；更新保留当前 TTL | 600–86400 | 官方未公开最大值，按 86400 校验 |
| NameSilo | 使用推荐的 3600 秒 | 3600–2592000 | 默认 7207 秒会在两周后自动延长，建议显式设置 |
| GoDaddy | 新建使用 600；更新沿用现有 TTL | 600–86400 | 支持经典 `sso-key` 或 PAT |
| IBM NS1 Connect | 新建使用 3600；更新沿用现有 TTL | 1–86400 | 服务端可能调整过大的值 |
| Dynadot | 使用 300 秒 | 300–28800 | 按 300/600/1800/3600/7200/14400/28800 向下取档 |
| 雨云 | 新建使用 300；更新沿用现有 TTL | 60–28800 | 常用档位 60/300/600/900/1800/3600/7200/14400/28800 |
| Eranet | 新建使用 600；更新沿用现有 TTL | 1–2147483647 | 实际下限按套餐（1/10/60/600 秒） |
| Namecheap | 不支持 TTL，必须为 0 | — | DDNS 模式仅 IPv4 A 记录；原生动态 DNS 接口 |
| DNSLA | 新建使用 600；更新沿用现有 TTL | 1–4294967295 | 实际最低受套餐 `minTTL` 限制 |
| Gcore DNS | 新建使用 60；更新沿用现有 TTL | 1–4294967295 | 官方未公开范围，建议使用较小值 |
| 腾讯云 EdgeOne | 新建使用 300；更新沿用现有 TTL | 60–86400 | EdgeOne 默认 300 |
| 时代互联（Now.cn） | 新建使用 600；更新沿用现有 TTL | 1–2147483647 | 实际下限按套餐（1/10/60/600 秒） |
| 阿里云 ESA | 新建使用 600；更新沿用现有 TTL | 1–86400 | 1 为自动；常规值为 30–86400 秒 |
| Tnet.hk | 新建使用 600；更新沿用现有 TTL | 1–2147483647 | 官方未公开范围，建议使用常规值 |
| 自定义 Callback | 未设置，`#{ttl}` 为空或 0 | 1–86400 | TTL 只作为回调变量，不由服务商解析 |

以下小节按 `provider` 名称说明各服务商。

#### Cloudflare（`cloudflare`）

凭据二选一：

1. **API Token**：填写 `api_token`，推荐权限为 `Zone.DNS:Edit`，需要自动探测 Zone 时还需要 `Zone:Read`。
2. **Global API Key**：同时填写 `email` 和 `api_key`。

`zone_id` 可选。留空时，后端会从完整域名开始逐级去掉最左侧标签，查询匹配的 Zone；Token 没有 Zone 读取权限时应手动填写。

#### 阿里云 DNS（`aliyun`）

凭据：`access_key_id`、`access_key_secret`；可选 `security_token`（STS 临时凭据）、`zone`。

- 使用云解析 DNS 的 RPC 接口（API 版本 `2015-01-09`）与 ACS3-HMAC-SHA256 V3 签名；请求以 POST 发送，业务参数放在 query，正文为空。
- 调用 `DescribeDomains` 查找 Zone，`DescribeDomainRecords` 查询记录，`AddDomainRecord` 创建，`UpdateDomainRecord` 更新；默认线路为 `default`。
- 建议使用 RAM 子账号，并授予上述接口所需权限。自动探测 Zone 需要 `DescribeDomains` 权限；也可以填写 `zone` 跳过域名列表。
- 官方文档：[云解析 DNS API](https://www.alibabacloud.com/help/en/dns/api-alidns-2015-01-09-overview)、[V3 请求与签名](https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature)。

#### 腾讯云 DNSPod（`tencentcloud`）

凭据：`secret_id`、`secret_key`；可选 `token`（STS 临时凭据）、`zone`。

- 使用腾讯云 API 3.0（`Version=2021-03-23`、`dnspod.tencentcloudapi.com`）与 TC3-HMAC-SHA256 签名；不需要 `region`。
- 调用 `DescribeDomainList`、`DescribeRecordList`、`CreateRecord`、`ModifyDynamicDNS`；只管理默认线路 `默认`。
- 自动探测 Zone 会分页读取账号下的域名列表；填写 `zone` 可跳过该列表查询。
- 官方文档：[DNSPod API 3.0 概览](https://cloud.tencent.com/document/api/1427/56194)、[请求签名](https://cloud.tencent.com/document/api/1427/56189)。

#### DNSPod Token（`dnspod`）

凭据：`token_id`、`token`；可选 `zone`。

- 使用 DNSPod 传统 API（`https://dnsapi.cn`）与 Login Token：表单字段 `login_token` 的值由 `Token ID,Token` 拼接而成。
- 调用 `Domain.List`、`Record.List`、`Record.Create`、`Record.Modify`；只管理默认线路（`record_line_id=0`）。
- 传统 API 仅主账号可用；新接入更推荐使用上面的腾讯云 API 3.0。官方已将该传统 API 标注为不再维护。
- 官方文档：[DNSPod API 文档](https://docs.dnspod.cn/api/)、[密钥管理](https://docs.dnspod.cn/account/dnspod-token/)。

#### 华为云 DNS（`huaweicloud`）

凭据：`access_key_id`、`secret_access_key`；可选 `region`、`security_token`（临时 AK/SK）、`zone`。

- 使用云解析服务 DNS v2 与 SDK-HMAC-SHA256 签名。
- `region` 只用于选择接入点，默认 `cn-north-4`；中国站区域接入点为 `https://dns.{region}.myhuaweicloud.com`，国际站常用 `ap-southeast-3`。
- 调用 `ListPublicZones`、`ListRecordSetsByZone`、`CreateRecordSet`、`UpdateRecordSet`；记录集名称使用带尾点的完整 FQDN。
- 如果同一名称和类型存在多条记录集，后端会报错而不是随意选择一条；一条记录集含多个值时，更新会替换为当前 IP。
- 官方文档：[DNS API 概览](https://support.huaweicloud.com/api-dns/zh-cn_topic_0132421999.html)、[签名认证机制](https://support.huaweicloud.com/devg-apisign/api-sign-algorithm-001.html)。

#### 百度智能云 BCD（`baiducloud`）

凭据：`access_key_id`、`secret_access_key`；可选 `zone`。

- 使用百度智能云域名服务 BCD（`https://bcd.baidubce.com`）与 BCE v1 签名。
- 通过 `GET /v1/domain/detail` 逐级探测已购域名，使用 `/v1/domain/resolve/list`、`resolve/add`、`resolve/edit` 查询和更新记录；只管理默认线路 `DEFAULT`。
- BCD 仅管理当前账号下通过百度智能云域名服务购买/托管的域名；如果你的域名只是添加到公网智能云解析 DNS（`dns.baidubce.com`），当前版本尚不支持，需等待后续接入。
- 官方文档：[BCD 接口说明](https://cloud.baidu.com/doc/BCD/s/4jwvymhs7)、[BCE 生成认证字符串](https://cloud.baidu.com/doc/Reference/s/njwvz1yfu)。

#### deSEC（`desec`）

凭据：`token`；可选 `zone`。

- 使用 deSEC API（`https://desec.io/api/v1`）与 API Token，按域名查询 `rrsets`，通过 PUT 创建或替换记录。
- Token 可以只授予目标域名的读写权限；自动探测 Zone 需要按完整域名查询域名列表。
- TTL 为 0 时保留记录现有 TTL，新建默认 3600 秒；低于域名 `minimum_ttl` 的值会自动提高。
- 官方文档：[deSEC API](https://desec.readthedocs.io/en/latest/)。

#### Porkbun（`porkbun`）

凭据：`api_key`、`secret_api_key`；可选 `zone`。

- 使用 Porkbun API v3（`https://api.porkbun.com/api/json/v3`），密钥需要 `read` 与 `dns` 权限，并在目标域名上开启 API Access。
- 没有 API Access 的域名会返回明确错误；自动探测 Zone 会读取账号的域名列表。
- TTL 允许 600–86400 秒；填写 0 时创建使用账户默认值，更新保留当前 TTL。
- 官方文档：[Porkbun API v3](https://porkbun.com/api/json/v3/documentation)。

#### NameSilo（`namesilo`）

凭据：`api_key`；可选 `zone`。

- 使用 `https://www.namesilo.com/apibatch` 批量端点查询域名与记录，并创建或更新记录。
- API Key 来自 NameSilo API Manager；只支持主账号，若账号启用了 IP 白名单，需要把出口地址加入。
- TTL 允许 3600–2592000 秒；填写 0 时使用推荐的 3600 秒，避免默认 7207 秒在两周后自动延长。
- 官方文档：[NameSilo API Reference](https://www.namesilo.com/api-reference)。

#### GoDaddy（`godaddy`）

凭据：填写 `personal_access_token`（Bearer，优先使用），或同时填写 `api_key` 与 `api_secret`（经典 `sso-key`）；可选 `zone`。

- 使用 GoDaddy Domains API v1 查询域名与默认线路记录并更新；经典 `sso-key` 已被官方标记为计划弃用，长期建议使用 PAT。
- 只支持在 GoDaddy 处于 active 状态且使用 GoDaddy NS 的域名；自动探测时若域名不在账号中或 NS 不受 GoDaddy 管理会报错。
- TTL 允许 600–86400 秒；填写 0 时新建使用 600 秒，更新沿用现有 TTL。
- 官方文档：[GoDaddy Domains API](https://developer.godaddy.com/doc/endpoint/domains)。

#### IBM NS1 Connect（`ns1`）

凭据：`api_key`；可选 `zone`。

- 使用 NS1 API v1（`https://api.nsone.net/v1`）与 `X-NSONE-Key` 请求头；会自动解析 `Link` 响应头并逐页读取 Zone 列表。
- 查询记录后创建或更新目标 A/AAAA 记录；Zone 名称与 handle 均可用于匹配。
- TTL 允许 1–86400 秒；填写 0 时新建使用 3600 秒，更新沿用现有 TTL。服务端可能调整过大的值。
- 官方文档：[IBM NS1 Connect API](https://docs.ibm.com/ns1/reference/ns1-api)。

#### Dynadot（`dynadot`）

凭据（DDNS 模式）：`ddns_password`、`zone`；凭据（证书 TXT 模式）：`api_key`、`zone`。可以只填写其中一种模式；`zone` 在两种模式下均必填。

- 使用 Dynadot 原生动态 DNS 更新接口；密码按根域生成，需要先在 Dynadot DNS 中启用 Dynamic DNS。
- 该接口没有读取能力，因此每次触发都会发出更新请求；遇到地址未变化时也不会跳过。
- 证书 TXT 管理使用旧版 Domain API（`https://api.dynadot.com/api3.xml`）：读取 `get_dns` 后以 `set_dns2` 全量写回，保留 A/AAAA/CNAME/MX 等其它记录与域级 TTL。`api_key` 与动态 DNS 密码是两套凭据。
- Dynadot 旧 API 已标记为计划退役；API Key 模式还可能受到主记录/子记录数量上限和速率限制。
- TTL 只支持 300/600/1800/3600/7200/14400/28800 秒，填写其他值会向下取最近档位；填写 0 等价于 300 秒。
- 官方文档：[Dynadot API](https://www.dynadot.com/domain/api-documentation)。

#### 雨云（`rainyun`）

凭据：`api_key`；可选 `zone`。

- 使用雨云 API v2（`https://api.v2.rainyun.com`）查询域名与记录，并创建或更新默认线路记录。
- 新版 Personal Access Token（以 `rainyun_pat_` 开头）自动使用 Bearer 认证，需要 `domain:read`、`domain:dns:read`、`domain:dns:write` 权限。
- 域名必须使用雨云默认 NS；遇到使用自定义 NS 的域名或同主机同类型的暂停记录时会拒绝更新。
- TTL 允许 60–28800 秒；填写 0 时新建使用 300 秒，更新沿用现有 TTL。

#### Eranet（`eranet`）

凭据：`access_instance_id`、`access_key_secret`、`zone`（均必填）；可选 `record_id`。

- 使用 Eranet 域名级 API Key（域名管理 → API 设置），调用 `/api/dns/...` 的记录查询、新增与更新接口。
- 参数采用 VCP 风格签名：按参数名排序并进行 RFC 3986 编码，`HMAC-SHA1` 的 key 为 `AccessKeySecret + "&"`。
- API Key 与服务商域名绑定且没有域名列表接口，因此必须填写根域名，并且每个配置项只能对应一个根域；同名同类型存在多条记录时可用 `record_id` 指定。
- TTL 允许 1–2147483647 秒；填写 0 时新建使用 600 秒，更新沿用现有 TTL。实际下限按套餐可能为 1/10/60/600 秒。
- 官方文档：[Eranet 域名解析 API](https://help.eranet.com/domain/resolve/20260407145050/)。

#### Namecheap（`namecheap`）

凭据（DDNS 模式）：`ddns_password`、`zone`；凭据（证书 TXT 模式）：`api_user`、`api_key`、`user_name`、`client_ip`，以及 `zone` 或显式的 `sld` + `tld`。可以同时填写或只填写一种模式。

- 使用 Namecheap 原生动态 DNS 更新接口（`https://dynamicdns.park-your-domain.com/update`），密码在 Advanced DNS 的 Dynamic DNS 区域按域名生成。
- 仅支持 IPv4 `A` 记录，且 TTL 必须为 `0`；配置校验会拒绝启用 IPv6 或填写非零 TTL。目标记录需要先在 Namecheap 面板设置为 `A + Dynamic DNS Record`。
- DDNS 更新仍使用原生动态 DNS 接口；证书 TXT 管理使用 Namecheap XML API（`getHosts` / `setHosts`）。API Key 模式不用于动态 A 记录更新。
- Namecheap API 要求启用 API 访问、把当前公网 IPv4 加入白名单，且域名使用 Namecheap BasicDNS；固定 IP 白名单与动态地址的冲突需在账号侧解决。全量写回会保留 A/AAAA/CNAME/MX/TXT 等记录，但 API 资格、只读状态重建和记录数量限制以服务商为准。
- TTL 与 IPv6 能力通过元数据 `supports_ttl=false`、`supports_ipv6=false` 暴露给页面和配置校验。
- 官方说明：[Dynamic DNS 更新说明](https://www.namecheap.com/support/knowledgebase/article.aspx/29/11/how-to-dynamically-update-the-hosts-ip-with-an-http-request/)。

#### DNSLA（`dnsla`）

凭据：`api_id`、`api_secret`；可选 `zone`、`record_id`。

- 使用 DNSLA API 与 HTTP Basic Auth（`APIID:API 密钥`）；需要先在控制台开通 API 权限并完成 IP 白名单配置。
- 通过域名列表与记录列表接口分页查询，再按记录 ID 新增或更新；同名同类型存在多条默认线路记录时可用 `record_id` 指定。
- TTL 允许 1–4294967295 秒；填写 0 时新建使用 600 秒，更新沿用现有 TTL。实际最低值受套餐 `minTTL` 限制（常见为免费 300、专业 60、企业 10、旗舰 1）。

#### Gcore DNS（`gcore`）

凭据：`api_key`；可选 `zone`。

- 使用 Gcore API（`https://api.gcore.com`）与 `Authorization: APIKey <token>` 认证；Token 需要 Managed DNS 写入权限。
- 先分页查询 Zone，再通过 `/dns/v2` 的 RRset 接口查询、创建与替换记录。
- 为避免破坏高级配置，若 RRset 带 `pickers`、顶层或记录级 `meta`、`filter_set_id`，或包含禁用记录，后端会拒绝更新。普通多值 RRset 会被替换为当前单个地址。
- TTL 允许 1–4294967295 秒；填写 0 时新建使用 60 秒，更新沿用现有 TTL。官方未公开明确范围，建议使用常规较小值。
- 官方文档：[Gcore DNS](https://gcore.com/docs/dns/)。

#### 腾讯云 EdgeOne（`edgeone`）

凭据：`secret_id`、`secret_key`；可选 `token`（STS 临时凭证）、`zone`、`record_id`。

- 使用 EdgeOne（TEO）API 与 TC3-HMAC-SHA256 签名，接口版本 `2022-09-01`；支持查询站点与记录、创建记录和修改记录。
- 只支持 `Type=full`（NS 接入）且状态为 active 的站点；别名/CNAME 接入站点无法管理权威 DNS 记录。同名同类型存在多条记录时可用 `record_id` 指定。
- TTL 允许 60–86400 秒；填写 0 时新建使用 300 秒，更新沿用现有 TTL。
- 官方文档：[腾讯云 EdgeOne](https://cloud.tencent.com/document/product/1552)。

#### 时代互联（Now.cn，`shidai`）

凭据：`access_instance_id`、`access_key_secret`、`zone`（均必填）；可选 `record_id`。

- 使用时代互联域名级 API Key，与 Eranet/Tnet.hk 属于同源 VCP 签名协议，但品牌账号、凭据与入口相互独立。
- 默认接入点为 `https://api.now.cn`，记录接口路径为 `/api/Dns/...`，请求同时携带 `IDDomain` 与 `AccessInstanceID`。
- 没有域名列表接口，必须填写根域名；每个配置项仅支持一个根域。同名同类型存在多条记录时可填写 `record_id`。
- TTL 允许 1–2147483647 秒；填写 0 时新建使用 600 秒，更新沿用现有 TTL。实际下限按套餐可能为 1/10/60/600 秒。
- 官方文档：[时代互联域名解析 API](https://help.now.cn/domain/resolve/20260310102214/)。

#### 阿里云 ESA（`aliesa`）

凭据：`access_key_id`、`access_key_secret`；可选 `security_token`、`endpoint`、`zone`。

- 使用阿里云 ESA API（`2024-09-10`）、查询参数与 ACS3-HMAC-SHA256 签名；需要 `esa:ListSites`、`esa:ListRecords`、`esa:CreateRecord`、`esa:UpdateRecord` 等权限。
- 默认接入点 `https://esa.cn-hangzhou.aliyuncs.com`；`endpoint` 可填写 `cn-hangzhou`、`ap-southeast-1` 或完整 URL。
- ESA 将 A 与 AAAA 合并存储在同一 `A/AAAA` 记录中，数据值为逗号分隔的地址列表。后端更新 IPv4 时保留现有 IPv6，更新 IPv6 时保留现有 IPv4；同名 `A/AAAA` 记录多于一条时会报错。
- 只支持 NS 接入且状态为 active 的站点，拒绝 CNAME 接入站点。更新 Proxied 记录时保留其代理状态；Proxied 记录不支持调整 TTL（会记录警告并沿用现有 TTL）。
- TTL 允许 1–86400 秒；填写 0 时新建使用 600 秒，更新沿用现有 TTL。1 表示自动，常规允许值为 30–86400 秒。
- 官方文档：[阿里云 ESA](https://help.aliyun.com/zh/edge-security-acceleration/)。

#### Tnet.hk（`tnethk`）

凭据：`access_instance_id`、`access_key_secret`、`zone`（均必填）；可选 `record_id`。

- 使用 Tnet.hk 域名级 API Key（默认 `https://www.tnet.hk`，接口路径 `/api/dns/...`）与 VCP 风格 HMAC-SHA1 签名；实例 ID 与 Secret 按域名逐一授权。
- 与 Eranet、时代互联同源，但没有公开的域名枚举接口，必须填写根域名；每个配置项仅支持一个根域。同名同类型存在多条记录时可填写 `record_id`。
- TTL 允许 1–2147483647 秒；填写 0 时新建使用 600 秒，更新沿用现有 TTL。官方未公开范围，建议使用 600 等常规值。
- 官方文档：[Tnet.hk 域名解析 API](https://help.tnet.hk/domain/resolve/20260403163405/)。

#### 自定义 Callback（`callback`）

凭据：`url`（必填）；可选 `method`（GET/POST）、`body`、`headers`（JSON 字符串对象）。

- 这是更新流程本身，不是 DNS 服务商：每个域名按检测到的地址各发送一次 HTTP 请求，HTTP 2xx 视为成功。它与全局 Webhook 不同，后者只在更新完成后发送通知。
- Callback 不参与全局 HTTP 自动重试，只应用 `http_timeout_secs`；这可以避免一次 IP 同步触发重复回调。URL 检测与服务商请求的重试策略见“HTTP 超时与重试”。
- URL、请求体和请求头值支持占位符 `#{ip}`、`#{domain}`、`#{type}`、`#{ttl}`、`#{family}`、`#{timestamp}`；URL 中的占位符会进行百分号编码，请求体与请求头按原文写入。
- `method` 留空时根据 `body` 是否为空自动选择 GET 或 POST；POST 正文非空且未显式指定 `Content-Type` 时，合法 JSON 使用 `application/json`，否则使用 `application/x-www-form-urlencoded`。
- 由于守护进程要求每个启用的协议族至少配置一个域名，Callback 仍需为 IPv4/IPv6 填写域名；每个域名会单独触发请求。
- TTL 只作为 `#{ttl}` 变量传出，不参与服务商记录设置；`0` 表示未设置，允许范围为 1–86400 秒。

### Webhook

每个 DNS 条目维护自己的连续失败计数。存在失败时计数递增，只有达到 `webhook.failure_threshold`（默认 3）时才发送一次失败通知；DNS 记录实际更新成功会清零计数。单独的“记录无变化”不会触发通知；如果同一轮里另一个协议族更新成功，未变化的协议族在占位符中会得到“未改变”。只要本轮存在失败，就按失败事件处理，即使另一个协议族更新成功；如果两个协议族都没有变化，则不发送。

- **通知事件**：`webhook.notify_on_success` 与 `webhook.notify_on_failure` 分别控制成功与失败通知，默认都开启。关闭对应开关后不发送该事件的通知，但连续失败计数仍会更新，成功仍会将其清零。
- **发送方式**：`webhook.method` 为 `auto`（默认）、`get` 或 `post`。`auto` 在正文为空时发送 GET、非空时发送 POST；`post` 始终发送 POST，允许空正文；`get` 始终发送 GET，此时 `webhook.body` 必须为空，否则配置校验失败。
- **重试**：`webhook.retry_count` 是发送失败后的额外重试次数（默认 0，范围 0–5），`webhook.retry_delay_secs` 是每次重试前的等待秒数（默认 2，范围 0–60）。连接失败、超时以及 HTTP `408`、`425`、`429`、`5xx` 会按策略重试，其他状态码立即结束。每次尝试都使用 `http_timeout_secs`；Webhook 不参与全局 GET 自动重试，测试请求也只发送一次。
- POST 的正文是合法 JSON 且请求头未手动指定 `Content-Type` 时，自动设置 `application/json`；否则设置 `application/x-www-form-urlencoded`。
- 可在 URL、正文中使用以下占位符。URL 中的占位符值会进行百分号编码，正文按原文写入：

| 占位符 | 说明 |
| --- | --- |
| `#{ipv4Addr}` / `#{ipv6Addr}` | 本次检测到的 IP；未启用或未检测时为空字符串 |
| `#{ipv4Result}` / `#{ipv6Result}` | `成功`、`失败` 或 `未改变` |
| `#{ipv4Domains}` / `#{ipv6Domains}` | 该协议族本次涉及的域名，英文逗号分隔 |
| `#{timestamp}` | Unix 时间戳（秒） |

Webhook 最终发送失败只写日志，不改变 DNS 同步结果。若请求头中已经包含 `Content-Type`，后端不会覆盖。

`ddnsync webhook test --file PATH` 使用与配置中 `webhook` 相同的对象结构，并接受可选字段 `timeout_secs`（1–120，默认 20）作为本次测试的超时；URL、正文、`method`、请求头和 `Content-Type` 规则与正式通知共用。测试始终只发送一次，不使用 `retry_count` / `retry_delay_secs`，也不检查 `failure_threshold` 与 `notify_on_*` 事件开关。测试占位符使用固定示例值：IPv4 `203.0.113.10`、IPv6 `2001:db8::10`、域名 `test.example.com`、结果 `成功`，`#{timestamp}` 使用当前时间。测试结果以 JSON 返回，包含 `delivered`（HTTP 2xx 时为 `true`）、`status`、`method` 与 `duration_ms`；网络错误或非法输入时 `ok=false`。该命令不读写守护进程状态，也不会保存配置。

## 运行时

- 守护进程是单进程前台程序，主循环启动时立即执行一轮，之后每秒检查控制标志和倒计时；控制面与证书处理分别运行在后台线程中，均使用独立 HTTP 客户端和线程局部 HTTP 配置。
- 证书 worker 在启动后约 30 秒进行首次自动检查，之后每小时检查一次；通过 2 秒轮询处理手动请求。它读取同一配置文件，只在证书/任务状态变化时更新 `<config-dir>/acme/status.json`。配置热重载会通过原子标志请求立即检查。
- 收到控制面的 `update` 命令后会立即清零倒计时，并写入 `Immediate update requested`；本轮检测、同步与状态文件写入完成后写入 `Immediate update cycle finished`。这两条均为 INFO 级别，受 `log_level` 过滤。
- 控制面位于 `<runtime-dir>/control.sock`。每个连接发送一行命令（`status` / `update` / `reload` / `ping`），响应为一行 JSON；权限 `0600`，运行时目录权限 `0700`。
- 状态文件位于 `<runtime-dir>/state.json`，包含版本、PID、启动/更新时间、检测间隔和每个条目的启用状态、最近 IP、结果、错误信息和时间戳。
- ACME 账户文件、证书状态和输出文件位于配置目录下的 `acme/` 与 `certificates/`，不写入 `<runtime-dir>`；手动请求目录为 `<runtime-dir>/cert_requests/`。
- 停用的 DNS 条目仍保留在状态文件和页面列表中，但每轮循环会直接跳过检测与同步。
- 日志为纯文本，每行以 UTC 时间开头，级别包括 `INFO`、`WARN`、`ERROR`；不会输出凭据。日志按 `log_level` 过滤，并按 `log_max_kb` / `log_keep` 轮转，旧文件以 `.1` 等后缀保留。主循环与证书 worker 共享同一个线程安全日志器。
- 启动时会删除旧的 `control.sock`，避免上次进程被强杀后 socket 残留导致无法启动。
- 配置热重载会清空各条目的运行时状态并立即重新检测启用的条目；服务商记录不会被删除。
- 当前没有单实例文件锁；请由服务管理器（插件使用 `start-stop-daemon` 或 `perp`）保证只运行一个实例。

## 服务商路线图

- **P0（已实现）**：Cloudflare
- **P1（已实现）**：阿里云 DNS、腾讯云 DNSPod（API 3.0）、DNSPod Token（传统 API）、华为云 DNS、百度智能云 BCD
- **P2（已实现）**：deSEC、Porkbun、NameSilo、GoDaddy、IBM NS1 Connect、Dynadot、雨云、Eranet、Namecheap、DNSLA、Gcore DNS、腾讯云 EdgeOne、时代互联（Now.cn）、阿里云 ESA、Tnet.hk、自定义 Callback

## 当前限制

- 未实现 Zone 列表和记录相关的跨轮缓存；每次需要核对时都会重新调用服务商查询接口。账号域名很多或更新频繁时，建议填写可选字段 `zone` 并留意服务商限流。
- 百度智能云目前只接入域名服务 BCD，不包含公网智能云解析 DNS。
- Namecheap 的 DDNS 模式仅支持 IPv4 `A` 记录且不支持 TTL；不支持 IPv6 或非零 TTL 的条目会在配置校验时被拒绝。证书 TXT 模式使用 Namecheap API，要求固定 IP 白名单与 BasicDNS。
- Dynadot 与 Namecheap 使用原生动态 DNS 接口，没有记录读取能力，每次触发都会写入；Dynadot 的 TTL 按支持档位向下取整。
- Eranet、时代互联与 Tnet.hk 的 API Key 按域名授权，没有域名枚举接口，必须填写一个根域名；无法从 FQDN 自动推断真实 Zone。
- Eranet、时代互联与 Tnet.hk 的同名同类型多记录，以及 DNSLA、EdgeOne 等场景，可通过可选 `record_id` 指定目标；未指定且存在多条候选时会报错而不是任意选择。
- Gcore 会拒绝更新带高级配置（`pickers`、`meta`、`filter_set_id`、禁用记录）的 RRset；简单多值 RRset 会被折叠为当前单个地址。
- 腾讯云 EdgeOne 只支持 `full`（NS 接入）站点；阿里云 ESA 不支持 CNAME 接入站点，其 `A/AAAA` 记录同时保存两个地址族；雨云不支持使用自定义 NS 的域名。
- Callback 不是 DNS 服务商，只发送自定义 HTTP 请求；它要求每个启用的协议族至少填写一个域名，TTL 仅作为变量传递。
- `url` 检测和 HTTPS API 请求使用系统根证书。Zig 会读取常见的 `/etc/ssl/certs/ca-certificates.crt`；证书过期或缺失时请求会失败。
- 未实现跳过证书校验、绑定指定出口网卡、自定义 IPv6 提取正则与 HTTP 代理。
- 证书模块未实现 ARI（ACME Renewal Information）；续期按叶证书有效期约 1/3（最多 30 天）计算。DNS 传播采用固定 60 秒等待，不支持按服务商或任务自定义。
- 证书任务只生成文件，不自动部署到路由器管理 HTTPS 或其它服务；插件页面可下载包含私钥的 tar.gz 证书包，下载后请妥善保管，但不支持 ACME 账户删除、任务删除时自动清理证书文件或自定义输出目录。
- 公共 CA 的 CAA、域名验证可达性、EAB 申请资格、免费套餐配额与旧账户限制需由用户自行处理；私有 ACME 目录的 HTTPS 证书必须已被系统信任。
- Namecheap 与 Dynadot 的 TXT 模式通过类型或整域写回保留其它记录；Namecheap API 需要固定 IP 白名单，Dynadot 旧 API 已计划退役，存在配额和速率限制。
- HTTP 超时与自动重试目前是全局设置，不能按服务商单独覆盖；自动重试只作用于 GET / HEAD，写在 POST / PUT / PATCH 的请求不会自动重试。
- 日志轮转由守护进程的下一次写入触发；插件脚本会直接向同一日志文件追加操作记录。KoolCenter 插件在每次启停/重载前会清空当前日志及轮转备份。
- 仅支持配置版本 `1`。

## 验证状态

- 单元测试覆盖各服务商签名与请求构造向量（包括 ACS3-HMAC-SHA256、腾讯云 TC3-HMAC-SHA256、BCE v1 和 VCP HMAC-SHA1），以及域名后缀匹配、签名排序、查询编码、记录合并等辅助逻辑。
- 使用独立实现的签名校验 mock 服务，对 P2 的 16 家服务商完成端到端验证：A/AAAA 查询、更新已有记录、创建新记录、TTL 处理、请求头与响应头处理，以及 Callback 的 GET/POST、占位符和请求头处理。
- Cloudflare 与 P1 新增的五家服务商也通过本地 mock 完成更新、创建、TTL 和地址未变化跳过验证；核心 HTTP 响应头改动后，对五家 P1 服务商执行了更新与地址未变化跳过回归，并对 Cloudflare 执行了更新与 Webhook 回归。
- `0.3.0` 的 aarch64 构建已安装到 TX-AX6000（MTK 平台），并通过本地 mock 对 22 家服务商完成目标机端到端验证：22 个 IPv4 条目与 20 个启用的 IPv6 条目全部成功，Callback 收到对应请求；验证使用独立 mock 环境，不覆盖目标机现有生产配置。armv7 构建已完成但不具备 armv7 设备，未做实机运行验证。
- 新增的可靠性设置通过单元测试与本地 mock 验证：配置默认值与边界、旧配置兼容、日志级别过滤与轮转保留份数、GET 5xx 自动重试、POST 5xx 不重试、401 不重试、超时后复用客户端、Webhook 独立重试与单次测试超时；页面 Playwright 覆盖条目停用/恢复、HTTP/日志配置、Webhook 方法/阈值/重试/事件开关与测试表单。
- 新增可靠性功能也在 TX-AX6000 上使用独立临时配置与临时运行目录验证：停用条目不触发 Callback、日志轮转生成 `.1` 备份、`log_level=error` 过滤信息日志、正式 Webhook 首次 HTTP 500 后按配置重试成功；Webhook 测试经真实 `_api` 覆盖 GET、显式 POST、401、连接被拒绝、2 秒超时与参数校验。临时文件已清理，现有生产配置未被修改。
- Webhook 测试命令与插件 `webhook_test` 接口已在 TX-AX6000 上验证 HTTP 2xx、非 2xx、连接被拒绝、空 URL 与超时路径，测试过程不修改运行配置（超时时间由请求参数或配置决定）。
- 立即更新日志已在 TX-AX6000 上通过真实插件 `_api` 验证：内核空闲时请求后约 1–2 秒完成，日志分别出现 `Immediate update requested` 与 `Immediate update cycle finished`，插件侧同步写入可见操作记录；现有配置校验和保持不变。
- Webhook URL 占位符值现在进行百分号编码。单元测试覆盖中文结果与 IPv6 地址；目标机使用独立临时配置验证失败阈值达到后发送 GET，中文结果在 URL 中正确编码并收到 HTTP 200。现有 Webhook 配置经插件 `webhook_test` API 发送测试通知，返回 HTTP 200（POST）。
- 证书模块单元测试覆盖 DER/PEM、P-256 密钥与 PKCS#8、JWK/JWS、ES256、HS256 EAB、CSR、ACME 响应头解析、EAB 账户注册请求构造、证书有效期/指纹解析，以及证书配置校验、通配符域名、EAB 掩码合并与旧客户端兼容。
- 使用本地 Pebble ACME 服务完成端到端签发验证：账户注册、订单、DNS-01、CSR/finalize、证书链下载以及根域 + 通配符证书均成功；另使用启用 `externalAccountBindingRequired` 的 Pebble 配置，以 kid/HMAC 完成 EAB 账户注册并签发根域 + 通配符证书。证书管理器测试验证了账户文件、证书/私钥/链/元数据写入、续期窗口判断和过期判断。
- 21 家 DNS 服务商的 TXT 适配器通过模块测试与注册表完整性测试，覆盖单记录、RRset 与整域写回的精确匹配、幂等和保留其它记录逻辑；未使用真实云账号逐家验证 TXT 写入。
- 证书 worker 通过独立进程级测试：手动请求文件可被守护进程检测并处理；`auto_renew=true` 的任务在首次自动检查时也会处理；错误状态包含可读消息与失败码，并可被状态文件/CLI 读取。
- 此前的页面 Playwright 回归覆盖证书标签页、空状态、CA 预设与 LiteSSL 警告、表单校验、保存与后端 ID 分配、有效期、编辑、手动申请请求和删除确认。LiteSSL 用例验证了生产目录提示、测试环境隐藏、EAB 提示、ZeroSSL 已移除以及 26 个域名时的上限拦截。
- 证书目录布局与下载改造由单元测试覆盖主域名目录规则、同域名不同任务 ID 的路径、旧扁平目录迁移、tar.gz 文件名与内容；`zig fmt --check` 与 `zig build test` 通过。本地 CLI 使用独立临时配置验证了 `cert download` 生成合法 tar.gz（包含证书、私钥与元数据，私钥模式 `0600`）以及旧布局自动迁移。KoolCenter 页面回归验证了 DNS/证书标签隐藏保存按钮、条目与证书任务增删改及启停自动保存并热重载、证书卡片不再显示路径、已签发证书可下载 tar.gz，且基础设置保存仍可用；跨标签用例还验证基础设置与 Webhook 存在未保存修改时，DNS 编辑和证书编辑的自动保存载荷仍使用已保存值，表单输入与未保存提示保留，点击全局保存后才提交这些表单。本次改造尚未在 TX-AX6000 上实机验证，也未使用真实公共 CA 或 DNS 账号重新签发证书。
- `0.4.0` 的 aarch64 内核、页面与桥接脚本已部署到 TX-AX6000（MTK 平台，aarch64）：perp 守护单实例运行，旧日志保留，启动日志出现 v0.4.0 与证书自动续期 worker；目标机 `providers` 返回 4 个 CA 预设与 21 个 TXT 服务商，`cert status` 返回空任务，未知任务请求返回 `CertificateTaskNotFound`。现有生产配置校验和不变，未在目标机创建证书任务或向公共 CA 发起签发。
- `0.4.1` 的 aarch64 内核与页面已部署到 TX-AX6000：perp 守护单实例运行，旧日志保留，启动日志出现 v0.4.1 与证书自动续期 worker；目标机 `providers` 返回 4 个 CA 预设（`letsencrypt`、`google-trust-services`、`litessl`、`custom`，已无 ZeroSSL）与 21 个 TXT 服务商，LiteSSL 预设包含生产目录、EAB 要求与 25 域名上限；`cert status` 返回空任务。现有生产配置校验和不变，未在目标机创建证书任务或向公共 CA 发起签发。
- 尚未使用真实云账号和密钥对 22 家服务商逐一执行线上写入；不同套餐的 TTL 下限、限流、账号域名数量、权限和白名单差异需以真实服务商返回为准。
- 证书模块尚未使用真实公共 CA（Let's Encrypt / Google Trust Services / LiteSSL）和真实 DNS 账号完成线上签发；Pebble 验证不覆盖真实 DNS 传播、CAA、CA 配额、EAB 领取和白名单行为。

## 与 KoolCenter 插件的关系

`koolcenter_ddnsync` 插件将这枚二进制安装到 `/koolshare/bin/ddnsync`，提供：

- `.asp` 配置与管理页面；
- 通过 Shell 脚本桥接 `_api` 与 `ddnsync` CLI；
- 证书标签页与 `cert_status` / `cert_request` 桥接命令，证书任务通过守护进程 worker 异步签发与续期；
- `start-stop-daemon` 或 `perp` 启停与守护；
- 开机自启与软件中心卸载。

后端不依赖插件的具体路径，只要通过命令行参数传入配置和运行时目录即可。

## 许可证

[MIT](LICENSE)
