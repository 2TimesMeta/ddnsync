# Changelog

## 0.4.2

- 兼容 Linux `< 4.11` 旧内核（如华硕经典 HND AX/AC 机型 Linux 4.1 与 QCA RT-AX89X Linux 4.4）：新增 `compat_io` 与 `compat_stat.c` 包装 `std.Io` vtable，将 `dirCreateDirPath` / `dirCreateDirPathOpen` / `dirStat` / `dirStatFile` / `dirSetFilePermissions` / `fileStat` / `fileLength` 切换为基于 musl `fstat`/`fstatat`/`mkdirat`/`fchmodat`（在 `statx` 返回 `ENOSYS` 时自动回退传统系统调用），修复旧内核上 `config init` / `config set` / `run` 报 `error.Unexpected` 退出的问题。
- Cloudflare 更新记录时增加本地类型校验：响应中的 `type` 现在必须存在且与本次 `A`/`AAAA` 请求一致才会被执行 PATCH；混入的其他类型记录会被忽略并记录警告。同一 host 的 A 与 AAAA 在同一轮由双栈条目分别更新，不会用一族地址覆盖另一族记录。
- 证书目录改为 `<config-dir>/certificates/<主域名下划线>/<任务ID>/`：外层按任务第一个域名命名（去掉 `*.`、转小写、`.` 换 `_`），同域名的多份证书通过任务 ID 使用不同子目录；旧的扁平 `<task-id>` 目录会在检查、写入或下载证书时自动迁移。
- 新增 `cert download --id ID` 命令：在短生命周期 CLI 进程内生成 tar.gz 证书包并以 JSON 返回文件名与 base64；包含 `fullchain.pem`、`privkey.pem` 及存在的 `cert.pem`、`chain.pem`、`meta.json`。插件桥接新增 `cert_download`。
- KoolCenter 页面：DNS 解析与证书标签隐藏全局保存按钮，新增、编辑、删除与启停条目/任务后自动保存并热重载；自动保存只提交 DNS/证书数据，不连带提交基础设置与 Webhook 的未保存表单，并保留这些表单与未保存修改提示。证书卡片不再显示服务器路径，改为提供包含私钥的 tar.gz 下载。基础设置与 Webhook 仍使用原保存按钮。

## 0.4.1

- 新增 LiteSSL（亚数 TrustAsia）免费 CA 预设：生产 ACME 目录为 `https://acme.litessl.com/acme/v2/directory`，免费支持通配符与多域名，ACME 接入要求 EAB，不提供公开测试目录。
- 移除 ZeroSSL 兼容预设。ZeroSSL 官方 2027 定价页确认免费计划自 2027-01-01 起包含 3 张证书、0 张通配符；网页端与 REST API 当日执行，ACME 限制计划在 2027 年 Q1 晚些时候开始执行；请改用 Let's Encrypt 或 LiteSSL 等预设。
- CA 预设新增 `max_domains` 元数据，LiteSSL 设为 25；配置校验会拒绝超过该上限的证书任务，并补充对应错误文案和单元测试。
- 页面 CA、EAB 与证书域名说明补充 LiteSSL、EAB 生成与 IP 白名单提示，并校验单张证书域名上限；更新模拟 `providers` 元数据与 Playwright 用例。
- 使用启用 `externalAccountBindingRequired` 的本地 Pebble 配置，验证 kid/HMAC EAB 账户注册以及根域与通配符证书签发；0.4.1 内核与页面已部署到 TX-AX6000，目标机 CA 预设为 4 个且不含 ZeroSSL，生产配置校验和与旧日志保留。

## 0.4.0

- 修复 IP 变化时 `last_ip` 在常驻 arena 中逐次累积导致守护进程常驻内存持续增长的问题；运行时状态改存于内联固定缓冲区，不再为每次地址变化分配堆内存。
- 新增仅基于 ACME DNS-01 的证书自动申请/续期功能：内置 Zig 实现的 DER/PEM、P-256、JWK/JWS、PKCS#8、CSR、EAB、账户、订单、挑战轮询、finalize 与证书链解析，不依赖外部 ACME 客户端运行时。
- 新增 `certificates` 配置与证书管理器：支持通配符域名、按证书有效期三分之一（最多 30 天）确定续期窗口、首次自动申请、失败 6 小时退避、账户密钥与证书文件隔离存储、EAB 掩码合并和旧配置兼容。
- 内置 Let's Encrypt、Google Trust Services（EAB）、ZeroSSL（兼容）与自定义 ACME 目录预设；支持 staging、profile 和 EAB。只输出证书文件，不修改路由器管理 HTTPS 或系统已有证书。
- 为除 Callback 外的 21 家 DNS 服务商实现 TXT 挑战记录管理，支持单记录、RRset 与整域写回模式，清理时仅删除精确匹配的值并保留同名其它 TXT 与记录元数据。
- Namecheap 与 Dynadot 新增证书 TXT 用 API 凭据模式（`api_user`/`api_key`/`user_name`/`client_ip`/`sld`/`tld` 与 `api_key`），原有动态 DNS 凭据继续用于 A/AAAA 更新。
- 新增后台证书 worker：启动约 30 秒后检查、每小时巡检、通过 `<runtime-dir>/cert_requests/` 接收手动请求，并写入 `<config-dir>/acme/status.json`；证书 / 私钥 / 链 / 元数据输出到 `<config-dir>/certificates/<task-id>/`。
- 新增 CLI `cert status`、`cert request`、`cert issue`；`providers` 返回 `ca_presets` 与 `txt_providers`；`config get`/`config set` 对 EAB HMAC 密钥执行掩码与合并。
- DNS 条目允许两个协议族都关闭，以便仅用于证书 TXT 或凭据保存；启用协议族的 Namecheap/Dynadot 条目仍要求对应的动态 DNS 凭据。
- 修复 HTTP 客户端在 HEAD、204、304 等无响应体场景下的读取与连接复用问题，使 ACME 请求兼容标准响应。
- 补充 ACME、证书配置、EAB、证书管理器与证书 worker 测试；使用本地 Pebble 完成根域与通配符证书的完整签发，并验证了本地 Linux 进程级的手动请求与自动检查路径。
- 0.4.0 的 aarch64 内核、证书页面与桥接脚本已部署到 TX-AX6000；perp 守护单实例运行，旧日志保留，现有生产配置校验和不变；未在目标机创建证书任务或向公共 CA 发起签发。

## 0.3.0

- 新增 deSEC、Porkbun、NameSilo、GoDaddy、IBM NS1 Connect、Dynadot、雨云、Eranet、Namecheap、DNSLA、Gcore DNS、腾讯云 EdgeOne、时代互联（Now.cn）、阿里云 ESA、Tnet.hk 与自定义 Callback，共支持 22 家服务商。
- 服务商元数据新增 `supports_ttl`、`supports_ipv6`、`endpoint` 等能力字段；配置校验会按服务商能力拒绝不支持的 IPv6 和非零 TTL。
- HTTP 客户端保留响应头并新增读取接口，用于 NS1 `Link` 分页；通用辅助模块新增参数编码、HMAC-SHA1 与 Base64。
- Namecheap 使用原生动态 DNS 接口，仅支持 IPv4 A 且不支持 TTL；Eranet、时代互联与 Tnet.hk 使用域名级 VCP 签名 API；阿里云 ESA 在合并的 `A/AAAA` 记录中保留另一地址族；Gcore 拒绝覆盖带高级配置的 RRset；Callback 支持自定义 GET/POST、占位符与请求头。
- 补充 16 家新服务商的签名单测与独立 mock 端到端验证，对 22 家服务商执行本地 mock 回归，并在 TX-AX6000 上完成目标机 mock 验证。
- 修复通过网卡获取 IPv6 失败的问题：`getifaddrs` 返回的 `ifa_flags` 是接口标志，不能当作 IFA 地址状态过滤；IPv6 枚举改用 `/proc/net/if_inet6` 的地址状态并保留回退，网卡列表优先显示全局单播地址。
- 新增 `webhook test --file PATH`，与生产通知共用请求构造规则，使用固定示例值发送单次测试并返回 HTTP 状态、方法、耗时与 `delivered`。
- 新增全局 HTTP 超时与自动重试：默认单次 20 秒、GET/HEAD 重试 1 次；仅对 GET/HEAD 在传输错误、超时与 408/425/429/5xx 后重试，Callback 与 Webhook 不参与通用重试。Webhook 测试可通过输入中的 `timeout_secs` 指定超时。
- DNS 条目新增 `enabled` 开关，停用条目保留配置但跳过检测、同步与通知；旧配置缺少该字段时默认为启用。
- 日志新增 `log_level`、`log_max_kb`、`log_keep`，支持级别过滤与自动轮转，默认保留最近 2 份备份；KoolCenter 插件清空日志时一并清理轮转文件。
- Webhook 新增 `method`、`failure_threshold`、`retry_count`、`retry_delay_secs`、`notify_on_success`、`notify_on_failure`，支持显式 GET/POST、可配置失败阈值、事件开关与发送重试；测试请求保持单次发送。
- 控制面收到 `update` 命令时，在日志中记录立即更新请求与本轮完成信息，便于从日志确认手动触发结果。
- Webhook URL 中的占位符值进行百分号编码，修复中文结果或特殊字符导致请求地址非法、HTTP 400 的问题。

## 0.2.0

- 新增阿里云 DNS、腾讯云 DNSPod、DNSPod Token、华为云 DNS 与百度智能云 BCD 服务商。
- 服务商元数据新增 TTL 范围与提示；配置校验按服务商允许范围执行。
- 修复自定义 User-Agent 与 HTTP 客户端默认 User-Agent 重复发送的问题。
- 补充各服务商签名单测、域名匹配测试，并使用独立签名校验 mock 完成更新/创建/TTL/无变化跳过链路验证。

## 0.1.0

- 首个版本：JSON 配置、CLI、Unix socket 控制面、状态文件与日志。
- 支持网卡 / URL / 命令三种 IP 获取方式，覆盖 IPv4 与 IPv6。
- 接入 Cloudflare：Zone 自动查询、记录查询、创建与更新。
- 支持 Webhook 占位符、自定义请求头与失败阈值。
- 支持 aarch64-linux-musl 与 arm-linux-musleabihf 静态构建。
