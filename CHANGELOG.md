# Changelog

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
