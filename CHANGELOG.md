# Changelog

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
