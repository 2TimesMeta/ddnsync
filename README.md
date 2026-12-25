# DDNSync

DDNSync 是一个面向 Linux 路由器的轻量级动态域名解析内核，使用 Zig 实现并静态链接。它只负责获取公网 IP、调用 DNS 服务商接口更新解析记录，以及发送 Webhook；不内置 Web 服务。管理界面由独立的 KoolCenter 插件提供，配置与运行时状态均为 JSON。

- 当前版本：`0.1.0`（P0）
- 当前已接入的服务商：Cloudflare
- 许可证：MIT
- 插件仓库：[koolcenter_ddnsync](https://github.com/2TimesMeta/koolcenter_ddnsync)

## 功能

- **IPv4 / IPv6**：支持网卡、HTTP(S) URL、命令输出三种方式获取地址。
- **Cloudflare**：支持 API Token 或 Global API Key（邮箱 + Key）认证；自动探测 Zone，也可手动填写 `zone_id`。
- **调度**：按 `interval_secs` 检测 IP；IP 变化时立即更新，IP 未变化时每 `cache_times` 次检测向服务商核对一次。
- **Webhook**：支持占位符、GET / POST、自定义请求头，失败连续达到第 3 次时触发通知。
- **热重载**：保存配置时通过控制面通知守护进程重新加载，无需重启进程。
- **控制面**：Unix domain socket，控制命令与状态均为 JSON；不监听任何 TCP / UDP 端口。
- **安全写入**：配置文件 `0600`、运行时目录 `0700`、控制 socket `0600`；`config get` 会把凭据中的密钥字段替换为 `********`，`config set` 遇到该掩码时保留旧值。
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
ddnsync run --config PATH [--runtime-dir PATH] [--log PATH]
ddnsync ctl status|update|reload [--runtime-dir PATH]
```

| 命令 | 说明 |
| --- | --- |
| `config init` | 指定路径不存在时创建默认配置。 |
| `config validate` | 读取并校验配置文件。 |
| `config get` | 返回配置，凭据密钥字段会被掩码。 |
| `config set --file PATH` | 校验并保存配置；自动补充新 DNS 条目的 `id`，合并掩码密钥，并在守护进程运行时通知热重载。 |
| `providers` | 返回服务商元数据（`credential_fields`、`supports_ttl` 等）和 IP 获取方式，供界面动态渲染表单。 |
| `interfaces` | 返回当前可用网卡地址（IPv4 / IPv6）。 |
| `run` | 前台运行守护进程；启动时立即执行一轮检测。 |
| `ctl status` | 返回 `{ok, running, state}`；守护进程未运行时读取上次的状态文件。 |
| `ctl update` | 请求守护进程立即执行一轮检测与同步。 |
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

配置只接受 JSON。`version` 必须为 `1`。

```json
{
  "version": 1,
  "interval_secs": 300,
  "cache_times": 5,
  "dns": [
    {
      "id": "0123456789abcdef",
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
  "webhook": {
    "url": "",
    "body": "",
    "headers": {}
  }
}
```

### 字段规则

| 字段 | 规则 |
| --- | --- |
| `interval_secs` | 检测间隔，1–36000 秒。守护进程每秒检查一次计数，到 0 时执行一轮。 |
| `cache_times` | 1–10000 次。IP 未变化时，每检测这么多次向服务商核对一次；IP 变化或首次检测会立即调用服务商。 |
| `dns[].id` | 手写配置时必须提供且唯一；通过界面或 `config set --file` 保存的新条目会自动生成。 |
| `dns[].provider` | 当前只支持 `cloudflare`。 |
| `dns[].ttl` | `0`（使用服务商默认值）或 60–86400 秒。Cloudflare 收到 `0` 时按自动 TTL 发送。 |
| `ipv4.enable` / `ipv6.enable` | 每个条目至少启用一个协议族。 |
| `ipv4.get` / `ipv6.get` | `interface`、`url` 或 `command`。 |
| `interface` | `get=interface` 时必填，例如 `ppp0`、`br0`。 |
| `url` | `get=url` 时必填，必须是 `http://` 或 `https://` 地址；响应文本中提取第一个合法 IP。 |
| `command` | `get=command` 时必填；通过 `/bin/sh -c` 执行，最长 10 秒，stdout 最多读取 16 KiB，并从中提取 IP。 |
| `domains` | 每个已启用协议族至少一个域名。域名最长 253 个字符，每个标签最长 63 个字符，只允许 ASCII 字母、数字、`-`、`_`、`.`，且不能以点开头或结尾，至少要有一个点。 |
| `webhook.url` | 可留空；非空时必须是 `http://` 或 `https://` 地址。可以在 URL 和正文中使用占位符。 |
| `webhook.headers` | 值为字符串的对象。保存前请确认请求头名称合法、没有重复。 |
| 密钥字段 | 对 Cloudflare 而言是 `api_token` 和 `api_key`。`config get` 返回 `********`；保存时这个掩码代表“保持原值”，空字符串代表清除。 |

### Cloudflare 凭据

二选一：

1. **API Token**：填写 `api_token`，推荐权限为 `Zone.DNS:Edit`，需要自动探测 Zone 时还需要 `Zone:Read`。
2. **Global API Key**：同时填写 `email` 和 `api_key`。

`zone_id` 可选。留空时，后端会从完整域名开始逐级去掉最左侧标签，查询匹配的 Zone；Token 没有 Zone 读取权限时应手动填写。

### Webhook

每个 DNS 条目维护自己的失败计数。DNS 记录实际更新成功会触发通知；存在失败时连续失败计数递增，只有达到第 3 次时才发送，成功结果会把计数清零。单独的“记录无变化”不会触发通知；如果同一轮里另一个协议族更新成功，未变化的协议族在占位符中会得到“未改变”。

- `webhook.body` 为空时发送 **GET**；非空时发送 **POST**。
- POST 的正文是合法 JSON 且请求头未手动指定 `Content-Type` 时，自动设置 `application/json`；否则设置 `application/x-www-form-urlencoded`。
- 可在 URL、正文中使用以下占位符：

| 占位符 | 说明 |
| --- | --- |
| `#{ipv4Addr}` / `#{ipv6Addr}` | 本次检测到的 IP；未启用或未检测时为空字符串 |
| `#{ipv4Result}` / `#{ipv6Result}` | `成功`、`失败` 或 `未改变` |
| `#{ipv4Domains}` / `#{ipv6Domains}` | 该协议族本次涉及的域名，英文逗号分隔 |
| `#{timestamp}` | Unix 时间戳（秒） |

Webhook 请求失败只写日志，不改变 DNS 同步结果。若请求头中已经包含 `Content-Type`，后端不会覆盖。

## 运行时

- 守护进程是单进程前台程序，启动时立即执行一轮，之后每秒检查控制标志和倒计时。
- 控制面位于 `<runtime-dir>/control.sock`。每个连接发送一行命令（`status` / `update` / `reload` / `ping`），响应为一行 JSON；权限 `0600`，运行时目录权限 `0700`。
- 状态文件位于 `<runtime-dir>/state.json`，包含版本、PID、启动/更新时间、检测间隔和每个条目的最近 IP、结果、错误信息和时间戳。
- 日志为纯文本，每行以 UTC 时间开头，级别包括 `INFO`、`WARN`、`ERROR`；不会输出凭据。
- 启动时会删除旧的 `control.sock`，避免上次进程被强杀后 socket 残留导致无法启动。
- 配置热重载会清空各条目的运行时状态并立即重新检测；服务商记录不会被删除。
- 当前没有单实例文件锁；请由服务管理器（插件使用 `start-stop-daemon` 或 `perp`）保证只运行一个实例。

## 服务商路线图

- **P0（已实现）**：Cloudflare
- **P1（计划中）**：阿里云、腾讯云、DNSPod、华为云、百度云
- **P2（计划中）**：阿里云 ESA、Callback、Porkbun、GoDaddy、Namecheap、NameSilo、Dynadot、DNSLA、时代互联、Eranet、Tnethk、Gcore、EdgeOne、IBM NS1 Connect、雨云、deSEC

P1/P2 尚未实现；在加入对应代码之前，`providers` 不会列出这些服务商。

## 当前限制

- 仅支持 Cloudflare；其他服务商尚未接入。
- `url` 检测和 HTTPS API 请求使用系统根证书。Zig 会读取常见的 `/etc/ssl/certs/ca-certificates.crt`；证书过期或缺失时请求会失败。
- 未实现跳过证书校验、绑定指定出口网卡、自定义 IPv6 提取正则、代理设置与可配置 HTTP 超时。
- 日志暂无自动轮转；KoolCenter 插件在每次启停/重载操作前会清空插件日志。
- 仅支持配置版本 `1`。

## 与 KoolCenter 插件的关系

`koolcenter_ddnsync` 插件将这枚二进制安装到 `/koolshare/bin/ddnsync`，提供：

- `.asp` 配置与管理页面；
- 通过 Shell 脚本桥接 `_api` 与 `ddnsync` CLI；
- `start-stop-daemon` 或 `perp` 启停与守护；
- 开机自启与软件中心卸载。

后端不依赖插件的具体路径，只要通过命令行参数传入配置和运行时目录即可。

## 许可证

[MIT](LICENSE)
