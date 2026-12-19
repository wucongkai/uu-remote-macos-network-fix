# UU 远程连接修复（杭州电子科技大学校园网）

用于解决连接**杭州电子科技大学（HDU）校园网**后无法正常使用 UU 远程的问题，提供 **macOS / Windows 桌面端、Android 客户端与 Python 命令行脚本**。

> 仓库名称中带有 `macos` 是因为最初在 macOS 环境下排查并创建；目前同时提供 **macOS / Windows 桌面端（UU 连接助手）**、**Android 免代理分应用修复端（`android/`）** 与跨平台 Python 命令行脚本。

## 解决的是什么问题

连接杭州电子科技大学校园网（有线或 Wi-Fi）后，**macOS 和 Windows 设备都可能无法正常使用 UU 远程**，客户端提示“无法连接至服务器，请检查网络状态或配置”；改连手机热点等其他网络后则可以正常使用。

排查发现，相关域名的常规 UDP DNS 查询超时，而 TCP DNS 查询可以返回地址；即使直接连接已解析的服务器 IP，正常 TLS 握手仍会超时。保留服务器域名、证书验证及握手内容，仅调整初始 TLS 记录的分段后，HTTPS 连接恢复，UU 随后也恢复正常。

因此，本脚本针对的是**杭州电子科技大学校园网环境下的 DNS / TLS 握手兼容问题**（macOS / Windows 通用）。具体由校园网哪台设备或哪条策略触发尚未确认。最初在 macOS 上排查时的完整记录见 [故障分析](docs/diagnosis.md)。

## 修复方式

```text
UU 远程
  │ 应用内 SOCKS5 代理
  ▼
127.0.0.1:17891（本脚本）
  ├─ 通过 TCP 查询 DNS
  ├─ 将初始 TLS 握手记录拆成两条记录
  └─ 直接连接官方服务器，转发后续字节
```

- 只监听本机回环地址，支持 SOCKS5 CONNECT 和 HTTP CONNECT。
- 优先使用 `223.5.5.5:53` 查询 TCP DNS，并缓存全部公开 IPv4 地址；当候选 IP 全部连接失败或主解析不可用时，自动回退至备用 TCP DNS（含校园网 DNS `210.32.32.1:53`、`210.32.32.10:53` 与 `119.29.29.29:53`）及系统 DNS，过滤公开 IPv4 后重试并优先缓存可达节点。
- 将初始 TLS 握手记录的载荷拆成 `1` 字节和剩余部分，两次发送间隔约 `20 ms`；握手消息字节保持一致。
- 不终止或解密 TLS，不安装证书，不关闭客户端的证书验证。
- 当客户端自行解析域名、把字面 IPv4 作为目标交给代理时，若该 IP 不可达，会按此前 TCP DNS 解析记录的同一白名单域名回退到其他候选 IP，并把坏 IP 加入冷却；白名单与端到端 TLS 校验不变。
- 不修改系统 DNS、系统代理或防火墙。UU 的代理需要在应用内手动设置。

## 使用方式

提供两种使用方式，**推荐直接下载桌面端应用**：

### 方式一：桌面端应用 —— UU 连接助手（推荐，macOS / Windows 开箱即用）

无需安装 Python，直接从本仓库的 [Releases 页面](https://github.com/wucongkai/uu-remote-macos-network-fix/releases) 下载对应平台绿色安装包（当前版本 `v0.1.11`）：

- **macOS（Apple Silicon & Intel 通用）**：下载 `UU-HDU-Fix-macos-universal.dmg`（或 `.zip`），拖入「应用程序」或直接双击运行。
  > 由于未使用付费 Apple 开发者证书公证，首次打开如提示“无法验证开发者”或“已损坏”，请在终端执行一次：
  > ```sh
  > xattr -cr /Applications/UU-HDU-Fix.app
  > ```
- **Windows（64 位单文件绿色版）**：下载 `UU-HDU-Fix-windows-amd64.exe` 直接双击运行（或下载 `.zip` 解压后运行）。
  > 首次运行如弹出 Windows SmartScreen 提示，点击“更多信息 → 仍要运行”即可。
- **Android（Android 7.0+，免 Root / 免应用内代理设置）**：下载 `UU-HDU-Fix-android.apk` 安装并打开。由于安卓版 UU 远程没有手动代理选项，本客户端通过系统原生 **`VpnService` + 分应用路由（`addAllowedApplication`）** 仅接管 UU 远程这一个 App 的流量，复用与桌面端相同的 Go 协议核心（TCP DNS 解析与故障回退、TCP `443` 首包 TLS 拆包、UDP P2P 透明转发、Android 13+ 局域网直连），**不解密 TLS、不安装证书、不影响手机其他 App**，并支持下拉状态栏快捷开关（Quick Settings Tile）。
  > 注意：受安卓系统限制，同一时间只能开启一个 VPN 服务；开启修复期间会暂时断开其他 VPN 应用。

#### 本地构建 Android APK（需 Go 1.26、JDK 17、Android SDK/NDK 与 `gomobile`）

```sh
# 1. 编译 Go TUN 核心为 AAR（android/app/libs/uucore.aar）
./android/scripts/build_core.sh

# 2. 构建并打包 APK（android/app/build/outputs/apk/release/app-release.apk）
cd android && gradle assembleRelease
```

桌面端内置功能：
- **一键启停与地址复制**：默认监听 `127.0.0.1:17891`（可在“使用说明”中自定义端口），支持一键复制代理地址或配置参数
- **关闭窗口后台常驻**：点击关闭按钮（×）后，窗口隐藏，本机适配服务继续运行。单击 **macOS 顶部菜单栏图标** 或 **Windows 右下角系统托盘图标** 即可唤回原窗口。右键单击同一图标（macOS 也可按住 Control 单击）可打开菜单，切换服务或退出应用。macOS 也可通过 Dock 图标重新打开窗口。
- **一键检测连接**：直接通过本机 SOCKS5 代理探测 `https://api.nrd.nie.163.com/` 并验证 TLS 证书
- **登录时自动启动**：首次启动默认开启，支持一键切换开机自启（macOS 写入 `~/Library/LaunchAgents`，Windows 写入 `HKCU\...\Run`）
- **SOCKS5 UDP / P2P 转发模式（桌面端默认开启）**：支持 RFC 1928 `UDP ASSOCIATE` 与局域网/公网 P2P 端口转发，降低远控画面卡顿；可在主界面随时取消勾选切回仅 TCP `443` 严格模式（实时生效，仍仅监听 `127.0.0.1` 且严格拒绝回环/链路本地/IPv6 目标）
- **自动与手动更新**：启动后异步检查 GitHub Releases 最新版本（失败静默不打扰），主界面提供「检查更新」按钮；发现新版本后支持一键应用内下载、强制比对 `SHA256SUMS.txt` 校验并自动替换重启（若网络超时或运行目录不可写，自动降级为打开下载页手动更新）
- **快捷操作**：支持一键打开 UU 远程，并在“使用说明”弹窗内查看代理填写步骤、实时日志及打开日志目录

在 UU 远程 → 设置 → 网络代理 中填写：

| 配置项 | 值 |
| --- | --- |
| 模式 | 手动设置 |
| 类型 | SOCKS5 |
| 服务器 | `127.0.0.1` |
| 端口 | `17891` |

#### 发布新版本（GitHub Actions 自动构建）

仓库已配置 [`.github/workflows/release.yml`](.github/workflows/release.yml)：
- 推送代码到 `main` 或发起 PR 时自动运行 Python 与 Go 单元测试，在 macOS 上生成 Universal 安装包，在 Linux Docker 容器中交叉编译并打包 Windows amd64 版本；
- 推送以 `v` 开头的标签（例如 `git tag v0.1.11 && git push origin v0.1.11`）时，自动打包 `.dmg`、`.zip`、`.exe`、`.apk` 及 `SHA256SUMS.txt` 并发布到 **GitHub Releases**；
- 也可以在 GitHub Actions 页面手动点击 `Run workflow` 触发构建并下载产物。

---

### 方式二：Python 命令行脚本

需要 Python 3，仅使用标准库，无需 `pip install`，**支持 macOS 和 Windows**。

```sh
git clone https://github.com/wucongkai/uu-remote-macos-network-fix.git
cd uu-remote-macos-network-fix
```

启动脚本：

- **macOS**：
  ```sh
  python3 uu_connection_proxy.py
  ```
- **Windows（CMD / PowerShell）**：
  ```powershell
  python uu_connection_proxy.py
  ```

终端出现 `UU connection adapter listening on 127.0.0.1:17891` 后，在 UU 远程的网络代理设置中填写：

| 配置项 | 值 |
| --- | --- |
| 模式 | 手动设置 |
| 类型 | SOCKS5 |
| 服务器 | `127.0.0.1` |
| 端口 | `17891` |

保存后使用 UU 的代理检测，必要时完全退出并重新打开 UU。终端关闭或按 `Ctrl+C` 会停止脚本。

可选参数（Windows 下将 `python3` 替换为 `python`）：

```sh
python3 uu_connection_proxy.py --port 17891 --log /absolute/path/connection.log
```

如需在命令行版手动开启可选的 SOCKS5 UDP / P2P 转发模式（默认关闭），可追加 `--enable-p2p` 参数。

日志父目录必须已存在。指定日志文件时使用轮转，单文件最大约 512 KiB，保留两份历史文件；日志记录目标域名/IP、协议和连接状态，不记录账号密码或报文正文。

## 验证

脚本运行期间，在另一个终端执行：

```sh
curl --proxy socks5h://127.0.0.1:17891 --noproxy '' \
  --head --connect-timeout 6 --max-time 10 \
  --silent --show-error --output /dev/null \
  --write-out 'HTTP=%{http_code} TLS_verify=%{ssl_verify_result}\n' \
  https://api.nrd.nie.163.com/
```

> Windows PowerShell 中请使用 `curl.exe`（并将 `/dev/null` 改为 `NUL`），避免与 PowerShell 内置的 `Invoke-WebRequest` 别名冲突。

使用 `socks5h` 让代理解析域名，避免客户端先走有问题的本地 DNS。`curl` 成功退出且 `TLS_verify=0` 表示本次 TLS 证书验证通过。此根路径曾返回 HTTP `404`，它也能证明 HTTPS 请求已到达服务器；不代表远程桌面会话已经建立。最终仍需在 UU 中验证连接。

离线检查（不需要访问 UU，Windows 下将 `python3` 替换为 `python`）：

```sh
python3 -m unittest discover -s tests -v
```

## macOS 登录自动启动

[launchd 模板](examples/local.uuremote.connection-repair.plist) 供需要长期运行 Python 版本的用户参考。先把模板中的 Python、脚本及日志路径改为自己的**绝对路径**，确认 Python 可正常运行且日志目录已存在，再安装：

```sh
mkdir -p "$HOME/Library/LaunchAgents"
cp examples/local.uuremote.connection-repair.plist "$HOME/Library/LaunchAgents/"
plutil -lint "$HOME/Library/LaunchAgents/local.uuremote.connection-repair.plist"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.uuremote.connection-repair.plist"
```

这会在当前用户登录后启动后台服务，`KeepAlive` 会在服务退出后重启它。停止并取消登录启动：

```sh
launchctl bootout "gui/$(id -u)/local.uuremote.connection-repair"
rm "$HOME/Library/LaunchAgents/local.uuremote.connection-repair.plist"
```

随后在 UU 内恢复原来的代理模式。本仓库不直接修改 UU 内部配置文件。

**如果已使用桌面端“UU 连接助手”并开启了“登录时自动启动适配服务”，请不要同时启用此 Python 启动项**，以免占用同一默认端口（`17891`）。

## 范围与限制

- 本脚本主要针对**杭州电子科技大学校园网**下 UU 远程无法连接的问题，其他网络环境不一定需要或适用。
- 命令行脚本默认只建立到目标 `443` 端口的 TCP 隧道，不支持 UDP 转发、SOCKS5 UDP ASSOCIATE 或 IPv6 上游解析。桌面端默认开启「SOCKS5 UDP / P2P 转发模式」（可随时取消勾选），命令行版可追加 `--enable-p2p` 开启，开启后会额外放行 SOCKS5 `UDP ASSOCIATE` 与面向公网/RFC 1918 私网/CGNAT IPv4 的非 443 端口（仍始终仅监听 `127.0.0.1`，严格拒绝回环、链路本地、保留段及 IPv6，且域名白名单与 TLS 端到端校验不变）。
- 域名请求限定在 `163.com`、`netease.com`、`gameviewer.com`、`126.net`、`127.net` 及其子域。这些后缀范围比 UU 本身更广。
- SOCKS5 也允许客户端直接请求公开 IP 的 `443` 端口；字面私有/回环地址会被拒绝。因此不能将它理解成严格按 UU 应用身份隔离的代理。
- 本机代理不需要认证，本机其他进程也可以访问。不要将监听地址改为 `0.0.0.0` 后直接对外暴露。
- 第三方 TCP DNS 能看到所查询的域名。本仓库不包含实际运行日志、个人设备标识或本机配置备份。
- 若校园网策略、UU 官方端点或 TLS 行为变化，可能需要重新诊断。

## 文件

| 文件 | 用途 |
| --- | --- |
| `core/` | 跨端共享的纯 Go 协议核心（域名白名单、公网/P2P IP 过滤、TCP DNS 解析、首包 TLS 拆包与连通性探测） |
| `desktop/` | Go + Wails 跨平台桌面应用源码（macOS / Windows） |
| `android/` | Android 客户端（Kotlin `VpnService` 分应用隧道 + Go `gVisor netstack` 核心 `android/core/`） |
| `.github/workflows/release.yml` | GitHub Actions 自动测试、macOS / Windows / Android 三端打包与 Release 发布流水线 |
| `uu_connection_proxy.py` | 跨平台（macOS / Windows）Python 命令行本地代理脚本 |
| `docs/diagnosis.md` | 最初在 macOS 上的排查现象、对照实验与结论 |
| `examples/local.uuremote.connection-repair.plist` | macOS Python 版登录自动启动模板（需自行填写路径） |
| `tests/test_proxy.py` | Python 版 TLS 字节保持及本机目标拒绝的离线检查 |

本项目与网易 / UU 官方无关联。
