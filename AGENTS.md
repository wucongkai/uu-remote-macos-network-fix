# UU 远程连接修复（UU 连接助手）Repository Guidelines

## 核心参考文档

开始改动前，优先以仓库内文档与配置为事实来源，不要凭猜测推断约定：

- 项目说明、使用方式、验证方法与安全范围：`README.md`
- 故障排查现象、对照实验与实证结论：`docs/diagnosis.md`
- 跨平台测试、打包与发布流水线：`.github/workflows/release.yml`
- 桌面端元信息与构建配置：`desktop/wails.json`、`desktop/go.mod`
- macOS Python 版登录自启模板：`examples/local.uuremote.connection-repair.plist`
- 行为准则：`CLAUDE.md`

## 协作流程（Skills）

流程型规范以 skill 形式维护在 `.claude/skills/`；`.agents/skills/` 是它的同步拷贝，供其他 agent 工具发现（不使用 symlink 以兼容跨平台检出）。修改任意 skill 后必须同步两处保持一致。执行以下动作前，必须先读取并遵循对应 `SKILL.md`——即使当前工具没有原生 skill 支持：

- 创建 Issue → `.claude/skills/create-issue/SKILL.md`
- 提交 PR → `.claude/skills/create-pr/SKILL.md`
- 提交前自查 → `.claude/skills/self-review/SKILL.md`

## 常用命令

- 运行 Python 离线测试：`python3 -m unittest discover -s tests -v`（Windows 下将 `python3` 替换为 `python`）
- 启动 Python 本地代理脚本：`python3 uu_connection_proxy.py`（可选 `--port 17891 --log /absolute/path/connection.log`）
- 运行 Go 核心包测试（与 CI 一致，纯离线）：`cd desktop && go test -v ./internal/...`
- Go 格式化与静态检查：`cd desktop && gofmt -w . && go vet ./internal/...`（具备本地 macOS/Windows GUI 依赖时可运行 `cd desktop && go vet ./...`）
- 本地开发运行桌面端（需安装 Wails CLI v2）：`cd desktop && wails dev`
- 构建 macOS Universal 桌面端：`cd desktop && wails build -clean -platform darwin/universal`
- 构建 Windows amd64 桌面端：`cd desktop && wails build -clean -platform windows/amd64`
- 运行期连通性验证（代理启动后执行）：
  ```sh
  curl --proxy socks5h://127.0.0.1:17891 --noproxy '' \
    --head --connect-timeout 6 --max-time 10 \
    --silent --show-error --output /dev/null \
    --write-out 'HTTP=%{http_code} TLS_verify=%{ssl_verify_result}\n' \
    https://api.nrd.nie.163.com/
  ```

## 架构概览

本项目用于解决杭州电子科技大学（HDU）校园网下 UU 远程无法连接服务器的问题（macOS 与 Windows 均适用），同时维护 **Go + Wails 桌面端应用（UU 连接助手，`desktop/`）** 与 **跨平台 Python 命令行脚本（`uu_connection_proxy.py`）**。

- **核心适配机制（Go 桌面端与 Python 脚本共享相同行为约定）**：
  - 仅监听本机回环地址 `127.0.0.1`（默认端口 `17891`，合法范围 `1024-65535`），同时支持 SOCKS5 CONNECT 与 HTTP CONNECT。
  - 仅转发目标 `443` 端口的 TCP 隧道，不支持 UDP 转发、SOCKS5 UDP ASSOCIATE 或 IPv6 上游解析。
  - 域名白名单限定为 `163.com`、`netease.com`、`gameviewer.com`、`126.net`、`127.net` 及其子域；字面 IP 与 DNS 解析结果均严格校验为公开可路由 IPv4 地址（拒绝回环、私网、CGNAT、保留段等）。
  - 使用 TCP DNS（默认 `223.5.5.5:53`，回退 `119.29.29.29:53`）解析并按 TTL 缓存公网 IPv4，绕开校园网失效的 UDP DNS 路径。
  - 仅对连接的首条 TLS 握手记录（record type `0x16`）调整分段：拆成 `1` 字节与剩余字节两条记录，间隔约 `20 ms` 发送；握手消息与 SNI 字节完全不变，不终止/不解密 TLS，不安装证书，不关闭证书校验。
- **Go + Wails 桌面端（`desktop/`，Go 1.26、Wails v2.17）**：
  - `desktop/main.go`：Wails 入口，通过 `//go:embed all:frontend` 嵌入静态界面，配置关闭窗口隐藏后台（`HideWindowOnClose: true`）及单实例锁（`io.github.wucongkai.uuhduproxy`）。
  - `desktop/app.go`：向前端绑定的应用控制器（`StartProxy`、`StopProxy`、`SavePort`、`SetAutoStartCore`、`SetLoginStart`、`TestConnectivity`、`GetLogs`、`ClearLogs`、`OpenLogDir`、`OpenUURemote`、`ShowWindow`、`ToggleProxy`、`QuitApp`），负责向前端推送 `state:changed` 与 `log:entry` 事件并同步托盘状态。
  - `desktop/internal/proxy/`：核心本地代理服务器（SOCKS5/HTTP CONNECT、TCP DNS 解析缓存、TLS ClientHello 拆分、`TestConnectivity` 连通性探测）及离线单元测试。
  - `desktop/internal/config/`：用户级 JSON 配置持久化（`os.UserConfigDir()/UUHDUProxy/config.json`，含 `port`、`autoStartCore`）。
  - `desktop/internal/logger/`：内存环形日志缓冲（上限 300 条）+ 轮转日志文件（`uu-hdu-proxy.log`，单文件上限 512 KiB）+ 实时订阅回调。
  - `desktop/internal/autostart/`：跨平台登录自启（`autostart_darwin.go` 管理 `~/Library/LaunchAgents/io.github.wucongkai.uuhduproxy.plist`；`autostart_windows.go` 管理 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`；`autostart_other.go` 为非目标平台占位）。
  - `desktop/internal/tray/`：跨平台系统托盘/菜单栏（`tray_darwin.go` + `tray_darwin.m` 基于 CGO + Cocoa 与模板图标 `tray_darwin_template.png`；`tray_windows.go` 基于 `github.com/energye/systray` 与 `tray_windows.ico`；`tray_other.go` 为非目标平台占位）。
  - `desktop/frontend/`：零构建步骤的轻量原生前端（`index.html`、`styles.css`、`app.js`，`wails.json` 中 `frontend:build` 为空），通过 `window.go.main.App` 与 `window.runtime` 调用后端和接收事件，无需 Node/npm 构建链。
- **Python 命令行版与辅助文件**：
  - `uu_connection_proxy.py`：仅依赖 Python 3 标准库的单文件代理脚本，支持 `--port` 与 `--log`（512 KiB 轮转，保留 2 份历史）。
  - `tests/test_proxy.py`：Python 版离线单测。
  - `examples/local.uuremote.connection-repair.plist`：macOS Python 版 `launchd` 登录自启模板。
- **CI/CD（`.github/workflows/release.yml`）**：
  - `push` 到 `main`、PR 或手动触发时，在 `ubuntu-latest` 运行 Python 与 Go `internal/...` 测试，再分别在 `macos-latest` 和 `windows-latest` 构建 macOS Universal（`.dmg`/`.zip`）与 Windows amd64（`.exe`/`.zip`）产物。
  - 推送 `v*` 标签时自动生成 `SHA256SUMS.txt` 并发布 GitHub Release。

## 代码库专属规范

- 遵循 `CLAUDE.md` 的编码行为准则与实证排查风格。
- **安全与网络边界（最高优先级）**：
  - 严禁将代理监听地址改为非回环地址（必须固定 `127.0.0.1`，绝不暴露 `0.0.0.0`）。
  - 严禁放宽目标端口限制（仅 `443`）或削弱非公网 IP 过滤（防止通过本地代理访问本机或内网服务）。
  - 严禁终止/解密 TLS、篡改 ClientHello 载荷内容、跳过证书校验（禁止 `InsecureSkipVerify`），也不修改系统 DNS、系统代理、防火墙或 UU 客户端内部配置。
  - 日志只记录目标域名/IP、协议、端口和连接状态，绝不记录账号密码、Token、个人设备标识或报文正文；严禁把运行日志、本机配置备份、安装包产物提交入库。
- **双端协议行为一致性**：
  - 变更域名白名单（`AllowedSuffixes` / `ALLOWED_SUFFIXES`）、默认 TCP DNS 服务器、TLS 分片策略或目标拒绝规则时，需评估并同步 `desktop/internal/proxy/proxy.go` 与 `uu_connection_proxy.py`，并在两端补齐对应测试。
- **跨平台隔离与轻量依赖**：
  - 涉及平台特性的代码（`desktop/internal/autostart/`、`desktop/internal/tray/`、`desktop/app.go` 中的 `GOOS` 分支）必须保持 `darwin`、`windows` 和 `!darwin && !windows` 三端均可正常编译，避免破坏 Linux CI 下的 `go test ./internal/...`。
  - `uu_connection_proxy.py` 保持仅使用 Python 3 标准库（零 `pip install` 依赖）；`desktop/frontend/` 保持原生 HTML/CSS/JS 结构，未出现维护痛点前不引入 npm、打包器或重型前端框架。
- **配置、版本与文档同步**：
  - 变更默认端口、白名单域名、支持平台、桌面端交互功能、版本号或产物名称时，同步更新 `README.md`、`desktop/wails.json` 与 `.github/workflows/release.yml`。
  - 更新 `docs/diagnosis.md` 时坚持“实证优先”：只记录观察到的现象与对照实验结论，不把未证实的猜测写成已确认根因。

## 测试规范

- 所有默认自动化测试必须是**纯离线**的，不依赖校园网、真实 UU 服务器或外网 DNS，确保本地与 GitHub Actions `ubuntu-latest` 均可稳定快速通过。
- Python 测试位于 `tests/test_proxy.py`，使用 `socket.socketpair`、`ssl.MemoryBIO` 与 `unittest.mock.patch` 覆盖 ClientHello 拆包字节保真、SNI 保留以及本机/无关域名拒绝。
- Go 测试位于 `desktop/internal/proxy/proxy_test.go`，通过替换 `dialFunc`、`resolveFn`、`splitDelay = 0` 及使用 `net.Pipe` / 本地 mock listener 覆盖 TLS 拆分保真、SOCKS5/HTTP CONNECT 拒绝策略、完整隧道转发、公网 IP 过滤与 TCP DNS 报文解析。
- 新增或修改代理协议、解析或安全边界逻辑时，至少覆盖：TLS 握手载荷与 SNI 保真、非法目标（回环/私网/非 443/非白名单域名）拒绝且不发起上游连接、正常转发链路以及异常输入边界。
- 提交前按改动范围跑齐验证：
  - Python 变动：`python3 -m unittest discover -s tests -v`
  - Go 变动：`cd desktop && test -z "$(gofmt -l .)" && go vet ./internal/... && go test -v ./internal/...`（改动 `desktop/main.go` 或 `desktop/app.go` 且在 macOS/Windows 本机时补充 `cd desktop && go vet ./...`）
  - 桌面端 UI / 打包 / 发布流程变动：检查 `desktop/wails.json` 与 `.github/workflows/release.yml` 一致性，本地具备 Wails 环境时可额外执行对应平台 `wails build` 验证。
