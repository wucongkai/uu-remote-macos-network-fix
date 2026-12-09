# CLAUDE.md

@AGENTS.md

本项目（UU 连接助手 / UU 远程校园网连接修复）用于解决杭州电子科技大学（HDU）校园网下 UU 远程无法连接的问题，包含 **Go + Wails 跨平台桌面端（`desktop/`，macOS / Windows）** 与 **零依赖 Python 命令行代理脚本（`uu_connection_proxy.py`）**。仓库结构、协议约定、常用命令与测试规范详见 `AGENTS.md`、`README.md`、`docs/diagnosis.md` 与 `.github/workflows/release.yml`。

执行需求立项、提交前自查或创建 PR 时，必须先读取并执行 `.claude/skills/` 下对应 skill（`create-issue`、`self-review`、`create-pr`）；修改 skill 时须同步 `.agents/skills/`。

以下行为准则用于减少常见 LLM 编码失误，在谨慎与速度之间偏向谨慎；极小改动可结合上下文灵活判断。

## 1. 动手前先想清楚（Think Before Coding）

**不要臆测，不要掩盖困惑，主动暴露权衡。**

写代码前先确认：
- 明确说出你的假设；不确定的需求或边界直接提问，不要静默拍板。
- 存在多种合理理解时（例如仅改桌面端还是同步更新 Python 脚本、macOS 与 Windows 平台交互差异、是否调整域名白名单或端口范围），列出选项与取舍供确认。
- 有更简单的方案时直接说明，必要时对过度设计提出异议。
- 遇到网络现象或文档中未证实的根因，坚持 `docs/diagnosis.md` 的实证原则，不将猜测当作已确认结论；发现现有代码与文档矛盾时先停下来澄清。

## 2. 简洁优先（Simplicity First）

**用满足当前需求的最小代码解决问题，不做投机性设计。**

- 不擅自追加需求之外的功能、配置项或“未来可能用得上”的扩展点。
- 保持 `uu_connection_proxy.py` 单文件与零第三方依赖（仅 Python 3 标准库），不随意引入外部包。
- 保持 `desktop/frontend/` 原生 HTML/CSS/JS 零构建结构，未达到维护痛点前不引入 npm、构建工具链或前端框架。
- 不为单一调用方抽多余接口或抽象层；不为不可能出现的场景堆砌掩盖连接失败根因的无意义 fallback 或吞异常代码。
- 能用 50 行清晰写完的逻辑，不要膨胀成 200 行。动手后自问：“资深工程师会觉得这里过度复杂吗？”若是，立即简化。

## 3. 精准修改（Surgical Changes）

**只改必须改的地方，只清理自己制造的残留。**

修改既有代码时：
- 不要顺手“优化”相邻代码、注释、格式或未出问题的模块。
- 遵循当前代码库的风格与命名（见 `AGENTS.md`），即使个人偏好不同。
- 发现无关的死代码或历史债时，向用户指出即可，不要擅自删除或重构。

清理变更产生的孤儿代码：
- 删除**本次改动**导致不再使用的 import、变量、函数或测试辅助代码。
- 除非明确要求，不删除既有死代码。

检验标准：diff 中的每一行改动都应能直接追溯到当前任务目标。

## 4. 目标驱动与验证闭环（Goal-Driven Execution）

**把任务转化为可验证的标准，循环执行直到验证通过。**

- “修代理协议 / 安全过滤 bug” → “先在 `desktop/internal/proxy/proxy_test.go`（涉及 Python 时同步 `tests/test_proxy.py`）补齐离线复现测试，再修复并让测试通过”
- “改 TCP DNS 解析 / TLS ClientHello 分片逻辑” → “验证离线测试覆盖握手字节与 SNI 保真、非公网 IP 拒绝，以及 Go/Python 双端行为一致”
- “改跨平台托盘 / 自启 / Wails 绑定” → “确保 `gofmt`、`go vet ./internal/...` 与 `go test -v ./internal/...` 通过，且不破坏 `darwin` / `windows` / `other` 构建标签隔离”

多步骤任务开始前给出简短计划：
```text
1. [步骤] -> 验证：[具体命令或检查项]
2. [步骤] -> 验证：[具体命令或检查项]
3. [步骤] -> 验证：[具体命令或检查项]
```

## 项目工程红线

改动代码时始终守住以下底线：
- **网络与 TLS 安全边界**：始终仅监听 `127.0.0.1`、仅转发 `443` 端口、严格拒绝非公网 IP 与非白名单域名；严禁终止或解密 TLS、改动握手载荷内容、跳过证书校验，也不修改系统 DNS、系统代理、防火墙或 UU 客户端配置文件。
- **双端行为一致**：代理核心规则（域名白名单、默认 TCP DNS 服务器、TLS 分片策略、拒绝策略）改动时，同步评估并更新 `desktop/internal/proxy/proxy.go` 与 `uu_connection_proxy.py` 及其离线测试。
- **跨平台可编译与纯离线测试**：正确维护 `internal/autostart` 与 `internal/tray` 的 `//go:build` 标签（含 `tray_darwin.m` CGO 与 Windows 托盘/注册表代码）；不要让默认测试（`python3 -m unittest` / `go test ./internal/...`）依赖外网、校园网或桌面 GUI 环境。
- **依赖克制与隐私卫生**：`uu_connection_proxy.py` 保持仅使用 Python 标准库、`desktop/frontend/` 保持零构建静态资源；日志与提交中严禁包含账号、密码、设备标识、运行日志或本机配置备份。
- **文档与发布同步**：变更默认端口、功能行为、版本号或产物名称时，同步更新 `README.md`、`desktop/wails.json` 与 `.github/workflows/release.yml`。

---

**这套准则生效的标志**：diff 中无关改动更少、安全边界清晰可验证、不会因过度设计返工、澄清问题发生在写代码之前而非返工之后、每次提交前都有真实可复现的离线验证结果。
