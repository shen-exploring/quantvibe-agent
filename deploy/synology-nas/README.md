# 群晖 Synology NAS 部署指南 (`quantvibe-trade-gateway` + `quantvibe-agent`)

本目录提供专为 **群晖 Synology DSM 7.x（Container Manager + SSH）** 定制的双容器零托管隔离一键部署方案，默认配置为 **Alpaca 模拟盘（Paper Trading）**，并通过 **SSH 本地端口转发** 安全访问两个内置管理后台。

---

## 1. 架构与密钥隔离边界

| 容器名称 | 宿主机监听端口 | 唯一保存的密钥（0600 加密只写金库） | 严禁保存的密钥 |
| --- | --- | --- | --- |
| **`quantvibe-trade-gateway`** | `127.0.0.1:8788` | **券商 API Key**（如 Alpaca Paper `PK...` / Secret）、告警 Webhook 密钥 | 大模型 API Key、`QUANTVIBE_API_KEY` |
| **`quant-agent`** | `127.0.0.1:8787` | 内部网关鉴权 `TRADE_GATEWAY_TOKEN`、可选大模型 `AGENT_AI_API_KEY`、可选 `QUANTVIBE_API_KEY` | 任何券商 API Key（填入会直接拒绝） |

针对群晖 DSM 的专项适配：
- **官方多架构零 Shell 镜像 (`amd64` + `arm64`)**：无论群晖是 x86 机型（如 DS920+/DS923+/DS423+）还是 ARM64 机型（如 DS223/DS124），直接拉取运行，无需在 NAS 上编译 Rust，总内存占用仅 `< 100 MB`。
- **规避群晖共享文件夹 Windows ACL 权限报错**：加密金库与状态目录均采用 Docker 命名卷（`quant_agent_state`、`quant_gateway_state`），避免群晖 `/volume1` SMB ACL 导致容器内非 root 用户 (`1000:1000`) 执行 `chmod 0600/0700` 报 `Operation not permitted`。
- **兼容群晖 Container Manager 旧版 Compose 语法**：采用标准字符串列表 `env_file`，不依赖新版 Compose v2.24+ 专有语法。
- **原生兼容防 DNS 重绑定保护**：两个 Web UI 默认仅绑定群晖回环地址 `127.0.0.1`，配合 SSH 本地端口转发访问，既不在局域网裸奔暴露交易端口，又原生通过 `Host: 127.0.0.1` 与 `Origin` 安全校验。

---

## 2. 群晖前置准备（仅需一次）

1. 在群晖 **套件中心** 安装 **Container Manager**（旧版 DSM 为 Docker）以及 **Git Server**（提供 `git` 命令；若不想装 Git 也可直接下载仓库压缩包解压）。
2. 在群晖 **控制面板 -> 终端机和 SNMP** 中勾选 **启动 SSH 功能**（记录你的 SSH 端口，默认 `22`）。
3. **重要目录建议**：请将项目放在 **`/volume1/docker/`** 下（**不要**放在个人家目录 `/volume1/homes/<用户名>` 下，因为群晖家目录默认 `0700` 权限会阻止非 root 容器 `UID 1000` 读取挂载的 `agent_config.txtpb`）。

---

## 3. 三步一键启动（SSH 登录群晖）

通过电脑终端 SSH 登录你的群晖：

```bash
ssh <群晖管理员用户名>@<群晖局域网IP>
```

登录后在群晖终端依次执行：

```bash
# 1. 进入群晖标准 docker 目录并拉取仓库
sudo mkdir -p /volume1/docker && cd /volume1/docker
sudo git clone https://github.com/shen-exploring/quantvibe-agent.git
sudo chown -R "$(id -u):$(id -g)" /volume1/docker/quantvibe-agent

# 2. 进入群晖部署目录并启动（自动生成 48 位随机内部鉴权 Token、加密金库主密钥并拉取镜像启动）
cd /volume1/docker/quantvibe-agent/deploy/synology-nas
chmod +x nas-manage.sh
./nas-manage.sh up
```

`./nas-manage.sh up` 会自动完成：
1. 生成 `agent_config.txtpb`（默认 Alpaca 模拟盘 + `$0` 零大模型确定性量化规则 `system-value-core-quant`）。
2. 生成 `0600` 权限的 `.env` 与 `.env.gateway`，自动填入高强度随机 `TRADE_GATEWAY_TOKEN`（双容器自动同步生效，无需手动复制粘贴）与 `QUANT_GATEWAY_VAULT_KEY`。
3. 拉取并启动 `quantvibe-trade-gateway` 和 `quant-agent`，自动检测 `127.0.0.1:8788/healthz` 与 `127.0.0.1:8787/api/health` 均返回健康。

---

## 4. 在电脑浏览器通过 SSH 隧道配置 Alpaca 模拟盘

在 **你自己的电脑**（Mac 终端 / Windows PowerShell / Linux 终端）新开一个窗口运行（若群晖改过 SSH 端口，加上 `-p <端口号>`）：

```bash
ssh -N -L 8787:127.0.0.1:8787 -L 8788:127.0.0.1:8788 <群晖管理员用户名>@<群晖局域网IP>
```

保持该终端不关闭，在电脑浏览器访问：

### 第一步：在交易网关保存 Alpaca Paper API Key（`http://127.0.0.1:8788`）
1. 登录 [Alpaca Dashboard](https://app.alpaca.markets/)，切换到左上角 **Paper Trading** 模拟盘账户（账号以 `PA` 开头），生成一对 Paper API Key（Key ID 以 **`PK`** 开头）。
2. 打开电脑浏览器访问 **`http://127.0.0.1:8788`**。
3. 在 Credentials 区域填入 Alpaca Paper API Key (`PK...`) 与 Secret Key 并点击保存。
   > 金库为严格只写（Write-Only `0600` AES-CBC + HMAC-SHA256 加密），保存后任何接口与页面均永不回显明文或尾号。
4. 可在同页面查看/调整网关层风控偏好（如开仓强制 GTC 止盈止损括号单 `require_bracket_on_entry`、单笔金额上限、每日最大亏损、Bark/Webhook 交易提醒）。

### 第二步：在 Agent 控制台选择策略与可选大模型（`http://127.0.0.1:8787`）
1. 打开电脑浏览器访问 **`http://127.0.0.1:8787`**。
2. 你会看到 `TRADE_GATEWAY_TOKEN` 已显示为 **`configured (env)`**（由脚本自动同步）。
3. **两种运行模式任选**：
   - **模式 A（默认开箱即用，$0 零大模型成本）**：保持 `adapter: deterministic` + 策略 `system-value-core-quant`（或 `system-tactical-core`），无需任何大模型 Key 即可运行。
   - **模式 B（接入你自己的大模型 BYOK LLM）**：在网页中将 Adapter 切换为 `openai_compatible`，策略切换为 `system-long-term-player`（或自定义 Prompt），填写 `openai_base_url`（如 `https://api.openai.com/v1` 或兼容接口）与模型名称，并在 API Keys 标签页只写保存 `AGENT_AI_API_KEY`。
   - `QUANTVIBE_API_KEY` 为**完全可选**（不填时 Agent 零云端调用，直接从 `quantvibe-trade-gateway` 获取 Alpaca 实时买卖盘口报价并独立执行 Dexter `<= 1.0%` 数值核验与下单）。

---

## 5. 全流程验证（模拟盘体检与沙盒试跑）

保存完 Alpaca Paper Key 后，回到群晖 SSH 终端执行：

```bash
cd /volume1/docker/quantvibe-agent/deploy/synology-nas

# 1. 全链路健康体检（检查 [PAPER] 模式、网关二进制 Protobuf 连通性、Alpaca 账户 ACTIVE 状态、PDT 计数与安全自检）
./nas-manage.sh doctor

# 2. 单次沙盒空跑预演（只读演练完整风控与策略周期，绝不向 Alpaca 提交任何订单）
./nas-manage.sh dry-run

# 3. 立即触发一次 Alpaca 模拟盘周期（或在 http://127.0.0.1:8787 界面点击 Run Now）
./nas-manage.sh run-once

# 4. 查看实时运行日志（默认后台每 900 秒自动调度一次）
./nas-manage.sh logs
```

---

## 6. 日常运维、升级与群晖 Hyper Backup 备份

```bash
./nas-manage.sh status      # 查看双容器状态与健康检查
./nas-manage.sh update      # 拉取最新官方镜像并平滑更新重启
./nas-manage.sh backup      # 将两个加密状态卷打包导出到 ./backups/*.tar.gz (0600 权限，供 Hyper Backup 备份)
./nas-manage.sh restart     # 重启双容器
./nas-manage.sh down        # 停止容器（持久化密钥与历史记录命名卷完好保留）
```

> **提示（可在群晖 Container Manager 图形界面查看）**：通过 `./nas-manage.sh up` 启动后，打开群晖 DSM 桌面上的 **Container Manager -> 容器**，即可直观看到 `quant-agent` 和 `quantvibe-trade-gateway` 的 CPU/内存曲线与运行状态，且开机自动自启（`restart: unless-stopped`）。

---

## 7. 后续从模拟盘切换到实盘（Live Real-Money）的 4 重安全锁说明

模拟盘稳定运行并充分验证后，若需切换实盘，系统强制要求**同时满足网关双锁 + Agent 四重安全锁**（缺一不可，否则拒绝启动实盘）：
1. **网关侧 (`.env` / `.env.gateway` + `8788` 金库)**：
   - 设置 `QUANT_GATEWAY_ENVIRONMENT=live`、`QUANT_ALLOW_LIVE_EXECUTION=1`、`QUANT_CONFIRM_LIVE_EXECUTION=true`，确保 `.env.gateway` 中配置并妥善备份了 `QUANT_GATEWAY_VAULT_KEY`，并在 `http://127.0.0.1:8788` 保存 Alpaca 实盘密钥（`AK...` 开头）。
2. **Agent 侧 (`agent_config.txtpb` + 容器启动参数)**：
   - Lock 1: `execution_env: "live"`
   - Lock 2: `alpaca_paper: false`
   - Lock 3: `confirm_live_trading: true`（或环境变量 `QUANTVIBE_CONFIRM_LIVE_TRADING=true`）并配置 Stage B `trade_permission_policy { ... }`（实盘未匹配规则默认强制进入 `HUMAN_REVIEW` 人工审批）
   - Lock 4: `quant-agent` 容器显式传入 `command: ["daemon", "--allow-live"]`，且先通过 `quant-agent doctor --allow-live` 体检确认零告警。
