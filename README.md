# Gemini 网页版 20x 独享并发池（gemini-web-worker）

把 Google AI Ultra 20x 家庭组的**网页版独享额度**变成你的无上限并发外包工人——**不扣 Antigravity 共享池额度**，零第三方依赖（只需 Python 3.11+ 标准库 + Orca），支持多账号自动负载均衡、隔离工作树写码、硬只读跨家族盲审与大批量内容并发。

---

## 核心玩法（30 秒看懂）

1. **为什么能白嫖额外并发**：Google AI Ultra 20x 的**网页版（`gemini.google.com`）额度池与 Antigravity / API 共享池分开计费**，每个 20x 网页账号都有独立的高额配额。
2. **怎么让网页版安全操作本机文件**：利用 Gemini 网页版官方的「自定义应用（Custom MCP）」把网页版安全连回你本机运行的隔离 MCP 桥，让它直接读文件、改代码、跑测试并交卷。
3. **怎么实现多账号无上限并发**：通过 Orca 内置浏览器，按账号开启**单标签顺序发射、发完立刻关标签**，并由全局 `browser_ui.lock` 仅在短发射/救援窗口保护浏览器焦点不互抢；多个 20x 账号并行发射，不设任何人工并发上限，工具按各账号在途任务数自动均衡分流，并靠输出目录的 `SUMMARY.md` + `DONE.json` 回收结果。

---

## v2 重大升级特性

- **全局跨进程浏览器 UI 互斥锁（`browser_ui.lock`）**：多账号/多会话同时派单或后台自愈时，仅在单单建页 → 切任务态 → 选模型 → 传附件 → 发送 → 确认跳链关页的几秒窗口内持锁独占 Orca 浏览器焦点，彻底消除多并发抢下拉菜单焦点的问题，云端仍保持 100% 无上限真并发。
- **4 分支防卡死自愈守护与精确救援（`web-worker rescue`）**：`service_keeper.py` 内置后台轻量巡检（默认每 45 秒扫描空闲 `running` 且无在途命令的任务，可传 `--no-rescue` 关闭），配合 `wait` 与 `web-worker rescue --job-id <id>` 自动处理 4 类现场：
  1. **精确单卡片安全核验弹窗**：严格要求单活跃确认卡片同时匹配敏感审核文案、精确 `job_id`、当前 `attempt` 与 8 工具白名单且仅有唯一允许按钮后才点击允许（校验不通过则返回 `approval_blocked` 停手留日志）；
  2. **撞步数自动续推**：确认当前页面匹配目标 `chat_url` 且停在明确完成末轮时，原会话轻续推收卷；
  3. **云端思考/运行中免打扰**：检测到思考中或仍有在途本地命令时自动跳过；
  4. **平台错误硬报错回收**：仅识别真实平台错误控件才硬报错回收（正文中普通文本提到限流等词不误杀），且行动前复核在途命令与任务状态。
- **原生多模态附件上传（`--attach` / `attachments`）**：支持随单上传本地图片、PDF、视频与文档（自动校验可读性与敏感路径黑名单，按图片与 PDF/文档分组执行 `orca upload` 并逐组+总计校验挂载就绪后复检任务态与模型），让 `web-neon` / `web-carbon` 原生直接看原图、读 PDF。
- **流式回收 `wait --any` 与清理后终态保留**：`wait --any` 支持任意一单先完即返实现流水线即时补位；已完结任务即使外部临时输出目录事后被清理，`status` 仍保留终态 `done` 并标记 `output_cleaned: true`（而现存损坏或代次失配的 `DONE.json` 严格标 `failed` + `done_valid: false`）。
- **隔离桥性能与安全全面加固（0 第三方依赖、保留 8 工具）**：`grep_files` 优先本机 `rg`（`ripgrep`）、`read_files` 逐文件切片（`items` + 行号 + 符号大纲）、`edit_file` 原子多处编辑与 CRLF/模糊行号纠偏、`run_command` 支持 `background=true` + `cmd_id` / `wait_sec` 异步长轮询突破 120s 断连、**流式先脱敏后截断**防边界泄密、CLIXML/长日志压缩、纯 `sleep` 拦截与 `WinError 206` 预检。
- **单会话原生并行子代理**：大型只读审计/多文件分析可在任务书中开启单会话并行子代理分头调桥读切片（硬护栏：写码严禁多子代理同时改同一文件，且仅主代理调用 `submit_done`）。

---

## 最省事用法：直接把本仓库链接发给你的 Orca AI

不需要手动一行行折腾配置——直接把下面这段话发给你的 Orca AI（建议克隆到平时放工具的固定目录，例如 `~/tools/gemini-web-worker` 或 `D:\tools\gemini-web-worker`）：

```text
请帮我把公开仓库 https://github.com/qq101251/gemini-web-worker 克隆到本机固定目录（执行 `git clone https://github.com/qq101251/gemini-web-worker.git`），阅读仓库里的 README.md 并完成整套 Gemini 网页版并发派单工具和技能的安装：
1. 先检查我本机的 Python 3.11+ 和 `orca --version` 是否就绪；
2. 按当前系统运行对应的安装脚本（Windows 用 install.ps1 -InstallSkill，macOS/Linux 用 ./install.sh --install-skill），安装 `web-worker` 命令、生成高熵随机配置并安装 `gemini-web-worker` 技能；
3. 问我想走「路线 A（5 分钟 Desktop Commander 极简尝鲜）」还是「路线 B（完整零上限自建隔离桥：B1 Cloudflare Tunnel 或 B2 自有 Linux 服务器 Caddy）」，除必须由我点鼠标登录 Google / 点「始终允许」的步骤外，其余配置全部由你自动完成；
4. 全部就绪后帮我跑 `web-worker doctor --json` 验收并告诉我结果。
```

> **如果你用 Magpie 管理技能**：也可以直接在 Magpie 中从本 GitHub 仓库的 `skill/gemini-web-worker` 目录导入技能并一键同步到全部客户端。

---

## 开始前的 3 个小确认

- **环境**：已安装 **Orca**（终端运行 `orca --version` 正常）与 **Python 3.11+**（运行 `python --version` 或 `python3 --version` 确认，无需 `pip install` 任何第三方包）。
- **登录与账号索引**：在 Orca 内置浏览器里登录你的 1 个或多个 Google AI Ultra 20x 账号，依次打开 `https://gemini.google.com/u/0/app`、`.../u/1/app`、`.../u/2/app`，记下哪些 `/u/<数字>/` 是你的 20x 账号，等会儿填进配置文件的 `"accounts"` 数组里。
- **网页语言建议设为「简体中文」**：自动化派单脚本会优先识别 Gemini 网页上的「任务」「打开模式选择器」「为 Gemini 输入提示」「发送」「发起新对话」等中文控件（内置核心按钮中英文兜底与延迟渲染轮询），建议将所用 Google 账号的 Gemini 网页版界面语言设为**简体中文**。

---

## 两条部署路线（二选一，步骤零省略）

| 对比维度 | 路线 A · 5 分钟极简尝鲜版 | 路线 B1 · 自建隔离桥 + Cloudflare Tunnel（推荐） | 路线 B2 · 自建隔离桥 + 自有 Linux 服务器 |
| --- | --- | --- | --- |
| 是否需要服务器 | 不需要 | 不需要（仅需一个托管在 Cloudflare 免费版的域名） | 需要一台公网 Linux 服务器 + 域名 |
| 费用与月调用上限 | 免费版约 **1 万次工具调用/月** | **永久 $0、无调用次数上限** | **永久 $0、无调用次数上限** |
| 额度消耗 | 通用工具较重 | 仅 8 个精简工具，**实测省约 33% 网页额度** | 仅 8 个精简工具，**实测省约 33% 网页额度** |
| 代码级硬只读锁与代次围栏 | **无**（仅靠提示词软约束） | **有**（只读模式锁死写操作与 shell、强校验 `attempt`） | **有**（同左） |
| 适用场景 | 快速尝鲜、低敏感纯内容/小脚本 | 日常主力、高并发写码与硬只读盲审 | 已有公网 Linux VPS 的用户 |

---

### 路线 A · 5 分钟极简尝鲜版（零服务器）

> **安全边界提示**：Desktop Commander Remote 免费额度约 **1 万次/月**，且**没有代码级硬只读锁**、也不强制校验 `DONE.json` 的 `attempt` 代次。**严禁**将路线 A 用于含密码/密钥/敏感数据的目录，也不要拿它跑要求强只读隔离的审查任务。

1. **安装并启动 Desktop Commander Remote**：按 Desktop Commander Remote 官方指引在本机启动远程 MCP 服务，拿到它的公网 MCP 链接。
2. **在每个 Gemini 20x 账号里绑定一次**：
   - 在 Orca 内置浏览器打开你的 Gemini 20x 账号 → 进入「设置 / 应用 / 自定义应用」；
   - 添加 Desktop Commander Remote（应用名默认保持 `Desktop Commander Remote Mcp`，若改名请同步改配置里的 `dc_app_name`）；
   - 在对话里试调一次工具，弹窗出现时把权限点成「**始终允许**」。
3. **一键装命令与技能**（以 Windows PowerShell 为例，macOS/Linux 用 `./install.sh --install-skill --backend dc`）：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1 -InstallSkill -Backend dc
   ```
4. **修改配置文件**：打开 `~/.orca/gemini-web-worker/config.json`（也可对照 `examples/config.example.dc.json`），把 `"accounts"` 改成你在 Orca 浏览器里登录的真实 `/u/<数字>/` 索引（例如 `[0, 1]`），确认 `"default_backend": "dc"`。
5. **验收**：运行：
   ```bash
   web-worker doctor --json
   ```
   路线 A 只要看到 `checks.orca.ok` 为 `true` 且 `checks.dc_remote.running` 为 `true` 即可立刻发单（未部署自建桥时 `local_healthz` 与 `public_url` 显示 `FAIL` 属于正常现象）。

---

### 路线 B · 完整零上限自建隔离桥版（永久 $0、省 ~33% 额度、代码级硬只读隔离）

#### 第 1 步：一键安装命令并自动生成高熵随机配置

- **Windows（PowerShell）**：
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -InstallSkill
  ```
- **macOS / Linux**：
  ```bash
  chmod +x ./install.sh
  ./install.sh --install-skill
  ```

安装脚本会自动在 `~/.orca/gemini-web-worker/config.json` 生成一个 32 字节（64 位十六进制）加密随机 `secret_path`（形如 `/mcp/8f3a...`），并收紧当前用户最小文件权限（已有配置绝不覆盖）。

打开 `~/.orca/gemini-web-worker/config.json` 记下你的 `secret_path`（**保密，切勿提交到任何 Git 仓库**），并把 `"accounts"` 改成你真实的 `/u/<数字>/` 索引（如 `[1, 2]`）。

#### 第 2 步：暴露公网 HTTPS 入口（方式 B1 / B2 二选一）

##### 方式 B1（推荐，零服务器）：Cloudflare Tunnel（`cloudflared`）

1. 准备一个托管在 Cloudflare 免费版的域名（示例用 `mcp.example.com`），本机安装 [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) 并登录：
   ```bash
   cloudflared tunnel login
   ```
2. 创建隧道并绑定域名 DNS：
   ```bash
   cloudflared tunnel create gemini-bridge
   cloudflared tunnel route dns gemini-bridge mcp.example.com
   ```
3. 复制 `examples/cloudflared-config.example.yml` 为 `~/.cloudflared/config.yml`，把 `<YOUR_TUNNEL_ID>`、凭据路径与 `mcp.example.com` 换成你的实际值：
   ```yaml
   tunnel: <YOUR_TUNNEL_ID>
   credentials-file: /path/to/.cloudflared/<YOUR_TUNNEL_ID>.json

   ingress:
     - hostname: mcp.example.com
       path: ^/\.well-known/.*
       service: http_status:404
     - hostname: mcp.example.com
       path: ^/mcp/.*
       service: http://127.0.0.1:18791
     - service: http_status:404
   ```
   > **必看防坑**：第一条 `^/\.well-known/.* -> http_status:404` 不可省略！否则 Gemini 网页版添加自定义 MCP 时会卡在 OAuth 自动探测上；同时只放行 `/mcp/*`，连 `/healthz` 都不暴露到公网。
4. 启动本机隔离桥（走 Cloudflare Tunnel 时加 `--no-tunnel`，无需 SSH 隧道）与 `cloudflared`：
   ```bash
   # 终端 1：启动本机隔离桥守护进程
   python -B tools/service_keeper.py --no-tunnel

   # 终端 2：启动 Cloudflare Tunnel（可按官方指引注册为系统服务开机自启）
   cloudflared tunnel run gemini-bridge
   ```
5. 把 `~/.orca/gemini-web-worker/config.json` 里的 `public_url` 改成 `https://mcp.example.com` + 你的 `secret_path`（例如 `https://mcp.example.com/mcp/<你的随机密钥>`）。

##### 方式 B2（已有公网 Linux 服务器 + 域名）：Caddy + `ssh -R`

1. **配置免密 SSH**：确保本机 `~/.ssh/config` 中配好免密登录别名（示例名 `your-ssh-host`），并在本机执行 `ssh -o BatchMode=yes your-ssh-host true` 验证无需输密码。
2. **服务器配置 Caddy**：参考 `examples/Caddyfile.example` 写入公网服务器的 `/etc/caddy/Caddyfile` 并重载 Caddy：
   ```caddyfile
   mcp.example.com {
       handle /.well-known/* {
           respond 404
       }
       handle /mcp/* {
           reverse_proxy 127.0.0.1:18791 {
               flush_interval -1
           }
       }
       handle {
           respond 404
       }
   }
   ```
   > 若你的 Caddy 跑在 Docker bridge 网络内无法直接访问宿主机 `127.0.0.1:18791`，可在宿主机启动一条 `socat` 桥接：
   > `socat TCP-LISTEN:18792,bind=172.17.0.1,reuseaddr,fork TCP:127.0.0.1:18791`
   > 并将 Caddy 的 `reverse_proxy` 目标指向 `172.17.0.1:18792`（或改用宿主机 Caddy / `network_mode: host`）。
3. **更新本机配置**：在 `~/.orca/gemini-web-worker/config.json` 中填入：
   - `"remote_ssh_host": "your-ssh-host"`
   - `"public_url": "https://mcp.example.com/mcp/<你的随机密钥>"`
4. **启动守护进程**（自动同时拉起本机桥和 `ssh -R 127.0.0.1:18791:127.0.0.1:18791 your-ssh-host`，断线自动指数退避重连）：
   ```bash
   python -B tools/service_keeper.py
   ```

#### 第 3 步：在每个 Gemini 20x 网页版账号绑定自定义应用（仅做 1 次）

1. 在 Orca 内置浏览器里依次切换到你配置的每个 Gemini 20x 账号（`/u/0/`、`/u/1/`…）；
2. 打开「设置 / 应用 / 自定义应用」→ 添加自定义 MCP 应用：
   - **名称**：`Orca Local Worktree Bridge`（如改名请同步改配置里的 `bridge_app_name`）；
   - **URL**：填入你的 `public_url`（`https://<你的域名>/mcp/<你的随机密钥>`）；
   - **认证方式**：选「无认证」（高熵随机路径即密钥）。
3. 展开工具列表或发起一次测试，把**全部 8 个工具**（`claim_job`、`list_files`、`read_files`、`grep_files`、`write_file`、`edit_file`、`run_command`、`submit_done`）以及**应用总开关**全部点一次「**始终允许**」。
4. 回到本机终端运行验收命令：
   ```bash
   web-worker doctor --json
   ```
   看到顶层 `"ok": true`（`config`、`local_healthz`、`public_url` 的 `POST ping`、`orca` 全部 `true`），即部署完成！

---

## 一键装机、开机常驻与多账号扩容

### 安装脚本常用参数

- **Windows（`install.ps1`）**：
  - 装命令 + 首次初始化配置 + 装 AI 技能：
    ```powershell
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -InstallSkill
    ```
  - 额外注册 Windows 登录自启计划任务（路线 B1 Cloudflare Tunnel 加 `-NoTunnel`；路线 B2 SSH 隧道不加 `-NoTunnel`）：
    ```powershell
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -InstallSkill -RegisterStartup -NoTunnel
    ```
  - 安全说明：默认绝不修改系统防火墙、代理/VPN 或已有服务；已有 `config.json` 绝不覆盖；已有自定义 `SKILL.md` 除非显式传 `-ForceSkill` 否则保留。
- **macOS / Linux（`install.sh`）**：
  - 装命令 + 首次初始化配置 + 装 AI 技能：
    ```bash
    ./install.sh --install-skill
    ```
  - **开机常驻建议**（`service_keeper.py` 默认自带每 45 秒后台防卡死自愈巡检，如需关闭可加 `--no-rescue`）：
    - **macOS**：可在 `~/Library/LaunchAgents/` 建一个 plist，把 `ProgramArguments` 设为 `["/usr/bin/env", "python3", "-B", "<仓库克隆目录>/tools/service_keeper.py", "--no-tunnel"]`（路线 B2 去掉 `--no-tunnel`），`KeepAlive` 设为 `true`，用 `launchctl load` 启动；
    - **Linux**：可在 `~/.config/systemd/user/gemini-web-worker.service` 建用户级 unit，执行 `python3 -B <仓库克隆目录>/tools/service_keeper.py`（路线 B1 加 `--no-tunnel`），配合 `systemctl --user enable --now gemini-web-worker`。
- **如果你用 Magpie 管技能**：可直接从本仓库 `skill/gemini-web-worker` 导入 Magpie 技能库并同步到全部客户端；如果你已有自己的模型路由表，可把 `skill/routing-snippet.md`（含“网页版主力档（D 档）”通用路由示例）直接粘进去。

### 多账号无上限扩容

只需在 `~/.orca/gemini-web-worker/config.json` 中追加账号索引即可，例如 4 个 20x 账号：

```json
"accounts": [0, 1, 2, 3]
```

也可以写成带备注和开关的对象格式：

```json
"accounts": [
  { "index": 0, "label": "家庭组主号", "enabled": true },
  { "index": 1, "label": "家庭组二号", "enabled": true },
  { "index": 2, "label": "备用号", "enabled": false }
]
```

工具**不设任何人工并发上限**，每次派单根据磁盘上各账号当前的活跃任务数自动均衡分流（如同时派 12 单给 3 个账号，自动 4+4+4 并行发射）。

---

## 日常常用命令速查

### 1. 派前体检

```bash
web-worker doctor --json
```

### 2. 单任务派单（`web-worker run`）

```bash
# 代码任务（指定独立隔离工作树 + 独立输出目录，推荐 UTF-8 任务文件）
web-worker run --mode coding --model neon \
  --worktree /path/to/worktrees/feature-a \
  --output-dir /path/to/outputs/job-01 \
  --task-file /path/to/task.md --async

# 硬只读跨家族审查（output-dir 必须严格落在 worktree 之外！）
web-worker run --mode review --readonly --model carbon \
  --worktree /path/to/worktrees/pr-123 \
  --output-dir /path/to/outputs/review-123 \
  --task "审查当前工作树 git diff，检查边界条件与并发安全" --async

# 纯内容生成（可不传 --worktree，工具自动建隔离工作目录）
web-worker run --mode content --model neon \
  --output-dir /path/to/outputs/article-01 \
  --task "撰写一份产品发布说明" --async

# 原生多模态看图 / 审 PDF（--attach 可重复传多个本地文件）
web-worker run --mode review --readonly --model carbon \
  --worktree /path/to/worktrees/ui-check \
  --output-dir /path/to/outputs/ui-review-01 \
  --attach /path/to/screenshot.png --attach /path/to/spec.pdf \
  --task "对照附件截图与规格 PDF 核对实现差异" --async
```

### 3. 并发批量派单（`web-worker batch`）

```bash
web-worker batch --jobs-file examples/batch-jobs.example.json --async
```

> **重要区别（别传错参数）**：`batch` 命令行只收批级参数（`--jobs-file`、`--model`、`--backend`、`--async`、`--timeout`、`--json` 等），**不接受** `--mode` / `--worktree` / `--readonly` / `--output-dir`。这些单任务字段（以及可选的 `"attachments": [...]`）必须逐项写在清单 JSON 的每条任务对象内（见 `examples/batch-jobs.example.json`）。

### 4. 等待回收（`wait`）、精确自愈（`rescue`）与只读查看（`status`）

```bash
# 追踪所有在途任务直至全部交卷；默认 bridge 后端自带 35 秒零调用重试与内置自愈
web-worker wait --all-active

# 流式回收：任意一单先完立即返回，便于流水线即时补位下一批
web-worker wait --all-active --any

# 精准排查单个卡在确认弹窗或撞步数停在完成态的任务
web-worker rescue --job-id <job_id> --json

# 只读查看当前任务状态与调用遥测（不触发任何自动重试或救援）
web-worker status --active-only --json
```

更多子命令细节直接跑 `web-worker --help`、`web-worker run --help`、`web-worker batch --help`、`web-worker wait --help`、`web-worker rescue --help` 查看。

---

## 四条硬安全红线

1. **写码必须工作树隔离**：改代码一律派到独立的 git worktree（如 `orca worktree` 新建子工作树），严禁指向主分支、主仓库根目录或他人正在改的目录；每单必须独占一个 `output_dir`。
2. **只读审查硬锁 + 外部交卷**：审查任务务必开 `--mode review --readonly` 且 `output_dir` 落在 `worktree` 之外；`bridge` 模式下后端会从代码层锁死写文件和 shell 命令（仅放行无 shell 的只读 `git` 查询）。要求硬只读的审查单严禁回退 `--backend dc`。
3. **敏感与本机交互禁区**：严禁投喂密码、Token、SSH/密码库凭据、正式数据库直连操作、未脱敏隐私，以及需要本机交互终端、GUI 或真机视觉验收的任务。
4. **跨家族审查避嫌**：`web-neon` / `web-carbon` 同属 Google 家族，**不要拿它们去审 Google 家族模型的产出**，专审 GPT / Claude / DeepSeek 等非 Google 家族产出效果最好。

---

## 常见问题速查

- **发单卡在找按钮 / 报错 `missing 任务 button`**：检查 Orca 内置浏览器里该账号是否已登录、且 Gemini 网页版界面语言是否为**简体中文**。
- **添加自定义 MCP 时一直转圈或报 OAuth 错误**：检查 Cloudflare Tunnel 或 Caddy 是否已配置 `/.well-known/*` 返回 `404`。
- **任务状态显示 `uncertain`**：说明点击发送后页面未确认跳转到 `/app/<对话ID>`，先去浏览器历史记录和 `web-worker status` 核对是否已经发出，**不要盲目重发**以免重复执行。
- **任务卡在敏感操作确认弹窗或撞步数停在「完成」**：使用 `web-worker rescue --job-id <job_id> --json` 精确救援；若返回 `approval_blocked`，说明当前卡片校验未同时满足敏感审核文案、精确 `job_id`、当前 `attempt` 与 8 工具白名单，工具会安全停手以便人工核查。
- **桥服务异常排查**：先跑 `web-worker doctor --json`，再看配置里 `state_dir` 下的 `keeper-status.json` 与 `active-cmds.json`，能一眼定位是本机桥、反向隧道还是公网入口问题。

---

## 仓库目录结构与离线单元测试

```text
gemini-web-worker/
├── README.md                              # 总指南与部署手册
├── LICENSE                                # MIT License
├── .gitignore                             # 防止误提交配置/密钥/运行态
├── install.ps1                            # Windows 幂等一键安装脚本
├── install.sh                             # macOS / Linux 幂等一键安装脚本
├── tools/
│   ├── bridge_server.py                   # 本地多线程 StreamableHTTP MCP 隔离桥
│   ├── web_worker.py                      # 多账号并发派单 CLI（run/batch/wait/rescue/status/doctor）
│   ├── service_keeper.py                  # 本地桥、SSH 反向隧道与后台自愈巡检守护进程
│   └── README.md                          # 工具组件与配置说明
├── skill/
│   ├── gemini-web-worker/SKILL.md         # 通用 Orca / Magpie AI 技能
│   └── routing-snippet.md                 # 可选模型路由表片段（含 D 档网页版主力示例）
├── examples/
│   ├── config.example.bridge.json         # 自建隔离桥配置模板
│   ├── config.example.dc.json             # Desktop Commander 极简配置模板
│   ├── batch-jobs.example.json            # 并发批派清单 JSON 示范
│   ├── cloudflared-config.example.yml     # Cloudflare Tunnel ingress 示例
│   └── Caddyfile.example                  # Linux 服务器 Caddyfile 示例
└── tests/
    └── test_gemini_web_worker.py          # 零外网依赖离线单元测试（58 条用例）
```

在仓库根目录可直接运行全套离线单元测试（无需浏览器、无需公网、零第三方依赖）：

```bash
python -B -m unittest discover -s tests -v
```
