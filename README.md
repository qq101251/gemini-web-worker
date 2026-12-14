# Gemini 网页版 20x 独享并发池（gemini-web-worker）

把 Google AI Ultra 20x 家庭组的**网页版独享额度**变成你的无上限并发外包工人——**不扣 Antigravity 共享池额度**，零第三方依赖（只需 Python 3.11+ 标准库 + Orca），支持多账号自动负载均衡、隔离工作树写码、硬只读跨家族盲审与大批量内容并发。

---

## 核心玩法（30 秒看懂）

1. **为什么能白嫖额外并发**：Google AI Ultra 20x 的**网页版（`gemini.google.com`）额度池与 Antigravity / API 共享池分开计费**，每个 20x 网页账号都有独立的高额配额。
2. **怎么让网页版安全操作本机文件**：利用 Gemini 网页版官方的「自定义应用（Custom MCP）」把网页版安全连回你本机运行的隔离 MCP 桥，让它直接读文件、改代码、跑测试并交卷。
3. **怎么实现多账号无上限并发**：默认支持 **Orca 内置浏览器**（按账号短发射、由全局 `browser_ui.lock` 保护短发射/救援窗口）；更推荐切到 **独立后台 Chrome CDP 模式**（`--driver cdp` 或配置 `"browser_driver": "cdp"`），纯 Python 标准库 CDP 驱动按账号独立运行后台 Chrome 实例，每号持独立 `account_<N>.lock` **彻底零全局锁排队、告别 `/u/N` 账号漂移**，多个 20x 账号真正物理并行发射与自愈，不设任何人工并发上限，工具按各账号在途任务数自动均衡分流，并靠输出目录的 `SUMMARY.md` + `DONE.json` 回收结果。

---

## v2 重大升级特性

- **按账号独立后台 Chrome 纯标准库 CDP 驱动（零全局锁多号真并行）**：新增零第三方依赖的 `cdp_driver.py`（纯标准库 RFC 6455 WebSocket + CDP 客户端，自动绕过系统代理直连本机 `127.0.0.1:(19220 + N)`）。默认保留 `browser_driver = "orca"` 平滑回退；切换 `cdp` 后按账号隔离 `--user-data-dir=<state_dir>/chrome-profiles/acct-<N>` 并直达 `https://gemini.google.com/app?pli=1`，按账号持独立 `account_<N>.lock` 彻底消除跨号锁排队（保持 `UI/AccountLock -> job_<id>.lock` 锁序不变）；Windows 下以 Mode B 无抢焦点后台运行（`SW_SHOWNOACTIVATE` + 微作用域前台保护 + `SetWindowPos(HWND_BOTTOM, SWP_NOACTIVATE)`，无 `--enable-automation`、绝不触碰日常 Chrome `User Data`），支持 `--driver orca|cdp` 全局或 `batch` 逐项覆盖，以及 `cdp_endpoints` 接管外部 Chrome / Edge / AdsPower（只接管不擅杀）。
- **交互式登录向导与 CDP 体检（`web-worker login` / `doctor`）**：新增 `web-worker login --account <N> [--register]` 打开独立账号可见窗口完成 Google 登录与 Custom MCP 绑定（带所有者 Token 的 `login_acct_<N>.marker` 通知 `service_keeper` 与派单礼让，需正面 Google 账号标识且无登录冲突才判就绪），并支持并发安全的 `--register` 原子写入配置；`web-worker doctor --driver cdp --json` 逐号检查 CDP 连通性、进程归属、版本、标签数与登录状态。
- **全局锁 / 分账号锁跨进程互斥（`browser_ui.lock` / `account_<N>.lock`）**：`orca` 模式下由全局 `browser_ui.lock` 仅在短发射/救援窗口串行保护 Orca 浏览器焦点；`cdp` 模式下拆分为每号独立 `account_<N>.lock`，跨号 100% 并行零互抢。
- **4 分支防卡死自愈守护与精确救援（`web-worker rescue`）**：`service_keeper.py` 内置后台轻量巡检（默认每 60 秒扫描空闲 `running` 且无在途命令的任务，可传 `--no-rescue` 关闭，透传生效 `browser_driver`，且在 `cdp` 模式下守护各账号隔离 Chrome 实例并写入 `keeper-status.json` 的 `browsers` 状态），配合 `wait` 与 `web-worker rescue --job-id <id>` 自动处理 4 类现场（`cdp` 模式下先非阻塞优先救援空闲账号，不因某号忙而阻挡全池）：
  1. **精确单卡片安全核验弹窗**：严格要求单活跃确认卡片同时匹配敏感审核文案、精确 `job_id`、当前 `attempt` 与 8 工具白名单、校验跨号 URL 归属与唯一允许按钮，并在点击后确认弹窗真实消失才记 `approved`（否则返回 `approval_blocked` / `approval_unconfirmed` 停手留日志）；
  2. **撞步数自动续推**：确认当前页面匹配目标 `chat_url` 且停在明确完成末轮时，原会话轻续推收卷；
  3. **云端思考/运行中免打扰**：检测到思考中或仍有在途本地命令时自动跳过；
  4. **平台错误硬报错回收**：仅识别真实平台错误控件才硬报错回收（正文中普通文本提到限流等词不误杀），且行动前复核在途命令与任务状态。
- **原生多模态附件上传（`--attach` / `attachments`）**：支持随单上传本地图片、PDF、视频与文档（自动校验可读性与敏感路径黑名单，按图片与 PDF/文档分组执行原生上传，CDP 下通过重复 `--file` / `DOM.setFileInputFiles` 精确传参避免含逗号文件名错传，逐组+总计校验挂载就绪后复检任务态与模型），让 `web-neon` / `web-carbon` 原生直接看原图、读 PDF。
- **流式回收 `wait --any`、非破坏性观察窗口与可选终态唤醒**：`wait --any` 支持任意一单先完即返实现流水线即时补位；`wait --timeout <N>` 默认为纯只读观察窗口（最多观察 `N` 秒返回最新状态、绝不改写磁盘杀单，仅显式传 `--seal-on-timeout` 才启用旧式到期强封）；`run` / `batch` 支持可选 `--notify-orca` / `--notify-session <id>`（默认静音关闭），单任务终态发 1 次 Orca `handoff` 唤醒原会话，批单在整批全终态后聚合唤醒 1 次；已完结任务即使外部临时输出目录事后被清理，`status` 仍保留终态 `done` 并标记 `output_cleaned: true`（而现存损坏或代次失配的 `DONE.json` 严格标 `failed` + `done_valid: false`）。
- **分模型默认超时、按单发单计时与活跃宽限**：默认超时按模型与模式区分（`neon` 保持 `900s`、`carbon` 审稿/内容默认 `1800s`、写码默认 `3600s`，显式 `--timeout` 与清单项 `timeout_sec` 优先）；并发批单按每单实际发单时刻 `dispatched_at` 独立计时（`queued` 排队不扣运行时间），到期前先核查在途命令、近期桥调用与网页实时生成态，确认仍在工作即自动宽限直至交卷或停转后再封为 `timeout`，并自动安全清理已退出的孤立排队单。
- **隔离桥性能、模式围栏与安全全面加固（0 第三方依赖、保留 8 工具）**：`coding` 模式支持向远程推送隔离功能分支并开 PR（`gh pr create` / `edit` / `view` / `checks`），同时从代码层硬拦 `main`/`master` 保护分支、强推、删远程分支、配置隐式目标映射与 `gh pr merge`；新增 **`--mode verify` 验收跑测模式**（硬禁 `write_file`/`edit_file` 与写态 `git`/`gh`，放行单测/构建/只读批验，强制等待在途命令收尾并在 `DONE.json` 记录基线与交卷前后目录对比 `verify_clean`/`newly_dirty_files`）；`review --readonly` 放行无 shell 安全只读 `git` 与只读 `gh` 查询；`grep_files` 优先本机 `rg`（`ripgrep`）、`read_files` 逐文件切片（`items` + 行号 + 符号大纲）、`edit_file` 原子多处编辑与 CRLF/模糊行号纠偏、`run_command` 支持 `background=true` + `cmd_id` / `wait_sec` 异步长轮询突破 120s 断连、**流式先脱敏后截断**防边界泄密、CLIXML/长日志压缩、纯 `sleep` 拦截与 `WinError 206` 预检。
- **单会话原生并行子代理**：大型只读审计/多文件分析可在任务书中开启单会话并行子代理分头调桥读切片（硬护栏：写码严禁多子代理同时改同一文件，且仅主代理调用 `submit_done`）。
- **可选规则直注、动态技能索引与只读 `skill://` 通道**：`config.json` 支持可选 `global_rules_file`、`global_skills_dirs` 与 `excluded_skills`（未配置时零开销），`claim_job` 时自动热扫描并直注脱敏后的全局/工作树规则与技能索引（不暴露宿主机绝对路径），`read_files` 支持按需只读 `skill://<skill>[/<rel_path>]`（写/遍历工具一律硬拦）。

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

- **环境**：已安装 **Orca**（终端运行 `orca --version` 正常；若启用独立后台 Chrome CDP 模式还需本机安装 Chrome 或 Edge，或配置外部 `cdp_endpoints`）与 **Python 3.11+**（运行 `python --version` 或 `python3 --version` 确认，无需 `pip install` 任何第三方包）。
- **登录与账号索引**：
  - **默认 `orca` 模式**：在 Orca 内置浏览器里登录你的 1 个或多个 Google AI Ultra 20x 账号，依次打开 `https://gemini.google.com/u/0/app`、`.../u/1/app`、`.../u/2/app`，记下哪些 `/u/<数字>/` 是你的 20x 账号，等会儿填进配置文件的 `"accounts"` 数组里。
  - **推荐 `cdp` 模式（按账号独立后台 Chrome，零全局锁真并行）**：配置 `"browser_driver": "cdp"`（或命令行加 `--driver cdp`），按账号运行 `web-worker login --account 1 --register` 在弹出的独立窗口里登录对应 Google 账号（仅第 1 次完成登录与绑定 Custom MCP），工具按账号隔离配置目录并直达 `/app?pli=1`，彻底告别 `/u/N` 账号漂移。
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

1. 按你选择的浏览器驱动进入对应账号：
   - **默认 `orca` 模式**：在 Orca 内置浏览器里依次切换到你配置的每个 Gemini 20x 账号（`/u/0/`、`/u/1/`…）；
   - **独立 Chrome `cdp` 模式**：按账号依次执行 `web-worker login --account 1 --register`（可按需重复 `--account 2`…），在弹出的独立窗口完成 Google 登录；
2. 打开「设置 / 应用 / 自定义应用」→ 添加自定义 MCP 应用：
   - **名称**：`Orca Local Worktree Bridge`（如改名请同步改配置里的 `bridge_app_name`）；
   - **URL**：填入你的 `public_url`（`https://<你的域名>/mcp/<你的随机密钥>`）；
   - **认证方式**：选「无认证」（高熵随机路径即密钥）。
3. 展开工具列表或发起一次测试，把**全部 8 个工具**（`claim_job`、`list_files`、`read_files`、`grep_files`、`write_file`、`edit_file`、`run_command`、`submit_done`）以及**应用总开关**全部点一次「**始终允许**」。
4. 回到本机终端运行验收命令：
   ```bash
   web-worker doctor --json
   # 若使用独立后台 Chrome CDP 模式，请确认配置 "browser_driver": "cdp" 或加 --driver cdp：
   web-worker doctor --driver cdp --json
   ```
   看到顶层 `"ok": true`（`config`、`local_healthz`、`public_url` 的 `POST ping` 以及 `orca` 或 `cdp` 全部 `true`），即部署完成！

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
  - **开机常驻建议**（`service_keeper.py` 默认自带每 60 秒后台防卡死自愈巡检，如需关闭可加 `--no-rescue`；配置 `"browser_driver": "cdp"` 或传 `--driver cdp` 时会自动守护各账号隔离 Chrome 并在 `keeper-status.json` 汇报 `browsers` 状态）：
    - **macOS**：可在 `~/Library/LaunchAgents/` 建一个 plist，把 `ProgramArguments` 设为 `["/usr/bin/env", "python3", "-B", "<仓库克隆目录>/tools/service_keeper.py", "--no-tunnel"]`（路线 B2 去掉 `--no-tunnel`），`KeepAlive` 设为 `true`，用 `launchctl load` 启动；
    - **Linux**：可在 `~/.config/systemd/user/gemini-web-worker.service` 建用户级 unit，执行 `python3 -B <仓库克隆目录>/tools/service_keeper.py`（路线 B1 加 `--no-tunnel`），配合 `systemctl --user enable --now gemini-web-worker`。
- **如果你用 Magpie 管技能**：可直接从本仓库 `skill/gemini-web-worker` 导入 Magpie 技能库并同步到全部客户端；如果你已有自己的模型路由表，可把 `skill/routing-snippet.md`（含“网页版主力档（D 档）”通用路由示例）直接粘进去。

### 多账号无上限扩容与独立 Chrome CDP 切换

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

工具**不设任何人工并发上限**，每次派单根据磁盘上各账号当前的活跃任务数自动均衡分流（如同时派 12 单给 3 个账号，自动 4+4+4 并行发射）。若想启用按账号独立后台 Chrome、彻底消除跨号全局 `browser_ui.lock` 排队，在 `config.json` 增加以下可选配置（默认 `"browser_driver": "orca"` 平滑回退，也可随时用 `--driver cdp` / `--driver orca` 临时切换）：

```json
"browser_driver": "cdp",
"cdp_port_base": 19220
```

- 其他可选 CDP 字段：`browser_exe`（显式指定 Chrome/Edge 路径）、`chrome_profiles_dir`（默认 `<state_dir>/chrome-profiles`）、`cdp_endpoints`（按账号映射外部 Chrome/Edge/AdsPower CDP 地址，如 `{"1": "http://127.0.0.1:19221"}`，只接管不擅杀）。

---

## 日常常用命令速查

### 1. 登录引导（CDP 模式）与派前体检

```bash
# 按账号打开可见独立 Chrome 完成 Gemini 登录并自动注册进 config.json（仅首次需要）
web-worker login --account 1 --register

# 体检（配置了 "browser_driver": "cdp" 时自动检查各账号 CDP 连通、版本与登录态；也可显式传 --driver cdp）
web-worker doctor --json
web-worker doctor --driver cdp --json
```

### 2. 单任务派单（`web-worker run`）

```bash
# 代码任务（指定独立隔离工作树 + 独立输出目录，推荐 UTF-8 任务文件；支持 --driver cdp|orca 覆盖）
web-worker run --mode coding --model neon \
  --worktree /path/to/worktrees/feature-a \
  --output-dir /path/to/outputs/job-01 \
  --task-file /path/to/task.md --async

# 使用按账号独立后台 Chrome 真并行派单
web-worker run --driver cdp --mode coding --model neon \
  --worktree /path/to/worktrees/feature-b \
  --output-dir /path/to/outputs/job-02 \
  --task-file /path/to/task.md --async

# 硬只读审查（output-dir 必须严格落在 worktree 之外！）
web-worker run --mode review --readonly --model carbon \
  --worktree /path/to/worktrees/pr-123 \
  --output-dir /path/to/outputs/review-123 \
  --task "审查当前工作树 git diff，检查边界条件与并发安全" --async

# 独立验收跑测模式（verify 不传 --readonly，output-dir 同样必须落在 worktree 之外）
web-worker run --mode verify --model neon \
  --worktree /path/to/worktrees/pr-123 \
  --output-dir /path/to/outputs/verify-123 \
  --task "运行全套单测与静态校验并输出验收报告" --async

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

# 非破坏性观察窗口：最多观察 120 秒返回最新状态，绝不改写磁盘杀单（仅显式传 --seal-on-timeout 才到期强封）
web-worker wait --all-active --timeout 120

# 可选终态唤醒（默认关闭）：单任务终态或批单全终态时通过 Orca handoff 唤醒原会话
web-worker run --mode coding --model neon --worktree /path/to/wt --output-dir /path/to/out --task-file task.md --async --notify-orca

# 精准排查单个卡在确认弹窗或撞步数停在完成态的任务
web-worker rescue --job-id <job_id> --json

# 只读查看当前任务状态与调用遥测（不触发任何自动重试或救援）
web-worker status --active-only --json
```

更多子命令细节直接跑 `web-worker --help`、`web-worker run --help`、`web-worker batch --help`、`web-worker wait --help`、`web-worker rescue --help`、`web-worker login --help` 查看。

---

## 四条硬安全红线

1. **写码工作树隔离与推送围栏（`coding`）**：改代码一律派到独立的 git worktree，严禁指向主分支、主仓库根目录或他人活跃工作树；每单独占 `output_dir`。`coding` 允许推送非保护功能分支并运行 `gh pr create`/`edit`/`view`/`checks`，同时从桥代码层硬拦 `main`/`master` 等保护分支、强推、删远程分支与 `gh pr merge`。
2. **只读审查（`review --readonly`）与验收跑测（`verify`）围栏**：两者 `output_dir` 均须严格落在 `worktree` 之外且禁回退 `--backend dc`；`review --readonly` 锁死写文件与通用 shell，仅放行安全只读 `git`/`gh` 查询；`verify`（不传 `--readonly`）硬禁 `write_file`/`edit_file` 与写态 `git`/`gh`，放行单测/构建/只读批验并在交卷前校验在途命令退出与基线对比（`verify_clean`）。
3. **本机物理安全底线**：单任务严格锁死单工作树、禁读私钥/密码库/系统敏感路径及硬链接、输出流式先脱敏后截断、禁破坏性磁盘/关机/控制端口命令；需本地交互终端、GUI 或真机视觉操作的任务仍交本地执行。
4. **按风险分级审查避嫌**：严禁同模型自审；常规功能/工具 PR 可由不同模型独立新会话盲审（如 `web-carbon` 硬只读盲审 `web-neon`），高危改动（核心规则/安全鉴权/资金隐私/核心生产迁移等）仍严守真跨家族避嫌（Google 产出高危项禁 `web-*` 审）。

---

## 常见问题速查

- **发单卡在找按钮 / 报错 `missing 任务 button`**：检查 Orca 内置浏览器里该账号是否已登录、且 Gemini 网页版界面语言是否为**简体中文**。
- **添加自定义 MCP 时一直转圈或报 OAuth 错误**：检查 Cloudflare Tunnel 或 Caddy 是否已配置 `/.well-known/*` 返回 `404`。
- **任务状态显示 `uncertain`**：说明点击发送后页面未确认跳转到 `/app/<对话ID>`，先去浏览器历史记录和 `web-worker status` 核对是否已经发出，**不要盲目重发**以免重复执行。
- **任务卡在敏感操作确认弹窗或撞步数停在「完成」**：使用 `web-worker rescue --job-id <job_id> --json` 精确救援；若返回 `approval_blocked` 或 `approval_unconfirmed`，说明当前卡片校验未同时满足敏感审核文案、精确 `job_id`、当前 `attempt`、8 工具白名单及弹窗真实消失验证，工具会安全停手以便人工核查。
- **CDP 模式下提示 `login_required` 或 `ownership_mismatch`**：运行 `web-worker login --account <N> --register` 在独立可见窗口登录对应账号；若某端口被非本工具启动的外部进程占用且未配置 `cdp_endpoints`，工具会拒绝接管或强杀，请调整 `cdp_port_base` 或排查端口占用。
- **桥服务异常排查**：先跑 `web-worker doctor --json`（CDP 模式加 `--driver cdp`），再看配置里 `state_dir` 下的 `keeper-status.json`（含 `cdp` 模式下的 `browsers` 状态）与 `active-cmds.json`，能一眼定位是本机桥、反向隧道、公网入口还是账号 Chrome 实例问题。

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
│   ├── cdp_driver.py                      # 纯标准库按账号独立后台 Chrome CDP 驱动
│   ├── web_worker.py                      # 多账号并发派单 CLI（run/batch/wait/rescue/status/doctor/login）
│   ├── service_keeper.py                  # 本地桥、SSH 反向隧道、CDP 浏览器与自愈巡检守护进程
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
    └── test_gemini_web_worker.py          # 零外网依赖离线单元测试（172 条用例）
```

在仓库根目录可直接运行全套离线单元测试（无需浏览器、无需公网、零第三方依赖）：

```bash
python -B -m unittest discover -s tests -v
```
