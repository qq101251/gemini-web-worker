# gemini-web-worker 工具说明

零第三方依赖（Python 3.11+ 标准库即可运行）的 Gemini 网页版隔离 MCP 桥与多账号并发派单工具套件。

## 组件与职责

- `bridge_server.py`：本地多线程 StreamableHTTP MCP 桥（协议版本 `2025-11-25`）。严格维持 8 个精简工具（`claim_job`、`list_files`、`read_files`、`grep_files`、`write_file`、`edit_file`、`run_command`、`submit_done`），在保留全套安全围栏（仓外高熵 `secret_path` 禁命令行传参、`hmac.compare_digest` 比对、`Origin` 校验、RFC 9112 请求帧与体积限制、终态与 `attempt` 代次围栏、只读模式下 `run_command` 仅开放无 shell 的只读 `git` 查询白名单、宿主机敏感环境剥离）的基础上提供：
  - **流式全量输出脱敏与边界加固**：`redact_output_secrets` 对所有工具返回（含 `claim_job` / `read_files` / `grep_files` / `run_command`）与报错进行流式先脱敏后截断（PEM 私钥先整块脱敏再按行匹配），清洗 Bearer / Cookie / API Key / 私钥 / URL 嵌密且不误伤 SHA-256 哈希；拦截 `*.pem` / `*.key` / `*.p12` / `*.pfx` / `*.kdbx` / `id_rsa*` / `.netrc` / `.npmrc` / `.git/config` / `.git-credentials`、NTFS ADS 冒号、尾点/尾空格与硬链接（`st_nlink > 1`，遍历与访问双拦），仅显式放行 `.env.example` / `.env.sample` / `.env.template`；屏蔽本机控制端口探测、Keep-Alive 空闲连接静默超时，`/healthz` 仅暴露聚合在途命令计数 `active_cmds_total`。
  - **高吞吐读/搜/改与异步长命令**：`claim_job` 跳过构建缓存目录并默认预览前 200 文件；`grep_files` 优先调用本机 `rg`（`ripgrep`）并支持 `glob` / `output_mode`；`read_files` 支持逐项 `items` 切片、`line_numbers`、轻量符号大纲（`symbol="__outline__"`）及续读提示；`edit_file` 支持原子批量 `edits=[...]`、保留 CRLF/LF 行尾、模糊行号纠偏、同文件互斥锁与跨进程 `job_lock` 终态/代次原子复核；`run_command` 支持 `background=true` 异步启动 + `cmd_id` / `wait_sec`（<=25s）增量长轮询突破 120s 断连、有界流缓冲与终态自动释放、`<state_dir>/active-cmds.json`（含 `bridge_pid` 与心跳时间戳）串行落盘、后台 watchdog 自动回收外部终态或换代任务的残留进程树、CLIXML/ANSI 清洗与超长压缩、纯 `sleep` / `timeout` 空等拦截与 `WinError 206` 命令行长度预检；`submit_done` 支持 `summary_path` 并自动落盘 `done_sec` 与非敏调用遥测。
- `web_worker.py`：统一并发派单 CLI（子命令 `run` / `batch` / `wait` / `rescue` / `status` / `doctor`）。支持多账号单一落盘态均衡分配（不设人工并发上限，自动忽略超时僵尸单与死 PID 陈旧命令快照）、全局跨进程 OS 内核文件锁 `<state_dir>/locks/browser_ui.lock`（仅在建标签 → 切任务态 → 选模型 → 传附件 → 发送 → 确认跳链并关页的短窗口内独占 Orca 浏览器焦点、发完即关页释放锁，单发异常严格隔离，多账号穿插零焦点互抢，云端执行仍 100% 无上限真并发）、`batch` 清单逐单隔离、点击 `任务` 后有界轮询等待模型选择器与中英文 UI 兜底、支持 `ORCA_CLI_COMMAND` 覆盖、`status` 精准区分外部清理（保留 `status: "done"` 与 `output_cleaned: true`）与现存损坏/失配 `DONE.json`（标 `failed` + `done_valid: false`）、`wait --any` 流式先完先返、原生多模态附件上传（`--attach` / manifest `attachments`，校验可读与敏感路径黑名单，按图片与 PDF/文档分组执行 `orca upload` 并逐组与总计校验挂载后复检任务态与模型），以及 4 分支防卡死自愈引擎（`rescue --job-id <id>` 打开 `chat_url` 短窗口持 `browser_ui.lock`，严格核验单活跃确认卡片内的敏感文案 + 精确 `job_id` + 当前 `attempt` + 8 工具白名单后才点击唯一允许按钮，否则返回 `approval_blocked`；撞单轮步数停在明确完成末轮时自动续推；云端思考中免打扰；仅真实平台错误控件触发硬报错回收，行动前复核在途命令与任务状态）。派单提示词引导大型只读审计/多文件分析可原生开启单会话并行子代理分头读取（写码禁多子代理同时改同一文件，且仅主代理调用 `submit_done`）。
- `service_keeper.py`：轻量常驻守护脚本，拉起并保活本地 `bridge_server.py` 与 `ssh -R` 反向隧道（支持 `--no-tunnel` 仅启本机桥，适配 Cloudflare Tunnel 或本机直连），内置可选后台轻量 `rescue` 巡检线程（默认每 45 秒静默扫描空闲 `running` 且无在途命令的任务，支持 `--no-rescue` 关闭与 `--rescue-interval` / `--rescue-idle-sec` 调参），防溢出指数退避重连，周期写入脱敏 `<state_dir>/keeper-status.json`，退出时按整棵进程树清理子进程（Windows Win32 Job Object + `taskkill /T` 兜底，POSIX 进程组清理）。

## 运行时配置（仓外文件）

所有密钥、私密路径与账号列表均放仓外配置文件，**严禁提交进代码仓库**，且**严禁以命令行参数传递 `secret_path`**。默认读取 `~/.orca/gemini-web-worker/config.json`，可通过环境变量 `GWW_CONFIG` 或 `--config` 参数覆盖（使用 `bridge` 模式时，`secret_path` 须为至少 20 位字符的高熵非占位随机路径，不可为空或 `/mcp`）。

模板见 `../examples/config.example.bridge.json`（完整自建隔离桥）与 `../examples/config.example.dc.json`（Desktop Commander Remote 极简模式）。

- `accounts` 同时兼容整数列表（如 `[0, 1]` 或 `[1, 2]`）或对象列表（每项含 `index`，可选 `label` 与 `enabled`）；
- 可选 `allowed_origins` 用于追加允许的浏览器 `Origin`（默认已放行 `https://gemini.google.com` 与本机回环地址）。

## 常用入口与帮助

安装脚本运行后可直接用全局命令 `web-worker`，也可以直接通过 Python 运行：

```bash
python -B tools/web_worker.py --help
python -B tools/web_worker.py run --help
python -B tools/web_worker.py batch --help
python -B tools/web_worker.py wait --help
python -B tools/web_worker.py rescue --help
python -B tools/web_worker.py status --help
python -B tools/bridge_server.py --help
python -B tools/service_keeper.py --help
```

## 离线单元测试

在仓库根目录执行（零第三方依赖、无需浏览器与外网）：

```bash
python -B -m unittest discover -s tests -v
```
