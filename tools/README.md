# gemini-web-worker

零第三方依赖（Python 3.11+ 标准库）的 Gemini 网页版隔离 MCP 桥与多账号并发派单工具套件。

## 组件与职责

- `bridge_server.py`：本地多线程 StreamableHTTP MCP 桥（协议版本 `2025-11-25`）。严格维持 8 个精简工具（`claim_job`、`list_files`、`read_files`、`grep_files`、`write_file`、`edit_file`、`run_command`、`submit_done`），在保留全套安全围栏（仓外高熵 `secret_path`、`hmac.compare_digest`、`Origin` 403、RFC 9112 帧/体积限制、终态与 `attempt` 代次围栏、只读无 shell `git`/`gh` 白名单、`build_sanitized_env` 宿主机敏感环境剥离）的基础上提供：
  - **功能分支安全推 PR 与 `verify` 验收护栏**：`coding`（非 `readonly`）默认放开功能分支 `git push` 与 `gh pr create`，经 `validate_git_push_safety` 对串联/子 shell/包裹命令逐段 fail-closed 校验，硬拦同一复合命令前段串联切目录（`cd`/`chdir`/`pushd`/`popd`/`set-location`/`sl`）或改分支/配置子命令（`git checkout`/`switch`/`branch`/`symbolic-ref`/`config`/`remote`）、校验单源 refspec 与裸推在 `remote.<remote>.push`/`branch.<src>.merge`/`push.default` 下的实际推送目标映射，始终硬拦直推 `main`/`master`（含显式目标、映射目标与当前分支为 `main`/`master` 或 detached `HEAD` 时的裸推/`HEAD` 推）、强推与全量推（`--force`/`-f`/`--force-with-lease`/`--force-if-includes`/`--mirror`/`--all`/`--prune`/`+refspec`）、删远端分支（`--delete`/`-d`/`:branch`）及变量替换；`verify` 模式硬拦文件写工具（`write_file`/`edit_file`）、`git push` 及常见写态 `git`/`gh` 命令（如 `git restore`/`checkout`/`switch`/`reset`/`clean`/`commit`/`stash`/`add`/`rm`/`mv`、`gh pr create|merge|edit|close|review|comment`、`gh issue create|edit|close|comment`、`gh repo`、`gh release`、`gh api` 写请求），强制 `--output-dir` 位于工作树外，放开运行单测与构建校验/只读分析脚本，并在注册/`claim_job` 记录工作树基线脏文件（`baseline_dirty_files`）、在全部在途命令退出后的 `submit_done` 时通过无 shell `git status --porcelain` 前后基线对比核验并记录 `git_dirty`、`git_dirty_files`、`newly_dirty_files`（前 20 条）与 `verify_clean`（存在未退出命令时拒绝提前交卷）；需要操作系统级零写入保证的严格盲审继续使用 `--mode review --readonly`（无 shell 白名单仅放行只读 `git` 与 `gh pr view/diff/checks/list`、`gh issue view/list`、`gh run view/list`，拒一切 shell 元字符、写子命令与 `-w`/`-w=...`/`--web`/`--web=...`）。
  - **全量输出脱敏与边界加固**：`build_sanitized_env` 剥离敏感环境变量并剔除 `ALLOWED_ENV_PREFIXES` 中含 URL 嵌密（`scheme://user:pass@host`）的配置值；`redact_output_secrets` 清洗所有工具返回（含 `claim_job`/`read_files`/`grep_files`/`run_command`，PEM 私钥先整块脱敏再按行匹配）与报错中的 Bearer/Cookie/API Key/私钥/URL 嵌密（不误伤 SHA-256 哈希）；拦截 `*.pem`/`*.key`/`*.p12`/`*.pfx`/`*.kdbx`/`id_rsa*`/`.netrc`/`.npmrc`/`.git/config`/`.git-credentials`、NTFS ADS 冒号、尾点/尾空格与硬链接（`st_nlink > 1`，遍历与访问双拦），仅显式放行 `.env.example`/`.env.sample`/`.env.template`；屏蔽本机控制端口探测、静默 Keep-Alive 空闲连接超时，`/healthz` 仅暴露聚合在途计数 `active_cmds_total`。
  - **高吞吐读/搜/改与异步长命令**：`claim_job` 跳过构建缓存目录并默认预览前 200 文件；`grep_files` 优先本机 `rg` 并支持 `glob`/`output_mode`；`read_files` 支持逐项 `items` 切片、`line_numbers`、轻量符号/大纲切片（`symbol="__outline__"`）及续读提示；`edit_file` 支持原子批量 `edits`、CRLF 保留、模糊行号纠偏、同文件互斥锁与跨进程 `job_lock` 终态/代次原子复核；`run_command` 支持 `background=true` 异步启动 + `cmd_id`/`wait_sec`（<=25s）增量长轮询、有界流缓冲与终态自动释放、带 `bridge_pid` 与心跳时间戳串行落盘的 `<state_dir>/active-cmds.json`、后台 watchdog 主动回收外部终态/换代任务进程树、CLIXML/ANSI 清洗与超长压缩、纯 `sleep` 拦截与 `WinError 206` 预检；`submit_done` 支持 `summary_path` 并自动落盘 `done_sec` 与非敏调用遥测。
- `cdp_driver.py`：100% Python 标准库零依赖 CDP 浏览器驱动层（协议层 `RFC6455WebSocket`/`CDPClient` + 生命周期层 `ChromeAccountManager` + 8 动词兼容适配层 `CDPRunner`）。强制通过 `ProxyHandler({})` 绕过系统代理直连 `127.0.0.1` CDP 端口，完整校验 RFC 6455 握手头（`Upgrade`/`Connection`/`Sec-WebSocket-Accept`）、拒绝服务端带掩码或非零 RSV 帧、处理 HTTP 101 粘包残留、126/127 扩展长度、FIN=0 分片重组与服务端 Ping→Pong 自动回包；按账号隔离 `--user-data-dir=<state_dir>/chrome-profiles/acct-<N>` 与独立端口 `127.0.0.1:(19220 + N)`，接管/置底/停机前严格核验进程存活、CreationTime、监听端口、浏览器可执行文件与精确命令行及 CDP WS 目标（严禁触碰日常浏览器 `User Data` 目录，严禁 `taskkill /IM chrome.exe`）；Windows 下以 Mode B（`SW_SHOWNOACTIVATE` + 微作用域前台保护 + `SetWindowPos(HWND_BOTTOM, SWP_NOACTIVATE)`，无 `--enable-automation`、默认非 headless）实现零抢焦点后台运行；`upload` 支持重复 `--file` 避免含逗号文件名错传，并支持 `cdp_endpoints` 接管外部 Chrome/Edge/AdsPower CDP 地址（只接管不擅杀，状态与报错统一脱敏凭据与 Token）。
- `web_worker.py`：统一并发派单 CLI（子命令 `run` / `batch` / `wait` / `rescue` / `status` / `doctor` / `login`，支持 `--mode coding|review|verify|content` 与 `--driver orca|cdp` 随时切换；`coding` 非只读默认 `allow_git_push=true`，可通过 `--no-git-push` 或清单 `allow_git_push: false` 显式关闭，其余模式默认 `false`；`verify` 与 `review` 均要求 `--worktree` 且 `--output-dir` 位于工作树外；`batch` 清单支持单项 `driver`/`browser_driver` 并在与 CLI `--driver` 冲突或非法时明确报错，同时支持单项可选 `timeout_sec`）。默认超时按模型与模式区分：`neon` 保持 `900s`（15 分钟），`carbon` 的 `review`/`verify`/`content` 默认 `1800s`（30 分钟）、`coding` 默认 `3600s`（60 分钟）（显式 `--timeout` 与清单项 `timeout_sec` 优先）；并发批单改为按每单实际发单时刻（`dispatched_at`）独立起算，排队中（`queued`）不扣运行超时表，且独立 `wait --timeout <N>` 默认为纯只读观察窗口（最多观察 N 秒返回最新状态、绝不改写磁盘杀单，仅显式传 `--seal-on-timeout` 才启用旧式到期强封）；单任务到期欲结为 `timeout` 前先核查实时活性（在途异步命令、近 120s 内桥调用或新鲜网页 `still_generating`/刚解锁审批弹窗，陈旧探活先触发一次无催促轻量复检），确认仍在干活时自动宽限直至交卷 `done` 或确认停转后再封为 `timeout`（`bridge_server.py` 终态与 `attempt` 安全围栏原样保留）。默认保持 `browser_driver = "orca"` 平滑回退兜底；切到 `browser_driver = "cdp"` 后按账号持独立 OS 内核锁 `<state_dir>/locks/account_<N>.lock`（彻底解除跨账号全局 `browser_ui.lock` 串行瓶颈、单账号内严格串行且保持 `UI/AccountLock -> job_<id>.lock` 锁序不变），独立实例直达 `https://gemini.google.com/app?pli=1`（告别 `/u/N` 漂移）；发单阶段若遇偶发 `missing 任务/Tasks button`，在切模型、上传与发送前自动关闭坏标签、等待 1s 并新开 1 个标签重试 1 次（第 2 次仍缺则严格 fail-closed，零重复发单风险）；支持可选 `--notify-orca` / `--notify-session <id>`（默认关闭静音零开销）：单任务 `run` 终态或 `batch` 整批全部进入终态（含部分失败/超时）后向目标会话发 Orca `handoff` 唤醒，通知先落持久 outbox 并按 Orca 回执确认与退避重试，同一终态只算一个事件、不重复刷屏（自动剥离 `ORCA_*` 环境变量与输出脱敏，投递异常记录在事件与 keeper 状态里）；`rescue` 严格校验跨号 URL 归属与审批弹窗真实消失（未确认消失绝不记 `approved`）、`cdp` 模式下先非阻塞优先救援空闲账号（忙号绝不阻挡其他号或耗尽 `max_jobs`）并每账号复用热连接在 `finally` 关闭；新增 `login --account <N>` 可见登录向导（带所有者 Token 的 `login_acct_<N>.marker` + `AccountLock` 串行移交、需无登录冲突且具备正面 Google 账号标识才判已登录、支持 `--timeout` 与并发安全且保留默认账号的 `--register`）并升级 `doctor --json` 逐号检查 CDP 连通、版本、标签数与登录状态。
- `service_keeper.py`：轻量常驻守护脚本，拉起并保活本地 `bridge_server.py` 与 `ssh -R` 反向隧道（支持 `--no-tunnel`），并内置可选后台轻量 `rescue` 巡检线程（默认每 60 秒静默扫描空闲 `running` 且无在途命令的任务，支持 `--no-rescue` 关闭，透传当前生效 `browser_driver`）；当配置 `browser_driver == "cdp"` 时自动守护各账号隔离后台 Chrome（与 `AccountLock` 协同交接、端口已活须通过进程归属核验才接管、遇 `login_acct_<N>.marker` 不强拉不置底且不因 keeper 停止而误杀登录窗口、不碰外部 `cdp_endpoints` 生命周期，仅精准管理本机自启实例），并在 `keeper-status.json` 中汇报脱敏后的 `browser_driver` 与 `browsers` 状态；默认 `orca` 模式零行为变更。

- 2026-12-23 网页桥 WS 超时重试与多余页签回收：`CDPRunner` WS 连接/握手超时 10s→20s；`is_retryable_cdp_transport_error` 覆盖握手/读帧/发送超时与 EOF/连接重置，发单前（`send_clicked=False`）按 `--retries` 短退避重试并重置损坏传输，发送后绝不重发；`tab close`/`tab create` 清理遇 detach/closeTarget 失败或 WS 不可用时回退 HTTP `/json/close/<id>` 并打日志；`_safe_close_tab`、rescue 与 doctor 关页签失败写 stderr；`service_keeper` 在 cdp 模式默认每 60 秒调用 `sweep_orphan_gemini_tabs`（持 `AccountLock` 且无登录 marker 才执行，仅关无主 Gemini `/app`/`/chat` 页，保留 about:blank/登录/非 Gemini 页与至少 1 个保底页签），`--orphan-tab-sweep-interval` 可调，状态写入 `keeper-status.json` 的 `orphan_tabs`。

- 2026-12-26 模型额满冷却与通知存量遥测：`_ensure_model_selected` 检查模型下拉菜单时，识别目标模型对应的禁用额满项（英文 `Deeper analysis` 对应 Neon、`Everyday help` 对应 Helium/Hydrogen 等非目标型号、`Code & complex work Carbon` 正常项不误伤，兼容中文额度重置提示），只读识别、不点击禁用项或升级按钮；命中后原子写入 `<state_dir>/model-cooldowns.json`（键为 `账号:模型`，按本机时区解析 `Limit resets ...` 等重置时间并加 60 秒余量，解析失败或重置时间已过时用 30 分钟默认 TTL）并抛出含 `quota_exhausted` 与 reset 提示的异常；正常确认选中目标模型后清除对应冷却键。`account=auto` 时 `select_account` 跳过对应模型冷却期内的账号，全部冷却时抛出含最早恢复时间的异常，显式 `--account <n>` 不改号。`service_keeper` 写入 `keeper-status.json` 的 `notifications` 中，盘面存量 `skipped`/`corrupt`/`delivery_unknown`/`superseded` 取最新一轮扫描结果（不再跨轮累加），事件增量 `sent`/`failed`/`recovered_enqueues` 继续累计，doctor 读取的字段名保持不变。

## 运行时配置（仓外文件）

所有密钥、私密路径与账号列表均放仓外配置文件，**严禁提交进仓库**，且**严禁以命令行参数传递 `secret_path`**。默认读取用户主目录下的 `.orca/gemini-web-worker/config.json`，可通过环境变量 `GWW_CONFIG` 或 `--config` 参数覆盖（`secret_path` 须为高熵非占位随机路径，不可为空或 `/mcp`）。

配置示例（占位值，上线前必须替换为高熵随机值）：

```json
{
  "local_host": "127.0.0.1",
  "local_port": 18791,
  "remote_ssh_host": "your-ssh-host",
  "remote_port": 18791,
  "secret_path": "/mcp/<replace-with-random-high-entropy-token>",
  "public_url": "https://example.com/mcp/<replace-with-random-high-entropy-token>",
  "bridge_app_name": "Orca Local Worktree Bridge",
  "dc_app_name": "Desktop Commander Remote Mcp",
  "state_dir": "/path/to/gemini-web-worker-state",
  "default_backend": "bridge",
  "default_model": "neon",
  "browser_driver": "orca",
  "cdp_port_base": 19220,
  "accounts": [1, 2]
}
```

- `browser_driver`：默认 `"orca"`（随时可通过 `--driver cdp` / `--driver orca` 临时切换，或在配置中置为 `"cdp"` 启用按账号独立后台 Chrome 多号真并行）。
- 可选 CDP 配置项：`browser_exe`（显式指定 Chrome 或 Edge 可执行文件）、`cdp_port_base`（默认 `19220`，账号 `N` 使用 `127.0.0.1:(19220 + N)`）、`chrome_profiles_dir`（默认 `<state_dir>/chrome-profiles`，按账号隔离 `acct-<N>`）、`cdp_endpoints`（按账号映射外部 CDP HTTP/WS 地址，例如 `{"1": "http://127.0.0.1:19221"}`，兼容 Edge/AdsPower，只接管不擅杀）。
- `accounts` 同时兼容整数列表（如 `[1, 2]`）或对象列表（每项含 `index`，可选 `label` 与 `enabled`）；可选 `allowed_origins` 用于追加允许的浏览器 `Origin`。
- 可选规则与技能挂载配置（均未配置时零开销、完全向后兼容，动态现扫无需重启）：
  - `global_rules_file`：可选全局规则 Markdown 路径（如 `"/path/to/global-rules.md"`），`claim_job` 时经安全校验与脱敏后直注正文（不暴露宿主机绝对路径）；同时自动扫描当前工作树 `AGENTS.md`/`CLAUDE.md`（正文去重）与 `.agents/skills`、`.claude/skills`。
  - `global_skills_dirs`：可选全局技能根目录列表（如 `["/path/to/skills"]`，亦兼容单字符串），`claim_job` 动态汇总目录内 `<skill>/SKILL.md` 索引并以虚拟路径 `skill://<skill>/SKILL.md` 暴露；`read_files` 支持按需只读 `skill://<skill>[/<rel_path>]`（省略文件名默认 `SKILL.md`，支持 `references/...` 附属文档并记录非敏 `skills_read` 遥测），写工具（`write_file`/`edit_file`）与遍历工具一律硬拦 `skill://`。
  - `excluded_skills`：可选排除技能名或大小写无关通配符列表（如 `["internal-*"]`），同时作用于 `claim_job` 索引过滤与 `read_files` 访问拦截。

## 常用入口与参数说明

完整参数与子命令帮助直接通过 `--help` 查看：

```bash
python -B tools/web_worker.py --help
python -B tools/web_worker.py run --help
python -B tools/web_worker.py batch --help
python -B tools/web_worker.py wait --help
python -B tools/web_worker.py rescue --help
python -B tools/web_worker.py login --help
python -B tools/web_worker.py doctor --driver cdp --json
python -B tools/bridge_server.py --help
python -B tools/service_keeper.py --help
```

- `wait --timeout <N>` 默认采用**非破坏性观察窗口**：最多观察 `N` 秒后返回最新状态（若有任务仍在跑，返回 `wait_window_elapsed: true` 与 `still_active_count` / `still_active_ids`），绝不改写磁盘状态或缩短任务自身的 `timeout_sec`；仅在显式需要到期强封任务为 `timeout` 时才附加 `--seal-on-timeout`。
- Orca 看板卡绑定（可选，不传不改原有行为）：`run` / `batch` 传 `--item <n>` 绑定已有卡（发单时由调用方 bot 对卡接单/开始评论，终态自动开启通知并优先唤醒卡归属会话）；没有卡且确实需要留档时才显式 `--item auto`（不乱给普通/批任务自动建卡），`--item-title` 可覆盖默认标题；`batch` 整批仅绑一张卡并在全批终态聚合一次通知；不传 `--item` 则无卡，原有 `--notify-orca` / `--notify-session <id>` 会话兜底语义不变。

首次切换到 `cdp` 模式时，可按账号执行一次交互式登录：

```bash
python -B tools/web_worker.py login --account 1 --register
python -B tools/web_worker.py doctor --driver cdp --json
```

## 单元测试

```bash
python -B -m unittest discover -s tests -p "test_gemini_web_worker.py" -v
```
