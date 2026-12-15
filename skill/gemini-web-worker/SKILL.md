---
name: gemini-web-worker
description: 调度 Gemini 网页版 20x 独享并发池（web-neon / web-carbon）的本机隔离桥与 web-worker 并发派单规范；作为端到端正式工主力覆盖隔离工作树内写码/修测/推功能分支开 PR、verify 模式跑测与只读批验、大批量中文内容量产、多模态看图读 PDF 及常规异模/跨家族只读盲审，物理红线外不设额外业务禁区。
disable-model-invocation: false
---

# Gemini 网页版并发派单（`gemini-web-worker`）

> 通用 Orca 技能（默认 `disable-model-invocation: false`，安装后 AI 可自动识别调用；若希望平时占 0 自动上下文预算、仅手动点名加载，可将上方 frontmatter 改为 `disable-model-invocation: true`）。不设人工并发上限、不限路数，由仓外配置自动按多账号在途任务数均衡分流，并由全局 `browser_ui.lock` 仅在短发送/救援窗口串行保护浏览器焦点，仅遇真实平台限流时按现场节奏降并发。

## 1. 何时用与型号分工

- **正式工端到端包干定位**：消耗 Google AI Ultra 20x 家庭组**独立网页版额度**，不消耗 Antigravity 共享池或本地 API 额度；适合把「改码/产内容 → 跑单测或门禁校验 → 报错自修到全绿 → 推隔离功能分支开 PR 或整波交卷」整段打包端到端完成，不再拆成半成品交本地收尾。
- **型号分工**：
  - **`web-neon`**（`--model neon`）：常规至复杂前后端代码与修 Bug（端到端改码、跑测、推隔离功能分支开 PR）、大批量中文内容与题库量产、`--mode verify` 跑测与只读批验、多路只读调研与原生多模态看图读 PDF。
  - **`web-carbon`**（`--model carbon`）：深度推理、高危核心代码与复杂重构、核心方案起草、重度只读审计、常规同族异模盲审（审 `web-neon`/本地 Gemini 常规产出）及非 Google 家族高危跨家族终审。
- **前提条件**：本机已安装 Orca 或 Chrome/Edge（CDP 模式），所配 Google 20x 账号已登录并绑定自定义 MCP（网页版界面语言建议设为**简体中文**，支持中英文关键控件兜底），`web-worker` 命令已就绪。

## 2. 四条硬安全边界

1. **写码工作树隔离与推送围栏（`coding`）**：代码或脚本改动必须指定独立隔离的工作树（`--worktree` / `batch` 清单 `worktree`）与独占输出目录（`--output-dir` / `output_dir`），严禁指向主分支、主仓库根目录或他人活跃工作树。`coding` 模式允许向远程推送**非保护功能分支**并执行 `gh pr create` / `gh pr edit` / `gh pr view` / `gh pr checks`（仍硬拦截 `main`/`master` 等保护分支、强制推送 `--force`/`-f`/`+refspec`、删远程分支 `:<branch>`/`--delete`、`gh pr merge` 与非目标路径推送）。
2. **只读审查（`review`）与独立验收（`verify`）围栏**：
   - **只读审查（`--mode review --readonly`）**：必须开启 `--readonly` 且 `--output-dir` 严格落在 `--worktree` 之外，后端代码级锁死写文件与通用 shell，仅放行无 shell 的安全只读 `git` 与只读 `gh` 查询（禁 `--web`、写子命令与 shell 元字符）；
   - **独立验收跑测（`--mode verify`，不传 `--readonly`）**：`--output-dir` 同样必须落在 `--worktree` 之外；硬禁 `write_file` / `edit_file` 与写态 `git` / `gh`（`add`/`commit`/`push`/`checkout`/`reset`/`restore`/`pr create`/`pr merge` 等），放行单测、构建、lint 与只读批验命令，交卷前先校验在途命令全部退出，并在 `DONE.json` 记录基线与交卷前后目录对比（`verify_clean` / `newly_dirty_files`）。
   - 以上模式围栏与 `attempt` 代次校验仅在默认 `bridge` 隔离桥生效；**要求硬只读、verify 围栏或推送围栏的单子严禁回退 `--backend dc`**。
3. **本机物理安全底线**：单任务严格锁死单隔离工作树；禁止读取私钥/密码库/系统敏感路径与硬链接绕过；所有输出流式先脱敏后截断；禁止执行破坏性磁盘/关机/控制端口命令；需要本机交互终端、本地 GUI 或真机视觉操作的任务仍交本地执行。
4. **按风险分级审稿边界**：常规功能/工具/脚本 PR 与常规内容初检可放开不同模型独立新会话盲审（如 `web-carbon` 硬只读盲审 `web-neon` 产出，严禁同模型自审）；高危改动（核心规则/安全鉴权/资金隐私/关键生产迁移/单向门大方案等）仍严守**真跨家族避嫌**——Google 家族产出的高危项严禁由 `web-*` 审查，`web-*` 仅承接非 Google 家族（GPT / Claude / DeepSeek）的高危跨家族终审。

## 3. 最小标准调用流程与高并发自愈

1. **派前体检**：先跑 `web-worker doctor --json`，确认仓外配置、本机隔离桥健康探针、公网 MCP 入口与 Orca 浏览器通道正常。仅在隔离桥故障且急用的**非敏感任务**中，或用户本就选择极简模式时，才使用 `--backend dc`（Desktop Commander Remote）；`dc` 后端无桥侧代码级只读硬锁且不强制校验 `DONE.json` 的 `attempt` 代次，严禁指向敏感目录、含凭据目录或要求硬只读的审查单。
2. **单任务、并发批与原生多模态附件**：
   - **单任务（`web-worker run`）**：通过命令行传入 `--mode`、`--model`、`--worktree`、`--readonly`、`--output-dir`、`--task-file`（推荐 UTF-8 任务书）及按需 `--async`；可选 `--notify-orca` / `--notify-session <id>`：单任务终态或整批全终态（含失败/超时）后向目标会话发 Orca `handoff` 唤醒；通知先落持久 outbox，按 Orca 回执确认与退避重试，同一终态只算一个事件、不重复刷屏，投递异常与 `delivery_unknown` 可在 `status` / keeper 状态里看到（`batch` 仅在整批全终态后聚合通知，默认静音关闭）；
   - **并发批（`web-worker batch --jobs-file <清单.json>`）**：`batch` 命令行仅接收批级参数（不接受 `--mode` / `--worktree` / `--readonly` / `--output-dir`），单任务字段（`mode`、`worktree`、`readonly`、`output_dir` 及 `task` / `task_file` / `attachments`）须逐项写在清单 JSON 的每条任务项内（可配 `--async` 立即返回），单条附件或校验失败会隔离报错，不拖垮同批其余有效任务；
   - **原生多模态看图与审 PDF**：因 Gemini 网页版自定义 MCP 会静默剥离 `ImageContent` 图片块，审图、视觉对照与扫描 PDF 必须走发单原生附件上传（`run` 传可重复 `--attach`、`batch` 清单配 `attachments`），工具按图片与 PDF/文档自动分组调用 `orca upload` 并逐组及总计校验挂载就绪（并复检任务态与模型），由 `web-neon` / `web-carbon` 原生多模态直接看原图；
   - **流式回收、4 分支防卡死自愈与只读查看**：异步派单后用 `web-worker wait` 追踪回收（加 `--any` 可任意一单先完即返，方便流水线即时补位；`wait --timeout <N>` 默认为非破坏性观察窗口、绝不改写磁盘杀单，仅显式传 `--seal-on-timeout` 才到期强封），默认 `bridge` 通道自带 35 秒零调用自动重试与内置自愈；单单卡住时精准调用 `web-worker rescue --job-id <本单ID>`（仅不传任务 ID 且传 `--all-active` 时才扫描全池，仅全局巡检或守护进程后台巡检时用），其弹窗解锁机制严格要求单活跃确认卡片同时匹配敏感审核文案、精确 `job_id`、当前 `attempt` 与 8 工具白名单且仅有唯一可见允许按钮时才点击允许（校验不通过则返回 `approval_blocked` 停手留日志），并对撞单轮步数上限停在完成态的重单自动轻续推收卷（思考中免打扰，仅平台错误控件硬报错回收）；`web-worker status` 仅只读查看状态与调用遥测（不触发重试），外部临时输出目录事后被清理时仍保留终态 `done`（带 `output_cleaned: true` 标记）；
   - **可选 Orca 看板卡绑定（`--item <n|auto>`，不传则无卡）**：绑定已有卡用 `--item <n>`（发单时由调用方 bot 对卡接单/开始评论，终态自动开启通知并优先唤醒卡归属会话）；没有卡且确实需要留档时显式 `--item auto`（不乱给普通/批任务自动建卡），`--item-title` 可覆盖默认标题；`batch` 整批只绑一张卡并在全批终态聚合一次通知；不传则无卡，原有 `--notify-orca` 会话兜底语义不变。
   - 完整子命令、参数与清单字段一律查 `web-worker --help`、`web-worker run --help`、`web-worker batch --help`、`web-worker wait --help`、`web-worker rescue --help` 及 `tools/README.md`，本页不抄写全量参数表。
3. **产物回收与代码核验**：按每单独占输出目录下的 `DONE.json`（默认 `bridge` 通道强校验 `job_id` 与 `attempt` 代次）与 `SUMMARY.md` 回收结果；若临时使用 `--backend dc`，因该后端无代码级只读硬锁且不强制校验 `DONE.json` 的 `attempt` 代次，回收时须由主控人工核实产物内容、修改范围与代次归属。涉及代码或脚本修改的交付，必须在对应隔离工作树内亲自核实 `git diff` 与真实测试输出后再放行或开 PR。

## 4. 任务书、隔离契约与单会话并行子代理

- **任务书与隔离**：喂给网页版工人的任务书写清目标与完整需求原文、不可动边界、验收命令与预期交付物，也不把密钥、私密路径或公网秘钥入口写进任务书或代码仓库。
- **独占输出目录与工作树**：每单必须独占输出目录（`run` 用 `--output-dir`，`batch` 在清单项配 `output_dir`；工具会写入 `.gww-owner.json` 原子独占并拒绝复用已有 `DONE.json` 的目录）；`content` 模式未指定工作树时由工具自动在仓外状态目录创建隔离工作目录，`coding`、`review` 与 `verify` 模式必须显式指定工作树（`run` 传 `--worktree`，`batch` 清单项配 `worktree`），其中 `review` 与 `verify` 的输出目录必须严格落在工作树之外。账号列表、状态目录与鉴权路径统一由仓外配置 `~/.orca/gemini-web-worker/config.json`（或环境变量 `GWW_CONFIG`）维护，不写死在技能或业务提示词里。
- **单会话原生并行子代理**：单笔重型**只读审计 / 多文件分析**任务可在任务书中明确允许模型在单会话内开并行子代理分头调桥读切片，既防单轮超步数又保独立干净上下文；**硬护栏**：写码任务严禁多子代理同时改同一文件，且无论读写**只能由主代理调用 `submit_done` 交卷**；多笔独立交付仍优先用外层 `web-worker batch` 跨账号并发。
- **实盘效率避坑**：
  - 大语料只读审计建议预切小文件，或引导模型用 `read_files` 逐项切片（`items` + `line_numbers=true` / `symbol="__outline__"`）与 `grep_files`（底层优先调用 `rg`）分段读取；
  - 重型长命令改用 `run_command` 后台异步模式（`background=true` 配合 `cmd_id` / `wait_sec` 轮询，防 120s 断连），长脚本先用 `write_file` 落盘再执行（防 Windows `WinError 206`）；
  - 可写单（`coding` / `content`）的超大或含大量哈希的报告可先用 `write_file` 写盘，再在 `submit_done` 传 `summary_path` 交卷；硬只读审查单（`readonly` 模式禁止 `write_file`）直接由 `submit_done` 传 `summary_md`（建议精简正文，减少大段敏感特征字符串）；自动化脚本调用建议用 `shutil.which("web-worker")` 或 `python -B tools/web_worker.py`。

## 5. 异常与降级

- 派单失败或进度停滞时，先查 `web-worker doctor --json` 与状态目录中的 `keeper-status.json`，区分本机桥、反向隧道/内网穿透、公网入口或浏览器会话问题；确认单单卡在桥工具敏感弹窗或撞步数停在完成态时可跑 `web-worker rescue --job-id <本单ID>` 精准自愈（仅不传任务 ID 且传 `--all-active` 时才扫描全池）。
- 若状态返回 `uncertain`（点击发送后未确认跳链），先核浏览器历史记录与 `web-worker status` 确认是否已实际发起，**严禁盲目重发**造成重复执行。
- 遇网页登录态失效、真实平台限流或隔离桥持续异常：真实限流按现场节奏降并发；隔离桥故障且为非敏感、不要求硬只读的任务可按需切 `--backend dc`（回收须人工核实产物内容、修改范围与代次归属）；要求硬只读的审查单或网页通道整体不可用时，立即回落本地普通 Agent 通道继续推进，并如实说明原因与降级去向。
