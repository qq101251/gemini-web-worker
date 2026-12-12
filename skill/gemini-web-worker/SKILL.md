---
name: gemini-web-worker
description: 调度 Gemini 网页版 20x 独享并发池（web-neon / web-carbon）的本机隔离桥与 web-worker 并发派单规范；适用于隔离工作树内的代码/脚本并发、大批量中文内容量产、多路调研与跨家族只读盲审，密钥凭据、正式库直连、未脱敏隐私、本机交互与 Google 同族审查不用。
disable-model-invocation: false
---

# Gemini 网页版并发派单（`gemini-web-worker`）

> 通用 Orca 技能（默认 `disable-model-invocation: false`，安装后 AI 可自动识别调用；若希望平时占 0 自动上下文预算、仅手动点名加载，可将上方 frontmatter 改为 `disable-model-invocation: true`）。不设人工并发上限、不限路数，由仓外配置自动按多账号在途任务数均衡分流，仅遇真实平台限流时按现场节奏降并发。

## 1. 何时用与型号分工

- **额度定位**：消耗 Google AI Ultra 20x 家庭组**独立网页版额度**，不消耗 Antigravity 共享池或本地 API 额度，适合高并发、大吞吐任务。
- **型号分工**：
  - **`web-neon`**（`--model neon`）：高并发常规代码/脚本与修 Bug、大批量中文内容与题库量产、常规跨家族审查与多路调研。
  - **`web-carbon`**（`--model carbon`）：深度推理、复杂代码与重构、核心方案起草、高难度专业模块与高危跨家族终审。
- **前提条件**：本机已安装 Orca 且内置浏览器已登录配置的 Google 20x 账号（网页版界面语言须为**简体中文**），`web-worker` 命令已就绪。

## 2. 四条硬安全边界

1. **写码严格工作树隔离**：代码或脚本改动必须指定独立隔离的工作树（单任务 `web-worker run` 传 `--worktree`，并发批 `web-worker batch` 在清单每条任务项内配 `worktree`），严禁指向主分支、主仓库根目录或他人活跃工作树；多路并发写码时，每单各自独占独立工作树与独立输出目录（`--output-dir` / 清单 `output_dir`）。
2. **只读审查强制锁只读与外部交卷**：只读审查须设为审查只读模式（`run` 传 `--mode review --readonly` 且 `--output-dir` 落在 `--worktree` 之外；`batch` 在清单每条任务项内配 `mode: "review"`、`readonly: true` 且 `output_dir` 落在 `worktree` 之外），严禁向被审目录写入任何文件。代码级硬只读锁与 `attempt` 代次围栏仅在默认 `bridge` 隔离桥生效；**要求硬只读或涉及敏感边界的审查单严禁回退 `--backend dc`**（桥异常时改回落本地其他通道）。
3. **敏感与本机交互禁区**：严禁投喂密钥、Token、密码库/SSH 凭据、正式库直连操作、未脱敏隐私数据，以及需要本机交互终端、本地 GUI 或真机视觉验收的任务。
4. **Google 家族避嫌红线**：`web-neon` / `web-carbon` 同属 **Google 家族**，严禁审查 Google 家族模型（如 Antigravity Gemini / `web-*`）的产出；仅用于非 Google 家族（GPT / Claude / DeepSeek）产出的跨家族独立审查与抽检。

## 3. 最小标准调用流程

1. **派前体检**：先跑 `web-worker doctor --json`，确认仓外配置、本机隔离桥健康探针、公网 MCP 入口与 Orca 浏览器通道正常。仅在隔离桥故障且急用的**非敏感任务**中，或用户本就选择极简模式时，才使用 `--backend dc`（Desktop Commander Remote）；`dc` 后端无桥侧代码级只读硬锁且不强制校验 `DONE.json` 的 `attempt` 代次，严禁指向敏感目录、含凭据目录或要求硬只读的审查单。
2. **单任务或并发批派单**：
   - **单任务（`web-worker run`）**：通过命令行传入 `--mode`、`--model`、`--worktree`、`--readonly`、`--output-dir`、`--task-file`（推荐 UTF-8 任务书）及按需 `--async`；
   - **并发批（`web-worker batch --jobs-file <清单.json>`）**：`batch` 命令行仅接收批级参数（不接受 `--mode` / `--worktree` / `--readonly` / `--output-dir`），单任务字段（`mode`、`worktree`、`readonly`、`output_dir` 及 `task` / `task_file`）须逐项写在清单 JSON 的每条任务项内（可配 `--async` 立即返回）；
   - **追踪与只读查看**：异步派单后用 `web-worker wait` 负责追踪回收并触发默认 `bridge` 通道的 35 秒零调用自动重试；`web-worker status` 仅只读查看已注册任务状态与调用遥测（不触发重试）；
   - 完整子命令、参数与清单字段一律查 `web-worker --help`、`web-worker run --help`、`web-worker batch --help`，本页不抄写全量参数表。
3. **产物回收与代码核验**：按每单独占输出目录下的 `DONE.json`（默认 `bridge` 通道强校验 `job_id` 与 `attempt` 代次）与 `SUMMARY.md` 回收结果；若使用 `--backend dc`，因该后端无代码级只读硬锁且不强制校验 `DONE.json` 的 `attempt` 代次，回收时须由主控人工核实产物内容、修改范围与代次归属。涉及代码或脚本修改的交付，必须在对应隔离工作树内亲自核实 `git diff` 与真实测试输出后再放行或开 PR。

## 4. 任务书与隔离契约

- 喂给网页版工人的任务书写清目标与完整需求原文、不可动边界、验收命令与预期交付物，也不把密钥、私密路径或公网秘钥入口写进任务书或代码仓库。
- 每单必须独占输出目录（`run` 用 `--output-dir`，`batch` 在清单项配 `output_dir`；工具会写入 `.gww-owner.json` 原子独占并拒绝复用已有 `DONE.json` 的目录）；`content` 模式未指定工作树时由工具自动在仓外状态目录创建隔离工作目录，`coding` 与 `review` 模式必须显式指定工作树（`run` 传 `--worktree`，`batch` 清单项配 `worktree`）。
- 账号列表、状态目录与鉴权路径统一由仓外配置 `~/.orca/gemini-web-worker/config.json`（或环境变量 `GWW_CONFIG`）维护，不写死在技能或业务提示词里。

## 5. 异常与降级

- 派单失败或进度停滞时，先查 `web-worker doctor --json` 与状态目录中的 `keeper-status.json`，区分本机桥、反向隧道/内网穿透、公网入口或浏览器会话问题。
- 若状态返回 `uncertain`（点击发送后未确认跳链），先核浏览器历史记录与 `web-worker status` 确认是否已实际发起，**严禁盲目重发**造成重复执行。
- 遇网页登录态失效、真实平台限流或隔离桥持续异常：真实限流按现场节奏降并发；隔离桥故障且为非敏感、不要求硬只读的任务可按需切 `--backend dc`（回收须人工核实产物内容、修改范围与代次归属）；要求硬只读的审查单或网页通道整体不可用时，立即回落本地普通 Agent 通道继续推进，并如实说明原因与降级去向。
