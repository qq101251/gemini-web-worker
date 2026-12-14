<!-- 可选：把下面片段粘贴到你现有的模型路由表里即可接入网页版并发池 -->

### 网页版独享 20x 并发池（`web-neon` / `web-carbon`）

- **额度定位**：消耗 Google AI Ultra 20x 家庭组独立网页版额度，不占 Antigravity 共享池与本地 API 额度；不设人工并发上限，由仓外配置多账号自动均衡分流（全局 `browser_ui.lock` 仅在短发送/自愈窗口串行保护浏览器焦点）。
- **型号与场景（正式工端到端包干）**：
  - **`web-neon`**（`--model neon`）：隔离工作树内的常规至复杂代码/修 Bug/跑测自修并推功能分支开 PR、大批量中文内容量产、`--mode verify` 跑测与只读批验、多路只读调研、原生多模态看图/读 PDF。
  - **`web-carbon`**（`--model carbon`）：深度推理、高危核心代码与复杂重构、核心方案起草、重度只读审计、常规同族异模盲审（审 `web-neon` / 本地 Gemini 常规产出）及非 Google 家族高危跨家族终审。
- **网页版主力档（D 档）通用路由示例**：
  - **默认主力范围**：凡不必须依赖本地交互终端或本地 GUI 的开发、改码、推隔离功能分支开 PR、内容量产、测试与只读批验（`--mode verify`）、重度调研与审计（大型只读分析可在任务书允许单会话并行子代理切片读码，写码禁同文件并发改写）——默认优先派 `web-neon` / `web-carbon` 端到端包干，把本地共享池与付费 API 额度留给必须本机执行的任务及高危真跨家族终审。
  - **自动回落本地**：需要本地交互/GUI、轻量高频巡检，或遇网页通道异常时自动回落本地模型；Google 家族产出的**高危**独立终审一律回落本地非 Google 家族模型（如 GPT / Claude / DeepSeek），常规独立审查可由 `web-carbon` 硬只读异模盲审。
- **硬边界**：
  - 写码必须独占隔离 worktree（允许推非保护功能分支与 `gh pr create`，硬拦 `main`/`master`、强推、删远程分支与 `gh pr merge`）；
  - 只读审查必须开 `--mode review --readonly`，验收跑测用 `--mode verify`（不传 `--readonly`），两者 `output_dir` 均须严格落在 worktree 之外且禁回退 `--backend dc`；
  - 本机物理安全底线：单任务单工作树、禁读私钥/密码库/敏感路径及硬链接、输出流式脱敏、禁破坏性命令；
  - 审稿避嫌：严禁同模型自审；高危项严守真跨家族（Google 产出高危项禁 `web-*` 审）。
- **调度方式**：直接按技能 `gemini-web-worker` 通过 `web-worker` CLI 调度（支持 `run` / `batch` / `wait --any` / `rescue --job-id` / `--attach`，不占本地主会话上下文）。
