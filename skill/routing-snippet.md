<!-- 可选：把下面片段粘贴到你现有的模型路由表里即可接入网页版并发池 -->

### 网页版独享 20x 并发池（`web-neon` / `web-carbon`）

- **额度定位**：消耗 Google AI Ultra 20x 家庭组独立网页版额度，不占 Antigravity 共享池与本地 API 额度；不设人工并发上限，由仓外配置多账号自动均衡分流。
- **型号与场景**：
  - **`web-neon`**（`--model neon`）：隔离工作树内的常规代码/脚本/修 Bug 并发、大批量中文内容量产、多路调研、非 Google 家族常规跨家族审查。
  - **`web-carbon`**（`--model carbon`）：复杂代码与重构、深度方案起草、高难度专业内容模块、非 Google 家族高危只读终审。
- **硬边界**：
  - 同属 **Google 家族**，严禁审查 Google 家族模型产出（仅审 GPT / Claude / DeepSeek 产出）；
  - 严禁投喂密钥/Token/密码库凭据、正式库直连、未脱敏隐私及需本机交互终端/GUI 验收的任务；
  - 写码必须独占隔离 worktree；只读审查必须开 `--mode review --readonly` 且 `output_dir` 落在 worktree 外（要求硬只读时禁回退 `--backend dc`）。
- **调度方式**：直接按技能 `gemini-web-worker` 通过 `web-worker` CLI 调度（不占本地主会话上下文）。
