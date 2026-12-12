# gemini-web-worker 工具说明

零第三方依赖（Python 3.11+ 标准库即可运行）的 Gemini 网页版隔离 MCP 桥与多账号并发派单工具套件。

## 组件与职责

- `bridge_server.py`：本地多线程 StreamableHTTP MCP 桥（协议版本 `2025-11-25`）。暴露 8 个精简工具（`claim_job`、`list_files`、`read_files`、`grep_files`、`write_file`、`edit_file`、`run_command`、`submit_done`）；强校验仓外高熵 `secret_path`（禁命令行传参、`hmac.compare_digest` 比对、全日志脱敏、`Origin` 校验）、严格 RFC 9112 请求帧与体积上限、任务终态与 `attempt` 代次围栏、只读模式下 `run_command` 仅开放无 shell 的只读 `git` 查询白名单、开发模式剥离宿主敏感环境变量，以及 `SUMMARY.md` 先行、`DONE.json` 后置原子发布。
- `web_worker.py`：统一并发派单 CLI（子命令 `run` / `batch` / `wait` / `status` / `doctor`）。支持多账号单一落盘态均衡分配（不设人工并发上限）、每账号 OS 内核持久文件锁、单标签复用且发完即关、发送前强校验 `任务` 态与目标模型（失败即中止不发送）、未确认跳链标记 `uncertain`、35 秒 `bridge` 零调用自动重试看门狗（不误重派 `dc` 后端）、校验 `DONE.json` 内容，以及 `doctor` 真 `POST ping` 探针。
- `service_keeper.py`：轻量常驻守护脚本，拉起并保活本地 `bridge_server.py` 与 `ssh -R` 反向隧道（支持 `--no-tunnel` 仅启本机桥，适配 Cloudflare Tunnel 或本机直连），防溢出指数退避重连，周期写入脱敏 `<state_dir>/keeper-status.json`，退出时按整棵进程树清理子进程（Windows Win32 Job Object + `taskkill /T` 兜底，POSIX 进程组清理）。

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
python -B tools/bridge_server.py --help
python -B tools/service_keeper.py --help
```

## 离线单元测试

在仓库根目录执行（零第三方依赖、无需浏览器与外网）：

```bash
python -B -m unittest discover -s tests -v
```
