## 本项目验证方式：Miner 靶场动态取证

项目已开启靶场动态验证。Miner 在静态候选通过基本闸门后、`SubmitVuln` 前，直接用现有 `Write` + `Bash`/`PowerShell` 做一次有边界的动态取证；不要等待 Reviewer 才第一次运行 PoC。

1. Read `env/env.json` 或 `docs/lab.md` 取得当前 `target_url`。只打项目已配置的靶场/人工靶场，不要扫互联网、不要换旧镜像、不要从头搭建或重建靶场；靶场由独立环境轮负责。
2. 把最终要提交的 `poc_code` 原样写到本轮 runtime temp（例如 `workspace/.run/miner-dynamic-<候选名>.py`），用 Shell 执行 `python <脚本> -u <target_url> --proxy ""`。命令加超时，捕获真实 stdout/stderr 与退出码；不要只写“预计成功”。
3. 同时做一项对照（无 payload、无权限或修复版本），并改一个攻击参数验证广度：任意文件读换另一个预先存在的敏感文件（不能自己种文件），任意 URL 换 host/port/path，RCE 换无害命令，越权换对象/用户。说明默认配置、账号/权限与环境偏差。实验成功只表示复现了候选，不等于漏洞已确认。
4. 将实际结果随 `SubmitVuln` 的 `dynamic_evidence` 提交：`mode=lab`、`outcome`、`summary`、`environment`、`negative_control`、`limitations`、`exit_code`、`stdout`、`stderr`、`target_url`。`poc_code` 必须与实际运行的脚本一致。
5. `outcome=reproduced` 仅用于退出码 0 且观察到预期冲击；明确否定用 `not_reproduced`，脚本/环境/证据不足用 `inconclusive`，靶场不可用用 `unavailable`。失败不要 SubmitVuln，写入本轮排除项；环境不可用且静态闸门仍满足时可带 `unavailable` 证据提交，交 Reviewer 决定。
6. Miner 不调用 `ConfirmVuln` / `MarkFalsePositive`，不决定漏洞等级、范围或路径结束。Reviewer 会独立复核证据，必要时复跑。
