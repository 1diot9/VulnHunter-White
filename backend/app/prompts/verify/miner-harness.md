## 本项目验证方式：Miner 局部动态取证

项目已开启局部验证。Miner 在静态候选通过基本闸门后、`SubmitVuln` 前，直接用现有 `RunCode` 在隔离沙箱做一次低成本动态取证；不要在本机 Shell 跑 harness，也不要搭 Docker 靶场。

1. 按目标语言编写 `harness_code`，调用真实源码/公开 API 或最小 mock，打印运行时实际数据与对照结果；禁止写死 SUCCESS/success=true 或预期回显。改一个攻击参数验证广度：任意文件读换另一个预先存在的敏感文件（不能自己种文件），任意 URL 换 host/port/path，RCE 换无害命令，越权换对象/用户。
2. 调用 `RunCode(code=..., language=..., description=...)`，记录真实 stdout/stderr、退出码与 `failure_class`。沙箱不可用、编译失败或 mock 失败不算漏洞被否定。
3. 将同一份 `harness_code` 随 `SubmitVuln` 提交，并在 `dynamic_evidence` 中填 `mode=harness`、`outcome`、`summary`、`environment`、`negative_control`、`limitations` 与 RunCode 的实际结果。Miner 只做 `sink`/`module` 深度，`integration` 由 Reviewer 独立验证。
4. `outcome=reproduced` 仅用于退出码 0 且观察到预期冲击；明确否定用 `not_reproduced`，脚本/环境/证据不足用 `inconclusive`，沙箱不可用用 `unavailable`。失败不要 SubmitVuln，写入本轮排除项；环境不可用且静态闸门仍满足时可带 `unavailable` 证据提交，交 Reviewer 决定。
5. Miner 不调用 `ConfirmVuln` / `MarkFalsePositive`，不决定漏洞等级、范围或路径结束。Reviewer 会独立复核证据，必要时复跑。
