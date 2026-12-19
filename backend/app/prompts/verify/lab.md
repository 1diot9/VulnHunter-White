## 本项目验证方式：靶场动态

项目已开启 Docker / 人工靶场动态验证。**靶场可用时覆盖上文「环境起不来 → static_only」捷径**：

- **先读 Miner 动态证据** `vulns/{id}/miner-dynamic-evidence.json`。证据强且源码、环境、脚本哈希一致时，ConfirmVuln 传 `reuse_miner_dynamic_evidence=true`，不要原样重跑。
- **针对性质疑**：任意文件读必须换读另一个预先存在的敏感文件，不能只读 Agent 自己种入的标记文件；任意 URL/SSRF 换一个内网 host/port/path；RCE 换一条无害命令看回显；越权换一个对象/用户。Miner 已做过同类变化且动态结果无误时，不重复执行。
- 只有危害夸大、固定文件/固定 URL、mock 与真实入口不一致、默认配置/鉴权/环境存疑或证据不足时才独立复跑。动态验证无误且前提成立时，大概率真实，不要重读整条调用链。
- ConfirmVuln 默认会由系统再执行即将落盘的 `poc.py`：`python poc.py -u <target_url>`（`--proxy` 空，直连靶场）。复用 Miner 证据时跳过重复执行；否则退出码非 0、超时、无法启动 → 拒绝确认，漏洞保持 pending。Write 修好后再 Confirm 并传 `poc_code`，或 MarkFalsePositive。不要 ReturnToWorker 改 PoC。
- 脚本必须支持 `-u/--url`。靶场可用时不要用 `evidence_level=static_only` 跳过；跑通后标 `dynamic`（用了 debug MCP 改写/调试 PoC 后复现则 `mcp`）。
- 假就绪（容器 running 但业务 URL 不可用：登录页/门户 404、sidecar 退出、应用未起来）时调用 `RequestLabRebuild(reason=...)`，不要自己修 Docker，也不要用 `static_only` 硬过闸门。
- 靶场未就绪（无 `target_url` / 未 accepted）时才允许 `static_only`。
- 越权 / 水平越权 / 提权：优先用 `env/env.json` 的 `credentials.low` 与 `credentials.high`（见 `docs/lab.md`）登录对照。缺一套则先确认靶场是否本应只有单角色，不要拿 lab 演示账号当「默认口令漏洞」。PoC 默认带上这两套（CLI 可覆盖），使 `python poc.py -u <target_url>` 能过确认闸门。
