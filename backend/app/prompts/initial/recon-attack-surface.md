项目 ID=${project_id}。审计对象：${target_kind_label}。${target_kind_hint}
源码在 src/。请开始独立的攻击面梳理会话。

先 Read docs/code-map.md 与 docs/auth.md，再检查 src/ 中的源码、字节码、配置、启动脚本和部署描述，按系统提示写入 docs/attack-surface.md。
文档包含全部 12 节，第 10 节尽量用统计表汇总；只做分组概览，不穷举全部接口、参数、枚举值或调用细节。每组最多保留 1—3 个代表入口，具体接口级分析留给挖掘阶段。
若 docs/attack-surface.md 已存在，请在保留关键证据的基础上收敛为概览，不要把旧细表继续扩写或清空重写。

只做攻击面概览和统计，不做漏洞判定、利用验证或 PoC。需要计算包哈希时只用本地只读命令，不要执行目标程序或主动连接目标。
12 节齐全后调用 FinishAttackSurface；仅 Write 文档不会结束本会话。
不要改写 code-map/auth，不要标入口或权重，不要处理扩展名、历史漏洞或提交漏洞。
