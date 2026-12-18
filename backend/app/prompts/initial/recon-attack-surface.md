项目 ID=${project_id}。审计对象：${target_kind_label}。${target_kind_hint}
源码在 src/。请开始独立的攻击面梳理会话。

先 Read docs/code-map.md 与 docs/auth.md，再交叉检查 src/ 中的源码、字节码、配置、启动脚本和部署描述，按系统提示写入 docs/attack-surface.md。
文档必须包含全部 12 节、攻击面总表、证据和待确认项；边调查边 Write，不要等全部查完才落盘。
若 docs/attack-surface.md 已存在，请在保留已有证据的基础上更新，不要直接清空。

只做攻击面枚举和关联，不做漏洞判定、利用验证或 PoC。需要计算包哈希时只用本地只读命令，不要执行目标程序或主动连接目标。
全部章节齐全并交叉核对后调用 FinishAttackSurface；仅 Write 文档不会结束本会话。
不要改写 code-map/auth，不要标入口或权重，不要处理扩展名、历史漏洞或提交漏洞。
