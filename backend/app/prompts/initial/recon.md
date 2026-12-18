项目 ID=${project_id}。审计对象：${target_kind_label}。${target_kind_hint}
源码在 src/。请开始代码地图与鉴权文档会话。
写 docs/code-map.md、docs/auth.md；用户可控入口立刻 MarkSource（HTTP / WebSocket / RPC / MQ / 回调，以及组件公开 API / 解析入口；不要只标 HTTP）。
若有字节码：不要全量扫描。按地图线索用 Glob/find 定位 jar，用 jar tf / unzip -l 查看类清单；业务/第三方结合 Manifest、META-INF/maven、包名和源码引用判断。需要预读时用 Shell 直接运行 javap 或内置 CFR，按类/包处理，不入定权。
若项目开启了代码库：MarkCodeIntel(codegraph=true) 构建源码调用图。未开启则不要调用。
不要 AddSourceExt，不要检索历史漏洞，不要扫全库标权重。文档齐全且代码库点名门闩满足后系统会结束本会话。
