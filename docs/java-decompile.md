# Java 字节码查看与反编译

Agent 按当前审计线索，直接通过 Shell 定位并查看 Java 字节码。项目不提供 `ListBytecode`、`MarkBusinessJar` 或 `DecompileJava` 工具，也不运行后台反编译队列。

## 1. 工具分工

- `javap`：JDK 自带，查看类签名、字段、方法和字节码。
- CFR：项目内置，版本 0.152，位于 `tools/cfr/cfr-0.152.jar`，用于还原 Java 源码。
- Shell：按需发现 jar/class、查看归档内容、提取单个 class 并调用 `javap` / CFR。

运行环境需要 JDK 提供 `java` / `javap`，通过 `JAVA_HOME` 或 `PATH` 发现。Docker 应用镜像已安装 JDK 17 并内置 CFR。

## 2. 按需定位，不全量扫描

Agent 不需要一次性枚举 `src/` 下所有字节码文件。应从当前审计线索出发，例如依赖声明、类名、包名、配置或调用链：

```sh
# 按依赖或类名定位候选 jar（Bash 示例）
find src -type f \( -name '*.jar' -o -name '*.war' -o -name '*.ear' -o -name '*.class' \)

# 查看 jar 内类清单，不解压整个 jar
jar tf /absolute/path/app.jar
unzip -l /absolute/path/app.jar
```

业务包与第三方包由 Agent 综合判断，不按 jar 名硬判：

- `META-INF/MANIFEST.MF` 的 `Implementation-Title`、`Automatic-Module-Name` 等；
- `META-INF/maven/<group>/<artifact>/pom.properties`；
- 包名是否与项目业务包或源码引用一致；
- 是否同时包含业务类与第三方类（shaded/fat jar）；
- `pom.xml` / `build.gradle` 中的依赖坐标。

需要批量初筛时，Agent 可以在本轮 temp 中编写脚本读取 Manifest、Maven 元数据和包名前缀。脚本只读取归档内容，不执行 jar 中的代码。

## 3. Shell 使用方式

Agent 的系统提示会注入本轮 runtime temp、角色 workdir 和 CFR 绝对路径。常用方式：

```sh
# 查看单个类字节码
javap -classpath /absolute/path/app.jar -c -p -v -s com.example.Foo

# 只提取单个 class 到本轮 temp
cd /absolute/path/workspace/runtime/worker/temp/<round>
jar xf /absolute/path/src/lib/app.jar com/example/Foo.class

# 反编译单个 class
java -jar /absolute/path/tools/cfr/cfr-0.152.jar \
  /absolute/path/workspace/runtime/worker/temp/<round>/com/example/Foo.class \
  --outputdir /absolute/path/workspace/runtime/worker/temp/<round>/cfr \
  --silent true
```

也可以用 `unzip -p` 提取单个 class。Agent 应按类或包缩小范围，不需要默认反编译整个 jar。

## 4. 运行时目录与清理

```text
workspace/runtime/<role>/
  temp/
    round-<business_round_id>-run-<phase_run_id>-<invocation_id>/
  workdir/
```

- Shell 提取的 class、CFR 输出、javap 输出都写当前轮 `temp/`。
- `AgentLoop.run()` 在 `finally` 中删除当前轮 temp。
- 启动时清理遗留 temp，保留角色 `workdir/`。
- 重新导入源码时清空整个项目 `runtime/`。

## 5. 审计约束

- 反编译源码不写入 `FileWeight`，不再创建 `workspace/decompiled/` 或 `data/decompile.db`。
- 报告、Advisory、CVE 描述使用 `jar!class` 与关键源码/字节码片段，不引用轮末清理的临时路径。
- 无约束子 Agent 没有 Shell 权限；需要定位或反编译时应把类名或 jar 路径交给主 Agent。
