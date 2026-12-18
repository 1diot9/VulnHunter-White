# VulnHunter-White

**中文** | [English](README_EN.md)

仓库：[https://github.com/1diot9/VulnHunter-White](https://github.com/1diot9/VulnHunter-White)

特别感谢 [DeepAudit](https://github.com/lintsinghua/DeepAudit) 和 [AutoCVE](https://github.com/larlarua/AutoCVE) 这两个项目，给本项目提供了很多思路，尤其是前期开发时。

基于 LLM 的白盒漏洞挖掘 Agent。四条挖掘路径（启发式、快速扫描 Sink 回溯、历史漏洞绕过、无约束）+ Docker 靶场 / 局部 harness / 静态验证，支持互联网复现与攻击链串联。

导入 GitHub 仓库或源码 zip，经多角色流水线完成挖掘、审核与可选互联网验证。

**流水线概要**：Recon（代码地图/鉴权 → 攻击面梳理 → 扩展名 → 历史漏洞 → 文件定权）完成后开始挖掘；攻击面梳理为独立必跑小阶段，产出 `docs/attack-surface.md` 作为可复用的攻击面枚举基线，供四条挖掘路径的 Worker 与 Reviewer 核验、扩展或重新探索。创建时可勾选代码库（CodeGraph 源码图，默认关），开启后与 Recon 并列、地图 Agent 点名 CodeGraph 并构建完成后才挖掘 → 启发式 / 快速扫描 / 历史漏洞绕过 / 无约束扫描（至少一条）→ Reviewer（默认静态；可选靶场动态或局部 harness）→ 可选 Verifier（FOFA）与攻击链串联。

**设计文档**（架构、阶段设计、容错机制、创新点）：[`docs/DESIGN.md`](docs/DESIGN.md)

Windows 用根目录 `start.cmd` 启动。启动后按任意键可关闭启动窗口，前后端继续运行，需用 `stop.cmd` 停止。**Linux / macOS** 用 `sh start.sh` / `sh stop.sh`。

**Docker 发行版（可选）**：Windows 用 `docker\desktop\start.cmd`（Docker Desktop + WSL2）；Linux 用 `sh docker/desktop/start.sh`（Docker Engine）。停止用同目录 `stop.cmd` / `stop.sh`。详见 [Docker 一键启动（Windows / Linux）](#docker-一键启动)。

## 目录索引

- [功能简介](#功能简介)
- [成果展示](#成果展示)
- [环境要求](#环境要求)
  - [必需（启动前后端）](#必需启动前后端)
- [启动前要做的构建（必看）](#启动前要做的构建)
  - [1. 拿到源码](#1-拿到源码)
  - [2. 后端 Python 依赖](#2-后端-python-依赖startcmd--startsh-首次会做)
  - [3. 前端 Node 依赖](#3-前端-node-依赖startcmd--startsh-首次会做)
  - [4. 局部验证沙箱镜像（L1/L2 harness）](#4-局部验证沙箱镜像l1l2-harness要用局部验证时必做)
  - [5. 集成验证沙箱镜像（L3 integration）](#5-集成验证沙箱镜像l3-integration要用-l3-集成验证时必做)
  - [6. Debug MCP](#6-debug-mcp仅靶场动态--需要改写调试-poc-时)
  - [7. 快速扫描用的 Semgrep](#7-快速扫描用的-semgrep)
  - [8. 可选环境变量](#8-可选环境变量)
- [Docker 一键启动（Windows / Linux）](#docker-一键启动)
- [一键启停](#一键启停)
  - [首次打开：设置页](#首次打开设置页)
- [手动启动](#手动启动)
  - [后端](#后端)
  - [前端](#前端)
- [按功能可选](#按功能可选)
- [常见启动问题](#常见启动问题)
- [单元测试](#单元测试)
- [能力概览](#能力概览)
- [仓库目录](#目录)
- [设计文档](#设计文档)
- [许可证](#许可证)

## 功能简介

VulnHunter-White 的特点：

- 支持**赏金 / 全量 / 自定义**三种挖掘模式
- 支持**Web 应用 / 组件库 / 混合**三种审计对象（`target_kind`，与挖掘模式正交）
- 独立且始终启用的**攻击面梳理**：位于地图/鉴权之后、扩展名之前，产出包含 12 节的 `docs/attack-surface.md`，须调用 `FinishAttackSurface` 校验文档结构；文档是可复用的枚举基线，Worker 与 Reviewer 可核验、扩展或重新探索，不是完整性约束
- 创建页「模式选择」弹窗里勾选要挖的**漏洞类别**：默认选择前台漏洞（无需认证即可匿名利用），且必须包含前台；可追加后台漏洞（需登录且账号无法自行注册）。未勾选的类别不挖、不提交、不确认
- 无约束扫描维护**事实-意图图**，按规划轮 / 审计轮持续记录事实、开放意图与排除项；可派出最多 2 个隔离上下文的只读子 Agent 并行调查
- 模型商端点可单独设置上下文窗口，留空继承全局默认；全局默认 300K，压缩触发比例默认 75%，窗口以 K 为单位且支持三位小数；故障换路后按新端点窗口重新估算
- 项目详情与设置页提供分栏目录导航；项目漏洞使用列表 + 模态详情，批量操作默认作用于全部或勾选范围
- 设置页新增 **Agent / 工具目录**：查看模型槽、工具 ACL、参数与共享提示词，可覆盖或恢复基础系统提示词
- 支持**靶场动态**、**局部 harness**、**纯静态**三种审核验证方式
- 可选 **FOFA 互联网验证**与 **Human-in-the-loop** 确认
- 挖掘与审核结束后可选**攻击链串联**
- 项目详情可将勾选的产出对照历史漏洞与最新源码去重（已公开或已修复）
- 设置页可配**模型商池**；每项目可设 Token 用量上限；发现仓库可按提示词搜索或从公开 GHSA 筛选
- 漏洞产出含**产出日历**、中文报告 / Advisory / CVE JSON

创建任务页面：通过 GitHub 链接或上传 zip 开始审计，支持设定最大Token用量。

![image-20260824113345879](./assets/image-20260824113345879.png)

![image-20260827160028278](./assets/image-20260827160028278.png)

![创建任务（续）](assets/1787305131954-fd22d7db-8af2-4dff-9113-636109d3a476.png)

任务详情页面：SSE 实时日志、阶段报告、运行中动态配置。阶段日志、阶段报告与本项目漏洞统一为左侧目录、右侧内容区；漏洞通过列表点击打开模态详情，批量去重和下载默认作用于全部，勾选后仅作用于勾选范围。允许实时注入用户指令；各小阶段可接续或新开，无约束扫描为停止 / 启动，并可在新标签页打开事实意图图。

![image-20260824113529865](./assets/image-20260824113529865.png)

![image-20260824113549690](./assets/image-20260824113549690.png)

![image-20260827160150510](./assets/image-20260827160150510.png)

互联网验证确认页面：对可能产生危害的漏洞进行人工干预。

![验证确认](assets/1787235668376-78ad9df1-71fe-44f4-bd3b-0a7d52e77349.png)

漏洞产出页面：验证形式（静态 / 动态 / 局部）、权限（前台 / 后台）、互联网复现情况。报告支持普通格式、advisory格式、CVE Json格式。可追问报告。产出日历按日统计已确认与误报。

![漏洞列表](assets/1787235300999-a0e85751-d9ae-4b53-8d2e-2d1a51906b97.png)

![image-20260824113233175](./assets/image-20260824113233175.png)

![image-20260824113203107](./assets/image-20260824113203107.png)

容器管理页面：监测动态复现时启动的容器。

![容器管理](assets/1787235734952-1d7d6474-e228-4a30-857c-4d83e64b4b9d.png)

设置页面：按分区展示 Chat Completions / OpenAI Responses / Anthropic Messages、模型商池、自定义挖掘提示词、日志清理等配置。全局默认上下文窗口以 K 为单位（默认 300K），可设置统一压缩触发百分比（默认 75%），并允许单个端点覆盖窗口；无约束扫描可设置子 Agent 默认模型与最大轮次（0 为不限制，默认 0；正数限制在 4–40，模型留空跟随主 Agent）。Agent / 工具目录可查看角色、模型槽、工具参数与提示词共享关系，并覆盖或恢复基础系统提示词。

![image-20260827160330224](./assets/image-20260827160330224.png)

![设置页](assets/1787235801542-2f2bbf74-a406-4b01-9873-4ea0ca2114ef.png)

发现仓库页面：可按用户提示词搜索 GitHub 仓库，也可从公开 GHSA 筛可审计仓；会排除官方演示、示例工程和学习用项目。已创建与可创建分开列出，支持单条或一键移除。搜索默认限时 600 秒，超过 5 个时每多 1 个加 60 秒；超时会说明原因并保留已找到的仓库。

## 成果展示

| 仓库名称                          | 漏洞编号                                                     | 漏洞类型     | CVSS评分 |
| --------------------------------- | ------------------------------------------------------------ | ------------ | -------- |
| udecode/plate                     | [GHSA-5pmq-h882-6g62](https://github.com/udecode/plate/security/advisories/GHSA-5pmq-h882-6g62) | XML注入      | 6.1      |
| udecode/plate                     | [GHSA-fm23-57g4-6m2p](https://github.com/udecode/plate/security/advisories/GHSA-fm23-57g4-6m2p) | XSS          | 5.4      |
| udecode/plate                     | [GHSA-qrfj-mgw8-j9c6](https://github.com/udecode/plate/security/advisories/GHSA-qrfj-mgw8-j9c6)/CVE-2026-88976 | XSS          | 6.1      |
| udecode/plate                     | [GHSA-vjm2-6pxg-8vm8](https://github.com/udecode/plate/security/advisories/GHSA-vjm2-6pxg-8vm8) | XSS          | 6.1      |
| udecode/plate                     | [GHSA-q8r4-6wh4-76hm](https://github.com/udecode/plate/security/advisories/GHSA-q8r4-6wh4-76hm) | RCE          | High     |
| udecode/plate                     | [GHSA-6gwv-m56p-wc8m](https://github.com/udecode/plate/security/advisories/GHSA-6gwv-m56p-wc8m) | 鉴权缺失     | 6.9      |
| udecode/plate                     | [GHSA-2q2r-jqh4-grp3](https://github.com/udecode/plate/security/advisories/GHSA-2q2r-jqh4-grp3) | 鉴权缺失     | 6.9      |
| udecode/plate                     | [GHSA-p8g2-cf33-p28j](https://github.com/udecode/plate/security/advisories/GHSA-p8g2-cf33-p28j) | DoS          | 6.5      |
| udecode/plate                     | [GHSA-r3c4-jjfg-3vvx](https://github.com/udecode/plate/security/advisories/GHSA-r3c4-jjfg-3vvx) | XSS          | 6.1      |
| filebrowser/filebrowser           | [GHSA-448h-jr2h-3vhp](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-448h-jr2h-3vhp)/CVE-2026-90928 | DoS          | 7.1      |
| http4s/http4s                     | [GHSA-gq9p-f254-h286](https://github.com/http4s/http4s/security/advisories/GHSA-gq9p-f254-h286) | DoS          | 7.5      |
| http4s/http4s                     | [GHSA-3q2f-8v8m-249p](https://github.com/http4s/http4s/security/advisories/GHSA-3q2f-8v8m-249p) | DoS          | 8.2      |
| http4s/http4s                     | [GHSA-3jm4-mm2v-96qj](https://github.com/http4s/http4s/security/advisories/GHSA-3jm4-mm2v-96qj) | DoS          | 7.5      |
| http4s/http4s                     | [GHSA-gw3w-mpf8-v247](https://github.com/http4s/http4s/security/advisories/GHSA-gw3w-mpf8-v247) | DoS          | 7.5      |
| http4s/http4s                     | [GHSA-h2xv-5x52-7qvw](https://github.com/http4s/http4s/security/advisories/GHSA-h2xv-5x52-7qvw) | DoS          | 7.5      |
| http4s/http4s                     | [GHSA-3p4m-6fv5-mjq7](https://github.com/http4s/http4s/security/advisories/GHSA-3p4m-6fv5-mjq7) | DoS          | 7.5      |
| http4s/http4s                     | [GHSA-g7xf-9x49-v632](https://github.com/http4s/http4s/security/advisories/GHSA-g7xf-9x49-v632) | DoS          | 7.5      |
| getgrav/grav                      | [GHSA-59qm-58v5-gvc5](https://github.com/getgrav/grav/security/advisories/GHSA-59qm-58v5-gvc5) | 沙箱逃逸     | 7.1      |
| netty/netty                       | [GHSA-q9pg-8h3j-8hvm](https://github.com/netty/netty/security/advisories/GHSA-q9pg-8h3j-8hvm) | HTTP路由绕过 | 6.5      |
| YunaiV/ruoyi-vue-pro              | NCC-2026-08501                                               | XSS          | 6.9      |
| jetty/jetty.project               | NCC-2026-08747                                               | DoS          | 8.2      |
| avwo/whistle                      | NCC-2026-08849                                               | 原型链污染   | 7.8      |
| avwo/whistle                      | NCC-2026-08910                                               | RCE          | 9.3      |
| avwo/whistle                      | NCC-2026-09065                                               | 任意文件写   | 9.3      |
| alibaba/druid                     | NCC-2026-09245                                               | XSS          | 6.0      |
| vuejs/devtools                    | NCC-2026-09794                                               | RCE          | 7.3      |
| vuejs/devtools                    | NCC-2026-09797                                               | RCE          | 7.5      |
| vuejs/devtools                    | NCC-2026-09800                                               | RCE          | 8.7      |
| vuejs/devtools                    | NCC-2026-09857                                               | 原型链污染   | 8.8      |
| vuejs/devtools                    | NCC-2026-09876                                               | 未授权访问   | 8.7      |
| 蓝凌EKP                           | NCC-2026-10030                                               | 信息泄露     | 6.9      |
| 蓝凌EKP                           | NCC-2026-10032                                               | 认证绕过     | 6.9      |
| xorbitsai/inference               | NCC-2026-10126                                               | 认证绕过+RCE | 9.3      |
| firefly-iii/firefly-iii           | [GHSA-3wcx-g7jc-h9vc](https://github.com/firefly-iii/firefly-iii/security/advisories/GHSA-3wcx-g7jc-h9vc) | 越权         | 7.1      |
| vllm-project/vllm                 | [GHSA-5fj9-pfhr-6j48](https://github.com/vllm-project/vllm/security/advisories/GHSA-5fj9-pfhr-6j48) | DoS          | 5.9      |
| librenms/librenms                 | [GHSA-ffjc-4fr5-47c6](https://github.com/librenms/librenms/security/advisories/GHSA-ffjc-4fr5-47c6) | XSS          | Low      |
| AsyncHttpClient/async-http-client | [GHSA-qjr7-w8pj-pmv9](https://github.com/AsyncHttpClient/async-http-client/security/advisories/GHSA-qjr7-w8pj-pmv9) | 会话固定     | 4.0      |
| AsyncHttpClient/async-http-client | [GHSA-2jwh-9rmr-j4xf](https://github.com/AsyncHttpClient/async-http-client/security/advisories/GHSA-2jwh-9rmr-j4xf) | 认证不当     | 6.8      |

完整漏洞成果清单详见 [CVELIST.md](./CVELIST.md)。


其他师傅的成果反馈：

| Github主页                   | 仓库名称     | 漏洞编号            | 漏洞类型     | CVSS |
| ---------------------------- | ------------ | ------------------- | ------------ | ---- |
| https://github.com/movon-ava | getgrav/grav | GHSA-mwjj-r7vm-pgqm | 权限提升     | 8.8  |
| https://github.com/movon-ava | getgrav/grav | GHSA-pg8v-xw58-frq8 | 敏感文件泄露 | 7.5  |



## 环境要求

**只打开 UI、做静态审核**时，装「必需」即可。靶场动态、局部验证、快速扫描、代码库、Verifier 等按功能再装，不必一次全装；明细见启动节之后的 [按功能可选](#按功能可选)。

### 必需（启动前后端）

| 软件 | 版本 | 说明 |
| --- | --- | --- |
| 操作系统 | Windows 10 / 11，或 Linux / macOS | Windows：`start.cmd`。Linux/macOS：`sh start.sh`（POSIX `sh`，不依赖 bash） |
| Python | **3.11+**（推荐 **3.12** 64-bit） | Windows 需能执行 `python`（勾选 PATH，带 `venv`）。Unix 优先 `python3`。Debian/Ubuntu 另装 `python3-venv` |
| Node.js | **20 LTS**（最低 18） | 需能执行 `node`、`npm`；前端 Vite 6 需要较新 Node |
| Git | 2.x | 从 GitHub 导入仓库时 `git clone --depth 1`（Windows 会带 `core.longpaths`，避免 XWiki 等深层路径 `Filename too long`）；只上传 zip 也可不装，但建议装上 |
| 空闲端口 | **16780**、**15173** | 后端 API / 前端开发服务器；被占用时用 `--backend-port` / `--frontend-port` 换端口，或先 `stop.cmd` / `sh stop.sh` |
| LLM 接口 | 兼容 OpenAI Chat Completions、OpenAI Responses 或 Anthropic Messages | 启动后在设置页填 Base URL、API Key、模型；没有模型无法跑 Agent |

启动前在仓库外任意终端确认：

```bat
python --version
node --version
npm --version
git --version
```

Linux / macOS 把第一行换成 `python3 --version`。Windows 上 `python` 应打印 `3.11` 或 `3.12`，不要落到 Windows Store 的占位 `python.exe`（那种会弹安装商店而建不成 venv）。

## 启动前要做的构建

`start.cmd` / `start.sh` **只会**在首次运行时创建后端 venv、`pip install` 和前端 `npm install`。下面几项**不会**自动做，按你要用的功能提前做完。

### 1. 拿到源码

```bat
git clone https://github.com/1diot9/VulnHunter-White.git
cd VulnHunter-White
```

### 2. 后端 Python 依赖（`start.cmd` / `start.sh` 首次会做）

手动做一次也可以，便于提前暴露缺 Python / pip 问题。

Windows：

```bat
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
cd ..
```

Linux / macOS：

```sh
cd backend
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cd ..
```

### 3. 前端 Node 依赖（`start.cmd` / `start.sh` 首次会做）

```bat
cd frontend
npm install
cd ..
```

国内网络慢时，`start.cmd` / `start.sh` 的后端依赖默认使用 `https://pypi.tuna.tsinghua.edu.cn/simple`（可用 `VULNHUNTER_PIP_INDEX_URL` 覆盖；失败会回退默认源），前端依赖默认使用 `https://registry.npmmirror.com`。手动安装也可：

```bat
cd frontend
npm install --registry=https://registry.npmmirror.com
```

### 4. 局部验证沙箱镜像（L1/L2 harness，要用「局部验证」时必做）

用于 **L1（函数/mock）** 与 **L2（模块链）** 的 `RunCode` harness。Docker 启动后，在仓库根目录：

```bat
scripts\build-sandbox.cmd
```

Linux / macOS：`sh scripts/build-sandbox.sh`。

等价于：

```bat
docker build -t vulnhunter/sandbox:latest docker/sandbox
```

成功后 `docker images` 里应有 `vulnhunter/sandbox:latest`。镜像含 Python / PHP / Node / Ruby / Go / JDK / Bash / **gcc（C）**，没有 rustc / g++。镜像不存在时局部验证无法起 harness 沙箱，会退回静态。已构建过旧镜像的，改 Dockerfile 后需重新执行上面的构建。

### 5. 集成验证沙箱镜像（L3 integration，要用 L3 集成验证时必做）

用于 **L3 集成验证**：在容器内临时安装依赖、起 `127.0.0.1` 上的 loopback 服务并跑 `poc.py`；通过后证据升为**动态验证**（无需 Docker 靶场镜像）。仅做 L1/L2 可不构建本镜像。

Docker 启动后，在仓库根目录：

```bat
scripts\build-integration-sandbox.cmd
```

Linux / macOS：`sh scripts/build-integration-sandbox.sh`。

等价于：

```bat
docker build -t vulnhunter/integration-sandbox:latest docker/integration-sandbox
```

成功后 `docker images` 里应有 `vulnhunter/integration-sandbox:latest`。镜像不存在时 L3 无法走沙箱路径；若已在 `data/projects/{id}/env/env.json` 配置 loopback 的 `local_service_url`，可退回本机跑 `poc.py`（仍须 `127.0.0.1` / `localhost`）。

### 6. Debug MCP（仅靶场动态 + 需要改写/调试 PoC 时）

源码在 `tools/mcp/`，路径相对仓库根。未构建时 Reviewer 仍走普通动态（当前 HTTP PoC + docker exec）。PoC 由 Reviewer 收口；只有缺失、跑不通或复现失败且需自己改写时才 attach。详见 `tools/mcp/README.md`。

**Java**（JDK 17+、Maven 3.6+）：

```bat
cd tools\mcp\java-debug
mvn package
```

需要生成 `target\java-debug-mcp-0.1.0-SNAPSHOT-all.jar`。没有这个 jar 时 Java MCP 不可用。

**Node**：

```bat
cd tools\mcp\node-debug
npm install
```

运行时由后端以 `npx tsx src/index.ts` 拉起，需能访问 npm 以获取 `tsx`。

**Python**（装进**后端 venv**，因为启动脚本会用这个解释器跑后端）：

```bat
backend\.venv\Scripts\pip.exe install mcp debugpy
```

Linux / macOS：`backend/.venv/bin/pip install mcp debugpy`。

或：

```bat
backend\.venv\Scripts\pip.exe install -e tools\mcp\python-debug
```

Unix：`backend/.venv/bin/pip install -e tools/mcp/python-debug`。

可用环境变量覆盖 MCP 目录：`VULNHUNTER_MCP_JAVA` / `VULNHUNTER_MCP_NODE` / `VULNHUNTER_MCP_PYTHON`（相对仓库根或绝对路径）。构建产物（`target/`、`node_modules/`、`dist/`）不要提交。

### 7. 快速扫描用的 Semgrep

二选一即可：

- 本机安装 `semgrep`，保证 `semgrep --version` 可用；或
- 安装并启动 Docker，预先拉取镜像（体积较大，需能访问镜像仓库）：

```bat
scripts\pull-semgrep.cmd
```

Linux / macOS：`sh scripts/pull-semgrep.sh`。

等价于 `docker pull returntocorp/semgrep:latest`。不预拉也可以：首次跑快速扫描时会自动拉取同一镜像。

### 8. 可选环境变量

可将 `.env.example` 复制为仓库根或 `backend/.env`。监听端口给 `start.cmd` / `start.sh` 用；设置页保存过代理 / FOFA 后以设置为准，**尚未保存过**时才用代理 / Key 变量回退。不要把真实 Key 写进仓库。

软件更新模式通过 `VULNHUNTER_APP_UPDATE_MODE` 配置，默认 `user`：不受影响的本地改动会保留，可能被覆盖的文件须在设置页确认，确认后改动备份至 `git stash`。设为 `development` 时，已跟踪文件有未提交改动便禁止更新。修改 `.env` 后重启服务生效。Git 忽略的文件不会自动覆盖；如阻碍更新，请手动处理。

```
# VULNHUNTER_ACCESS_TOKEN=
# VULNHUNTER_PORT=16780
# VULNHUNTER_FRONTEND_PORT=15173
# VULNHUNTER_HOST=127.0.0.1
VULNHUNTER_HTTP_PROXY=
VULNHUNTER_HTTPS_PROXY=
VULNHUNTER_CHAT_PROXY=
VULNHUNTER_FOFA_KEY=
GITHUB_TOKEN=
# VULNHUNTER_CODEGRAPH_PATH=
```

`VULNHUNTER_ACCESS_TOKEN` 为全局访问令牌：配置后打开前端需先输入才能查看数据或调用功能；也可在设置页用当前令牌修改（修改后以设置为准）。未配置则不启用入口闸门。`OPENAI_API_KEY` 也可作回退，日常请在设置页填写。`VULNHUNTER_HOST` 默认 `127.0.0.1`（仅本机）；局域网访问设 `0.0.0.0` 或启动时加 `--lan`。

## Docker 一键启动

应用跑在 Linux 容器里，通过挂载 `docker.sock` 在宿主引擎上构建并运行局部验证沙箱（DooD）。**不**自动搭建被测应用的 Docker 靶场；验证方式为关闭 / 局部验证 / **人工靶场**。本机根目录 `start.cmd` / `start.sh` 仍可使用完整靶场动态。

要求：

- **Windows**：Docker Desktop 已安装并正在运行（托盘可见，WSL2 后端）
- **Linux**：Docker Engine + Compose v2 插件已安装并正在运行（`sudo systemctl start docker`）；当前用户能无交互执行 `docker version` / `docker compose`（加入 `docker` 组后重新登录，不要用 sudo 起本脚本）
- 磁盘与网络足够：首次会构建应用镜像，并在缺镜像时构建 `vulnhunter/sandbox`、`vulnhunter/integration-sandbox`（可能十几分钟）
- 挂载套接字等于把宿主 Docker 权限交给该容器，仅建议本机自用

**Windows**（在任意目录执行均可）：

```bat
docker\desktop\start.cmd
```

停止：

```bat
docker\desktop\stop.cmd
```

**Linux**：

```sh
sh docker/desktop/start.sh
```

停止：

```sh
sh docker/desktop/stop.sh
```

浏览器打开 `http://127.0.0.1:16788`（前后端同端口；静态 UI 由 FastAPI 托管）。

说明：

- 数据目录仍是仓库根下的 `data/`（与本机启动共用）。Linux 下容器按当前用户 uid 运行，避免 `data/` 变成 root 所有
- 人工靶场可填 `http://127.0.0.1:<端口>`，容器内会改写为 `host.docker.internal`（Linux 通过 `host-gateway` 注入）
- 默认端口 **16788**（与本机 `start.cmd` / `start.sh` 的 16780 错开，可并行）；可用环境变量 `VULNHUNTER_PORT` 覆盖
- amd64 / arm64 均可构建应用镜像。Rootless Docker 会尝试 `$XDG_RUNTIME_DIR/docker.sock`；SELinux Enforcing 时启动脚本会给数据盘加 `:z` 并关闭容器 MCS 标签
- macOS Docker Desktop 也可试 `sh docker/desktop/start.sh`；未作为第一期验收平台

## 一键启停

**Windows**（仓库根目录双击，或 CMD）：

```bat
start.cmd
```

**Linux / macOS**：

```sh
sh start.sh
```

若已 `chmod +x start.sh`，也可 `./start.sh`。脚本是 POSIX `sh`，macOS 自带 `/bin/sh` 即可，不必装 bash。

- 启动后端 `http://127.0.0.1:16780` 与前端 `http://127.0.0.1:15173`（避开常见的 8000 / Vite 5173）；默认只绑本机
- 局域网访问：`start.cmd --lan` 或 `start.cmd --host 0.0.0.0`（Unix：`sh start.sh --lan`），也可设环境变量 `VULNHUNTER_HOST=0.0.0.0`
- 可用 `start.cmd --backend-port 19000 --frontend-port 19001`（Unix：`sh start.sh --backend-port 19000 --frontend-port 19001`）或环境变量 `VULNHUNTER_PORT` / `VULNHUNTER_FRONTEND_PORT` 换端口
- 首次自动建 `backend/.venv`、安装 Python 依赖、在 `frontend` 执行 `npm install`
- 默认不热更新；改后端代码时用 `start.cmd --reload` 或 `sh start.sh --reload`
- 启动前会先停掉本仓库上一份实例。若目标端口仍被**其他程序**占用，脚本直接报错退出，不会自动改端口
- 约 45 秒内检测所选端口是否在听；超时会提示去看日志，不一定是失败
- Unix 会把 PID 写到 `data/run/backend.pid`、`data/run/frontend.pid`；本次端口写入 `data/run/ports.env` 供 `stop` 使用

停止：

```bat
stop.cmd
```

```sh
sh stop.sh
```

Windows 按窗口标题结束进程，并释放上次记录的端口（以及默认 16780 / 15173）；Linux/macOS 按 PID 文件 + 端口结束。

日志：`data/logs/backend-YYYY-MM-DD.log`、`data/logs/frontend-YYYY-MM-DD.log`（按本地日期分文件，跨天自动切换）。端口一直没起来时先看当天这两份文件。

启动成功后浏览器打开 **http://127.0.0.1:15173** 。API 文档：http://127.0.0.1:16780/docs 。

### 首次打开：设置页

不配模型就无法创建并跑审计项目。若配置了全局访问令牌（`.env` 的 `VULNHUNTER_ACCESS_TOKEN` 或设置页），打开 UI 后需先输入令牌。然后到「设置」：

1. 选择**全局接口协议**：OpenAI **Chat Completions**（默认）、OpenAI **Responses** 或 **Anthropic Messages**。每个模型商端点可单独覆盖协议，未选则跟随全局
2. 填写 **API Base URL**、**API Key**、默认**模型**（可先点拉取模型列表再保存）
3. 可选：GitHub PAT（私有仓、提高 GHSA / Issues 限额）
4. 若要开 Verifier：再填 **FOFA Key**（也可用 `VULNHUNTER_FOFA_KEY`）
5. 可选：出站 HTTP 代理、Chat 代理；留空则直连，不再默认走 `10808`

保存后再新建审计项目。

## 手动启动

一键脚本不可用，或要分开调试前后端时用。先完成上文「启动前要做的构建」里的第 2、3 步；要用局部验证时再构建第 4、5 步的沙箱镜像。

### 后端

Windows：

```bat
cd backend
.venv\Scripts\activate
uvicorn app.main:app --reload --reload-dir app --timeout-graceful-shutdown 2 --host 127.0.0.1 --port 16780
```

Linux / macOS：

```sh
cd backend
. .venv/bin/activate
uvicorn app.main:app --reload --reload-dir app --timeout-graceful-shutdown 2 --host 127.0.0.1 --port 16780
```

`--timeout-graceful-shutdown 2` 不要去掉：SSE 长连接会让热加载卡在 Waiting for connections to close。

### 前端

```bat
cd frontend
npm run dev
```

开发服务器把 `/api` 代理到 `127.0.0.1:16780`（可用 `VULNHUNTER_PORT` 覆盖），请同时开着后端。手动换前端端口时设 `VULNHUNTER_FRONTEND_PORT` 或 `npm run dev -- --port 15173 --strictPort`。

## 按功能可选

按你要用的功能装，不必一次全装。只开 UI、做静态审核时，[环境要求](#环境要求) 里的「必需」即可。

| 功能 | 需要 | 没有时的行为 |
| --- | --- | --- |
| 从 GitHub 导入公开仓 | Git | 导入失败 |
| 导入私有仓 / 提高 GHSA、Issues 配额 | 设置页 **GitHub PAT** | 公开仓仍可 clone；GitHub API 更容易撞匿名限额 |
| 靶场动态验证（Reviewer 搭 Docker 靶场并跑 `poc.py`） | **Docker** 已启动（Desktop 或 Linux 引擎），且能执行 `docker version` | 环境轮会 skip；靶场不可用时无法按动态证据确认 |
| 局部验证（L1/L2：沙箱跑 harness） | Docker + [第 4 步](#4-局部验证沙箱镜像l1l2-harness要用局部验证时必做) 构建的 `vulnhunter/sandbox:latest` | 退回静态，不因此判误报 |
| 局部验证 L3 集成验证（起 loopback 服务并跑 `poc.py`，通过后升为动态证据） | Docker + [第 5 步](#5-集成验证沙箱镜像l3-integration要用-l3-集成验证时必做) 构建的 `vulnhunter/integration-sandbox:latest` | 无法自动跑 L3；可写 `env/env.json` 的 `local_service_url` 走本机 fallback |
| 快速扫描（Semgrep → Sink 回推） | 本机 `semgrep` **或** Docker + `returntocorp/semgrep:latest`（`scripts\pull-semgrep.cmd` / `sh scripts/pull-semgrep.sh`） | 该路径无法跑 |
| 代码库（调用图查询） | 创建项目时勾选；本机 `codegraph`，或设置页路径 / env | 未勾选则不建图、不占磁盘，挖掘只等侦察。勾选后由地图 Agent `MarkCodeIntel(codegraph=true)` 构建 CodeGraph；缺失工具会自动装到 `data/tools/codegraph`；失败则降级为 Read/Grep，不阻塞挖掘 |
| Java 字节码查看 / 反编译 | **JDK**（`java` + `javap`，通过 `JAVA_HOME` / `PATH` 发现）；CFR 已内置在 `tools/cfr/` | 无源码 class/jar 无法查看；不影响纯源码项目 |
| Verifier（FOFA 互联网复测） | 设置页 **FOFA Key**（或环境变量 `VULNHUNTER_FOFA_KEY`） | 验证轮会 skip |
| 出站走代理（WebSearch / GitHub / FOFA） | 设置页 HTTP 代理，或 `.env` 里 `VULNHUNTER_HTTP_PROXY` | 直连；连不上时代理会自动改直连 |
| Chat 走代理 | 设置页 Chat 代理，或 `VULNHUNTER_CHAT_PROXY` | Chat 默认直连，与工具代理分开 |
| 全局访问令牌 | `.env` 的 `VULNHUNTER_ACCESS_TOKEN`，或设置页 | 未配置则不启用入口闸门，打开即可用 |
| Java 靶场改写 PoC 时用 debug MCP | **JDK 17+**、**Maven 3.6+**，并 `mvn package` | 仍可用 HTTP PoC + `docker exec`，只是不能 attach Java 调试器 |
| Node 靶场 debug MCP | 已装 Node；在 `tools/mcp/node-debug` 执行 `npm install` | 同上，走普通动态 |
| Python 靶场 debug MCP | 在后端 venv 中安装 `mcp`、`debugpy` | 同上 |

Docker 相关功能还要求：

- Docker **正在运行**（Windows / Mac 上为 Docker Desktop 托盘已启动；Linux 上为 docker 服务已起来），不只是装过。Windows 上通常走 WSL2 后端。
- 当前用户能无交互执行 `docker ps`（不必每次 sudo / 管理员密码）。
- 磁盘留足空间：harness / integration 沙箱镜像、Semgrep 镜像、以及每个审计项目自建的 lab 镜像都会占空间。

构建步骤见 [启动前要做的构建](#启动前要做的构建)（沙箱镜像、Debug MCP、Semgrep）。

## 常见启动问题

| 现象 | 处理 |
| --- | --- |
| `python` 不是内部或外部命令 / 打开微软商店 | 安装 64-bit Python 3.12，勾选 PATH；关掉应用执行别名里的 `python.exe` |
| Unix：`need Python 3.11+` | 安装 3.11/3.12；Debian/Ubuntu：`sudo apt install python3 python3-venv python3-pip`；macOS：`brew install python@3.12` |
| `creating backend venv` 失败 | 确认 `python -m venv --help` / `python3 -m venv --help` 可用；杀毒软件不要锁 `backend/.venv` |
| `npm` 失败或极慢 | 换 Node 20 LTS；用 npmmirror；删掉不完整的 `frontend/node_modules` 再装 |
| `error: backend/frontend port … is still in use` | 目标端口被其他程序占用。换端口：`start.cmd --backend-port N --frontend-port N` |
| `warn: ports not ready` | 看 `data/logs/`；常见是旧进程没退干净，先 `stop.cmd` / `sh stop.sh` |
| 页面能开但接口全失败 | 后端没起来，或前端端口与 Vite 代理用的 `VULNHUNTER_PORT` 不一致 |
| GitHub 导入失败 | 确认 `git` 在 PATH；私有仓填 PAT；公司代理填设置页 HTTP 代理。若报 `Filename too long`，更新后重试即可（clone 已开 `core.longpaths`） |
| 靶场 / 容器页提示 docker unavailable | 打开 Docker Desktop 或启动 docker 服务，等引擎就绪后再试 `docker ps` |
| Docker 版 Linux：`permission denied` 访问 docker.sock | 把用户加入 `docker` 组后重新登录：`sudo usermod -aG docker $USER`；不要用 sudo 跑 `start.sh` |
| Docker 版 Linux：SELinux 拒绝挂载 | 用 `sh docker/desktop/start.sh`（Enforcing 时会加 `:z` 与 `label:disable`） |
| 局部验证说 harness 镜像不存在 | 执行 `scripts\build-sandbox.cmd` 或 `sh scripts/build-sandbox.sh` |
| L3 集成验证说 integration 镜像不存在 | 执行 `scripts\build-integration-sandbox.cmd` 或 `sh scripts/build-integration-sandbox.sh`；或配置 `env/env.json` 的 `local_service_url` |
| 快速扫描报未找到 semgrep | 安装本机 semgrep，或启动 Docker 后执行 `scripts\pull-semgrep.cmd` / `sh scripts/pull-semgrep.sh` |
| Java MCP 无效果 | 确认已 `mvn package` 且 jar 存在；`java -version` 为 17+ |
| `/bin/sh^M: bad interpreter` 或 `\r: command not found` | 脚本被存成了 CRLF。仓库已设 `*.sh text eol=lf`；执行 `git add --renormalize '*.sh'` 后再检出，或 `sed -i 's/\r$//' start.sh stop.sh scripts/*.sh` |

## 单元测试

Windows：

```bat
cd backend
.venv\Scripts\activate
pip install -r requirements.txt
pytest
```

或运行 `scripts\run-tests.cmd`。

Linux / macOS：

```sh
cd backend
. .venv/bin/activate
pip install -r requirements.txt
pytest
```

或 `sh scripts/run-tests.sh`。覆盖：漏洞类型、看门狗、上下文压缩/429 识别、沙箱、入库索引、工具 ACL/门闩、API、环境端口重映射、事实意图图、隔离子 Agent、漏洞类别闸门、端点上下文窗口与旧库兼容等。

## 能力概览

阶段细节、工具 ACL、容错与评级见 [`docs/DESIGN.md`](docs/DESIGN.md)。

| 面 | 内容 |
| --- | --- |
| 审计范围 | 凡 Web 项目均可审计（不限语言） |
| 项目与挖掘配置 | 创建时选择赏金（默认）/ 全量 / 自定义模式，并在「模式选择」弹窗里勾选漏洞类别（默认仅前台漏洞，且必须包含前台，可追加后台；NULL 的旧项目按两类处理，运行中也可改、下一轮生效）；勾选挖掘路径：启发式（默认开，可开轻量版只挖权重 100）、快速扫描（默认关）、历史漏洞绕过（默认关）、无约束扫描（默认关），至少开一条。每项目可单独选模型，不选则用设置页全局模型；可设 Token 用量上限；可粘贴或上传文本作为 Worker 额外人工提示。发现仓库页可填提示词优先按意图搜仓，留空则从公开 GHSA 筛，并排除演示/学习项目；可单条或一键移除候选。搜索默认 600 秒，超过 5 个时每多 1 个加 60 秒。GitHub 项目从暂停续跑时会先检查并同步上游最新代码（成功会在列表与详情提示已拉取的提交；失败则仍用当前快照）；zip 不受影响 |
| 攻击面梳理 | 独立、始终启用，固定在地图/鉴权之后、扩展名之前；产出 `docs/attack-surface.md`，写齐 12 节并调用 `FinishAttackSurface` 校验文档结构后才算完成。拥有独立阶段日志、接续对话与阶段报告；文档注入启发式 / 快速扫描 / 历史漏洞绕过 / 无约束扫描 Worker，Reviewer 读取。它是可复用的枚举基线，不是完整性约束，下游可核验、扩展或重新探索，不因文档未列出而排除新攻击面。无数据库列或项目选项，不能禁用；旧项目读取 / 启动时不修改项目状态，正常续跑 / 重启审计时若未完成会先补跑再继续 |
| 挖掘路径 | 须等 **Recon 完成**（含攻击面梳理）；若创建时勾选了代码库，还须等其首次构建结束（失败则降级继续）。**启发式**：按文件定权挖掘；权重 100 为用户可控入口（HTTP、WebSocket / RPC / MQ / 回调等），低权按角色回推、控面或薄扫。**快速扫描**：Semgrep → 代码筛 → Agent 精筛 → 按 Sink 回推；覆盖 SAST Sink，鉴权 / IDOR / 业务逻辑仍靠启发式。**历史漏洞绕过**：以历史漏洞文档为输入，每轮尝试绕过补丁或确认未修复洞仍可打。**无约束扫描**：固定 1 个 Worker，注入代码地图、鉴权、攻击面梳理文档与事实-意图图摘要；历史总结仅在图中被 `see=` 引用时注入。可派出最多 2 个隔离子 Agent 并行调查，子 Agent 只读并返回结论，不能提交漏洞、改图或继续派子 Agent。始终走赏金闸门；前 5 轮只追匿名前台 RCE，第 6 轮起 RCE 优先并考虑其他有实际危害的高危前台漏洞。新建项目必含前台漏洞，Reviewer 判定前台洞达成 RCE 效果后结束该路径；旧项目若仅选后台漏洞则仍按后台 RCE 收口。各开启路径都结束后项目才 `completed` |
| 代码库 | 创建时可选，默认关。开启后与 Recon 并列。地图 Agent 调用 `MarkCodeIntel(codegraph=true)` 后构建 CodeGraph 源码图。失败降级为 Read/Grep。源码变化标过期，由用户点重建。关闭会删除该项目索引。Worker / Reviewer 可用同一套调用图短查询。Java 字节码由 Agent 按需通过 Shell 使用 `javap` 与内置 CFR 查看，不建字节码调用图 |
| 审计模式 | 赏金模式按可利用高危害类型收口（含存储型 XSS、1-click CSRF、有服务端机密危害的源码硬编码密钥等；普通 CSRF / 前端 AES 混淆 / 公开下发密钥不入库）；全量模式保留低危害项（CORS、反射 XSS、缺速率限制等）；自定义模式无赏金硬闸门，完全按提示词判定。无害/受限文件操作（只能读特定后缀或公开目录非敏感内容、只能上传无害文件）以及不可获取且不可预测的对象键（UUID / 文件名等；他人分享链接、邮件、预览 URL 不算可获取），挖掘与审核都丢弃，不进入漏洞列表。设置页可管理命名自定义提示词；项目选用时写入快照 |
| 动态验证 | 创建时默认关闭（仅静态复核）。**靶场动态**：Reviewer 搭 Docker 靶场并跑 HTTP PoC（`poc.py -u`）。**局部验证**：按漏洞深度分 L1/L2（harness 沙箱，`evidence_level=harness`；语言为 Python/PHP/JS/Ruby/Go/Java/Bash/C，Rust/C++ 仅静态）与 L3 集成验证（integration 沙箱起 loopback 服务并跑 `poc.py`，通过后 `evidence_level=dynamic`）。靶场可用时 `ConfirmVuln` 系统再跑落盘 `poc.py`，退出码非 0 拒绝确认。PoC 由 Reviewer 收口；缺失或跑不通且需改写时才用 debug MCP。有 HTTP 面时 `poc.py` 须支持 `-u/--url`、`--proxy`（空则直连）、RCE 的 `-c/--cmd`。`harness.py` 与 `poc.py` 职责分离；输出默认英语，`--zh` 切中文 |
| 互联网验证 | 可选 Verifier，默认关，可在项目设置开启。确认前台漏洞后用 FOFA 搜同款目标；先按报告和 PoC 理解利用本质，优先跑原 `poc.py`；没有可用 HTTP PoC 时按报告构造 payload，不自动跳过；失效时在同链上调整利用方式再测（默认每批 10、成功 3 即结束，最多 5 轮共 50 目标）；墙钟超时后该条直接 fail，不再新开轮；指纹按项目采集复用；破坏性操作需人工确认 |
| 攻击链串联 | 可选，默认关；挖掘完成且审核队列清空后，根据已确认漏洞尝试多步利用 |
| 产出漏洞去重 | 项目详情「本项目漏洞」勾选后对照历史漏洞与最新源码：已公开或已修复分别标误报；日志在阶段日志「产出去重」 |
| 容错与调度 | LLM 按端点冷却并换路续跑、超时 Conclude、死循环新开、阶段最多再试 2 次；模型商池各 Base URL 未禁用端点并发之和为全局 LLM 线程上限（单端点默认 6），新会话均匀分配、同一轮对话优先同模型（提高缓存命中）并尽量粘滞原端点、超出按到达顺序排队；设置页可禁用端点；项目暂停后释放名额、续跑再排队；同一端点发请求默认最少间隔 2 秒（可关），排队不计超时；429 / 额度用尽只冷却该端点，结束后重新参与分配 |
| 历史漏洞 | 先 GHSA / GitHub Issues 爬虫落盘（第一阶段禁止 WebSearch），再 WebSearch 补漏；只收集不读源码。公开洞标 `patched`，未修复来自未关闭 Issues（`unpatched`） |
| 设置与运维 | 手动清理 X 天前 SSE 实时日志；CLI 工具目录（默认 `tools/cli`）供 Reviewer `SearchTools` 检索后 Shell 执行；可配置 CodeGraph 路径；模型商端点可覆盖全局上下文窗口（K 单位，默认 300K），统一压缩触发百分比默认 75%；可配置无约束子 Agent 的默认模型与最大轮次（0 不限制）；Agent / 工具目录支持查看工具 ACL、参数与提示词共享关系，并覆盖或恢复基础系统提示词 |
| 进度重置 | 可重置启发式 Worker 挖掘进度（保留漏洞产出与侦察文档），用于换模型重审；快速扫描 Sink 队列与历史漏洞绕过进度不重置 |

## 目录

- `backend/app` — FastAPI、Agent 循环、工具、调度
- `frontend` — React + Tailwind UI
- `templates` — 文档模板
- `tools/mcp` — Java / Node / Python debug MCP
- `tools/cfr` — 内置 CFR Java 反编译器
- `tools/cli` — 用户放置的 CLI 工具（一目录一工具；Reviewer SearchTools）
- `docker/sandbox` — 局部验证 harness 沙箱镜像（L1/L2）
- `docker/integration-sandbox` — L3 集成验证沙箱镜像
- `docker/desktop` — Docker 发行版一键启动（compose / Dockerfile / Windows `start.cmd` / Linux `start.sh`）
- `scripts` — 启停、测试、构建沙箱、预拉 Semgrep 镜像
- `data/projects/{id}` — 项目隔离工作区（运行态，不要提交）
- `docs/DESIGN.md` — 架构与设计说明

## 设计文档

[`docs/DESIGN.md`](docs/DESIGN.md) 包含：功能与界面说明、白盒 Agent 设计要点、各阶段工具与编排策略、容错恢复、创新点（定权排队、攻击面梳理、历史漏洞绕过、多层验证等）、挖掘成果与已知不足、漏洞评级规则。

## 许可证

本项目采用 [Apache License 2.0](LICENSE)。

Copyright 2026 [1diot9](https://github.com/1diot9)

