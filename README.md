# VulnHunter-White

**中文** | [English](README_EN.md)

**导航：** [5 分钟上手](#5-分钟上手) · [成果展示](#成果展示) · [它是怎么工作的](#它是怎么工作的) · [进阶配置](#进阶配置) · [可选组件](#可选组件) · [Docker 一键启动](#docker-一键启动) · [手动启动](#手动启动) · [常见问题](#常见问题) · [开发与测试](#开发与测试) · [仓库结构](#仓库结构) · [许可证](#许可证)

导入 GitHub 仓库或源码 zip，自动完成侦察、白盒挖掘、审核与报告输出。支持 Web 应用、组件库与混合仓库，产出中文漏洞报告、PoC、Advisory 和 CVE JSON。

> **仅用于你有权测试的项目。**
>
> **最快上手：** 安装 Python / Node / Git → 运行 `start.cmd` → 配置模型 → 创建项目。Docker、Semgrep、CodeGraph、FOFA 都不是首次运行必需。

仓库：<https://github.com/1diot9/VulnHunter-White>

---

## 5 分钟上手

### 1. 准备环境

| 软件 | 要求 |
| --- | --- |
| 操作系统 | Windows 10 / 11，或 Linux / macOS |
| Python | 3.11+，推荐 3.12 64-bit |
| Node.js | 20 LTS 或更高版本 |
| Git | 从 GitHub 导入仓库时需要 |
| LLM 接口 | 兼容 OpenAI Chat Completions、OpenAI Responses 或 Anthropic Messages |

先确认命令可用：

```bat
python --version
node --version
npm --version
git --version
```

Linux / macOS 把第一行换成 `python3 --version`。

### 2. 启动

Windows 在仓库根目录双击 `start.cmd`，或执行：

```bat
start.cmd
```

Linux / macOS：

```sh
sh start.sh
```

首次启动会自动创建后端虚拟环境并安装前后端依赖。启动后打开：

**<http://127.0.0.1:15173>**

停止服务：

```bat
stop.cmd
```

```sh
sh stop.sh
```

首页自带一个已完成的展示项目 `vulnhunter-python-lab`，可以先点开查看阶段报告和漏洞，再创建自己的项目。

![审计项目首页](assets/readme-home.png)

### 3. 配置模型

进入 **设置 → 模型配置**：

1. 选择全局接口协议。
2. 填写 Base URL、API Key 和模型名。
3. 点击 **保存**。

如果打开页面时提示输入访问令牌，说明部署者启用了入口保护；输入配置的令牌即可。

![模型配置](assets/readme-settings.png)

### 4. 创建第一个项目

点击右上角 **创建项目**：

1. 选择审计对象：Web 应用、组件库或混合。
2. 第一次用保持默认的赏金模式和前台漏洞即可。
3. 粘贴 GitHub 仓库地址，或上传源码 zip。
4. 点击 **从 GitHub 创建** 或 **上传 Zip**。

创建页的新手引导共有 7 步，可以点 **跳过**；后续随时通过 **查看引导** 重新打开。

![创建项目](assets/readme-create-project.png)

### 5. 查看审计结果

项目详情有三个标签：

- **阶段日志**：实时查看 Agent 输出，也可接续、新开或注入引导。
- **阶段报告**：查看侦察、挖掘、审核、攻击链等阶段产物。
- **本项目漏洞**：查看本项目确认、待审和误报的漏洞。

全局 **漏洞产出** 页可以跨项目筛选、批量下载和追问报告。

![阶段报告](assets/readme-project-report.png)

![本项目漏洞](assets/readme-vulns.png)

点击漏洞条目即可打开详情，查看中文报告、Source → Sink、漏洞代码、PoC、Advisory 或 CVE JSON。

![漏洞详情](assets/readme-vuln-detail.png)

---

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

---

## 它是怎么工作的

```text
导入仓库
  → Recon：代码地图 / 鉴权 → 攻击面梳理 → 扩展名 / 历史漏洞 / 文件定权
  → 挖掘：启发式 / 快速扫描 / 历史漏洞绕过 / 无约束扫描（开启动态验证时同步取证）
  → Reviewer：独立复核动态证据，或静态 / 靶场动态 / 局部验证
  → 可选：Verifier 互联网复测、攻击链串联
  → 漏洞报告、PoC、Advisory、CVE JSON
```

- **攻击面梳理**始终执行，产出 `docs/attack-surface.md`，作为可核验、扩展和重新探索的概览基线；只统计攻击面并保留代表入口，具体接口、参数和枚举细节由挖掘阶段展开。
- **代码库（CodeGraph）**默认关闭；开启后与 Recon 并列，用于调用图查询。
- 至少开启一条挖掘路径；所有开启的挖掘与审核结束后项目才会完成。
- 默认验证方式为 **关闭**，即 Reviewer 只做静态复核。

更完整的架构、阶段规则和工具说明见 [docs/DESIGN.md](docs/DESIGN.md)。

---

## 进阶配置

### 审计范围

| 配置 | 说明 |
| --- | --- |
| 挖掘模式 | **赏金模式**默认，只收录默认可利用的高危害漏洞；**全量模式**保留更多低危害项；**自定义模式**完全按提示词判定 |
| 审计对象 | **Web 应用**看 HTTP / WebSocket / RPC / MQ 等入口；**组件库**看公开 API / 解析器；**混合**优先库核心 |
| 漏洞类别 | 默认只选**前台漏洞**，可追加**后台漏洞**；前台包含匿名利用、开放自助注册账号利用，以及**认证绕过 + 后台漏洞利用的完整链**。未勾选的类别不挖、不提交、不确认 |

### 挖掘路径

| 路径 | 适合场景 | 额外依赖 |
| --- | --- | --- |
| 启发式 | 按文件定权和攻击面进行 source → sink 审计 | 无 |
| 快速扫描 | Semgrep 找候选 Sink，再由 Agent 回推 | Semgrep 或 Docker |
| 历史漏洞绕过 | 根据历史漏洞文档尝试绕过补丁 | 无 |
| 无约束扫描 | 固定 Worker 持续调查，可派最多 2 个后台只读子 Agent，并可发消息引导 | 无 |

### 验证方式

| 方式 | 说明 |
| --- | --- |
| 关闭 | Miner 静态审计，Reviewer 静态复核，确认证据为 `static_only` |
| 靶场动态 | Miner 用现有 Shell 对已就绪靶场运行 PoC 取证；Reviewer 优先复用强证据，只对可疑点改 payload 复跑 |
| 局部验证 | Miner 先用 `RunCode` 在隔离沙箱运行 harness；Reviewer 独立复核并在有疑点时复跑 |

动态证据随 `SubmitVuln` 写入 `vulns/{id}/miner-dynamic-evidence.json`。Miner 只提交候选与证据，`ConfirmVuln` / `MarkFalsePositive` 仍由 Reviewer 独立决定；证据的源码、环境或脚本发生变化时不能复用。靶场动态需要 Docker 已启动；局部验证需要先构建沙箱镜像，见下方“可选组件”。

### 代码库、Verifier 与攻击链

- **代码库**：创建时勾选后，由地图 Agent 构建 CodeGraph；失败会降级为 Read / Grep，不阻塞审计。
- **Verifier**：确认前台漏洞后，用 FOFA 搜索同款目标并复测；需要 FOFA Key。
- **攻击链串联**：挖掘和审核结束后，根据已确认漏洞尝试多步利用；有本地 Docker 靶场时可动态验证无用户交互的链。

### 模型与费用

- 全局模型在 **设置 → 模型配置** 维护；项目可在创建页或项目配置中单独指定模型。
- 支持多 Base URL 模型商池、权重、并发、故障换路和上下文窗口覆盖；无约束扫描可另设子 Agent 优先端点池，优先池未配置或并发不足时立即回退默认模型商池。
- 项目可设置 **最大 LLM 费用**，达到上限后默认自动暂停；也可开启 **预算耗尽后继续审核**，只处理已有待审/返修漏洞，队列清空后再暂停。提高上限或改为 0 后可继续完整审计。
- 侦察和挖掘提示分别通过 `recon_hint`、`worker_hint` 注入。

---

## 可选组件

按需安装即可，不必一次全装。

| 功能 | 需要 |
| --- | --- |
| 靶场动态验证 | Docker Desktop 或 Docker Engine 正在运行 |
| 局部验证 | Docker + `vulnhunter/sandbox:latest` |
| L3 集成验证 | Docker + `vulnhunter/integration-sandbox:latest` |
| 快速扫描 | 本机 `semgrep`，或 Docker 拉取 Semgrep 镜像 |
| 代码库 | CodeGraph；缺失时后端会尝试自动安装 |
| Verifier | 设置页填写 FOFA Key |
| 私有仓库 / 更高 GitHub 配额 | 设置页填写 GitHub PAT |
| Java / Node / Python PoC 调试 | 可选构建 Debug MCP |

常用命令：

```bat
scripts\build-sandbox.cmd
scripts\build-integration-sandbox.cmd
scripts\pull-semgrep.cmd
```

Linux / macOS 对应使用 `sh scripts/build-sandbox.sh`、`sh scripts/build-integration-sandbox.sh`、`sh scripts/pull-semgrep.sh`。

Debug MCP 仅在靶场动态验证需要改写或调试 PoC 时使用，详见 [tools/mcp/README.md](tools/mcp/README.md)。

---

## Docker 一键启动

不想手动安装 Python / Node 时，可以用 Docker 发行版。

Windows：

```bat
docker\desktop\start.cmd
```

停止：

```bat
docker\desktop\stop.cmd
```

Linux：

```sh
sh docker/desktop/start.sh
```

停止：

```sh
sh docker/desktop/stop.sh
```

启动后打开 **<http://127.0.0.1:16788>**。数据仍保存在仓库根目录的 `data/` 下。

---

## 手动启动

开发调试时可以分开启动前后端。

后端：

```bat
cd backend
.venv\Scripts\activate
uvicorn app.main:app --reload --reload-dir app --timeout-graceful-shutdown 2 --host 127.0.0.1 --port 16780
```

前端：

```bat
cd frontend
npm run dev
```

Linux / macOS 使用 `. .venv/bin/activate` 激活后端环境。前端开发服务器默认将 `/api` 代理到 `127.0.0.1:16780`。

---

## 常见问题

| 现象 | 处理 |
| --- | --- |
| `python` 打开微软商店或不存在 | 安装 64-bit Python 3.12，勾选 Add to PATH |
| `npm` 安装很慢 | 使用 Node 20 LTS；可临时加 `--registry=https://registry.npmmirror.com` |
| 端口被占用 | 先运行 `stop.cmd` / `sh stop.sh`，或用 `--backend-port` / `--frontend-port` 换端口 |
| 页面能开但接口失败 | 确认后端已启动，且前端代理端口与后端一致 |
| GitHub 导入失败 | 确认 Git 在 PATH；私有仓填写 PAT；需要代理时在设置页配置 |
| 靶场提示 Docker 不可用 | 启动 Docker Desktop 或 Docker Engine，并确认当前用户可无交互执行 `docker ps` |
| 局部验证提示镜像不存在 | 运行 `scripts\build-sandbox.cmd` 或 `sh scripts/build-sandbox.sh` |
| 快速扫描提示没有 Semgrep | 安装本机 Semgrep，或运行 `scripts\pull-semgrep.cmd` / `sh scripts/pull-semgrep.sh` |

更多启动参数见 `start.cmd --help`；日志位于 `data/logs/`。

---

## 开发与测试

Windows：

```bat
scripts\run-tests.cmd
```

Linux / macOS：

```sh
sh scripts/run-tests.sh
```

前端构建：

```bat
cd frontend
npm run build
```

---

## 仓库结构

| 目录 | 说明 |
| --- | --- |
| `backend/app` | FastAPI、Agent 循环、工具和阶段调度 |
| `frontend` | React + TypeScript + Tailwind UI |
| `templates` | 漏洞报告、Advisory、CVE JSON 模板 |
| `tools/mcp` | Java / Node / Python Debug MCP |
| `tools/cli` | 用户 CLI 工具目录，供 Reviewer 检索 |
| `docker` | 沙箱镜像与 Docker 发行版 |
| `data/projects/{id}` | 项目隔离工作区，属于运行态数据 |
| `docs/DESIGN.md` | 架构与阶段设计说明 |

---

## 致谢

感谢 [DeepAudit](https://github.com/lintsinghua/DeepAudit) 和 [AutoCVE](https://github.com/larlarua/AutoCVE) 提供的思路。

## 许可证

本项目采用 [Apache License 2.0](LICENSE)。

Copyright 2026 [1diot9](https://github.com/1diot9)
