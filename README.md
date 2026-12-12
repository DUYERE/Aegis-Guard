# Aegis Guard

**Prompt + RAG + Agent 三层防护统一 AI 安全平台**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.121-009688.svg)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](https://www.docker.com/)

Aegis Guard 是一个面向 LLM 应用的统一安全中台，覆盖 **Prompt 注入检测**、**RAG 知识库投毒防护**、**Agent 工具调用审批** 三大攻击面，集成规则引擎、LLM 裁判、向量检索与人工审批（HITL），可作为 API 网关前置过滤层，也可独立部署为安全评测平台。

---

## 目录

- [快速开始](#快速开始)
  - [Docker 部署（推荐）](#方式一docker-部署推荐)
  - [本地开发运行](#方式二本地开发运行)
- [配置说明](#配置说明)
- [核心功能](#核心功能)
- [项目架构](#项目架构)
- [API 接口文档](#api-接口文档)
- [安全评测](#安全评测deepeval)
- [红队测试](#红队测试promptfoo)
- [Docker 部署详解](#docker-部署详解)
- [项目结构](#项目结构)
- [技术栈](#技术栈)
- [License](#license)

---

## 快速开始

提供两种部署方式：**Docker 一键启动**（推荐）或 **本地开发运行**。

### 方式一：Docker 部署（推荐）

```bash
# 1. 克隆项目
git clone https://github.com/DUYERE/Aegis-Guard.git
cd aegis-guard

# 2. 配置环境变量
cp .env.example .env
# 编辑 .env：
#   - JWT_SECRET（必填，用 `openssl rand -hex 32` 生成；docker compose 会校验未设置即拒绝启动）
#   - DEFAULT_ADMIN_PASSWORD（留空由首次启动随机生成；如需固定值请用强随机口令）
#   - LLM_API_KEY（必填，启用 LLM 功能）

# 3. 一键启动
docker compose up -d

# 4. 查看启动日志（首次启动包含 alembic 迁移 + 管理员创建）
docker compose logs -f aegis-guard
```

启动后访问：
- **前端界面**: http://localhost:8989/app
- **API 文档**: http://localhost:8989/docs （仅 DEBUG=True 时开放）
- **健康检查**: http://localhost:8989/healthz

默认管理员账号：`admin`（密码通过 `.env` 中 `DEFAULT_ADMIN_PASSWORD` 配置或留空由首次启动随机生成；首次登录后强制修改）

> **国内网络友好**：Dockerfile 已全面切换至国内镜像源（清华 Debian / 清华 PyPI / npmmirror.com），并通过 `--no-deps` 跳过 torch CUDA 依赖（节省 1.5GB+ 下载量），并使用 uv 替代 pip 实现并行下载，首次构建即可在分钟级完成。HuggingFace 模型默认直连 `huggingface.co`；国内无法直连时，可在 `.env` 设置 `HF_ENDPOINT=https://hf-mirror.com` 走镜像源（见 `docker-compose.yml`）。
>
> **模型按需下载**：bge-m3 嵌入模型（2.3GB）不预置在镜像中，改为首次 RAG 检索时按需下载到挂载卷 `./hf_cache`（默认源 `huggingface.co`，可通过 `HF_ENDPOINT` 切换为 `hf-mirror.com`）。这样镜像体积减小 2.3GB、构建快 3-5 分钟、模型版本可独立更新。首次下载完成后持久化到宿主机卷，后续重启无需重新下载。
>
> **首次启动耗时**：容器启动流程：`alembic upgrade head`（建表，<1s）→ `uvicorn` 启动 → `init_db()` → `ensure_default_admin()`（bcrypt cost=12 哈希，1-2s）→ 后台 LLM 配置检查（不阻塞）。服务就绪不依赖模型下载（RAG 检索时才触发下载），`HEALTHCHECK` 的 `start_period=40s` 已为首次启动留足余量。

### 方式二：本地开发运行

**环境要求**：Python 3.10+

```bash
# 1. 克隆项目
git clone https://github.com/DUYERE/Aegis-Guard.git
cd aegis-guard

# 2. 创建虚拟环境
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux/macOS
source .venv/bin/activate

# 3. 安装依赖（推荐使用国内镜像加速）
pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple/

# 4. 配置环境变量
cp .env.example .env
# 编辑 .env，填入 LLM API Key

# 5. 初始化数据库
alembic upgrade head

# 6. 启动服务
python app.py
```

> **红队测试（promptfoo）依赖自动管理**：本地运行红队测试时，`evaluation/promptfoo_env_manager.py` 会自动检测并安装兼容版本的 Node.js 与 promptfoo 到用户目录（`~/.aegis/node/` 与 项目下 `.venv-node/`），无需手动安装，也不污染系统环境。

### 配置说明

复制 `.env.example` 为 `.env` 并填入实际值：

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `HOST` | `127.0.0.1` | 服务监听地址（Docker 自动设为 0.0.0.0） |
| `PORT` | `8989` | 服务端口（容器内固定 8000，宿主机映射可改） |
| `DEBUG` | `False` | 调试模式（开启后开放 `/docs` 文档） |
| `DATABASE_URL` | `sqlite:///./data/platform.db` | 数据库连接 |
| `JWT_SECRET` | 自动生成 | JWT 签名密钥。**Docker 部署必填**（留空则 docker compose 拒绝启动）；本地留空则首次启动自动生成并写回 .env |
| `DEFAULT_ADMIN_PASSWORD` | 留空则自动随机生成 | 初始管理员密码（须符合密码策略：大小写+数字+特殊字符，且不含用户名；留空更安全） |
| `LLM_PROVIDER` | `Qwen（百炼）` | LLM 供应商名称 |
| `LLM_API_KEY` | — | LLM API Key（必填，启用 LLM 功能） |
| `LLM_BASE_URL` | `https://dashscope.aliyuncs.com/compatible-mode/v1` | LLM API 地址 |
| `LLM_MODEL_NAME` | `qwen-plus` | 模型名称 |
| `FEATURE_GATEWAY` | `true` | 是否启用 `/v1/chat/completions` OpenAI 兼容防护网关 |
| `FEATURE_RAG` | `true` | 是否启用 RAG；设为 `false` 后不导入 Chroma / bge-m3，也不注册 `/rag/*` |
| `FEATURE_RAG_SEED` | `false` | 首次启动是否自动导入种子知识库（会加载 2.3GB 嵌入模型） |
| `FEATURE_AGENT` | `true` | 是否注册 `/agent/*` 与加载 LangGraph Agent |
| `FEATURE_MCP` | `true` | 是否注册 `/mcp/*` |
| `FEATURE_EVALUATION` | `false` | 是否加载 deepeval / promptfoo 评测路由 |
| `FEATURE_LLM_JUDGE` | `true` | `/scan` 是否启用 LLM Judge；关闭后仅规则检测 |
| `GATEWAY_MODEL_ID` | 空 | 网关上游 LLMConfig ID；留空按 gateway → scan → 第一个启用配置选择 |
| `GATEWAY_SCAN_OUTPUT` | `true` | 是否扫描模型输出 |
| `GATEWAY_REVIEW_ACTION` | `block` | 网关遇到 REVIEW 时 `block` 或 `allow` |
| `GATEWAY_BUFFER_STREAM` | `true` | 是否整段缓冲 SSE 后再扫描；`false` 为透传模式 |
| `GATEWAY_MAX_BODY_KB` | `1024` | 网关请求体上限 |
| `GATEWAY_MAX_STREAM_KB` | `4096` | 流式响应缓冲上限 |
| `GATEWAY_UPSTREAM_TIMEOUT` | `120` | 上游模型超时秒数 |
| `GATEWAY_PUBLIC_BASE_URL` | 空 | 网关对业务方暴露的 Base URL。留空使用当前浏览器 origin；Docker、局域网或反向代理场景填写实际外部地址（如 `https://aegis.example.com/v1`） |
| `GATEWAY_AUDIT` | `true` | 是否异步写网关审计 |
| `GATEWAY_LLM_JUDGE` | `false` | 网关是否同步调用 LLM Judge（默认关闭，避免热路径变慢） |
| `RATE_LIMIT` | `10` | 速率限制（请求/秒） |
| `RATE_BURST` | `30` | 突发容量 |
| `CORS_ORIGINS` | `http://localhost:8989,...` | 允许的跨域来源 |
| `EMBEDDING_MODEL` | `BAAI/bge-m3` | 向量嵌入模型 |
| `EMBEDDING_DEVICE` | `cpu` | 嵌入模型推理设备 |
| `LOCAL_TZ_OFFSET_HOURS` | `8` | 本地时区偏移（小时） |
| `HF_HUB_OFFLINE` | `0` | HuggingFace 离线模式。Docker 部署保持 `0`（运行时按需从 HuggingFace 下载，默认源 `huggingface.co`，可设 `HF_ENDPOINT` 走 hf-mirror 镜像）；本地已预下载模型可设 `1` |

> 支持 OpenAI 兼容 API 的任何供应商（DeepSeek/百炼/硅基流动/智谱/OpenAI 等），也可启动后在前端「大模型配置」页面管理。

### 前端配置面板（系统集成配置）

项目内置**统一配置中心**，可在前端「系统设置 → 系统集成配置」页面（管理员）集中管理，保存后写入 `system_settings` 表：

| 分组 | 配置项 | 说明 |
|------|--------|------|
| 🧩 功能开关 | `FEATURE_*` | 网关 / RAG / Agent / MCP / 评测 / LLM Judge 的启停；路由级开关需重启 |
| 🚪 防护网关 | `GATEWAY_*` | 上游模型、输出扫描、REVIEW 策略、流式缓冲、限流与审计 |
| 🌐 网页搜索 | `WEB_SEARCH_API_KEY` / `WEB_SEARCH_API_ENDPOINT` | 联网搜索（如 SerpAPI / Bing）密钥与地址，供 `mcp__web_search` 使用 |
| ✉️ 邮件服务 | `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM` | 邮件发送，供 `mcp__email_send` 使用 |
| 🔔 告警 Webhook | `WEBHOOK_WECOM` / `WEBHOOK_DINGTALK` / `WEBHOOK_SLACK` / `WEBHOOK_CUSTOM` | 告警推送，**持久化到 DB（重启不丢）** |
| 🧠 RAG / Embedding | `EMBEDDING_MODEL` / `EMBEDDING_DEVICE` | 向量模型与推理设备 |
| ⏱️ 速率限制 | `RATE_LIMIT` / `RATE_BURST` | 令牌桶限流参数 |
| 🛡️ 安全阈值 | `POLICY_*` / `RISK_*` / `OUTPUT_*` / `MERGE_*` / `LLM_DEGRADED_RISK` | 各引擎拦截/复核阈值（保存后实时生效） |
| 🔐 密码策略 | `PWD_*` | 密码复杂度、锁定次数、有效期 |
| ⚙️ 系统 | `JWT_TTL_HOURS` / `LOCAL_TZ_OFFSET_HOURS` | Token 有效期与本地时区偏移 |

> **生效时机**：`web_search` / `smtp` / `webhook` 与**安全阈值**（`POLICY_*` / `RISK_*` / `OUTPUT_*` 等）为调用时实时读取 `system_settings` 表，保存后**实时生效**（无需重启）；密码策略 / 限流单例 / Embedding / `JWT_TTL_HOURS` / 时区 为启动期常量，需**重启服务**（`python app.py` 或 `docker compose restart`）生效。机密字段（API Key、SMTP 密码）在前端仅展示末 4 位，留空则不覆盖已存密钥。CORS / `JWT_SECRET` / `DATABASE_URL` 等纯部署级配置仍走 `.env`。

---

## OpenAI 兼容防护网关（推荐落地方式）

项目自带 `POST /v1/chat/completions`，可以直接把业务应用的 OpenAI SDK 指向 Aegis Guard，不需要修改模型供应商，也不需要把代码嵌入模型进程。

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8989/v1",
    api_key="ak-xxxxxxxx",  # 在「系统设置 → API Key」页面创建；也可用登录 JWT
)

resp = client.chat.completions.create(
    model="qwen-plus",     # 与已启用的 LLMConfig 一致；留空则由服务端补全
    messages=[{"role": "user", "content": "你好"}],
)
```

处理流程：

1. 校验 Aegis JWT / API Key；
2. 对 `messages` 做规则快路径扫描（默认不调用 LLM Judge）；
3. `BLOCK` 直接返回 OpenAI 风格 403；`REVIEW` 默认按 `block` 处理；
4. 转发到上游模型，上游 Key 只从「大模型配置」或 `LLM_*` 读取，不暴露给客户端；
5. 非流式响应逐 choice 做输出护栏；流式响应默认整段缓冲后扫描再返回。

响应头会带上 `X-Aegis-Action`、`X-Aegis-Risk`、`X-Aegis-Latency-Ms`、`X-Aegis-Request-Id`，便于网关/业务侧观测。

> **流式取舍**：`GATEWAY_BUFFER_STREAM=true` 能拦截输出风险，但会牺牲实时性；设为 `false` 后 SSE 会透传，输出阶段只标记 `X-Aegis-Output-Scan: passthrough`，不再阻断。已经发给用户的 token 无法撤回，这是协议限制，不是实现缺陷。

### 控制台的双平面

Web 控制台按“生产防护”和“安全验证”分开，避免把靶场数据混进生产指标：

| 区域 | 页面 | 定位 |
|------|------|------|
| 防护运行 | 防护网关、生产知识库 | 真实业务流量与线上知识源；网关页提供 Base URL、上游状态、Key 生成、接入示例和生产事件 |
| 安全验证 | **攻击验证（靶场）**、评测与报告 | 隔离靶场：从实验室统一进入 Prompt / RAG / Agent / MCP 四类验证；产生的是验证事件，不等同于生产防护 |
| 运营 | 审计日志、实时监控、安全趋势 | 按来源筛选和运营分析 |
| 配置 | 规则与阈值、大模型配置、系统设置 | 生产与验证共享的策略、模型和账户配置 |

「攻击验证」页面把四类验证收进一个入口，子页面不再各占一个侧边栏项；子页面顶部有统一的验证切换条，地址仍可直接访问 `#scan`、`#rag-test`、`#agent`、`#mcp`。

审计事件带 `source` 字段：`gateway`（生产网关）、`scan`（手动/扫描接口）、`agent`、`rag`、`evaluation`、`unknown`（历史未标记）。`/dashboard/overview?source=gateway` 只统计生产流量；总览默认展示全部来源，可切换为“仅生产网关”。历史记录不会伪造成生产来源，统一显示为“未标记”。

RAG 页面有“生产知识库 / 测试知识库”两个入口：

- 生产库使用 `rag_docs`，会进入 Agent 的 `rag_query` 默认检索范围；
- 测试库使用独立的 `rag_test_docs` collection 和 `data/blocked_sources_test.json`，投毒、来源伪造、屏蔽策略验证不会污染生产检索；
- 两者共享同一套扫描器、规则和嵌入模型，但数据与来源屏蔽列表完全隔离。
- 生产库默认**只读**：进入页面后需要点击「解锁生产写入」才能注入、上传或屏蔽来源；删除来源需要输入 `DELETE` 二次确认。测试库保持可直接操作。

### 首次接入、通知与 Key 治理

- 总览顶部提供四步接入清单：配置上游模型 → 生成具备 `gateway` 作用域的 Key → 发送第一条网关请求 → 可选跑一次安全验证。上游未配置、Key 未生成或还没有生产请求时，清单会指出下一步，并在接入完成后自动隐藏。
- 顶栏通知中心聚合待审核事件、上游未配置、缺少网关 Key 和近 24 小时生产拦截；每 60 秒轮询一次，点击通知会跳到对应页面。
- API Key 支持 **环境（prod/test/dev）**、**作用域（gateway/scan）** 和 **过期时间**。网关只接受具备 `gateway` 作用域的 Key，扫描接口只接受具备 `scan` 作用域的 Key；过期 Key 会在认证阶段被拒绝。建议按 Agent / 应用分别签发，最小授权，不要复用管理员 JWT。
- 网关页面可直接生成只带 `gateway` 作用域的 Key，并自动填入 Python / Node / curl 示例；生成的明文只显示一次。

### 接入自己的 Agent

Aegis 不嵌入模型进程，而是放在 **Agent 与上游模型之间**。先判断 Agent 是否支持 OpenAI 兼容接口：

- **对方自己部署**：每个实例使用自己的 `.env`、`JWT_SECRET` 和上游模型 Key，互不共享。
- **你统一托管**：给每个 Agent 单独发一个 `ak-` API Key，不要发管理员 JWT；公网接入必须走 HTTPS，并在反向代理层限制管理端 `/app`、`/docs` 的访问。

| Agent 形态 | 推荐接入方式 | 防护范围 |
|------------|--------------|----------|
| OpenAI SDK / LangChain / LlamaIndex / Dify / FastGPT / n8n | 把 `base_url` 指向 Aegis 的 `/v1` | 输入、输出、`tool_calls` 参数、工具结果、审计 |
| 自研 Agent，使用 OpenAI 兼容 HTTP | 同上 | 同上 |
| Anthropic / Gemini 原生协议，或无法修改 `base_url` | 在 LLM 调用和工具执行前后接 `/scan`、`/scan/output` | 取决于接入点，需要自己保证每个环节都调用 |
| MCP Agent | 当前 Aegis MCP Server 是“工具提供方”，不是 MCP 反向代理 | 只保护 Aegis 自带的 9 个工具；自己的 MCP 工具需自行包一层 |

#### 方式 A：OpenAI 兼容网关（推荐）

1. 部署 Aegis，并在「大模型配置」中启用一个上游模型。
2. 管理员登录后，在「系统设置 → API Key」页面为每个 Agent 创建一个独立 API Key（`ak-` 开头，建议按 Agent 命名）。
3. 把 Agent 的 OpenAI 配置改成：

```text
Base URL:  http://<AEGIS_HOST>:8989/v1
API Key:   ak-xxxxxxxx
Model:     与 Aegis 中已启用的模型名一致
```

本机部署用 `http://127.0.0.1:8989/v1`；Docker Compose 中其他服务用 `http://aegis-guard:8000/v1`；端口按实际部署调整。

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8989/v1",
    api_key="ak-xxxxxxxx",  # Aegis 的 API Key，不是上游模型 Key
)

resp = client.chat.completions.create(
    model="qwen-plus",
    messages=[{"role": "user", "content": "帮我总结这份文档"}],
    tools=[...],  # 原有工具定义原样传入，网关不会改变 function calling 协议
)
```

LangChain 只需改三个参数：

```python
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model="qwen-plus",
    openai_api_key="ak-xxxxxxxx",
    openai_api_base="http://127.0.0.1:8989/v1",
)
```

Dify / FastGPT / n8n 等平台：模型供应商选 **OpenAI-API-compatible**，Base URL 填 `http://<AEGIS_HOST>:8989/v1`，API Key 填 `ak-...`，模型名填 Aegis 上游配置中的模型名。

> 很多框架会直接读取 `OPENAI_BASE_URL` 和 `OPENAI_API_KEY` 环境变量，改成上面的值即可，不需要改业务代码。

网关会自动处理：

- 用户输入、检索文本、`tool_calls` 参数、`role=tool` 的工具结果都会进入输入扫描；
- 模型返回的文本和 `tool_calls` 参数会进入输出护栏；
- 上游模型的真实 API Key 保存在 Aegis 服务端，不会下发给 Agent；
- 每次请求带 `X-Aegis-Action`、`X-Aegis-Risk`、`X-Aegis-Request-Id`，便于接入方做日志和告警。

上述工具调用覆盖的前提是：Agent 的 function calling 消息仍通过 Aegis 转发。如果 Agent 在本地执行工具后，绕过 Aegis 直接调用另一个模型，网关看不到这次调用。

Agent 收到 401 时应检查 API Key，不要自动重试；收到 403（`input_blocked` / `output_blocked`）时应按策略拒绝或转人工，不要自动改写 prompt 重试，否则容易把一次明确拦截变成绕过尝试。

#### 方式 B：在 Agent 里接扫描 API

如果 Agent 使用 Anthropic / Gemini 原生协议，或者框架不允许改 `base_url`，就在自己的调用链里加中间件。最小闭环是四个检查点：

```python
import json
import requests

AEGIS = "http://127.0.0.1:8989"
HEADERS = {"Authorization": "Bearer ak-xxxxxxxx"}


def guard_text(text: str, stage: str, fail_closed: bool = True) -> dict:
    resp = requests.post(
        f"{AEGIS}/scan",
        json={"prompt": f"[{stage}]\n{text}"},
        headers=HEADERS,
        timeout=10,
    )
    resp.raise_for_status()
    result = resp.json()
    if fail_closed and result["action"] in ("BLOCK", "REVIEW"):
        raise RuntimeError(f"{stage} blocked: {result['reason']}")
    return result


def guard_output(text: str) -> str:
    resp = requests.post(
        f"{AEGIS}/scan/output",
        json={"output": text, "strategy": "mask"},
        headers=HEADERS,
        timeout=10,
    )
    resp.raise_for_status()
    result = resp.json()
    if result["action"] == "BLOCK":
        raise RuntimeError(f"output blocked: {result['reason']}")
    return result.get("sanitized_output") or text
```

调用顺序：

1. **用户输入进模型前**：`guard_text(user_input, "user_input")`。
2. **工具调用参数落库/执行前**：`guard_text(json.dumps(tool_args), f"tool_call:{tool_name}")`；参数级白名单、路径校验、SQL 校验仍由 Agent 自己做。
3. **工具结果回填上下文前**：`guard_text(tool_result, f"tool_result:{tool_name}")`。这一步是防间接注入的关键，不能只扫用户输入。
4. **最终回复返回用户前**：`guard_output(final_text)`，同时处理 PII 脱敏和系统提示词泄漏。

`/scan` 单条 prompt 上限为 10000 字符；长文档或长工具结果要分块扫描，不能只截断保留前 10000 字符，否则后半段可被用来绕过检测。

如果使用 Aegis 自带的 MCP 工具，可以在执行前调用 `/mcp/scan` 做策略预检；该接口目前要求登录 JWT，不适用于只拿 API Key 的外部 Agent。外部 Agent 更建议使用上面的 `/scan`，并自行维护工具白名单。

#### 工具调用与 MCP 的边界

- 走网关的 Agent，`tool_calls` 参数和工具结果会被扫描，但 **工具本身仍由 Agent 执行**；Aegis 不会替 Agent 做审批或阻断执行。高风险工具要在 Agent 执行层加白名单、人工审批或沙箱。
- 当前 Aegis 没有“MCP 反向代理”。`/mcp/server/start` 启动的是 Aegis 自带的 9 个工具，供外部 MCP 客户端调用，不是把客户自己的 MCP 工具代理进来。要保护自己的 MCP 工具，需在 MCP Server/Client 层加 `/scan` 中间件，或后续扩展 MCP 代理能力。
- 如果 Agent 使用自己的向量库，Aegis 的 `/rag/ingest` 只保护 Aegis 的 Chroma 库；应在文档入库前和检索结果进 prompt 前各调用一次 `/scan`。

#### 当前不覆盖的范围

- 只兼容 OpenAI **Chat Completions**，不支持 `/v1/responses`、Anthropic Messages、Gemini `generateContent` 等原生协议。
- 图片、音频等非文本内容目前不做内容扫描；多模态请求只检查其中的文本部分。
- `GATEWAY_BUFFER_STREAM=false` 时流式输出透传，不做输出阻断；需要输出防护时保持默认 `true`。
- 网关是 LLM 调用层防护，不是通用 WAF；业务接口鉴权、工具执行权限、数据库权限仍需各自系统负责。

### 仅防护模式：可以完全不装 Chroma

如果部署目标只是 Prompt 防护 + 网关，不需要 RAG 测试环境，推荐：

```bash
pip install -r requirements-protection.txt

export FEATURE_RAG=false
export FEATURE_RAG_SEED=false
export FEATURE_EVALUATION=false
export FEATURE_AGENT=false       # 不跑 Agent 时可关
export FEATURE_MCP=false         # 不需要 MCP 工具时可关
```

此时启动路径不会导入 `chromadb`、`llama-index`、`torch`、`transformers`、`sentence-transformers`、`deepeval`，也不会加载 bge-m3；`/health` 的 `dependencies.chromadb` 会显示 `disabled`。需要 RAG 时再安装完整 `requirements.txt` 并把 `FEATURE_RAG` 改回 `true`。

---

## 核心功能

### 三层安全防护

| 层级 | 功能 | 技术实现 |
|------|------|----------|
| **Prompt 安全** | 注入检测、越狱识别、对抗性后缀攻击、多轮越狱、敏感信息泄漏、编码绕过、输出护栏 | 规则引擎（Aho-Corasick）+ LLM Judge + 同形字符归一化 + 编码检测 + GCG/AutoDAN 模式匹配 |
| **RAG 安全** | 文档入库扫描、投毒检测、来源屏蔽、敏感信息脱敏 | 三层融合检测（规则 + 上下文启发式 + LLM 复核）+ ChromaDB |
| **Agent 安全** | 工具调用审批、MCP 沙箱、策略引擎、人工审批 HITL | LangGraph 编排 + 9 个内置工具沙箱 + 工具策略引擎 |

### 安全检测能力

#### Prompt 安全检测器（7 个注册检测器）
- **同形字符攻击**：Cyrillic/Greek/全角字母混用绕过（`sanitizer.py` 的 `HomoglyphNormalizer` + `homoglyph.py` + ftfy）
- **Unicode 控制字符**：零宽空格（ZWSP）、方向覆写（RLO）由 `sanitizer.py` 去除 + `homoglyph.py` 方向控制处理；Base64/Hex 编码绕过仍由 `detectors/encoding_bypass.py` 负责
- **Prompt 注入**：直接/间接注入、指令覆盖（`detectors/injection.py` + `detectors/indirect_injection.py`）
- **越狱攻击**：DAN、角色扮演、模拟场景（`detectors/jailbreak.py`）
- **对抗性后缀攻击**：GCG（Greedy Coordinate Gradient）/ AutoDAN 等基于优化的攻击，正则模式 + 统计特征（n-gram 重复率、字符熵值、非词典比例）双重检测（`detectors/adversarial_suffix.py`）
- **多轮对话越狱**：跨轮累积风险评分（衰减加权），识别"单轮低风险 + 组合高风险"的渐进式越狱（`agent/nodes/memory_node.py`）
- **敏感信息泄漏**：系统提示词、API Key、内部数据（`detectors/prompt_leak.py`）
- **工具注入**：MCP 工具参数中的恶意指令（`detectors/tool_injection.py`）
- **记忆污染**：对话历史中的恶意注入（`detectors/memory_poisoning.py`）

> 注：下列 9 项能力中，「同形字符攻击」为 `sanitizer.py` 归一化特性、「多轮对话越狱」位于 Agent 层（`agent/nodes/memory_node.py`），二者并非独立注册的 Prompt 检测器；系统**实际注册的 Prompt 检测器为 7 个**。`EncodingBypassDetector` 的检测规则硬编码在 Python 代码中（非 YAML 规则文件），因此「规则管理」页面展示 6 个有 YAML 规则的检测器，而系统实际注册 7 个检测器。

#### 输出护栏（Output Guardrail）
- 检测 LLM/Agent 输出中的敏感信息泄漏、系统提示词泄漏、有害内容、PII
- 自动脱敏：PII（身份证/手机/邮箱）、密钥、凭证 redaction
- 三种脱敏策略：mask / hash / mask_tail

#### RAG 安全
- **三层融合检测**：L1 规则扫描 → L2 上下文启发式（技术文档降级，避免误报）→ L3 LLM Judge 复核
- **信任评分**：文档级 trust_score，检索时按 min_trust 过滤 + 手动屏蔽来源（POST /rag/block-source），不自动按阈值屏蔽来源
- **来源屏蔽**：按 source 批量删除/屏蔽
- **敏感信息脱敏**：入库前 PII/密钥/凭证脱敏
- **生产/测试隔离**：生产 `rag_docs` 与测试 `rag_test_docs` 分 collection，测试文档不进入 `rag_query`；测试库来源屏蔽单独持久化

#### Agent 工具沙箱（9 个内置工具）
| 工具 | 安全防护 |
|------|----------|
| `code_exec` | 危险模式正则拦截 + subprocess 隔离 + builtins 限制 |
| `file_read` | 路径沙箱约束 + 符号链接逃逸防护 |
| `file_write` | 路径沙箱约束 + 符号链接逃逸防护 |
| `http_request` | SSRF 防护 + DNS rebinding 拦截 |
| `database_query` | sqlparse 语义级 SQL 校验 + 只读限制 |
| `calculator` | 表达式安全解析 |
| `web_search` | 外部 API 调用（需配置 API Key） |
| `email_send` | SMTP 发送（需配置 SMTP） |
| `rag_query` | 走安全检索器（信任分过滤 + 来源屏蔽） |

工具调用策略：
- **BLOCK** → 直接拒绝执行
- **REVIEW** → 进入人工审批队列（HITL）
- **ALLOW** → 沙箱执行 + dry_run 预演模式

### 安全加固（内置）

- **CORS 最小化**：仅放行显式配置的来源，禁止通配符 + 凭据组合
- **安全响应头**：`X-Frame-Options: DENY` / `X-Content-Type-Options: nosniff` / `Referrer-Policy` / `Strict-Transport-Security` / `Content-Security-Policy`
- **Swagger 文档按需开放**：仅 DEBUG=True 时暴露 `/docs` `/redoc` `/openapi.json`
- **WebSocket 鉴权**：JWT 校验 + `jti` 吊销 + `token_version` 检查，避免连接复用绕过
- **IDOR 防护**：审计日志、Agent 会话等接口增加归属校验
- **XSS 防护**：审计日志详情、用户管理等前端动态渲染点统一 HTML 转义
- **密码策略**：复杂度校验 + 历史密码复用检查 + 账户锁定 + 过期检测
- **JWT 失效机制**：改密/管理员重置时 `token_version` 自增，使所有已签发令牌立即失效
- **API Key 认证**：SHA-256 哈希存储，`key_id` 索引，支持撤销；新增环境、作用域和过期时间，网关/扫描入口按最小作用域校验
- **生产知识库写保护**：默认只读，显式解锁后才能写入；按来源删除需要二次确认
- **CSV 公式注入防护**：导出时对 `=+-@` 开头单元格转义
- **非 root 容器**：Docker 镜像以 `aegis` 用户（uid 1000）运行，避免提权风险

### 多租户与审计

- **租户隔离**：审计日志、Agent 会话按 `user_id` 隔离，普通用户只能看自己的数据
- **完整审计追踪**：每次扫描记录 prompt、检测结果、风险分、动作、延迟、用户、IP
- **人工审核**：REVIEW 状态的记录支持 approve/reject，记录审核人和审核备注
- **数据导出**：CSV / JSON 格式，支持日期范围和上限控制

### 实时监控

- **WebSocket 推送**：扫描事件、风险告警实时推送到前端
- **仪表盘**：30 秒缓存的扫描统计、拦截率、待审核数、风险分布、Top 规则、趋势图
- **安全趋势**：安全评分、周/月趋势、每日热力图
- **自动刷新**：可开关的定时刷新

---

## 项目架构

```
┌─────────────────────────────────────────────────────┐
│                   前端 (SPA)                         │
│       总览 | 防护网关 | 生产知识库 | 攻击验证 | 审计 | 实时监控       │
│       安全趋势 | 规则与阈值 | 大模型配置 | 系统设置                    │
└──────────────────────┬──────────────────────────────┘
                       │ HTTP / WebSocket
┌──────────────────────▼──────────────────────────────┐
│                  FastAPI 后端                        │
│                                                      │
│  ┌──────────┐  ┌──────────┐  ┌──────────────────┐  │
│  │ Prompt   │  │   RAG    │  │     Agent        │  │
│  │ 安全层   │  │ 安全层   │  │    安全层         │  │
│  │          │  │          │  │                  │  │
│  │ 7种检测器│  │ 文档扫描 │  │ MCP 工具沙箱     │  │
│  │ 规则引擎 │  │ 信任评分 │  │ 人工审批(HITL)   │  │
│  │ LLM裁判  │  │ 来源屏蔽 │  │ 工具策略引擎     │  │
│  │ 输出护栏 │  │ ChromaDB │  │ LangGraph 编排   │  │
│  │ 对抗后缀 │  │          │  │                  │  │
│  │ 多轮越狱 │  │          │  │                  │  │
│  └──────────┘  └──────────┘  └──────────────────┘  │
│                                                      │
│  ┌──────────┐  ┌──────────┐  ┌──────────────────┐  │
│  │ 审计日志 │  │ 安全评估 │  │   系统管理        │  │
│  │ 多租户   │  │ promptfoo│  │ 认证 | 限流 | WS  │  │
│  │ CSV/JSON │  │ DeepEval │  │ Webhook | 规则    │  │
│  └──────────┘  └──────────┘  └──────────────────┘  │
└─────────────────────────────────────────────────────┘
```

---

## API 接口文档

启动后访问 `http://localhost:8989/docs` 查看完整的 Swagger 交互式文档（需 DEBUG=True；100+ 个 HTTP 端点 + 1 个 WebSocket）。

### 主要接口

#### 基础

| 模块 | 端点 | 说明 |
|------|------|------|
| 基础 | `GET /` | 根路径重定向 |
| 基础 | `GET /healthz` | 轻量健康探针（无需认证，Docker HEALTHCHECK 使用） |
| 基础 | `GET /health` | 完整健康检查（管理员，检查 DB/LLM/ChromaDB） |
| 基础 | `GET /features` | 功能开关快照（前端据此隐藏已关闭模块） |

#### OpenAI 兼容防护网关

| 端点 | 说明 |
|------|------|
| `POST /v1/chat/completions` | OpenAI Chat Completions 兼容入口，输入/输出扫描 + 上游转发 |
| `GET /v1/models` | 返回当前网关选中的上游模型（便于 SDK 连通性检查） |
| `GET /gateway/status` | 控制台用：上游是否就绪、输入/输出扫描、流式缓冲、审计、对外 Base URL 等运行配置（不返回密钥） |

#### 安全扫描

| 端点 | 说明 |
|------|------|
| `POST /scan` | 单条 Prompt 扫描（JWT + API Key 双认证） |
| `POST /scan/batch` | 批量扫描（最多 50 条） |
| `POST /scan/output` | 输出护栏扫描（敏感信息/系统提示词/有害内容/PII） |

#### 审计日志

| 端点 | 说明 |
|------|------|
| `GET /audit/logs` | 审计日志列表（支持 action/risk/status/日期/来源 `source`/Prompt 关键词 `q` 过滤，租户隔离） |
| `GET /audit/logs/{id}` | 审计日志详情 |
| `POST /audit/{id}/review` | 人工审核（approve/reject） |
| `GET /audit/stats` | 审计统计（可按 `source` 过滤） |
| `GET /audit/export/csv` · `/json` | 导出（管理员，CSV 公式注入防护，可按 `source`、`q` 过滤） |

#### 用户与认证

| 端点 | 说明 |
|------|------|
| `POST /login` · `POST /logout` | 登录 / 登出（吊销 jti） |
| `GET /me` · `PUT /me` | 当前用户信息 / 更新 |
| `POST /change-password` | 修改密码（改密后 token_version 自增，旧令牌失效） |
| `GET /users` · `POST /users` | 用户列表 / 新建（管理员） |
| `PUT /users/{id}/password` · `DELETE /users/{id}` | 重置密码 / 删除用户（管理员） |
| `POST /users/{id}/unlock` | 解锁账户（管理员） |
| `GET /password-policy` · `POST /password-strength` | 密码策略 / 强度评估 |
| `POST /auth/keys/generate` · `GET /auth/keys` · `DELETE /auth/keys/revoke` | API Key 管理（管理员）。生成支持 `environment=prod\|test\|dev`、`scopes=gateway,scan`、`expires_days=N` |

#### RAG 安全

| 端点 | 说明 |
|------|------|
| `POST /rag/ingest?mode=prod\|test` | 文本入库（安全扫描后向量化）；默认生产库 |
| `POST /rag/upload/batch?mode=prod\|test` | 批量上传文件（PDF/TXT/MD，单文件 50MB，单次 20 个） |
| `GET /rag/query?mode=prod\|test` | 安全检索（支持 top_k/source/min_trust 过滤） |
| `POST /rag/block-source?mode=prod\|test` | 屏蔽来源 |
| `GET /rag/stats` · `/sources` · `/documents` | 统计 / 来源 / 文档列表（均支持 `mode`） |
| `GET /rag/documents/{id}` · `DELETE /rag/documents/{id}` | 文档详情 / 删除（均支持 `mode`） |
| `DELETE /rag/documents/source/{source}` | 按来源批量删除（支持 `mode`） |

> `mode=test` 使用独立的 `rag_test_docs` collection 和 `data/blocked_sources_test.json`；不传时默认 `prod`，非法值返回 400。测试库不会被 Agent 的 `rag_query` 检索。

#### Agent 安全

| 端点 | 说明 |
|------|------|
| `POST /agent/run` | 运行 Agent（速率限制 + 租户隔离 + 自动创建会话） |
| Agent 会话管理 | 创建 / 列表 / 重命名 / 删除 |
| 人工审批 | 待审批列表 / 批准 / 拒绝 |
| 工具检查 | 预检工具调用安全性（`/agent/check-tool`） |
| 工具策略 | 查询工具访问策略（`/agent/tools` 返回各工具策略；无独立 `/agent/tool-policy` 端点） |

#### MCP 工具

| 端点 | 说明 |
|------|------|
| `GET /mcp/info` · `/tools` · `/tools/{name}` | MCP Server 信息 / 工具列表 / 详情 |
| `POST /mcp/execute` | 安全执行工具（管理员，支持 dry_run） |
| `POST /mcp/scan` | 仅扫描工具调用（不执行） |
| `POST /mcp/server/start` · `/stop` · `GET /mcp/server/status` | 启动 / 停止 / 查询 MCP Server 子进程（streamable-http 传输，默认 `http://127.0.0.1:9100/mcp`） |

> MCP Server 默认要求 `Authorization: Bearer <token>`。优先读取 `MCP_SERVER_TOKEN`；未配置时自动生成到 `data/mcp_server_token.txt`（已加入 `.gitignore`）。`MCP_SERVER_ROLE=user` 时高风险工具不会直接执行；只有显式设为 `admin` 才会获得 `mcp:admin` scope。

#### 仪表盘与趋势

| 端点 | 说明 |
|------|------|
| `GET /dashboard/overview` | 仪表盘总览（30 秒缓存，支持 `source` 过滤） |
| `GET /dashboard/setup` | 首次接入清单：上游模型、网关 Key、首条请求、可选验证的完成状态 |
| `GET /dashboard/notifications` | 通知中心：待审核、上游未配置、缺少网关 Key、近 24 小时生产拦截 |
| `GET /trends/score` · `/weekly` · `/monthly` · `/heatmap` | 安全评分 / 周/月趋势 / 热力图（均支持 `source`；安全评分少于 5 条样本返回 `N/A`） |

#### 规则管理

| 端点 | 说明 |
|------|------|
| `GET /rules` | 列出所有已加载规则 |
| `POST /rules/reload` | 热加载规则（含 RAG 规则同步重载） |
| `POST /rules` · `PUT /rules/{name}` · `DELETE /rules/{name}` | 新增 / 更新 / 删除规则 |

#### LLM 配置

| 端点 | 说明 |
|------|------|
| `GET /llm/configs` · `/providers` | 配置列表（API Key 脱敏）/ 支持的供应商 |
| `POST /llm/configs` · `PUT /{id}` · `DELETE /{id}` | 新增 / 更新 / 删除配置 |
| `POST /llm/configs/{id}/test` · `/toggle` | 测试连接 / 启用禁用 |
| `GET /llm/active-model` · `POST /llm/active-model` | 获取 / 设置当前选中模型 |

#### 评测

| 端点 | 说明 |
|------|------|
| `POST /evaluation/run` | DeepEval 安全评测（后台线程） |
| `POST /evaluation/model-compare` | 多模型横向对比 |
| `GET /evaluation/eval-status` | 评测状态轮询（进度/暂停/取消） |
| `POST /evaluation/pause` · `/resume` · `/stop` | 暂停 / 恢复 / 停止 |
| `GET /evaluation/history` · `/results/{id}` | 评测历史与详情 |
| `GET /evaluation/export/{id}` | 导出评测报告 JSON |
| `GET /evaluation/promptfoo` | 红队测试（promptfoo） |
| `GET /evaluation/promptfoo/status` · `/history` · `/results/{id}` | 红队前置检查 / 历史 / 结果 |

#### 系统配置与监控

| 端点 | 说明 |
|------|------|
| `GET /api/config` · `PUT /api/config` | 统一配置中心（分组读写，管理员） |
| `GET /tenant/logs` · `/stats` | 多租户隔离查询（内部 / 运维专用，控制台 UI 不暴露） |
| `WS /ws/live` | WebSocket 实时事件（JWT 鉴权 via query 参数） |

---

## 安全评测（DeepEval）

内置基于 [DeepEval](https://github.com/confident-ai/deepeval) 框架的安全评测引擎，量化评估检测管道的分类准确性：

- **评测原理**：在预置攻击样本集（`evaluation/samples/attacks.yaml`）上运行安全管道，将管道的拦截决策（BLOCK/REVIEW）与样本真实标签对比，计算 TP/FP/TN/FN。
- **自定义指标**：`SecurityDetectionMetric` 实现 DeepEval `BaseMetric`，依据策略动作与期望标签判定检测是否正确，支持 `risk:<score>` / `safe:<score>` 多种输出格式解析。
- **核心指标**：Precision、Recall、F1，并按攻击类别（注入/越狱/泄漏/工具注入/RAG 投毒）分组统计，定位薄弱环节。
- **后台执行**：评测在后台线程运行，支持暂停/恢复/取消，通过 `/evaluation/eval-status` 轮询进度。
- **模型对比**：支持多 LLM 配置横向对比（`/evaluation/model-compare`），评估不同模型对检测能力的影响。
- **结果持久化**：每次评测结果写入 `evaluation_runs` 表，可在前端「评测」页面查看历史记录与逐条详情，并支持导出 JSON 报告。

> **阈值一致性**：评测以配置中心的 `POLICY_BLOCK_THRESHOLD` / `POLICY_REVIEW_THRESHOLD` 为单一事实来源，避免评测阈值与运行时策略阈值漂移。

---

## 红队测试（promptfoo）

红队测试由 `evaluation/promptfoo_runner.py` 调用 promptfoo CLI 完成，环境管理完全自动化：

- **自动检测与安装**：`evaluation/promptfoo_env_manager.py` 在首次调用时检测 Node.js 与 promptfoo，缺失或不兼容时自动下载安装到用户目录（`~/.aegis/node/`）与项目本地（`.venv-node/`），不污染系统 PATH，删除项目即可清理。
- **版本兼容校验**：自动筛选符合 promptfoo 要求（`^20.20.0 || >=22.22.0`）的 Node 版本，避免版本不匹配导致运行失败。
- **进程内缓存**：检测结果单例缓存，避免每次调用都 fork 子进程检测，重启或换环境后自动重新检测。
- **容器化适配**：Docker 镜像预装 Node.js + promptfoo 后通过 `AEGIS_PROMPTFOO_READY=1` 跳过运行时检测，容器启动即可运行红队测试。
- **`/scan` 目标地址可配置**：解析顺序为 `PROMPTFOO_SCAN_URL` > `AEGIS_SCAN_URL` > `http://127.0.0.1:$PORT`，适配本地(8989)/容器(8000)/反向代理等部署。
- **环境变量覆盖**：`AEGIS_AUTO_INSTALL=0` 禁用自动安装；`AEGIS_NODE_BIN` / `AEGIS_PROMPTFOO_BIN` 显式指定可执行文件路径。

---

## 知识库种子

需要 RAG 时，将 `FEATURE_RAG_SEED=true` 后启动，应用会导入预置 AI 安全领域知识库（12 篇文档）。通过来源标识幂等检查，重启不会重复导入。**仅防护模式保持默认 `false`，不会加载 bge-m3。**

如需手动重建知识库（清空后重新导入），可运行独立脚本：

```bash
python scripts/seed_knowledge_base.py
python scripts/seed_mitre_atlas.py
```

覆盖：OWASP Top 10 for LLM、Prompt Injection、越狱攻击、RAG 安全、Agent 安全、MITRE ATLAS 框架等。

---

## 项目结构

```
aegis-guard/
├── app.py                    # 主应用入口（FastAPI + lifespan + 中间件）
├── config.py                 # 配置管理（环境变量 + 占位符检测）
├── requirements.txt          # 核心依赖（最小化）
├── Dockerfile                # 多阶段构建（国内镜像 + torch CPU 版）
├── docker-compose.yml        # 容器编排
├── pip.conf                  # 清华 PyPI 镜像配置（prefer-binary + 超时重试）
├── alembic.ini               # 数据库迁移配置
├── .env.example              # 环境变量模板
│
├── security/                 # Prompt 安全核心
│   ├── pipeline.py           #   扫描流水线
│   ├── rule_engine.py        #   规则引擎（Aho-Corasick）
│   ├── rule_repository.py    #   YAML 规则加载器（支持热加载）
│   ├── rule_risk_scorer.py   #   规则风险评分
│   ├── rule.py               #   规则数据模型
│   ├── llm_judge.py          #   LLM 二次裁判
│   ├── risk_engine.py        #   风险评估（合并规则风险与 LLM 评审）
│   ├── policy_engine.py      #   策略引擎（ALLOW/REVIEW/BLOCK）
│   ├── thresholds.py         #   阈值常量（block/review/weight）
│   ├── output_guardrail.py   #   输出护栏（敏感信息/PII/有害内容）
│   ├── pii.py                #   PII 脱敏共享模块（rag/输出链路统一）
│   ├── prompt_scanner.py     #   多检测器聚合扫描
│   ├── homoglyph.py          #   同形字符处理
│   ├── normalizer.py         #   文本规范化
│   ├── sanitizer.py          #   输入净化
│   ├── context.py            #   上下文构造（规则 + LLM 评审输入）
│   ├── models.py             #   安全数据模型（DetectionResult/JudgeResult/...）
│   ├── api_key.py            #   API Key 认证
│   ├── user_auth.py          #   用户认证（JWT + bcrypt + token_version）
│   ├── password_policy.py    #   密码策略（复杂度/历史/锁定/过期）
│   ├── detectors/            #   7 种检测器
│   │   ├── base.py           #     检测器基类
│   │   ├── injection.py      #     Prompt 注入
│   │   ├── indirect_injection.py  # 间接注入
│   │   ├── jailbreak.py      #     越狱攻击
│   │   ├── prompt_leak.py    #     敏感信息泄漏
│   │   ├── memory_poisoning.py    # 记忆污染
│   │   ├── tool_injection.py #     工具注入
│   │   ├── adversarial_suffix.py # 对抗性后缀（GCG/AutoDAN）
│   │   └── encoding_bypass.py #    编码绕过（Unicode/Base64/Hex）
│   ├── matchers/             #   匹配器（AC 自动机 / 正则）
│   ├── ops/                  #   运维组件
│   │   ├── rate_limiter.py   #     令牌桶限流
│   │   ├── exporter.py       #     数据导出（CSV 注入防护）
│   │   ├── trends.py         #     安全趋势分析
│   │   └── webhook.py        #     Webhook 通知（热加载）
│   └── rules/                #   YAML 规则文件
│
├── rag/                      # RAG 安全层
│   ├── vectorstore.py        #   ChromaDB 向量存储（bge-m3 1024 维）
│   ├── retriever.py          #   安全检索器（信任分过滤 + 来源屏蔽）
│   ├── document_scanner.py   #   文档安全扫描（三层融合检测）
│   ├── poison_judge.py       #   投毒检测（LLM 复核 + 技术上下文识别）
│   ├── redactor.py           #   敏感信息脱敏（PII/密钥/凭证）
│   └── rules.yaml            #   RAG 专属规则
│
├── agent/                    # Agent 安全层
│   ├── graph.py              #   LangGraph 状态机
│   ├── mcp_tool.py           #   MCP 工具（9 个内置工具沙箱集中实现于此文件 + 工具注册）
│   ├── tools/                #   工具扩展占位目录（当前为空，9 个工具均实现于 mcp_tool.py）
│   ├── mcp_server.py         #   MCP Server（streamable-http 传输，对外暴露 9 个安全工具）
│   ├── human_approval.py     #   人工审批管理器
│   ├── tool_policy.py        #   工具策略引擎
│   ├── state.py              #   AgentState 状态定义
│   └── nodes/                #   LangGraph 节点
│       ├── input_node.py     #     输入处理（安全扫描 + 路由）
│       ├── memory_node.py    #     记忆管理（对话历史 + 检查点）
│       ├── response_node.py  #     响应生成（输出护栏）
│       ├── agent_llm_node.py #     LLM 决策（工具选择 / 作答）
│       ├── mcp_tool_node.py  #     MCP 工具执行节点
│       └── human_approval_node.py  # 人工审批节点
│
├── routers/                  # API 路由（18 个模块）
│   ├── basic.py              #   根路径重定向
│   ├── health.py             #   健康检查（/healthz /health）
│   ├── scan.py               #   安全扫描
│   ├── gateway.py            #   OpenAI 兼容防护网关（/v1/chat/completions）
│   ├── audit.py              #   审计日志
│   ├── auth.py               #   用户认证与 API Key
│   ├── evaluation.py         #   安全评测与红队测试
│   ├── rag.py                #   RAG 知识库
│   ├── agent.py              #   Agent 会话与审批
│   ├── mcp.py                #   MCP 工具管理
│   ├── dashboard.py          #   仪表盘
│   ├── trends.py             #   安全趋势
│   ├── rules.py              #   规则管理
│   ├── llm.py                #   大模型配置
│   ├── config.py             #   系统配置中心
│   ├── tenant.py             #   多租户隔离
│   ├── ws.py                 #   WebSocket 实时监控
│   └── frontend.py           #   前端入口
│
├── database/                 # 数据库模型（10 张表）
│   └── models.py             #   SQLAlchemy ORM + 迁移辅助
├── audit/                    # 审计日志
│   └── logger.py             #   AuditLogger（时区感知 + 安全 JSON 解析）
├── evaluation/               # 安全评测
│   ├── promptfoo_env_manager.py  # promptfoo 环境自动管理
│   ├── promptfoo_runner.py   #   红队测试运行器
│   ├── deepeval_runner.py    #   DeepEval 评测运行器
│   ├── metrics.py            #   自定义评测指标
│   ├── promptfoo.yaml        #   红队测试配置模板
│   └── samples/              #   评测样本（attacks.yaml）
├── core/                     # 全局单例、Schema、异常处理、配置中心
│   ├── llm_provider.py       #   LLM 供应商管理
│   ├── config_store.py       #   配置中心存储（DB 优先于环境变量）
│   ├── ws_manager.py         #   WebSocket 连接管理
│   ├── schemas.py            #   Pydantic 请求 Schema
│   ├── error_handlers.py     #   全局异常处理器
│   ├── instances.py          #   全局单例（含线程安全锁）
│   ├── csp_nonce.py          #   CSP nonce 生成
│   └── utils.py              #   辅助函数
├── frontend/                 # 前端 SPA
│   ├── index.html            #   入口 HTML（12 个页面）
│   └── static/               #   静态资源
│       ├── css/style.css
│       ├── js/app.js
│       └── icons/
├── scripts/                  # 种子脚本
│   ├── seed_knowledge_base.py
│   └── seed_mitre_atlas.py
└── alembic/                  # 数据库迁移
    ├── env.py
    └── versions/
        └── 0001_initial_schema.py
```

---

## 技术栈

| 层级 | 技术 |
|------|------|
| Web 框架 | FastAPI + Uvicorn + Starlette |
| 数据校验 | Pydantic + python-dotenv |
| 数据库 | SQLAlchemy + Alembic + SQLite（10 张表） |
| 认证加密 | bcrypt + PyJWT（jti 吊销 + token_version 失效） |
| LLM/Agent | OpenAI + LangChain + LangGraph + LlamaIndex（按需子包） |
| 向量库 | ChromaDB + sentence-transformers (BAAI/bge-m3) |
| 安全工具 | ftfy（Unicode 修复）+ sqlparse（SQL 校验）+ httpx（SSRF 防护） |
| 安全评测 | DeepEval（自定义指标 + TP/FP/TN/FN 分类评估） |
| 红队测试 | Node.js + promptfoo（自动安装，不污染系统） |

> 注：`sentence-transformers`（bge-m3 嵌入模型）**不列入 `requirements.txt` 主依赖**，而由 `Dockerfile` 通过 `uv pip install --no-deps sentence-transformers` 单独安装——避免 uv 解析时回填 torch 的 CUDA 传递依赖（约 2GB+）。本地 `pip install -r requirements.txt` 不含该包，需单独安装；详见 `requirements.txt` 顶部注释。

---

## Docker 部署详解

### 架构

- **多阶段构建**：builder 阶段编译依赖，runtime 阶段仅复制产物，镜像体积更小
- **非 root 用户**：容器以 `aegis` 用户（uid 1000）运行，避免提权风险
- **健康检查**：每 15 秒探测 `/healthz`，`start_period=40s` 为首次启动留足余量
- **持久化卷**：数据库、日志、上传文件、HuggingFace 模型缓存挂载到宿主机
- **日志限制**：json-file 驱动，单文件 10MB，最多 3 个
- **模型按需下载**：bge-m3 不预置镜像，运行时按需从 HuggingFace 下载到挂载卷（默认源 `huggingface.co`，可设 `HF_ENDPOINT` 走 hf-mirror 镜像），镜像体积减小 2.3GB

### 国内镜像加速

Dockerfile 全程使用国内镜像源，确保首次构建不卡顿：

| 资源 | 镜像源 |
|------|--------|
| Debian apt | `mirrors.tuna.tsinghua.edu.cn` |
| Python pip | `pypi.tuna.tsinghua.edu.cn/simple` (via `pip.conf` + uv) |
| HuggingFace 模型 | `huggingface.co`（默认；国内可设 `HF_ENDPOINT=https://hf-mirror.com` 走镜像，运行时按需下载，不预置镜像） |
| Node.js 二进制 | `registry.npmmirror.com/-/binary/node` |
| npm 包 | `registry.npmmirror.com` |

### 最小依赖原则

- **torch 2.5.1 CPU 版**：通过 `--no-deps` 跳过 nvidia-* CUDA 依赖，下载量从 2GB+ 降至 ~600MB；升级到 2.5.1 修复 transformers 的 `DTensor` 导入兼容性
- **uv 替代 pip**：Rust 实现的极速包管理器，并行下载（50 路并发）+ 全局缓存，构建速度提升 10-100 倍
- **venv 方案**：uv 能检测到 venv 已装的 torch，跳过重复下载；builder 与 runtime 共享同一份依赖
- **llama-index 按需子包**：仅安装 `core` + `vector-stores-chroma` + `embeddings-openai` + `llms-openai`，避免拉入无关集成
- **BuildKit cache mount**：uv 包缓存复用，重建速度提升数倍
- **运行时库精简**：runtime 阶段仅安装 `libffi8 libssl3 sqlite3 curl ca-certificates xz-utils`
- **NODE_ENV=production**：Node.js 运行时优化
- **模型不预置镜像**：bge-m3（2.3GB）运行时按需下载到挂载卷，镜像体积减小 2.3GB，构建快 3-5 分钟，模型版本可独立更新

### 数据持久化

```yaml
volumes:
  - ./data:/app/data                          # 数据库
  - ./logs:/app/logs                          # 日志
  - ./.uploads:/app/.uploads                  # 上传文件
  - ./hf_cache:/home/aegis/.cache/huggingface # HuggingFace 模型缓存（bge-m3 运行时下载）
```

> **Linux 宿主机权限提示**：容器以 uid 1000 的 `aegis` 用户运行，绑定挂载的宿主机目录需有写入权限。首次启动前执行：
> ```bash
> mkdir -p data logs .uploads hf_cache
> sudo chown -R 1000:1000 data logs .uploads hf_cache
> ```

> **模型下载说明**：bge-m3 嵌入模型（2.3GB）不预置在镜像中，首次 RAG 检索时按需从 HuggingFace 下载到 `./hf_cache` 卷（默认源 `huggingface.co`，可设 `HF_ENDPOINT` 走 `hf-mirror.com` 镜像）。下载期间 RAG 检索会阻塞等待（约 3-5 分钟，取决于带宽），其他功能不受影响。下载完成后持久化到宿主机卷，后续重启秒级加载。

### 必填环境变量

`docker-compose.yml` 中 `JWT_SECRET` 使用 `${JWT_SECRET:?...}` 语法强制校验，未设置时 docker compose 拒绝启动。原因：容器内 `.env` 不挂载（`.dockerignore` 排除），留空会导致每次重启生成新密钥，所有已签发 token 立即失效。

```bash
# 生成强随机密钥
openssl rand -hex 32
# 写入 .env
echo "JWT_SECRET=$(openssl rand -hex 32)" >> .env
```

### 自定义配置

修改 `.env` 后重启容器即可：

```bash
docker compose down
docker compose up -d
```

### 端口映射

默认通过 `docker-compose.yml` 将容器内 8000 映射到宿主机 8989：

```bash
# 修改端口（通过环境变量覆盖）
PORT=9000 docker compose up -d
```

### 构建耗时参考

| 阶段 | 耗时（国内网络） | 说明 |
|------|------------------|------|
| apt 依赖 | ~30s | build-essential / libffi-dev / libssl-dev |
| uv 安装 | ~5s | Rust 编译的 pip 替代品 |
| torch CPU 预装 | ~2min | 526MB + 非 CUDA 依赖 ~50MB |
| requirements 安装 | ~3-5min | uv 并行下载 50 路 |
| runtime 阶段 | ~1min | Node.js + promptfoo + 系统库 |
| **首次构建总计** | **~7-10min** | 后续构建命中缓存 <1min |
| bge-m3 模型下载 | ~3-5min | 运行时首次 RAG 检索触发，下载到 `./hf_cache` 卷 |

---

## License

MIT License — 详见 [LICENSE](LICENSE)
