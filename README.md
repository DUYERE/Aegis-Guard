# Aegis Guard

**面向 LLM 应用的 Prompt + RAG + Agent 三层安全防护平台。**

Aegis Guard 位于模型调用之前，检查用户输入、检索上下文、工具调用参数和模型输出。它既可以作为 OpenAI 兼容网关接入现有应用，也可以独立作为安全扫描、攻击验证和效果评测平台使用。

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.121-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)

---

## 为什么需要它

直接给 LLM 增加一个“敏感词过滤器”通常不够。真实攻击会出现在多个位置：

- 用户输入中的 Prompt Injection、越狱、编码绕过和对抗性后缀；
- RAG 文档中的投毒内容、伪造来源和间接注入；
- Agent 工具参数、工具返回结果和对话记忆中的恶意指令；
- 模型输出中的系统提示词、密钥、PII 和有害内容。

Aegis Guard 把这些问题拆成 **输入防护、检索防护、工具防护、输出防护** 四段，并通过审计、人工审批和评测形成闭环。

## 核心能力

| 模块 | 能力 |
|---|---|
| **Prompt 安全** | 规则引擎 + LLM Judge；8 个注册检测器；同形字符归一化、Unicode 控制字符清洗、编码绕过、混淆文本检测、GCG/AutoDAN 对抗后缀、间接注入、记忆污染、工具注入检测 |
| **输出护栏** | 检测系统提示词泄漏、API Key/凭证、PII 和有害内容；支持 `mask` / `hash` / `mask_tail` 三种脱敏策略 |
| **RAG 安全** | 入库前扫描、投毒检测、来源信任分、来源屏蔽、PII 脱敏；生产库与测试库使用独立 collection |
| **Agent 安全** | LangGraph 编排；9 个内置工具沙箱；工具策略引擎；`BLOCK` / `REVIEW` / `ALLOW` 三档决策；人工审批 HITL |
| **OpenAI 兼容网关** | `POST /v1/chat/completions`；输入、`tool_calls`、工具结果和输出扫描；上游模型 Key 只保存在服务端 |
| **运营与审计** | 全量扫描审计、租户隔离、CSV/JSON 导出、实时 WebSocket、仪表盘、趋势与通知中心 |
| **安全评测** | DeepEval 计算 Precision / Recall / F1；promptfoo 执行红队测试；按攻击类别定位薄弱环节 |

## 快速开始

### 方式一：Docker 部署（推荐）

```bash
git clone https://github.com/DUYERE/Aegis-Guard.git
cd Aegis-Guard

cp .env.example .env
# 至少设置 JWT_SECRET（可用下面的命令生成）
# openssl rand -hex 32

docker compose up -d --build
docker compose logs -f aegis-guard
```

访问：

- 控制台：`http://localhost:8989/app`
- 健康检查：`http://localhost:8989/healthz`
- Swagger：`http://localhost:8989/docs`（仅 `DEBUG=True` 时开放）

默认管理员用户名为 `admin`。首次启动时：

- 如果 `.env` 中的 `DEFAULT_ADMIN_PASSWORD` 符合密码策略，则使用该密码；
- 否则自动生成合规的随机密码，**只打印在启动日志中**；
- 首次登录后会被强制要求修改密码。

> `JWT_SECRET` 在 Docker 部署中是必填项。`docker-compose.yml` 会校验该变量，未设置时拒绝启动。随机密钥会导致已签发的登录状态全部失效。

### 方式二：本地开发

要求 Python 3.10+。

```bash
git clone https://github.com/DUYERE/Aegis-Guard.git
cd Aegis-Guard

python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
alembic upgrade head
python app.py
```

RAG 模式还需要 `sentence-transformers` 及其 PyTorch 依赖。Docker 镜像已经处理这些依赖；本地运行时若只做 Prompt 防护和网关，可使用轻量依赖：

```bash
pip install -r requirements-protection.txt
```

并在 `.env` 中关闭不使用的模块：

```dotenv
FEATURE_RAG=false
FEATURE_RAG_SEED=false
FEATURE_EVALUATION=false
FEATURE_AGENT=false      # 不运行 Agent 时可关闭
FEATURE_MCP=false        # 不需要内置 MCP 工具时可关闭
```

首次启动会创建管理员账号，密码规则与 Docker 部署相同。

## 配置说明

### `.env`：部署级配置

`.env` 负责服务启动所需的少量参数；其余运行期配置优先在控制台的「系统设置 → 系统集成配置」中管理。

| 变量 | 默认值 | 说明 |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `8989` | 监听地址和端口；Docker 内部固定监听 `0.0.0.0:8000` |
| `DEBUG` | `False` | 是否开放 `/docs`、`/redoc`、`/openapi.json`；生产保持 `False` |
| `DATABASE_URL` | `sqlite:///./data/platform.db` | 默认 SQLite；切换数据库需同步执行迁移 |
| `JWT_SECRET` | 本地首次启动自动生成；Docker 必填 | JWT 签名密钥，生产必须使用固定强随机值 |
| `DEFAULT_ADMIN_PASSWORD` | 留空 | 首次管理员密码；留空或不符合策略时自动生成随机密码 |
| `LLM_PROVIDER` / `LLM_API_KEY` / `LLM_BASE_URL` / `LLM_MODEL_NAME` | 百炼 / 空 | 上游模型配置；也可以完全在控制台添加，UI 配置优先 |
| `FEATURE_GATEWAY` | `true` | 是否注册 OpenAI 兼容网关 |
| `FEATURE_RAG` | `true` | 是否加载 RAG 与 Chroma；只做防护时建议关闭 |
| `FEATURE_AGENT` | `true` | 是否加载 LangGraph Agent |
| `FEATURE_MCP` | `true` | 是否注册 MCP 工具路由 |
| `FEATURE_EVALUATION` | `false` | 是否加载 DeepEval / promptfoo 评测 |
| `FEATURE_LLM_JUDGE` | `true` | `/scan` 是否调用 LLM Judge；关闭后只走规则 |
| `GATEWAY_MODEL_ID` | 空 | 网关默认上游模型 ID；留空时按 gateway → scan → 第一个启用配置选择 |
| `GATEWAY_SCAN_OUTPUT` | `true` | 是否扫描模型输出 |
| `GATEWAY_REVIEW_ACTION` | `block` | 网关遇到 `REVIEW` 时阻断还是放行 |
| `GATEWAY_BUFFER_STREAM` | `true` | 是否先缓冲完整 SSE 再扫描；`false` 为透传模式 |
| `RATE_LIMIT` / `RATE_BURST` | `10` / `30` | 令牌桶限流参数 |
| `CORS_ORIGINS` | 本地地址 | 允许的跨域来源；不要使用通配符 + 凭据组合 |
| `HF_ENDPOINT` | `https://huggingface.co` | 国内网络可改为 `https://hf-mirror.com` |

完整变量说明见 [`.env.example`](.env.example)。

### 控制台配置

管理员可以在「系统设置」中集中管理：

- 功能开关、网关参数、安全阈值、限流参数；
- 网页搜索、SMTP 邮件、企业微信/钉钉/Slack Webhook；
- Embedding 模型与推理设备；
- API Key、用户、密码策略和系统时区。

机密字段在前端只显示末 4 位；留空不会覆盖已保存的密钥。

## 接入方式

### 方式一：OpenAI 兼容网关

在「系统设置 → API Key」中创建一个具备 `gateway` 作用域的 Key，然后把业务应用的 Base URL 指向 Aegis：

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8989/v1",
    api_key="ak-xxxxxxxx",  # Aegis 的 Key，不是上游模型 Key
)

resp = client.chat.completions.create(
    model="qwen-plus",  # 与已启用的上游模型一致
    messages=[{"role": "user", "content": "帮我总结这份文档"}],
)
```

网关处理流程：

1. 校验 JWT 或 API Key；
2. 对用户输入、检索文本、`tool_calls` 参数和工具结果做输入扫描；
3. `BLOCK` 直接返回 OpenAI 风格错误；`REVIEW` 默认按阻断处理；
4. 转发到上游模型，真实上游 Key 不下发给客户端；
5. 对非流式响应逐 choice 做输出护栏；流式响应默认整段缓冲后扫描再返回。

响应头会带上 `X-Aegis-Action`、`X-Aegis-Risk`、`X-Aegis-Latency-Ms`、`X-Aegis-Request-Id`，便于业务侧记录和告警。

> 当 `GATEWAY_BUFFER_STREAM=false` 时，SSE 会透传，已经发给用户的 token 无法撤回，因此输出阶段不再阻断。这是流式协议本身的限制，不是检测失效。

### 方式二：扫描 API

如果 Agent 使用 Anthropic、Gemini 原生协议，或者无法修改 `base_url`，可以在调用链中接入扫描接口：

| 检查点 | 接口 | 目的 |
|---|---|---|
| 用户输入进入模型前 | `POST /scan` | 检测直接/间接注入、越狱和敏感信息 |
| 工具参数执行前 | `POST /scan` | 检查工具调用参数中的恶意指令 |
| 工具结果回填上下文前 | `POST /scan` | 防止间接注入进入下一轮对话 |
| 最终回复返回用户前 | `POST /scan/output` | 检测泄漏、PII 和有害内容，并执行脱敏 |

`/scan` 的检测结果包含 `action`、`risk_score`、`reason` 和命中详情。业务方应把 `BLOCK` / `REVIEW` 作为失败处理，而不是自动改写 Prompt 后重试。

> 网关只负责检查，不会替 Agent 执行工具。工具白名单、参数校验、数据库权限和沙箱仍应由 Agent 自己负责。

## 控制台

控制台按“生产防护”和“安全验证”分开，避免靶场数据污染生产指标。

| 页面 | 用途 |
|---|---|
| 总览 | 生产与验证流量概览、首次接入清单、待审核和安全通知 |
| 防护网关 | 上游模型状态、Base URL、网关 Key、接入示例和生产事件 |
| 生产知识库 | 生产 RAG 文档入库、检索、来源屏蔽；默认只读，写入前需显式解锁 |
| 攻击验证实验室 | Prompt、RAG、Agent、MCP 四类攻击验证；使用独立测试库和验证事件 |
| 评测与报告 | DeepEval 安全评测、模型对比、promptfoo 红队测试和历史报告 |
| 审计日志 | 按来源、动作、风险、时间和关键词查询，支持人工审核与导出 |
| 实时监控 | WebSocket 推送的扫描事件与风险告警 |
| 安全趋势 | 安全评分、周/月趋势、每日热力图 |
| 规则与阈值 | YAML 规则查看、热加载、新增、修改和删除 |
| 大模型配置 | 供应商、模型、Base URL、连通性测试和启用状态 |
| 系统设置 | 集成配置、API Key、用户与密码策略 |

审计事件带有 `source` 字段：`gateway` 表示生产网关，`scan` / `agent` / `rag` / `evaluation` 表示验证或内部来源。历史未标记事件统一显示为“未标记”，不会伪造成生产流量。

## 架构

```mermaid
flowchart TB
    Client["Web 控制台 / OpenAI SDK / Agent"] --> API["FastAPI 控制面"]

    subgraph CORE [安全核心]
        Pipeline["Prompt 扫描流水线"]
        Policy["策略引擎"]
        Output["输出护栏"]
        RAG["RAG 安全"]
        Agent["LangGraph Agent"]
    end

    API --> Gateway["OpenAI 兼容网关"]
    API --> Pipeline
    API --> RAG
    API --> Agent
    API --> Ops["审计 / 仪表盘 / 评测 / WebSocket"]

    Gateway --> Pipeline
    Pipeline --> Policy
    Policy -->|ALLOW| Upstream["上游 LLM"]
    Policy -->|BLOCK / REVIEW| Ops
    Upstream --> Output
    Output --> Gateway

    RAG --> Chroma[("ChromaDB")]
    Agent --> Tools["工具沙箱 / HITL"]
```

核心请求路径可以概括为：

```text
输入 → 规则快路径 → LLM Judge（可选）→ 策略决策 → 上游模型 → 输出护栏 → 审计
```

RAG 在文档入库和检索结果进入 Prompt 前各做一次扫描；Agent 在工具调用前做策略预检，高风险调用进入人工审批队列。

## 主要接口

| 模块 | 端点 |
|---|---|
| 健康检查 | `GET /healthz`、`GET /health`、`GET /features` |
| 认证与用户 | `POST /login`、`POST /logout`、`GET /me`、`POST /change-password`、`GET/POST /users` |
| API Key | `POST /auth/keys/generate`、`GET /auth/keys`、`DELETE /auth/keys/revoke` |
| 扫描 | `POST /scan`、`POST /scan/batch`、`POST /scan/output` |
| 网关 | `POST /v1/chat/completions`、`GET /v1/models`、`GET /gateway/status` |
| RAG | `POST /rag/ingest`、`POST /rag/upload/batch`、`GET /rag/query`、`POST /rag/block-source` |
| Agent | `POST /agent/run`、`GET /agent/sessions`、`GET /agent/approvals`、`POST /agent/approve/{id}` |
| MCP | `GET /mcp/tools`、`POST /mcp/execute`、`POST /mcp/scan`、`POST /mcp/server/start` |
| 审计与趋势 | `GET /audit/logs`、`GET /audit/stats`、`GET /dashboard/overview`、`GET /trends/score` |
| 评测 | `POST /evaluation/run`、`GET /evaluation/history`、`GET /evaluation/promptfoo` |
| 配置 | `GET/PUT /api/config`、`GET/POST /llm/configs` |
| 实时事件 | `WS /ws/live` |

接口的完整参数和响应结构以运行中的 Swagger 为准。生产环境默认关闭 Swagger，需要临时设置 `DEBUG=True` 后访问 `/docs`。

## 安全设计

- **认证**：bcrypt 密码哈希、JWT 登录、`jti` 登出吊销、`token_version` 改密失效；API Key 使用 SHA-256 哈希存储。
- **授权**：API Key 支持 `prod/test/dev` 环境和 `gateway/scan` 作用域；网关和扫描入口按最小作用域校验。
- **隔离**：审计日志、Agent 会话等敏感数据按用户隔离；生产 RAG 与测试 RAG 使用不同 collection。
- **审计**：记录 Prompt、检测结果、风险分、动作、延迟、用户、IP 和来源，支持审核与导出。
- **容器**：Docker 以非 root 用户运行；数据库、日志、上传文件和模型缓存使用独立挂载卷。
- **导出**：CSV 导出对 `= + - @` 开头的单元格做公式注入防护。

### 已知边界

- 网关只兼容 OpenAI **Chat Completions**；不支持 `/v1/responses`、Anthropic Messages、Gemini 原生协议。
- 当前只扫描文本；图片、音频和视频内容不做检测，多模态请求只检查文本部分。
- `GATEWAY_BUFFER_STREAM=false` 时流式输出不做输出阻断。
- Aegis 的 RAG 防护覆盖自身 Chroma 库；使用外部向量库时，需要在入库前和检索结果进入 Prompt 前自行调用 `/scan`。
- 当前的 MCP Server 是“工具提供方”，不是 MCP 反向代理；外部 MCP 工具需要自行加扫描中间件。
- 默认按单进程部署；JWT 登出吊销和限流使用进程内状态，多 worker 部署需要共享存储（如 Redis）。
- 工具是否真正执行由 Agent 决定；Aegis 不做通用 WAF，也不替代业务系统的鉴权、数据库权限和沙箱。

## 安全评测

### DeepEval

在预置攻击样本上运行安全管道，将 `BLOCK` / `REVIEW` 决策与真实标签比较，计算 TP/FP/TN/FN 及 Precision、Recall、F1：

- 指标实现：`evaluation/metrics.py` 的 `SecurityDetectionMetric`；
- 样本：`evaluation/samples/attacks.yaml`；
- 结果写入 `evaluation_runs` 表，可在控制台查看历史和逐条详情；
- 评测阈值与运行期 `POLICY_*` 配置保持一致，避免评测结果和线上策略漂移。

### promptfoo

红队测试由 `evaluation/promptfoo_runner.py` 调用 promptfoo CLI：

- 本地首次运行时自动检测并安装兼容版本的 Node.js 和 promptfoo，不污染系统 PATH；
- Docker 镜像已预装 Node.js 和 promptfoo；
- 目标扫描地址可通过 `PROMPTFOO_SCAN_URL`、`AEGIS_SCAN_URL` 或服务端口配置；
- 默认 `FEATURE_EVALUATION=false`，需要时在 `.env` 或控制台开启。

## 项目结构

```text
Aegis Guard/
├── app.py                  # FastAPI 入口、生命周期、中间件和路由注册
├── config.py               # 部署级环境变量
├── security/               # Prompt 检测、规则、策略、输出护栏、认证
├── rag/                    # 文档扫描、向量存储、检索和投毒判断
├── agent/                  # LangGraph、MCP 工具沙箱、人工审批和策略
├── routers/                # HTTP / WebSocket 路由
├── database/               # SQLAlchemy 模型与数据库初始化
├── audit/                  # 审计日志写入和格式化
├── evaluation/             # DeepEval、promptfoo 和评测样本
├── frontend/               # 控制台 SPA（HTML / CSS / JavaScript）
├── alembic/                # 数据库迁移
├── scripts/                # 知识库种子与运维脚本
├── Dockerfile
├── docker-compose.yml
└── .env.example
```

## 技术栈

| 层级 | 技术 |
|---|---|
| Web / API | FastAPI、Uvicorn、Starlette、Pydantic |
| 数据 | SQLAlchemy、Alembic、SQLite |
| 认证 | bcrypt、PyJWT |
| LLM / Agent | OpenAI SDK、LangChain、LangGraph |
| RAG | ChromaDB、LlamaIndex、BAAI/bge-m3 |
| 安全检测 | 自实现 Aho-Corasick、ftfy、sqlparse、httpx |
| 评测 | DeepEval、promptfoo |
| 前端 | 原生 HTML / CSS / JavaScript |

## 开发检查

修改代码后至少执行：

```bash
python -m compileall -q .
node --check frontend/static/js/app.js
curl http://127.0.0.1:8989/healthz
```

## License

MIT License，详见 [LICENSE](LICENSE)。
