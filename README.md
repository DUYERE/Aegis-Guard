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
| **Agent 安全** | LangGraph 编排；内置工具沙箱（SQL 仅查演示库、代码执行仅模拟校验）；工具策略引擎；`BLOCK` / `REVIEW` / `ALLOW` 三档决策；人工审批 HITL |
| **OpenAI 兼容网关** | `POST /v1/chat/completions`；输入、`tool_calls`、工具结果和输出扫描；API Key 限流与月度 Token 配额；`fast` / `strict` / `off` 流式防护模式 |
| **外部 Agent Guard API** | `POST /v1/guard/tool-call` 工具调用防护、`POST /v1/guard/rag-result` 检索结果防护，供任意 Agent 框架接入 |
| **运营与审计** | 全量扫描审计（可配置保留天数与 Prompt PII 脱敏）、人工审核与误报/漏报标注、CSV/JSON 导出、实时 WebSocket、仪表盘、趋势与 Webhook 告警去重 |
| **资产台账** | 只读聚合上游模型、API Key、规则检测器、Agent 会话、MCP 工具与 RAG 来源；不触发模型加载或向量库查询 |
| **可追踪审计** | 网关、扫描和 Agent 请求共享 `trace_id`，并区分“仅观测 / 网关阻断 / Agent 阻断 / 待审批 / 上游异常”等执行状态 |
| **离线安全评测** | 内置攻击样本集离线基准评测：Precision / Recall / F1、平均与 P95 延迟，按攻击类别定位薄弱环节；攻击验证实验室提供 5 个可复现攻击剧本 |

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
| `FEATURE_RAG` | `false` | 是否加载 RAG 与 Chroma；默认关闭，仅作为可选验证靶场，只做防护时无需依赖 |
| `FEATURE_AGENT` | `true` | 是否加载 LangGraph Agent |
| `FEATURE_MCP` | `true` | 是否注册 MCP 工具路由 |
| `FEATURE_EVALUATION` | `false` | 是否加载离线安全基准评测 |
| `FEATURE_LLM_JUDGE` | `true` | `/scan` 是否调用 LLM Judge；关闭后只走规则 |
| `GATEWAY_MODEL_ID` | 空 | 网关默认上游模型 ID；留空时按 gateway → scan → 第一个启用配置选择 |
| `GATEWAY_SCAN_OUTPUT` | `true` | 是否扫描模型输出 |
| `GATEWAY_REVIEW_ACTION` | `block` | 网关遇到 `REVIEW` 时阻断还是放行 |
| `GATEWAY_STREAM_MODE` | `fast` | 流式输出防护：`fast` 逐块 PII 脱敏 + 滑窗命中即终止；`strict` 整段缓冲扫描；`off` 仅输入防护 |
| `GATEWAY_AUDIT_PROMPT_MASK` | `false` | 审计入库前是否对 Prompt/输出做 PII 脱敏 |
| `AUDIT_RETENTION_DAYS` | `90` | 审计日志保留天数，后台每 6 小时清理；`0` 不自动清理 |
| `RATE_LIMIT` / `RATE_BURST` | `10` / `30` | 令牌桶限流参数 |
| `CORS_ORIGINS` | 本地地址 | 允许的跨域来源；不要使用通配符 + 凭据组合 |
| `HF_ENDPOINT` | `https://huggingface.co` | 国内网络可改为 `https://hf-mirror.com` |

完整变量说明见 [`.env.example`](.env.example)。

### 控制台配置

管理员可以在「系统设置」中集中管理：

- 功能开关、网关参数、安全阈值、限流参数；
- 企业微信/钉钉/Slack Webhook 告警与去重节流；
- Embedding 模型与推理设备（默认 `BAAI/bge-small-zh-v1.5`，仅 RAG 靶场使用）；
- API Key（可设每分钟限流与月度 Token 配额）、用户、密码策略和系统时区。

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
5. 对非流式响应逐 choice 做输出护栏；流式响应按 `GATEWAY_STREAM_MODE` 处理（默认 `fast`：逐块 PII 脱敏 + 滑动扫描，命中高置信恶意内容立即终止流；`strict` 整段缓冲后扫描下发）。

响应头会带上 `X-Aegis-Action`、`X-Aegis-Risk`、`X-Aegis-Latency-Ms`、`X-Aegis-Request-Id`，便于业务侧记录和告警。

> `fast` 模式为低延迟流式，已下发给客户端的片段无法撤回，检测命中后会立即中止后续输出并通过响应头/审计标记拦截；对完整性要求高的场景请选 `strict`。`off` 模式仅做输入防护，输出直接透传。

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
| 资产台账 | 管理员只读视图：模型、凭证、规则、Agent 会话、MCP 工具与 RAG 来源统一列出状态和最近更新时间 |
| 防护网关 | 上游模型状态、Base URL、网关 Key、接入示例和生产事件 |
| 生产知识库 | 生产 RAG 文档入库、检索、来源屏蔽；默认只读，写入前需显式解锁 |
| 攻击验证实验室 | Prompt、RAG、Agent、MCP 四类攻击验证 + 5 个可复现攻击剧本；使用独立测试库和验证事件 |
| 评测与报告 | 离线安全基准评测（Precision/Recall/F1、平均与 P95 延迟）、历史报告导出 |
| 审计日志 | 按来源、动作、风险、时间、关键词和人工标注查询，支持人工审核、误报/漏报标注与导出 |
| 实时监控 | WebSocket 推送的扫描事件与风险告警 |
| 安全趋势 | 可解释指标：请求量、拦截率、人工标注误报率、P95 延迟，以及周/月趋势与每日热力图 |
| 规则与阈值 | YAML 规则查看、热加载、在线试跑、新增、修改和删除 |
| 大模型配置 | 供应商、模型、Base URL、连通性测试和启用状态 |
| 系统设置 | 集成配置、API Key、用户与密码策略 |

审计事件带有 `source` 字段：`gateway` 表示生产网关，`scan` / `agent` / `rag` / `evaluation` 表示验证或内部来源。历史未标记事件统一显示为“未标记”，不会伪造成生产流量。

新事件同时带有 `trace_id` 和 `enforcement_status`。`trace_id` 把网关请求、Agent 消息、人工审批和审计决策串成一条时间线；`enforcement_status` 单独记录实际执行结果（`observed` / `blocked_gateway` / `blocked_agent` / `pending` / `unknown`），避免把“策略判定为 BLOCK”误读成“已经被网关阻断”。历史记录默认显示为未知。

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
    API --> Ops["审计 / 资产台账 / 仪表盘 / 评测 / WebSocket"]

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
| 外部 Agent 防护 | `POST /v1/guard/tool-call`、`POST /v1/guard/rag-result` |
| RAG 靶场 | `POST /rag/ingest`、`POST /rag/upload/batch`、`GET /rag/query`、`POST /rag/block-source` |
| Agent | `POST /agent/run`、`GET /agent/sessions`、`GET /agent/approvals`、`POST /agent/approve/{id}` |
| MCP | `GET /mcp/tools`、`POST /mcp/execute`、`POST /mcp/scan`、`POST /mcp/server/start` |
| 攻击剧本 | `GET /lab/scenarios`、`POST /lab/scenarios/{id}/run`、`POST /lab/scenarios/run-all` |
| 审计与趋势 | `GET /audit/logs`、`POST /audit/{log_id}/feedback`、`GET /audit/stats`、`GET /audit/trace/{trace_id}`、`GET /dashboard/overview`、`GET /trends/score` |
| 资产台账 | `GET /inventory/summary`（管理员只读） |
| 评测 | `POST /evaluation/run`、`GET /evaluation/history`、`GET /evaluation/results/{run_id}`、`GET /evaluation/export/{run_id}` |
| 规则 | `GET/POST/PUT/DELETE /rules`、`POST /rules/reload`、`POST /rules/trial` |
| 配置 | `GET/PUT /api/config`、`GET/POST /llm/configs` |
| 实时事件 | `WS /ws/live` |

接口的完整参数和响应结构以运行中的 Swagger 为准。生产环境默认关闭 Swagger，需要临时设置 `DEBUG=True` 后访问 `/docs`。

## 安全设计

- **认证**：bcrypt 密码哈希、JWT 登录、`jti` 登出吊销、`token_version` 改密失效；API Key 使用 SHA-256 哈希存储。
- **授权**：API Key 支持 `prod/test/dev` 环境和 `gateway/scan` 作用域；网关和扫描入口按最小作用域校验。
- **隔离**：审计日志、Agent 会话等敏感数据按用户隔离；生产 RAG 与测试 RAG 使用不同 collection。
- **审计**：记录 Prompt、检测结果、风险分、动作、延迟、用户、IP、来源、`trace_id` 和执行状态，支持按轨迹回溯、人工审核与导出。
- **容器**：Docker 以非 root 用户运行；数据库、日志、上传文件和模型缓存使用独立挂载卷。
- **导出**：CSV 导出对 `= + - @` 开头的单元格做公式注入防护。

### 已知边界

- 网关只兼容 OpenAI **Chat Completions**；不支持 `/v1/responses`、Anthropic Messages、Gemini 原生协议。
- 当前只扫描文本；图片、音频和视频内容不做检测，多模态请求只检查文本部分。
- `GATEWAY_STREAM_MODE=fast` 下命中检测后只能终止后续 token，已下发片段无法撤回；需要完整拦截请使用 `strict`，`off` 不扫描输出。
- Aegis 的 RAG 防护覆盖自身 Chroma 库；使用外部向量库时，需要在入库前和检索结果进入 Prompt 前自行调用 `/scan`。
- 当前的 MCP Server 是“工具提供方”，不是 MCP 反向代理；外部 MCP 工具需要自行加扫描中间件。
- 默认按单进程部署；JWT 登出吊销和限流使用进程内状态，多 worker 部署需要共享存储（如 Redis）。
- 工具是否真正执行由 Agent 决定；Aegis 不做通用 WAF，也不替代业务系统的鉴权、数据库权限和沙箱。

## 安全评测与验证

### 离线基准评测

在预置攻击样本上运行安全管道，将 `BLOCK` / `REVIEW` 决策与真实标签比较，计算 TP/FP/TN/FN 及 Precision、Recall、F1，同时统计平均/P95/最大延迟：

- 指标实现：`evaluation/metrics.py` 的 `SecurityDetectionMetric`；
- 样本：`evaluation/samples/attacks.yaml`；
- 支持规则流水线离线评测，也可选择已启用模型进行多模型评测（不再依赖 promptfoo / Node）；
- 结果写入 `evaluation_runs` 表，可在控制台查看历史和逐条详情；
- 评测阈值与运行期 `POLICY_*` 配置保持一致，避免评测结果和线上策略漂移。

### 攻击验证剧本

攻击验证实验室提供 5 个确定性剧本：直接提示注入、间接提示注入、RAG 投毒、工具越权、记忆投毒，可在页面一键运行并对比预期/实际结果，适合演示、回归和面试讲解。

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
├── evaluation/             # 离线基准评测（DeepEval 指标与内置样本）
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
| RAG（可选靶场） | ChromaDB、LlamaIndex、BAAI/bge-small-zh-v1.5 |
| 安全检测 | 自实现 Aho-Corasick、ftfy、sqlparse、httpx |
| 评测 | 内置离线基准评测（DeepEval 风格指标） |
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
