# Aegis Guard Dockerfile — 彻底优化版
# 优化要点：
#   1. 国内镜像源（清华 Debian + 清华 PyPI + huggingface.co 运行时下载）
#   2. uv 替代 pip（Rust 实现，并行下载，速度提升 10-100 倍）
#   3. venv 方案：uv 能检测已装 torch 跳过重复下载；builder python 可直接 import
#   4. torch CPU 版预装（避免 2GB CUDA 依赖，节省 1.5GB+ 下载量）
#   5. 分层缓存最大化（requirements.txt 单独一层，源码变动不重装依赖）
#   6. 多阶段构建（builder 编译 + runtime 运行，镜像体积更小）
#   7. BuildKit cache mount（uv 包缓存复用，重建速度提升数倍）
#   8. 模型运行时按需下载（不预置到镜像，镜像体积减小 2.3GB，构建快 3-5min）

# syntax=docker/dockerfile:1.7

# ═══════════════════════════════════════════════════════════════
# builder 阶段：安装 Python 依赖（模型不预下载，运行时按需获取）
# ═══════════════════════════════════════════════════════════════
FROM python:3.10-slim AS builder

# 切换清华 Debian 镜像源（兼容 Bookworm/Bullseye 两种格式）
RUN if [ -f /etc/apt/sources.list.d/debian.sources ]; then \
        sed -i 's|deb.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/debian.sources \
        && sed -i 's|security.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/debian.sources; \
    elif [ -f /etc/apt/sources.list ]; then \
        sed -i 's|deb.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list \
        && sed -i 's|security.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list; \
    fi

# 编译工具（bcrypt/ffi 编译需要；uv 也会用到）
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libffi-dev libssl-dev sqlite3 curl \
    && rm -rf /var/lib/apt/lists/*

# ── 创建虚拟环境 ──
# venv 方案优势：
#   1. uv 解析依赖时检查 venv site-packages，能检测到已装的 torch，跳过重复下载
#   2. builder 阶段的 python 直接使用 venv，可 import 所有包
#   3. runtime 阶段 COPY /opt/venv 干净独立，不混入系统包
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build

# ── 安装 uv（Rust 实现的极速 Python 包管理器，比 pip 快 10-100 倍）──
RUN pip install --no-cache-dir uv \
    --index-url https://pypi.tuna.tsinghua.edu.cn/simple/ \
    --trusted-host pypi.tuna.tsinghua.edu.cn

# 清华 PyPI 镜像（uv 通过环境变量配置）
# UV_CONCURRENT_DOWNLOADS=50：50 路并发下载（默认 10），充分利用带宽
ENV UV_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple/ \
    UV_DEFAULT_INDEX=https://pypi.tuna.tsinghua.edu.cn/simple/ \
    UV_HTTP_TIMEOUT=120 \
    UV_CONCURRENT_DOWNLOADS=50

# ── 第一步：预装 torch 2.5.1 CPU 版（PyTorch 官方 CPU 索引 + --no-deps） ──
# 为什么 torch 2.5.1 而非 2.4.1：
#   最新版 transformers 的 distributed/sharding_utils.py 执行
#   `from torch.distributed.tensor import DTensor`，
#   该 API 仅在 torch 2.5+ 导出；torch 2.4 的 DTensor 位于 torch.distributed._tensor，
#   会触发 ImportError: cannot import name 'DTensor' from 'torch.distributed.tensor'
#
# 关键技术点：
#   1. 用 uv 的 --default-index 替代 --index-url：明确替换默认索引，
#      避免 UV_DEFAULT_INDEX 环境变量（清华 PyPI）干扰导致装到 CUDA 版本。
#   2. --index-strategy unsafe-best-match：允许从指定索引拉取最佳匹配 wheel，
#      不因缓存中已有 CUDA 版本 wheel 而跳过 CPU 索引的查找。
#   3. --default-index https://download.pytorch.org/whl/cpu 从 PyTorch 官方 CPU 索引拉取，
#      该索引的 torch wheel 文件名带 +cpu 后缀（如 torch-2.5.1+cpu-cp310-cp310-linux_x86_64.whl），
#      不依赖 nvidia-* 包。
#   4. --no-deps 跳过 torch 的依赖解析（PyPI 上的 torch metadata 声明了 nvidia-* CUDA 依赖）
#   5. 手动安装 torch 的非 CUDA 运行时依赖：filelock/typing-extensions/sympy/networkx/jinja2/fsspec/mpmath
#   6. 后续 sentence-transformers 也用 --no-deps 安装，避免 uv 回填 torch 的 CUDA 传递依赖
#
# 总下载量约 190MB（torch CPU wheel ~175MB + 非 CUDA 依赖 ~15MB）
# 相比默认拉取 CUDA 依赖（2.3GB+），节省 2GB+ 下载量和镜像体积
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --no-deps torch==2.5.1 \
        --default-index https://download.pytorch.org/whl/cpu \
        --index-strategy unsafe-best-match \
    && uv pip install \
        filelock typing-extensions sympy networkx jinja2 fsspec mpmath

# ── 第二步：安装项目依赖（清华源 + uv 并行下载） ──
# uv 检测到 venv 已有 torch，跳过 torch 下载（省 526MB + 39分钟）
# uv 并行下载 + 全局缓存，这一步预计 3-5 分钟
COPY requirements.txt ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install -r requirements.txt

# ── 第三步：单独安装 sentence-transformers（--no-deps 避免 CUDA 依赖回填） ──
# sentence-transformers 声明依赖 torch>=1.11.0，uv 解析时会根据 torch 的 metadata
# 回填 nvidia-cublas/nvidia-cudnn/triton 等 CUDA 传递依赖（约 2.3GB）
# 用 --no-deps 跳过依赖解析，其非 torch 依赖已在 requirements.txt 中声明：
#   transformers / scikit-learn / scipy / tokenizers / huggingface-hub / numpy / tqdm
# torch 已在第一步预装（CPU 版本）
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --no-deps sentence-transformers==5.6.0

# 注：bge-m3 嵌入模型（2.3GB）不再在构建时预下载，改为运行时按需下载到挂载卷
# 好处：镜像体积减小 2.3GB、构建时间缩短 3-5 分钟、模型版本可独立更新无需重建镜像
# 首次启动时由 sentence-transformers 从 HF_ENDPOINT 下载到 HF_HOME（挂载卷）
# 默认连接 huggingface.co；国内若无法访问可在 docker-compose.yml 或 .env 中设置 HF_ENDPOINT=https://hf-mirror.com

# ═══════════════════════════════════════════════════════════════
# runtime 阶段：最小化运行时镜像
# ═══════════════════════════════════════════════════════════════
FROM python:3.10-slim

# 切换清华 Debian 镜像源
RUN if [ -f /etc/apt/sources.list.d/debian.sources ]; then \
        sed -i 's|deb.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/debian.sources \
        && sed -i 's|security.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/debian.sources; \
    elif [ -f /etc/apt/sources.list ]; then \
        sed -i 's|deb.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list \
        && sed -i 's|security.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list; \
    fi

# 运行时系统库
RUN apt-get update && apt-get install -y --no-install-recommends \
        libffi8 libssl3 sqlite3 curl ca-certificates xz-utils \
    && rm -rf /var/lib/apt/lists/*

# ── 安装 Node.js（红队测试依赖；promptfoo 在源码 COPY 后安装到 .venv-node）──
# Node 装到 /usr/local（系统 PATH），运行时通过 AEGIS_PROMPTFOO_READY=1 跳过 env_manager 检测
# 固定到 Node 20 LTS 的具体版本号（npmmirror 不支持 v20 这种主版本别名）
# promptfoo@0.121.19 要求 node ^20.20.0 || >=22.22.0，v24.18.0 满足条件
ARG NODE_VERSION=24.18.0
RUN ARCH=$(dpkg --print-architecture) \
    && NODE_ARCH=$([ "$ARCH" = "amd64" ] && echo x64 || echo "$ARCH") \
    && curl -fsSL "https://registry.npmmirror.com/-/binary/node/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" -o /tmp/node.tar.xz \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
    && rm -f /tmp/node.tar.xz

# 非 root 用户
RUN groupadd --gid 1000 aegis \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash aegis

WORKDIR /app

# 复制 builder 产物：venv（模型不预装，运行时按需下载到挂载卷）
# /opt/venv 独立干净，不混入系统包；runtime 通过 PATH 使用 venv 的 python
COPY --from=builder /opt/venv /opt/venv

# 安装 promptfoo 到项目 .venv-node（在源码 COPY 之前，版本固定不依赖源码，提升缓存命中）
# 版本固定 promptfoo@0.121.19（与 promptfoo.yaml 配置格式匹配，避免破坏性升级）
#
# 优化点：
#   1. 临时安装 python3/make/g++ 供 node-gyp 原生编译（promptfoo 部分依赖如 better-sqlite3 需要）
#      apt 缓存在 npm install 前就清理，释放磁盘空间给 npm 解压使用（避免 ENOSPC）
#   2. --omit=dev 跳过 devDependencies（promptfoo 是运行时工具，不需要测试/开发依赖）
#   3. npm 内置重试：fetch-retries=5 + 指数退避，应对 npmmirror 偶发超时
#   4. 不用 --loglevel=error：保留完整输出，失败时能看到具体哪个包出错
#   5. 编译工具同层安装+卸载，不增加最终镜像体积（Docker 层叠加原理）
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /app/.venv-node \
    && npm install --prefix /app/.venv-node promptfoo@0.121.19 \
        --registry https://registry.npmmirror.com \
        --no-audit --no-fund --omit=dev \
        --fetch-retries=5 \
        --fetch-timeout=120000 \
        --fetch-retry-mintimeout=10000 \
        --fetch-retry-maxtimeout=60000 \
    && chown -R aegis:aegis /app/.venv-node \
    && rm -rf /root/.npm \
    && apt-get purge -y --auto-remove python3 make g++

# 复制项目源码（变动频繁，放最后最大化缓存命中）
COPY --chown=aegis:aegis . /app

# 创建运行时目录（含 HF_HOME 模型缓存目录，由挂载卷持久化）
RUN mkdir -p data logs .uploads /home/aegis/.cache/huggingface \
    && chown -R aegis:aegis /app /home/aegis/.cache

USER aegis

# 声明持久化卷：data/logs/.uploads 业务数据，hf_cache 模型缓存（避免每次重启重新下载 2.3GB 模型）
VOLUME ["/app/data", "/app/logs", "/app/.uploads", "/home/aegis/.cache/huggingface"]

ENV HOST=0.0.0.0 \
    PORT=8000 \
    AEGIS_SCAN_URL=http://127.0.0.1:8000 \
    AEGIS_PROMPTFOO_READY=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:/app/.venv-node/node_modules/.bin:$PATH" \
    HF_HOME=/home/aegis/.cache/huggingface \
    NODE_ENV=production

EXPOSE 8000

# start_period=40s：为首次启动留出充足时间
# 启动流程：alembic 迁移 → uvicorn → init_db() → ensure_default_admin(bcrypt 哈希) → 后台 LLM 检查
# 注意：bge-m3 模型运行时按需下载（首次 RAG 检索触发），不阻塞服务就绪
HEALTHCHECK --interval=15s --timeout=3s --start-period=40s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1

CMD ["sh", "-c", "python -m scripts.bootstrap_db && python -m uvicorn app:app --host 0.0.0.0 --port 8000 --workers 1"]
