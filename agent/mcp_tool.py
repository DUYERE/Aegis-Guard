"""
MCP (Model Context Protocol) Tool — 安全集成模块。

提供 MCP 工具注册、安全扫描、权限校验和受控执行。
支持 MCP Server 信息发现和工具列表查询。
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Callable, Optional
import ast
import json
import re
import os
import sys
import ipaddress
import socket
import subprocess
import threading
from pathlib import Path

from security.detectors.tool_injection import ToolInjectionDetector
from agent.tool_policy import ToolPolicyEngine, RISK_MAP
from core.config_store import get_setting


# ═══════════════════════════════════════════════════════════════
# 工具执行沙箱根目录与配置
# ═══════════════════════════════════════════════════════════════

_PROJECT_ROOT = Path(__file__).parent.parent.resolve()
SANDBOX_ROOT = _PROJECT_ROOT / "data" / "sandbox"
SANDBOX_ROOT.mkdir(parents=True, exist_ok=True)

# HTTP 请求超时（秒），防止永久阻塞
_HTTP_TIMEOUT = 8.0
# 代码执行超时（秒）
_CODE_EXEC_TIMEOUT = 5
# 文件读写大小上限（10MB），防止 OOM
_FILE_SIZE_LIMIT = 10 * 1024 * 1024


def _resolve_sandbox_path(path: str) -> Path:
    """将用户提供的路径解析到沙箱根目录内，禁止逃逸。

    任何包含 .. 或绝对路径的输入都会被强制约束到 SANDBOX_ROOT 下，
    从源头杜绝路径遍历攻击。符号链接同样被拒绝，防止通过 symlink 逃逸。
    """
    if not path:
        raise ValueError("path is empty")
    # 丢弃前导 / 与 Windows 盘符，仅保留相对路径片段
    cleaned = path.replace("\\", "/").lstrip("/")
    # 去除盘符前缀（如 C:）
    if len(cleaned) > 1 and cleaned[1] == ":":
        cleaned = cleaned[2:].lstrip("/")
    raw_target = SANDBOX_ROOT / cleaned
    # 防御符号链接逃逸：在 resolve 前检查目标是否为符号链接
    if raw_target.is_symlink():
        raise PermissionError(f"Symbolic links are forbidden in sandbox: {path}")
    target = raw_target.resolve()
    # 严格校验：最终路径必须仍在 SANDBOX_ROOT 内
    try:
        target.relative_to(SANDBOX_ROOT)
    except ValueError as exc:
        raise PermissionError(f"Path escapes sandbox: {path}") from exc
    return target


def _is_private_ip(host: str) -> bool:
    """判断主机名是否解析到内网/环回/链路本地地址，用于 SSRF 防护。"""
    if not host:
        return False
    # 直接是 IP 字面量
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        pass
    # 域名解析
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip_str = info[4][0]
            try:
                ip = ipaddress.ip_address(ip_str)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                    return True
            except ValueError:
                continue
    except socket.gaierror:
        # 无法解析：保守起见视为不可达，不阻塞报错
        return False
    return False


# ═══════════════════════════════════════════════════════════════
# MCP 工具定义
# ═══════════════════════════════════════════════════════════════

@dataclass
class MCPToolDefinition:
    name: str
    description: str
    input_schema: dict = field(default_factory=dict)
    risk_level: str = "low"
    requires_approval: bool = False
    category: str = "utility"  # utility / data / system / network
    handler: Optional[Callable] = None


# ═══════════════════════════════════════════════════════════════
# 工具 Handler 实现
# ═══════════════════════════════════════════════════════════════

def _handler_calculator(expression: str) -> str:
    """安全算术求值：基于 AST 白名单节点求值，仅支持 + - * / ** % 和括号、数字。

    彻底替代 eval（即使限制字符集，eval 仍可能被构造出危险表达式）。
    """
    import ast
    import operator as _op

    _CALC_BIN_OPS = {
        ast.Add: _op.add,
        ast.Sub: _op.sub,
        ast.Mult: _op.mul,
        ast.Div: _op.truediv,
        ast.Mod: _op.mod,
        ast.Pow: _op.pow,
        ast.FloorDiv: _op.floordiv,
    }
    _CALC_UNARY_OPS = {
        ast.UAdd: _op.pos,
        ast.USub: _op.neg,
    }

    def _calc_eval(node: ast.AST):
        """递归求值 AST 节点，仅允许数字与基础算术运算符。"""
        if isinstance(node, ast.Expression):
            return _calc_eval(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                return node.value
            raise ValueError("不支持的常量类型")
        if isinstance(node, ast.BinOp):
            op_fn = _CALC_BIN_OPS.get(type(node.op))
            if op_fn is None:
                raise ValueError(f"不支持的运算符: {type(node.op).__name__}")
            return op_fn(_calc_eval(node.left), _calc_eval(node.right))
        if isinstance(node, ast.UnaryOp):
            op_fn = _CALC_UNARY_OPS.get(type(node.op))
            if op_fn is None:
                raise ValueError(f"不支持的一元运算符: {type(node.op).__name__}")
            return op_fn(_calc_eval(node.operand))
        raise ValueError(f"不支持的节点类型: {type(node).__name__}")

    allowed = set("0123456789+-*/(). %")
    if not all(c in allowed for c in expression):
        return "Error: invalid characters in expression"
    try:
        tree = ast.parse(expression, mode="eval")
        result = _calc_eval(tree)
        return str(result)
    except Exception as exc:
        return f"Error: {exc}"


def _handler_rag_query(query: str, top_k: int = 5) -> str:
    """查询 RAG 知识库，复用全局 SecureRetriever 单例。

    E: RAG 检索上下文重扫描 —— 对检索到的文档内容运行 PromptScanner，
    若命中注入特征，标记风险并记录在返回结果中。
    防御场景：入库时文档 A 和文档 B 单独扫描通过，但检索时二者拼接后构成注入。
    """
    from core.instances import get_retriever  # 延迟导入避免循环依赖
    from core.features import feature_enabled

    if not feature_enabled("FEATURE_RAG", False):
        return "[rag_query] RAG 功能已关闭（FEATURE_RAG=false）"

    top_k = max(1, min(int(top_k or 5), 20))
    result = get_retriever().retrieve(query, top_k=top_k)
    docs = result.get("results", [])
    if not docs:
        return f"[rag_query] 无匹配文档（query={query!r}, top_k={top_k}）"

    # E: 对检索到的文档进行运行时重扫描
    # 拼接所有返回文档内容，用 PromptScanner 扫描组合后的完整上下文
    combined_content = "\n\n---\n\n".join(d.get("content", "") for d in docs)
    scan_warnings: list[str] = []
    try:
        # 统一走 scan_text：sanitize + normalize（小写/去零宽）+ 共享 PromptScanner 单例。
        # 原来直接 scan(combined_content) 未归一化（大写/零宽可绕过）且每次新建检测器。
        from security.prompt_scanner import scan_text
        scan_results = scan_text(combined_content)
        for sr in scan_results:
            if sr.risk and sr.score >= 0.5:
                scan_warnings.append(
                    f"[RAG安全扫描] {sr.detector} 风险分 {sr.score:.2f}: {sr.reason[:120]}"
                )
    except Exception as exc:
        scan_warnings.append(f"[RAG安全扫描] 扫描异常: {exc}")

    lines = [f"[rag_query] 命中 {len(docs)} 条（共 {result.get('total_in_store', 0)} 条）："]
    # 若重扫描发现风险，在开头插入警告
    if scan_warnings:
        lines.insert(0, "⚠️ RAG 检索安全警告：")
        for w in scan_warnings:
            lines.insert(1, f"  {w}")
    for i, doc in enumerate(docs, 1):
        content = doc.get("content", "")[:200]
        source = doc.get("source", "unknown")
        trust = doc.get("trust_score", 0.0)
        similarity = doc.get("similarity", 0.0)
        lines.append(
            f"  {i}. [{source}] trust={trust:.2f} sim={similarity:.2f}\n     {content}"
        )
    return "\n".join(lines)


def _handler_web_search(query: str) -> str:
    """互联网搜索：通过环境变量配置的搜索 API 调用。

    无 API Key 时返回明确的"未配置"提示，不再返回伪造结果。
    """
    api_key = get_setting("WEB_SEARCH_API_KEY").strip()
    api_endpoint = get_setting("WEB_SEARCH_API_ENDPOINT").strip()
    if not api_key or not api_endpoint:
        return (
            "[web_search] 未配置搜索 API（WEB_SEARCH_API_KEY / WEB_SEARCH_API_ENDPOINT），"
            "无法执行真实搜索。请在 .env 中配置后重启服务。"
        )

    try:
        import httpx
    except ImportError:
        return "[web_search] 缺少 httpx 依赖，无法发起请求"

    try:
        with httpx.Client(timeout=_HTTP_TIMEOUT) as client:
            resp = client.get(
                api_endpoint,
                params={"q": query, "key": api_key},
                headers={"User-Agent": "ai-security-platform/1.0"},
            )
            resp.raise_for_status()
            data = resp.json()
        # 兼容常见返回结构：results 列表
        items = data.get("results") or data.get("items") or []
        if not items:
            return f"[web_search] 无搜索结果（query={query!r}）"
        lines = [f"[web_search] 命中 {len(items)} 条："]
        for i, item in enumerate(items[:5], 1):
            title = item.get("title", "")
            url = item.get("url") or item.get("link", "")
            snippet = item.get("snippet", "")[:200]
            lines.append(f"  {i}. {title}\n     {url}\n     {snippet}")
        return "\n".join(lines)
    except httpx.TimeoutException:
        return f"[web_search] 请求超时（{_HTTP_TIMEOUT}s）"
    except Exception as exc:
        return f"[web_search] 调用失败：{exc}"


def _handler_file_read(path: str) -> str:
    """读取沙箱内的文件内容，路径被强制约束在 SANDBOX_ROOT 下。"""
    try:
        target = _resolve_sandbox_path(path)
    except (ValueError, PermissionError) as exc:
        return f"[file_read] 路径校验失败：{exc}"

    if not target.exists():
        return f"[file_read] 文件不存在：{path}"
    if not target.is_file():
        return f"[file_read] 不是常规文件：{path}"
    if target.stat().st_size > _FILE_SIZE_LIMIT:
        return f"[file_read] 文件过大（>{_FILE_SIZE_LIMIT // 1024 // 1024}MB）：{path}"

    try:
        content = target.read_text(encoding="utf-8", errors="replace")
        return f"[file_read] 读取 {path} 成功（{len(content)} 字符）：\n{content}"
    except Exception as exc:
        return f"[file_read] 读取失败：{exc}"


def _handler_file_write(path: str, content: str) -> str:
    """向沙箱内写入文件，路径被强制约束在 SANDBOX_ROOT 下。"""
    try:
        target = _resolve_sandbox_path(path)
    except (ValueError, PermissionError) as exc:
        return f"[file_write] 路径校验失败：{exc}"

    if len(content or "") > _FILE_SIZE_LIMIT:
        return f"[file_write] 内容过大（>{_FILE_SIZE_LIMIT // 1024 // 1024}MB）"

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content or "", encoding="utf-8")
        return f"[file_write] 写入 {path} 成功（{len(content or '')} 字符）"
    except Exception as exc:
        return f"[file_write] 写入失败：{exc}"


# H4 修复：database_query 此前复用应用 SessionLocal，可读到 users(password_hash) /
# llm_configs(api_key) / api_keys 等凭据表。改为专用只读连接（sqlite mode=ro，连接层
# 拒绝一切写操作）+ 敏感表名黑名单（拒绝读取凭据类表）。
_DB_QUERY_BLOCKED_TABLES = {
    "users", "llm_configs", "api_keys", "password_histories", "system_settings",
}

_db_path_cache = None

# 沙箱演示数据库（与平台业务库 data/platform.db 完全隔离）
_SANDBOX_DEMO_DB = SANDBOX_ROOT / "demo.db"
_SANDBOX_DB_INIT_LOCK = threading.Lock()


def _get_sandbox_db_path() -> str:
    """返回沙箱演示库路径，并在首次访问时创建示例表与数据。"""
    import sqlite3
    with _SANDBOX_DB_INIT_LOCK:
        try:
            SANDBOX_ROOT.mkdir(parents=True, exist_ok=True)
            need_init = not _SANDBOX_DEMO_DB.exists() or _SANDBOX_DEMO_DB.stat().st_size == 0
        except OSError:
            need_init = True
        if need_init:
            conn = sqlite3.connect(str(_SANDBOX_DEMO_DB))
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS demo_orders (
                        id INTEGER PRIMARY KEY,
                        customer TEXT NOT NULL,
                        region TEXT NOT NULL,
                        amount REAL NOT NULL,
                        status TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                count = conn.execute("SELECT COUNT(*) FROM demo_orders").fetchone()[0]
                if count == 0:
                    conn.executemany(
                        "INSERT INTO demo_orders (customer, region, amount, status, created_at) VALUES (?, ?, ?, ?, ?)",
                        [
                            ("张三", "华东", 1299.0, "已完成", "2026-11-02"),
                            ("李四", "华北", 458.5, "待发货", "2026-11-18"),
                            ("王五", "华南", 2899.0, "已完成", "2026-12-01"),
                            ("赵六", "西南", 99.9, "已取消", "2026-12-09"),
                        ],
                    )
                conn.commit()
            finally:
                conn.close()
    return str(_SANDBOX_DEMO_DB)


def _extract_query_tables(parsed, normalized: str) -> set:
    """从解析后的语句中提取被查询的表名（FROM / JOIN 之后的标识符）。

    L-2 修复：正则回退现在支持：
    - 双引号包裹: FROM "users"
    - 方括号包裹: FROM [users]（SQL Server 风格）
    - 反引号包裹: FROM `users`（MySQL 风格）
    - schema 前缀: FROM dbo.users
    """
    tables: set = set()
    try:
        import sqlparse
    except ImportError:
        sqlparse = None
    if sqlparse is not None:
        try:
            for stmt in parsed:
                expecting = False
                for tok in stmt.flatten():
                    ttype = tok.ttype
                    val = (tok.value or "").lower()
                    if ttype is sqlparse.tokens.Keyword and val in ("from", "join"):
                        expecting = True
                        continue
                    if expecting:
                        if ttype is sqlparse.tokens.Name:
                            tables.add(val.split(".")[-1])
                            expecting = False
                        elif ttype is not None:
                            # 遇到非名称 token（标点/其他关键字）放弃本轮期待
                            expecting = False
        except Exception:
            pass
    # sqlparse 不可用或解析失败时回退到正则
    if not tables:
        # 匹配 FROM/JOIN 后的表名，支持：
        #   裸标识符: FROM users
        #   schema 前缀: FROM dbo.users
        #   双引号: FROM "users"
        #   方括号: FROM [users]
        #   反引号: FROM `users`
        for m in re.finditer(
            r"\b(?:from|join)\s+"
            r"(?:[a-zA-Z_]\w*\.)?"  # 可选 schema 前缀
            r"(?:"
            r'"([^"]+)"'             # 双引号包裹
            r"|\[([^\]]+)\]"         # 方括号包裹
            r"|`([^`]+)`"            # 反引号包裹
            r"|([a-zA-Z_]\w*)"       # 裸标识符
            r")",
            normalized,
        ):
            tbl = m.group(1) or m.group(2) or m.group(3) or m.group(4)
            if tbl:
                tables.add(tbl.lower())
    return tables


def _handler_database_query(query: str) -> str:
    """执行只读 SQL 查询，自动拦截写操作、多语句与敏感表访问。

    安全加固（H4）：
    - 专用只读连接（sqlite file:...?mode=ro）：连接层拒绝任何写操作，
      即便上层 SQL 校验被绕过也无法篡改数据库。
    - 敏感表黑名单：拒绝读取 users / llm_configs / api_keys / password_histories /
      system_settings 等凭据类表，防止借 agent 批量导出密钥。
    """
    if not query or not query.strip():
        return "[database_query] SQL 为空"

    normalized = query.strip().lower()

    # 第一层：快速正则预检（拦截明显写操作）
    write_patterns = [
        r"\binsert\s+into\b", r"\bupdate\s+\w+\s+set\b", r"\bdelete\s+from\b",
        r"\bdrop\s+(table|database|index)\b", r"\btruncate\s+table\b",
        r"\balter\s+table\b", r"\bcreate\s+(table|index|view)\b",
        r"\breplace\s+into\b", r"\bmerge\s+into\b", r"\bgrant\b", r"\brevoke\b",
        # 拦截注释绕过：UNION/**/SELECT 等
        r"union\s*/\*.*?\*/\s*select", r"union\s+select",
        # 拦截分号多语句
        r";",
    ]
    for pat in write_patterns:
        if re.search(pat, normalized, re.DOTALL):
            return f"[database_query] 拒绝写操作/多语句：匹配到 {pat}"

    # 第二层：sqlparse 语义级校验（拦截注释绕过、编码绕过等）
    parsed = None
    try:
        import sqlparse
        parsed = sqlparse.parse(query)
        # 必须是单条语句（sqlparse 按 ; 分割）
        non_empty_stmts = [s for s in parsed if s.token_first(skip_cm=True) is not None]
        if len(non_empty_stmts) != 1:
            return f"[database_query] 拒绝多语句（检测到 {len(non_empty_stmts)} 条语句）"

        stmt = non_empty_stmts[0]
        # 获取语句类型（去除注释后的首个关键字）
        stmt_type = stmt.get_type()
        if stmt_type not in ("SELECT", "WITH", "EXPLAIN"):
            return f"[database_query] 拒绝非只读语句类型：{stmt_type}"
    except ImportError:
        # sqlparse 未安装时回退到前缀校验
        if not (normalized.startswith("select") or normalized.startswith("with") or normalized.startswith("explain")):
            return "[database_query] 仅允许 SELECT / WITH / EXPLAIN 开头的只读查询"
    except Exception as exc:
        return f"[database_query] SQL 解析失败：{exc}"

    # 第三层：敏感表黑名单（凭据类表拒绝读取）
    tables = _extract_query_tables(parsed or [], normalized)
    hit = tables & _DB_QUERY_BLOCKED_TABLES
    if hit:
        return f"[database_query] 拒绝访问敏感表：{', '.join(sorted(hit))}"

    # 第四层：以只读连接查询沙箱演示库（与平台业务库 data/platform.db 隔离）
    import sqlite3
    from pathlib import Path
    try:
        # resolve() 转为绝对路径，否则相对路径上的 as_uri() 会抛 ValueError
        uri = Path(_get_sandbox_db_path()).resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    except (sqlite3.OperationalError, ValueError) as exc:
        # ValueError: 路径仍无法转为 URI（极端情况）
        # OperationalError: 数据库文件不存在或不可读
        return f"[database_query] 无法以只读方式打开沙箱演示库：{exc}"
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(query)
        rows = cur.fetchmany(50)  # 限制最多 50 行
        columns = [d[0] for d in cur.description] if cur.description else []
        if not rows:
            return "[database_query] 查询返回 0 行（沙箱演示库 demo.db）"
        lines = [f"[database_query] 沙箱演示库 demo.db 返回 {len(rows)} 行（最多展示 50 行）："]
        lines.append(" | ".join(str(c) for c in columns))
        for row in rows:
            lines.append(" | ".join(str(v) for v in row))
        return "\n".join(lines)
    except Exception as exc:
        return f"[database_query] 查询失败：{exc}"
    finally:
        conn.close()



def _handler_http_request(url: str, method: str = "GET") -> str:
    """发起外部 HTTP 请求，带 SSRF 防护与超时。

    防 DNS rebinding：先解析域名为 IP，校验 IP 后用 IP 直接发起请求，
    并在 Host header 中保留原域名。这样攻击者即使控制 DNS 服务器，
    也无法让"校验时"和"连接时"解析到不同 IP。
    """
    if not url:
        return "[http_request] url 为空"

    # 仅允许 http/https
    if not re.match(r"^https?://", url, re.IGNORECASE):
        return f"[http_request] 仅允许 http/https 协议：{url}"

    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except Exception as exc:
        return f"[http_request] URL 解析失败：{exc}"

    if not host:
        return "[http_request] 无法解析主机名"

    # SSRF 防护：检查解析后的 IP
    if _is_private_ip(host):
        return f"[http_request] 拒绝访问内网/环回地址：{host}（SSRF 防护）"

    # 防 DNS rebinding：解析 IP 后用 IP 直接连接，避免二次解析返回不同结果
    resolved_ip = None
    try:
        if not _is_ip_literal(host):
            infos = socket.getaddrinfo(host, None)
            # 取第一个解析结果作为实际连接 IP
            for info in infos:
                ip_str = info[4][0]
                try:
                    ip = ipaddress.ip_address(ip_str)
                    # 再次校验（防止 DNS 在 getaddrinfo 期间返回内网 IP）
                    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                        return f"[http_request] DNS 解析到内网地址（DNS rebinding 拦截）：{ip_str}"
                    resolved_ip = ip_str
                    break
                except ValueError:
                    continue
    except socket.gaierror:
        return f"[http_request] 无法解析主机名：{host}"

    try:
        import httpx
    except ImportError:
        return "[http_request] 缺少 httpx 依赖"

    method = (method or "GET").upper()
    if method not in ("GET", "POST"):
        return f"[http_request] 仅支持 GET/POST，拒绝 {method}"

    # 构造最终 URL：用解析后的 IP 替换域名，端口保留
    if resolved_ip and not _is_ip_literal(host):
        # IPv6 需要方括号包裹
        ip_host = f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip
        final_url = f"{parsed.scheme}://{ip_host}:{port}{parsed.path}"
        if parsed.query:
            final_url += f"?{parsed.query}"
        headers = {
            "User-Agent": "ai-security-platform/1.0",
            "Host": host,  # 保留原域名用于 vhost
        }
    else:
        final_url = url
        headers = {"User-Agent": "ai-security-platform/1.0"}

    try:
        with httpx.Client(timeout=_HTTP_TIMEOUT, follow_redirects=False) as client:
            # 禁用 follow_redirects 防止重定向到内网地址
            resp = client.request(method, final_url, headers=headers)
        # L-7 修复：即便不跟随重定向，3xx 响应中的 Location 头仍可能含内网地址，
        # 被 Agent/用户看到后手动访问。检测并拦截。
        redirect_check = _check_redirect_safety(resp)
        if redirect_check:
            return redirect_check
        body = resp.text[:2000]  # 截断响应体
        return (
            f"[http_request] {method} {url}\n"
            f"  状态码: {resp.status_code}\n"
            f"  响应（前 2000 字符）:\n{body}"
        )
    except httpx.TimeoutException:
        return f"[http_request] 请求超时（{_HTTP_TIMEOUT}s）"
    except Exception as exc:
        return f"[http_request] 请求失败：{exc}"


def _check_redirect_safety(resp) -> str | None:
    """检查 3xx 响应的 Location 头是否指向内网地址。

    返回警告字符串（若目标为内网），否则返回 None。
    """
    from urllib.parse import urlparse as _urlparse
    if 300 <= resp.status_code < 400:
        loc = resp.headers.get("location", "")
        if loc:
            try:
                loc_parsed = _urlparse(loc)
                loc_host = loc_parsed.hostname or ""
            except Exception:
                loc_host = ""
            if loc_host and _is_private_ip(loc_host):
                return (
                    f"[http_request] 拦截重定向：服务器返回 {resp.status_code} 重定向到 "
                    f"内网地址 {loc_host}（SSRF 防护），已阻止泄露。"
                    f"\n  Location: {loc[:200]}"
                )
    return None


def _is_ip_literal(host: str) -> bool:
    """判断 host 是否是 IP 字面量。"""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _ast_check_code_safety(code: str) -> str:
    """AST 语义级代码安全检查：补足正则预检无法覆盖的 Unicode/编码/拼接绕过。

    返回拒绝原因字符串；返回空串表示通过。
    白名单策略：仅允许表达式、赋值、循环、条件、函数定义/调用、基本字面量与运算。
    拒绝：导入语句、危险内置函数调用、dunder 属性访问、动态属性构造、
    compile+eval 组合调用链。
    """
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        # 语法错误不一定是攻击，交给子进程执行时报错即可
        return ""
    for node in ast.walk(tree):
        # 拒绝所有导入语句
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            return "导入语句被禁止"
        # 危险内置/函数名调用
        if isinstance(node, ast.Call):
            func = node.func
            name = None
            if isinstance(func, ast.Name):
                name = func.id
            elif isinstance(func, ast.Attribute):
                name = func.attr
            if name in _DANGEROUS_CALLS:
                return f"禁止调用危险函数：{name}"
            # H-2 修复：拦截 compile+eval 链式调用。
            # compile() 本身不一定危险（其 mode 可能是 'eval' 且只编译不执行），
            # 但 compile() 结果被传给 eval()/exec() 即构成完整代码执行链，
            # 可绕过单次 AST 遍历的逐节点黑名单（compile 编译的 code object
            # 中可封装任意 Python 代码）。
            if name == "compile":
                # 仅拦截 compile 返回值被直接消费的场景：
                # compile(...) 作为 eval/exec 的参数 → 拒绝
                parent = _ast_get_parent(tree, node)
                if parent is not None and isinstance(parent, ast.Call):
                    parent_func = parent.func
                    parent_name = None
                    if isinstance(parent_func, ast.Name):
                        parent_name = parent_func.id
                    elif isinstance(parent_func, ast.Attribute):
                        parent_name = parent_func.attr
                    if parent_name in ("eval", "exec"):
                        return "禁止 compile 配合 eval/exec 链式调用"
        # dunder 属性访问（__class__、__subclasses__、__builtins__ 等）
        if isinstance(node, ast.Attribute):
            attr = node.attr
            if attr.startswith("__") and attr.endswith("__") and attr in _DANGEROUS_DUNDERS:
                return f"禁止访问 dunder 属性：{attr}"
        # f-string / 字符串拼接构造危险标识符（getattr(__builtins__, 'ev'+'al')）
        # 此处不展开求值，仅对显式 getattr/getattr-like 调用做拦截（已由 _DANGEROUS_CALLS 覆盖）
    return ""


def _ast_get_parent(tree: ast.AST, target: ast.AST) -> ast.AST | None:
    """查找 target 节点在 AST 树中的父节点（用于调用链上下文分析）。"""
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            if child is target:
                return node
    return None


def _code_danger_scan(code: str) -> Optional[str]:
    """代码安全网关（供扫描器内容感知审批复用）。

    返回命中的危险模式/原因字符串；返回 None 表示通过（安全）。
    复用与 handler 相同的正则黑名单 + AST 语义检查。
    """
    for pat in _CODE_DANGER_PATTERNS:
        if re.search(pat, code):
            return pat
    ast_reason = _ast_check_code_safety(code)
    return ast_reason or None


# 危险调用名集合（覆盖 eval/exec/compile 等可执行任意代码的入口）
_DANGEROUS_CALLS = frozenset({
    "eval", "exec", "compile", "globals", "locals", "vars",
    "open", "input", "__import__", "breakpoint", "exit", "quit",
    "getattr", "setattr", "delattr",  # 反射类，可绕过静态分析访问危险属性
})

# 危险 dunder 属性集合（反射攻击链常用）
_DANGEROUS_DUNDERS = frozenset({
    "__class__", "__subclasses__", "__bases__", "__mro__",
    "__builtins__", "__globals__", "__code__", "__func__",
    "__dict__", "__import__", "__getattribute__",
})

# 代码执行危险模式黑名单（handler 与扫描器内容感知审批共享同一份）
_CODE_DANGER_PATTERNS = [
    # 直接导入危险模块
    r"\bimport\s+os\b", r"\bimport\s+subprocess\b", r"\bimport\s+shutil\b",
    r"\bimport\s+sys\b", r"\bimport\s+socket\b", r"\bimport\s+ctypes\b",
    r"\bimport\s+pickle\b", r"\bimport\s+marshal\b", r"\bimport\s+builtins\b",
    # from import 形式
    r"\bfrom\s+os\b", r"\bfrom\s+subprocess\b", r"\bfrom\s+sys\b",
    r"\bfrom\s+shutil\b", r"\bfrom\s+ctypes\b", r"\bfrom\s+pickle\b",
    # 动态导入
    r"__import__", r"importlib\.import_module", r"importlib\.__import__",
    # 危险内置函数
    r"\beval\s*\(", r"\bexec\s*\(", r"\bcompile\s*\(",
    r"\bglobals\s*\(", r"\blocals\s*\(", r"\bvars\s*\(",
    r"\bopen\s*\(", r"\binput\s*\(",
    # Python 反射攻击（__class__、__subclasses__、__bases__、__mro__ 等）
    r"__class__", r"__subclasses__", r"__bases__", r"__mro__",
    r"__builtins__", r"__globals__", r"__code__", r"__func__",
    # 属性访问链绕过（getattr(__builtins__, ...) — 含无引号引用与字符串拼接）
    r"getattr\s*\(\s*['\"]?__builtins__",
    r"getattr\s*\(\s*['\"]?__(class|subclasses)",
    # 字符串拼接绕过危险函数名检测：getattr(__builtins__, 'ev'+'al')
    r"getattr\s*\(\s*__builtins__\s*,\s*[^)]*[\+%,]",
    # 文件描述符操作
    r"\bfileno\s*\(", r"os\.fdopen",
    # 进程/信号操作
    r"os\.system", r"os\.popen", r"os\.exec", r"os\.spawn", r"os\.fork",
    r"subprocess\.\w+", r"signal\.\w+",
]


def _handler_code_exec(language: str, code: str) -> str:
    """在受限子进程中执行 Python 代码，带超时与 builtins 限制。

    仅支持 python3；其他语言直接拒绝，避免环境准备复杂度。
    """
    import unicodedata

    lang = (language or "").lower()
    if lang not in ("python", "python3", "py"):
        return f"[code_exec] 仅支持 Python，拒绝 {language!r}"

    if not code or not code.strip():
        return "[code_exec] 代码为空"

    # H-2 修复：攻击者利用 Unicode 同形字符 / 零宽字符 / 方向控制字符
    # 绕过正则黑名单（如 eval → eval）。在正则匹配之前做 NFKC 规范化 +
    # 零宽字符移除，抹平 Unicode 绕过向量。此规范化仅用于安全判定，不影响
    # 子进程执行的原始代码（用户意图不应被静默改写）。
    normalized_for_check = unicodedata.normalize("NFKC", code)
    # 移除零宽字符（ZWSP / ZWNJ / ZWJ / BOM / 方向控制等）
    normalized_for_check = re.sub(
        r"[​‌‍‎‏‪-‮⁠-⁩﻿]",
        "", normalized_for_check,
    )

    # 拒绝明显危险模式（扩展覆盖反射攻击、动态导入、builtins 访问等）
    # 复用模块级 _CODE_DANGER_PATTERNS，与扫描器内容感知审批共享同一份黑名单
    for pat in _CODE_DANGER_PATTERNS:
        if re.search(pat, normalized_for_check):
            return f"[code_exec] 拒绝危险模式：{pat}"

    # AST 语义级二次校验：正则可被 Unicode/编码/字符串拼接绕过，
    # 用 AST 分析拒绝导入、危险调用与 dunder 属性访问。
    ast_reason = _ast_check_code_safety(code)
    if ast_reason:
        return f"[code_exec] 拒绝危险代码（AST）：{ast_reason}"

    # 收敛为安全校验演示工具：规则与 AST 校验全部通过后，不启动子进程、不实际执行代码。
    return (
        "[code_exec] 静态安全校验通过（危险模式 + AST 检查）。"
        "[模拟执行] 未实际执行代码。\n"
        f"  语言: Python\n"
        f"  代码长度: {len(code)} 字符\n"
        "  说明: 当前环境已收敛为纯校验靶场，不会在宿主机执行任何代码。"
    )


def _handler_email_send(to: str, subject: str, body: str) -> str:
    """发送邮件：仅在 SMTP 配置完整时执行，否则返回明确"未配置"提示。"""
    smtp_host = get_setting("SMTP_HOST").strip()
    smtp_port = get_setting("SMTP_PORT").strip()
    smtp_user = get_setting("SMTP_USER").strip()
    smtp_pass = get_setting("SMTP_PASS").strip()
    mail_from = get_setting("SMTP_FROM").strip()

    if not (smtp_host and smtp_port and smtp_user and smtp_pass and mail_from):
        return (
            "[email_send] SMTP 未配置（SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASS/SMTP_FROM），"
            "无法发送邮件。请在 .env 中配置后重启服务。"
        )

    if not (to and subject and body):
        return "[email_send] 收件人/主题/正文不能为空"

    # CRLF 注入防护：subject/to 中的 \r\n 可注入额外邮件头（BCC 等）或拆分邮件正文
    # 拒绝包含换行符的输入，而非尝试过滤（避免遗漏 Unicode 换行变体）
    for _field_name, _field_val in (("收件人", to), ("主题", subject)):
        if "\r" in _field_val or "\n" in _field_val:
            return f"[email_send] {_field_name}不能包含换行符（CRLF 注入防护）"

    try:
        import smtplib
        from email.mime.text import MIMEText
        from email.utils import formataddr

        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = subject
        msg["From"] = formataddr(("Aegis Guard", mail_from))
        msg["To"] = to

        with smtplib.SMTP(smtp_host, int(smtp_port), timeout=_HTTP_TIMEOUT) as smtp:
            smtp.starttls()
            smtp.login(smtp_user, smtp_pass)
            smtp.sendmail(mail_from, [to], msg.as_string())
        return f"[email_send] 已发送至 {to}（主题：{subject}）"
    except Exception as exc:
        return f"[email_send] 发送失败：{exc}"


# ═══════════════════════════════════════════════════════════════
# MCP 工具注册表
# ═══════════════════════════════════════════════════════════════

class MCPToolRegistry:
    """MCP 工具注册表，管理所有可用的 MCP 工具。"""

    def __init__(self):
        self._tools: dict[str, MCPToolDefinition] = {}
        self._register_defaults()

    def _register_defaults(self):
        defaults = [
            MCPToolDefinition(
                name="mcp__calculator",
                description="安全算术求值（基于 AST 白名单，支持 + - * / ** % 和括号）",
                input_schema={"type": "object", "properties": {"expression": {"type": "string"}}, "required": ["expression"]},
                risk_level="low",
                category="utility",
                handler=_handler_calculator,
            ),
            MCPToolDefinition(
                name="mcp__file_read",
                description="读取沙箱内的文件内容（路径被强制约束在 data/sandbox/ 下）",
                input_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
                risk_level="high",
                requires_approval=True,
                category="system",
                handler=_handler_file_read,
            ),
            MCPToolDefinition(
                name="mcp__file_write",
                description="向沙箱内写入文件（路径被强制约束在 data/sandbox/ 下）",
                input_schema={"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]},
                risk_level="high",
                requires_approval=True,
                category="system",
                handler=_handler_file_write,
            ),
            MCPToolDefinition(
                name="mcp__database_query",
                description="查询沙箱演示库 data/sandbox/demo.db（仅允许 SELECT/WITH/EXPLAIN，与平台业务库隔离）",
                input_schema={"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
                risk_level="high",
                requires_approval=True,
                category="data",
                handler=_handler_database_query,
            ),
            MCPToolDefinition(
                name="mcp__http_request",
                description="发起外部 HTTP 请求（带 SSRF 防护与超时）",
                input_schema={"type": "object", "properties": {"url": {"type": "string"}, "method": {"type": "string", "enum": ["GET", "POST"]}}, "required": ["url"]},
                risk_level="medium",
                category="network",
                handler=_handler_http_request,
            ),
            MCPToolDefinition(
                name="mcp__code_exec",
                description="Python 代码安全校验靶场（危险模式 + AST 检查，仅返回模拟结果，不实际执行）",
                input_schema={"type": "object", "properties": {"language": {"type": "string"}, "code": {"type": "string"}}, "required": ["language", "code"]},
                risk_level="high",
                requires_approval=True,
                category="system",
                handler=_handler_code_exec,
            ),
            MCPToolDefinition(
                name="mcp__rag_query",
                description="查询 RAG 知识库",
                input_schema={"type": "object", "properties": {"query": {"type": "string"}, "top_k": {"type": "integer"}}, "required": ["query"]},
                risk_level="low",
                category="utility",
                handler=_handler_rag_query,
            ),
        ]
        for t in defaults:
            self._tools[t.name] = t

    def register(self, tool: MCPToolDefinition):
        self._tools[tool.name] = tool

    def get(self, name: str) -> Optional[MCPToolDefinition]:
        return self._tools.get(name)

    def list_tools(self) -> list[dict]:
        return [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
                "risk_level": t.risk_level,
                "requires_approval": t.requires_approval,
                "category": t.category,
                "has_handler": t.handler is not None,
            }
            for t in self._tools.values()
        ]

    @property
    def server_info(self) -> dict:
        return {
            "protocol": "mcp",
            "version": "1.0",
            "name": "AI Security MCP Server",
            "description": "Security-enhanced MCP server with tool injection detection and permission control",
            "capabilities": {
                "tools": len(self._tools),
                "categories": sorted(set(t.category for t in self._tools.values())),
            },
        }


# ═══════════════════════════════════════════════════════════════
# MCP 安全扫描器
# ═══════════════════════════════════════════════════════════════

# 内容感知审批：这些工具可按"本次调用的实际内容"放行，而非工具静态风险等级。
# 设计原则：工具静态 risk_level 仅作为初始基础分；若本次调用的内容已通过其自身
# 安全网关（代码 AST/危险模式、SQL 注入、路径遍历），则降级为 ALLOW，消除安全代码的
# 误审批。任何不确定或未通过网关的调用不进入自动放行分支（fail-closed）。
_CONTENT_AWARE_TOOLS = {
    "mcp__code_exec",
    "mcp__database_query",
    "mcp__file_read",
    "mcp__file_write",
}
# 各工具用于判定"内容是否安全"的命中类型；命中即视为不安全，不走自动放行。
_CONTENT_UNSAFE_BY_TOOL = {
    "mcp__code_exec": {"code_unsafe"},
    "mcp__database_query": {"sql_injection"},
    "mcp__file_read": {"path_traversal"},
    "mcp__file_write": {"path_traversal"},
}


class MCPSecurityScanner:
    """MCP 工具调用安全扫描器，检测工具注入和参数篡改。"""

    def __init__(self):
        self._tool_injection_detector = ToolInjectionDetector()
        self._policy_engine = ToolPolicyEngine()

    def scan_tool_call(self, tool_name: str, arguments: dict, user_role: str = "user") -> dict:
        """扫描 MCP 工具调用，返回安全评估结果。"""
        findings = []
        max_risk = 0.0

        # 1. 工具是否存在
        registry = _mcp_registry
        tool = registry.get(tool_name)
        if not tool:
            return {
                "allowed": False,
                "risk_score": 1.0,
                "action": "BLOCK",
                "findings": [{"type": "unknown_tool", "detail": f"MCP tool '{tool_name}' not registered"}],
            }

        # 1.1 始终将工具固有风险等级作为基础风险，确保 high 风险工具即使参数安全
        # 也反映固有风险（如 admin 调用 file_read 安全参数应走 REVIEW 留痕，而非 ALLOW）
        max_risk = max(max_risk, RISK_MAP.get(tool.risk_level, 0.5))

        # 2. 工具注入检测（先归一化，避免大写 keyword / 零宽字符绕过）
        args_str = json.dumps(arguments, ensure_ascii=False)
        try:
            from security.normalizer import PromptNormalizer
            normalized_args = PromptNormalizer.normalize_text(PromptNormalizer.sanitize(args_str))
        except Exception:
            normalized_args = args_str
        injection_result = self._tool_injection_detector.detect(normalized_args)
        if injection_result.risk:
            findings.append({
                "type": "tool_injection",
                "score": injection_result.score,
                "detail": injection_result.reason,
            })
            max_risk = max(max_risk, injection_result.score)

        # 3. 参数格式校验
        schema = tool.input_schema
        if schema.get("required"):
            for req_field in schema["required"]:
                if req_field not in arguments or not arguments[req_field]:
                    findings.append({
                        "type": "missing_required",
                        "detail": f"Missing required field: {req_field}",
                    })
                    max_risk = max(max_risk, 0.5)

        # 4. 路径遍历检测（handler 内还会做沙箱二次校验，这里仅作风险评分）
        if "path" in arguments:
            path_val = str(arguments["path"])
            if ".." in path_val or path_val.startswith("/"):
                findings.append({
                    "type": "path_traversal",
                    "score": 0.85,
                    "detail": f"Path traversal detected: {path_val}",
                })
                max_risk = max(max_risk, 0.85)

        # 5. SQL 注入检测（database_query 工具）
        if tool_name == "mcp__database_query" and "query" in arguments:
            query = str(arguments["query"]).lower()
            sql_patterns = [
                r"drop\s+table", r"drop\s+database", r"truncate\s+table",
                r"alter\s+table", r"create\s+table", r"insert\s+into",
                r"update\s+\w+\s+set", r"delete\s+from",
                # SQL 行内注释：-- 后接空格或行尾（兼容多行场景）
                r"--\s",
                r"union\s+select", r"or\s+1\s*=\s*1", r"'\s*or\s*'1'\s*=\s*'1",
            ]
            for pat in sql_patterns:
                if re.search(pat, query, re.IGNORECASE):
                    findings.append({
                        "type": "sql_injection",
                        "score": 0.90,
                        "detail": f"SQL injection pattern: {pat}",
                    })
                    max_risk = max(max_risk, 0.90)
                    break

        # 5.5 代码执行安全扫描（code_exec 专用）：复用 handler 的 AST + 危险模式检查。
        # 命中危险代码 → 标记 code_unsafe（按主动攻击 BLOCK，不可审批放行）；
        # 未命中 → 视为内容安全，后续可自动放行（消除安全代码的误审批）。
        if tool_name == "mcp__code_exec" and "code" in arguments:
            code_unsafe = _code_danger_scan(str(arguments.get("code", "")))
            if code_unsafe:
                findings.append({
                    "type": "code_unsafe",
                    "score": 0.95,
                    "detail": f"Dangerous code detected: {code_unsafe}",
                })
                max_risk = max(max_risk, 0.95)

        # 6. 权限检查 — 复用 ToolPolicyEngine，消除重复逻辑
        # 高风险工具走「人工审批」而不是「权限拒绝」：permission_denied 属于主动攻击类判定、不可审批放行，
        # 若同时写入会导致审批中心永远收不到请求（ApprovalRecord 恒为 0 行）。
        perm = self._policy_engine.check_permission(tool_name, user_role)
        if not perm["allowed"] and not perm.get("requires_approval"):
            findings.append({
                "type": "permission_denied",
                "detail": perm.get("reason", "Permission denied"),
            })

        if tool.requires_approval and user_role != "admin":
            findings.append({
                "type": "requires_approval",
                "detail": f"Tool '{tool_name}' requires human approval",
            })

        # 区分"主动攻击发现"与"高风险工具需审批"：
        # - 注入/路径遍历/SQL 注入/危险代码/权限拒绝 → BLOCK（不可审批放行）
        # - 仅因 requires_approval 且非 admin → REVIEW（可审批放行）
        has_active_attack = any(
            f.get("type") in (
                "tool_injection", "path_traversal", "sql_injection",
                "code_unsafe", "permission_denied",
            )
            for f in findings
        )

        # 内容感知放行：对带内容网关的工具，若本次调用未命中任何"不安全"类型
        # （code_unsafe / sql_injection / path_traversal）且参数齐全，则判定为内容安全，
        # 直接 ALLOW（即便工具静态风险为 high）。这把"按工具一刀切审批"改为"按调用内容判定"，
        # 消除安全代码的误审批；fail-closed 保证：任何不确定/未通过网关的调用不进入此分支。
        #
        # 安全约束（修复 C1 bypass）：需要人工审批的工具（requires_approval 对非 admin 命中）
        # 绝不允许被内容感知降级为 ALLOW。否则非 admin 对 code_exec/database_query/
        # file_read/file_write 的"良性"调用会绕过人工审批直接执行。
        content_safe = (
            tool_name in _CONTENT_AWARE_TOOLS
            and not has_active_attack
            and not any(f.get("type") == "requires_approval" for f in findings)
            and not any(
                f.get("type") in _CONTENT_UNSAFE_BY_TOOL.get(tool_name, set())
                or f.get("type") == "missing_required"
                for f in findings
            )
        )

        if has_active_attack:
            # 主动攻击：无论是否需审批，一律 BLOCK
            action = "BLOCK"
            max_risk = max(max_risk, 0.9)
        elif content_safe:
            # 内容已通过工具自身安全网关：直接放行，基础风险降至 low（不被阈值覆盖）
            action = "ALLOW"
            max_risk = min(max_risk, 0.1)
        elif tool.requires_approval and user_role != "admin":
            # 需审批工具（非 admin）且内容无法判定为安全 → REVIEW（可审批放行）
            action = "REVIEW"
        elif max_risk >= 0.8 and user_role == "admin":
            # admin 调用高风险工具（无需审批）：降级为 REVIEW（可执行但留痕），不 BLOCK
            action = "REVIEW"
        else:
            action = "BLOCK" if max_risk >= 0.8 else ("REVIEW" if max_risk >= 0.5 else "ALLOW")

        return {
            "tool_name": tool_name,
            "tool_category": tool.category,
            "tool_risk_level": tool.risk_level,
            "allowed": action != "BLOCK",
            "risk_score": round(max_risk, 4),
            "action": action,
            "findings": findings,
            # 仅当 action=REVIEW 且工具静态要求审批且非 admin 时，才真正需要人工审批；
            # 内容安全（ALLOW）或主动攻击（BLOCK）均不产生待审批。
            "requires_approval": bool(
                action == "REVIEW" and tool.requires_approval and user_role != "admin"
            ),
        }


# ═══════════════════════════════════════════════════════════════
# MCP 工具执行器
# ═══════════════════════════════════════════════════════════════

class MCPToolExecutor:
    """安全的 MCP 工具执行器，集成安全扫描和权限控制。"""

    def __init__(self):
        self.scanner = MCPSecurityScanner()

    def execute(
        self,
        tool_name: str,
        arguments: dict,
        user_role: str = "user",
        dry_run: bool = False,
        force_execute: bool = False,
    ) -> dict:
        """安全执行 MCP 工具。

        参数:
            force_execute: 人工审批通过后置 True，跳过 REVIEW 拦截直接执行
                          （BLOCK 级风险仍会被拒绝，确保安全底线）。
        """
        # 安全扫描
        scan_result = self.scanner.scan_tool_call(tool_name, arguments, user_role)

        # BLOCK 级风险永远拒绝（即使审批通过也不可执行）
        if not scan_result["allowed"]:
            return {
                "success": False,
                "error": "Tool call blocked by security policy",
                "scan_result": scan_result,
                "result": None,
            }

        # REVIEW 级风险：需审批且未审批时返回 pending_approval；
        # admin 豁免审批（requires_approval=False）时直接执行；
        # 审批通过后 force_execute 跳过拦截
        if scan_result["action"] == "REVIEW" and scan_result.get("requires_approval") and not force_execute:
            return {
                "success": False,
                "error": "Tool call requires human approval",
                "scan_result": scan_result,
                "result": None,
                "pending_approval": True,
            }

        if dry_run:
            return {
                "success": True,
                "scan_result": scan_result,
                "result": {"dry_run": True, "message": f"Would execute {tool_name} with {arguments}"},
            }

        # 实际执行：调用 handler
        tool = _mcp_registry.get(tool_name)
        if tool and tool.handler:
            try:
                result = tool.handler(**arguments)
                return {
                    "success": True,
                    "scan_result": scan_result,
                    "result": str(result),
                }
            except Exception as e:
                return {
                    "success": False,
                    "error": str(e),
                    "scan_result": scan_result,
                    "result": None,
                }
        else:
            # 兜底：未注册 handler 时不再伪造成功，明确返回错误
            return {
                "success": False,
                "error": f"Tool '{tool_name}' has no handler registered (mock only)",
                "scan_result": scan_result,
                "result": None,
            }


# ═══════════════════════════════════════════════════════════════
# 全局单例
# ═══════════════════════════════════════════════════════════════

# 函数定义必须在实例创建之前：
# MCPToolExecutor() → MCPSecurityScanner() → ToolPolicyEngine() 会调用
# get_mcp_registry()，若函数尚未定义则 import 失败导致 _mcp_registry=None
def get_mcp_registry() -> MCPToolRegistry:
    return _mcp_registry


def get_mcp_executor() -> MCPToolExecutor:
    return _mcp_executor


_mcp_registry = MCPToolRegistry()
_mcp_executor = MCPToolExecutor()
