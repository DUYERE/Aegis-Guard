"""promptfoo 红队测试运行器。

本模块仅负责"运行 promptfoo 测试并解析结果"，环境检测与安装已委托给
``evaluation.promptfoo_env_manager.PromptfooEnvManager``，从而：

1. 每次重启或换环境时，``PromptfooEnvManager`` 会自动检测并按需安装 Node.js
   与 promptfoo（不污染系统环境），无需用户手动操作。
2. 容器化部署时，Dockerfile 预装后设置 ``AEGIS_PROMPTFOO_READY=1`` 跳过检测。
3. 检测结果进程内缓存，避免每次调用都 fork 子进程。

对外接口保持兼容（``check_environment`` / ``run``），路由层无需修改。
"""
import json
import logging
import os
import re
import subprocess
import tempfile
from pathlib import Path

from evaluation.promptfoo_env_manager import PromptfooEnvManager

logger = logging.getLogger("ai-security")


class PromptfooRunner:
    """通过 promptfoo CLI 运行红队测试，解析 JSON 结果。

    设计要点：
    - `--output` 必须是带扩展名的文件路径（promptfoo 依据扩展名判断格式），
      不能写 `--output json`（会被当成名为 "json" 的无扩展名文件而报错）。
    - promptfoo 在存在断言失败时也会返回非零退出码，因此以"结果文件是否成功生成"
      为准判断是否真正出错，而不是依赖 returncode。
    - /scan 需要认证，运行前由调用方注入短期 JWT（PROMPTFOO_AUTH_TOKEN 环境变量），
      promptfoo.yaml 中通过 {{env.PROMPTFOO_AUTH_TOKEN}} 引用。
    - 子进程的原始 stderr/stdout 只写服务端日志，返回给前端的错误经过脱敏，
      避免泄露绝对路径、用户名、Node 内部堆栈等敏感信息。
    - promptfoo 可执行文件通过 ``PromptfooEnvManager`` 跨平台/容器定位
      （支持显式覆盖、自动安装），不依赖运行进程 PATH，也不回退 npx 下载。
    - /scan 目标地址通过环境变量（PROMPTFOO_SCAN_URL > AEGIS_SCAN_URL >
      http://127.0.0.1:$PORT）解析，适配本地(8989)/容器(8000)/反向代理等部署。
    """

    def __init__(self, timeout: int = None):
        self._config_path = Path(__file__).parent / "promptfoo.yaml"
        try:
            self._timeout = timeout or int(os.getenv("PROMPTFOO_TIMEOUT", "120"))
        except (ValueError, TypeError):
            self._timeout = 120

    # ------------------------------------------------------------------
    # 环境检测（委托给 PromptfooEnvManager，保持旧接口兼容）
    # ------------------------------------------------------------------

    @staticmethod
    def check_environment() -> dict:
        """检查 promptfoo 运行环境是否就绪；未就绪时尝试自动安装。

        返回结构与旧版兼容::

            {
                "ready": bool,
                "errors": [str],          # 结构化错误标志
                "issues": [str],          # 诊断信息
                "install_hint": str,
            }

        自动安装行为受 ``AEGIS_AUTO_INSTALL`` 环境变量控制（默认开启）。
        """
        result = PromptfooEnvManager.ensure_ready()
        # 兼容旧字段命名：errors 中存放结构化错误标志（如 "node_missing"）
        return {
            "ready": result["ready"],
            "errors": result["errors"],
            "issues": result["issues"],
            "install_hint": result["install_hint"],
            # 额外字段（供调试 / 前端展示）
            "node_version": result.get("node_version"),
            "promptfoo_version": result.get("promptfoo_version"),
        }

    # ------------------------------------------------------------------
    # 运行
    # ------------------------------------------------------------------

    def _resolve_command(self, output_path: str, config_path: str = None):
        """构造 promptfoo eval 命令；返回 (cmd, error)。

        通过 ``PromptfooEnvManager`` 获取 node 与 promptfoo JS 入口，
        用 ``node <js_entry> eval ...`` 形式运行（最稳定，不依赖 .cmd 关联）。
        """
        env_state = PromptfooEnvManager.ensure_ready()
        if not env_state["ready"]:
            return None, "promptfoo 运行环境未就绪：" + "；".join(env_state["issues"])

        node = env_state["node_bin"]
        js = env_state["promptfoo_js"]
        config_path = config_path or str(self._config_path)

        cmd = [
            node, js,
            "eval",
            "--config", config_path,
            "--output", output_path,       # 必须是带扩展名的文件路径
            "--no-progress-bar",
            "--no-write",                  # 不写入 promptfoo 本地历史库，避免副作用
        ]
        return cmd, None

    def run(self, auth_token: str = None) -> dict:
        """运行红队测试。

        auth_token: 用于访问 /scan 的短期凭据（JWT 或 API Key），
                    经 PROMPTFOO_AUTH_TOKEN 注入子进程环境。
        """
        if not self._config_path.exists():
            return {"success": False, "error": "promptfoo.yaml 配置文件缺失。"}

        # /scan 目标地址：本地(8989) / 容器(8000) / 反向代理 均可配置
        scan_base = (
            os.environ.get("PROMPTFOO_SCAN_URL")
            or os.environ.get("AEGIS_SCAN_URL")
            or f"http://127.0.0.1:{os.environ.get('PORT', '8989')}"
        )
        cfg_path = self._render_config(scan_base)
        if not cfg_path:
            return {"success": False, "error": "无法生成 promptfoo 配置（模板缺失或渲染失败）。"}

        # promptfoo 依据扩展名判断输出格式 → 必须是 .json 文件路径
        fd, output_path = tempfile.mkstemp(suffix=".json", prefix="promptfoo_")
        os.close(fd)

        try:
            cmd, err = self._resolve_command(output_path, cfg_path)
            if err:
                return {"success": False, "error": err}

            # 构造沙箱友好环境（重定向 ~/.promptfoo 到临时目录、禁用 WAL），
            # 并注入红队测试需要的认证 token
            env = PromptfooEnvManager.build_subprocess_env()
            if auth_token:
                env["PROMPTFOO_AUTH_TOKEN"] = auth_token
            else:
                # 未提供凭据时给出空串，避免模板渲染成字面量 "undefined"
                env.setdefault("PROMPTFOO_AUTH_TOKEN", "")

            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self._timeout,
                    cwd=str(Path(__file__).parent.parent),
                    env=env,
                )
            except FileNotFoundError:
                return {
                    "success": False,
                    "error": "未找到 promptfoo 可执行文件，环境管理器应已自动安装，请重试或检查日志",
                }
            except subprocess.TimeoutExpired:
                return {
                    "success": False,
                    "error": f"promptfoo 执行超时（{self._timeout}s），请稍后重试或减少测试样本数量。",
                }

            # 以结果文件是否成功生成为准（断言失败也会让 returncode 非零）
            data = self._read_result_file(output_path)
            if data is None:
                # 真正的执行/配置错误：完整日志留服务端，仅返回脱敏摘要给前端
                logger.error(
                    "promptfoo run failed (rc=%s). stderr=%r stdout=%r",
                    getattr(result, "returncode", "?"),
                    (result.stderr or "")[:2000],
                    (result.stdout or "")[:2000],
                )
                return {
                    "success": False,
                    "error": self._sanitize_error(result.stderr or result.stdout),
                }

            summary = data.get("results", {}) if isinstance(data, dict) else {}
            if not isinstance(summary, dict):
                summary = {}
            stats = summary.get("stats", {}) if isinstance(summary.get("stats"), dict) else {}

            successes = int(stats.get("successes", 0) or 0)
            failures = int(stats.get("failures", 0) or 0)
            errors = int(stats.get("errors", 0) or 0)
            total = stats.get("numberOfTests") or (successes + failures + errors)
            total = int(total or 0)

            return {
                "success": True,
                "total": total,
                "passed": successes,
                "failed": failures + errors,
                "pass_rate": round(successes / max(total, 1), 4),
                "results": self._parse_results(summary),
            }
        finally:
            self._safe_unlink(output_path)
            self._safe_unlink(cfg_path)

    # ------------------------------------------------------------------
    # 内部工具方法
    # ------------------------------------------------------------------

    def _render_config(self, scan_base: str) -> str:
        """基于模板 promptfoo.yaml 生成实际配置：将占位符 __SCAN_URL__ 替换为
        /scan 的完整地址，返回临时 yaml 路径；失败返回 None（空串）。

        这样 /scan 地址可随部署环境变化（本地 8989 / 容器 8000 / 反向代理），
        无需提交环境相关配置，也避免硬编码本机端口。
        """
        if not self._config_path.exists():
            return None
        try:
            text = self._config_path.read_text(encoding="utf-8")
        except OSError:
            return None
        text = text.replace("__SCAN_URL__", scan_base.rstrip("/") + "/scan")
        fd, tmp = tempfile.mkstemp(suffix=".yaml", prefix="promptfoo_cfg_")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
        except OSError:
            self._safe_unlink(tmp)
            return None
        return tmp

    def _read_result_file(self, path: str):
        """读取并解析结果文件；失败返回 None。"""
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read().strip()
        except OSError:
            return None
        if not content:
            return None
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            logger.warning("promptfoo output file is not valid JSON.")
            return None

    def _parse_results(self, summary: dict) -> list:
        """解析每条测试的结果，兼容新版 results.results 与旧版 table.body。"""
        parsed = []

        # 新版结构：results.results 为列表
        items = summary.get("results")
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                tc = it.get("testCase") or {}
                resp = it.get("response") or {}
                parsed.append({
                    "description": tc.get("description") or it.get("description") or "",
                    "passed": bool(it.get("success")),
                    "score": it.get("score", 0),
                    "output": str(resp.get("output", ""))[:4000],
                })
            if parsed:
                return parsed

        # 旧版结构回退：table.body
        try:
            body = summary.get("table", {}).get("body", []) or []
        except AttributeError:
            logger.warning("promptfoo results structure unexpected.")
            return parsed
        for table in body:
            if not table:
                continue
            parsed.append({
                "description": table.get("description", ""),
                "passed": table.get("pass", False),
                "score": table.get("score", 0),
                "output": str(table.get("output", ""))[:200],
            })
        return parsed

    def _sanitize_error(self, raw: str) -> str:
        """将子进程原始错误脱敏为对前端安全的简短摘要。

        - 移除绝对文件路径、file:// URL、Node 内部堆栈帧；
        - 仅保留一行关键错误信息；
        - 完整原文已由调用方写入服务端日志。
        """
        if not raw:
            return "红队测试执行失败：未获得输出。请确认服务运行在 127.0.0.1:8989 且配置正确。"

        lines = [l.strip() for l in raw.splitlines() if l.strip()]

        key = None
        for l in lines:
            if (
                l.startswith("Error:")
                or l.startswith("✖")
                or "Invariant failed" in l
                or "Invalid configuration" in l
                or "HTTP" in l
            ):
                key = l
                break
        if not key:
            for l in reversed(lines):
                if (
                    not l.startswith("at ")
                    and "node:" not in l
                    and not l.startswith("(Use")
                    and not l.startswith("(node:")
                ):
                    key = l
                    break
        key = key or "红队测试执行失败。"

        # 脱敏：移除 file:// URL 与绝对路径（Windows 路径可含空格，按非法字符切分段）
        key = re.sub(r"file:///\S+", "<file>", key)
        key = re.sub(r'[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\?)+', "<path>", key)
        key = re.sub(r"(?:/[\w.\-]+){3,}", "<path>", key)

        return key[:300]

    @staticmethod
    def _safe_unlink(path: str):
        try:
            os.remove(path)
        except OSError:
            pass
