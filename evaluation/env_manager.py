"""promptfoo 运行环境管理器：自动检测 + 自动安装 + 进程内缓存。

设计目标
========
彻底解决"每次重启或换环境 promptfoo 都无法使用"的问题：

1. **自动检测**：多源探测 Node.js 与 promptfoo，PATH 无关，跨平台。
2. **自动安装**：检测不到时自动下载预编译 Node + 本地 npm install promptfoo，
   不污染系统环境（不写入系统 PATH、不写入系统 npm 全局目录）。
3. **进程内缓存**：单例 + 缓存，避免每次调用都 fork 子进程检测。
4. **容器友好**：Docker 预装后通过环境变量跳过检测；本地开发首次自动安装。
5. **干净隔离**：所有 promptfoo 副作用（数据库、日志）重定向到临时目录，
   不污染项目 data/ 目录。

安装位置
========
- Node.js:   ``~/.aegis/node/<version>/``（用户家目录，跨项目复用）
- promptfoo: ``<项目>/.venv-node/node_modules/promptfoo``（项目本地，随项目删除清理）
- 数据目录:  ``<tempfile>/aegis-promptfoo-<uid>``（系统临时目录，重启自动清理）

环境变量覆盖
============
- ``AEGIS_PROMPTFOO_READY=1``  : 容器预装标记，跳过自动检测与安装
- ``AEGIS_NODE_BIN=<path>``    : 显式指定 node 可执行文件
- ``AEGIS_PROMPTFOO_BIN=<path>``: 显式指定 promptfoo 可执行文件 / JS 入口
- ``AEGIS_NODE_VERSION=<ver>`` : 自动安装时使用的 Node 版本（默认 20）
- ``AEGIS_PROMPTFOO_VERSION=<ver>``: 自动安装时使用的 promptfoo 版本（默认 0.121.19）
- ``AEGIS_AUTO_INSTALL=0``     : 禁用自动安装（仅检测）
"""
from __future__ import annotations

import json
import logging
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Optional

logger = logging.getLogger("ai-security")

# promptfoo 对 Node 的版本要求（见 promptfoo 启动检查）
# ^20.20.0 || >=22.22.0
_NODE_COMPAT_RANGES = [(20, 20), (22, 22)]  # (major, min_minor)，>22 自动放行

# 默认安装版本
DEFAULT_NODE_VERSION = os.environ.get("AEGIS_NODE_VERSION", "20")
DEFAULT_PROMPTFOO_VERSION = os.environ.get("AEGIS_PROMPTFOO_VERSION", "0.121.19")

# 国内镜像（用户可通过环境变量切换为官方源）
NODE_MIRROR = os.environ.get("AEGIS_NODE_MIRROR", "https://registry.npmmirror.com/-/binary/node")
NPM_REGISTRY = os.environ.get("AEGIS_NPM_REGISTRY", "https://registry.npmmirror.com")


class _EnvState:
    """环境检测结果缓存（进程内单例）。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.node_bin: Optional[str] = None
        self.promptfoo_js: Optional[str] = None  # JS 入口（直接用 node 执行，最稳定）
        self.promptfoo_bin: Optional[str] = None  # shim 可执行文件（兜底）
        self.node_version: Optional[str] = None
        self.promptfoo_version: Optional[str] = None
        self.checked = False  # 是否已完成首次检测
        self.installed = False  # 是否已尝试过自动安装


_state = _EnvState()


class PromptfooEnvManager:
    """promptfoo 运行环境管理器（单例）。

    使用方式::

        result = PromptfooEnvManager.ensure_ready()
        if result["ready"]:
            cmd = [result["node_bin"], result["promptfoo_js"], "eval", ...]
            env = PromptfooEnvManager.build_subprocess_env()
            subprocess.run(cmd, env=env, ...)
    """

    # ------------------------------------------------------------------
    # 公共 API
    # ------------------------------------------------------------------

    @staticmethod
    def ensure_ready(force: bool = False) -> dict:
        """确保 promptfoo 运行环境就绪；未就绪时尝试自动安装。

        返回结构::

            {
                "ready": bool,
                "node_bin": str | None,
                "promptfoo_js": str | None,
                "node_version": str | None,
                "promptfoo_version": str | None,
                "issues": [str],         # 诊断信息
                "errors": [str],         # 结构化错误标志
                "install_hint": str,
            }

        force=True 时强制重新检测（忽略缓存）。
        """
        with _state.lock:
            if _state.checked and not force:
                return _state_snapshot()

            issues: list[str] = []
            errors: list[str] = []

            # 0) 容器预装快速路径：AEGIS_PROMPTFOO_READY=1 时信任环境，仅做轻量校验
            if os.environ.get("AEGIS_PROMPTFOO_READY") == "1":
                node = _find_node_fast()
                pf_js = _find_promptfoo_js_fast()
                if node and pf_js:
                    _state.node_bin = node
                    _state.promptfoo_js = pf_js
                    _state.checked = True
                    ver = _probe_promptfoo_version(node, pf_js)
                    _state.promptfoo_version = ver
                    issues.append(f"promptfoo 已就绪（容器预装）: {ver or '未知版本'}")
                    return _state_snapshot(issues=issues, errors=[])
                # 容器标记了但实际找不到，继续走完整检测（降级处理）
                issues.append("AEGIS_PROMPTFOO_READY=1 但未在 PATH 中找到 promptfoo，降级为完整检测")

            # 1) 检测现有 Node
            node = _detect_node()
            if node:
                node_ver = _probe_node_version(node)
                _state.node_bin = node
                _state.node_version = node_ver
                if node_ver and not _is_node_compat(node_ver):
                    issues.append(
                        f"Node.js 版本不兼容（当前 {node_ver}，要求 ^20.20.0 || >=22.22.0），"
                        "将尝试自动安装兼容版本"
                    )
                    node = None  # 标记需要重新安装
            else:
                issues.append("未检测到 Node.js")

            # 2) Node 缺失或不兼容 → 自动安装
            if not node:
                if os.environ.get("AEGIS_AUTO_INSTALL", "1") == "0":
                    errors.append("node_missing")
                    issues.append("Node.js 未安装且自动安装被禁用（AEGIS_AUTO_INSTALL=0）")
                    _state.checked = True
                    return _state_snapshot(issues=issues, errors=errors)

                installed_node = _install_node(DEFAULT_NODE_VERSION)
                if installed_node:
                    _state.node_bin = installed_node
                    _state.node_version = _probe_node_version(installed_node)
                    issues.append(f"已自动安装 Node.js {DEFAULT_NODE_VERSION}")
                    node = installed_node
                else:
                    errors.append("node_install_failed")
                    issues.append("Node.js 自动安装失败，请手动安装: https://nodejs.org")
                    _state.checked = True
                    return _state_snapshot(issues=issues, errors=errors)

            # 3) 检测现有 promptfoo
            pf_js, pf_bin = _detect_promptfoo(node)
            if pf_js:
                _state.promptfoo_js = pf_js
                _state.promptfoo_bin = pf_bin
                pf_ver = _probe_promptfoo_version(node, pf_js)
                _state.promptfoo_version = pf_ver
                issues.append(f"promptfoo 已安装: {pf_ver or '未知版本'}")
            else:
                issues.append("未检测到 promptfoo")

            # 4) promptfoo 缺失 → 自动安装
            if not pf_js:
                if os.environ.get("AEGIS_AUTO_INSTALL", "1") == "0":
                    errors.append("promptfoo_missing")
                    issues.append("promptfoo 未安装且自动安装被禁用（AEGIS_AUTO_INSTALL=0）")
                    _state.checked = True
                    return _state_snapshot(issues=issues, errors=errors)

                installed_js, installed_bin = _install_promptfoo(node, DEFAULT_PROMPTFOO_VERSION)
                if installed_js:
                    _state.promptfoo_js = installed_js
                    _state.promptfoo_bin = installed_bin
                    _state.promptfoo_version = _probe_promptfoo_version(node, installed_js)
                    issues.append(f"已自动安装 promptfoo {DEFAULT_PROMPTFOO_VERSION}")
                    pf_js = installed_js
                else:
                    errors.append("promptfoo_install_failed")
                    issues.append("promptfoo 自动安装失败，请手动执行: npm install -g promptfoo")
                    _state.checked = True
                    return _state_snapshot(issues=issues, errors=errors)

            _state.checked = True
            _state.installed = True
            return _state_snapshot(issues=issues, errors=[])

    @staticmethod
    def build_subprocess_env(extra: dict | None = None) -> dict:
        """构造 promptfoo 子进程环境变量。

        - ``PROMPTFOO_CONFIG_DIR``: 重定向到系统临时目录，避免污染项目 data/
          与避免 ~/.promptfoo 在沙箱/容器中不可写
        - ``PROMPTFOO_DISABLE_WAL_MODE``: 禁用 SQLite WAL，避免受限文件系统报错
        - ``NODE_PATH``: 包含项目本地 .venv-node/node_modules，使 require 能找到 promptfoo
        - 显式注入 PATH，确保子进程能找到自动安装的 node 与 npm
        """
        env = dict(os.environ)

        # 重定向 promptfoo 配置目录到系统临时目录（按用户隔离，避免并发冲突）
        uid = str(os.getuid() if hasattr(os, "getuid") else os.environ.get("USERNAME", "default"))
        cfg_dir = os.path.join(tempfile.gettempdir(), f"aegis-promptfoo-{uid}")
        try:
            os.makedirs(cfg_dir, exist_ok=True)
        except OSError:
            pass
        env.setdefault("PROMPTFOO_CONFIG_DIR", cfg_dir)
        env.setdefault("PROMPTFOO_DISABLE_WAL_MODE", "true")

        # 注入自动安装的 node 到 PATH（确保 promptfoo 子进程能 spawn node）
        if _state.node_bin:
            node_dir = os.path.dirname(_state.node_bin)
            env["PATH"] = node_dir + os.pathsep + env.get("PATH", "")

        # 注入项目本地 .venv-node/node_modules 到 NODE_PATH
        project_local_modules = _get_project_local_node_modules()
        if project_local_modules and os.path.isdir(project_local_modules):
            existing = env.get("NODE_PATH", "")
            env["NODE_PATH"] = (
                project_local_modules + (os.pathsep + existing if existing else "")
            )

        if extra:
            env.update(extra)
        return env

    @staticmethod
    def reset():
        """重置缓存（用于测试或强制重新检测）。"""
        with _state.lock:
            _state.node_bin = None
            _state.promptfoo_js = None
            _state.promptfoo_bin = None
            _state.node_version = None
            _state.promptfoo_version = None
            _state.checked = False
            _state.installed = False


# ------------------------------------------------------------------
# 内部：状态管理
# ------------------------------------------------------------------


def _state_snapshot(issues=None, errors=None) -> dict:
    return {
        "ready": bool(_state.node_bin and _state.promptfoo_js) and not (errors or []),
        "node_bin": _state.node_bin,
        "promptfoo_js": _state.promptfoo_js,
        "node_version": _state.node_version,
        "promptfoo_version": _state.promptfoo_version,
        "issues": issues or [],
        "errors": errors or [],
        "install_hint": _install_hint_text(),
    }


def _install_hint_text() -> str:
    return (
        "环境管理器会自动安装 Node.js 与 promptfoo 到用户目录，无需手动操作。\n"
        "如需禁用自动安装：设置 AEGIS_AUTO_INSTALL=0\n"
        "如需手动安装：\n"
        "1. 安装 Node.js LTS: https://nodejs.org\n"
        "2. 安装 promptfoo: npm install -g promptfoo\n"
        "3. 验证: promptfoo --version"
    )


def _get_project_local_node_modules() -> str:
    """项目本地 .venv-node/node_modules 的绝对路径。"""
    project_root = Path(__file__).parent.parent
    return str(project_root / ".venv-node" / "node_modules")


# ------------------------------------------------------------------
# 内部：Node 检测
# ------------------------------------------------------------------


def _find_node_fast() -> Optional[str]:
    """轻量检测：仅查 PATH（用于容器预装快速路径）。"""
    for name in ("node", "node.exe"):
        p = shutil.which(name)
        if p and os.path.isfile(p):
            return p
    return None


def _detect_node() -> Optional[str]:
    """完整检测：PATH + 显式覆盖 + 常见位置 + 版本筛选。

    返回符合 promptfoo 版本要求的 node 可执行文件路径；无符合版本时返回首个候选
    （由 ensure_ready 决定是否触发自动安装）。
    """
    # 显式覆盖
    explicit = os.environ.get("AEGIS_NODE_BIN") or os.environ.get("PROMPTFOO_NODE_BIN")
    if explicit and os.path.isfile(explicit):
        return explicit

    candidates: list[str] = []
    seen = set()

    def add(p):
        if p and os.path.isfile(p):
            ap = os.path.abspath(p)
            if ap not in seen:
                seen.add(ap)
                candidates.append(ap)

    # PATH
    for name in ("node", "node.exe"):
        add(shutil.which(name))
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if d:
            add(os.path.join(d, "node.exe"))
            add(os.path.join(d, "node"))

    home = os.path.expanduser("~")

    # ~/.aegis/node/<version>/bin/node（本项目自动安装的）
    aegis_node = os.path.join(home, ".aegis", "node")
    if os.path.isdir(aegis_node):
        for ver in os.listdir(aegis_node):
            add(os.path.join(aegis_node, ver, "bin", "node"))
            add(os.path.join(aegis_node, ver, "node.exe"))

    # 托管 Node / nvm
    for managed_root in (
        os.path.join(home, ".workbuddy", "binaries", "node", "versions"),
        os.path.join(home, ".nvm", "versions", "node"),
        os.path.join(home, ".fnm", "node-versions"),
        os.path.join(home, ".volta", "tools", "image", "node"),
    ):
        if os.path.isdir(managed_root):
            try:
                for ver in os.listdir(managed_root):
                    add(os.path.join(managed_root, ver, "bin", "node"))
                    add(os.path.join(managed_root, ver, "node.exe"))
            except OSError:
                pass

    # 常见系统位置
    for d in (
        "/usr/local/bin/node",
        "/usr/bin/node",
        "/opt/node/bin/node",
        r"C:\Program Files\nodejs\node.exe",
        r"D:\DevTools\Nodejs\node.exe",
    ):
        add(d)

    if not candidates:
        return None

    # 版本筛选：优先返回兼容版本
    for path in candidates:
        ver = _probe_node_version(path)
        if ver and _is_node_compat(ver):
            logger.info("promptfoo env: selected node %s (%s)", path, ver)
            return path
    # 无兼容版本：返回首个候选（由 ensure_ready 判断是否需要安装）
    return candidates[0]


def _probe_node_version(node_path: str) -> Optional[str]:
    """执行 `node --version` 返回版本字符串（如 'v20.18.0'）。"""
    try:
        r = subprocess.run(
            [node_path, "--version"],
            capture_output=True, text=True, timeout=5,
        )
        if r.returncode != 0:
            return None
        m = re.search(r"v(\d+\.\d+\.\d+)", r.stdout or "")
        return m.group(0) if m else None
    except (subprocess.TimeoutExpired, OSError):
        return None


def _is_node_compat(version: str) -> bool:
    """判断 Node 版本是否符合 promptfoo 要求（^20.20.0 || >=22.22.0）。"""
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", version or "")
    if not m:
        return False
    major, minor, _ = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if major == 20 and minor >= 20:
        return True
    if major > 22 or (major == 22 and minor >= 22):
        return True
    return False


# ------------------------------------------------------------------
# 内部：promptfoo 检测
# ------------------------------------------------------------------


def _find_promptfoo_js_fast() -> Optional[str]:
    """轻量检测：仅查 PATH 中的 promptfoo 并反推 JS 入口（用于容器预装路径）。"""
    for name in ("promptfoo", "promptfoo.cmd", "promptfoo.exe"):
        p = shutil.which(name)
        if p and os.path.isfile(p):
            js = _resolve_promptfoo_js_entry(p)
            if js:
                return js
    return None


def _detect_promptfoo(node_bin: str) -> tuple[Optional[str], Optional[str]]:
    """完整检测 promptfoo，返回 (js_entry, shim_bin)。

    优先返回 JS 入口（可直接用 node 执行，避免 .cmd shim 启动慢）。
    """
    # 显式覆盖
    explicit = os.environ.get("AEGIS_PROMPTFOO_BIN") or os.environ.get("PROMPTFOO_BIN")
    if explicit and os.path.isfile(explicit):
        js = _resolve_promptfoo_js_entry(explicit) if not explicit.endswith(".js") else explicit
        return (js or explicit), explicit

    candidates: set[str] = set()
    home = os.path.expanduser("~")

    def add(p):
        if p:
            try:
                candidates.add(os.path.abspath(p))
            except Exception:
                pass

    # PATH
    for name in ("promptfoo", "promptfoo.cmd", "promptfoo.exe", "promptfoo.ps1"):
        add(shutil.which(name))

    # npm 全局前缀
    npm = shutil.which("npm") or shutil.which("npm.cmd")
    if npm:
        try:
            prefix = subprocess.run(
                [npm, "prefix", "-g"], capture_output=True, text=True, timeout=10,
            ).stdout.strip()
            if prefix:
                if os.name == "nt":
                    add(os.path.join(prefix, "promptfoo.cmd"))
                    add(os.path.join(prefix, "promptfoo"))
                else:
                    add(os.path.join(prefix, "bin", "promptfoo"))
        except Exception:
            pass

    # 项目本地 .venv-node（自动安装位置）
    project_root = Path(__file__).parent.parent
    local_bin = project_root / ".venv-node" / "node_modules" / ".bin"
    add(str(local_bin / "promptfoo"))
    add(str(local_bin / "promptfoo.cmd"))
    # 直接指向 JS 入口的 fallback
    local_js = project_root / ".venv-node" / "node_modules" / "promptfoo"
    if local_js.is_dir():
        js = _resolve_promptfoo_js_entry(str(local_js / "package.json"))
        if js:
            return js, None

    # 常见 npm 全局位置
    for p in (
        "/usr/local/bin/promptfoo",
        "/usr/bin/promptfoo",
        os.path.join(home, ".npm-global", "bin", "promptfoo"),
        os.path.join(home, ".local", "share", "npm", "bin", "promptfoo"),
    ):
        add(p)
    for envkey in ("APPDATA", "LOCALAPPDATA"):
        base = os.environ.get(envkey)
        if base:
            add(os.path.join(base, "npm", "promptfoo.cmd"))
            add(os.path.join(base, "npm", "promptfoo"))

    # 存在性校验 + 解析 JS 入口
    for c in candidates:
        if c and os.path.isfile(c):
            js = _resolve_promptfoo_js_entry(c)
            if js:
                return js, c

    return None, None


def _resolve_promptfoo_js_entry(path: str) -> Optional[str]:
    """从 promptfoo shim/包目录反推 JS 入口（版本无关）。

    直接用 node 执行 JS 入口比 .cmd/.exe shim 更稳定，避免 Windows 文件关联
    解析慢、沙箱拦截等问题。
    """
    if not path:
        return None
    path = os.path.abspath(path)

    # 已经是 JS 入口
    if path.lower().endswith(".js"):
        return path

    # 从 shim 向上找 node_modules/promptfoo 包目录
    cur = os.path.dirname(path)
    for _ in range(8):
        pkg_dir = os.path.join(cur, "node_modules", "promptfoo")
        if os.path.isdir(pkg_dir):
            js = _read_package_json_bin(pkg_dir)
            if js:
                return js
            # 兜底：常见入口命名
            for rel in ("dist/src/entrypoint.js", "bin/promptfoo", "dist/cli.js"):
                cand = os.path.join(pkg_dir, rel)
                if os.path.isfile(cand):
                    return cand
            return None
        # path 本身就是 pkg_dir（用户传入包目录）
        if os.path.isfile(os.path.join(cur, "package.json")) and os.path.basename(cur) == "promptfoo":
            js = _read_package_json_bin(cur)
            if js:
                return js
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return None


def _read_package_json_bin(pkg_dir: str) -> Optional[str]:
    """读取 package.json 的 bin 字段，返回 JS 入口绝对路径。"""
    try:
        with open(os.path.join(pkg_dir, "package.json"), "r", encoding="utf-8") as f:
            pkg = json.load(f)
        bin_field = pkg.get("bin") or {}
        rel = None
        if isinstance(bin_field, dict):
            rel = bin_field.get("promptfoo") or next(iter(bin_field.values()), None)
        elif isinstance(bin_field, str):
            rel = bin_field
        if rel:
            cand = os.path.normpath(os.path.join(pkg_dir, rel))
            if os.path.isfile(cand):
                return cand
    except (OSError, ValueError):
        pass
    return None


def _probe_promptfoo_version(node_bin: str, js_entry: str) -> Optional[str]:
    """执行 `node <entry> --version` 返回版本号字符串。"""
    try:
        env = PromptfooEnvManager.build_subprocess_env()
        r = subprocess.run(
            [node_bin, js_entry, "--version"],
            capture_output=True, text=True, timeout=30, env=env,
        )
        combined = (r.stdout or "") + (r.stderr or "")
        m = re.search(r"\b\d+\.\d+\.\d+\b", combined)
        return m.group(0) if m else None
    except (subprocess.TimeoutExpired, OSError):
        return None


# ------------------------------------------------------------------
# 内部：自动安装
# ------------------------------------------------------------------


def _install_node(version: str) -> Optional[str]:
    """下载预编译 Node.js 到 ~/.aegis/node/<version>/，返回 node 可执行文件路径。

    不污染系统 PATH，仅本项目使用。失败时返回 None。
    """
    home = os.path.expanduser("~")
    install_root = os.path.join(home, ".aegis", "node", version)
    # 已存在则直接复用
    existing = _find_node_in_dir(install_root)
    if existing:
        logger.info("promptfoo env: reusing existing node at %s", existing)
        return existing

    system = platform.system().lower()
    machine = platform.machine().lower()
    # 架构映射
    arch_map = {
        "x86_64": "x64", "amd64": "x64",
        "aarch64": "arm64", "arm64": "arm64",
        "i386": "x86", "i686": "x86",
    }
    node_arch = arch_map.get(machine, machine)
    if system == "windows":
        ext = "zip"
        node_bin_name = "node.exe"
        bin_subdir = ""  # Windows 解压后 node.exe 在根目录
    else:
        ext = "tar.xz"
        node_bin_name = "node"
        bin_subdir = "bin"

    # 版本号补全：v20 → 最新 v20.x.x（从镜像获取）
    full_version = _resolve_node_full_version(version)
    if not full_version:
        logger.error("promptfoo env: cannot resolve node version %s", version)
        return None

    filename = f"node-v{full_version}-{system}-{node_arch}.{ext}"
    url = f"{NODE_MIRROR}/v{full_version}/{filename}"

    logger.info("promptfoo env: downloading Node.js from %s", url)
    try:
        tmp_archive = tempfile.mktemp(suffix=f".{ext}", prefix="node-download-")
        _download_file(url, tmp_archive)

        os.makedirs(install_root, exist_ok=True)
        if ext == "zip":
            import zipfile
            with zipfile.ZipFile(tmp_archive) as zf:
                # zip 内顶层目录形如 node-v20.18.0-win-x64/
                top_dir = zf.namelist()[0].split("/")[0]
                zf.extractall(install_root)
                # 把内容上提一层
                extracted = os.path.join(install_root, top_dir)
                if os.path.isdir(extracted):
                    for item in os.listdir(extracted):
                        shutil.move(os.path.join(extracted, item),
                                    os.path.join(install_root, item))
                    os.rmdir(extracted)
        else:
            import tarfile
            with tarfile.open(tmp_archive, "r:xz") as tf:
                top_dir = tf.getnames()[0].split("/")[0]
                tf.extractall(install_root)
                extracted = os.path.join(install_root, top_dir)
                if os.path.isdir(extracted):
                    for item in os.listdir(extracted):
                        shutil.move(os.path.join(extracted, item),
                                    os.path.join(install_root, item))
                    os.rmdir(extracted)
        os.unlink(tmp_archive)
    except Exception as e:
        logger.error("promptfoo env: node download/extract failed: %s", e)
        return None

    node_bin = _find_node_in_dir(install_root)
    if node_bin:
        # Unix 设置可执行位
        if system != "windows":
            os.chmod(node_bin, os.stat(node_bin).st_mode | stat.S_IEXEC)
        logger.info("promptfoo env: node installed at %s", node_bin)
        return node_bin
    logger.error("promptfoo env: node binary not found after extraction in %s", install_root)
    return None


def _resolve_node_full_version(version: str) -> Optional[str]:
    """将 '20' 这样的主版本号解析为最新的 '20.x.y'。

    从镜像的 index.json 中查询，避免硬编码版本。
    """
    # 已经是完整版本号
    if re.match(r"^\d+\.\d+\.\d+$", version):
        return version
    try:
        import urllib.request
        index_url = f"{NODE_MIRROR}/index.json"
        with urllib.request.urlopen(index_url, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        for entry in data:
            v = entry.get("version", "").lstrip("v")
            if v.startswith(f"{version}."):
                return v
    except Exception as e:
        logger.warning("promptfoo env: cannot fetch node version index: %s", e)
    return None


def _download_file(url: str, dest: str, timeout: int = 120):
    """下载文件到 dest（带超时）。"""
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "AegisGuard/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as f:
        shutil.copyfileobj(resp, f, length=64 * 1024)


def _find_node_in_dir(root: str) -> Optional[str]:
    """在安装目录中查找 node 可执行文件。"""
    # Windows: 根目录/node.exe
    for name in ("node.exe", "node"):
        p = os.path.join(root, name)
        if os.path.isfile(p):
            return p
    # Unix: bin/node
    for name in ("node", "node.exe"):
        p = os.path.join(root, "bin", name)
        if os.path.isfile(p):
            return p
    return None


def _install_promptfoo(node_bin: str, version: str) -> tuple[Optional[str], Optional[str]]:
    """在项目 .venv-node/ 下安装 promptfoo，返回 (js_entry, shim_bin)。

    使用 ``npm install --prefix <项目>/.venv-node promptfoo@<version>``，
    项目本地安装，避免 ``npm -g`` 权限问题，删除项目即可清理。
    """
    project_root = Path(__file__).parent.parent
    venv_node = project_root / ".venv-node"

    try:
        venv_node.mkdir(exist_ok=True)
        # npm install --prefix 会自动创建 node_modules
        env = PromptfooEnvManager.build_subprocess_env()
        # 确保 npm 可用：从 node 同目录查找
        node_dir = os.path.dirname(node_bin)
        npm_bin = os.path.join(node_dir, "npm") if os.name != "nt" else os.path.join(node_dir, "npm.cmd")
        if not os.path.isfile(npm_bin):
            npm_bin = os.path.join(node_dir, "bin", "npm") if os.name != "nt" else npm_bin
        if not os.path.isfile(npm_bin):
            logger.error("promptfoo env: npm not found next to node at %s", node_dir)
            return None, None

        cmd = [
            node_bin, npm_bin, "install",
            "--prefix", str(venv_node),
            f"promptfoo@{version}",
            "--registry", NPM_REGISTRY,
            "--no-audit", "--no-fund", "--loglevel=error",
        ]
        logger.info("promptfoo env: installing promptfoo@%s via %s", version, npm_bin)
        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=180, env=env,
        )
        if r.returncode != 0:
            logger.error("promptfoo env: npm install failed (rc=%s). stderr=%s",
                         r.returncode, (r.stderr or "")[:1000])
            return None, None
    except Exception as e:
        logger.error("promptfoo env: promptfoo install exception: %s", e)
        return None, None

    # 解析安装后的 JS 入口
    pkg_dir = venv_node / "node_modules" / "promptfoo"
    js = _read_package_json_bin(str(pkg_dir))
    if not js:
        for rel in ("dist/src/entrypoint.js", "bin/promptfoo", "dist/cli.js"):
            cand = pkg_dir / rel
            if cand.is_file():
                js = str(cand)
                break
    if not js:
        logger.error("promptfoo env: cannot find promptfoo JS entry after install")
        return None, None

    # shim 路径（兜底用）
    if os.name == "nt":
        shim = str(venv_node / "node_modules" / ".bin" / "promptfoo.cmd")
    else:
        shim = str(venv_node / "node_modules" / ".bin" / "promptfoo")
    if not os.path.isfile(shim):
        shim = None

    logger.info("promptfoo env: promptfoo installed, js=%s", js)
    return js, shim
