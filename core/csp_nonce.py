"""CSP Nonce 生成与注入模块。

H-3 修复：替代 'unsafe-inline'，使用随机 nonce 模式。
- 进程启动时生成一次随机 nonce（单 worker 部署足够安全）
- 前端 HTML 通过 {{CSP_NONCE}} 占位符在响应时注入
- CSP 头中声明 'nonce-<value>' 而非 'unsafe-inline'

多 worker 部署注意事项：
  nonce 基于进程级别生成，不同 worker 有不同 nonce。
  但这不影响功能：每个 worker 的 CSP 头和 HTML 响应的 nonce 一致，
  因为两者在同一进程中生成。
"""

import secrets

_nonce: str | None = None


def get_nonce() -> str:
    """获取当前进程的 CSP nonce（懒初始化，首次调用时生成）。"""
    global _nonce
    if _nonce is None:
        _nonce = secrets.token_hex(24)
    return _nonce
