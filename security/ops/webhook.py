"""Webhook 告警模块，支持企业微信/钉钉/Slack 多渠道推送。

Webhook 配置统一经 core.config_store 持久化到 system_settings 表，
DB 优先于环境变量，重启后不丢失（修复此前"经 UI 添加的 webhook 重启即丢失"
的设计缺口）。环境变量中的 WEBHOOK_* 仍作为兜底。
"""

import ipaddress
import json
import os
import socket
import ssl
import threading
import time
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import URLError

from core.config_store import get_setting, set_setting

# 渠道 → 对应配置键（与 config_store.SETTINGS_SCHEMA 一致）
_CHANNEL_KEYS = [
    ("wecom", "WEBHOOK_WECOM"),
    ("dingtalk", "WEBHOOK_DINGTALK"),
    ("slack", "WEBHOOK_SLACK"),
    ("custom", "WEBHOOK_CUSTOM"),
]


def _is_safe_webhook_url(url: str) -> tuple[bool, str]:
    """SSRF 防护：仅允许 http/https，且目标不得为私有/环回/链路本地/保留地址。

    返回 (是否允许, 原因)。主要拦截：
    - 非 http/https 协议（file:// / gopher:// 等）；
    - 字面量落在私有/环回/链路本地（含云元数据 169.254.169.254）/组播/保留网段；
    - 域名解析后指向上述危险网段（DNS 重绑定防护）。
    注意：离线环境 DNS 解析失败时无法校验，按"放行"处理（否则会误杀正常外网
    webhook），此时发送阶段大概率仍会因连接失败而失败，不会造成内网访问。
    """
    if not url:
        return False, "empty url"
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "invalid url"
    if parsed.scheme not in ("http", "https"):
        return False, f"unsupported scheme: {parsed.scheme}"
    host = parsed.hostname
    if not host:
        return False, "missing host"

    # 1) 字面量 IP：直接判定
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, f"blocked address: {ip}"
    except ValueError:
        pass  # 不是字面量 IP，按域名处理

    # 2) 域名：解析后再次校验（防 DNS 重绑定）
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        # 离线环境无法解析：无法校验，放行（发送时通常会连接失败）
        return True, ""
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, f"blocked address: {ip}"
    return True, ""


class WebhookNotifier:
    """多渠道 Webhook 通知器，高风险事件实时推送。"""

    def __init__(self):
        self._webhooks: dict[str, str] = {}
        self._throttle_lock = threading.Lock()
        self._last_sent: dict[tuple, float] = {}
        self._load()

    def _load(self) -> None:
        """从配置中心(DB 优先)加载 webhook URL，环境变量作为兜底。"""
        for channel, key in _CHANNEL_KEYS:
            url = get_setting(key).strip()
            if not url:
                # 兜底：.env 中的环境变量
                url = os.getenv(key, "").strip()
            if url:
                self._webhooks[channel] = url

    def _persist(self) -> None:
        """将当前所有渠道写回配置中心（每个渠道一个配置键）。"""
        try:
            for channel, key in _CHANNEL_KEYS:
                set_setting(key, self._webhooks.get(channel, ""))
        except Exception:
            pass  # 持久化失败不应影响告警发送

    def add_webhook(self, channel: str, url: str) -> None:
        ok, reason = _is_safe_webhook_url(url)
        if not ok:
            raise ValueError(f"unsafe webhook url rejected: {reason}")
        self._webhooks[channel] = url
        self._persist()

    def remove_webhook(self, channel: str) -> bool:
        existed = self._webhooks.pop(channel, None) is not None
        if existed:
            self._persist()
        return existed

    def reload(self) -> None:
        """热加载：从配置中心重新读取 webhook 配置（经 /api/config 修改后无需重启）。"""
        self._load()

    @property
    def channels(self) -> list[str]:
        return list(self._webhooks.keys())

    def send(self, event: dict) -> None:
        """异步发送告警到所有已配置的渠道（同类事件按窗口去重）。"""
        if not self._webhooks:
            return
        try:
            window = int(get_setting("ALERT_THROTTLE_SECONDS", default="60") or 60)
        except (TypeError, ValueError):
            window = 60
        if window > 0:
            key = (
                str(event.get("source") or ""),
                str(event.get("action") or ""),
                str(event.get("event") or event.get("reason") or "")[:48],
                str(event.get("dedup_key") or ""),
            )
            now = time.monotonic()
            with self._throttle_lock:
                last = self._last_sent.get(key, 0.0)
                if now - last < window:
                    return
                self._last_sent[key] = now
                # 防止长期运行时字典无限增长
                if len(self._last_sent) > 2000:
                    cutoff = now - max(window, 300)
                    self._last_sent = {k: v for k, v in self._last_sent.items() if v >= cutoff}
        for channel, url in list(self._webhooks.items()):
            threading.Thread(
                target=self._send_to_channel,
                args=(channel, url, event),
                daemon=True,
            ).start()

    def _send_to_channel(
        self, channel: str, url: str, event: dict
    ) -> None:
        # SSRF：发送前再次校验目标地址（防止配置被篡改或 DNS 重绑定绕过）
        ok, reason = _is_safe_webhook_url(url)
        if not ok:
            return  # 危险地址，跳过发送
        payload = self._format_payload(channel, event)
        try:
            req = Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            # TLS 校验：https 显式启用证书校验（Python3 默认已校验，这里显式加固）
            ctx = ssl.create_default_context() if url.startswith("https") else None
            urlopen(req, timeout=10, context=ctx)
        except (URLError, OSError):
            pass  # Webhook 失败不应阻塞主流程

    def _format_payload(self, channel: str, event: dict) -> dict:
        risk = event.get("risk", 0)
        action = event.get("action", "UNKNOWN")
        prompt = (event.get("prompt", "") or "")[:200]
        reason = event.get("reason", "")

        title = (
            f"[Aegis Guard] 高风险拦截 - 风险评分: {risk:.0%}"
            if action == "BLOCK"
            else f"[Aegis Guard] 安全告警 - 风险评分: {risk:.0%}"
        )

        if channel == "wecom":
            return {
                "msgtype": "markdown",
                "markdown": {
                    "content": (
                        f"## {title}\n"
                        f"> 操作: **{action}**\n"
                        f"> 原因: {reason}\n"
                        f"> Prompt: {prompt}\n"
                        f"> 时间: {event.get('time', '')}\n"
                    )
                },
            }
        elif channel == "dingtalk":
            return {
                "msgtype": "markdown",
                "markdown": {
                    "title": title,
                    "text": (
                        f"### {title}\n\n"
                        f"- 操作: **{action}**\n"
                        f"- 原因: {reason}\n"
                        f"- Prompt: {prompt}\n"
                        f"- 时间: {event.get('time', '')}\n"
                    ),
                },
            }
        elif channel == "slack":
            color = "#ff0000" if action == "BLOCK" else "#ffa500"
            return {
                "attachments": [{
                    "color": color,
                    "title": title,
                    "fields": [
                        {"title": "操作", "value": action, "short": True},
                        {"title": "风险评分", "value": f"{risk:.0%}", "short": True},
                        {"title": "原因", "value": reason, "short": False},
                        {"title": "Prompt", "value": prompt, "short": False},
                    ],
                }],
            }
        else:
            return {"title": title, "event": event}


# 全局实例
notifier = WebhookNotifier()
