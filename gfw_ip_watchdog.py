#!/usr/bin/env python3
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime
import ipaddress
import json
import logging
import os
from pathlib import Path
import signal
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_CONFIG_PATH = Path(__file__).resolve().with_name("config.json")

API_BASE = "https://api.globalping.io/v1/measurements"
PUSHOVER_API_URL = "https://api.pushover.net/1/messages.json"
TELEGRAM_API_BASE = "https://api.telegram.org"

IPV4_SERVICES = [
    "https://api4.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://4.ident.me",
]
IPV6_SERVICES = [
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://6.ident.me",
]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    stream=sys.stdout,
)
log = logging.getLogger("gfw-watchdog")


@dataclass
class ChangeIpConfig:
    url: str = ""
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    cooldown_seconds: int = 1800


@dataclass
class PushoverConfig:
    enabled: bool = False
    api_token: str = ""
    user_key: str = ""
    device: str = ""
    priority: int = 0
    sound: str = ""
    api_url: str = PUSHOVER_API_URL

    def is_ready(self) -> bool:
        return self.enabled and bool(self.api_token and self.user_key)


@dataclass
class TelegramConfig:
    enabled: bool = False
    bot_token: str = ""
    chat_id: str = ""
    api_base: str = TELEGRAM_API_BASE

    def is_ready(self) -> bool:
        return self.enabled and bool(self.bot_token and self.chat_id)


@dataclass
class AppConfig:
    config_path: Path = DEFAULT_CONFIG_PATH
    ip: str = ""  # 留空则自动获取本机公网 IP；非空则检测指定 IP
    port: int = 443
    protocol: str = "TCP"
    use_ipv6: bool = False
    cn_limit: int = 3
    globalping_token: str = ""
    interval_seconds: int = 300
    fail_threshold: int = 2
    trigger_on_partial: bool = False
    change_ip: ChangeIpConfig = field(default_factory=ChangeIpConfig)
    pushover: PushoverConfig = field(default_factory=PushoverConfig)
    telegram: TelegramConfig = field(default_factory=TelegramConfig)
    once: bool = False
    dry_run: bool = False
    test_notify: bool = False


@dataclass
class ProbeResult:
    status: str  # OK / BLOCKED / PARTIAL / ERROR
    cn_ok: int = 0
    cn_total: int = 0
    overseas_ok: int = 0
    overseas_total: int = 0
    node_lines: list[str] = field(default_factory=list)


def to_bool(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    if not s:
        return default
    return s in {"1", "true", "yes", "on"}


def to_int(val: Any, default: int) -> int:
    if val is None or val == "":
        return default
    return int(val)


def parse_header_list(base_headers: dict[str, str], items: list[str] | None) -> dict[str, str]:
    headers = {str(k): str(v) for k, v in base_headers.items()}
    if not items:
        return headers
    for item in items:
        if ":" not in item:
            raise ValueError(f"无效的 Header 格式（应为 'Key: Value'）: {item}")
        k, v = item.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


def load_json_config(config_path: Path, explicit: bool) -> dict[str, Any]:
    if not config_path.exists():
        if explicit:
            raise FileNotFoundError(f"指定的配置文件不存在: {config_path}")
        log.warning("未找到默认配置文件 %s（可由 config.json.example 复制创建），将使用内置默认配置", config_path)
        return {}

    try:
        raw_text = config_path.read_text(encoding="utf-8-sig")
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"配置文件 JSON 格式解析失败 ({config_path}): {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"配置文件顶层必须是 JSON 对象 ({config_path})")
    return data


def get_public_ip(ipv6: bool = False) -> str:
    services = IPV6_SERVICES if ipv6 else IPV4_SERVICES
    headers = {"User-Agent": "gfw-watchdog/2.0"}
    last_err: Exception | None = None

    for url in services:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=8) as resp:
                ip_str = resp.read().decode("utf-8").strip()
                parsed = ipaddress.ip_address(ip_str)
                if (ipv6 and parsed.version == 6) or (not ipv6 and parsed.version == 4):
                    return str(parsed)
        except Exception as exc:
            last_err = exc

    ver = "IPv6" if ipv6 else "IPv4"
    raise RuntimeError(f"无法自动获取本机公网 {ver} 地址: {last_err}")


def api_request(
    url: str,
    payload: dict[str, Any] | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload else None
    headers = {
        "Accept": "application/json",
        "User-Agent": "gfw-watchdog/2.0",
    }
    if data:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Globalping HTTP {exc.code}: {body}") from exc


def run_probe(
    target: str,
    port: int,
    protocol: str,
    cn_limit: int,
    token: str,
) -> ProbeResult:
    """执行一次 Globalping 探测，返回探测结果与各节点详情"""
    payload: dict[str, Any] = {
        "type": "ping",
        "target": target,
        "locations": [
            {"country": "CN", "limit": cn_limit},
            {"country": "SG", "limit": 1},
            {"country": "US", "limit": 1},
        ],
        "measurementOptions": {
            "protocol": protocol,
            "packets": 3,
        },
    }
    if protocol == "TCP":
        payload["measurementOptions"]["port"] = port

    task = api_request(API_BASE, payload, token=token or None)
    task_id = task["id"]
    target_desc = f"{target}:{port}" if protocol == "TCP" else target
    log.info("探测任务 %s -> %s (%s)", task_id, target_desc, protocol)

    result: dict[str, Any] = {}
    for _ in range(15):
        time.sleep(2)
        result = api_request(f"{API_BASE}/{task_id}", token=token or None)
        if result.get("status") != "in-progress":
            break

    cn_ok, cn_total = 0, 0
    overseas_ok, overseas_total = 0, 0
    node_lines: list[str] = []

    for item in result.get("results", []):
        probe = item.get("probe", {})
        country = probe.get("country", "??")
        city = probe.get("city", "")
        network = probe.get("network", "")
        res = item.get("result", {})
        stats = res.get("stats", {})
        rcv = stats.get("rcv", 0)
        loss = stats.get("loss", 100)
        avg = stats.get("avg")
        reachable = res.get("status") == "finished" and rcv > 0

        status_str = f"OK ({avg}ms, loss {loss}%)" if reachable else f"FAIL (loss {loss}%)"
        line = f"[{country}] {city} ({network}): {status_str}"
        node_lines.append(line)
        log.info("  %s", line)

        if country == "CN":
            cn_total += 1
            cn_ok += int(reachable)
        else:
            overseas_total += 1
            overseas_ok += int(reachable)

    if overseas_total > 0 and overseas_ok == 0:
        log.warning("海外对照组也不可达，跳过本次判定（请检查本机服务或防火墙）")
        return ProbeResult("ERROR", cn_ok, cn_total, overseas_ok, overseas_total, node_lines)
    if cn_total == 0:
        log.warning("未分配到在线中国大陆探针，跳过本次判定")
        return ProbeResult("ERROR", cn_ok, cn_total, overseas_ok, overseas_total, node_lines)
    if cn_ok == 0 and overseas_ok > 0:
        log.warning("判定结果: BLOCKED (CN 0/%d, 海外 %d/%d)", cn_total, overseas_ok, overseas_total)
        return ProbeResult("BLOCKED", cn_ok, cn_total, overseas_ok, overseas_total, node_lines)
    if cn_ok < cn_total:
        log.warning("判定结果: PARTIAL (CN %d/%d, 海外 %d/%d)", cn_ok, cn_total, overseas_ok, overseas_total)
        return ProbeResult("PARTIAL", cn_ok, cn_total, overseas_ok, overseas_total, node_lines)

    log.info("判定结果: OK (CN %d/%d, 海外 %d/%d)", cn_ok, cn_total, overseas_ok, overseas_total)
    return ProbeResult("OK", cn_ok, cn_total, overseas_ok, overseas_total, node_lines)


def send_pushover(cfg: PushoverConfig, title: str, message: str) -> bool:
    if not cfg.enabled:
        return False
    if not cfg.api_token or not cfg.user_key:
        log.warning("Pushover 已启用但缺少 api_token 或 user_key，跳过发送")
        return False

    form_data: dict[str, Any] = {
        "token": cfg.api_token,
        "user": cfg.user_key,
        "title": title,
        "message": message,
        "priority": cfg.priority,
    }
    if cfg.device:
        form_data["device"] = cfg.device
    if cfg.sound:
        form_data["sound"] = cfg.sound
    if cfg.priority == 2:
        form_data["retry"] = 60
        form_data["expire"] = 3600

    encoded = urllib.parse.urlencode(form_data).encode("utf-8")
    req = urllib.request.Request(
        cfg.api_url,
        data=encoded,
        headers={
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
            "User-Agent": "gfw-watchdog/2.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_body = resp.read().decode("utf-8", errors="replace")
            resp_json = json.loads(resp_body)
            if resp_json.get("status") == 1:
                log.info("Pushover 告警推送成功")
                return True
            log.error("Pushover 返回非成功状态: %s", resp_body[:300])
            return False
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace").strip()
        log.error("Pushover 推送失败 HTTP %d: %s", exc.code, err_body[:300])
        return False
    except Exception as exc:
        err_msg = str(exc).replace(cfg.api_token, "***")
        log.error("Pushover 推送异常: %s", err_msg)
        return False


def send_telegram(cfg: TelegramConfig, title: str, message: str) -> bool:
    if not cfg.enabled:
        return False
    if not cfg.bot_token or not cfg.chat_id:
        log.warning("Telegram 已启用但缺少 bot_token 或 chat_id，跳过发送")
        return False

    api_base = (cfg.api_base or TELEGRAM_API_BASE).rstrip("/")
    url = f"{api_base}/bot{cfg.bot_token}/sendMessage"
    payload = {
        "chat_id": str(cfg.chat_id),
        "text": f"{title}\n\n{message}",
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "gfw-watchdog/2.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_body = resp.read().decode("utf-8", errors="replace")
            resp_json = json.loads(resp_body)
            if resp_json.get("ok") is True:
                log.info("Telegram 告警推送成功")
                return True
            log.error("Telegram 返回非成功状态: %s", resp_body[:300])
            return False
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace").strip()
        log.error("Telegram 推送失败 HTTP %d: %s", exc.code, err_body[:300])
        return False
    except Exception as exc:
        err_msg = str(exc).replace(cfg.bot_token, "***")
        log.error("Telegram 推送异常: %s", err_msg)
        return False


def notify_blocked(
    cfg: AppConfig,
    target: str,
    probe: ProbeResult,
    consecutive_fails: int,
    effective_threshold: int,
    action_desc: str,
) -> None:
    if not cfg.pushover.enabled and not cfg.telegram.enabled:
        return

    target_desc = f"{target}:{cfg.port}" if cfg.protocol == "TCP" else target
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    title = f"GFW IP 阻断告警: {target}"

    lines = [
        f"检测目标: {target_desc} ({cfg.protocol})",
        f"判定结果: {probe.status} (CN {probe.cn_ok}/{probe.cn_total}, 海外 {probe.overseas_ok}/{probe.overseas_total})",
        f"连续阻断: {consecutive_fails}/{effective_threshold} 次",
        f"换IP处理: {action_desc}",
        f"检测时间: {now_str}",
    ]
    if probe.node_lines:
        lines.append("节点详情:")
        lines.extend(f"- {item}" for item in probe.node_lines)

    message = "\n".join(lines)

    if cfg.pushover.enabled:
        send_pushover(cfg.pushover, title, message)
    if cfg.telegram.enabled:
        send_telegram(cfg.telegram, title, message)


def trigger_change_ip(change_cfg: ChangeIpConfig, dry_run: bool = False) -> None:
    if not change_cfg.url:
        log.warning("未配置 change_ip.url，仅记录告警不执行换 IP")
        return

    req_method = change_cfg.method.upper()
    if dry_run:
        log.info("[DRY-RUN] 将触发换 IP 请求: %s %s", req_method, change_cfg.url)
        return

    req_headers = {"User-Agent": "gfw-watchdog/2.0", **change_cfg.headers}
    data = change_cfg.body.encode("utf-8") if change_cfg.body else None
    req = urllib.request.Request(change_cfg.url, data=data, headers=req_headers, method=req_method)

    log.warning("正在调用服务商接口更换 IP: %s %s", req_method, change_cfg.url)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp_body = resp.read().decode("utf-8", errors="replace").strip()
            log.info("换 IP 接口返回 HTTP %d: %s", resp.status, resp_body[:300])
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace").strip()
        log.error("换 IP 接口返回错误 HTTP %d: %s", exc.code, err_body[:300])
    except Exception as exc:
        # 换 IP 过程中服务器网络可能瞬间断开，属于常见现象，仍记录并进入冷却
        log.warning("调用换 IP 接口时发生连接异常（若服务商已开始切换 IP 属正常现象）: %s", exc)


def build_config() -> AppConfig:
    parser = argparse.ArgumentParser(
        description="基于 Globalping API 持续检测 IP 是否被 GFW 阻断，并在阻断时推送告警及自动更换 IP"
    )
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        help=f"JSON 配置文件路径（默认: {DEFAULT_CONFIG_PATH}）",
    )
    parser.add_argument("--ip", "--target", dest="ip", default=None, help="检测的目标 IP/域名（留空则自动获取本机公网 IP）")
    parser.add_argument("-p", "--port", type=int, default=None, help="TCP 探测端口")
    parser.add_argument("--protocol", choices=["TCP", "ICMP"], default=None, help="探测协议 (TCP/ICMP)")
    parser.add_argument("--icmp", action="store_true", help="改用 ICMP Ping 探测（等价于 --protocol ICMP）")
    parser.add_argument("-6", "--ipv6", action=argparse.BooleanOptionalAction, default=None, help="自动获取本机 IP 时使用 IPv6")
    parser.add_argument("--cn-limit", type=int, default=None, help="中国大陆探针数量")
    parser.add_argument("--token", default=None, help="Globalping API Token")

    parser.add_argument("--interval", type=int, default=None, help="检测间隔（秒）")
    parser.add_argument("--fail-threshold", type=int, default=None, help="连续阻断多少次后触发告警与换 IP")
    parser.add_argument(
        "--trigger-on-partial",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="国内仅部分探针不可达时是否计入阻断次数",
    )

    parser.add_argument("--change-ip-url", default=None, help="服务商换 IP API 地址")
    parser.add_argument("-X", "--method", default=None, help="换 IP API HTTP 方法 (GET/POST)")
    parser.add_argument("-H", "--header", action="append", default=None, help="换 IP API 额外请求头，如 'Authorization: Bearer xxx'")
    parser.add_argument("-d", "--data", default=None, help="换 IP API 请求体")
    parser.add_argument("--cooldown", type=int, default=None, help="触发换 IP 后的冷却时间（秒）")

    parser.add_argument("--once", action="store_true", help="仅执行单次检测后退出（替代原 check_gfw.py）")
    parser.add_argument("--dry-run", action="store_true", help="演练模式：达到阈值时不实际调用换 IP 接口")
    parser.add_argument("--test-notify", action="store_true", help="发送一条测试推送消息（验证 Pushover/Telegram 配置）后退出")

    args = parser.parse_args()

    # 1. 解析配置文件（优先级：命令行 > 环境变量 > config.json > 内置默认）
    env_cfg_path = os.environ.get("GFW_WATCHDOG_CONFIG", "").strip()
    explicit_cfg = args.config is not None or bool(env_cfg_path)
    config_path = Path(args.config or env_cfg_path or DEFAULT_CONFIG_PATH).expanduser().resolve()
    raw = load_json_config(config_path, explicit=explicit_cfg)

    raw_change = raw.get("change_ip") if isinstance(raw.get("change_ip"), dict) else {}
    raw_pushover = raw.get("pushover") if isinstance(raw.get("pushover"), dict) else {}
    raw_telegram = raw.get("telegram") if isinstance(raw.get("telegram"), dict) else {}

    # 2. 基础探测配置
    cfg_ip = raw.get("ip") if "ip" in raw else raw.get("target", "")
    env_ip = os.environ.get("IP") if "IP" in os.environ else os.environ.get("TARGET")
    ip_val = args.ip if args.ip is not None else (env_ip if env_ip is not None else str(cfg_ip or ""))

    port_val = (
        args.port
        if args.port is not None
        else to_int(os.environ.get("PORT"), to_int(raw.get("port"), 443))
    )

    if args.icmp:
        protocol_val = "ICMP"
    elif args.protocol:
        protocol_val = args.protocol.upper()
    else:
        protocol_val = str(os.environ.get("PROTOCOL") or raw.get("protocol") or "TCP").strip().upper()
        if protocol_val not in {"TCP", "ICMP"}:
            raise ValueError(f"不支持的探测协议: {protocol_val}（仅支持 TCP 或 ICMP）")

    ipv6_val = (
        args.ipv6
        if args.ipv6 is not None
        else (
            to_bool(os.environ["USE_IPV6"])
            if "USE_IPV6" in os.environ and os.environ["USE_IPV6"] != ""
            else to_bool(raw.get("use_ipv6"), False)
        )
    )

    cn_limit_val = (
        args.cn_limit
        if args.cn_limit is not None
        else to_int(os.environ.get("CN_LIMIT"), to_int(raw.get("cn_limit"), 3))
    )

    token_val = (
        args.token
        if args.token is not None
        else str(os.environ.get("GLOBALPING_TOKEN") or raw.get("globalping_token") or "").strip()
    )

    interval_val = (
        args.interval
        if args.interval is not None
        else to_int(os.environ.get("INTERVAL_SECONDS"), to_int(raw.get("interval_seconds"), 300))
    )

    fail_threshold_val = (
        args.fail_threshold
        if args.fail_threshold is not None
        else to_int(os.environ.get("FAIL_THRESHOLD"), to_int(raw.get("fail_threshold"), 2))
    )

    trigger_partial_val = (
        args.trigger_on_partial
        if args.trigger_on_partial is not None
        else (
            to_bool(os.environ["TRIGGER_ON_PARTIAL"])
            if "TRIGGER_ON_PARTIAL" in os.environ and os.environ["TRIGGER_ON_PARTIAL"] != ""
            else to_bool(raw.get("trigger_on_partial"), False)
        )
    )

    # 3. 更换 IP 接口配置
    raw_headers = raw_change.get("headers") if isinstance(raw_change.get("headers"), dict) else {}
    headers_val = parse_header_list(raw_headers, args.header)

    raw_body = raw_change.get("body", "")
    if isinstance(raw_body, (dict, list)):
        default_body = json.dumps(raw_body, ensure_ascii=False)
        if not any(k.lower() == "content-type" for k in headers_val):
            headers_val["Content-Type"] = "application/json"
    else:
        default_body = str(raw_body or "")

    change_ip_cfg = ChangeIpConfig(
        url=(
            args.change_ip_url
            if args.change_ip_url is not None
            else str(os.environ.get("CHANGE_IP_URL") or raw_change.get("url") or "").strip()
        ),
        method=str(args.method or os.environ.get("CHANGE_IP_METHOD") or raw_change.get("method") or "GET").strip().upper(),
        headers=headers_val,
        body=(
            args.data
            if args.data is not None
            else (os.environ["CHANGE_IP_BODY"] if "CHANGE_IP_BODY" in os.environ else default_body)
        ),
        cooldown_seconds=(
            args.cooldown
            if args.cooldown is not None
            else to_int(os.environ.get("CHANGE_IP_COOLDOWN"), to_int(raw_change.get("cooldown_seconds"), 1800))
        ),
    )

    # 4. Pushover 推送配置
    p_token = str(os.environ.get("PUSHOVER_API_TOKEN") or raw_pushover.get("api_token") or "").strip()
    p_user = str(os.environ.get("PUSHOVER_USER_KEY") or raw_pushover.get("user_key") or "").strip()
    p_enabled_default = bool(p_token and p_user) if "enabled" not in raw_pushover else to_bool(raw_pushover.get("enabled"))
    p_enabled = (
        to_bool(os.environ["PUSHOVER_ENABLED"])
        if "PUSHOVER_ENABLED" in os.environ and os.environ["PUSHOVER_ENABLED"] != ""
        else p_enabled_default
    )
    pushover_cfg = PushoverConfig(
        enabled=p_enabled,
        api_token=p_token,
        user_key=p_user,
        device=str(raw_pushover.get("device") or "").strip(),
        priority=to_int(raw_pushover.get("priority"), 0),
        sound=str(raw_pushover.get("sound") or "").strip(),
        api_url=str(raw_pushover.get("api_url") or PUSHOVER_API_URL).strip(),
    )

    # 5. Telegram 推送配置
    t_token = str(os.environ.get("TELEGRAM_BOT_TOKEN") or raw_telegram.get("bot_token") or "").strip()
    t_chat = str(os.environ.get("TELEGRAM_CHAT_ID") or raw_telegram.get("chat_id") or "").strip()
    t_enabled_default = bool(t_token and t_chat) if "enabled" not in raw_telegram else to_bool(raw_telegram.get("enabled"))
    t_enabled = (
        to_bool(os.environ["TELEGRAM_ENABLED"])
        if "TELEGRAM_ENABLED" in os.environ and os.environ["TELEGRAM_ENABLED"] != ""
        else t_enabled_default
    )
    telegram_cfg = TelegramConfig(
        enabled=t_enabled,
        bot_token=t_token,
        chat_id=t_chat,
        api_base=str(os.environ.get("TELEGRAM_API_BASE") or raw_telegram.get("api_base") or TELEGRAM_API_BASE).strip(),
    )

    return AppConfig(
        config_path=config_path,
        ip=ip_val.strip(),
        port=port_val,
        protocol=protocol_val,
        use_ipv6=ipv6_val,
        cn_limit=cn_limit_val,
        globalping_token=token_val,
        interval_seconds=interval_val,
        fail_threshold=max(1, fail_threshold_val),
        trigger_on_partial=trigger_partial_val,
        change_ip=change_ip_cfg,
        pushover=pushover_cfg,
        telegram=telegram_cfg,
        once=args.once,
        dry_run=args.dry_run,
        test_notify=args.test_notify,
    )


def run_test_notify(cfg: AppConfig) -> int:
    if not cfg.pushover.enabled and not cfg.telegram.enabled:
        log.error("未启用任何推送渠道（请在 %s 中开启 pushover 或 telegram）", cfg.config_path)
        return 1

    title = "GFW Watchdog 测试通知"
    msg = f"推送配置测试成功。\n配置文件: {cfg.config_path}\n时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    ok = True
    if cfg.pushover.enabled:
        ok = send_pushover(cfg.pushover, title, msg) and ok
    if cfg.telegram.enabled:
        ok = send_telegram(cfg.telegram, title, msg) and ok
    return 0 if ok else 1


def once_exit_code(status: str) -> int:
    if status == "OK":
        return 0
    if status == "BLOCKED":
        return 2
    if status == "PARTIAL":
        return 3
    return 1


def main() -> int:
    try:
        cfg = build_config()
    except Exception as exc:
        log.error("加载配置失败: %s", exc)
        return 1

    if cfg.test_notify:
        return run_test_notify(cfg)

    if not cfg.pushover.enabled and (cfg.pushover.api_token or cfg.pushover.user_key):
        log.warning("检测到已填写 Pushover 凭据但 pushover.enabled=false，当前不会发送 Pushover 推送")
    if not cfg.telegram.enabled and (cfg.telegram.bot_token or cfg.telegram.chat_id):
        log.warning("检测到已填写 Telegram 凭据但 telegram.enabled=false，当前不会发送 Telegram 推送")

    def handle_sigterm(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"SIGTERM ({signum})")

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle_sigterm)

    effective_threshold = 1 if cfg.once else cfg.fail_threshold
    proto_desc = f"{cfg.protocol}:{cfg.port}" if cfg.protocol == "TCP" else cfg.protocol

    log.info(
        "监控启动 | 配置=%s | 目标=%s | 协议=%s | 间隔=%ds | 阈值=%d | 冷却=%ds | 换IP=%s | Pushover=%s | Telegram=%s",
        cfg.config_path.name,
        cfg.ip or ("自动获取本机IPv6" if cfg.use_ipv6 else "自动获取本机IPv4"),
        proto_desc,
        cfg.interval_seconds,
        effective_threshold,
        cfg.change_ip.cooldown_seconds,
        "已配置" if cfg.change_ip.url else "未配置",
        "已启用" if cfg.pushover.is_ready() else "未启用",
        "已启用" if cfg.telegram.is_ready() else "未启用",
    )

    consecutive_fails = 0
    last_target_ip = ""
    last_change_ts = 0.0
    last_notified_target = ""
    last_notified_ts = 0.0
    last_status = "ERROR"

    try:
        while True:
            try:
                current_target = cfg.ip or get_public_ip(ipv6=cfg.use_ipv6)
                if not cfg.ip and cfg.once:
                    log.info("已自动获取本机公网 IP: %s", current_target)

                if last_target_ip and current_target != last_target_ip:
                    log.info("检测到监控目标 IP 已变化: %s -> %s，重置失败计数", last_target_ip, current_target)
                    consecutive_fails = 0
                last_target_ip = current_target

                probe = run_probe(
                    target=current_target,
                    port=cfg.port,
                    protocol=cfg.protocol,
                    cn_limit=cfg.cn_limit,
                    token=cfg.globalping_token,
                )
                last_status = probe.status

                is_fail = probe.status == "BLOCKED" or (probe.status == "PARTIAL" and cfg.trigger_on_partial)
                if is_fail:
                    consecutive_fails += 1
                    log.warning("连续阻断计数: %d / %d", consecutive_fails, effective_threshold)
                    if consecutive_fails >= effective_threshold:
                        now = time.monotonic()
                        cooldown = max(0, cfg.change_ip.cooldown_seconds)

                        if not cfg.change_ip.url:
                            should_change = False
                            action_desc = "未配置换 IP 接口（仅发送告警）"
                        elif last_change_ts > 0 and (now - last_change_ts) < cooldown:
                            remain = int(cooldown - (now - last_change_ts))
                            should_change = False
                            action_desc = f"处于换 IP 冷却期（剩余 {remain} 秒），本次跳过调用"
                            log.warning("仍处于换 IP 冷却期，剩余 %d 秒，本次跳过触发", remain)
                        elif cfg.dry_run:
                            should_change = True
                            action_desc = "[DRY-RUN] 演练模式，未实际调用换 IP 接口"
                        else:
                            should_change = True
                            action_desc = "即将调用换 IP 接口自动更换 IP"

                        already_notified = (
                            last_notified_target == current_target
                            and last_notified_ts > 0
                            and (now - last_notified_ts) < cooldown
                        )
                        if not already_notified:
                            # 先发送推送告警，避免换 IP 导致本机网卡断连而丢失通知
                            notify_blocked(
                                cfg=cfg,
                                target=current_target,
                                probe=probe,
                                consecutive_fails=consecutive_fails,
                                effective_threshold=effective_threshold,
                                action_desc=action_desc,
                            )
                            last_notified_target = current_target
                            last_notified_ts = now
                        else:
                            log.info("目标 %s 在冷却期内已推送过告警，跳过重复发送", current_target)

                        if should_change:
                            trigger_change_ip(cfg.change_ip, dry_run=cfg.dry_run)
                            if not cfg.dry_run:
                                last_change_ts = time.monotonic()

                        if not already_notified or should_change:
                            consecutive_fails = 0
                elif probe.status in {"OK", "PARTIAL"}:
                    # 正常（或未开启部分失败触发）时不发送任何推送
                    if consecutive_fails > 0:
                        log.info("连通恢复，清零失败计数")
                    consecutive_fails = 0
                    if probe.status == "OK" and last_notified_target == current_target:
                        last_notified_target = ""

            except Exception as exc:
                last_status = "ERROR"
                log.error("本轮检测异常: %s", exc)

            if cfg.once:
                return once_exit_code(last_status)

            log.info("等待 %d 秒后进行下一轮检测...", cfg.interval_seconds)
            time.sleep(cfg.interval_seconds)
    except KeyboardInterrupt:
        log.info("收到中断信号，监控进程已立即退出")
        return 0


if __name__ == "__main__":
    sys.exit(main())
