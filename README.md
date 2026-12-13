# GFW IP Watchdog

基于 Globalping API 的境外服务器连通性检测、告警推送与自动换 IP 工具（仅依赖 Python 3.9+ 标准库，使用 `uv` 管理项目环境）。

## 包含文件

- `gfw_ip_watchdog.py`：主程序（支持常驻周期监控与 `--once` 单次检测；确认 IP 被墙时支持发送 Pushover / Telegram 告警并调用服务商 API 换 IP，连通正常时不发送消息）
- `config.json.example`：配置文件模板（部署时复制为 `config.json` 使用，`config.json` 已被 `.gitignore` 忽略，避免 `git pull` 更新时覆盖本地配置与密钥）
- `gfw-ip-watchdog.service`：systemd 常驻服务单元文件
- `pyproject.toml` / `uv.lock`：`uv` 项目环境配置文件

## 配置说明

首次使用时将模板复制为 `config.json`：

```bash
cp config.json.example config.json
```

`config.json` 结构如下：

```json
{
  "ip": "",
  "port": 443,
  "protocol": "TCP",
  "use_ipv6": false,
  "cn_limit": 3,
  "globalping_token": "",
  "interval_seconds": 300,
  "fail_threshold": 2,
  "trigger_on_partial": false,
  "change_ip": {
    "url": "",
    "method": "GET",
    "headers": {},
    "body": "",
    "cooldown_seconds": 1800
  },
  "pushover": {
    "enabled": false,
    "api_token": "",
    "user_key": "",
    "device": "",
    "priority": 0,
    "sound": ""
  },
  "telegram": {
    "enabled": false,
    "bot_token": "",
    "chat_id": "",
    "api_base": "https://api.telegram.org"
  }
}
```

关键字段说明：

- `ip`：要检测的目标 IP（或域名）。默认留空 `""` 时自动获取本机公网 IP；如果填写了具体 IP（如 `"1.2.3.4"`），则固定检测配置的 IP。
- `port` / `protocol`：探测端口（默认 `443`）与协议（`"TCP"` 或 `"ICMP"`）。
- `fail_threshold`：连续多少次判定被阻断后确认被墙（默认 `2` 次，防止单次网络抖动误报）。
- `change_ip.url`：服务商更换 IP 的 API 地址（留空则仅发送告警，不执行换 IP）。
- `pushover` / `telegram`：将对应 `enabled` 设为 `true` 并填入凭据后启用；仅在确认 IP 被墙时推送告警，正常时不发送。

## 本地开发与测试（`uv`）

```powershell
# 复制本地配置
Copy-Item config.json.example config.json

# 单次连通性检测（演练模式，不实际触发换 IP）
uv run gfw_ip_watchdog.py --once --dry-run

# 指定临时目标和端口单次检测
uv run gfw_ip_watchdog.py --ip 1.2.3.4 -p 443 --once --dry-run

# 测试 Pushover / Telegram 推送配置是否可用
uv run gfw_ip_watchdog.py --test-notify
```

## 服务器部署与升级（Git + systemd）

1. 克隆仓库到 `/opt/gfw-watchdog` 并创建本地配置文件（服务器仅需自带 Python 3.9+，无需强制安装 `uv`）：

```bash
git clone https://github.com/MiniProjectDIY/gfw-watchdog.git /opt/gfw-watchdog
cd /opt/gfw-watchdog
cp config.json.example config.json
chmod 700 /opt/gfw-watchdog/gfw_ip_watchdog.py
chmod 600 /opt/gfw-watchdog/config.json
```

2. 编辑 `/opt/gfw-watchdog/config.json` 填写端口、换 IP API 及 Pushover / Telegram 推送参数。

3. 先演练运行一次（仅探测，不实际触发换 IP）：

```bash
/opt/gfw-watchdog/gfw_ip_watchdog.py -c /opt/gfw-watchdog/config.json --once --dry-run
```

4. 安装并启动 systemd 服务：

```bash
cp /opt/gfw-watchdog/gfw-ip-watchdog.service /etc/systemd/system/gfw-ip-watchdog.service
chmod 644 /etc/systemd/system/gfw-ip-watchdog.service
systemctl daemon-reload
systemctl enable --now gfw-ip-watchdog
```

5. 后续通过 Git 更新升级（不会覆盖已有的 `config.json`）：

```bash
cd /opt/gfw-watchdog
git pull
systemctl restart gfw-ip-watchdog
```

6. 查看状态与实时日志：

```bash
systemctl status gfw-ip-watchdog
journalctl -u gfw-ip-watchdog -f
```
