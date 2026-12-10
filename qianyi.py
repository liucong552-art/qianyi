#!/usr/bin/env python3
"""Two-VPS jieshu handover. The release runs from a private directory in /run."""

import argparse
import base64
import contextlib
import copy
from dataclasses import asdict, dataclass
import datetime as dt
import fcntl
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
import platform
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
from types import ModuleType
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import UUID


FORMAT = 1
BUNDLE_FORMAT = 2
MAX_PACKET = 32 * 1024 * 1024
MAX_STATE_FILE = 1024 * 1024
SSH_FRAME = re.compile(rb"QYSSH1 ([1-9][0-9]{0,8}) ([0-9a-f]{64})\n")
MAX_SSH_PREAMBLE = 8192
SOURCE_URL = "https://raw.githubusercontent.com/liucong552-art/qianyi/main/qianyi.py"
STATE = "/var/lib/vless-reality"
LOCK_DIR = "/run/vless-reality"
XRAY_DIR = "/usr/local/etc/xray"
XRAY = "/usr/local/bin/xray"
SYSTEMD = "/etc/systemd/system"
LIB = "/usr/local/lib/vless-reality"
SBIN = "/usr/local/sbin"
MAIN_FILES = {
    "meta": f"{STATE}/main/main.env",
    "config": f"{XRAY_DIR}/config.json",
    "url": "/root/vless_reality_vision_url.txt",
}
MAIN_SUB = "/root/v2ray_subscription_base64.txt"
MAIN_DEFAULTS = "/etc/default/vless-reality"
JOURNAL = f"{STATE}/.qianyi-recovery.json"
TRAFFIC_PROGRAM = "/usr/local/sbin/vless_traffic"
TRAFFIC_SHA256 = "8aba583afe39c5c8ad21efa6c4b2616ef4f47080d5810484a194b3ea5979af49"
TRAFFIC_CLOCK_SAFE_SHA256 = "399ac911ef5aa5fbec1dab1737ef3f9cd795c5c10be3513276046ec6bfd09f3f"
TRAFFIC_PROGRAM_HASHES = (TRAFFIC_SHA256, TRAFFIC_CLOCK_SAFE_SHA256)
TRAFFIC_TABLE = "vr_daily_traffic"
TRAFFIC_UNITS = {
    "vless-traffic.service": """[Unit]
Description=Collect daily VLESS traffic
After=local-fs.target nftables.service vless-managed-restore.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vless_traffic --collect
TimeoutStartSec=120
UMask=0077
""",
    "vless-traffic.timer": """[Unit]
Description=Collect and prune daily VLESS traffic every minute

[Timer]
OnBootSec=30s
OnCalendar=*-*-* *:*:00
AccuracySec=1s
Persistent=true

[Install]
WantedBy=timers.target
""",
    "vless-traffic-shutdown.service": """[Unit]
Description=Save daily VLESS traffic before shutdown
After=local-fs.target nftables.service vless-managed-restore.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
ExecStop=/usr/local/sbin/vless_traffic --collect
TimeoutStopSec=120
UMask=0077

[Install]
WantedBy=multi-user.target
""",
}
TRAFFIC_ENABLED = ("vless-traffic-shutdown.service", "vless-traffic.timer")
CIDR_TABLE = "jsh_cidrban"
CIDR_STATE = "/etc/jsh-cidrban.nft"
CIDR_UNIT = "jsh-cidrban.service"
LEGACY_BAN_STATE = "/etc/jsh-ipban.nft"
MAX_BANS = 4096
CIDR_EMPTY = """table inet jsh_cidrban {
	chain pre {
		type filter hook prerouting priority -150; policy accept;
	}
}
"""
CIDR_UNIT_TEXT = """[Unit]
Description=Jieshu CIDR port blacklist
After=nftables.service
Before=network.target
[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/jsh-cidrban.nft
[Install]
WantedBy=multi-user.target
"""
PROFILE = (
    f"{LIB}/common.sh",
    f"{LIB}/quota-lib.sh",
    f"{LIB}/quota-query.py",
    f"{LIB}/iplimit-lib.sh",
    f"{SBIN}/vless_run_temp.sh",
    f"{SBIN}/vless_cleanup_one.sh",
    f"{SBIN}/vless_temp_sub.sh",
)
PORT_PROFILE = "/usr/local/lib/jieshu-portstate.py"
WG_MANAGER = f"{SBIN}/jieshu-wg"
NAT_PROFILE = f"{SBIN}/vless_nat_preflight.sh"
LEGACY = {
    "/root/jieshu_transfer.py": "f2b69aa4024671ea45f590028fe73b6b22c05ed8ec085046873b69a193a2df3f",
    "/root/jieshu_node_migrate_incremental.py": "e39bb58fa288a6571ca4bc7fd0584081834d0d9c8c7c67bfd779d8acdbfd46b9",
}
TAG = re.compile(r"vless-temp-[A-Za-z0-9._-]{1,96}")
IFACE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
KEY = re.compile(r"[A-Z][A-Z0-9_]*")
HEX = re.compile(r"[0-9a-f]{64}")
FENCE = re.compile(r"qianyi_[0-9a-f]{16}")
CIDR_RULE = re.compile(
    r'ip saddr (\S+) meta l4proto \{\s*([^}]+?)\s*\} th dport (\d+) '
    r'counter(?: packets \d+ bytes \d+)? drop comment "jshcidr:(\d+):([^" ]+)'
    r'(?: jieshu-node:([0-9a-f]{32}))?"'
)
OWNER = re.compile(r"[0-9a-f]{32}")
WHITE_DIR = Path("/etc/jsh-whitelist")
WHITE_TEMPLATE = "jsh-whitelist@.service"
WHITE_SERVICE = """[Unit]
Description=Jieshu IP whitelist %i
DefaultDependencies=no
After=local-fs.target nftables.service
Before=sysinit.target network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/usr/sbin/nft delete table inet s5wl_%i
ExecStart=/usr/sbin/nft -f /etc/jsh-whitelist/%i.nft
[Install]
WantedBy=sysinit.target
"""
WHITE_RULE = re.compile(
    r'(?:meta nfproto (ipv4|ipv6|2|10) )?iifname != "lo" (tcp|udp) dport (\d+) '
    r'(?:(ip|ip6) saddr != (\{[^{}]*\}|\S+) )?drop(?: comment "jieshu-node:([0-9a-f]{32})")?'
)


class MigrationError(Exception):
    pass


def require(ok, message):
    if not ok:
        raise MigrationError(message)


def exists(path):
    return os.path.lexists(path)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique_keys(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "JSON 含重复字段")
        value[key] = item
    return value


def decode_json(data):
    return json.loads(data, object_pairs_hook=unique_keys)


def encode_json(value):
    return (json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def secure_read(path, max_bytes=MAX_STATE_FILE):
    path = Path(path)
    require(path.resolve() == path, f"拒绝符号链接路径 {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                f"文件必须由 root 拥有且不可由其他用户写入 {path}")
        require(info.st_size <= max_bytes, f"文件过大 {path}")
        data = stream.read(max_bytes + 1)
        require(len(data) <= max_bytes, f"文件过大 {path}")
        return data


def env_decode(data):
    result = {}
    for line in data.decode("utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, val = line.partition("=")
        require(sep and KEY.fullmatch(key) and key not in result, "节点元数据格式无效或字段重复")
        result[key] = val
    return result


def env_encode(value):
    return "".join(f"{key}={val}\n" for key, val in value.items()).encode()


def validate_env(value):
    require(isinstance(value, dict) and all(
        KEY.fullmatch(key) and isinstance(val, str) and not any(ord(c) < 32 for c in val)
        for key, val in value.items()
    ), "节点元数据含无效字段")


def number(raw, label, low=0, high=9_000_000_000_000_000_000):
    require(isinstance(raw, str) and bool(re.fullmatch(r"0|[1-9][0-9]{0,18}", raw)), f"{label} 格式无效")
    value = int(raw)
    require(low <= value <= high, f"{label} 超出范围")
    return value


def mark_value(raw):
    if isinstance(raw, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,8}", raw):
        return int(raw, 16)
    return number(raw, "MARK", 1, 2**32 - 1)


def fsync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pending_file(path):
    return path.with_name(f".{path.name}.qianyi-new")


def write_file(path, data, mode=0o600):
    path = Path(path)
    require(path.resolve() == path and path.parent.is_dir(), f"写入目录缺失或为符号链接 {path.parent}")
    temporary = pending_file(path)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def remove_file(path):
    path = Path(path)
    if exists(path):
        path.unlink()
        fsync_directory(path.parent)


@dataclass
class Node:
    tag: str
    port: int
    meta: dict
    config: dict
    url: str
    quota: dict | None = None
    iplimit: dict | None = None

    @property
    def main(self):
        return self.tag == "main"

    @property
    def unit(self):
        return "xray.service" if self.main else f"{self.tag}.service"

    @property
    def expiry(self):
        return 0 if self.main else number(self.meta.get("EXPIRE_EPOCH"), "EXPIRE_EPOCH", 1)

    @property
    def family(self):
        return self.meta.get("IP_VERSION", "4")

    @property
    def nat(self):
        return self.meta.get("LANDING") == "nat"

    def paths(self):
        if self.main:
            return MAIN_FILES
        return {
            "meta": f"{STATE}/temp/{self.tag}.env",
            "config": f"{XRAY_DIR}/{self.tag}.json",
            "url": f"{STATE}/temp/{self.tag}.url",
            "unit": f"{SYSTEMD}/{self.unit}",
        }


def policy_paths(port):
    return {"quota": f"{STATE}/quota/{port}.env", "iplimit": f"{STATE}/iplimit/{port}.env"}


def main_defaults(raw, meta):
    values = {key: meta[key] for key in ("PUBLIC_DOMAIN", "REALITY_DEST", "REALITY_SNI", "PORT")}
    values.update(CAMOUFLAGE_DOMAIN=meta.get("CAMOUFLAGE_DOMAIN", ""),
                  NODE_NAME=meta.get("NODE_NAME", "VLESS-REALITY-IPv4"))
    lines = []
    written = set()
    for line in raw.decode("utf-8").splitlines():
        match = re.match(r"^([ \t]*(?:export[ \t]+)?)([A-Z][A-Z0-9_]*)=", line)
        if match and match[2] in values:
            prefix, key = match.groups()
            lines.append(f"{prefix}{key}={shlex.quote(values[key])}")
            written.add(key)
        else:
            lines.append(line)
    lines.extend(f"{key}={shlex.quote(val)}" for key, val in values.items() if key not in written)
    return ("\n".join(lines) + "\n").encode()


def validate_policies(node):
    if not node.main:
        quota = node.meta.get("PQ_LIMIT_BYTES", "")
        require(bool(quota) == (node.quota is not None), f"端口 {node.port} 配额元数据不完整")
        limit = number(node.meta.get("IP_LIMIT", "0"), "IP_LIMIT")
        require((limit > 0) == (node.iplimit is not None), f"端口 {node.port} IP 限制元数据不完整")
    for policy in (node.quota, node.iplimit):
        if policy is None:
            continue
        validate_env(policy)
        require(policy.get("PORT") == str(node.port), f"端口 {node.port} 策略归属不符")
        if node.main:
            valid_owner = (policy.get("OWNER_KIND"), policy.get("OWNER_TAG", "")) in {
                ("manual", ""), ("main", ""), ("main", "main"),
            }
        else:
            valid_owner = (policy.get("OWNER_KIND"), policy.get("OWNER_TAG")) == ("temp", node.tag)
        require(valid_owner, f"端口 {node.port} 策略归属不符")
    if node.quota is not None:
        total = number(node.quota.get("ORIGINAL_LIMIT_BYTES"), "ORIGINAL_LIMIT_BYTES", 1)
        saved = number(node.quota.get("SAVED_USED_BYTES"), "SAVED_USED_BYTES", 0, total)
        left = number(node.quota.get("LIMIT_BYTES"), "LIMIT_BYTES", 0, total)
        require(saved + left == total and node.quota.get("REBUILD_PENDING", "0") == "0",
                f"端口 {node.port} 配额处于异常或待恢复状态")
        if not node.main:
            require(total == number(quota, "PQ_LIMIT_BYTES"), f"端口 {node.port} 配额总额不符")
        for field in ("RESET_INTERVAL_SECONDS", "NEXT_RESET_EPOCH", "EXPIRE_EPOCH"):
            number(node.quota.get(field, "0"), field)
    if node.iplimit is not None:
        ip_count = number(node.iplimit.get("IP_LIMIT"), "IP_LIMIT", 1, 65535)
        sticky = number(node.iplimit.get("IP_STICKY_SECONDS"), "IP_STICKY_SECONDS", 1, 2**31 - 1)
        family = node.iplimit.get("IP_VERSION", "4")
        require(family == node.family and node.iplimit.get("SET_NAME", f"vr_il{family}_{node.port}") ==
                f"vr_il{family}_{node.port}", f"端口 {node.port} 的 IP 限制与节点不符")
        if not node.main:
            require(ip_count == limit and sticky == number(node.meta.get("IP_STICKY_SECONDS"), "IP_STICKY_SECONDS"),
                    f"端口 {node.port} IP 限制数量或黏性时间不符")


def validate_node(node):
    require(isinstance(node.tag, str) and (node.main or TAG.fullmatch(node.tag)), "非法节点标识")
    require(type(node.port) is int and 1 <= node.port <= 65535 and (node.port == 443) == node.main,
            "443 必须是受管理主节点，临时节点端口必须不同")
    validate_env(node.meta)
    require(node.meta.get("PORT") == str(node.port), f"端口 {node.port} 与元数据不符")
    require(node.family in ("4", "6") and (not node.main or node.family == "4"), "入站协议族无效")
    if not node.main:
        require(node.meta.get("TAG") == node.tag and node.expiry > 0
                and node.meta.get("LANDING", "") in ("", "nat"), f"端口 {node.port} 临时节点元数据不符")
    cfg = node.config
    require(isinstance(cfg, dict) and set(cfg) <= {"log", "inbounds", "outbounds", "routing"},
            f"端口 {node.port} 包含非标准 Xray 配置")
    try:
        inbound, = cfg["inbounds"]
        stream = inbound["streamSettings"]
        reality = stream["realitySettings"]
        client, = inbound["settings"]["clients"]
        user = str(UUID(node.meta["UUID"]))
        sni = node.meta["REALITY_SNI"]
        short = node.meta["SHORT_ID"]
        public = node.meta["PBK"]
        dest = node.meta["REALITY_DEST"]
        matches = (
            inbound["port"] == node.port and inbound["protocol"] == "vless"
            and inbound["listen"] == ("::" if node.family == "6" else "0.0.0.0")
            and str(UUID(client["id"])) == user and client.get("flow") == "xtls-rprx-vision"
            and stream.get("security") == "reality" and stream.get("network") == "tcp"
            and reality["serverNames"] == [sni] and reality.get("dest") == dest
            and isinstance(reality.get("privateKey"), str) and bool(reality["privateKey"])
            and short in reality["shortIds"]
        )
        require(matches and (not node.main or reality["privateKey"] == node.meta["PRIVATE_KEY"]),
                f"端口 {node.port} Xray 配置与节点身份不符")
        require(isinstance(node.url, str) and node.url.strip() == node.url and len(node.url) <= 8192
                and all(ord(c) >= 32 for c in node.url), f"端口 {node.port} 链接格式无效")
        url = urlsplit(node.url)
        query = parse_qs(url.query)
        published = (node.meta.get("SERVER_ADDR") or node.meta["PUBLIC_DOMAIN"]) if node.nat else node.meta["PUBLIC_DOMAIN"]
        require(url.scheme == "vless" and str(UUID(unquote(url.username))) == user
                and url.port == node.port and url.hostname == published.strip("[]").lower()
                and query.get("sid") == [short] and query.get("pbk") == [public]
                and query.get("sni") == [sni] and query.get("security") == ["reality"]
                and query.get("flow") == ["xtls-rprx-vision"], f"端口 {node.port} 原链接与节点身份不符")
        if node.nat:
            require(IFACE.fullmatch(node.meta.get("WG_IF", "")), f"端口 {node.port} WireGuard 接口名无效")
            outbound, = [item for item in cfg["outbounds"] if item.get("tag") == "nat"]
            require(inbound.get("tag") == node.tag and cfg["routing"]["rules"] == [
                {"type": "field", "inboundTag": [node.tag], "outboundTag": "nat"}
            ] and outbound.get("protocol") == "freedom"
                    and outbound["streamSettings"]["sockopt"]["mark"] == mark_value(node.meta.get("MARK")),
                    f"端口 {node.port} NAT 路由与节点元数据不符")
        else:
            require(not cfg.get("routing") and [item.get("tag") for item in cfg["outbounds"]] == ["direct", "block"],
                    f"端口 {node.port} 普通节点包含非标准出站")
    except (KeyError, ValueError, AttributeError, TypeError):
        raise MigrationError(f"端口 {node.port} 的配置或原链接格式异常") from None
    validate_policies(node)
    return node


def parse_node(item):
    require(isinstance(item, dict) and set(item) == {"tag", "port", "meta", "config", "url", "quota", "iplimit"},
            "迁移包节点结构不支持")
    return validate_node(Node(**item))


def unique_nodes(nodes):
    require(len({n.port for n in nodes}) == len(nodes) and len({n.tag for n in nodes}) == len(nodes),
            "发现重复节点端口或标识")


def daily_path():
    return Path(STATE) / "traffic/daily.json"


def daily_files():
    return {Path(TRAFFIC_PROGRAM), daily_path()} | {Path(SYSTEMD) / name for name in TRAFFIC_UNITS}


def daily_key(node):
    created = "" if node.main else node.meta.get("CREATE_EPOCH", "")
    identity = f"{node.tag}|{node.port}|{str(UUID(node.meta['UUID']))}|{created}"
    return sha(identity.encode())[:32]


def portable_daily(record):
    return {key: copy.deepcopy(record[key]) for key in ("tag", "port", "key", "days", "sampled_at")}


def validate_daily_records(records, nodes):
    by_tag = {node.tag: node for node in nodes}
    require(isinstance(records, dict) and set(records) <= set(by_tag), "每日流量包含未迁移的节点")
    for tag, record in records.items():
        node = by_tag[tag]
        require(isinstance(record, dict) and set(record) == {"tag", "port", "key", "days", "sampled_at"}
                and record["tag"] == tag and type(record["port"]) is int and record["port"] == node.port
                and record["key"] == daily_key(node), f"每日流量与端口 {node.port} 的节点身份不符")
        require(isinstance(record["days"], dict) and len(record["days"]) <= 30, "每日流量日期条数异常")
        for day, value in record["days"].items():
            require(isinstance(day, str) and dt.date.fromisoformat(day).isoformat() == day
                    and isinstance(value, dict) and set(value) == {"upload", "download"}
                    and all(type(count) is int and 0 <= count <= 9_000_000_000_000_000_000
                            for count in value.values()), f"端口 {node.port} 的每日流量数据异常")
        require(isinstance(record["sampled_at"], str)
                and dt.datetime.fromisoformat(record["sampled_at"]).tzinfo is not None,
                f"端口 {node.port} 的每日流量采样时间异常")


def validate_daily_payload(daily, nodes):
    require(isinstance(daily, dict) and set(daily) == {"program_sha256", "users"}
            and daily["program_sha256"] in TRAFFIC_PROGRAM_HASHES, "每日流量组件版本不支持")
    validate_daily_records(daily["users"], nodes)


def validate_daily_plan(plan, new, old):
    require(isinstance(plan, dict) and set(plan) == {"install", "directory_created", "program", "incoming", "before"}
            and type(plan["install"]) is bool and type(plan["directory_created"]) is bool,
            "每日流量恢复记录异常")
    validate_daily_records(plan["incoming"], new)
    validate_daily_records(plan["before"], old)
    require(isinstance(plan["program"], str) and len(plan["program"]) <= MAX_STATE_FILE * 2
            and sha(base64.b64decode(plan["program"], validate=True)) in TRAFFIC_PROGRAM_HASHES,
            "每日流量恢复程序校验失败")


def require_daily_clock(module, records, today):
    if not module.clock_rollback_safe:
        current = today.isoformat()
        require(not any(day > current for record in records.values() for day in record["days"]),
                "旧版每日流量组件会丢弃晚于本机日期的记录，请校准时钟或更新统计组件")


def daily_guard_units(plan):
    return {"vless-traffic.service", "vless-traffic-shutdown.service"} if plan and plan["install"] else set()


def rule_owner(node):
    if node.main:
        return ""
    created = node.meta.get("CREATE_EPOCH", "")
    number(created, "CREATE_EPOCH", 1)
    return sha("\0".join((node.tag, created, node.meta["UUID"])).encode())[:32]


def ban_entry(port, network, owner=""):
    require(isinstance(owner, str) and (not owner or OWNER.fullmatch(owner)), "黑名单实例归属无效")
    require(type(port) is int and 1 <= port <= 65535 and isinstance(network, str)
            and bool(re.fullmatch(r"[0-9.]+(?:/\d{1,2})?", network)), "黑名单条目格式无效")
    try:
        return port, str(ipaddress.IPv4Network(network, strict=True)), owner
    except ValueError:
        raise MigrationError("黑名单包含无效的 IPv4 地址或网段") from None


def ban_entries(rows, ports):
    require(isinstance(rows, list) and len(rows) <= MAX_BANS, "黑名单清单超过大小限制或格式无效")
    result = set()
    for row in rows:
        require(isinstance(row, list) and len(row) in (2, 3), "黑名单清单格式无效")
        entry = ban_entry(*row)
        require(entry[0] in ports, f"黑名单包含本轮未迁移的端口 {entry[0]}")
        require(entry not in result, "黑名单清单含重复条目")
        result.add(entry)
    return result


def cidr_entries(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    require(len(lines) >= 5 and lines[:2] == ["table inet jsh_cidrban {", "chain pre {"]
            and lines[-2:] == ["}", "}"]
            and re.fullmatch(r"type filter hook prerouting priority (?:mangle|-150); policy accept;", lines[2]),
            "jsh_cidrban 表不是标准 jieshu 格式")
    result = set()
    for line in lines[3:-2]:
        match = CIDR_RULE.fullmatch(line)
        require(match, "jsh_cidrban 有非标准规则，无法安全迁移")
        address, protocols, port, label_port, network, owner = match.groups()
        proto = {value.strip() for value in protocols.split(",")}
        entry = ban_entry(int(port), address, owner or "")
        require(proto in ({"tcp", "udp"}, {"6", "17"})
                and entry == ban_entry(int(label_port), network, owner or "") and entry not in result,
                "jsh_cidrban 的规则与标签不一致")
        result.add(entry)
    return result


def legacy_ban_entries(text):
    require(re.search(r"\bset\s+banned\s*\{", text)
            and re.search(r"\btype\s+ipv4_addr\s*\.\s*inet_service\b", text),
            "jsh_ipban 集合不是标准 jieshu 格式")
    elements = re.search(r"\belements\s*=\s*\{([^}]*)\}", text, re.S)
    if elements is None:
        require(not re.search(r"\belements\s*=", text), "jsh_ipban 元素格式无效")
        return set()
    result = set()
    for value in elements[1].split(","):
        if value.strip():
            match = re.fullmatch(r"\s*([0-9.]+)\s*\.\s*(\d+)\s*", value)
            require(match, "jsh_ipban 有非标准元素，无法安全迁移")
            result.add(ban_entry(int(match[2]), match[1]))
    return result


def ban_comment(port, network, owner):
    suffix = f" jieshu-node:{owner}" if owner else ""
    return f"jshcidr:{port}:{network}{suffix}"


def cidr_rule(port, network, owner=""):
    return (f'ip saddr {network} meta l4proto {{ tcp, udp }} th dport {port} counter drop '
            f'comment "{ban_comment(port, network, owner)}"')


def extend_cidr_state(previous, additions):
    text = CIDR_EMPTY if previous is None else previous.decode("utf-8")
    lines = text.splitlines(keepends=True)
    closing = [index for index, line in enumerate(lines) if line.strip() == "}"][-2]
    rules = [f"\t\t{cidr_rule(*entry)}\n" for entry in sorted(additions)]
    lines[closing:closing] = rules
    result = "".join(lines).encode()
    require(len(result) <= MAX_STATE_FILE, "目标黑名单配置超过大小限制")
    return result


def ban_plan_state(plan, ports):
    require(isinstance(plan, dict) and set(plan) == {"previous", "entries"}, "黑名单恢复记录格式无效")
    original = plan["previous"]
    require(original is None or isinstance(original, str) and len(original) <= 2 * MAX_STATE_FILE,
            "黑名单恢复文件超过大小限制或格式无效")
    previous = None if original is None else base64.b64decode(original, validate=True)
    before = set() if previous is None else cidr_entries(previous.decode("utf-8"))
    additions = ban_entries(plan["entries"], ports)
    require(additions and not before & additions, "黑名单恢复记录与旧配置冲突")
    return previous, before, additions


def white_spec(text, port, *, saved):
    table = f"s5wl_{port}"
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    chain = "type filter hook input priority -30; policy accept;"
    if saved:
        require(lines[:2] == [f"add table inet {table}", f"add chain inet {table} input {{ {chain} }}"],
                f"端口 {port} 白名单持久文件不是原生格式")
        prefix = f"add rule inet {table} input "
        require(all(line.startswith(prefix) for line in lines[2:]), f"端口 {port} 白名单含未知命令")
        rows = [line.removeprefix(prefix) for line in lines[2:]]
    else:
        require(lines[:2] == [f"table inet {table} {{", "chain input {"]
                and len(lines) >= 5 and lines[-2:] == ["}", "}"]
                and lines[2].replace("filter - 30;", "-30;") == chain,
                f"端口 {port} 白名单运行表不是原生格式")
        rows = lines[3:-2]
    rules = {}
    owners = set()
    for row in rows:
        match = WHITE_RULE.fullmatch(row)
        require(match, f"端口 {port} 白名单有未识别的规则")
        family, protocol, destination, field, value, owner = match.groups()
        # nft may omit the redundant nfproto match when it prints an address predicate.
        if family is None:
            family = {"ip": "ipv4", "ip6": "ipv6"}.get(field)
        else:
            family = {"2": "ipv4", "10": "ipv6"}.get(family, family)
        require(family is not None and int(destination) == port and (family, protocol) not in rules
                and field in ((None, "ip") if family == "ipv4" else (None, "ip6")),
                f"端口 {port} 白名单协议或地址族异常")
        address_type = ipaddress.IPv4Address if family == "ipv4" else ipaddress.IPv6Address
        addresses = [] if value is None else value.strip("{} ").split(",")
        require(all("%" not in address for address in addresses), f"端口 {port} 白名单含作用域地址")
        rules[family, protocol] = sorted({str(address_type(address.strip())) for address in addresses})
        owners.add(owner or "")
    protocols = sorted({protocol for _, protocol in rules})
    require(len(owners) == 1 and protocols
            and set(rules) == {(family, proto) for family in ("ipv4", "ipv6") for proto in protocols}
            and all(rules[family, proto] == rules[family, protocols[0]] for family, proto in rules),
            f"端口 {port} 白名单的归属或协议不明")
    ipv4, ipv6 = (rules[family, protocols[0]] for family in ("ipv4", "ipv6"))
    require(ipv4 or ipv6, f"端口 {port} 白名单地址为空")
    return dict(port=port, owner=owners.pop(), protocols=protocols, ipv4=ipv4, ipv6=ipv6)


def white_payload(rows, nodes):
    owners = {node.port: rule_owner(node) for node in nodes}
    require(isinstance(rows, list) and len(rows) <= len(owners), "白名单清单格式无效")
    result = {}
    for row in rows:
        require(isinstance(row, dict)
                and set(row) == {"port", "owner", "protocols", "ipv4", "ipv6", "active", "persistent"},
                "白名单条目格式无效")
        port, owner = row["port"], row["owner"]
        require(type(port) is int and port in owners and port not in result
                and (owner == "" or owner == owners[port])
                and type(row["active"]) is bool and type(row["persistent"]) is bool
                and (row["active"] or row["persistent"])
                and row["protocols"] in (["tcp"], ["udp"], ["tcp", "udp"]),
                "白名单的实例归属或状态无效")
        for field, address_type in (("ipv4", ipaddress.IPv4Address), ("ipv6", ipaddress.IPv6Address)):
            addresses = row[field]
            require(isinstance(addresses, list) and len(addresses) <= MAX_BANS
                    and all(isinstance(a, str) and "%" not in a and str(address_type(a)) == a for a in addresses)
                    and sorted(set(addresses)) == addresses, "白名单地址格式无效")
        require(row["ipv4"] or row["ipv6"], "白名单地址为空")
        result[port] = row
    return result


def white_text(rule):
    port = rule["port"]
    table = f"s5wl_{port}"
    note = f' comment "jieshu-node:{rule["owner"]}"' if rule["owner"] else ""
    lines = [f"add table inet {table}",
             f"add chain inet {table} input {{ type filter hook input priority -30; policy accept; }}"]
    for proto in rule["protocols"]:
        for family, source in (("ipv4", "ip"), ("ipv6", "ip6")):
            addresses = rule[family]
            exception = f"{source} saddr != {{ {', '.join(addresses)} }} " if addresses else ""
            lines.append(f'add rule inet {table} input meta nfproto {family} iifname != "lo" '
                         f'{proto} dport {port} {exception}drop{note}')
    return "\n".join(lines) + "\n"


def white_path(port):
    return WHITE_DIR / f"{port}.nft"


def white_link(port):
    return Path(SYSTEMD) / "sysinit.target.wants" / f"jsh-whitelist@{port}.service"


def decode_bundle(packet):
    bundle = decode_json(packet)
    fields = {"format", "profile", "xray", "nodes", "origin"}
    require(isinstance(bundle, dict) and set(bundle) - {"blacklist", "whitelist", "daily"} == fields
            and bundle["format"] == BUNDLE_FORMAT and isinstance(bundle["origin"], str) and HEX.fullmatch(bundle["origin"]),
            "迁移包版本不支持")
    require(isinstance(bundle["nodes"], list) and 1 <= len(bundle["nodes"]) <= 512
            and isinstance(bundle["profile"], dict), "迁移包结构无效")
    xray = bundle["xray"]
    require(isinstance(xray, dict) and set(xray) == {"version", "arch", "sha256"}
            and all(isinstance(value, str) for value in xray.values())
            and re.fullmatch(r"[0-9][A-Za-z0-9.+-]{0,40}", xray["version"])
            and re.fullmatch(r"[A-Za-z0-9_+-]{1,24}", xray["arch"])
            and HEX.fullmatch(xray["sha256"]), "迁移包 Xray 身份无效")
    nodes = [parse_node(item) for item in bundle["nodes"]]
    unique_nodes(nodes)
    require(any(n.main for n in nodes), "迁移包缺少 443 主节点")
    ports = {node.port for node in nodes}
    bans = ban_entries(bundle.get("blacklist", []), ports)
    owners = {node.port: rule_owner(node) for node in nodes}
    require(all(not owner or owner == owners[port] for port, _, owner in bans),
            "迁移包黑名单的实例归属不符")
    daily = bundle.get("daily")
    if daily is not None:
        validate_daily_payload(daily, nodes)
    whites = white_payload(bundle.get("whitelist", []), nodes)
    return bundle["origin"], bundle["profile"], xray, nodes, bans, whites, daily


def plan_nodes(incoming, current):
    """Port is the collision key. An incoming internal tag may be renamed."""
    replaced = {n.port: current[n.port] for n in incoming if n.port in current}
    occupied = {n.tag for port, n in current.items() if port not in replaced}
    all_tags = occupied | {n.tag for n in incoming}
    planned = []
    for node in incoming:
        if node.tag in occupied:
            node = copy.deepcopy(node)
            tag = f"vless-temp-qy-{node.port}-{sha(node.tag.encode())[:12]}"
            require(tag not in all_tags, f"端口 {node.port} 的目标内部节点标识已占用")
            all_tags.add(tag)
            node.tag = tag
            node.meta.update(TAG=tag, ID=tag.removeprefix("vless-temp-"))
            for policy in (node.quota, node.iplimit):
                if policy is not None:
                    policy["OWNER_TAG"] = tag
            if node.nat:
                node.config["inbounds"][0]["tag"] = tag
                node.config["routing"]["rules"][0]["inboundTag"] = [tag]
            print(f"端口 {node.port} 内部标识改为 {tag}，原链接保留。", flush=True)
        planned.append(node)
    return planned, replaced


def unit_text(node):
    paths = node.paths()
    iface = node.meta.get("WG_IF")
    dependency = f"Requisite=wg-quick@{iface}.service\n" if node.nat else ""
    ordering = f" wg-quick@{iface}.service" if node.nat else ""
    preflight = f"ExecStartPre={NAT_PROFILE} {node.tag}\n" if node.nat else ""
    nat = " NAT" if node.nat else ""
    return f"""[Unit]
Description=Temporary VLESS{nat} {node.tag} IPv{node.family}
{dependency}After=network-online.target vless-managed-restore.service{ordering}
Wants=network-online.target
ConditionPathExists={paths['config']}
ConditionPathExists={paths['meta']}

[Service]
Type=simple
User=root
Group=root
{preflight}ExecStart={SBIN}/vless_run_temp.sh {node.tag} {paths['config']}
ExecStopPost={SBIN}/vless_cleanup_one.sh {node.tag} --from-stop-post
Restart=on-failure
RestartSec=3s
SuccessExitStatus=0 124 143
TimeoutStopSec=60
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectClock=true
ProtectHostname=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictNamespaces=true
LockPersonality=true
SystemCallArchitectures=native
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def normalized_unit(text):
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def guard_file(unit):
    return Path(SYSTEMD) / f"{unit}.d" / "80-qianyi-transaction.conf"


def blacklist_files():
    return Path(CIDR_STATE), Path(SYSTEMD) / CIDR_UNIT


def permit_file(table):
    return Path(f"/run/{table}.permit")


def guard_data(table):
    return f"[Unit]\nConditionPathExists=|!{JOURNAL}\nConditionPathExists=|{permit_file(table)}\n".encode()


class Host:
    def __init__(self, work):
        self.work = work

    def run(self, *args, input_data=None, check=True, timeout=60, env=None):
        command = [str(arg) for arg in args]
        environment = {key: value for key, value in os.environ.items()
                       if key not in {"BASH_ENV", "ENV", "CDPATH"} and not key.startswith(("VR_", "BASH_FUNC_"))}
        environment.update(LC_ALL="C", PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        environment.update(env or {})
        try:
            result = subprocess.run(command, input=input_data, env=environment, text=True,
                                    capture_output=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            raise MigrationError(f"命令不可用或执行超时 {Path(command[0]).name}") from None
        require(not check or result.returncode == 0,
                f"命令失败 {Path(command[0]).name} {' '.join(command[1:3])}（退出码 {result.returncode}）")
        return result

    @contextlib.contextmanager
    def lock(self, *names):
        with contextlib.ExitStack() as stack:
            for name in names:
                path = Path(LOCK_DIR) / name
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                stack.callback(os.close, fd)
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                        f"无效的 jieshu 锁 {name}")
                deadline = time.monotonic() + 30
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        require(time.monotonic() < deadline, f"jieshu 锁繁忙 {name}")
                        time.sleep(0.1)
            yield

    def temp_lock(self):
        require(Path(LOCK_DIR).is_dir() and Path(LOCK_DIR).resolve() == Path(LOCK_DIR),
                "缺少 jieshu 运行目录，请先安装并启动 jieshu")
        return self.lock("temp.lock")

    def policy_lock(self):
        return self.lock("portquota.lock", "iplimit.lock")

    def access_lock(self):
        return self.lock("/run/lock/jieshu-ports.lock")

    def native(self, script, *args):
        preamble = f"""set -Eeuo pipefail
source {LIB}/quota-lib.sh
source {LIB}/iplimit-lib.sh
"""
        return self.run("/bin/bash", "-c", preamble + script, "qianyi", *args,
                        env={"VR_TEMP_LOCK_HELD": "1", "VR_PQ_LOCK_HELD": "1", "VR_IL_LOCK_HELD": "1"}).stdout.strip()

    def profile(self, nat):
        paths = (*PROFILE, PORT_PROFILE)
        if nat:
            paths += (NAT_PROFILE, WG_MANAGER, f"{SBIN}/wg_nat_guard.sh")
        return {path: sha(secure_read(path)) for path in paths}

    def xray_identity(self):
        require(Path(XRAY).resolve() == Path(XRAY) and os.access(XRAY, os.X_OK),
                "缺少标准位置的可执行 Xray")
        output = self.run(XRAY, "version").stdout.splitlines()
        match = re.match(r"^Xray ([0-9][A-Za-z0-9.+-]*)\s", output[0]) if output else None
        require(match, "无法读取 Xray 实际版本")
        with open(XRAY, "rb") as binary:
            # Python 3.10 has no hashlib.file_digest.
            digest = hashlib.sha256()
            for block in iter(lambda: binary.read(1024 * 1024), b""):
                digest.update(block)
        return {"version": match[1], "arch": platform.machine(), "sha256": digest.hexdigest()}

    def identity(self):
        raw = secure_read("/etc/machine-id").strip()
        require(re.fullmatch(rb"[a-f0-9]{32}", raw) and raw != b"0" * 32, "本机 machine-id 无效")
        return sha(raw)

    def inventory(self):
        nodes = {}
        for path in sorted((Path(STATE) / "temp").glob("vless-temp-*.env")):
            require(TAG.fullmatch(path.stem), f"无效的 jieshu 节点文件 {path.name}")
            meta = env_decode(secure_read(path))
            port = number(meta.get("PORT"), "PORT", 1, 65535)
            require(meta.get("TAG") == path.stem and port not in nodes and port != 443,
                    f"临时节点归属异常或端口重复 {path.name}")
            nodes[port] = Node(path.stem, port, meta, {}, "")
        main = env_decode(secure_read(MAIN_FILES["meta"]))
        require(main.get("PORT") == "443", "两台机器都须已有 jieshu 的 443 主节点")
        nodes[443] = Node("main", 443, main, {}, "")
        return nodes

    def read_node(self, entry):
        paths = entry.paths()
        config = decode_json(secure_read(paths["config"]))
        url = secure_read(paths["url"]).decode("utf-8").rstrip("\n")
        rules = {
            name: env_decode(secure_read(path)) if exists(path) else None
            for name, path in policy_paths(entry.port).items()
        }
        return validate_node(Node(entry.tag, entry.port, dict(entry.meta), config, url, **rules))

    def sys(self, *args, check=True, timeout=65):
        return self.run("systemctl", *args, check=check, timeout=timeout)

    def property(self, unit, name):
        return self.sys("show", "--property", name, "--value", unit).stdout.strip()

    def active(self, unit):
        return self.sys("is-active", "--quiet", unit, check=False).returncode == 0

    def enabled(self, unit):
        state = self.sys("is-enabled", unit, check=False).stdout.strip()
        require(state in {"enabled", "disabled"}, f"{unit} 启用状态异常 {state or '未知'}")
        return state == "enabled"

    def check_unit(self, node):
        path = f"{SYSTEMD}/{node.unit}"
        installed = secure_read(path).decode("utf-8")
        require(self.property(node.unit, "FragmentPath") == path and not self.property(node.unit, "DropInPaths"),
                f"{node.unit} 有自定义路径或 drop-in，拒绝自动替换")
        if node.main:
            require(self.property(node.unit, "User") == "root"
                    and f"argv[]={XRAY} run -config {MAIN_FILES['config']} ;" in
                    self.property(node.unit, "ExecStart"), "目标 443 服务并非标准 jieshu 主节点")
            for hook in ("ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost"):
                require(not self.property(node.unit, hook), f"443 服务存在自定义 {hook}")
        else:
            require(normalized_unit(installed) == normalized_unit(unit_text(node)),
                    f"{node.unit} 包含自定义内容或 jieshu 版本不支持")

    def listeners(self, ports):
        result = {}
        for line in self.run("ss", "-H", "-ltnp").stdout.splitlines():
            cols = line.split()
            if len(cols) < 5:
                continue
            local = cols[3].rpartition(":")[2]
            if not local.isdecimal() or int(local) not in ports:
                continue
            port = int(local)
            pids = {int(pid) for pid in re.findall(r"\bpid=(\d+)\b", line)}
            require(pids, f"端口 {port} 监听者归属未知")
            result.setdefault(port, set()).update(pids)
        return result

    def owns(self, unit, pids):
        group = self.property(unit, "ControlGroup")
        if not group:
            return False
        for pid in pids:
            try:
                groups = [line.split(":", 2)[-1] for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines()]
            except FileNotFoundError:
                return False
            if not any(path == group or path.startswith(group + "/") for path in groups):
                return False
        return True

    def inspect_owners(self, ports, nodes):
        listeners = self.listeners(ports)
        for port, pids in listeners.items():
            node = nodes.get(port)
            require(node is not None and self.owns(node.unit, pids),
                    f"端口 {port} 被其他服务占用，拒绝停止或覆盖")
            self.check_xray_processes(port, pids)
        return listeners

    def check_xray_processes(self, port, pids):
        for pid in pids:
            executable = Path(f"/proc/{pid}/exe")
            require(executable.exists() and executable.resolve() == Path(XRAY)
                    and executable.samefile(XRAY),
                    f"端口 {port} 运行的可执行文件与当前 Xray 不一致")

    def capture_quota(self, node):
        if node.quota is None:
            return
        status, total, used, left = self.native('vr_pq_snapshot_unlocked "$1"', node.port).split("|")
        require(status in {"active", "exhausted"} and total == node.quota["ORIGINAL_LIMIT_BYTES"],
                f"端口 {node.port} 实时配额读取失败或保护状态异常")
        node.quota.update(SAVED_USED_BYTES=used, LIMIT_BYTES=left, LAST_SAVE_EPOCH=str(int(time.time())))
        validate_policies(node)

    def policy_state(self, node):
        if node.quota is not None:
            status = self.native('vr_pq_snapshot_unlocked "$1"', node.port).split("|", 1)[0]
            require(status in {"active", "exhausted"}, f"端口 {node.port} 配额规则未就绪")
        if node.iplimit is not None:
            require(self.native('vr_il_state "$1"', node.port) == "active", f"端口 {node.port} IP 限制未就绪")
        elif not node.main:
            require(self.native('vr_il_family_guard_state "$1"', node.port) == "active",
                    f"端口 {node.port} 协议族隔离未就绪")

    def capture_ip_slots(self, node):
        if node.iplimit is None:
            return []
        name = f"vr_il{node.family}_{node.port}"
        data = decode_json(self.run("nft", "-j", "list", "set", "inet", "vr_iplimit", name).stdout)
        entry, = [item["set"] for item in data["nftables"] if "set" in item and item["set"]["name"] == name]
        now = int(time.time())
        slots = []
        for item in entry.get("elem", []):
            require(isinstance(item, dict) and "elem" in item,
                    f"端口 {node.port} 的 IP 黏性集合格式不支持")
            elem = item["elem"]
            address = ipaddress.ip_address(elem["val"])
            seconds = elem.get("expires")
            require(address.version == int(node.family) and type(seconds) is int and seconds >= 0,
                    f"端口 {node.port} 的 IP 黏性集合格式不支持")
            if seconds:
                slots.append([str(address), now + seconds])
        return slots

    def restore_ip_slots(self, node, slots):
        if not slots:
            return
        require(node.iplimit is not None, f"端口 {node.port} 恢复材料缺少 IP 限制")
        now = int(time.time())
        commands = []
        for value, until in slots:
            address = ipaddress.ip_address(value)
            require(address.version == int(node.family) and type(until) is int, "恢复 IP 黏性集合格式无效")
            remaining = min(until - now, int(node.iplimit["IP_STICKY_SECONDS"]))
            if remaining > 0:
                commands.append(f"add element inet vr_iplimit vr_il{node.family}_{node.port} "
                                f"{{ {address} timeout {remaining}s }}")
        if commands:
            self.nft("\n".join(commands))

    def tables(self):
        data = decode_json(self.run("nft", "-j", "list", "tables").stdout)
        return {item["table"]["name"] for item in data["nftables"]
                if "table" in item and item["table"].get("family") == "inet"}

    def check_optional_policies(self, ports, *, source=False):
        tables = self.tables()
        paused = {port for port in ports if f"pause_vless_{port}" in tables
                  or exists(f"/var/lib/jieshu/node-pauses/{port}")}
        require(not paused, f"待迁端口有暂停或封禁策略，请先处理 {sorted(paused)}")
        if source:
            return
        bandwidth = {port for port in ports if exists(f"/var/lib/portbw/ports/{port}.json")}
        if "pbw_policy" in tables:
            raw = self.run("nft", "-n", "list", "table", "inet", "pbw_policy").stdout
            bandwidth |= ports & {int(port) for port in re.findall(r'comment "pbw-(\d+)-', raw)}
        require(not bandwidth, f"无法确认目标旧版限速归属，须先单独处理 {sorted(bandwidth)}")
        state = "/var/lib/portbw-tbf/policies.json"
        policies = decode_json(secure_read(state))["ports"] if exists(state) else {}
        inspect = """import json,runpy,sys
ports = runpy.run_path(sys.argv[1])["inspect_ports"]()
print(json.dumps({port: sorted(ports.get(port, ())) for port in map(int, sys.argv[2:])}))"""
        reasons = decode_json(self.run("python3", "-I", "-c", inspect, PORT_PROFILE, *sorted(ports)).stdout)
        for port in ports:
            rule = policies.get(str(port), {})
            require(isinstance(rule, dict) and not rule.get("owner"),
                    f"目标端口 {port} 有实例归属的限速策略，须先处理")
            managed = {"VLESS 节点", "系统监听", "quota", "iplimit", "vr_pq", "vr_iplimit",
                       "白名单持久化配置", "白名单开机恢复", f"s5wl_{port}",
                       "jsh_cidrban", "jsh-cidrban.nft"}
            if str(port) in policies:
                managed.update(("TBF 策略", "TBF 内核 IFB", "TBF 内核过滤规则"))
            unknown = set(reasons[str(port)]) - managed
            require(not unknown, f"目标端口 {port} 有其他资源或归属未知：{', '.join(sorted(unknown))}")

    def active_cidrs(self):
        if CIDR_TABLE not in self.tables():
            return None
        raw = self.run("nft", "-n", "list", "table", "inet", CIDR_TABLE).stdout
        return cidr_entries(raw)

    def read_blacklist(self, ports):
        state_path, unit_path = blacklist_files()
        active = self.active_cidrs()
        previous = secure_read(state_path) if exists(state_path) else None
        legacy = set()
        if "jsh_ipban" in self.tables():
            raw = self.run("nft", "-n", "list", "set", "inet", "jsh_ipban", "banned").stdout
            legacy |= legacy_ban_entries(raw)
        if exists(LEGACY_BAN_STATE):
            legacy |= legacy_ban_entries(secure_read(LEGACY_BAN_STATE).decode("utf-8"))
        require(not any(entry[0] in ports for entry in legacy),
                "待迁端口仍有旧版 jsh_ipban 规则，请先通过原生管理入口整理")
        if active is None:
            require(previous is None and not exists(unit_path)
                    and self.property(CIDR_UNIT, "LoadState") == "not-found",
                    "目标黑名单有持久配置但未加载，请先检查 jsh-cidrban.service")
        else:
            require(previous is not None and cidr_entries(previous.decode("utf-8")) == active
                    and exists(unit_path), "目标黑名单运行规则与持久配置不一致")
            require(normalized_unit(secure_read(unit_path).decode()) == normalized_unit(CIDR_UNIT_TEXT)
                    and self.property(CIDR_UNIT, "FragmentPath") == str(unit_path)
                    and not self.property(CIDR_UNIT, "DropInPaths") and self.enabled(CIDR_UNIT),
                    "目标黑名单恢复服务不是标准且已启用的 jieshu 服务")
        return previous, active or set()

    def source_blacklist(self, by_port):
        _, active = self.read_blacklist(set(by_port))
        entries = {entry for entry in active if entry[0] in by_port}
        require(all(not owner or owner == rule_owner(by_port[port]) for port, _, owner in entries),
                "源机黑名单实例归属异常")
        return entries

    def prepare_blacklist(self, requested, ports):
        previous, active = self.read_blacklist(ports)
        require(not any(port in ports and owner for port, _, owner in active),
                "目标待迁端口已有节点专属黑名单，请通过原生管理入口处理冲突")
        existing = {entry[:2]: entry[2] for entry in active}
        require(all((port, network) not in existing or existing[port, network] == owner
                    for port, network, owner in requested),
                "目标已有相同网段、不同归属的黑名单")
        additions = requested - active
        if not additions:
            return None
        for path in blacklist_files():
            require(path.resolve() == path and not exists(pending_file(path)),
                    f"目标黑名单路径异常 {path}")
        conflicts = self.udp_ports() & {entry[0] for entry in additions}
        require(not conflicts, f"目标机有 UDP 服务占用黑名单端口 {sorted(conflicts)}")
        extend_cidr_state(previous, additions)
        return {"previous": None if previous is None else base64.b64encode(previous).decode(),
                "entries": [list(entry) for entry in sorted(additions)]}

    def udp_ports(self):
        ports = set()
        for line in self.run("ss", "-H", "-aun").stdout.splitlines():
            columns = line.split()
            port = columns[3].rpartition(":")[2] if len(columns) >= 4 else ""
            if port.isdecimal():
                ports.add(int(port))
        return ports

    def apply_blacklist(self, plan, ports):
        previous, _, additions = ban_plan_state(plan, ports)
        state_path, unit_path = blacklist_files()
        commands = []
        if previous is None:
            commands += [f"create table inet {CIDR_TABLE}",
                         f"add chain inet {CIDR_TABLE} pre {{ type filter hook prerouting priority -150; policy accept; }}"]
        commands += [f"add rule inet {CIDR_TABLE} pre {cidr_rule(*entry)}" for entry in sorted(additions)]
        self.nft("\n".join(commands))
        write_file(state_path, extend_cidr_state(previous, additions))
        if previous is None:
            write_file(unit_path, CIDR_UNIT_TEXT.encode(), 0o644)
            self.sys("daemon-reload")
            self.sys("enable", CIDR_UNIT)

    def verify_blacklist(self, plan, ports):
        _, before, additions = ban_plan_state(plan, ports)
        expected = before | additions
        active = self.active_cidrs()
        require(active is not None and expected <= active
                and expected <= cidr_entries(secure_read(CIDR_STATE).decode("utf-8"))
                and self.enabled(CIDR_UNIT), "目标机黑名单未生效或无法在重启后恢复")

    def restore_blacklist(self, plan, ports):
        previous, before, additions = ban_plan_state(plan, ports)
        state_path, unit_path = blacklist_files()
        current = secure_read(state_path) if exists(state_path) else None
        require(current in (previous, extend_cidr_state(previous, additions)),
                "黑名单持久配置在迁移期间被改动，保留原文件")
        active = self.active_cidrs()
        if previous is None:
            if active is not None:
                require(active <= additions, "黑名单表出现外部改动，保留现有规则")
                self.nft(f"delete table inet {CIDR_TABLE}")
            if exists(unit_path):
                require(secure_read(unit_path) == CIDR_UNIT_TEXT.encode(), "黑名单服务归属异常")
                self.sys("disable", CIDR_UNIT)
                remove_file(unit_path)
                self.sys("daemon-reload")
            remove_file(state_path)
        else:
            if active is None:
                self.nft(previous.decode("utf-8"))
            else:
                require(before <= active <= before | additions, "黑名单表出现外部改动，保留现有规则")
                self.remove_blacklist_rules(active & additions)
            if current != previous:
                write_file(state_path, previous)
        require(self.active_cidrs() == (before if previous is not None else None), "目标原黑名单恢复失败")

    def remove_blacklist_rules(self, entries):
        if not entries:
            return
        comments = {ban_comment(*entry) for entry in entries}
        result = decode_json(self.run("nft", "-j", "-a", "list", "chain", "inet", CIDR_TABLE, "pre").stdout)
        handles = {}
        for item in result["nftables"]:
            rule = item.get("rule", {})
            comment = rule.get("comment")
            if comment in comments:
                handle = rule.get("handle")
                require(type(handle) is int and handle > 0 and comment not in handles,
                        "黑名单规则句柄异常")
                handles[comment] = handle
        require(set(handles) == comments, "无法确认本轮新增黑名单规则")
        self.nft("\n".join(f"delete rule inet {CIDR_TABLE} pre handle {handle}" for handle in handles.values()))

    def read_white(self, port, tables):
        path = white_path(port)
        link = white_link(port)
        table = f"s5wl_{port}"
        active = table in tables
        persistent = exists(path)
        template = Path(SYSTEMD) / WHITE_TEMPLATE
        require(persistent == exists(link) and (not persistent or link.is_symlink()
                and link.resolve() == template and normalized_unit(secure_read(template).decode()) == normalized_unit(WHITE_SERVICE)),
                f"端口 {port} 白名单持久化归属异常")
        live = white_spec(self.run("nft", "-n", "list", "table", "inet", table).stdout, port,
                          saved=False) if active else None
        saved = white_spec(secure_read(path).decode(), port, saved=True) if persistent else None
        require(not (live and saved) or live == saved, f"端口 {port} 白名单运行与持久状态不一致")
        if live or saved:
            return dict(live or saved, active=active, persistent=persistent)
        return None

    def source_whitelist(self, by_port):
        tables = self.tables()
        result = []
        for port, node in by_port.items():
            rule = self.read_white(port, tables)
            if rule:
                require(not rule["owner"] or rule["owner"] == rule_owner(node), f"端口 {port} 白名单实例归属异常")
                result.append(rule)
        return result

    def prepare_white(self, requested, nodes):
        tables = self.tables()
        additions = []
        for node in nodes:
            current = self.read_white(node.port, tables)
            incoming = requested.get(node.port)
            if incoming and incoming["owner"]:
                incoming = dict(incoming, owner=rule_owner(node))
            if current is not None:
                require(not current["owner"] and (incoming is None or incoming == current),
                        f"目标端口 {node.port} 白名单实例归属或规则冲突")
            elif incoming:
                additions.append(incoming)
        if not additions:
            return None
        udp_ports = self.udp_ports()
        for rule in additions:
            port = rule["port"]
            require("udp" not in rule["protocols"] or port not in udp_ports,
                    f"目标端口 {port} 有 UDP 服务，迁入白名单会影响该服务")
            path = white_path(port)
            require(path.resolve() == path and not exists(pending_file(path)), f"端口 {port} 白名单路径异常")
        template = Path(SYSTEMD) / WHITE_TEMPLATE
        require(template.resolve() == template and not exists(pending_file(template)),
                "目标白名单服务模板路径异常")
        present = exists(template)
        if present:
            require(normalized_unit(secure_read(template).decode()) == normalized_unit(WHITE_SERVICE),
                    "目标白名单服务模板不是原生格式")
        return {"entries": additions, "template_present": present}

    def apply_white(self, plan):
        template = Path(SYSTEMD) / WHITE_TEMPLATE
        if any(rule["persistent"] for rule in plan["entries"]) and not plan["template_present"]:
            write_file(template, WHITE_SERVICE.encode(), 0o644)
            self.sys("daemon-reload")
        for rule in plan["entries"]:
            port = rule["port"]
            text = white_text(rule)
            if rule["active"]:
                self.nft(text)
            if rule["persistent"]:
                WHITE_DIR.mkdir(mode=0o700, exist_ok=True)
                write_file(white_path(port), text.encode())
                self.sys("enable", white_link(port).name)
        self.verify_white(plan)

    def verify_white(self, plan):
        tables = self.tables()
        for rule in plan["entries"]:
            port = rule["port"]
            require(self.read_white(port, tables) == rule, f"端口 {port} 白名单未完整迁入")

    def restore_white(self, plan):
        tables = self.tables()
        template = Path(SYSTEMD) / WHITE_TEMPLATE
        for rule in plan["entries"]:
            port = rule["port"]
            path = white_path(port)
            link = white_link(port)
            table = f"s5wl_{port}"
            expected = {k: v for k, v in rule.items() if k not in {"active", "persistent"}}
            if exists(path):
                require(white_spec(secure_read(path).decode(), port, saved=True) == expected,
                        f"端口 {port} 白名单持久配置已变更")
            if table in tables:
                live = self.run("nft", "-n", "list", "table", "inet", table).stdout
                require(white_spec(live, port, saved=False) == expected, f"端口 {port} 白名单运行规则已变更")
                self.nft(f"delete table inet {table}")
            if exists(link):
                require(link.is_symlink() and link.resolve() == template, f"端口 {port} 白名单恢复服务归属异常")
                self.sys("disable", link.name)
            remove_file(path)
        if not plan["template_present"] and exists(template):
            require(secure_read(template) == WHITE_SERVICE.encode(), "白名单模板出现外部修改")
            require(not list(template.parent.glob("*.wants/jsh-whitelist@*.service")), "白名单模板已被外部规则使用")
            remove_file(template)
            self.sys("daemon-reload")

    def adapt_nat(self, node):
        if not node.nat:
            return
        iface = node.meta["WG_IF"]
        settings = env_decode(secure_read(f"/etc/wireguard/{iface}.env"))
        mark = mark_value(settings.get("MARK"))
        table = number(settings.get("TABLE_ID"), "TABLE_ID", 1, 2**31 - 1)
        priority = number(settings.get("RULE_PRIORITY"), "RULE_PRIORITY", 1, 32765)
        require(mark > 0 and table not in (253, 254, 255) and self.active(f"wg-quick@{iface}.service"),
                f"端口 {node.port} 需要目标机已运行的 WireGuard {iface}")
        # The native WG guard briefly removes rules/routes while refreshing them.
        for attempt in range(5):
            result = self.run("ip", "-j", "route", "get", "1.1.1.1", "mark", str(mark), check=False)
            route = decode_json(result.stdout) if result.returncode == 0 else []
            if route and route[0].get("dev") == iface:
                break
            if attempt < 4:
                time.sleep(0.5)
        detail = " ".join(result.stderr.split())[:300] or f"退出码 {result.returncode}"
        require(result.returncode == 0,
                f"端口 {node.port} 的目标 WireGuard {iface} 标记路由查询失败"
                f"（mark={mark}，table={table}）。{detail}。尚未替换目标节点，请先检查目标机 WG-NAT 出口")
        require(route and route[0].get("dev") == iface, f"端口 {node.port} 的 WireGuard 标记路由未就绪")
        rows = self.run("wg", "show", iface, "latest-handshakes").stdout.splitlines()
        recent = max((int(row.split()[1]) for row in rows if len(row.split()) == 2), default=0)
        max_age = number(node.meta.get("HANDSHAKE_MAX", "180"), "HANDSHAKE_MAX", 1, 86400)
        require(recent > 0 and -5 <= int(time.time()) - recent <= max_age,
                f"端口 {node.port} 的 WireGuard 握手超时")
        node.meta.update(MARK=str(mark), TABLE_ID=str(table), RULE_PRIORITY=str(priority))
        for outbound in node.config["outbounds"]:
            if outbound.get("tag") == "nat":
                outbound["streamSettings"]["sockopt"]["mark"] = mark

    def test_config(self, node):
        path = self.work / "check.json"
        try:
            write_file(path, encode_json(node.config))
            configs = [path]
            if node.nat:
                runtime = self.work / "check.nat.json"
                self.run(WG_MANAGER, "proxy-config", path, runtime, node.meta["MARK"])
                configs.append(runtime)
            for config in configs:
                result = self.run(XRAY, "run", "-test", "-config", config, check=False)
                require(result.returncode == 0, f"端口 {node.port} 的 Xray 配置校验失败")
        finally:
            path.unlink(missing_ok=True)
            (self.work / "check.nat.json").unlink(missing_ok=True)

    def nft(self, commands):
        self.run("nft", "-f", "-", input_data=commands + "\n")

    def fence(self, table, ports):
        numbers = ", ".join(map(str, sorted(ports)))
        self.nft(f"""create table inet {table}
add chain inet {table} inbound {{ type filter hook input priority -120; policy accept; }}
add chain inet {table} outbound {{ type filter hook output priority -120; policy accept; }}
add rule inet {table} inbound tcp dport {{ {numbers} }} drop
add rule inet {table} outbound tcp sport {{ {numbers} }} drop""")

    def unfence(self, table):
        if table in self.tables():
            self.nft(f"delete table inet {table}")
        require(table not in self.tables(), f"临时防护表仍存在 {table}")

    def guard_units(self, table, units):
        for unit in sorted(units):
            path = guard_file(unit)
            require(path.parent.resolve() == path.parent, f"服务保护目录为符号链接 {unit}")
            if not path.parent.exists():
                path.parent.mkdir(mode=0o755)
                fsync_directory(path.parent.parent)
            if exists(path):
                require(secure_read(path) == guard_data(table), f"服务已有未知保护 {unit}")
            else:
                write_file(path, guard_data(table), 0o644)
        self.sys("daemon-reload")

    def permit_units(self, table):
        path = permit_file(table)
        if exists(path):
            require(secure_read(path) == b"qianyi\n", "启动许可文件归属异常")
        else:
            write_file(path, b"qianyi\n")

    def clear_guards(self, table, units):
        for unit in sorted(units):
            path = guard_file(unit)
            if exists(path):
                require(secure_read(path) == guard_data(table), f"服务保护文件归属异常 {unit}")
                remove_file(path)
            if path.parent.is_dir():
                path.parent.rmdir()
                fsync_directory(path.parent.parent)
        self.sys("daemon-reload")
        remove_file(permit_file(table))

    def clear_policies(self, ports):
        self.native('for port; do vr_pq_delete_managed_port "$port"; vr_il_delete_managed_port "$port"; done',
                    *sorted(ports))

    def install(self, nodes):
        for node in nodes:
            paths = node.paths()
            write_file(paths["config"], encode_json(node.config))
            write_file(paths["meta"], env_encode(node.meta))
            write_file(paths["url"], (node.url + "\n").encode())
            if node.main:
                write_file(MAIN_SUB, base64.b64encode(node.url.encode()))
            else:
                write_file(paths["unit"], unit_text(node).encode(), 0o644)
            for name, path in policy_paths(node.port).items():
                value = getattr(node, name)
                if value is not None:
                    write_file(path, env_encode(value))
            self.native("""port="$1"
if [[ -f "$VR_QUOTA_STATE_DIR/$port.env" ]]; then
    vr_pq_restore_one "$VR_QUOTA_STATE_DIR/$port.env"
    vr_pq_reset_due_one "$VR_QUOTA_STATE_DIR/$port.env"
fi
if [[ "$2" == temp ]]; then vr_il_apply_family_guard "$port" "$3"; fi
if [[ -f "$VR_IPLIMIT_STATE_DIR/$port.env" ]]; then
    vr_il_restore_one "$VR_IPLIMIT_STATE_DIR/$port.env"
fi""", node.port, "main" if node.main else "temp", node.family)
            self.policy_state(node)

    def remove_temp_nodes(self, nodes):
        for node in nodes:
            if not node.main:
                for path in node.paths().values():
                    remove_file(path)

    def refresh_subscription(self):
        self.run(f"{SBIN}/vless_temp_sub.sh", env={"VR_TEMP_LOCK_HELD": "1"})

    def wait_ready(self, nodes):
        by_port = {node.port: node for node in nodes}
        if not by_port:
            return
        deadline = time.monotonic() + 25
        stable = 0
        while time.monotonic() < deadline:
            listening = self.inspect_owners(set(by_port), by_port)
            if all(port in listening and self.active(node.unit) for port, node in by_port.items()):
                stable += 1
                if stable == 3:
                    return
            else:
                stable = 0
            time.sleep(1)
        raise MigrationError("等待节点稳定监听超时，请查看目标机对应的 systemd 服务")

    def daily_module(self, program):
        digest = sha(program)
        require(digest in TRAFFIC_PROGRAM_HASHES, "vless_traffic 版本不支持，请先对齐原生统计组件")
        module = ModuleType("qianyi_native_daily")
        module.__file__ = TRAFFIC_PROGRAM
        exec(compile(program, TRAFFIC_PROGRAM, "exec"), module.__dict__)
        module.STATE = Path(STATE)
        module.PROGRAM = Path(TRAFFIC_PROGRAM)
        module.UNIT_DIR = Path(SYSTEMD)
        module.clock_rollback_safe = digest == TRAFFIC_CLOCK_SAFE_SHA256
        return module

    def daily_plan_module(self, plan):
        program = base64.b64decode(plan["program"], validate=True)
        require(secure_read(TRAFFIC_PROGRAM) == program, "目标机每日流量程序已改变，请核对迁移计划")
        return self.daily_module(program)

    def check_daily_state(self, module, today):
        path = daily_path()
        require(path.resolve() == path, "每日流量状态路径为符号链接")
        if exists(path):
            secure_read(path, MAX_PACKET)
            if not module.clock_rollback_safe:
                require_daily_clock(module, module.load_state(path)["users"], today)
        return path

    def collect_daily(self, module, now=None):
        # The caller holds temp.lock, also taken by every native collector entry.
        now = now or dt.datetime.now(module.TZ)
        try:
            self.check_daily_state(module, now.date())
            return module.collect(root=Path(STATE), now=now)
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
            raise MigrationError("每日流量采集失败，请先检查原生 vless_traffic 是否能正常运行") from None

    def source_daily(self, nodes):
        if not exists(TRAFFIC_PROGRAM):
            require(not exists(daily_path()), "源机有每日流量历史但缺少 vless_traffic 程序")
            return None
        program = secure_read(TRAFFIC_PROGRAM)
        state = self.collect_daily(self.daily_module(program))
        records = {node.tag: portable_daily(state["users"][node.tag]) for node in nodes
                   if node.tag in state["users"]}
        payload = {"program_sha256": sha(program), "users": records}
        validate_daily_payload(payload, nodes)
        return payload

    def prepare_daily(self, daily, incoming, nodes):
        require(exists(TRAFFIC_PROGRAM), "目标机需先通过 jieshu 安装原生每日流量组件")
        program = secure_read(TRAFFIC_PROGRAM)
        module = self.daily_module(program)
        require(self.enabled("vless-traffic.timer") and self.active("vless-traffic.timer"),
                "目标机原生每日流量定时器未启用或未运行")
        today = dt.datetime.now(module.TZ).date()
        path = self.check_daily_state(module, today)
        require(not exists(pending_file(path)), f"每日流量路径有未完成写入 {path}")
        records = {}
        for original, node in zip(incoming, nodes, strict=True):
            if original.tag in daily["users"]:
                record = copy.deepcopy(daily["users"][original.tag])
                record.update(tag=node.tag, port=node.port, key=daily_key(node))
                records[node.tag] = record
        validate_daily_records(records, nodes)
        require_daily_clock(module, records, today)
        return {"install": False, "directory_created": False,
                "program": base64.b64encode(program).decode(), "incoming": records, "before": {}}

    def capture_daily_before(self, plan, old):
        if not plan["install"]:
            module = self.daily_plan_module(plan)
            state = self.collect_daily(module)
            plan["before"] = {node.tag: portable_daily(state["users"][node.tag]) for node in old
                              if node.tag in state["users"]}
            validate_daily_records(plan["before"], old)

    def merge_daily(self, plan, records):
        module = self.daily_plan_module(plan)
        now = dt.datetime.now(module.TZ)
        require_daily_clock(module, records, now.date())
        state = self.collect_daily(module, now=now)
        for tag, saved in records.items():
            record = state["users"].get(tag)
            if record is not None:
                require(record["key"] == saved["key"] and record["port"] == saved["port"],
                        f"每日流量节点归属在迁移期间改变 {tag}")
                # Keep the just-collected target baselines. Source counter names
                # and byte baselines are never attached to the destination.
                record["days"] = copy.deepcopy(saved["days"])
        module.prune(state, module.discover(Path(STATE), now), now.date())
        module.save_state(daily_path(), state)

    def apply_daily(self, plan):
        self.merge_daily(plan, plan["incoming"])
        self.verify_daily(plan)

    def verify_daily(self, plan):
        module = self.daily_plan_module(plan)
        state = module.load_state(daily_path())
        now = dt.datetime.now(module.TZ)
        nodes = module.discover(Path(STATE), now)
        require_daily_clock(module, plan["incoming"], now.date())
        for tag, saved in plan["incoming"].items():
            if tag not in nodes:
                continue
            actual = state["users"].get(tag)
            require(actual is not None and actual["key"] == nodes[tag]["key"] == saved["key"],
                    f"每日流量没有正确接续节点 {tag}")
            today = now.date()
            if module.clock_rollback_safe:
                today = module.accounting_day(today, saved["days"])
            cutoff = (today - dt.timedelta(days=29)).isoformat()
            for day, count in saved["days"].items():
                if cutoff <= day:
                    require(day in actual["days"] and all(actual["days"][day][key] >= value
                            for key, value in count.items()), f"每日流量历史不完整 {tag}")

    def finish_daily(self, plan):
        self.verify_daily(plan)
        if plan["install"]:
            for name, content in TRAFFIC_UNITS.items():
                require(secure_read(Path(SYSTEMD) / name) == content.encode(), "每日流量服务归属异常")
            self.sys("enable", *TRAFFIC_ENABLED)
            self.sys("start", *TRAFFIC_ENABLED)
            require(all(self.active(unit) for unit in TRAFFIC_ENABLED), "每日流量自动采集未启动")

    def restore_daily(self, plan):
        if not plan["install"]:
            self.merge_daily(plan, plan["before"])
            return
        require(not any(self.active(unit) for unit in TRAFFIC_UNITS),
                "新装的每日流量组件被外部启动，请检查后再恢复")
        for name, content in TRAFFIC_UNITS.items():
            path = Path(SYSTEMD) / name
            if exists(path):
                require(secure_read(path) == content.encode(), f"每日流量服务归属异常 {name}")
                if name in TRAFFIC_ENABLED:
                    self.sys("disable", name)
                remove_file(path)
        if exists(TRAFFIC_PROGRAM):
            self.daily_plan_module(plan)
            remove_file(TRAFFIC_PROGRAM)
        if TRAFFIC_TABLE in self.tables():
            self.nft(f"delete table inet {TRAFFIC_TABLE}")
        if exists(daily_path()):
            secure_read(daily_path(), MAX_PACKET)
            remove_file(daily_path())
        if plan["directory_created"] and daily_path().parent.is_dir():
            daily_path().parent.rmdir()
            fsync_directory(daily_path().parent.parent)
        self.sys("daemon-reload")

    def legacy(self, *, remove=False):
        for path, digest in LEGACY.items():
            if exists(path):
                require(sha(secure_read(path)) == digest, f"旧迁移脚本 {path} 内容不匹配，请确认归属后处理")
                if remove:
                    remove_file(path)


def source_bundle(host):
    with host.temp_lock(), host.access_lock(), host.policy_lock():
        require(not exists(JOURNAL) and not exists(pending_file(Path(JOURNAL))),
                "本机还有未完成的接管，请先运行 recover")
        current = host.inventory()
        now = int(time.time())
        nodes = [host.read_node(entry) for entry in current.values()
                 if entry.main or entry.expiry > now]
        by_port = {node.port: node for node in nodes}
        host.check_optional_policies(set(by_port), source=True)
        listeners = host.inspect_owners(set(by_port), by_port)
        for node in nodes:
            host.check_unit(node)
            require(node.port in listeners and host.active(node.unit) and host.enabled(node.unit),
                    f"源端口 {node.port} 未处于正常运行并启用状态，请先处理")
            host.policy_state(node)
            host.capture_quota(node)
        profile = host.profile(any(node.nat for node in nodes))
        blacklist = host.source_blacklist(by_port)
        whitelist = host.source_whitelist(by_port)
        white_payload(whitelist, nodes)
        daily = host.source_daily(nodes)
        require(len(blacklist) <= MAX_BANS, "待迁黑名单条目超过大小限制")
        packet = encode_json({"format": BUNDLE_FORMAT, "origin": host.identity(), "profile": profile,
                              "xray": host.xray_identity(),
                              "nodes": [asdict(node) for node in nodes], "blacklist": sorted(blacklist),
                              "whitelist": whitelist, "daily": daily})
        require(len(packet) <= MAX_PACKET and len(nodes) <= 512, "节点数量或迁移包超过限制")
        return packet


def expired(node, now=None):
    return not node.main and node.expiry <= (int(time.time()) if now is None else now)


def journal_write(tx):
    packet = encode_json(tx)
    require(len(packet) <= MAX_PACKET * 2, "恢复文件超过大小限制")
    write_file(JOURNAL, packet)


def journal_read():
    data = decode_json(secure_read(JOURNAL, MAX_PACKET * 2))
    fields = {"format", "fence", "phase", "new", "old", "defaults", "main_subscription"}
    require(isinstance(data, dict) and set(data) - {"blacklist", "whitelist", "daily"} == fields
            and data["format"] == FORMAT and isinstance(data["fence"], str) and FENCE.fullmatch(data["fence"])
            and data["phase"] in {"prepare", "restore", "rollback_done", "publish"}
            and isinstance(data["old"], list) and isinstance(data["new"], list), "恢复文件格式不支持")
    new, old = transaction_nodes(data)
    unique_nodes(new)
    unique_nodes([node for _, node in old])
    require(any(n.main for n in new) and any(n.main for _, n in old), "恢复文件缺少 443")
    require({node.port for _, node in old} <= {node.port for node in new}, "恢复文件端口不匹配")
    for record, node in old:
        require(type(record.get("active")) is bool and type(record.get("enabled")) is bool
                and isinstance(record.get("slots"), list), f"端口 {node.port} 恢复状态无效")
    for key in ("defaults", "main_subscription"):
        require(isinstance(data[key], str) and len(data[key]) <= MAX_STATE_FILE * 2,
                "主节点恢复材料异常")
        base64.b64decode(data[key], validate=True)
    if "blacklist" in data:
        ban_plan_state(data["blacklist"], {node.port for node in new})
    if "whitelist" in data:
        white = data["whitelist"]
        require(isinstance(white, dict) and set(white) == {"entries", "template_present"}
                and type(white["template_present"]) is bool and white["entries"], "白名单恢复记录无效")
        white_payload(white["entries"], new)
    if "daily" in data:
        validate_daily_plan(data["daily"], new, [node for _, node in old])
    return data


def transaction_nodes(tx):
    return [parse_node(item) for item in tx["new"]], [(item, parse_node(item["node"])) for item in tx["old"]]


def transaction_files(nodes):
    paths = {Path(MAIN_SUB), Path(MAIN_DEFAULTS), Path(JOURNAL)}
    for node in nodes:
        paths.update(map(Path, node.paths().values()))
        paths.update(map(Path, policy_paths(node.port).values()))
        paths.add(guard_file(node.unit))
    return paths


def clean_pending(nodes, table, *, blacklist=False, whitelist=None, daily=None):
    paths = transaction_files(nodes) | {permit_file(table)}
    if blacklist:
        paths.update(blacklist_files())
    if whitelist is not None:
        paths.update(white_path(rule["port"]) for rule in whitelist["entries"])
        paths.add(Path(SYSTEMD) / WHITE_TEMPLATE)
    if daily is not None:
        paths.update(daily_files() if daily["install"] else {daily_path()})
        paths.update(guard_file(unit) for unit in daily_guard_units(daily))
    for path in paths:
        temporary = pending_file(path)
        if exists(temporary):
            secure_read(temporary, MAX_PACKET * 2)
            remove_file(temporary)


@contextlib.contextmanager
def defer_interrupts():
    signals = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
    old = {sig: signal.signal(sig, signal.SIG_IGN) for sig in signals}
    try:
        yield
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)


def stop_defined(host, units):
    defined = [unit for unit in sorted(units) if host.property(unit, "LoadState") != "not-found"]
    if defined:
        for unit in defined:
            require(host.property(unit, "FragmentPath") == f"{SYSTEMD}/{unit}",
                    f"服务归属异常，未停止 {unit}")
        host.sys("stop", *defined, timeout=100)


def restore_target(host, tx, *, recovering=False):
    new, backup = transaction_nodes(tx)
    old = [node for _, node in backup]
    ports = {node.port for node in new}
    units = {node.unit for node in new + old}
    blacklist = tx.get("blacklist")
    whitelist = tx.get("whitelist")
    daily = tx.get("daily")
    guarded = units | daily_guard_units(daily)
    clean_pending(new + old, tx["fence"], blacklist=blacklist is not None, whitelist=whitelist, daily=daily)
    if tx["phase"] == "restore":
        if tx["fence"] not in host.tables():
            host.fence(tx["fence"], ports)
        host.guard_units(tx["fence"], guarded)
        stop_defined(host, units)
        require(not host.listeners(ports), "恢复时端口已被外部服务占用")
        for node in new:
            if not node.main and host.property(node.unit, "LoadState") != "not-found":
                host.sys("disable", node.unit)
        if blacklist is not None:
            host.restore_blacklist(blacklist, ports)
        if whitelist is not None:
            host.restore_white(whitelist)
        with host.policy_lock():
            host.clear_policies(ports)
            host.remove_temp_nodes(new + old)
            write_file(MAIN_DEFAULTS, base64.b64decode(tx["defaults"], validate=True))
            host.install(old)
            write_file(MAIN_SUB, base64.b64decode(tx["main_subscription"], validate=True))
            for record, node in backup:
                host.restore_ip_slots(node, record["slots"])
        if daily is not None:
            host.restore_daily(daily)
        host.sys("daemon-reload")
        for record, node in backup:
            host.sys("enable" if record["enabled"] else "disable", node.unit)
        active = [node for record, node in backup if record["active"] and not expired(node)]
        if active:
            host.permit_units(tx["fence"])
            host.sys("start", *(node.unit for node in active), timeout=150)
        host.wait_ready(active)
        host.refresh_subscription()
        tx["phase"] = "rollback_done"
        journal_write(tx)
    elif recovering:
        active = [node for record, node in backup if record["active"] and not expired(node)]
        if active:
            host.permit_units(tx["fence"])
            host.sys("start", *(node.unit for node in active), timeout=150)
        host.wait_ready(active)
        host.refresh_subscription()
    host.clear_guards(tx["fence"], guarded)
    host.unfence(tx["fence"])
    remove_file(JOURNAL)


def publish_target(host, tx, *, recovering=False):
    nodes, old = transaction_nodes(tx)
    daily = tx.get("daily")
    if recovering:
        blacklist = tx.get("blacklist")
        whitelist = tx.get("whitelist")
        clean_pending(nodes + [node for _, node in old], tx["fence"], blacklist=blacklist is not None,
                      whitelist=whitelist, daily=daily)
        if whitelist is not None:
            host.verify_white(whitelist)
        if blacklist is not None:
            host.verify_blacklist(blacklist, {node.port for node in nodes})
        live = [node for node in nodes if not expired(node)]
        host.permit_units(tx["fence"])
        host.sys("start", *(node.unit for node in live), timeout=150)
        host.wait_ready(live)
        with host.policy_lock():
            for node in live:
                host.policy_state(node)
        host.refresh_subscription()
        host.legacy(remove=True)
    guarded = {node.unit for node in nodes} | {node.unit for _, node in old} | daily_guard_units(daily)
    host.clear_guards(tx["fence"], guarded)
    if daily is not None:
        host.finish_daily(daily)
    host.unfence(tx["fence"])
    remove_file(JOURNAL)


def apply_bundle(host, packet):
    origin, profile, xray, all_incoming, all_bans, all_whites, daily = decode_bundle(packet)
    with host.temp_lock(), host.access_lock():
        require(not exists(JOURNAL) and not exists(pending_file(Path(JOURNAL))),
                "目标机还有未完成的接管，请先运行 recover")
        require(origin != host.identity(), "源机和目标机 machine-id 相同，请核对两台机器")
        actual = host.xray_identity()
        require(actual["version"] == xray["version"],
                f"Xray 实际版本不一致（源 {xray['version']}，目标 {actual['version']}）")
        require(actual["arch"] != xray["arch"] or actual["sha256"] == xray["sha256"],
                f"Xray 二进制 SHA-256 不一致（{actual['arch']}，源 {xray['sha256']}，目标 {actual['sha256']}）")
        installed = host.profile(any(node.nat for node in all_incoming))
        different = sorted(path for path in installed.keys() | profile.keys()
                           if installed.get(path) != profile.get(path))
        require(not different, f"两端 jieshu 运行代码不一致：{', '.join(different)}")
        now = int(time.time())
        incoming = [node for node in all_incoming if not expired(node, now)]
        if len(incoming) != len(all_incoming):
            print("已跳过传输期间到期的临时节点。", flush=True)
        host.legacy()
        current = host.inventory()
        nodes, conflicts = plan_nodes(incoming, current)
        for node in nodes:
            previous = conflicts.get(node.port)
            if previous is not None:
                same_identity = (UUID(node.meta["UUID"]) == UUID(previous.meta["UUID"])
                                 and (node.main or node.meta.get("CREATE_EPOCH") == previous.meta.get("CREATE_EPOCH")))
                require(not same_identity,
                        f"目标端口 {node.port} 已有同一节点实例，拒绝重复导入以保护新增用量")
        ports = {node.port for node in nodes}
        planned = {node.port: node for node in nodes}
        requested_bans = {(port, network, rule_owner(planned[port]) if owner else "")
                          for port, network, owner in all_bans if port in ports}
        daily_plan = host.prepare_daily(daily, incoming, nodes) if daily is not None else None
        for node in nodes:
            if node.main:
                version = current[443].meta.get("XRAY_VERSION")
                if version is None:
                    node.meta.pop("XRAY_VERSION", None)
                else:
                    node.meta["XRAY_VERSION"] = version
            host.adapt_nat(node)
            validate_node(node)
            host.test_config(node)

        with host.policy_lock():
            host.check_optional_policies(ports)
            old = [host.read_node(entry) for entry in conflicts.values()]
            old_by_port = {node.port: node for node in old}
            old_by_unit = {node.unit: node for node in old}
            host.inspect_owners(ports, old_by_port)
            blacklist = host.prepare_blacklist(requested_bans, ports)
            whitelist = host.prepare_white(all_whites, nodes)
            paths = {path for node in old for path in node.paths().values()}
            for node in old:
                host.check_unit(node)
            for node in nodes:
                for path in node.paths().values():
                    require(path in paths or not exists(path), f"目标上有未归属的文件 {path}")
                if node.unit not in old_by_unit:
                    require(host.property(node.unit, "LoadState") == "not-found",
                            f"目标上有非本轮管理的服务 {node.unit}")
                if node.port not in old_by_port:
                    require(not any(exists(path) for path in policy_paths(node.port).values()),
                            f"端口 {node.port} 已有无法归属的策略文件")
            for path in transaction_files(nodes + old):
                is_guard = path.name == "80-qianyi-transaction.conf"
                require((not exists(path.parent) if is_guard else path.parent.is_dir())
                        and path.resolve() == path and not exists(pending_file(path)),
                        f"目标路径异常或有未归属的临时文件 {path}")
            for unit in daily_guard_units(daily_plan):
                require(not exists(guard_file(unit).parent), f"目标统计服务已有未知保护 {unit}")
            old_subscription = secure_read(MAIN_SUB)
            old_defaults = secure_read(MAIN_DEFAULTS)
            new_defaults = main_defaults(old_defaults, next(node.meta for node in nodes if node.main))
            backup = [dict(node=asdict(node), active=host.active(node.unit),
                           enabled=host.enabled(node.unit), slots=[]) for node in old]

        tx = dict(format=FORMAT, fence=f"qianyi_{secrets.token_hex(8)}", phase="prepare",
                  new=[asdict(node) for node in nodes], old=backup,
                  defaults=base64.b64encode(old_defaults).decode(),
                  main_subscription=base64.b64encode(old_subscription).decode())
        if blacklist is not None:
            tx["blacklist"] = blacklist
        if whitelist is not None:
            tx["whitelist"] = whitelist
        if daily_plan is not None:
            tx["daily"] = daily_plan
        journal_write(tx)
        try:
            host.fence(tx["fence"], ports)
            host.guard_units(tx["fence"], {node.unit for node in nodes + old} | daily_guard_units(daily_plan))
            with host.policy_lock():
                # The scoped fence prevents an old target quota moving after this snapshot.
                for record, entry in zip(backup, old, strict=True):
                    node = host.read_node(entry)
                    host.capture_quota(node)
                    record["slots"] = host.capture_ip_slots(node)
                    record["node"] = asdict(node)
                if daily_plan is not None:
                    host.capture_daily_before(daily_plan, old)
                tx["phase"] = "restore"
                journal_write(tx)

            require(not any(expired(node) for node in nodes), "预检期间有迁入节点到期，请重新导出")
            stop_defined(host, set(old_by_unit))
            require(not host.listeners(ports), "目标端口未停止或被其他服务抢占")
            incoming_units = {node.unit for node in nodes}
            for node in old:
                if node.unit not in incoming_units:
                    host.sys("disable", node.unit)
            with host.policy_lock():
                host.clear_policies(ports)
                host.remove_temp_nodes(old)
                write_file(MAIN_DEFAULTS, new_defaults)
                host.install(nodes)
            if blacklist is not None:
                host.apply_blacklist(blacklist, ports)
                host.verify_blacklist(blacklist, ports)
            if whitelist is not None:
                host.apply_white(whitelist)
            if daily_plan is not None:
                host.apply_daily(daily_plan)
            host.sys("daemon-reload")
            host.sys("enable", *(node.unit for node in nodes), timeout=100)
            host.permit_units(tx["fence"])
            host.sys("start", *(node.unit for node in nodes), timeout=150)
            host.wait_ready(nodes)
            host.refresh_subscription()
            with host.policy_lock():
                for node in nodes:
                    host.policy_state(node)
            host.legacy(remove=True)

            # Once publication is durable, never restore old quota after opening traffic.
            tx["phase"] = "publish"
            journal_write(tx)
            publish_target(host, tx)
        except BaseException:
            with defer_interrupts():
                try:
                    durable = journal_read() if exists(JOURNAL) else None
                    if durable is not None and durable["phase"] == "publish":
                        raise MigrationError("目标配置已提交，清理未确认，请运行 recover 完成收尾")
                    if durable is not None:
                        restore_target(host, durable)
                        print("已恢复目标机原节点状态，源机仍在运行。", file=sys.stderr, flush=True)
                except Exception as recovery:
                    raise MigrationError(f"目标未完成收尾，保留恢复文件 {JOURNAL}。{recovery}") from None
            raise
        print(f"目标已接管 443，替换 {len(old) - 1} 个临时节点，新增 {len(nodes) - len(old)} 个临时节点。", flush=True)
        if requested_bans:
            print(f"已接续 {len(requested_bans)} 条源机黑名单。", flush=True)
        if whitelist is not None:
            print(f"已接续 {len(whitelist['entries'])} 个端口的源机白名单。", flush=True)
        if daily_plan is not None:
            print(f"已接续 {len(daily_plan['incoming'])} 个节点的每日流量历史（最近 30 天）。", flush=True)


def recover_target(host):
    with host.temp_lock(), host.access_lock(), defer_interrupts():
        if not exists(JOURNAL):
            pending = pending_file(Path(JOURNAL))
            if exists(pending):
                secure_read(pending, MAX_PACKET * 2)
                remove_file(pending)
            host.legacy(remove=True)
            return
        tx = journal_read()
        if tx["phase"] == "publish":
            publish_target(host, tx, recovering=True)
        else:
            restore_target(host, tx, recovering=True)
            host.legacy(remove=True)


class Workspace:
    def __init__(self, path):
        self.path = path

    @classmethod
    def for_cli(cls):
        path = Path(__file__).absolute()
        directory = path.parent
        require(path.name == "qianyi.py" and directory.parent == Path("/run")
                and re.fullmatch(r"qianyi\.[A-Za-z0-9]{8}", directory.name)
                and path.resolve() == path, "请使用 README 的临时运行命令")
        info = directory.stat()
        require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700, "迁移目录权限必须为 root 0700")
        return cls(directory)

    def cleanup(self):
        if self.path.exists():
            shutil.rmtree(self.path)
        require(not exists(self.path), f"临时工作目录未清理 {self.path}")


# The helper is read completely by Python before its private directory is removed.
# The outer shell covers a failed download or interpreter startup.
BOOTSTRAP = r"""set -eu
umask 077
u="$1"; h="$2"; shift 2
d="$(mktemp -d /run/qianyi.XXXXXXXX)"
trap 'rm -rf -- "$d"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
curl --proto '=https' -fsSL --max-time 90 "$u" -o "$d/qianyi.py"
printf '%s  %s\n' "$h" "$d/qianyi.py" | sha256sum -c - >/dev/null
python3 -I -B "$d/qianyi.py" "$@"
"""


def bootstrap_command(digest, args):
    return shlex.join(["bash", "-c", BOOTSTRAP.replace("\n", "; ").strip("; "), "qianyi",
                       SOURCE_URL, digest, *args])


def ssl_server(host, work):
    key = work / "key.pem"
    cert = work / "cert.pem"
    host.run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
             "-days", "1", "-subj", "/CN=qianyi-session", "-keyout", key, "-out", cert)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    digest = sha(ssl.PEM_cert_to_DER_cert(cert.read_text()))
    return context, digest


def check_request(conn, token, deadline):
    data = b""
    while b"\r\n\r\n" not in data:
        if len(data) >= 4096 or time.monotonic() >= deadline:
            return False
        conn.settimeout(max(0.001, deadline - time.monotonic()))
        part = conn.recv(4096 - len(data))
        if not part:
            return False
        data += part
    headers, body = data.split(b"\r\n\r\n", 1)
    request, *lines = headers.split(b"\r\n")
    expected = b"Bearer " + token.encode("ascii")
    auth = [line.partition(b":")[2].strip() for line in lines if line.partition(b":")[0].lower() == b"authorization"]
    return request == b"POST /bundle HTTP/1.1" and not body and len(auth) == 1 and secrets.compare_digest(auth[0], expected)


def serve_packet(bind, port, context, packet, token, ttl, ready, cleanup):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((bind, port))
        listener.listen(8)
        deadline = time.monotonic() + ttl
        ready(listener.getsockname()[1])
        while time.monotonic() < deadline:
            listener.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                raw, _ = listener.accept()
            except TimeoutError:
                break
            with raw:
                request_deadline = min(deadline, time.monotonic() + 5)
                try:
                    raw.settimeout(max(0.001, request_deadline - time.monotonic()))
                    conn = context.wrap_socket(raw, server_side=True)
                except OSError:
                    continue
                with conn:
                    try:
                        authorized = check_request(conn, token, request_deadline)
                    except OSError:
                        continue
                    if not authorized:
                        continue
                    listener.close()
                    # A valid response attests that the sender has already removed its files.
                    # The bundle and TLS state are now in memory only.
                    cleanup()
                    conn.settimeout(45)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                                 + f"Content-Length: {len(packet)}\r\n".encode()
                                 + b"Cache-Control: no-store\r\nConnection: close\r\n\r\n")
                    conn.sendall(packet)
                    return
    raise MigrationError("传输会话已到期，请从源机重新执行")


def fetch_packet(raw, pin, token, digest):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    raw.settimeout(45)
    with context.wrap_socket(raw, server_hostname=None) as conn:
        require(secrets.compare_digest(sha(conn.getpeercert(binary_form=True)), pin),
                "源 TLS 证书指纹不符，未发送令牌")
        conn.sendall(b"POST /bundle HTTP/1.1\r\nHost: qianyi-source\r\nAuthorization: Bearer "
                     + token.encode("ascii") + b"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        with http.client.HTTPResponse(conn) as response:
            response.begin()
            require(response.status == 200 and not response.chunked, "源传输响应异常")
            size = number(response.getheader("Content-Length"), "迁移包长度", 1, MAX_PACKET)
            packet = response.read(size)
        require(len(packet) == size and secrets.compare_digest(sha(packet), digest),
                "迁移包长度或 SHA-256 不符")
        return packet


def ssh_host_key(value):
    require(isinstance(value, str) and len(value) <= 256, "SSH 主机公钥格式无效")
    try:
        blob = base64.b64decode(value, validate=True)
    except ValueError:
        raise MigrationError("SSH 主机公钥格式无效") from None
    require(len(blob) == 51 and blob.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0 "), "SSH 主机公钥格式无效")
    return value


@contextlib.contextmanager
def connect_source(args, work):
    if args.ssh_key is None:
        with socket.create_connection((args.host, args.port), timeout=20) as raw:
            yield raw
        return
    pin = work / "known_hosts"
    forward = work / "source.sock"
    write_file(pin, f"qianyi-source ssh-ed25519 {ssh_host_key(args.ssh_key)}\n".encode())
    ssh = subprocess.Popen([
        "ssh", "-F", "/dev/null", "-N", "-T", "-p", str(args.ssh_port),
        "-o", "HostKeyAlias=qianyi-source", "-o", f"UserKnownHostsFile={pin}",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no", "-o", "HostKeyAlgorithms=ssh-ed25519",
        "-o", "ExitOnForwardFailure=yes", "-o", "StreamLocalBindMask=0177",
        "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15",
        "-L", f"{forward}:127.0.0.1:{args.port}", f"root@{args.host}",
    ])
    try:
        deadline = time.monotonic() + 90
        while not forward.exists():
            require(ssh.poll() is None and time.monotonic() < deadline,
                    "SSH 隧道未就绪，检查 root SSH、主机公钥和 AllowTcpForwarding")
            time.sleep(0.1)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.settimeout(20)
            raw.connect(str(forward))
            yield raw
    finally:
        with defer_interrupts():
            if ssh.poll() is None:
                ssh.terminate()
                try:
                    ssh.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    ssh.kill()
                    ssh.wait()
            forward.unlink(missing_ok=True)
            pin.unlink(missing_ok=True)


def send(args, host, workspace):
    address, ssh_port, transfer_port = source_endpoint(args)
    host.legacy()
    packet = source_bundle(host)
    context, pin = ssl_server(host, workspace.path)
    token = secrets.token_urlsafe(32)
    fingerprint = sha(secure_read(Path(__file__).absolute()))
    ssh_options = []
    if not args.direct:
        key = secure_read("/etc/ssh/ssh_host_ed25519_key.pub").decode().split()
        require(len(key) >= 2 and key[0] == "ssh-ed25519", "未找到有效的源机 Ed25519 SSH 主机公钥")
        ssh_options = ["--ssh-key", ssh_host_key(key[1]), "--ssh-port", str(ssh_port)]

    def ready(port):
        command = bootstrap_command(fingerprint, ["receive", "--host", address, "--port", str(port),
                                                  "--pin", pin, "--sha256", sha(packet), *ssh_options])
        print("保持源端终端开启。请在目标机的 root 终端运行这一行：", flush=True)
        print(command, flush=True)
        print(f"目标机提示输入令牌时粘贴这一串：{token}", flush=True)

    def cleanup():
        workspace.cleanup()

    serve_packet("0.0.0.0" if args.direct else "127.0.0.1", transfer_port,
                 context, packet, token, args.ttl, ready, cleanup)
    print("源机已发送快照并清理本轮迁移工具与临时文件。", flush=True)


def receive(args, host):
    require(HEX.fullmatch(args.pin) and HEX.fullmatch(args.sha256), "证书或迁移包 SHA-256 格式无效")
    require(sys.stdin.isatty(), "请从目标机交互式 root 终端运行")
    token = getpass.getpass("一次性迁移令牌（输入不回显）：")
    require(re.fullmatch(r"[A-Za-z0-9_-]{43}", token), "一次性迁移令牌格式无效")
    with connect_source(args, host.work) as raw:
        packet = fetch_packet(raw, args.pin, token, args.sha256)
    apply_bundle(host, packet)


def write_ssh_frame(stream, packet):
    require(0 < len(packet) <= MAX_PACKET, "迁移快照大小无效")
    stream.write(f"QYSSH1 {len(packet)} {sha(packet)}\n".encode("ascii"))
    stream.write(packet)
    stream.flush()


def read_ssh_frame(stream):
    remaining = MAX_SSH_PREAMBLE
    while remaining:
        # Some login shells print a banner before executing the SSH command.
        line = stream.readline(remaining)
        if not line:
            break
        header = SSH_FRAME.fullmatch(line.removeprefix(b"\xef\xbb\xbf"))
        if header is not None:
            size = number(header[1].decode("ascii"), "迁移快照长度", 1, MAX_PACKET)
            packet = stream.read(size)
            require(len(packet) == size and secrets.compare_digest(sha(packet).encode("ascii"), header[2]),
                    "SSH 迁移快照不完整或 SHA-256 不符")
            require(not stream.read(1), "SSH 迁移快照之后有额外数据")
            return packet
        remaining -= len(line)
    raise MigrationError("SSH 未收到有效的迁移快照")


def export_ssh(host, workspace):
    require(not sys.stdout.isatty(), "请从 Windows PowerShell 启动自动迁移")
    host.legacy()
    packet = source_bundle(host)
    workspace.cleanup()
    write_ssh_frame(sys.stdout.buffer, packet)


def import_ssh(host):
    require(not sys.stdin.isatty(), "请从 Windows PowerShell 启动自动迁移")
    apply_bundle(host, read_ssh_frame(sys.stdin.buffer))


def port_arg(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("端口必须在 1 到 65535 之间")
    return port


def ipv4(value):
    return str(ipaddress.IPv4Address(value))


def ssh_endpoint(connection):
    fields = connection.split()
    if len(fields) != 4:
        return None, None
    try:
        address = ipaddress.ip_address(fields[2])
    except ValueError:
        address = None
    if isinstance(address, ipaddress.IPv6Address):
        address = address.ipv4_mapped
    if address and (not address.is_global or address.is_multicast):
        address = None
    try:
        port = port_arg(fields[3])
    except (ValueError, argparse.ArgumentTypeError):
        port = None
    return str(address) if address else None, port


def prompt_setting(label, default, parse):
    suffix = f"（回车使用 {default}）" if default is not None else ""
    while True:
        try:
            value = input(f"{label}{suffix} > ").strip()
        except EOFError:
            raise MigrationError(f"没有收到{label}，请在源机终端重新运行") from None
        if not value and default is not None:
            return default
        try:
            return parse(value)
        except (ValueError, argparse.ArgumentTypeError):
            print(f"{label}格式不正确，请重新输入。", file=sys.stderr)


def source_endpoint(args):
    detected_host, detected_port = ssh_endpoint(os.environ.get("SSH_CONNECTION", ""))
    address = args.host or detected_host
    ssh_port = args.ssh_port or detected_port or 22
    if args.host is None and sys.stdin.isatty():
        address = prompt_setting("目标机能连接的源机管理 IPv4", address, ipv4)
        if not args.direct and args.ssh_port is None:
            ssh_port = prompt_setting("源机对外的 SSH 端口", ssh_port, port_arg)
    require(address, "未识别到源机管理 IPv4，请在源机终端运行并按提示填写")
    # A loopback listener can use port zero. Direct mode needs a known
    # externally reachable port, so keep its existing default.
    transfer_port = args.port if args.port is not None else (48999 if args.direct else 0)
    return address, ssh_port, transfer_port


def parse_args(argv):
    parser = argparse.ArgumentParser(description="jieshu 双 VPS 一次性轮换")
    sub = parser.add_subparsers(dest="action", required=True)
    source = sub.add_parser("send", help="从当前生产机导出，等待目标机接收")
    source.add_argument("--host", type=ipv4, help="源机管理 IPv4（默认从 SSH 会话读取或交互填写）")
    source.add_argument("--ssh-port", type=port_arg, help="源机 SSH 端口（默认读取当前登录端口）")
    source.add_argument("--port", type=port_arg, help="传输端口（默认由系统分配，直连模式默认 48999）")
    source.add_argument("--ttl", type=int, choices=range(60, 3601), metavar="60–3600", default=1200)
    source.add_argument("--direct", action="store_true", help="使用已有可达的 HTTPS 端口，跳过 SSH 隧道")
    target = sub.add_parser("receive", help="接收并按端口接管 443 和临时节点")
    target.add_argument("--host", required=True, type=ipv4)
    target.add_argument("--port", required=True, type=port_arg)
    target.add_argument("--pin", required=True)
    target.add_argument("--sha256", required=True)
    target.add_argument("--ssh-key")
    target.add_argument("--ssh-port", type=port_arg, default=22)
    sub.add_parser("export-ssh", help="由 Windows 工具通过 SSH 读取快照")
    sub.add_parser("import-ssh", help="由 Windows 工具通过 SSH 提交快照")
    sub.add_parser("recover", help="恢复或完成上次被中断的目标机事务")
    return parser.parse_args(argv)


def on_interrupt(signum, _frame):
    raise MigrationError(f"迁移收到中断信号 {signum}")


def main(argv=None):
    args = parse_args(argv)
    workspace = None
    try:
        require(os.geteuid() == 0, "请以 root 运行")
        require(sys.version_info >= (3, 10), "需要 Python 3.10 或更新版本")
        workspace = Workspace.for_cli()
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, on_interrupt)
        host = Host(workspace.path)
        if args.action == "send":
            send(args, host, workspace)
        elif args.action == "receive":
            receive(args, host)
        elif args.action == "export-ssh":
            export_ssh(host, workspace)
        elif args.action == "import-ssh":
            import_ssh(host)
        else:
            recover_target(host)
        workspace.cleanup()
    except (MigrationError, OSError, ValueError, KeyError, TypeError) as exc:
        if workspace is not None:
            try:
                with defer_interrupts():
                    workspace.cleanup()
            except (MigrationError, OSError):
                print(f"清理失败，检查迁移工作目录 {workspace.path}", file=sys.stderr)
        if isinstance(exc, MigrationError):
            message = str(exc)
        elif isinstance(exc, OSError):
            message = exc.strerror or type(exc).__name__
        else:
            message = f"配置、迁移包或系统命令输出格式异常（{type(exc).__name__}）"
        print(f"迁移未完成。{message}", file=sys.stderr)
        return 1
    if args.action in ("receive", "import-ssh"):
        print("迁移完成。两端的本轮临时文件和工具已清理，请验证原链接、切 DNS，再自行重装旧机。", flush=True)
    elif args.action == "recover":
        print("恢复与清理完成，请检查目标节点状态。", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
