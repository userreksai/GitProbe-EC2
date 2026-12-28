"""Gitea URL checks shared by the two services and the stdlib-only installer check."""
import configparser
import ipaddress
import json
from pathlib import Path
import re
import subprocess


def local_http(url):
    """Return True only for a same-host HTTP endpoint; reject all other cleartext URLs."""
    if re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::\d+)?",url) and ".invalid" not in url.lower():
        return False
    m=re.fullmatch(r"http://([0-9.]+):9173",url)
    if not m:
        raise ValueError("需要 Gitea HTTPS 根地址或本机 IPv4 的 HTTP 9173")
    addr=ipaddress.IPv4Address(m[1])
    if not any(addr in ipaddress.ip_network(net) for net in
               ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.1/32")):
        raise ValueError("HTTP 9173 只允许当前主机的内网或回环 IP")
    # Check at request time, even if the address has changed since installation.
    try:
        links=json.loads(subprocess.check_output(["ip","-j","-4","addr","show"],timeout=4))
    except (OSError,subprocess.SubprocessError,ValueError) as exc:
        raise ValueError("无法确认 Gitea 位于本机，请检查 iproute2") from exc
    if not any(a.get("local")==str(addr) for link in links for a in link.get("addr_info",[])):
        raise ValueError("拒绝向其他主机发送 HTTP 令牌，请检查 HTTP_ADDR")
    return True


def lab_url(path=Path("/etc/gitea-lab/app.ini")):
    """Read the lab server configuration during setup, outside the services."""
    cfg=configparser.ConfigParser(interpolation=None,strict=False)
    # Gitea allows global options before the first INI section.
    try:
        cfg.read_string("[global]\n"+path.read_text(encoding="utf-8-sig"))
    except configparser.Error:
        raise ValueError("无法解析 Gitea 本机配置") from None
    server=cfg["server"]
    if server.get("PROTOCOL","http")!="http" or server.get("HTTP_PORT")!="9173":
        raise ValueError("Gitea 服务并非 HTTP 9173，请核对实际配置")
    url="http://"+server["HTTP_ADDR"]+":9173"
    local_http(url)
    return url
