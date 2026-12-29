"""Prepare the first, disabled HK target from the installed read-only 06 service."""
import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from admin import write
from git_endpoint import lab_url
from policy import Denied, check_policy, digest, matches, pick, require

HERE = Path(__file__).resolve().parent
CATALOG = Path("/etc/gitprobe-ec2/catalog.json")
UNIT = Path("/etc/systemd/system/gitprobe-options-hk.service")
KEY = Path("/etc/gitprobe-options-hk/api.key")


def endpoint(unit):
    hosts = re.findall(r"^ExecStart=.* --host ([0-9.]+) --port 9184(?: |$)", unit, re.M)
    require(len(hosts) == 1 and "# GitProbe HK 06" in unit, "无法识别 06 服务配置")
    addr = ipaddress.IPv4Address(hosts[0])
    require(any(addr in ipaddress.ip_network(net) for net in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")), "06 必须监听本机内网 IP")
    links = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show"], timeout=5))
    require(any(a.get("local") == str(addr) for link in links for a in link.get("addr_info", [])),
            "06 地址不是本机 IP，未发送密钥")
    return str(addr)


def load_options():
    host = endpoint(UNIT.read_text())
    key = KEY.read_text().strip()
    require(matches("[a-f0-9]{64}", key), "检查 06 API 密钥文件")
    print("正在读取本机 GetEc2Options，最多等待 70 秒…", flush=True)
    # Direct connection, no environment proxies or automatic redirects.
    conn = http.client.HTTPConnection(host, 9184, timeout=70)
    try:
        conn.request("GET", "/api/v1/ec2/options", headers={"X-API-Key": key})
        reply = conn.getresponse()
        require(reply.status == 200, f"06 HTTP {reply.status}，请检查 gitprobe-options-hk")
        data = json.load(reply)
    except (OSError, http.client.HTTPException, json.JSONDecodeError):
        raise Denied("无法读取 9184，请检查 gitprobe-options-hk 服务和网关") from None
    finally:
        conn.close()
    return data


def unpack(data):
    t, opts = data["target"], data["options"]
    require(data.get("scope") == "account-readonly" and t["id"] == "hk-test"
            and t["region"] == "ap-east-1" and matches("[0-9]{12}", t["account"]),
            "需要香港账号级只读 06 服务")
    require(opts.get("snapshot") == digest({k: v for k, v in opts.items() if k != "snapshot"}),
            "06 响应不完整或版本不符")
    return t, opts


# Reuse 06's identity check, and the actual policy installed for 9182. Only the
# unprivileged worker opens the query profile. No credentials in argv or output.
LOOKUP = """
import json, sys
sys.path[:0] = ["/opt/gitprobe-ec2", "/opt/gitprobe-options-hk"]
from hk06 import ACCOUNT, REGION, connect
from botocore.exceptions import ClientError
from policy import Denied, inventory, require
try:
    target, payload = json.load(sys.stdin)
    require((target["account"], target["region"]) == (ACCOUNT, REGION), "06 部署目标不一致")
    ec2 = connect()
    if isinstance(payload, list):
        result = {}
        for start in range(0, len(payload), 100):
            for image in ec2.describe_images(ImageIds=payload[start:start+100])["Images"]:
                if len(image.get("BlockDeviceMappings", [])) == 1:
                    result[image["ImageId"]] = image["OwnerId"]
    else:
        result = inventory(ec2, payload)
    print(json.dumps({"result": result}))
except ClientError as exc:
    print(json.dumps({"error": exc.operation_name + " " + exc.response["Error"]["Code"]}))
except Denied as exc:
    print(json.dumps({"error": str(exc)}))
"""


def lookup(target, payload, code=LOOKUP):
    env = dict(LANG="C.UTF-8", HOME="/nonexistent", PATH="/usr/bin:/bin",
               AWS_CONFIG_FILE="/etc/gitprobe-query/config", AWS_SHARED_CREDENTIALS_FILE="/dev/null",
               AWS_EC2_METADATA_DISABLED="true", AWS_STS_REGIONAL_ENDPOINTS="regional")
    proc = subprocess.run(["/usr/bin/python3", "-I", "-B", "-c", code],
                          cwd="/", env=env, user="gitquery", group="gitquery", extra_groups=(),
                          input=json.dumps([target, payload]), text=True, capture_output=True, timeout=120)
    require(proc.returncode == 0 and proc.stdout, "请检查 gitquery 的 04 查询证书和 06 安装目录")
    data = json.loads(proc.stdout)
    require("result" in data, "04 只读复核失败 " + clean(data.get("error", "")))
    return data["result"]


def clean(text):
    return "".join(ch if ch.isprintable() else " " for ch in str(text)).strip()


def choose(title, rows, fields, limit=50):
    require(rows, "没有可选的" + title)
    print(f"\n{title}（{len(rows)} 项）")
    labels = [" | ".join(clean(row[k]) for k in fields if row.get(k) != "") for row in rows]
    query = ""
    while True:
        shown = [i for i, label in enumerate(labels) if query in label.lower()]
        for i in shown[:20]:
            print(f"  {i+1:>3}  {labels[i]}")
        if len(shown) > 20:
            print(f"仅显示前 20 项，共匹配 {len(shown)} 项")
        if not shown:
            print("没有匹配项，输入 / 可恢复原列表")
        value = input("输入序号（多选用空格或逗号分隔，/关键词 筛选，q 取消） ").strip()
        if value.lower() == "q":
            raise EOFError
        if value.startswith("/"):
            query = value[1:].strip().lower()
            continue
        parts = re.split(r"[\s,，]+", value)
        if 0 < len(parts) <= limit and all(matches("[0-9]{1,6}", n) for n in parts):
            indexes = [int(n)-1 for n in parts]
            if len(indexes) == len(set(indexes)) and set(indexes) <= set(shown[:20]):
                return [rows[i] for i in indexes]
        print(f"请从当前显示的项目中选 1–{limit} 个不同序号")


def available_networks(networks):
    usable = []
    for net in networks:
        safe = {k: [r for r in net[k] if r["blocked"] == ""] for k in ("subnets", "groups")}
        if safe["subnets"] and safe["groups"]:
            usable.append({**net, **safe})
        else:
            for k, kind in (("subnets", "子网"), ("groups", "安全组")):
                if not safe[k]:
                    why = "、".join(sorted({clean(r["blocked"]) for r in net[k]})) or "没有资源"
                    print("跳过", clean(net["label"]), "无合规" + kind, why)
    require(usable, "没有同时具备可用子网和安全组的 VPC，请先核查网络，未修改 AWS")
    return usable


def select_policy(base, target, opts, user, find=None):
    find = find or (lambda ids: lookup(target, ids))
    networks = available_networks(opts["networks"])
    keys = [k for k in opts["keys"] if matches(r"[a-zA-Z0-9_.-]{1,100}", k["id"]) and k["id"] != "REPLACE_KEY"]
    require(keys, "没有符合策略的现有密钥对，请在香港区域核对 KeyName")
    require(opts["images"], "06 未返回可用镜像")
    print("正在核对 AMI 所有者及磁盘映射…", flush=True)
    owners = find([i["id"] for i in opts["images"]])
    images = [i for i in opts["images"] if i["id"] in owners]
    if len(images) != len(opts["images"]):
        print("已跳过失效或含多条设备映射的 AMI，正式策略仅允许单根盘映射")
    require(images, "没有符合正式策略的单根盘 AMI")
    p = dict(base, account=target["account"], region=target["region"], users=[user],
             networks={}, images={}, max_disk=min(base["max_disk"], opts["max_disk"]))
    zones = set()
    for n in choose("VPC", networks, ["label", "cidr", "id"], 25):
        name = clean(n["label"]) or n["id"]
        subs = choose(name+" 的子网", n["subnets"], ["label", "zone", "cidr", "id"])
        groups = choose(name+" 的安全组", n["groups"], ["label", "id"])
        zones.update(s["zone"] for s in subs)
        p["networks"][n["id"]] = dict(label=name[:80], subnets=[s["id"] for s in subs],
                                      groups=[g["id"] for g in groups])
    arches = set()
    for image in choose("AMI", images, ["label", "arch", "id"], 25):
        arches.add(image["arch"])
        p["images"][image["id"]] = dict(label=(clean(image["label"]) or image["id"])[:80],
                                         owner=owners[image["id"]])
    types = [t for t in opts["types"] if matches(r"[a-z0-9-]+\.[a-z0-9]+", t["id"])
             and arches.intersection(t["arch"]) and zones.intersection(t["zones"])]
    specs = choose("实例规格（vCPU / 内存 GiB / 可用区）", types, ["id", "cpu", "memory", "zones"])
    p["types"] = [t["id"] for t in specs]
    p["keys"] = [k["id"] for k in choose("已有密钥对", keys, ["id", "type", "fingerprint"])]
    check_policy(p)
    return p


def verify(p, opts, inv):
    # inventory() permits subsets at request time. During provisioning every
    # selected resource must still be present, including each subnet and group.
    for k in ("images", "types", "keys", "networks"):
        require(set(p[k]) == {r["id"] for r in inv[k]}, k + " 列表已变化，请重选")
    for key in inv["keys"]:
        require(key["fingerprint"] == pick(opts["keys"], key["id"])["fingerprint"],
                "密钥对指纹已变化，请重选")
    for image in inv["images"]:
        original = pick(opts["images"], image["id"])
        require(all(image[k] == original[k] for k in ("arch", "minimum")), "镜像参数已变化，请重选")
    combos = set()
    for net in inv["networks"]:
        selected = p["networks"][net["id"]]
        for k in ("subnets", "groups"):
            require(set(selected[k]) == {r["id"] for r in net[k]}, k + " 已变化或不符合策略，请重选")
        for subnet in net["subnets"]:
            for image in inv["images"]:
                for spec in inv["types"]:
                    if subnet["zone"] in spec["zones"] and image["arch"] in spec["arch"]:
                        combos.add((subnet["id"], image["id"], spec["id"]))
    require({c[0] for c in combos} == {s for n in p["networks"].values() for s in n["subnets"]}
            and {c[1] for c in combos} == set(p["images"]) and {c[2] for c in combos} == set(p["types"]),
            "有子网、镜像或规格无法组成有效申请，请核对所选架构和可用区后重选")


def initial(path):
    require(path.is_file() and not path.is_symlink(), "请确认 install.sh 已完成，且 catalog.json 为普通文件")
    cfg = json.loads(path.read_bytes())
    require(cfg == json.loads((HERE/"catalog.example.json").read_bytes()),
            "catalog.json 已修改或已绑定，保留现有文件。此命令只初始化首次安装的原始模板")
    return cfg


def save(path, cfg):
    original = initial(path)
    backup = path.with_name("catalog.json.initial")
    require(not backup.exists(), "初始备份已存在，保留原文件，请核对配置")
    with backup.open("xb") as f:
        f.write(path.read_bytes())
    require(json.loads(backup.read_bytes()) == original == initial(path), "保存期间配置发生变化，停止")
    write(path, cfg, 0o644)  # Same permissions as install.sh and admin.py bind.
    print("已备份", backup)
    print("OK 已生成", path, "hk-test 保持停用，未启动服务，未向 Git 或 AWS 写入")


def prepare(args, path):
    require(matches(r"[\w.-]+/[\w.-]+", args.repo) and not set(args.repo.split("/")) & {".", ".."}
            and matches(r"[\w.-]+", args.bot), "请核对仓库全名和写机器人名称")
    require(matches(r"[a-zA-Z0-9._@-]{1,80}", args.user), "请核对申请人标识")
    require(args.appsmith is None or matches(r"https://[a-zA-Z0-9.-]+(?::\d+)?", args.appsmith),
            "请用 Appsmith HTTPS 来源，不带路径，SSH 联调时省略 --appsmith")
    cfg = initial(path)
    cfg.update(gitea=lab_url(), repo=args.repo, bot=args.bot, appsmith=args.appsmith)
    target, opts = unpack(load_options())
    print("目标", target["account"], target["region"], cfg["gitea"], cfg["repo"])
    print("06 返回", "  ".join(f"{k}={len(opts[k])}" for k in ("networks", "images", "types", "keys")))
    hk = next(t for t in cfg["targets"] if t["policy"]["id"] == target["id"])
    p = select_policy(hk["policy"], target, opts, args.user)
    hk.update(policy=p, enabled=False, auto_merge=True)
    print("\n请核对以下香港申请配置，其他目标保持原样")
    print(json.dumps({k: v for k, v in cfg.items() if k != "targets"}, ensure_ascii=False, indent=2))
    print(json.dumps(hk, ensure_ascii=False, indent=2))
    print("REPLACE 项等 AWS 栈输出后再绑定。请核对子网路由、运维通道和选定密钥对的使用权。")
    if not args.preview and input("确认首次写入本机配置请输入 SAVE，其他输入取消 ").strip() != "SAVE":
        raise EOFError
    print("正在复核所选资源及账号权限…", flush=True)
    verify(p, opts, lookup(target, p))
    print("OK 04 只读身份和所选资源通过正式策略校验")
    if args.preview:
        print("仅预览，配置未写入")
    else:
        save(path, cfg)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="私有 Gitea 仓库全名 OWNER/REPO")
    parser.add_argument("--bot", default="git-ec2-bot", help="写机器人名称")
    parser.add_argument("--user", default="ops.hk", help="后续签发申请凭证的身份")
    parser.add_argument("--appsmith", help="受信的 Appsmith HTTPS 来源，默认仅独立访问")
    parser.add_argument("--preview", action="store_true", help="选择并复核，不保存")
    args = parser.parse_args()
    require(os.geteuid() == 0 and sys.stdin.isatty(), "请在 ECS 交互式终端用 sudo 运行")
    os.umask(0o077)
    prepare(args, CATALOG)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit("已取消，请核对本机配置")
    except Denied as exc:
        sys.exit("STOP " + str(exc))
    except subprocess.TimeoutExpired:
        sys.exit("STOP 只读查询超时，请检查网络和 04 证书")
    except OSError as exc:
        sys.exit("STOP 请检查本机路径及权限 " + str(exc.filename or type(exc).__name__))
    except (KeyError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit("STOP 请核对同机 Gitea、06 和正式服务配置 " + type(exc).__name__)
