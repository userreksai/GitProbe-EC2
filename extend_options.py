"""Add approved images, instance types, key pairs or networks to the live HK target.

--prepare only writes a plan and a stack template. --install needs the PolicyHash
of the updated stack. Nothing here writes to AWS or Gitea."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import prepare_catalog as pc
import stack
import upgrade_appsmith as up
from policy import Denied, check_policy, digest, encode, matches, require

TARGET = "hk-test"
STAGE = up.BACKUPS/"options-plan"
DATABASE = Path("/var/lib/gitprobe-ec2/jobs.sqlite")
FINAL = ("closed", "done", "failed", "review_failed", "blocked")


def idle():
    # Every unfinished job is bound to the old policy digest and would be blocked.
    require(DATABASE.is_file(), "找不到申请数据库 "+str(DATABASE))
    con = sqlite3.connect(DATABASE.as_uri()+"?mode=ro", uri=True, timeout=10)
    try:
        rows = con.execute("SELECT id,stage FROM jobs WHERE stage NOT IN (%s)" % ",".join("?"*len(FINAL)),
                           FINAL).fetchall()
    finally:
        con.close()
    require(not rows, "还有未结束的申请，请先在 AWS 审批或拒绝，等页面显示最终状态 "
            + "、".join(i+" "+s for i, s in rows))


def find(cfg):
    rows = [t for t in cfg["targets"] if t["policy"]["id"] == TARGET]
    require(len(rows) == 1 and rows[0]["enabled"] is True and rows[0].get("pipeline"),
            "需要唯一、已启用且已绑定 AWS 的 "+TARGET)
    check_policy(rows[0]["policy"])
    return rows[0]


def add(title, rows, fields, have, limit):
    rows = [r for r in rows if r["id"] not in have]
    room = limit-len(have)
    print(f"\n{title}　已授权 {len(have)} 项，还可新增 {min(room, len(rows))} 项")
    if room < 1 or not rows or input("输入 y 开始选择，直接回车跳过 ").strip().lower() != "y":
        return []
    return pc.choose("新增"+title, rows, fields, room)


def extend(p, target, opts):
    p = json.loads(json.dumps(p))
    chosen = add("AMI 镜像", opts["images"], ["label", "arch", "id"], p["images"], 25)
    if chosen:
        owners = pc.lookup(target, [i["id"] for i in chosen])
        for image in chosen:
            require(image["id"] in owners, image["id"]+" 已失效或含多条磁盘映射，请换一个镜像")
            p["images"][image["id"]] = dict(label=(pc.clean(image["label"]) or image["id"])[:80],
                                             owner=owners[image["id"]])
    types = [t for t in opts["types"] if matches(r"[a-z0-9-]+\.[a-z0-9]+", t["id"])]
    p["types"] += [t["id"] for t in add("实例规格（vCPU / 内存 GiB / 架构 / 可用区）", types,
                                        ["id", "cpu", "memory", "arch", "zones"], p["types"], 50)]
    keys = [k for k in opts["keys"] if matches(r"[a-zA-Z0-9_.-]{1,100}", k["id"])]
    p["keys"] += [k["id"] for k in add("密钥对", keys, ["id", "type", "fingerprint"], p["keys"], 50)]
    print("\n网络　已授权 VPC", "、".join(p["networks"]))
    if input("输入 y 新增 VPC、子网或安全组，直接回车跳过 ").strip().lower() == "y":
        for n in pc.choose("VPC", pc.available_networks(opts["networks"]), ["label", "cidr", "id"], 25):
            name = pc.clean(n["label"]) or n["id"]
            old = p["networks"].get(n["id"], dict(label=name[:80], subnets=[], groups=[]))
            for k, title, fields in (("subnets", "子网", ["label", "zone", "cidr", "id"]),
                                     ("groups", "安全组", ["label", "id"])):
                old[k] += [r["id"] for r in add(name+" 的"+title, n[k], fields, old[k], 50)]
                require(old[k], name+" 至少需要一个"+title)
            p["networks"][n["id"]] = old
    check_policy(p)
    return p


def template(t):
    built = stack.build(t)
    doc = encode(built)
    require(len(doc) < 51200, "选项过多，模板超过 CloudFormation 上限，请减少本次新增")
    # The aggregate inline policy limit of an IAM role is 10,240 characters.
    rules = built["Resources"]["ApplyRole"]["Properties"]["Policies"]
    require(len(encode(rules)) < 10000, "选项过多，Apply 角色策略超过 IAM 上限，请减少本次新增")
    return doc


def prepare(cfg, before):
    t = find(cfg)
    old = t["policy"]
    target, opts = pc.unpack(pc.load_options())
    require((target["account"], target["region"]) == (old["account"], old["region"]), "06 与现有目标的账号或区域不一致")
    p = extend(old, target, opts)
    require(p != old, "没有新增任何选项，未生成计划")
    print("\n正在用 04 只读身份复核全部授权资源…", flush=True)
    inv = pc.lookup(target, p)
    # An approved image can be older than the latest releases listed by 06.
    known = {i["id"] for i in opts["images"]}
    pc.verify(p, {**opts, "images": opts["images"]+[i for i in inv["images"] if i["id"] not in known]}, inv)
    t["policy"] = p
    doc = template(t)
    print("新增后的授权名单")
    for k in ("images", "types", "keys", "networks"):
        print(" ", k, json.dumps(p[k], ensure_ascii=False))
    up.BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    STAGE.mkdir(mode=0o700, exist_ok=True)
    require(not up.BACKUPS.is_symlink() and not STAGE.is_symlink(), "计划目录异常")
    (STAGE/"stack.json").write_bytes(doc)
    (STAGE/"plan.json").write_bytes(encode(dict(before=before, cfg=cfg)))
    print("\nOK 仅生成计划，页面和 AWS 尚未变化")
    print("新模板", STAGE/"stack.json")
    print("新 PolicyHash", digest(p))
    print("请用新模板更新原堆栈，其余参数保持不变，完成后运行 --install。期间不要提交申请")


def install(paths, old, before):
    require((STAGE/"plan.json").is_file(), "缺少计划，请先运行 --prepare")
    plan = json.loads((STAGE/"plan.json").read_bytes())
    require(plan["before"] == before, "准备计划后配置有变化，请重新 --prepare")
    expected = digest(find(plan["cfg"])["policy"])
    out = input("堆栈达到 UPDATE_COMPLETE 后，输入「输出」中的 PolicyHash ").strip()
    require(out == expected, "PolicyHash 不一致，未安装。请确认堆栈已使用新模板更新")
    idle()
    data = (json.dumps(plan["cfg"], ensure_ascii=False, indent=2)+"\n").encode()
    up.change(paths, old, {**old, "catalog.json": data})
    print("OK 新选项已生效，请在申请页点「刷新资源」")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true", help="选择新增项，生成计划和堆栈模板")
    mode.add_argument("--install", action="store_true", help="堆栈更新完成后启用新选项")
    args = parser.parse_args()
    require(os.geteuid() == 0 and sys.stdin.isatty(), "请在 ECS 交互式终端用 sudo python3 -B 运行")
    os.umask(0o077)
    paths = {"catalog.json": up.CFG, **{k: up.APP/k for k in up.BASE}}
    require(all(f.is_file() and not f.is_symlink() for f in paths.values()), "请核对原安装目录")
    old = {k: f.read_bytes() for k, f in paths.items()}
    before = up.hashes({"catalog.json": old["catalog.json"]})
    idle()
    if args.prepare:
        prepare(json.loads(old["catalog.json"].decode("utf-8-sig")), before)
    else:
        install(paths, old, before)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit("已取消，未启用新选项")
    except (Denied, ValueError, KeyError, OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        sys.exit("STOP "+(str(exc) or type(exc).__name__))
