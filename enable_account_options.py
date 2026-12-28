"""Switch the live HK target from a fixed list to every eligible resource of the account.

--prepare writes a plan and a stack template only. --install needs the PolicyHash
of the updated stack. Nothing here writes to AWS or Gitea."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

import prepare_catalog as pc
import stack
import upgrade_appsmith as up
from policy import Denied, check_policy, digest, encode, require

TARGET = "hk-test"
STAGE = up.BACKUPS/"account-plan"
DATABASE = Path("/var/lib/gitprobe-ec2/jobs.sqlite")
FINAL = ("closed", "done", "failed", "review_failed", "blocked")
UNITS = (up.SERVICE, "gitprobe-ec2-upload.service")
CODE = ("policy.py", "live_options.py", "api.py", "form.html")
# Files published with the 8890 entry. Anything else was edited on this host.
KNOWN = {
    "policy.py": "c3920432a31fefb0578c2822ced19d1b99fcfe8b57a344d25b10d0cf85eb26bd",
    "api.py": "746fc3acc8df32cb95c4ee03def96fc80b2b608bbe7f3204bbd15d3ba2aa4389",
    "form.html": "71a47f8961d28a9200d32b622c10e173ec9d410bf6bfae5358da6094259e4268",
}

# Runs the new code from stdin as the read-only 04 identity, before anything is installed.
CHECK = """
import json, sys, types
target, data = json.load(sys.stdin)
sys.path.insert(0, "/opt/gitprobe-options-hk")
for name in ("policy", "live_options"):
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(data["code"][name], module.__dict__)
from hk06 import ACCOUNT, REGION, connect
from botocore.exceptions import ClientError
import policy
try:
    policy.require((target["account"], target["region"]) == (ACCOUNT, REGION), "06 部署目标不一致")
    inv = policy.inventory(connect(), data["policy"])
    print(json.dumps({"result": {**{k: len(inv[k]) for k in ("networks", "images", "types", "keys")},
                                 "skipped": inv["skipped"]}}))
except ClientError as exc:
    print(json.dumps({"error": exc.operation_name + " " + exc.response["Error"]["Code"]}))
except policy.Denied as exc:
    print(json.dumps({"error": str(exc)}))
"""


def paths():
    return {"catalog.json": up.CFG, **{k: up.APP/k for k in CODE}}


def current():
    files = {}
    for k, f in paths().items():
        require(not f.is_symlink() and (f.is_file() or (k == "live_options.py" and not f.exists())), "请核对原安装文件 "+str(f))
        if f.exists():
            files[k] = f.read_bytes()
    return files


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
    return rows[0]


def prepare(old):
    new = {k: (up.HERE/k).read_bytes() for k in CODE}
    for k, value in KNOWN.items():
        require(old[k] == new[k] or up.hashes({k: old[k]})[k] == value, k+" 与本项目安装版本不同，停止以保留本机修改")
    cfg = json.loads(old["catalog.json"].decode("utf-8-sig"))
    t = find(cfg)
    require("scope" not in t["policy"], "已经显示账号内全部选项，无需重复升级")
    check_policy(t["policy"])
    p = t["policy"] = dict(t["policy"], scope="account", images={}, networks={}, types=[], keys=[])
    check_policy(p)
    print("正在用只读身份查询全部可用资源，最多等待 120 秒…", flush=True)
    start = time.monotonic()
    found = pc.lookup(dict(account=p["account"], region=p["region"]), dict(policy=p, code={
        "policy": new["policy.py"].decode(), "live_options": new["live_options.py"].decode()}), CHECK)
    print("页面将显示 {networks} 个 VPC / {keys} 个密钥对 / {images} 个镜像 / {types} 个规格".format(**found),
          "，查询用时 %.0f 秒" % (time.monotonic()-start))
    for n in found["skipped"]:
        print("不可选的 VPC", pc.clean(n["label"]), n["id"], n["why"])
    doc = encode(stack.build(t))
    require(len(doc) < 51200, "模板过大，未生成计划")
    up.BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    STAGE.mkdir(mode=0o700, exist_ok=True)
    require(not up.BACKUPS.is_symlink() and not STAGE.is_symlink(), "计划目录异常")
    (STAGE/"stack.json").write_bytes(doc)
    (STAGE/"plan.json").write_bytes(encode(dict(before=up.hashes(old), code=up.hashes(new), cfg=cfg)))
    print("OK 仅生成计划，页面和 AWS 尚未变化")
    print("新模板", STAGE/"stack.json")
    print("新 PolicyHash", digest(p))
    print("请用新模板更新原堆栈，其余参数保持不变，完成后运行 --install。期间不要提交申请")


def write(files):
    for k, data in files.items():
        f = paths()[k]
        if f.exists():
            up.put(f, data)
        else:
            f.write_bytes(data)
            f.chmod(0o644)
    for k in set(CODE)-set(files):
        paths()[k].unlink(missing_ok=True)  # Only live_options.py, added by this upgrade.
    subprocess.run(["systemctl", "restart", *UNITS], check=True, timeout=120)
    up.verify(files)
    for unit in UNITS:
        subprocess.run(["systemctl", "is-active", "--quiet", unit], check=True, timeout=15)


def install(old):
    require((STAGE/"plan.json").is_file(), "缺少计划，请先运行 --prepare")
    plan = json.loads((STAGE/"plan.json").read_bytes())
    new = {k: (up.HERE/k).read_bytes() for k in CODE}
    require(plan["before"] == up.hashes(old) and plan["code"] == up.hashes(new), "准备计划后配置或代码有变化，请重新 --prepare")
    out = input("堆栈达到 UPDATE_COMPLETE 后，输入「输出」中的 PolicyHash ").strip()
    require(out == digest(find(plan["cfg"])["policy"]), "PolicyHash 不一致，未安装。请确认堆栈已使用新模板更新")
    idle()
    new["catalog.json"] = (json.dumps(plan["cfg"], ensure_ascii=False, indent=2)+"\n").encode()
    folder = Path(tempfile.mkdtemp(prefix="account-", dir=up.BACKUPS))
    for k, data in old.items():
        (folder/k).write_bytes(data)
    (folder/"after.json").write_text(json.dumps(up.hashes(new)), encoding="utf8")
    print("备份", folder)
    try:
        write(new)
    except (Exception, KeyboardInterrupt):
        print("安装检查失败，正在恢复原文件")
        write(old)
        print("已恢复旧版本，AWS 堆栈仍是新模板，请重新 --install 或恢复原模板")
        raise
    (STAGE/"installed").write_text(folder.name, encoding="ascii")
    print("OK 页面已改为显示账号内全部可用选项，请刷新申请页")


def rollback(old):
    marker = STAGE/"installed"
    require(marker.is_file(), "没有可回滚的安装记录")
    folder = up.BACKUPS/marker.read_text(encoding="ascii")
    require(up.hashes(old) == json.loads((folder/"after.json").read_bytes()), "安装后文件另有修改，拒绝覆盖，请核对 "+str(folder))
    write({k: (folder/k).read_bytes() for k in paths() if (folder/k).is_file()})
    marker.unlink()
    print("OK 已恢复原固定名单。请确认 AWS 堆栈也已恢复原模板，否则新申请会校验失败")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true", help="查询并生成计划和堆栈模板")
    mode.add_argument("--install", action="store_true", help="堆栈更新完成后启用")
    mode.add_argument("--rollback", action="store_true", help="恢复安装前的程序和配置")
    args = parser.parse_args()
    require(os.geteuid() == 0, "请使用 sudo python3 -B 运行")
    os.umask(0o077)
    old = current()
    idle()
    (prepare if args.prepare else install if args.install else rollback)(old)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit("已取消")
    except (Denied, ValueError, KeyError, OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        sys.exit("STOP "+(str(exc) or type(exc).__name__))
