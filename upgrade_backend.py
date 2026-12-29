"""Upgrade both installed services (9182, 9183). No AWS or Gitea writes.

The first run accepts b99a629 and de1cb1e, later runs accept the version that this script installed last.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler

import ops
import upgrade_appsmith as up
from upgrade_appsmith import require, hashes

HERE = Path(__file__).resolve().parent
APP = Path("/opt/gitprobe-ec2")
CFG = Path("/etc/gitprobe-ec2/catalog.json")
STATES = [Path("/var/lib/gitprobe-ec2/jobs.sqlite"), Path("/var/lib/gitprobe-ec2-upload/jobs.sqlite")]
SERVICES = ("gitprobe-ec2-upload.service", "gitprobe-ec2.service")
BASE = {
    "common.py": "be12914704374129b578df3942377fa1cfc55712cfafda5ad3b68831ef49dc7b",
    "git_endpoint.py": "40264a305109234ff27d44188a51409a3d374e8a25b2023c702477a1e7d1aff9",
    "policy.py": "c3920432a31fefb0578c2822ced19d1b99fcfe8b57a344d25b10d0cf85eb26bd",
    "api.py": "746fc3acc8df32cb95c4ee03def96fc80b2b608bbe7f3204bbd15d3ba2aa4389",
    "upload.py": "be7c6112c6cfd38768558c15f22e6ee00f39c5caf82a8824e8ef68fd6de73fb4",
    "form.html": "71a47f8961d28a9200d32b622c10e173ec9d410bf6bfae5358da6094259e4268",
    "admin.py": "2beb0098897dcf7d6c907c3afec885b5e35b2e91af859f7064a7891fe66f011f",
    "preflight.py": "724ecb2103b564342c23fa451f04a6b4ab4d4c4f22bc4ac47088acf62c0a8bfa",
    "stack.py": "63c09f3fafc2f0d4cdc0be6447751a225442b1d95f74aa01360a943ee4bbda4f",
    "runner.py": "4252fb1523116e2900d168b9edbf0ceb9b7498f1429a703693fbfada1fe5885d",
    "main.tf": "bcb46ab6d61c94fb7219525a567fca389edc628df232377744293caadba4478f",
    "requirements.txt": "aad3f86af13842e6d65e2472f763fe102d1979028e72ae67a7d173fe12af9a29",
    "appsmith.py": "c3e94b4b4465bd91fe58ccc0394720016cbac538ab7f24599099ae03e548d15a",
}
# main at de1cb1e. A server may hold these for some files only: enable_account_options.py
# replaced policy, live_options, api and form, and left stack and runner as they were.
NEWER = {
    "policy.py": "da84cca223adbcfe582daace13251c4f3bf65a9d1319601d074da702bafb265f",
    "form.html": "9cd5d05a61a2ddbc0d74f01967c74f94a01610a5d31f3b27a5e0581c5bf95f49",
    "stack.py": "a9f11be1bfce66becb2300e9feb375af2e31a2eaf7ae67912129685139ce8294",
    "runner.py": "bb44d60fb368b48b063c8e8000d804867a19ec37dca8865215e50e7466c4098f",
    "live_options.py": "197fb861c96753db93518b4349e9547c23f541b1f27d6d374b91fe21a96e960b",
}
# Same code as BASE apart from one comment. Hosts installed before 2026-12-28 still have it.
EARLIER = {
    "git_endpoint.py": "0b8ef0f0f12a94a51affd2951d6cf21f82b56e486248f6ac5bb2a4e4e501ce89",
}
ADDED = ("live_options.py", "ops.py", "resources.py", *sorted("products/"+f.name for f in (HERE/"products").glob("*.py")))
PROFILES = ("query.config", "upload.config")
CURRENT = "backend-current"  # Name of the backup made by the latest upgrade.


def installed(app, extra=()):
    """Program files that exist now. extra names files of an earlier version."""
    found = {"products/"+f.name for f in (app/"products").glob("*.py")}
    files = {}
    for name in sorted({*BASE, *ADDED, *extra, *found}):
        f = app/name
        require(not f.is_symlink() and not f.parent.is_symlink(), "检测到符号链接 "+name)
        if f.is_file():
            files[name] = f.read_bytes()
    return files


def latest():
    """Folder and manifest of the latest upgrade, or (None, None)."""
    mark = up.BACKUPS/CURRENT
    if not mark.is_file():
        return None, None
    folder = saved(mark.read_text(encoding="ascii").strip())
    return folder, json.loads((folder/"manifest.json").read_bytes())


def saved(name):
    require(re.fullmatch(r"backend-[a-z0-9_]+", name) and name != CURRENT, "备份编号无效")
    folder = up.BACKUPS/name
    require(folder.is_dir() and not folder.is_symlink(), "备份目录不存在")
    return folder


def state(folder, value):
    ops.replace(folder/"state", value.encode(), 0o600)


def plan(app):
    folder, last = latest()
    if last:
        now = (folder/"state").read_text(encoding="ascii")
        require(now in ("done", "restored"), "上次操作没有完成 "+now+"，请先恢复  sudo python3 -B upgrade_backend.py --rollback "+folder.name)
    if last and now == "done":
        known = {name: {value} for name, value in last["after"].items()}
    else:
        known = {}
        # After a rollback the installed files are those saved before that upgrade.
        for files in (BASE, NEWER, EARLIER, last["before"] if last else {}):
            for name, value in files.items():
                known.setdefault(name, set()).add(value)
    old = installed(app, known)
    new = {name: (HERE/name).read_bytes() for name in (*BASE, *ADDED)}
    have = hashes(old)
    for name in known:
        # live_options.py was not installed by the older version.
        require(name in old or (known[name] == {NEWER.get(name)} and name not in BASE), "缺少已安装文件 "+name)
    if old != new:
        for name in old:
            require(have[name] in known.get(name, ()), name+" 与上次安装的版本不同，停止以保留服务器上的修改")
    for name, data in new.items():
        if name.endswith(".py"):
            compile(data, name, "exec")
    return old, new


def place(app, files, names):
    """Make the installed set match files. names lists every file that may be present."""
    require(files and set(BASE) <= set(files), "文件清单不完整，未修改")
    (app/"products").mkdir(mode=0o755, exist_ok=True)
    # New modules first, so a restart in between never meets a missing import.
    for name in sorted(files, key=lambda n: n in BASE):
        f = app/name
        if f.is_file():
            up.put(f, files[name])
        else:
            ops.replace(f, files[name])
    for name in set(names)-set(files):
        (app/name).unlink(missing_ok=True)
    folder = app/"products"
    if not any(n.startswith("products/") for n in files):
        shutil.rmtree(folder/"__pycache__", ignore_errors=True)
        try:
            folder.rmdir()
        except OSError:
            # A leftover file here is harmless and must not stop the services from starting.
            print("目录未清空，可稍后手动核对", folder)


def services(action, units):
    subprocess.run(["systemctl", action, *units], check=True, timeout=180)


def paused():
    """True when an administrator stopped the delivery service. A crashed one reports failed or activating."""
    r = subprocess.run(["systemctl", "is-active", SERVICES[0]], stdout=subprocess.PIPE, timeout=20)
    return r.stdout.strip() == b"inactive"


def restart(files, units=SERVICES):
    for unit in units:
        subprocess.run(["systemctl", "restart", unit], check=True, timeout=120)
    up.verify({"form.html": files["form.html"], "catalog.json": CFG.read_bytes()})
    if SERVICES[0] not in units:
        subprocess.run(["systemctl", "is-active", "--quiet", *units], check=True)
        return
    for _ in range(20):
        try:
            # Any HTTP answer proves the delivery service loaded. This path has no action.
            build_opener(ProxyHandler({})).open("http://127.0.0.1:9183/", timeout=2)
        except HTTPError as e:
            require(e.code == 404, "9183 返回异常状态")
            break
        except OSError:
            time.sleep(1)
    else:
        raise RuntimeError("9183 未启动，请查看 journalctl -u gitprobe-ec2-upload")
    for unit in SERVICES:
        subprocess.run(["systemctl", "is-active", "--quiet", unit], check=True)
    print("OK 9182 和 9183 运行正常")


def backup(old, new):
    up.BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not up.BACKUPS.is_symlink() and (os.name != "posix" or not up.BACKUPS.stat().st_mode & 0o077), "请检查备份目录权限")
    folder = Path(tempfile.mkdtemp(prefix="backend-", dir=up.BACKUPS))
    config = {f.name: f.read_bytes() for f in (CFG, *(CFG.parent/n for n in PROFILES)) if f.is_file()}
    for kind, files in (("files", old), ("config", config)):
        for name, data in files.items():
            (folder/kind/name).parent.mkdir(parents=True, exist_ok=True)
            (folder/kind/name).write_bytes(data)
    for f in STATES:
        if f.is_file():
            with closing(sqlite3.connect(f)) as src, closing(sqlite3.connect(folder/(f.parent.name+".sqlite"))) as dst:
                src.backup(dst)
    ops.replace(folder/"manifest.json", json.dumps(dict(before=hashes(old), after=hashes(new), config=hashes(config))).encode(), 0o600)
    read_backup(folder)
    return folder


def read_backup(folder):
    """Return the saved files only if every one of them is still intact."""
    m = json.loads((folder/"manifest.json").read_bytes())
    out = []
    for kind, want in (("files", m["before"]), ("config", m["config"])):
        for name in want:
            require((folder/kind/name).is_file(), "备份缺少文件 "+name+"，未修改")
        data = {name: (folder/kind/name).read_bytes() for name in want}
        require(hashes(data) == want, "备份文件已损坏，未修改")
        out.append(data)
    require(set(BASE) <= set(m["before"]) and CFG.name in m["config"], "备份清单不完整，未修改")
    return m, *out


def install(app, old, new):
    folder = backup(old, new)
    print("备份", folder)
    names = {*old, *new}
    state(folder, "installing")
    ops.replace(up.BACKUPS/CURRENT, folder.name.encode(), 0o600)
    try:
        place(app, new, names)
        restart(new)
    except (Exception, KeyboardInterrupt):
        with ops.shield():
            print("检查失败，正在恢复旧版本")
            place(app, old, names)
            restart(old)
            state(folder, "restored")
            print("已恢复旧版本")
        raise
    state(folder, "done")
    print("回滚命令  sudo python3 -B upgrade_backend.py --rollback", folder.name)


def record():
    """Remember a version that is already installed, so that a later upgrade can recognise it."""
    old, new = plan(APP)
    require(old == new, "已安装文件与本项目不同，请使用 --install")
    if latest()[0] is None:
        folder = backup(old, new)
        state(folder, "done")
        ops.replace(up.BACKUPS/CURRENT, folder.name.encode(), 0o600)
    print("已记录当前安装版本")


def unfinished(before, current):
    """Requests that the old catalog could no longer finish."""
    old = {t["policy"]["id"]: t["policy"] for t in before["targets"] if t["enabled"] is True}
    now = {t["policy"]["id"]: t["policy"] for t in current["targets"]}
    access = ops.grants(before)
    out = []
    if not STATES[0].is_file():
        return out
    with closing(sqlite3.connect(STATES[0])) as c:
        rows = c.execute("""SELECT id,owner,ticket,stage FROM jobs WHERE stage NOT IN
                            ('closed','done','failed','review_failed','blocked')""").fetchall()
    for rid, owner, ticket, stage in rows:
        t = json.loads(ticket)
        email = owner.removeprefix("appsmith:")
        user, targets = access.get(email, (None, ()))
        lost = owner.startswith("appsmith:") and (t["target"] not in targets or t["user"] != user)
        if t["target"] not in old or old[t["target"]] != now.get(t["target"]) or lost:
            out.append(rid+" "+t["target"]+" "+stage)
    return out


def unconfirmed():
    """Uploads that may have reached S3 without a recorded version. Older versions do not know this table."""
    out = set()
    for f in STATES[1:]:
        if f.is_file():
            with closing(sqlite3.connect(f)) as c:
                if c.execute("SELECT 1 FROM sqlite_master WHERE name='attempts'").fetchone():
                    out |= {row[0] for row in c.execute("SELECT id FROM attempts")}
    return out


def regained(before, current):
    """Access that was withdrawn after the upgrade and would come back."""
    def effective(cfg):
        on = {t["policy"]["id"]: t["policy"].get("users", ()) for t in cfg["targets"] if t["enabled"] is True}
        return {(email, user, target) for email, (user, targets) in ops.grants(cfg).items()
                for target in targets if user in on.get(target, ())}
    return sorted(" ".join(row) for row in effective(before)-effective(current))


def rollback(app, name, ask=input):
    folder = saved(name)
    last = latest()[0]
    require(last is None or last == folder, "只能回滚最近一次升级 "+(last.name if last else ""))
    m, old, config = read_backup(folder)
    now = installed(app, {*m["before"], *m["after"]})
    # Files of either version are fine: an interrupted run leaves a mixture.
    for f, digest in hashes(now).items():
        require(digest in (m["before"].get(f), m["after"].get(f)), f+" 在升级后被修改，拒绝覆盖")
    paths = {f: CFG.parent/f for f in config}
    current = CFG.read_bytes()
    # The catalog goes last: it names the profiles, so they must be in place before it.
    changed = sorted((f for f, path in paths.items() if not path.is_file() or path.read_bytes() != config[f]),
                     key=lambda f: f == CFG.name)
    before, after = (json.loads(x.decode("utf-8-sig")) for x in (config[CFG.name], current))

    def settled():
        rows = unfinished(before, after)
        require(not rows, "以下申请在旧配置中无法继续，请先处理完成  "+"；".join(rows))
    asked = unconfirmed()
    if changed:
        settled()
        print("将恢复升级前的配置", " ".join(changed))
        print("这些配置在升级后有修改，例如新增的账号或授权。旧版本不支持新格式，回滚会恢复升级前的内容")
        ids = [{t["policy"]["id"] for t in x["targets"]} for x in (before, after)]
        print("将移除的目标", " ".join(sorted(ids[1]-ids[0])) or "无")
        print("将恢复的旧授权", "；".join(regained(before, after)) or "无")
    if asked:
        print("以下申请的上传结果未确认，旧版本可能再上传一次。一次性回执会阻止重复创建，请在 AWS 核对  "+" ".join(sorted(asked)))
    if changed or asked:
        require(ask("确认恢复请输入 RESTORE ").strip() == "RESTORE", "已取消")
    again = "sudo python3 -B upgrade_backend.py --rollback "+folder.name
    with ops.shield():
        # Everything that can fail without touching the services comes first.
        if (folder/"state").read_text(encoding="ascii") != "rolling":
            (folder/"after").mkdir(exist_ok=True)
            for f, path in paths.items():
                if path.is_file():
                    (folder/"after"/f).write_bytes(path.read_bytes())
            # Kept for a repeated run, which finds both services stopped by this one.
            ops.replace(folder/"paused", b"1" if paused() else b"0", 0o600)
        units = SERVICES[1:] if (folder/"paused").read_bytes() == b"1" else SERVICES
        try:
            # No request may arrive between the last check and the restore.
            services("stop", SERVICES)
            if changed:
                settled()
            require(unconfirmed() <= asked, "刚有新的上传未确认，请稍后重新执行  "+again)
            state(folder, "rolling")
        except BaseException:
            print("回滚没有开始，程序和配置未修改，正在恢复服务")
            services("start", units)
            raise
        try:
            for f in changed:
                up.put(paths[f], config[f]) if paths[f].is_file() else ops.replace(paths[f], config[f])
            place(app, old, {*now, *m["after"]})
            restart(old, units)
        except BaseException:
            print("回滚没有完成，服务可能处于停止状态。排除原因后重新执行  "+again)
            raise
        state(folder, "restored")
        print("已回滚。申请记录保留，未改动数据库")
        if units != SERVICES:
            print("9183 在回滚前已暂停，现在保持暂停。恢复投递  sudo systemctl start gitprobe-ec2-upload")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="只核对，不修改")
    group.add_argument("--install", action="store_true")
    group.add_argument("--rollback", metavar="BACKUP_ID")
    group.add_argument("--record", action="store_true", help="全新安装后记录版本，供以后升级核对")
    args = parser.parse_args()
    require(os.geteuid() == 0, "请使用 sudo python3 -B")
    os.umask(0o022)
    with ops.exclusive():
        execute(args)


def execute(args):
    if args.rollback:
        rollback(APP, args.rollback)
        return
    if args.record:
        record()
        return
    for unit in SERVICES:
        subprocess.run(["systemctl", "is-active", "--quiet", unit], check=True)
    old, new = plan(APP)
    changed = [name for name in new if old.get(name) != new[name]]
    print("将更新", " ".join(changed) or "无，已是新版本")
    if args.check or not changed:
        print("只读核对通过，未修改")
        return
    install(APP, old, new)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, sqlite3.Error, subprocess.SubprocessError, KeyboardInterrupt, EOFError) as error:
        raise SystemExit("STOP " + (str(error) or "已中断"))
