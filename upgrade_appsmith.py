"""In-place Ec2Request update for an installed v2 API. No AWS or Gitea writes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, Request

import ops

HERE = Path(__file__).resolve().parent
APP = Path("/opt/gitprobe-ec2")
CFG = Path("/etc/gitprobe-ec2/catalog.json")
BACKUPS = Path("/var/backups/gitprobe-ec2-appsmith")
SERVICE = "gitprobe-ec2.service"
BASE = {
    "api.py": "b4858f7a669cc23a35c0fe3b2abfc4e4a0f3bd2a2292408ee21d72706c9da52a",
    "form.html": "45d3b0ba2a3d2942f6aa8c3ff4a27d174ca13600b6bffd5e8a4a246436aa74b0",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def hashes(files):
    return {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}


def plan(old, args):
    c = json.loads(old["catalog.json"].decode("utf-8-sig"))
    require("appsmith_session" not in c, "已经启用 Appsmith 会话模式，请使用 setup_session.py")
    require(c["repo"] == args.repo, "Gitea 仓库与 --repo 不一致")
    selected = [t for t in c["targets"] if t["policy"]["id"] == args.auto_merge]
    require(len(selected) == 1 and selected[0]["enabled"] is True, "找不到唯一已启用的指定目标")
    t = selected[0]
    require(t.get("pipeline") and t.get("inbox") and t["policy"]["users"], "请先完成绑定和申请人配置")
    if args.ssh_port is not None:
        require(1024 <= args.ssh_port <= 65535, "本机端口范围为 1024–65535")
        c.update(appsmith=None, appsmith_ssh_port=args.ssh_port)
        origin = f"http://127.0.0.1:{args.ssh_port}"
    else:
        origin = args.origin
        m = re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::([0-9]{1,5}))?", origin or "")
        require(m and 1 <= int(m[1] or 443) <= 65535, "请填写 Appsmith HTTPS 来源，不含路径和末尾斜杠")
        c["appsmith"] = origin
        c.pop("appsmith_ssh_port", None)
    print("Appsmith 父页面", origin)
    print("Gitea", c["repo"], "目标", args.auto_merge, t["policy"]["region"],
          "auto_merge", t.get("auto_merge", False), "→ True")
    print("授权申请人", ", ".join(t["policy"]["users"]), "流水线", t["pipeline"])
    t["auto_merge"] = True
    result = {"catalog.json": (json.dumps(c, ensure_ascii=False, indent=2) + "\n").encode()}
    before = hashes(old)
    for name in BASE:
        result[name] = (HERE/name).read_bytes()
        require(before[name] == BASE[name] or result[name] == old[name],
                name + " 与已知安装版本不同，停止以保留本机修改")
    compile(result["api.py"], "api.py", "exec")
    return result


def put(path, data):
    if path.read_bytes() == data:
        return
    info = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        f.write(data)
    try:
        if hasattr(os, "chown"):
            os.chown(temp, info.st_uid, info.st_gid)
        temp.chmod(stat.S_IMODE(info.st_mode))
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


class LocalOnly(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def verify(files):
    cfg = json.loads(files["catalog.json"].decode("utf-8-sig"))
    origin = cfg.get("appsmith") or "'none'"
    if cfg.get("appsmith_ssh_port"):
        origin = "http://127.0.0.1:" + str(cfg["appsmith_ssh_port"])
    op = build_opener(ProxyHandler({}), LocalOnly())
    base = "http://127.0.0.1:9182"
    page = Request(base+"/")
    expected = files["form.html"].replace(b"\r\n",b"\n")
    if cfg.get("appsmith_session"):
        origin = "'self'"
        host = cfg["appsmith_session"]["origin"].split("://",1)[1]
        page = Request(base+"/gitprobe-ec2/",headers={"Host":host})
        head,tail=expected.split(b'<section id="login"',1)
        expected=head+tail.split(b"</section>",1)[1]
    for _ in range(30):
        try:
            with op.open(base+"/health", timeout=2) as response:
                require(json.load(response).get("ok") is True, "health")
            with op.open(page, timeout=2) as response:
                csp = response.headers.get("Content-Security-Policy", "")
                require("frame-ancestors " + origin in [d.strip() for d in csp.split(";")], "CSP")
                require(response.read().replace(b"\r\n", b"\n") == expected, "HTML")
            print("OK 9182 /health、正式表单和 frame-ancestors", origin)
            return
        except (OSError, ValueError):
            time.sleep(1)
    raise RuntimeError("9182 健康检查、表单或内嵌来源检查失败")


def install(paths, files):
    for name in ("api.py", "form.html", "catalog.json"):
        put(paths[name], files[name])
    subprocess.run(["systemctl", "restart", SERVICE], check=True, timeout=120)
    verify(files)


def change(paths, old, new):
    if old == new:
        verify(new)
        print("配置已一致，无需重启")
        return
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not BACKUPS.is_symlink() and (os.name != "posix" or not BACKUPS.stat().st_mode & 0o077), "请检查备份目录权限")
    folder = Path(tempfile.mkdtemp(prefix="ec2-", dir=BACKUPS))
    for name, data in old.items():
        (folder/name).write_bytes(data)
    (folder/"after.json").write_text(json.dumps(hashes(new)), encoding="utf8")
    print("备份", folder)
    require(all(p.read_bytes() == old[k] for k, p in paths.items()), "检测到并发修改，请重新检查")
    try:
        install(paths, new)
    except (Exception, KeyboardInterrupt):
        with ops.shield():
            print("部署检查失败，正在恢复升级前的三个文件")
            install(paths, old)
            print("已恢复旧版本")
        raise
    print("回滚命令  sudo python3 -B upgrade_appsmith.py --rollback", folder.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ssh-port", type=int, help="浏览器本机 SSH 转发的 Appsmith 端口")
    group.add_argument("--origin", help="正式 Appsmith HTTPS 来源")
    group.add_argument("--rollback", metavar="BACKUP_ID")
    parser.add_argument("--repo")
    parser.add_argument("--auto-merge", metavar="TARGET")
    parser.add_argument("--install", action="store_true", help="执行本机升级，不修改 AWS EnableApply")
    args = parser.parse_args()
    require(os.geteuid() == 0, "请使用 sudo python3 -B")
    with ops.exclusive():
        execute(args)


def execute(args):
    paths = {"catalog.json": CFG, **{name: APP/name for name in BASE}}
    require(all(p.is_file() and not p.is_symlink() for p in paths.values()), "未找到标准安装文件或检测到符号链接")
    old = {name: p.read_bytes() for name, p in paths.items()}
    if args.rollback:
        require(not (args.install or args.repo or args.auto_merge), "--rollback 请单独使用")
        require(re.fullmatch(r"ec2-[a-z0-9_]+", args.rollback), "备份编号无效")
        folder = BACKUPS/args.rollback
        require(not folder.is_symlink() and folder.is_dir(), "备份目录不存在")
        require(hashes(old) == json.loads((folder/"after.json").read_text()), "升级后文件已被修改，拒绝覆盖")
        new = {k: (folder/k).read_bytes() for k in old}
    else:
        require(args.repo and args.auto_merge, "请指定 --repo 和 --auto-merge 目标")
        for unit in (SERVICE, "gitprobe-ec2-upload.service"):
            subprocess.run(["systemctl", "is-active", "--quiet", unit], check=True)
        new = plan(old, args)
        verify(old)
        if not args.install:
            print("只读预检完成。加 --install 才会备份、应用并重启 9182")
            return
    change(paths, old, new)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit("STOP " + str(error))
