"""Enable Appsmith CE session authentication for an existing EC2 target."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.request import build_opener, ProxyHandler

from policy import check_policy, digest, encode, Denied
import stack
import upgrade_appsmith as up
from upgrade_appsmith import require

COMPOSE = "/opt/gitprobe-appsmith/compose.yaml"
STAGE = Path("/var/backups/gitprobe-ec2-appsmith/session-plan")
PREVIOUS = {
    "api.py": "b37b90929b5ad9b29f757b0fd8e15cb122140962d9f311d765a10bca9d310d82",
    "form.html": "1c14a925ddd1c13a9cf584725053b7c82771e4f03864aa3d86142f64208f1b09",
}


def docker_port():
    address = subprocess.check_output(
        ["docker","compose","-f",COMPOSE,"port","appsmith","80"], text=True,timeout=15).strip()
    m = re.fullmatch(r"(?:0\.0\.0\.0|127\.0\.0\.1):(\d+)", address)
    require(m and 0 < int(m[1]) <= 65535, "无法确认 Appsmith 本机映射，请检查 compose port appsmith 80")
    port = int(m[1])
    op = build_opener(ProxyHandler({}), up.LocalOnly())
    with op.open("http://127.0.0.1:%d/api/v1/health" % port, timeout=6) as r:
        require(r.status==200 and "json" in r.headers.get("Content-Type","").lower(),
                "无法确认本机 Appsmith 健康接口")
    return port


def configure(c, alias, origin, port, entries):
    origin = origin.strip().lower().removesuffix("/")
    match = re.fullmatch(r"(https?)://[a-z0-9.-]+(?::([0-9]{1,5}))?",origin)
    require(match and 0 < int(match[2] or 80) <= 65535, "请填浏览器中 Appsmith 的协议与域名，去掉页面路径")
    require(not ((match[1]=="https" and match[2]=="443") or (match[1]=="http" and match[2]=="80")),
            "请省略默认端口")
    rows = [t for t in c["targets"] if t["policy"]["id"]==alias and t["enabled"] is True]
    require(len(rows)==1, "部署目标必须唯一且已启用")
    t = rows[0]
    require(t.get("pipeline") and t.get("inbox"), "请先绑定 AWS")
    p = t["policy"]
    check_policy(p)
    old_hash = digest(p)
    old = c.get("appsmith_session",{})
    require(old.get("target",alias)==alias, "请核对已有会话模式的目标")
    users = {}
    for entry in entries:
        email,sep,user = entry.strip().partition("=")
        email = email.strip().lower()
        user = user.strip()
        require(sep and re.fullmatch(r"[a-z0-9._+-]+@[a-z0-9.-]+",email)
                and re.fullmatch(r"[a-zA-Z0-9._@-]{1,80}",user), "每行填 Appsmith邮箱=唯一申请人标识")
        require(email not in users and user.lower() not in {s.lower() for s in users.values()},
                "每个 Appsmith 邮箱必须对应独立的申请人标识，不能多人共用")
        for prev,principal in old.get("users",{}).items():
            require((prev==email)==(principal==user), "禁止将现有申请人标识转交其他账号")
        users[email] = user
        if user not in p["users"]:
            require(user.lower() not in {x.lower() for x in p["users"]}, "请核对申请人标识大小写")
            p["users"].append(user)
    require(users, "请至少授权一个账号")
    check_policy(p)
    c.update(appsmith=None,appsmith_session=dict(target=alias,origin=origin,port=port,users=users))
    c.pop("appsmith_ssh_port",None)
    t["auto_merge"]=True
    return t,old_hash!=digest(p)


def prepare(cfg, args, port):
    print("Appsmith Docker 端口", port, "申请仓库",cfg["repo"])
    rows = [t for t in cfg["targets"] if t["policy"]["id"]==args.target]
    require(len(rows)==1,"目标不存在或重复")
    print("现有 AWS 策略申请人",rows[0]["policy"]["users"])
    print("当前会话映射",cfg.get("appsmith_session",{}).get("users",{}))
    origin=input("输入现在访问 Appsmith 的完整来源，如 https://加真实域名，不带 /app/ 路径\n").strip()
    if origin.lower().startswith("http://"):
        print("注意：HTTP 不加密登录会话，多人正式使用请在反向代理启用 HTTPS。")
    print("输入完整授权名单，每行 Appsmith登录邮箱=唯一申请人标识。必须包含等号，留空行结束。")
    if rows[0]["policy"]["users"]:
        print("例如 本人实际登录邮箱="+rows[0]["policy"]["users"][0]+"（仅限该标识的原授权人）")
    print("未列出的账号不再授权。不要输入密码、Cookie 或任何密钥。")
    entries=[]
    while True:
        line=input().strip()
        if not line:
            break
        entries.append(line)
    t,changed=configure(cfg,args.target,origin,port,entries)
    session=cfg["appsmith_session"]
    print("将关闭旧个人凭证接口，仅启用 Appsmith 会话。目标", args.target, "自动合并 True")
    print("授权",session["users"])
    doc=encode(stack.build(t)) if changed else None
    if changed:
        require(len(doc)<51200, "模板过大，未生成计划")
    up.BACKUPS.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(not up.BACKUPS.is_symlink() and (os.name!="posix" or not up.BACKUPS.stat().st_mode & 0o077), "需要私有备份目录")
    STAGE.mkdir(mode=0o700,exist_ok=True)
    require(not STAGE.is_symlink(), "计划目录异常")
    if changed:
        (STAGE/"stack.json").write_bytes(doc)
        print("有新增授权标识。先使用新模板更新原堆栈，保持其他参数不变。模板",STAGE/"stack.json")
        print("新 PolicyHash",digest(t["policy"]))
    else:
        (STAGE/"stack.json").unlink(missing_ok=True)
        print("已复用现有策略，无需修改 AWS。")
    return changed


def main():
    p=argparse.ArgumentParser(description=__doc__)
    cmd=p.add_mutually_exclusive_group(required=True)
    cmd.add_argument("--prepare",action="store_true")
    cmd.add_argument("--install",action="store_true")
    p.add_argument("--target",default="hk-test")
    p.add_argument("--repo",required=True)
    args=p.parse_args()
    require(os.geteuid()==0, "请使用 sudo python3 -B")
    os.umask(0o077)
    for unit in (up.SERVICE, "gitprobe-ec2-upload.service"):
        subprocess.run(["systemctl","is-active","--quiet",unit],check=True)
    paths={"catalog.json":up.CFG, **{k:up.APP/k for k in up.BASE}}
    require(all(f.is_file() and not f.is_symlink() for f in paths.values()),"请核对原安装目录")
    old={k:f.read_bytes() for k,f in paths.items()}
    before=up.hashes(old)
    files={k:(up.HERE/k).read_bytes() for k in up.BASE}
    for k in files:
        require(before[k] in (up.BASE[k],PREVIOUS[k]) or old[k]==files[k],k+" 与本项目标准安装版本不同")
    compile(files["api.py"],"api.py","exec")
    cfg=json.loads(old["catalog.json"].decode("utf-8-sig"))
    require(cfg["repo"]==args.repo, "仓库不匹配，请核对 --repo")
    port=docker_port()
    up.verify(old)
    if args.prepare:
        changed=prepare(cfg,args,port)
        (STAGE/"plan.json").write_bytes(encode(dict(before=before,files=up.hashes(files),cfg=cfg,changed=changed)))
        print("准备完成，仅生成服务器上的待部署文件，未重启、未写入 Git 或 AWS。")
        print("计划中的控件 URL",cfg["appsmith_session"]["origin"]+"/gitprobe-ec2/")
        return
    require((STAGE/"plan.json").is_file(),"缺少计划，先正确完成 --prepare，未执行安装")
    plan=json.loads((STAGE/"plan.json").read_bytes())
    cfg=plan["cfg"]
    sc=cfg["appsmith_session"]
    require(before==plan["before"] and up.hashes(files)==plan["files"] and sc["port"]==port
            and sc["target"]==args.target and cfg["repo"]==args.repo, "配置或代码发生变化，请重新 --prepare")
    if plan["changed"]:
        t=next(t for t in cfg["targets"] if t["policy"]["id"]==args.target)
        out=input("请在 AWS 原堆栈达到 UPDATE_COMPLETE 后输入输出项 PolicyHash，其他输入取消\n")
        require(out.strip()==digest(t["policy"]),"PolicyHash 不一致，未安装")
    files["catalog.json"]=(json.dumps(cfg,ensure_ascii=False,indent=2)+"\n").encode()
    up.change(paths,old,files)
    print("Ec2Request URL",sc["origin"]+"/gitprobe-ec2/")


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError,EOFError,Denied) as e:
        raise SystemExit("STOP "+str(e))
