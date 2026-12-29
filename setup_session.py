"""Authorize Appsmith CE accounts for one target. Run again with --target for each AWS account."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.request import build_opener, ProxyHandler

import ops
from policy import digest, encode, Denied
import products
import upgrade_appsmith as up
from upgrade_appsmith import require

COMPOSE = "/opt/gitprobe-appsmith/compose.yaml"
STAGE = Path("/var/backups/gitprobe-ec2-appsmith/session-plan")


def stage(alias):
    """Each target has its own plan, so preparing one never replaces another."""
    require(re.fullmatch(r"[a-z][a-z0-9-]{0,30}",alias), "目标标识无效")
    return STAGE/alias


def bind(cfg, alias):
    """What a plan was prepared for. Compared again before it is installed."""
    p = next(t for t in cfg["targets"] if t["policy"]["id"]==alias)["policy"]
    return dict(target=alias,account=p["account"],region=p["region"],policy=digest(p))


def select(cfg, alias):
    if alias:
        return alias
    rows = [t["policy"]["id"] for t in cfg["targets"] if t["enabled"] is True]
    require(len(rows)==1, "请用 --target 指定目标 "+" ".join(rows))
    return rows[0]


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
    products.product(t).check_policy(p)
    old_hash = digest(p)
    old = c.get("appsmith_session",{})
    old_users = old.get("users",{})
    # Lists for other targets stay as they are. This run replaces the list of one target.
    allowed = dict(old["targets"]) if "targets" in old else ({old["target"]:list(old_users)} if old else {})
    allowed.pop(alias,None)
    require(not allowed or old["origin"]==origin, "其他目标正在使用不同的 Appsmith 来源，请核对域名")
    keep = {email for emails in allowed.values() for email in emails}
    users = {email:user for email,user in old_users.items() if email in keep}
    listed = []
    for entry in entries:
        email,sep,user = entry.strip().partition("=")
        email = email.strip().lower()
        user = user.strip()
        require(sep and re.fullmatch(r"[a-z0-9._+-]+@[a-z0-9.-]+",email)
                and re.fullmatch(r"[a-zA-Z0-9._@-]{1,80}",user), "每行填 Appsmith邮箱=唯一申请人标识")
        others = {s.lower() for e,s in users.items() if e!=email}
        require(email not in listed and user.lower() not in others,
                "每个 Appsmith 邮箱必须对应独立的申请人标识，不能多人共用")
        for prev,principal in old_users.items():
            require((prev==email)==(principal==user), "禁止将现有申请人标识转交其他账号")
        users[email] = user
        listed.append(email)
        if user not in p["users"]:
            require(user.lower() not in {x.lower() for x in p["users"]}, "请核对申请人标识大小写")
            p["users"].append(user)
    require(listed, "请至少授权一个账号")
    allowed[alias] = listed
    products.product(t).check_policy(p)
    c.update(appsmith=None,appsmith_session=dict(targets=allowed,origin=origin,port=port,users=users))
    c.pop("appsmith_ssh_port",None)
    t["auto_merge"]=True
    return t,old_hash!=digest(p)


def prepare(cfg, args, port):
    print("Appsmith Docker 端口", port, "申请仓库",cfg["repo"])
    rows = [t for t in cfg["targets"] if t["policy"]["id"]==args.target]
    require(len(rows)==1,"目标不存在或重复")
    print("现有 AWS 策略申请人",rows[0]["policy"]["users"])
    print("当前会话映射",cfg.get("appsmith_session",{}).get("users",{}))
    print("本次只更新目标",args.target,"的名单，其他目标的授权保持不变")
    origin=input("输入现在访问 Appsmith 的完整来源，如 https://加真实域名，不带 /app/ 路径\n").strip()
    if origin.lower().startswith("http://"):
        print("注意：HTTP 不加密登录会话，多人正式使用请在反向代理启用 HTTPS。")
    print("输入完整授权名单，每行 Appsmith登录邮箱=唯一申请人标识。必须包含等号，留空行结束。")
    if rows[0]["policy"]["users"]:
        print("例如 本人实际登录邮箱="+rows[0]["policy"]["users"][0]+"（仅限该标识的原授权人）")
    print("未列出的账号不再授权此目标。不要输入密码、Cookie 或任何密钥。")
    entries=[]
    while True:
        line=input().strip()
        if not line:
            break
        entries.append(line)
    t,changed=configure(cfg,args.target,origin,port,entries)
    session=cfg["appsmith_session"]
    print("将关闭旧个人凭证接口，仅启用 Appsmith 会话。目标", args.target, "自动合并 True")
    print("申请人",session["users"])
    print("各目标授权",session["targets"])
    doc=encode(products.product(t).build(t)) if changed else None
    if changed:
        require(len(doc)<51200, "模板过大，未生成计划")
    up.BACKUPS.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(not up.BACKUPS.is_symlink() and (os.name!="posix" or not up.BACKUPS.stat().st_mode & 0o077), "需要私有备份目录")
    folder=stage(args.target)
    for d in (STAGE,folder):
        require(not d.is_symlink(), "计划目录异常")
        d.mkdir(mode=0o700,exist_ok=True)
    if changed:
        (folder/"stack.json").write_bytes(doc)
        print("有新增授权标识。先使用新模板更新原堆栈，保持其他参数不变。模板",folder/"stack.json")
        print("新 PolicyHash",digest(t["policy"]))
    else:
        (folder/"stack.json").unlink(missing_ok=True)
        print("已复用现有策略，无需修改 AWS。")
    return changed


def main():
    p=argparse.ArgumentParser(description=__doc__)
    cmd=p.add_mutually_exclusive_group(required=True)
    cmd.add_argument("--prepare",action="store_true")
    cmd.add_argument("--install",action="store_true")
    p.add_argument("--target",help="只有一个已启用目标时可省略")
    p.add_argument("--repo",required=True)
    args=p.parse_args()
    require(os.geteuid()==0, "请使用 sudo python3 -B")
    os.umask(0o077)
    with ops.exclusive():
        execute(args)


def execute(args):
    for unit in (up.SERVICE, "gitprobe-ec2-upload.service"):
        subprocess.run(["systemctl","is-active","--quiet",unit],check=True)
    paths={"catalog.json":up.CFG, **{k:up.APP/k for k in up.BASE}}
    require(all(f.is_file() and not f.is_symlink() for f in paths.values()),"请核对原安装目录")
    old={k:f.read_bytes() for k,f in paths.items()}
    before=up.hashes(old)
    files={k:(up.HERE/k).read_bytes() for k in up.BASE}
    for k in files:
        require(old[k]==files[k],k+" 与本项目不同，请先执行 upgrade_backend.py 升级两个服务")
    compile(files["api.py"],"api.py","exec")
    cfg=json.loads(old["catalog.json"].decode("utf-8-sig"))
    require(cfg["repo"]==args.repo, "仓库不匹配，请核对 --repo")
    args.target=select(cfg,args.target)
    print("目标",args.target)
    port=docker_port()
    up.verify(old)
    if args.prepare:
        changed=prepare(cfg,args,port)
        (stage(args.target)/"plan.json").write_bytes(encode(dict(before=before,files=up.hashes(files),cfg=cfg,
            changed=changed,bind=bind(cfg,args.target))))
        print("准备完成，仅生成服务器上的待部署文件，未重启、未写入 Git 或 AWS。")
        print("计划中的控件 URL",cfg["appsmith_session"]["origin"]+"/gitprobe-ec2/")
        print("核对后安装  sudo python3 -B setup_session.py --install --target",args.target,"--repo",args.repo)
        return
    saved=stage(args.target)/"plan.json"
    require(saved.is_file(),"目标 "+args.target+" 没有计划，先正确完成 --prepare，未执行安装")
    plan=json.loads(saved.read_bytes())
    cfg=plan["cfg"]
    sc=cfg["appsmith_session"]
    require(plan["bind"]==bind(cfg,args.target), "计划不属于目标 "+args.target+"，请重新 --prepare")
    require(before==plan["before"] and up.hashes(files)==plan["files"] and sc["port"]==port
            and args.target in sc["targets"] and cfg["repo"]==args.repo, "配置或代码发生变化，请重新 --prepare")
    if plan["changed"]:
        t=next(t for t in cfg["targets"] if t["policy"]["id"]==args.target)
        out=input("请在 AWS 原堆栈达到 UPDATE_COMPLETE 后输入输出项 PolicyHash，其他输入取消\n")
        require(out.strip()==digest(t["policy"]),"PolicyHash 不一致，未安装")
    files["catalog.json"]=(json.dumps(cfg,ensure_ascii=False,indent=2)+"\n").encode()
    up.change(paths,old,files)
    saved.unlink()
    print("Ec2Request URL",sc["origin"]+"/gitprobe-ec2/")


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError,EOFError,KeyboardInterrupt,Denied) as e:
        raise SystemExit("STOP "+(str(e) or "已取消"))
