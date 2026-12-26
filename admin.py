"""Provision a revocable applicant token or import one stack's public outputs."""
import argparse, hashlib, json, os, re, secrets, tempfile, time
from pathlib import Path
from policy import check_policy, require, matches, digest


def write(path,obj,mode=0o640):
    with tempfile.NamedTemporaryFile(dir=path.parent,mode="w",encoding="utf8",delete=False) as f:
        json.dump(obj,f,ensure_ascii=False,indent=2)
    os.chmod(f.name,mode)
    os.replace(f.name,path)


def credentials(cfg,user,days):
    path=cfg/"users.json"
    obj=json.loads(path.read_text())
    obj={k:v for k,v in obj.items() if v["user"]!=user and v["expires"]>time.time()}
    if days:
        require(1<=days<=30)
        c=json.loads((cfg/"catalog.json").read_text(encoding="utf-8-sig"))
        require(any(user in t["policy"]["users"] and t["enabled"] is True for t in c["targets"]),"用户没有已启用目标")
        token=secrets.token_urlsafe(32)
        obj[hashlib.sha256(token.encode()).hexdigest()]={"user":user,"expires":int(time.time())+days*86400}
    write(path,obj,0o644)
    if days:
        print("仅本次显示，请通过安全渠道交付给本人")
        print(token)
    else:
        print("已撤销该用户的申请凭证")


def configure(cfg,alias,outputs,qa,ua,certdir):
    path=cfg/"catalog.json"
    cat=json.loads(path.read_text(encoding="utf-8-sig"))
    rows=[t for t in cat["targets"] if t["policy"]["id"]==alias]
    require(len(rows)==1)
    t=rows[0]
    p=t["policy"]
    check_policy(p)
    data=json.loads(Path(outputs).read_text(encoding="utf-8-sig"))
    out={r["OutputKey"]:r["OutputValue"] for r in data}
    require(out["PolicyHash"]==digest(p),"本地策略与堆栈不匹配")
    t.update(inbox=out["Inbox"],pipeline=out["Pipeline"])
    profile_files={}
    for k,anchor,folder in (("Query",qa,"gitprobe-query"),("Upload",ua,"gitprobe")):
        short=k.lower()
        prefix="arn:aws:rolesanywhere:"+p["region"]+":"+p["account"]+":"
        profile=out[k+"Profile"]
        role=out[k+"Role"]
        name=t[short]["profile"]
        require(matches(r"[\w-]+",name) and matches(r"[\w+=,.@-]{1,64}",role))
        require(matches(re.escape(prefix)+r"profile/[0-9a-f-]{36}",profile) and matches(r"[a-f0-9-]{36}",anchor))
        require(matches(r"[a-zA-Z0-9_-]*",certdir))
        base="/etc/"+folder+"/"+(certdir+"/" if certdir else "")+short
        prof=cfg/(short+".config")
        text=prof.read_text() if prof.exists() else ""
        header="[profile "+name+"]"
        section=(header+"\nregion = "+p["region"]+"\ncredential_process = /opt/gitprobe/helper credential-process"
                 " --certificate "+base+".crt --private-key "+base+".key --trust-anchor-arn "+prefix+"trust-anchor/"+anchor+
                 " --profile-arn "+profile+" --role-arn arn:aws:iam::"+p["account"]+":role/"+role+" --session-duration 900\n")
        if header in text:
            text=re.sub(re.escape(header)+r"\n[^\[]*",lambda _:section,text)
        else:
            text+=section
        profile_files[prof]=text
        t[short]["role"]=role
    for prof,text in profile_files.items():
        prof.write_text(text)
        prof.chmod(0o644)
    t["enabled"]=True
    write(path,cat,0o644)
    print(alias,"已配置，请复核证书、访问列表和堆栈后启动服务")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--config",type=Path,default=Path("/etc/gitprobe-ec2"))
    sub=parser.add_subparsers(required=True,dest="cmd")
    for cmd in ["issue","revoke"]:
        s=sub.add_parser(cmd)
        s.add_argument("user")
        if cmd=="issue":
            s.add_argument("--days",type=int,default=7,choices=range(1,31))
    s=sub.add_parser("bind")
    for key in ("alias","outputs","query_anchor","upload_anchor"):
        s.add_argument(key)
    s.add_argument("--certdir",default="")
    a=parser.parse_args()
    if a.cmd=="bind":
        configure(a.config,a.alias,a.outputs,a.query_anchor,a.upload_anchor,a.certdir)
    else:
        credentials(a.config,a.user,a.days if a.cmd=="issue" else 0)
