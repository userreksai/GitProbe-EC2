"""Import target accounts, manage applicant tokens and release checked change locks."""
import argparse, base64, hashlib, json, os, re, secrets, sqlite3, tempfile, time, zlib
from contextlib import closing
from pathlib import Path
import ops, products
from policy import Denied, require, matches, digest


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
    data=json.loads(Path(outputs).read_text(encoding="utf-8-sig"))
    connect(cfg,cat,t,{r["OutputKey"]:r["OutputValue"] for r in data},qa,ua,certdir)


def section_of(text,name):
    m=re.search(re.escape("[profile "+name+"]")+r"\n[^\[]*",text)
    return m[0] if m else None


def profile_text(cfg,short):
    f=cfg/(short+".config")
    return f.read_text() if f.exists() else ""


def free_profile(cfg,cat,t,short,name):
    """A profile name that no other target uses, in catalog.json or in the AWS config file."""
    used={x.get(short,{}).get("profile") for x in cat["targets"] if x is not t}
    for n in (name,name+"-"+t["policy"]["account"]):
        if n not in used and section_of(profile_text(cfg,short),n) is None:
            return n
    raise Denied("AWS 配置名已被占用，请核对 "+short+".config 中的 "+name)


def save_all(files):
    """Replace several files. Any failure puts every one of them back."""
    old={f:f.read_bytes() if f.exists() else None for f in files}
    try:
        for f,data in files.items():
            if old[f] is not None:
                ops.replace(f.with_name(f.name+".prev"),old[f])
            ops.replace(f,data)
    except BaseException:
        with ops.shield():
            for f,data in old.items():
                if data is None:
                    f.unlink(missing_ok=True)
                else:
                    ops.replace(f,data)
        raise


def connect(cfg,cat,t,out,qa=None,ua=None,certdir=None):
    """Write the AWS profiles of one target and enable it in catalog.json, all or nothing.

    certdir None keeps the certificate path that the target already uses.
    """
    p=t["policy"]
    alias=p["id"]
    products.product(t).check_policy(p)
    qa=qa or out["QueryAnchorId"]
    ua=ua or out["UploadAnchorId"]
    require(out["PolicyHash"]==digest(p),"本地策略与堆栈不匹配")
    t.update(inbox=out["Inbox"],pipeline=out["Pipeline"])
    if "State" in out:
        t["state"]=out["State"]
    profile_files={}
    for k,anchor,folder in (("Query",qa,"gitprobe-query"),("Upload",ua,"gitprobe")):
        short=k.lower()
        prefix="arn:aws:rolesanywhere:"+p["region"]+":"+p["account"]+":"
        profile=out[k+"Profile"]
        role=out[k+"Role"]
        name=t[short]["profile"]
        require(matches(r"[\w-]+",name) and matches(r"[\w+=,.@-]{1,64}",role))
        require(matches(re.escape(prefix)+r"profile/[0-9a-f-]{36}",profile) and matches(r"[a-f0-9-]{36}",anchor))
        require(not any(x is not t and x.get(short,{}).get("profile")==name for x in cat["targets"]),
                "AWS 配置名 "+name+" 属于其他目标，停止以防覆盖")
        prof=cfg/(short+".config")
        text=profile_text(cfg,short)
        header="[profile "+name+"]"
        saved=section_of(text,name)
        base="/etc/"+folder+"/"+(certdir+"/" if certdir else "")+short
        if certdir is None and saved:
            m=re.search(r" --certificate (/etc/"+folder+r"/(?:[a-zA-Z0-9_-]+/)?"+short+r")\.crt ",saved)
            require(m,"无法识别 "+name+" 现有的证书路径，请人工核对")
            base=m[1]
        require(matches(r"[a-zA-Z0-9_-]*",certdir or ""))
        section=(header+"\nregion = "+p["region"]+"\ncredential_process = /opt/gitprobe/helper credential-process"
                 " --certificate "+base+".crt --private-key "+base+".key --trust-anchor-arn "+prefix+"trust-anchor/"+anchor+
                 " --profile-arn "+profile+" --role-arn arn:aws:iam::"+p["account"]+":role/"+role+" --session-duration 900\n")
        if saved:
            text=text.replace(saved,section,1)
        else:
            text+=("" if not text or text.endswith("\n") else "\n")+section
        profile_files[prof]=text.encode()
        t[short]["role"]=role
    t["enabled"]=True
    save_all({**profile_files,cfg/"catalog.json":json.dumps(cat,ensure_ascii=False,indent=2).encode()})
    print(alias,"已配置，请复核证书、访问列表和堆栈后启动服务")


def pack(obj):
    return base64.b64encode(zlib.compress(json.dumps(obj,separators=(",",":")).encode(),9)).decode()


def unpack(line):
    try:
        z=zlib.decompressobj()
        raw=z.decompress(base64.b64decode("".join(line.split()),validate=True),200000)
        require(z.eof,"接入信息不完整，请重新复制整行")
        obj=json.loads(raw)
    except (ValueError,zlib.error) as e:
        if isinstance(e,Denied):
            raise
        raise Denied("接入信息不完整，请重新复制整行") from None
    require(type(obj) is dict,"接入信息格式错误")
    return obj


def bound(t):
    """True once a target was connected to a real account, even if it was disabled later."""
    return t["enabled"] is True or any(t.get(k,{}).get("role","REPLACE") not in ("","REPLACE") for k in ("query","upload"))


def add(cfg,line,ask=input,db=None):
    """Add or refresh one account from the line printed by onboard.py. It holds no secrets."""
    data=unpack(line)
    require(set(data)=={"product","policy","outputs"},"这不是目标账号的接入信息")
    p=data["policy"]
    products.get(data["product"]).check_policy(p)
    require(data["outputs"]["PolicyHash"]==digest(p),"接入信息中的策略与堆栈不匹配")
    cat=json.loads((cfg/"catalog.json").read_text(encoding="utf-8-sig"))
    rows=[t for t in cat["targets"] if t["policy"]["id"]==p["id"]]
    require(len(rows)<=1,"目标重复，请核对 catalog.json")
    print("目标",p["id"],"账号",p["account"],"区域",p["region"],"申请人",p["users"])
    if rows and bound(rows[0]):
        t=rows[0]
        require(t["policy"]["account"]==p["account"] and t["policy"]["region"]==p["region"]
                and t.get("product","ec2")==data["product"],"同名目标属于其他账号、区域或产品，请换一个目标标识")
        if digest(t["policy"])!=digest(p):
            print("策略有变化。尚未投递的申请会停止，需要重新提交。已投递的申请会继续显示结果，但 AWS 会拒绝旧策略的申请")
            require(ask("确认更新请输入目标标识 ").strip()==p["id"],"已取消")
    elif rows:
        t=rows[0]
    else:
        t=dict(auto_merge=True)
        cat["targets"].append(t)
    for k in ("query","upload"):
        t.setdefault(k,dict(profile="",role=""))
    t.update(product=data["product"],policy=p,enabled=False)
    for k in ("query","upload"):
        if not t[k]["profile"]:
            t[k]["profile"]=free_profile(cfg,cat,t,k,data["product"]+"-"+p["id"]+"-"+k)
    connect(cfg,cat,t,data["outputs"])
    if db:
        fill_state(db,t)
    print("下一步  核对只读身份")
    print("cd /opt/gitprobe-ec2 && sudo -u gitquery env AWS_CONFIG_FILE=/etc/gitprobe-ec2/query.config AWS_SHARED_CREDENTIALS_FILE=/dev/null"
          " AWS_EC2_METADATA_DISABLED=true venv/bin/python -B preflight.py "+p["id"])
    if any(p["id"] in allowed for _,allowed in ops.grants(cat).values()):
        print("此目标已有的 Appsmith 授权保持不变")
        return
    print("再授权 Appsmith 账号，先准备，核对后安装。两条都要执行")
    for step in ("--prepare","--install"):
        print("cd /opt/GitProbe-EC2 && sudo python3 -B setup_session.py "+step+" --target "+p["id"]+" --repo "+cat["repo"])


def fill_state(path,t):
    """Give instances indexed before this registration their Terraform state bucket."""
    if not path.is_file() or not t.get("state"):
        return
    with closing(sqlite3.connect(path,timeout=10)) as c, c:
        if c.execute("SELECT 1 FROM sqlite_master WHERE name='resources'").fetchone():
            n=c.execute("UPDATE resources SET state_bucket=? WHERE target=? AND account=? AND state_bucket IS NULL",
                        (t["state"],t["policy"]["id"],t["policy"]["account"])).rowcount
            print("已补充状态桶的实例",n)


def recheck(path,rid,ask=input):
    """Follow a delivered request again, after EventBridge or the pipeline was checked in AWS."""
    with closing(sqlite3.connect(path,timeout=10)) as c, c:
        row=c.execute("SELECT stage,version,err FROM jobs WHERE id=?",(rid,)).fetchone()
        require(row and row[1],"没有此申请，或申请尚未投递到 AWS")
        require(row[0] in ("blocked","failed","review_failed"),"申请仍在自动跟踪")
        print("申请",rid,"状态",row[0],"S3 版本",row[1],row[2])
        require(ask("重新查询 AWS 结果，不会重新投递。请输入 RECHECK ").strip()=="RECHECK","已取消")
        ticket=json.loads(c.execute("SELECT ticket FROM jobs WHERE id=?",(rid,)).fetchone()[0])
        if products.kind(ticket["action"])=="change":
            # Without its lock a change must not become active again.
            held=c.execute("SELECT 1 FROM resources WHERE id=? AND lock=?",(ticket["resource"],rid)).fetchone()
            require(held,"变更申请已释放锁，请在 AWS 核对")
        c.execute("UPDATE jobs SET stage='queued',execution=NULL,due=0,tries=0,err='',delivered=? WHERE id=?",(int(time.time()),rid))
        print("已恢复跟踪")


def pending(path):
    """Unfinished requests of all users. The form only shows a user their own."""
    with closing(sqlite3.connect(path,timeout=10)) as c:
        rows=c.execute("""SELECT id,ticket,stage FROM jobs WHERE stage NOT IN
                          ('closed','done','failed','review_failed','blocked') ORDER BY rowid""").fetchall()
    for rid,ticket,stage in rows:
        print(rid,json.loads(ticket)["target"],stage)
    print("未完成的申请",len(rows))


def locks(path,rid=None,ask=input):
    with closing(sqlite3.connect(path,timeout=10)) as c, c:
        if rid is None:
            for row in c.execute("SELECT id,target,cloud_id,lock FROM resources WHERE lock IS NOT NULL"):
                print(*row)
            return
        row=c.execute("SELECT target,cloud_id,lock FROM resources WHERE id=? AND lock IS NOT NULL",(rid,)).fetchone()
        require(row,"该资源没有变更锁")
        job=c.execute("SELECT stage FROM jobs WHERE id=?",(row[2],)).fetchone()
        require(job and job[0] in ("failed","blocked"),"变更仍在处理，不能解锁")
        print("资源",row[0],row[1],"占用申请",row[2],"阶段",job[0])
        require(ask("已在 AWS 核对资源和 Terraform 状态后，输入 UNLOCK ").strip()=="UNLOCK","已取消")
        c.execute("UPDATE resources SET lock=NULL WHERE id=? AND lock=?",(rid,row[2]))
        print("已解锁")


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
    for key in ("alias","outputs"):
        s.add_argument(key)
    for key in ("query_anchor","upload_anchor"):
        s.add_argument(key,nargs="?")
    s.add_argument("--certdir",help="证书子目录。不填则沿用此目标现有路径")
    for cmd,arg in (("add","line"),("pending",None),("locks",None),("unlock","resource"),("recheck","request")):
        s=sub.add_parser(cmd)
        if arg:
            s.add_argument(arg)
        s.add_argument("--db",type=Path,default=Path("/var/lib/gitprobe-ec2/jobs.sqlite"))
    a=parser.parse_args()
    try:
        with ops.exclusive():
            if a.cmd=="add":
                add(a.config,a.line,db=a.db)
            elif a.cmd=="pending":
                pending(a.db)
            elif a.cmd in ("locks","unlock"):
                locks(a.db,a.resource if a.cmd=="unlock" else None)
            elif a.cmd=="recheck":
                recheck(a.db,a.request)
            elif a.cmd=="bind":
                configure(a.config,a.alias,a.outputs,a.query_anchor,a.upload_anchor,a.certdir)
            else:
                credentials(a.config,a.user,a.days if a.cmd=="issue" else 0)
    except (Denied,RuntimeError,OSError,KeyboardInterrupt,EOFError,sqlite3.Error) as e:
        raise SystemExit("STOP "+(str(e) or "已取消"))
