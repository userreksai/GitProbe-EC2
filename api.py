import base64, hashlib, hmac, json, logging, secrets, threading, time, uuid
from contextlib import asynccontextmanager
from pathlib import Path
import requests
from fastapi import FastAPI, Request, Header, HTTPException, Depends
from fastapi.responses import HTMLResponse, JSONResponse
import products, resources
from common import (ROOT, db, settings, targets, target, session, AWS_CONFIG, grants, tracked,
                    secret, git, merged, document, check_pr, GitError)
from policy import require, digest, encode, matches, Denied

log=logging.getLogger("uvicorn.error")


def init():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS jobs(
          id TEXT PRIMARY KEY, owner TEXT, idem TEXT, ticket TEXT, stage TEXT, pr INTEGER UNIQUE,
          sha TEXT, version TEXT, execution TEXT, result TEXT, tries INTEGER DEFAULT 0,
          due INTEGER DEFAULT 0, err TEXT DEFAULT '', UNIQUE(owner,idem));
        CREATE TABLE IF NOT EXISTS events(pr INTEGER PRIMARY KEY, sha TEXT);
        """)
        # Only new auto_pending jobs opt in. Existing pending/review jobs keep their original path.
        if "merge_head" not in {col["name"] for col in c.execute("PRAGMA table_info(jobs)")}:
            c.execute("ALTER TABLE jobs ADD COLUMN merge_head TEXT")
        if "delivered" not in {col["name"] for col in c.execute("PRAGMA table_info(jobs)")}:
            c.execute("ALTER TABLE jobs ADD COLUMN delivered INTEGER")
        resources.init(c,settings())


def change(r,**values):
    with db() as c:
        c.execute("UPDATE jobs SET "+",".join(k+"=?" for k in values)+" WHERE id=?",
                  [*values.values(),r["id"]])
        resources.settle(c,r,values,settings())


def current(authorization:str=Header(default="")):
    if "appsmith_session" in settings():
        raise HTTPException(403,"请从 Appsmith 内的申请页面访问")
    token=authorization.removeprefix("Bearer ")
    if token!=authorization and matches(r"[A-Za-z0-9_-]{43}",token):
        key=hashlib.sha256(token.encode()).hexdigest()
        users=json.loads((ROOT/"users.json").read_text())
        u=users.get(key)
        if u and u["expires"]>time.time():
            return u["user"]
    raise HTTPException(401,"申请凭证无效或已过期")


def get_options(t):
    s=session(t,"query")
    return products.product(t).inventory(lambda name:s.client(name,config=AWS_CONFIG),t["policy"])


def check(ticket,t):
    p=products.product(t)
    require(products.of(ticket["action"]) is p,"操作与目标产品不符")
    p.check_ticket(ticket,t["policy"],get_options(t))


def shape(data):
    require({"target","params"}<=set(data)<={"target","params","action","resource","resource_version"},"仅允许提交表单参数和目标别名")
    require("resource" not in data or matches("[0-9a-f]{32}",data["resource"]),"资源编号无效")


def inspect(data,user,owner):
    """Return the target, action, preview and the resource version that a change was checked against."""
    shape(data)
    t=target(data["target"],user)
    p=products.product(t)
    action=data.get("action",p.CREATE)
    require(products.of(action) is p,"操作与目标产品不符")
    current=seen=None
    if products.kind(action)=="change":
        with db() as c:
            row=resources.owned(c,data.get("resource"),t["policy"],owner,user)
        current,seen=json.loads(row["config"]),row["last_request"]
    else:
        require("resource" not in data and "resource_version" not in data,"创建申请不能指定已有资源")
    result=p.validate(action,data["params"],get_options(t),current)
    if seen:
        # The form sends this back, so a change is applied to the configuration that was shown.
        result=dict(result,resource_version=seen)
    return t,action,result,seen


def private_repo():
    repo=git("")
    require(repo["full_name"]==settings()["repo"] and repo["private"] is True
            and repo["default_branch"]=="main" and not repo.get("archived"),
            "自动合并需要指定的私有仓库和默认分支 main")
    require(repo.get("has_pull_requests") and repo.get("allow_merge_commits"),
            "请在 Gitea 启用合并请求和创建合并提交")


def publish(ticket,auto=False,applicant=None):
    rid=ticket["id"]
    p=products.of(ticket["action"])
    branch=p.NAME+"/"+rid
    path="requests/"+rid+".json"
    file=git("contents/"+path+"?ref="+branch,allow404=True)
    if file is None:
        created=git("contents/"+path,{"branch":"main","new_branch":branch,
            "content":base64.b64encode(document(ticket)).decode(),"message":p.LABEL+" request "+rid})
        head=created["commit"]["sha"] if auto else None
    else:
        require(base64.b64decode(file["content"])==document(ticket),"分支已被修改")
        head=file.get("last_commit_sha") if auto else None
    if auto:
        require(matches(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",head),"无法锁定申请文件的提交版本")
    title=p.LABEL+" "+ticket["target"]+" / "+p.title(ticket["params"])+" / "+rid
    # Recover a PR if the previous HTTP response was lost.
    page=1
    while True:
        rows=git("pulls?state=all&sort=recentupdate&limit=50&page="+str(page))
        for row in rows:
            if row["head"]["ref"]==branch and row["base"]["ref"]=="main" and row["user"]["login"]==settings()["bot"]:
                return row["number"],head
        if not rows:
            break
        page+=1
    mode="通过校验后自动合并。" if auto else "请核对唯一的请求文件及用途。"
    who=applicant+" / "+ticket["user"] if applicant else ticket["user"]
    pr=git("pulls",{"head":branch,"base":"main","title":title,
        "body":"申请人 "+who+"\n\n"+mode+"合并后仍需在 AWS 审批实际计划。\n\nSHA256 "+digest(ticket)})
    return pr["number"],head


class MergePending(RuntimeError):
    pass


def auto_merge(r,ticket):
    """Merge only the request's original single-file commit; never force a merge."""
    number,head=r["pr"],r["merge_head"]
    ref="pulls/"+str(number)
    pr=git(ref)
    check_pr(pr,number,ticket)
    if pr.get("merged") is False and pr.get("state")=="closed":
        return dict(stage="closed")
    require(matches(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",head)
            and pr["head"].get("sha")==head,"PR 分支已变化，停止合并和投递")
    path="requests/"+ticket["id"]+".json"
    commit=git("git/commits/"+head)
    parents=commit.get("parents") or []
    files=commit.get("files") or []
    require(commit.get("sha")==head and len(parents)==1 and parents[0]["sha"]==pr.get("merge_base")
            and pr.get("changed_files")==1 and len(files)==1
            and files[0]["filename"]==path and files[0]["status"]=="added",
            "仅允许一个提交新增当前申请 JSON")
    require(git("raw/"+path+"?ref="+head)==document(ticket),"待合并文件与原申请不一致")
    if pr.get("merged") is False:
        require(pr.get("state")=="open","PR 状态异常")
        if pr.get("mergeable") is not True:
            raise MergePending("等待 Gitea 判断可合并性，检查合并冲突")
        try:
            git(ref+"/merge",{"do":"merge","head_commit_id":head,
                              "force_merge":False,"delete_branch_after_merge":False})
        except GitError as e:
            if e.status not in (405,409):
                raise
            # A concurrent merge can complete while this POST is in flight.
        pr=git(ref)
        check_pr(pr,number,ticket)
        if pr.get("merged") is not True:
            raise MergePending("Gitea 尚未合并，请检查冲突、合并方式和写入权限")
    sha=pr.get("merge_commit_sha")
    require(pr.get("merged") is True and pr["head"].get("sha")==head
            and (pr.get("merged_by") or {}).get("login")==settings()["bot"]
            and matches(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",sha),"合并身份或提交不匹配")
    return dict(stage="delivering",sha=sha)


def event(raw,signature,kind):
    sig=hmac.new(secret("webhook.key").encode(),raw,hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature.encode(),sig.encode()):
        raise HTTPException(403)
    if kind not in ("pull_request","pull_request_sync"):
        return "ignored"
    body=json.loads(raw)
    if body["repository"]["full_name"]!=settings()["repo"] or body["action"]!="closed":
        return "ignored"
    pr=body["pull_request"]
    if not pr["merged"] or pr["base"]["ref"]!="main":
        return "ignored"
    number=body["number"]
    sha=pr["merge_commit_sha"]
    require(type(number) is int and number>0 and matches(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",sha))
    with db() as c:
        c.execute("INSERT OR IGNORE INTO events VALUES (?,?)",(number,sha))
        c.execute("UPDATE jobs SET due=0 WHERE pr=? AND stage='review'",(number,))
    return "accepted"


FINAL=("Succeeded","Failed","Cancelled","Stopped","Superseded")
FOLLOW=("queued","planning","approval","applying","review_failed")
WATCH=86400  # EventBridge may retry a delivery for this long.


def executions(cp,name,r):
    """Every execution of this delivery. S3 events may arrive twice and start two of them."""
    found=[r["execution"]] if r["execution"] else []
    kwargs={"pipelineName":name,"maxResults":100}
    oldest=json.loads(r["ticket"])["created"]-3600
    while True:
        page=cp.list_pipeline_executions(**kwargs)
        rows=page["pipelineExecutionSummaries"]
        for entry in rows:
            if entry["pipelineExecutionId"] not in found and any(
                    x["actionName"]=="Source" and x["revisionId"]==r["version"] for x in entry.get("sourceRevisions",[])):
                found.append(entry["pipelineExecutionId"])
        # Newest first, so a page that ends before the request was made is the last useful one.
        if not page.get("nextToken") or (rows and "startTime" in rows[-1] and rows[-1]["startTime"].timestamp()<oldest):
            return found
        kwargs["nextToken"]=page["nextToken"]


def pipeline(t,r):
    s=session(t,"query")
    cp=s.client("codepipeline",config=AWS_CONFIG)
    name=t["pipeline"]
    runs=executions(cp,name,r)
    if not runs:
        return dict(stage="queued")
    states={}
    for run in runs:
        states[run]=cp.get_pipeline_execution(pipelineName=name,pipelineExecutionId=run)["pipelineExecution"]["status"]
    if "Succeeded" in states.values():
        obj=s.client("s3",config=AWS_CONFIG).get_object(Bucket=t["inbox"],Key="results/"+r["id"]+".json",
            ExpectedBucketOwner=t["policy"]["account"])
        result=json.loads(obj["Body"].read(4096))
        require(result["request"]==r["id"] and result["sha"]==r["sha"] and states.get(result["execution"])=="Succeeded")
        return dict(stage="done",execution=result["execution"],result=encode(result).decode())
    active,ended=[],[]
    for run,status in states.items():
        acts=cp.list_action_executions(pipelineName=name,filter={"pipelineExecutionId":run})["actionExecutionDetails"]
        latest={}
        for a in sorted(acts,key=lambda x:x["startTime"]):
            latest[a["stageName"]]=a["status"]
        if status in FINAL:
            ended.append((2 if "Apply" in latest else 1 if latest.get("Review")=="Failed" else 0,run))
        else:
            active.append((2 if "Apply" in latest else 1 if "Review" in latest else 0,run))
    # One running execution can still apply, so the request is not over until all have ended.
    if active:
        rank,run=max(active,key=lambda x:x[0])
        return dict(stage=("planning","approval","applying")[rank],execution=run)
    rank,run=max(ended,key=lambda x:x[0])
    return dict(stage="review_failed" if rank==1 else "failed",execution=run)


def follow(r,ticket):
    out=pipeline(tracked(ticket["target"]),r)
    if out["stage"]!="queued":
        return out
    now=int(time.time())
    since=r["delivered"]
    if since is None:
        return dict(out,delivered=now)
    require(now-since<=WATCH+3600,"投递后超过 24 小时没有流水线执行。请核对 AWS 触发规则，处理后由管理员执行 admin.py recheck")
    if now-since>1800:
        out["err"]="投递已超过 30 分钟，尚未找到流水线执行，请管理员核对 AWS 触发规则"
    return out


def advance(r):
    ticket=json.loads(r["ticket"])
    stage=r["stage"]
    if stage in FOLLOW:
        return follow(r,ticket)
    t=target(ticket["target"],ticket["user"])
    applicant=r["owner"].removeprefix("appsmith:") if r["owner"].startswith("appsmith:") else None
    if applicant and stage in ("auto_pending","merging","delivering","pending","review","await_hook"):
        principal,allowed=grants(settings()).get(applicant,(None,()))
        require(principal==ticket["user"] and ticket["target"] in allowed,
                "Appsmith 申请授权已变更，停止处理")
    require(ticket["policy"]==digest(t["policy"]),"策略已变更，请人工核对")
    auto=stage in ("auto_pending","merging","delivering")
    if auto:
        require(t.get("auto_merge") is True,"目标已关闭自动合并，请重新核对申请")
        private_repo()
    if stage in ("pending","auto_pending"):
        if auto:
            check(ticket,t)
        number,head=publish(ticket,auto,applicant) if applicant else publish(ticket,auto)
        return dict(stage="merging" if auto else "review",pr=number,merge_head=head)
    if stage=="merging":
        check(ticket,t)
        return auto_merge(r,ticket)
    if stage=="delivering":
        # The authenticated PR API confirms the merge. No webhook dependency in this mode.
        sha=r["sha"]
    elif stage in ("review","await_hook"):
        with db() as c:
            hook=c.execute("SELECT sha FROM events WHERE pr=?",(r["pr"],)).fetchone()
        if not hook:
            pr=git("pulls/"+str(r["pr"]))
            if pr["merged"]:
                return dict(stage="await_hook")
            return dict(stage="closed" if pr["state"]=="closed" else "review")
        sha=hook["sha"]
    else:
        raise Denied("申请状态异常，请人工核对")
    return deliver(r,t,ticket,sha)


def deliver(r,t,ticket,sha):
    merged(r["pr"],sha,ticket)
    check(ticket,t)
    resp=requests.post("http://127.0.0.1:9183/deliver",json=dict(pr=r["pr"],sha=sha,ticket=ticket),
        headers={"X-Internal":secret("internal.key")},timeout=65,allow_redirects=False)
    require(resp.status_code!=409,"上传服务拒绝该申请")
    resp.raise_for_status()
    return dict(stage="queued",sha=sha,version=resp.json()["version"],delivered=int(time.time()))


def cycle():
    with db() as c:
        # A rejected request is still checked for a day: a late duplicate event could start it again.
        row=c.execute("""SELECT * FROM jobs WHERE (stage NOT IN ('closed','done','failed','review_failed','blocked')
         OR (stage='review_failed' AND delivered>?)) AND due<=? ORDER BY due,rowid LIMIT 1""",
         (time.time()-WATCH,time.time())).fetchone()
    if not row:
        return False
    try:
        updates=advance(row)
        if row["stage"]=="review_failed"!=updates["stage"] and products.kind(json.loads(row["ticket"])["action"])=="change":
            # Its lock was released and another change may hold it now.
            advice={"done":"且已执行成功，请管理员核对实际资源和 Terraform 状态","planning":"，请管理员在 AWS 拒绝",
                    "approval":"，请管理员在 AWS 拒绝"}.get(updates["stage"],"且已进入执行阶段，请管理员核对执行结果和实际资源")
            updates=dict(stage="review_failed",err="审批拒绝后又出现流水线执行 "+updates["execution"]+advice)
        delay={"merging":0,"delivering":0,"review_failed":900}.get(updates["stage"],30)
        change(row,**{"tries":0,"err":"",**updates},due=time.time()+delay)
    except Exception as e:
        if row["stage"]!="review_failed":
            return problem(row,e)
        # Keep the known result, only the extra check failed.
        log.warning("Job %s late check: %s",row["id"],type(e).__name__)
        change(row,due=time.time()+900)
    return True


def problem(row,error):
    try:
        raise error
    except Denied as e:
        change(row,stage="blocked",err=str(e))
    except MergePending as e:
        n=row["tries"]+1
        if n>=8:
            change(row,stage="blocked",err=str(e))
        else:
            change(row,tries=n,due=time.time()+min(30,2**n),err=str(e))
    except Exception as e:
        n=row["tries"]+1
        log.warning("Job %s attempt %s: %s",row["id"],n,type(e).__name__)
        message=str(e) if isinstance(e,GitError) else "外部服务异常"
        change(row,tries=n,due=time.time()+min(300,2**min(n,9)),err=message+"，后台重试中")
    return True


def loop(stop):
    while not stop.is_set():
        try:
            if not cycle():
                stop.wait(2)
        except Exception:
            log.error("任务队列异常")
            stop.wait(5)


@asynccontextmanager
async def lifespan(app):
    init()
    list(targets())
    stop=threading.Event()
    thread=threading.Thread(target=loop,args=(stop,),daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=5)


app=FastAPI(lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)


@app.exception_handler(Denied)
async def reject(req,exc):
    return JSONResponse({"detail":str(exc)},status_code=409)


@app.exception_handler(Exception)
async def fail(req,exc):
    log.error("API error %s",type(exc).__name__)
    return JSONResponse({"detail":"服务不可用，请检查权限、目标目录和网络"},status_code=503)


@app.get("/")
def index():
    html=(Path(__file__).parent/"form.html").read_text(encoding="utf8")
    cfg=settings()
    if "appsmith_session" in cfg:
        return HTMLResponse("请通过 Appsmith 原页面打开申请。",status_code=404)
    origin=cfg.get("appsmith") or "'none'"
    # Optional single-user tunnel. Never allow an arbitrary HTTP host or wildcard.
    port=cfg.get("appsmith_ssh_port")
    if port is not None:
        require(not cfg.get("appsmith") and type(port) is int and 1024<=port<=65535,
                "请选择一个 Appsmith HTTPS 来源或单个本机转发端口")
        origin=f"http://127.0.0.1:{port}"
    return HTMLResponse(html,headers={"Cache-Control":"no-store","Referrer-Policy":"no-referrer",
        "Content-Security-Policy":"default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors "+origin})


@app.get("/health")
def health():
    return {"ok":True}


@app.post("/internal/gitea")
async def hook(request:Request):
    raw=await request.body()
    require(0<len(raw)<=1048576)
    return event(raw,request.headers.get("x-gitea-signature",""),request.headers.get("x-gitea-event",""))


@app.get("/api/v2/targets")
def choices(user=Depends(current)):
    return {"user":user,"targets":[describe(t) for t in targets(user)]}


def describe(t):
    p=products.product(t)
    return dict({k:t["policy"].get(k,"") for k in ("id","app","environment","site","region")},
                auto_merge=t.get("auto_merge",False),product=p.NAME,actions=sorted(p.ACTIONS))


@app.get("/api/v2/options/{key}")
def options(key:str,user=Depends(current)):
    return get_options(target(key,user))


@app.post("/api/v2/preview")
def preview(data:dict,user=Depends(current)):
    return inspect(data,user,user)[2]


@app.post("/api/v2/requests")
def create(data:dict,idempotency_key:str=Header(),user=Depends(current),
           expected_merge:str|None=Header(default=None)):
    return save_request(data,idempotency_key,user,expected_merge,user)


def save_request(data,idempotency_key,user,expected_merge,owner):
    require(matches("[0-9a-f]{32}",idempotency_key))
    shape(data)
    def existing(c):
        old=c.execute("SELECT * FROM jobs WHERE owner=? AND idem=?",(owner,idempotency_key)).fetchone()
        if old:
            v=json.loads(old["ticket"])
            require(encode({k:v.get(k) for k in data})==encode(data) and v.get("resource")==data.get("resource"),
                    "重复提交内容不一致")
            return {"id":old["id"]}
    with db() as c:
        saved=existing(c)
    if saved:
        return saved
    t,action,_,seen=inspect(data,user,owner)
    if expected_merge is not None:
        require(expected_merge==("auto" if t.get("auto_merge") else "manual"),
                "合并方式已变化，请重新登录并核对申请")
    require(data.get("resource_version")==seen,"资源配置在预览后已更新，请重新预览后提交")
    r=dict(data,id=uuid.uuid4().hex,user=user,created=int(time.time()),policy=digest(t["policy"]),action=action)
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        saved=existing(c)
        if saved:
            return saved
        if products.kind(action)=="change":
            # The lock and the request are saved together, so two changes cannot both pass.
            resources.acquire(c,r["resource"],r["id"],seen)
        c.execute("INSERT INTO jobs(id,owner,idem,ticket,stage) VALUES (?,?,?,?,?)",
                  (r["id"],owner,idempotency_key,encode(r).decode(),"auto_pending" if t.get("auto_merge") else "pending"))
    return {"id":r["id"]}


@app.get("/api/v2/requests")
def history(user=Depends(current)):
    return owned_history(user,user)


@app.get("/api/v2/resources")
def inventory_rows(user=Depends(current)):
    with db() as c:
        return resources.rows(c,user,user,targets(user))


def owned_history(user,owner,scope=None):
    allowed={t["policy"]["id"] for t in targets(user)} if scope is None else scope
    with db() as c:
        rows=c.execute("SELECT * FROM jobs WHERE owner=? ORDER BY rowid DESC LIMIT 100",(owner,)).fetchall()
    items=[]
    for r in rows:
        ticket=json.loads(r["ticket"])
        if ticket["target"] not in allowed or ticket["user"]!=user:
            continue
        c=settings()
        items.append(dict(id=r["id"],created=ticket["created"],target=ticket["target"],params=ticket["params"],
            action=ticket["action"],product=products.of(ticket["action"]).NAME,
            stage=r["stage"],pr=r["pr"],url=c["gitea"]+"/"+c["repo"]+"/pulls/"+str(r["pr"]) if r["pr"] else "",
            execution=r["execution"],sha=r["sha"],version=r["version"],
            result=json.loads(r["result"] or "null"),error=r["err"]))
    return items


# CE session mode is available only below the reverse proxy's same-origin prefix.
PORTAL="/gitprobe-ec2/"


@app.middleware("http")
async def private_responses(request, call_next):
    response=await call_next(request)
    if request.url.path.startswith(PORTAL):
        response.headers["Cache-Control"]="private, no-store"
        response.headers["Vary"]="Cookie"
    return response


def portal_config(request):
    cfg=settings().get("appsmith_session")
    if not cfg:
        raise HTTPException(404)
    origin=cfg["origin"]
    if (request.headers.get("host","").lower()!=origin.split("://",1)[1]
        or request.headers.get("origin",origin)!=origin
        or request.headers.get("sec-fetch-site","same-origin") not in ("same-origin","none")):
        raise HTTPException(403,"请从配置的 Appsmith 域名访问")
    return cfg


def verified_email(port,sid):
    # Send only this instance's session cookie to the fixed local Appsmith UI.
    # Never trust a client-supplied user name, destination, redirect or proxy.
    if not matches(r"[a-zA-Z0-9._~%+=/-]{8,512}",sid):
        raise HTTPException(401,"请先登录 Appsmith")
    require(type(port) is int and 1<=port<=65535,"请检查本机 Appsmith 映射端口")
    try:
        with requests.Session() as http:
            http.trust_env=False
            result=http.get(f"http://127.0.0.1:{port}/api/v1/users/me",
                headers={"Cookie":"SESSION="+sid,"Accept":"application/json","Cache-Control":"no-cache"},
                allow_redirects=False,timeout=(2,6))
        if result.status_code in (401,403):
            raise HTTPException(401,"Appsmith 会话已过期，请重新登录 Appsmith")
        if result.status_code!=200:
            raise ValueError()
        profile=result.json()["data"]
        email=profile.get("email","")
        if (profile.get("isAnonymous") is not False or profile.get("isEnabled") is not True
                or not isinstance(email,str) or not email):
            raise HTTPException(401,"请使用有效的 Appsmith 账号登录")
        return email.lower()
    except (requests.RequestException,ValueError,TypeError,AttributeError,KeyError):
        raise HTTPException(503,"无法向本机 Appsmith 确认登录状态，请检查端口及版本")


def actor(request:Request):
    """Return the verified email, its applicant and the targets that account may use."""
    cfg=portal_config(request)
    if request.headers.get("x-gitprobe-ui") not in products.NAMES or (request.method=="POST" and (
            request.headers.get("origin")!=cfg["origin"] or
            request.headers.get("content-type","").split(";")[0].strip()!="application/json")):
        raise HTTPException(403,"请在原申请页面操作")
    email=verified_email(cfg["port"],request.cookies.get("SESSION"))
    principal,allowed=grants(settings()).get(email,(None,()))
    if not principal or list(cfg["users"].values()).count(principal)!=1:
        raise HTTPException(403,"该 Appsmith 账号尚未单独授权")
    # Also bind the open form to the identity that loaded it. The header never grants access.
    if request.url.path!=PORTAL+"api/v2/targets" and request.headers.get("x-gitprobe-viewer")!=email:
        raise HTTPException(403,"登录账号已变化，请刷新 Appsmith")
    rows=[t for t in targets(principal) if t["policy"]["id"] in allowed]
    if not rows:
        raise HTTPException(403,"该 Appsmith 账号没有可用的部署目标")
    return email,principal,rows


def granted(auth,alias):
    t=next((t for t in auth[2] if t["policy"]["id"]==alias),None)
    require(t,"未授权的部署目标")
    return t


@app.get(PORTAL)
def session_form(request:Request,product:str="ec2"):
    portal_config(request)
    if product not in products.NAMES:
        raise HTTPException(404)
    html=(Path(__file__).parent/products.get(product).FORM).read_text(encoding="utf8")
    # The session page has no second login form, even in its initial HTML.
    head,found,tail=html.partition('<section id="login"')
    if found:
        html=head+tail.split('</section>',1)[1]
    return HTMLResponse(html,headers={"Cache-Control":"private, no-store","Referrer-Policy":"no-referrer",
        "Content-Security-Policy":"default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"})


@app.get(PORTAL+"api/v2/targets")
def session_targets(auth=Depends(actor)):
    return {"user":auth[0],"targets":[describe(t) for t in auth[2]]}


@app.get(PORTAL+"api/v2/options/{alias}")
def session_options(alias:str,auth=Depends(actor)):
    return get_options(granted(auth,alias))


@app.post(PORTAL+"api/v2/preview")
def session_preview(data:dict,auth=Depends(actor)):
    granted(auth,data.get("target"))
    return inspect(data,auth[1],"appsmith:"+auth[0])[2]


@app.post(PORTAL+"api/v2/requests")
def session_create(data:dict,idempotency_key:str=Header(),expected_merge:str=Header(),auth=Depends(actor)):
    email,user,_=auth
    granted(auth,data.get("target"))
    return save_request(data,idempotency_key,user,expected_merge,"appsmith:"+email)


@app.get(PORTAL+"api/v2/requests")
def session_history(auth=Depends(actor)):
    email,user,rows=auth
    return owned_history(user,"appsmith:"+email,{t["policy"]["id"] for t in rows})


@app.get(PORTAL+"api/v2/resources")
def session_resources(auth=Depends(actor)):
    with db() as c:
        return resources.rows(c,"appsmith:"+auth[0],auth[1],auth[2])
