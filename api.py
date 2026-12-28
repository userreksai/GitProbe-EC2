import base64, hashlib, hmac, json, logging, secrets, threading, time, uuid
from contextlib import asynccontextmanager
from pathlib import Path
import requests
from fastapi import FastAPI, Request, Header, HTTPException, Depends
from fastapi.responses import HTMLResponse, JSONResponse
from common import (ROOT, db, settings, targets, target, session, AWS_CONFIG,
                    secret, git, merged, document, check_pr, GitError)
from policy import (inventory, check_ticket, validate, require, digest, encode, matches, Denied)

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


def change(r,**values):
    with db() as c:
        c.execute("UPDATE jobs SET "+",".join(k+"=?" for k in values)+" WHERE id=?",
                  [*values.values(),r["id"]])


def current(authorization:str=Header(default="")):
    token=authorization.removeprefix("Bearer ")
    if token!=authorization and matches(r"[A-Za-z0-9_-]{43}",token):
        key=hashlib.sha256(token.encode()).hexdigest()
        users=json.loads((ROOT/"users.json").read_text())
        u=users.get(key)
        if u and u["expires"]>time.time():
            return u["user"]
    raise HTTPException(401,"申请凭证无效或已过期")


def get_options(t):
    return inventory(session(t,"query").client("ec2",config=AWS_CONFIG),t["policy"])


def inspect(data,user):
    require(set(data)=={"target","params"},"仅允许提交表单参数和目标别名")
    t=target(data["target"],user)
    return t,validate(data["params"],get_options(t))


def private_repo():
    repo=git("")
    require(repo["full_name"]==settings()["repo"] and repo["private"] is True
            and repo["default_branch"]=="main" and not repo.get("archived"),
            "自动合并需要指定的私有仓库和默认分支 main")
    require(repo.get("has_pull_requests") and repo.get("allow_merge_commits"),
            "请在 Gitea 启用合并请求和创建合并提交")


def publish(ticket,auto=False):
    rid=ticket["id"]
    branch="ec2/"+rid
    path="requests/"+rid+".json"
    file=git("contents/"+path+"?ref="+branch,allow404=True)
    if file is None:
        created=git("contents/"+path,{"branch":"main","new_branch":branch,
            "content":base64.b64encode(document(ticket)).decode(),"message":"EC2 request "+rid})
        head=created["commit"]["sha"] if auto else None
    else:
        require(base64.b64decode(file["content"])==document(ticket),"分支已被修改")
        head=file.get("last_commit_sha") if auto else None
    if auto:
        require(matches(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",head),"无法锁定申请文件的提交版本")
    title="EC2 "+ticket["target"]+" / "+ticket["params"]["name"]+" / "+rid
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
    pr=git("pulls",{"head":branch,"base":"main","title":title,
        "body":"申请人 "+ticket["user"]+"\n\n"+mode+"合并后仍需在 AWS 审批实际计划。\n\nSHA256 "+digest(ticket)})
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


def pipeline(t,r):
    s=session(t,"query")
    cp=s.client("codepipeline",config=AWS_CONFIG)
    name=t["pipeline"]
    run=r["execution"]
    if not run:
        kwargs={"pipelineName":name,"maxResults":100}
        while True:
            page=cp.list_pipeline_executions(**kwargs)
            for entry in page["pipelineExecutionSummaries"]:
                if any(x["actionName"]=="Source" and x["revisionId"]==r["version"] for x in entry.get("sourceRevisions",[])):
                    run=entry["pipelineExecutionId"]
                    break
            if run or not page.get("nextToken"):
                break
            kwargs["nextToken"]=page["nextToken"]
    if not run:
        return dict(stage="queued")
    state=cp.get_pipeline_execution(pipelineName=name,pipelineExecutionId=run)["pipelineExecution"]
    if state["status"]=="Succeeded":
        obj=s.client("s3",config=AWS_CONFIG).get_object(Bucket=t["inbox"],Key="results/"+r["id"]+".json",
            ExpectedBucketOwner=t["policy"]["account"])
        result=json.loads(obj["Body"].read(4096))
        require(result["request"]==r["id"] and result["sha"]==r["sha"] and result["execution"]==run)
        return dict(stage="done",execution=run,result=encode(result).decode())
    acts=cp.list_action_executions(pipelineName=name,filter={"pipelineExecutionId":run})["actionExecutionDetails"]
    latest={}
    for a in sorted(acts,key=lambda x:x["startTime"]):
        latest[a["stageName"]]=a["status"]
    if state["status"] in ("Failed","Cancelled","Stopped","Superseded"):
        stage="review_failed" if latest.get("Review")=="Failed" else "failed"
    elif "Apply" in latest:
        stage="applying"
    elif "Review" in latest:
        stage="approval"
    else:
        stage="planning"
    return dict(stage=stage,execution=run)


def advance(r):
    ticket=json.loads(r["ticket"])
    stage=r["stage"]
    t=target(ticket["target"],ticket["user"])
    require(ticket["policy"]==digest(t["policy"]),"策略已变更，请人工核对")
    auto=stage in ("auto_pending","merging","delivering")
    if auto:
        require(t.get("auto_merge") is True,"目标已关闭自动合并，请重新核对申请")
        private_repo()
    if stage in ("pending","auto_pending"):
        if auto:
            check_ticket(ticket,t["policy"],get_options(t))
        number,head=publish(ticket,auto)
        return dict(stage="merging" if auto else "review",pr=number,merge_head=head)
    if stage=="merging":
        check_ticket(ticket,t["policy"],get_options(t))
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
        return pipeline(t,r)
    return deliver(r,t,ticket,sha)


def deliver(r,t,ticket,sha):
    merged(r["pr"],sha,ticket)
    check_ticket(ticket,t["policy"],get_options(t))
    resp=requests.post("http://127.0.0.1:9183/deliver",json=dict(pr=r["pr"],sha=sha,ticket=ticket),
        headers={"X-Internal":secret("internal.key")},timeout=65,allow_redirects=False)
    require(resp.status_code!=409,"上传服务拒绝该申请")
    resp.raise_for_status()
    return dict(stage="queued",sha=sha,version=resp.json()["version"])


def cycle():
    with db() as c:
        row=c.execute("""SELECT * FROM jobs WHERE stage NOT IN
         ('closed','done','failed','review_failed','blocked') AND due<=? ORDER BY due,rowid LIMIT 1""",(time.time(),)).fetchone()
    if not row:
        return False
    try:
        updates=advance(row)
        delay=0 if updates["stage"] in ("merging","delivering") else 30
        change(row,**updates,due=time.time()+delay,tries=0,err="")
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
    return {"user":user,"targets":[dict({k:t["policy"][k] for k in ("id","app","environment","site","region")},
            auto_merge=t.get("auto_merge",False)) for t in targets(user)]}


@app.get("/api/v2/options/{key}")
def options(key:str,user=Depends(current)):
    return get_options(target(key,user))


@app.post("/api/v2/preview")
def preview(data:dict,user=Depends(current)):
    return inspect(data,user)[1]


@app.post("/api/v2/requests")
def create(data:dict,idempotency_key:str=Header(),user=Depends(current),
           expected_merge:str|None=Header(default=None)):
    require(matches("[0-9a-f]{32}",idempotency_key))
    def existing(c):
        old=c.execute("SELECT * FROM jobs WHERE owner=? AND idem=?",(user,idempotency_key)).fetchone()
        if old:
            v=json.loads(old["ticket"])
            require(encode({"target":v["target"],"params":v["params"]})==encode(data),"重复提交内容不一致")
            return {"id":old["id"]}
    with db() as c:
        saved=existing(c)
    if saved:
        return saved
    t,_=inspect(data,user)
    if expected_merge is not None:
        require(expected_merge==("auto" if t.get("auto_merge") else "manual"),
                "合并方式已变化，请重新登录并核对申请")
    r=dict(**data,id=uuid.uuid4().hex,user=user,created=int(time.time()),policy=digest(t["policy"]),action="ec2.create.v1")
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        saved=existing(c)
        if saved:
            return saved
        c.execute("INSERT INTO jobs(id,owner,idem,ticket,stage) VALUES (?,?,?,?,?)",
                  (r["id"],user,idempotency_key,encode(r).decode(),"auto_pending" if t.get("auto_merge") else "pending"))
    return {"id":r["id"]}


@app.get("/api/v2/requests")
def history(user=Depends(current)):
    allowed={t["policy"]["id"] for t in targets(user)}
    with db() as c:
        rows=c.execute("SELECT * FROM jobs WHERE owner=? ORDER BY rowid DESC LIMIT 100",(user,)).fetchall()
    items=[]
    for r in rows:
        ticket=json.loads(r["ticket"])
        if ticket["target"] not in allowed:
            continue
        c=settings()
        items.append(dict(id=r["id"],created=ticket["created"],target=ticket["target"],params=ticket["params"],
            stage=r["stage"],pr=r["pr"],url=c["gitea"]+"/"+c["repo"]+"/pulls/"+str(r["pr"]) if r["pr"] else "",
            execution=r["execution"],sha=r["sha"],version=r["version"],
            result=json.loads(r["result"] or "null"),error=r["err"]))
    return items
