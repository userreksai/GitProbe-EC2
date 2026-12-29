"""Index of delivered resources and their change lock. Terraform state stays authoritative."""
import json, time
import products
from policy import require, encode

SCHEMA="""
CREATE TABLE IF NOT EXISTS resources(
  id TEXT PRIMARY KEY, target TEXT, product TEXT, account TEXT, region TEXT, cloud_id TEXT,
  state_bucket TEXT, state_key TEXT, config TEXT, template TEXT, owner TEXT, applicant TEXT,
  last_request TEXT, lock TEXT, updated INTEGER);
"""


def init(c,cfg):
    c.executescript(SCHEMA)
    # Index instances delivered before this table existed.
    for row in c.execute("""SELECT * FROM jobs WHERE stage='done' AND result IS NOT NULL
                            AND id NOT IN (SELECT id FROM resources)""").fetchall():
        if products.kind(json.loads(row["ticket"])["action"])=="create":
            settle(c,row,dict(stage="done",result=row["result"]),cfg)
    for t in cfg["targets"]:
        if t.get("state"):
            c.execute("UPDATE resources SET state_bucket=? WHERE target=? AND state_bucket IS NULL",
                      (t["state"],t["policy"]["id"]))


def config(params):
    return {k:v for k,v in params.items() if k not in ("snapshot","reason")}


def owned(c,rid,policy,owner,user):
    """The login, the applicant it stands for and the AWS account must all still match."""
    row=c.execute("SELECT * FROM resources WHERE id=? AND target=? AND account=? AND region=? AND owner=? AND applicant=?",
                  (rid,policy["id"],policy["account"],policy["region"],owner,user)).fetchone()
    require(row,"资源不存在或无权变更")
    return row


def acquire(c,rid,request,seen):
    """seen is last_request of the configuration that was validated."""
    row=c.execute("SELECT lock,last_request FROM resources WHERE id=?",(rid,)).fetchone()
    require(row and row["lock"] is None,"该资源已有变更在处理，请等待完成")
    require(row["last_request"]==seen,"资源配置刚被更新，请重新预览后提交")
    done=c.execute("UPDATE resources SET lock=? WHERE id=? AND lock IS NULL AND last_request=?",(request,rid,seen)).rowcount
    require(done==1,"该资源已有变更在处理，请等待完成")


def settle(c,job,values,cfg):
    """Runs in the transaction that saves the job stage.

    failed and blocked keep the lock: Apply may have changed the resource, so an
    administrator checks it first and then runs admin.py unlock.
    """
    stage=values.get("stage")
    if stage not in ("done","closed","review_failed"):
        return
    ticket=json.loads(job["ticket"])
    change=products.kind(ticket["action"])=="change"
    if stage!="done":
        if change:
            c.execute("UPDATE resources SET lock=NULL WHERE id=? AND lock=?",(ticket["resource"],job["id"]))
        return
    p=products.of(ticket["action"])
    result=json.loads(values["result"])
    now=int(time.time())
    if change:
        row=c.execute("SELECT * FROM resources WHERE id=? AND lock=?",(ticket["resource"],job["id"])).fetchone()
        require(row,"变更锁不匹配，请人工核对")
        merged={**json.loads(row["config"]),**config(ticket["params"])}
        c.execute("""UPDATE resources SET config=?,template=?,cloud_id=?,last_request=?,lock=NULL,updated=? WHERE id=?""",
                  (encode(merged).decode(),result.get("module"),p.cloud_id(result),job["id"],now,row["id"]))
        return
    t=next((t for t in cfg["targets"] if t["policy"]["id"]==ticket["target"]),{})
    place=t.get("policy",{})
    c.execute("INSERT OR IGNORE INTO resources VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?)",
              (job["id"],ticket["target"],p.NAME,place.get("account"),place.get("region"),p.cloud_id(result),
               t.get("state"),p.NAME+"/"+job["id"]+"/terraform.tfstate",encode(config(ticket["params"])).decode(),
               result.get("module"),job["owner"],ticket["user"],job["id"],now))


def rows(c,owner,user,targets):
    scope={(t["policy"]["id"],t["policy"]["account"],t["policy"]["region"]) for t in targets}
    out=[]
    for r in c.execute("SELECT * FROM resources WHERE owner=? AND applicant=? ORDER BY rowid DESC LIMIT 200",(owner,user)):
        if (r["target"],r["account"],r["region"]) in scope:
            out.append(dict(id=r["id"],target=r["target"],product=r["product"],region=r["region"],cloud_id=r["cloud_id"],
                            config=json.loads(r["config"]),last_request=r["last_request"],busy=r["lock"] is not None))
    return out
