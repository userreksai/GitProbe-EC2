import os, json, re, sqlite3, secrets, hashlib
from contextlib import contextmanager
from pathlib import Path
import boto3, requests
from botocore.config import Config
from policy import Denied, check_policy, require, matches, encode, digest

ROOT=Path(os.getenv("GP_CONFIG","/etc/gitprobe-ec2"))
STATE=Path(os.getenv("STATE_DIRECTORY","/var/lib/gitprobe-ec2"))
CREDS=Path(os.getenv("CREDENTIALS_DIRECTORY",str(ROOT)))


def secret(name):
    s=(CREDS/name).read_text(encoding="utf8").strip()
    require(len(s)>=24 and "\n" not in s,"凭据未配置")
    return s


def settings():
    c=json.loads((ROOT/"catalog.json").read_text(encoding="utf-8-sig"))
    for key in ("appsmith","gitea"):
        require(matches(r"https://[a-zA-Z0-9.-]+(?::\d+)?",c[key]),"请配置 HTTPS 域名")
    require(matches(r"[\w.-]+/[\w.-]+",c["repo"]) and matches(r"[\w.-]+",c["bot"]))
    return c


def targets(user=None):
    seen=set()
    for t in settings()["targets"]:
        if t["enabled"] is not True:
            continue
        p=t["policy"]
        check_policy(p)
        require(p["id"] not in seen,"重复目标")
        seen.add(p["id"])
        for key in ("query","upload"):
            require(matches(r"[\w-]+",t[key]["profile"]) and matches(r"[\w+=,.@-]{1,64}",t[key]["role"]))
        require(matches(r"[a-z0-9-]{3,63}",t["inbox"]) and matches(r"[\w-]{1,80}",t["pipeline"]))
        if user is None or user in p["users"]:
            yield t


def target(key,user=None):
    rows=list(targets(user))
    t=next((t for t in rows if t["policy"]["id"]==key),None)
    require(t,"无权使用此目标或目标已停用")
    return t


def session(t,kind):
    p=t["policy"]
    profile=t[kind]
    s=boto3.Session(profile_name=profile["profile"],region_name=p["region"])
    ident=s.client("sts",config=AWS_CONFIG).get_caller_identity()
    require(ident["Account"]==p["account"] and ident["Arn"].startswith(
        "arn:aws:sts::"+p["account"]+":assumed-role/"+profile["role"]+"/"),"AWS 账号或角色不匹配")
    return s


AWS_CONFIG=Config(connect_timeout=4,read_timeout=12,retries={"max_attempts":2})


@contextmanager
def db():
    con=sqlite3.connect(STATE/"jobs.sqlite",timeout=10)
    con.row_factory=sqlite3.Row
    try:
        with con:
            yield con
    finally:
        con.close()


def git(path,body=None,allow404=False):
    c=settings()
    url=c["gitea"]+"/api/v1/repos/"+c["repo"]+"/"+path
    r=requests.request("POST" if body is not None else "GET",url,
        headers={"Authorization":"token "+secret("git.token")},json=body,timeout=(4,15),allow_redirects=False)
    if allow404 and r.status_code==404:
        return None
    if not 200<=r.status_code<300:
        raise RuntimeError("Gitea HTTP "+str(r.status_code))
    return r.content if path.startswith("raw/") else r.json()


def merged(number,sha,ticket):
    require(type(number) is int and number>0 and matches(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",sha))
    require(matches(r"[0-9a-f]{32}",ticket["id"]))
    c=settings()
    pr=git("pulls/"+str(number))
    require(pr["merged"] is True and pr["merge_commit_sha"]==sha and pr["base"]["ref"]=="main"
        and pr["head"]["ref"]=="ec2/"+ticket["id"] and pr["user"]["login"]==c["bot"]
        and pr["base"]["repo"]["full_name"]==c["repo"] and pr["head"]["repo"]["full_name"]==c["repo"],"PR 来源校验失败")
    raw=git("raw/requests/"+ticket["id"]+".json?ref="+sha)
    require(raw==document(ticket),"合并参数与原申请不一致")


def document(ticket):
    return (json.dumps(ticket,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode()
