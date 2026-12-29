import os, json, re, sqlite3, secrets, hashlib
from contextlib import contextmanager
from pathlib import Path
import boto3, requests
from botocore.config import Config
from git_endpoint import local_http
import products
from ops import grants
from policy import Denied, require, matches, encode, digest

ROOT=Path(os.getenv("GP_CONFIG","/etc/gitprobe-ec2"))
STATE=Path(os.getenv("STATE_DIRECTORY","/var/lib/gitprobe-ec2"))
CREDS=Path(os.getenv("CREDENTIALS_DIRECTORY",str(ROOT)))


def secret(name):
    s=(CREDS/name).read_text(encoding="utf8").strip()
    require(len(s)>=24 and "\n" not in s,"凭据未配置")
    return s


def settings():
    c=json.loads((ROOT/"catalog.json").read_text(encoding="utf-8-sig"))
    # Without an Appsmith origin, allow only a standalone page (no embedding).
    require(c.get("appsmith") is None or matches(r"https://[a-zA-Z0-9.-]+(?::\d+)?",c["appsmith"]),"请配置 Appsmith HTTPS 来源或 null")
    try:
        local_http(c["gitea"])
    except ValueError as e:
        raise Denied(str(e)) from e
    require(matches(r"[\w.-]+/[\w.-]+",c["repo"]) and matches(r"[\w.-]+",c["bot"]))
    return c


def targets(user=None):
    seen=set()
    for t in settings()["targets"]:
        if t["enabled"] is not True:
            continue
        require(type(t.get("auto_merge", False)) is bool,"auto_merge 必须为布尔值")
        p=t["policy"]
        products.product(t).check_policy(p)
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


def tracked(key):
    """A target for read-only follow-up of a request that already reached AWS.

    Later policy, authorization or enabled changes must not hide the real result.
    """
    t=next((t for t in settings()["targets"] if t["policy"]["id"]==key),None)
    require(t and t.get("pipeline") and t.get("inbox"),"目标配置已移除，请在 AWS 核对结果")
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


class GitError(RuntimeError):
    def __init__(self, status):
        self.status=status
        super().__init__("Gitea HTTP "+str(status))


def git(path,body=None,allow404=False):
    c=settings()
    url=c["gitea"]+"/api/v1/repos/"+c["repo"]+("/"+path if path else "")
    opts=dict(headers={"Authorization":"token "+secret("git.token")},json=body,timeout=(4,15),allow_redirects=False)
    method="POST" if body is not None else "GET"
    if c["gitea"].startswith("http://"):
        with requests.Session() as client:
            client.trust_env=False
            r=client.request(method,url,**opts)
    else:
        r=requests.request(method,url,**opts)
    if allow404 and r.status_code==404:
        return None
    if not 200<=r.status_code<300:
        raise GitError(r.status_code)
    if path.startswith("raw/"):
        return r.content
    # Gitea 28 returns HTTP 200 with no response body after a merge.
    return r.json() if r.content.strip() else None


def check_pr(pr,number,ticket):
    require(type(number) is int and number>0 and pr.get("number")==number)
    require(matches(r"[0-9a-f]{32}",ticket["id"]))
    c=settings()
    base,head=pr.get("base") or {},pr.get("head") or {}
    require(base.get("ref")=="main" and head.get("ref")==products.of(ticket["action"]).NAME+"/"+ticket["id"]
        and (pr.get("user") or {}).get("login")==c["bot"]
        and all((x.get("repo") or {}).get("full_name")==c["repo"] for x in (base,head)),"PR 来源校验失败")


def merged(number,sha,ticket):
    require(type(number) is int and number>0 and matches(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",sha))
    pr=git("pulls/"+str(number))
    check_pr(pr,number,ticket)
    require(pr["merged"] is True and pr["merge_commit_sha"]==sha,"PR 合并提交不匹配")
    raw=git("raw/requests/"+ticket["id"]+".json?ref="+sha)
    require(raw==document(ticket),"合并参数与原申请不一致")


def document(ticket):
    return (json.dumps(ticket,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode()
