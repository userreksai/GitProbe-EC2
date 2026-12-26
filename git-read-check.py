"""Read-only on-host Gitea check. Requires installed production catalog and token files."""
import json, sys, os, re
from pathlib import Path
from urllib.request import Request,build_opener,HTTPRedirectHandler
from urllib.error import HTTPError,URLError

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def main():
    root=Path("/etc/gitprobe-ec2")
    cfg=json.loads((root/"catalog.json").read_text())
    host,repo=cfg["gitea"],cfg["repo"]
    if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::\d+)?",host) or ".invalid" in host or not re.fullmatch(r"[\w.-]+/[\w.-]+",repo):
        sys.exit("STOP 请先配置正式 Gitea HTTPS 地址和仓库")
    print("目标",host,repo,"确认与预期一致后输入仓库全名")
    if input().strip()!=repo:
        sys.exit("取消")
    opener=build_opener(NoRedirect)
    for name in ("write","read"):
        token=(root/("git-"+name+".token")).read_text().strip()
        for suffix in ("","/branches/main","/pulls?state=all&limit=1&page=1"):
            url=host+"/api/v1/repos/"+repo+suffix
            try:
                with opener.open(Request(url,headers={"Authorization":"token "+token}),timeout=10) as r:
                    d=json.load(r)
            except HTTPError as e:
                sys.exit(f"STOP {name} {suffix} HTTP {e.code} 检查仓库、分支、令牌范围和反向代理")
            except (URLError,OSError,ValueError):
                sys.exit("STOP 请核查 TLS、DNS、连通性和 Gitea API 响应")
            if suffix=="":
                roles=d.get("permissions") or {}
                if not d.get("private") or d.get("full_name")!=repo or d.get("default_branch")!="main":
                    sys.exit("STOP 仓库须为指定私有仓库，默认分支 main")
                if roles.get("admin") or not roles.get("pull") or bool(roles.get("push"))!=(name=="write"):
                    sys.exit("STOP 账号权限与读写分工不符，检查实际账户及协作者权限")
        print("OK",name,"私有仓库、main 和 PR 列表可读")
    print("未执行写入。创建分支、PR、合并限制和 Webhook 需要按首单步骤另验。")

if __name__=="__main__":
    main()
