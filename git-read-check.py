"""Read-only Gitea check before install (ephemeral prompts) or with the installed credentials."""
import argparse, getpass, json, sys, re, warnings
from pathlib import Path
from urllib.request import Request,build_opener,HTTPRedirectHandler,ProxyHandler
from urllib.error import HTTPError,URLError
from git_endpoint import local_http,lab_url

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--preinstall",action="store_true",help="安装前在私密终端输入 HTTPS 地址和令牌，仅执行 GET")
    parser.add_argument("--repo",help="安装前传入 Gitea 所有者/仓库名，区分大小写")
    parser.add_argument("--local",action="store_true",help="安装前从同一主机的 /etc/gitea-lab/app.ini 读取 HTTP 9173 地址")
    a=parser.parse_args()
    root=Path("/etc/gitprobe-ec2")
    if a.preinstall:
        if not a.repo or not sys.stdin.isatty():
            sys.exit("STOP 请在交互式终端指定 --repo 所有者/仓库名")
        warnings.simplefilter("error",getpass.GetPassWarning)
        if a.local:
            try:
                host=lab_url()
            except (OSError,ValueError,KeyError):
                sys.exit("STOP 无法验证本机 HTTP 9173，请核对 app.ini 监听配置、权限及本机 IP")
        else:
            host=input("Gitea HTTPS 地址（仅站点根地址） ").strip().rstrip("/")
        repo=a.repo
        auto=True
    else:
        if a.repo or a.local:
            parser.error("--repo 和 --local 仅配合 --preinstall 使用")
        cfg=json.loads((root/"catalog.json").read_text())
        host,repo=cfg["gitea"],cfg["repo"]
        auto=any(t.get("auto_merge") is True for t in cfg["targets"])
    try:
        local=local_http(host)
    except ValueError as e:
        sys.exit("STOP "+str(e))
    if not re.fullmatch(r"[\w.-]+/[\w.-]+",repo):
        sys.exit("STOP 请核对 Gitea 仓库全名")
    print("目标",host,repo,"确认与预期一致后输入仓库全名")
    if input().strip()!=repo:
        sys.exit("取消")
    opener=build_opener(NoRedirect,ProxyHandler({})) if local else build_opener(NoRedirect)
    for name in ("write","read"):
        if a.preinstall:
            token=getpass.getpass("输入 "+name+" 对应的机器人访问令牌（不回显） ").strip()
        else:
            token=(root/("git-"+name+".token")).read_text().strip()
        if not re.fullmatch(r"[!-~]{24,256}",token):
            sys.exit("STOP 令牌格式错误")
        for suffix in ("","/branches/main","/pulls?state=all&limit=1&page=1"):
            url=host+"/api/v1/repos/"+repo+suffix
            try:
                if local:
                    local_http(host)
                with opener.open(Request(url,headers={"Authorization":"token "+token}),timeout=10) as r:
                    d=json.load(r)
            except HTTPError as e:
                sys.exit(f"STOP {name} {suffix} HTTP {e.code} 检查仓库、分支、令牌范围和反向代理")
            except (URLError,OSError,ValueError):
                sys.exit("STOP 请核查本机地址或 HTTPS、服务连通性和 Gitea API 响应")
            if suffix=="":
                roles=d.get("permissions") or {}
                if not d.get("private") or d.get("full_name")!=repo or d.get("default_branch")!="main":
                    sys.exit("STOP 仓库须为指定私有仓库，默认分支 main")
                if auto and (d.get("archived") or not d.get("has_pull_requests") or not d.get("allow_merge_commits")):
                    sys.exit("STOP 请检查仓库归档状态、合并请求及创建合并提交选项")
                if roles.get("admin") or not roles.get("pull") or bool(roles.get("push"))!=(name=="write"):
                    sys.exit("STOP 账号权限与读写分工不符，检查实际账户及协作者权限")
        print("OK",name,"私有仓库、main 和 PR 列表可读")
    print("未执行写入。创建分支、PR、合并和 AWS 投递需要按首单步骤另验。")

if __name__=="__main__":
    main()
